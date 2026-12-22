use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::bandwidth::parse_bandwidth;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::DnsResolver;
use mahoro_tls::client::{EchSource, TlsClientOptions};
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::hysteria2::{Association, Obfuscation, Session};
use mahoro_transport::socks5::SocksAddr;
use quinn_jls::congestion::{BbrProfile, BrutalConfig, ControllerSwitch, MetaBbrV2Config};
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::{ClientConfig, ConnectionError, TransportConfig, VarInt};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::{ClientKeyFiles, ech, quic_socket};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_udp_target, with_pending_handshake,
};

mod hopping;
mod realm;

use hopping::Hopping;

const DEFAULT_STREAM_WINDOW: u64 = 8 * 1024 * 1024;
const DEFAULT_CONNECTION_WINDOW: u64 = 20 * 1024 * 1024;

pub(super) struct Hysteria2 {
    name: String,
    config: Arc<CarrierConfig>,
    udp_mtu: usize,
    active: Arc<Mutex<Option<Active>>>,
    delays: DelayStore,
}

struct CarrierConfig {
    server: String,
    port: u16,
    tls: TlsClientOptions,
    client_files: Option<ClientKeyFiles>,
    transport: TransportConfig,
    hopping: Option<Hopping>,
    realm: Option<realm::RealmConfig>,
    obfuscation: Option<Obfuscation>,
    password: String,
    send_bps: u64,
    receive_bps: u64,
    bbr: MetaBbrV2Config,
    handshake_timeout: Option<Duration>,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
}

struct Active {
    context: PooledDialContext,
    roots: Vec<String>,
    session: Arc<Session>,
}

impl Hysteria2 {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let integer = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let nonempty = |key| text(key).map(|value| value.filter(|value| !value.is_empty()));

        let hopping = Hopping::parse(
            &text("ports")?.unwrap_or_default(),
            &text("hop-interval")?.unwrap_or_default(),
        )?;
        let port = hopping
            .as_ref()
            .map_or(port, |hopping| hopping.logical_port(port));
        if port == 0 {
            return Err("invalid port".to_owned());
        }
        let realm = realm::RealmConfig::decode(fields.get("realm-opts"), home)?;
        if realm.is_some() && hopping.is_some() {
            return Err("realm and port hopping are mutually exclusive".to_owned());
        }
        let obfuscation = if let Some(obfs) = nonempty("obfs")? {
            let key = match fields.get("obfs-password") {
                Some(DynValue::ByteString(key)) => key.clone(),
                _ => nonempty("obfs-password")?.unwrap_or_default().into_bytes(),
            };
            if key.is_empty() {
                return Err("missing obfs password".to_owned());
            }
            match obfs.as_str() {
                "salamander" => Some(Obfuscation::Salamander(key)),
                "gecko" => {
                    let options = Obfuscation::Gecko {
                        password: key,
                        min_packet_size: integer("obfs-min-packet-size")?,
                        max_packet_size: integer("obfs-max-packet-size")?,
                    };
                    options.validate()?;
                    Some(options)
                }
                _ => return Err(format!("unknown obfs type: {obfs}")),
            }
        } else {
            None
        };

        let mut tls = TlsClientOptions {
            server_name: nonempty("sni")?,
            certificate_name: nonempty("name-cert-verify")?,
            alpn: fields
                .get_string_slice_opt("alpn")
                .map_err(|error| error.to_string())?
                .filter(|protocols| !protocols.is_empty())
                .unwrap_or_else(|| vec!["h3".to_owned()]),
            skip_cert_verify: flag("skip-cert-verify")?,
            fingerprint: nonempty("fingerprint")?,
            ech: ech::parse(fields.get("ech-opts"))?,
            ..Default::default()
        };
        let client_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "Hysteria 2",
        )?;
        if let Some(fingerprint) = &tls.fingerprint {
            mahoro_tls::ca::parse_fingerprint(fingerprint).map_err(|error| error.to_string())?;
        }
        if matches!(tls.ech, Some(EchSource::Config(_))) || tls.client_cert_pem.is_some() {
            let mut static_tls = tls.clone();
            if matches!(static_tls.ech, Some(EchSource::Dns(_))) {
                static_tls.ech = None;
            }
            mahoro_tls::quic::client_config(&static_tls, mihomo_quic_provider())
                .map_err(|error| error.to_string())?;
        }

        let window = |key, default| {
            let value = fields
                .get_u64_opt(key)
                .map_err(|error| error.to_string())?
                .filter(|value| *value != 0)
                .unwrap_or(default);
            VarInt::try_from(value).map_err(|_| format!("invalid Hysteria 2 {key}: {value}"))
        };
        let stream = window("initial-stream-receive-window", DEFAULT_STREAM_WINDOW)?;
        let max_stream = window("max-stream-receive-window", DEFAULT_STREAM_WINDOW)?;
        let connection = window(
            "initial-connection-receive-window",
            DEFAULT_CONNECTION_WINDOW,
        )?;
        let max_connection = window("max-connection-receive-window", DEFAULT_CONNECTION_WINDOW)?;
        let mut transport = TransportConfig::default();
        transport
            .stream_receive_window(stream)
            .receive_window(connection)
            .receive_window_autotune(stream.max(max_stream), connection.max(max_connection))
            // Bulk TCP uploads share one QUIC send window and one driver lock.
            .send_window_wake_batch(64 * 1024)
            // Amortize peer stream wakeups while retaining bounded round-robin turns.
            .send_stream_burst(8)
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .max_idle_timeout(Some(VarInt::from_u32(30_000).into()))
            .max_concurrent_bidi_streams(0u32.into());
        if !PATH_MTU_DISCOVERY_AVAILABLE {
            transport.mtu_discovery_config(None);
        }

        let bandwidth = |key| text(key).map(|value| value.as_deref().map_or(0, parse_bandwidth));
        let config = CarrierConfig {
            server,
            port,
            tls,
            client_files,
            transport,
            hopping,
            realm,
            obfuscation,
            password: text("password")?.unwrap_or_default(),
            send_bps: bandwidth("up")?,
            receive_bps: bandwidth("down")?,
            bbr: MetaBbrV2Config::new(
                integer("cwnd")?,
                BbrProfile::from_name(&text("bbr-profile")?.unwrap_or_default()),
            ),
            handshake_timeout: u64::try_from(integer("handshake-timeout")?)
                .ok()
                .filter(|seconds| *seconds > 0 && *seconds <= i64::MAX as u64 / 1_000_000_000)
                .map(Duration::from_secs),
            interface: nonempty("interface-name")?,
            mark: Some(integer("routing-mark")? as u32).filter(|mark| *mark != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
        };
        Ok(Self {
            name,
            config: Arc::new(config),
            udp_mtu: usize::try_from(integer("udp-mtu")?)
                .map_err(|_| "invalid Hysteria 2 udp-mtu".to_owned())?,
            active: Arc::default(),
            delays: DelayStore::default(),
        })
    }

    async fn session(&self, context: &DialContext) -> io::Result<Arc<Session>> {
        let mut active = self.active.clone().lock_owned().await;
        let roots = context.custom_trust_certificates();
        if let Some(carrier) = active.as_ref()
            && carrier.context.matches(context)
            && carrier.roots == roots
            && !carrier.session.is_closed()
        {
            return Ok(carrier.session.clone());
        }

        let config = self.config.clone();
        let own_timeout = config.handshake_timeout;
        let context = context.clone();
        let roots = roots.to_vec();
        let connect = async move {
            let deadline = own_timeout.unwrap_or(context.dialer.default_options().connect_timeout);
            let opening = config.open(&context, &roots, deadline);
            // Realm's STUN, rendezvous and UDP handshake have separate protocol timers.
            let session = if config.realm.is_some() && own_timeout.is_none() {
                opening.await?
            } else {
                timeout(deadline, opening).await??
            };
            *active = Some(Active {
                context: PooledDialContext::new(&context),
                roots,
                session: session.clone(),
            });
            Ok(session)
        };
        if own_timeout.is_some() {
            // Let a configured handshake continue when only the waiting request is cancelled.
            tokio::spawn(connect).await.map_err(io::Error::other)?
        } else {
            connect.await
        }
    }
}

impl CarrierConfig {
    async fn open(
        &self,
        context: &DialContext,
        roots: &[String],
        deadline: Duration,
    ) -> io::Result<Arc<Session>> {
        let mut options = context.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.mark.or(options.routing_mark);
        let tls = ech::resolve(&self.tls, &self.server, context).await?;
        let mut tls = ClientKeyFiles::tls_options(&tls, self.client_files.as_ref())
            .await?
            .into_owned();
        tls.custom_ca_pems.extend_from_slice(roots);
        let sni = tls.server_name.as_deref().unwrap_or(&self.server);
        let tls_config = mahoro_tls::quic::client_config(&tls, mihomo_quic_provider())
            .map_err(io::Error::other)?;
        let crypto = QuicClientConfig::try_from(tls_config).map_err(io::Error::other)?;
        let controller = ControllerSwitch::default();
        let mut transport = self.transport.clone();
        transport.congestion_controller_switch(controller.clone());
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));

        let codec = self
            .obfuscation
            .as_ref()
            .map(Obfuscation::codec)
            .transpose()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let (endpoint, peer, start_hopping) = if let Some(realm) = &self.realm {
            let (endpoint, peer) = realm
                .endpoint(context, &options, self.preference, codec)
                .await?;
            (endpoint, peer, None)
        } else {
            let peer = super::resolve_proxy_peer(
                &self.server,
                self.port,
                self.preference,
                &context.resolver,
            )
            .await?;
            if let Some(hopping) = &self.hopping {
                let (endpoint, start) = hopping.endpoint(context, peer, &options, codec).await?;
                (endpoint, peer, Some(start))
            } else {
                (
                    quic_socket::open_endpoint(context, peer, &options, codec).await?,
                    peer,
                    None,
                )
            }
        };
        let connection = endpoint
            .connect_with(config, peer, sni)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let start_hopping = start_hopping.map(|start| (start, connection.clone()));
        let session = Session::authenticate_with_timeout(
            endpoint,
            connection,
            &self.password,
            self.receive_bps,
            deadline,
        )
        .await?;
        let advertised = session.authentication();
        let send_bps = NonZeroU64::new(advertised.receive_bps)
            .map_or(self.send_bps, |rate| rate.get().min(self.send_bps));
        if let Some(rate) = NonZeroU64::new(send_bps).filter(|_| !advertised.receive_auto) {
            controller.select(Arc::new(BrutalConfig::new(rate)));
        } else {
            controller.select(Arc::new(self.bbr));
        }
        if let Some((start, connection)) = start_hopping {
            let _ = start.send(connection);
        }
        Ok(session)
    }
}

impl ProxyAdapter for Hysteria2 {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Hysteria2
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = super::metadata_to_socks_addr(metadata)?.to_string();
            let mut session = self.session(context).await?;
            let stream = match session.open_tcp(&target).await {
                Err(error)
                    if session.is_closed()
                        && error
                            .get_ref()
                            .is_some_and(|cause| cause.is::<ConnectionError>()) =>
                {
                    session = self.session(context).await?;
                    session.open_tcp(&target).await?
                }
                result => result?,
            };
            Ok(with_pending_handshake(
                Box::new(stream),
                Some(session.remote_addr().ip()),
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp_target(&context.resolver, metadata).await?;
            let session = self.session(context).await?;
            let association = session.associate(self.udp_mtu)?;
            Ok(TrackedDatagram {
                socket: Box::new(OutboundDatagram {
                    association,
                    resolver: context.resolver.clone(),
                }),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: session.remote_addr().ip().to_string(),
            })
        })
    }
}

struct OutboundDatagram {
    association: Association,
    resolver: Arc<DnsResolver>,
}

impl DatagramSocket for OutboundDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        address: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.association
                .send_to(payload, &SocksAddr::from_socket_addr(address))
                .await
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (payload, address) = self.association.recv_from().await?;
            let source = match address {
                SocksAddr::Domain(host, dst_port) => {
                    resolve_udp_target(
                        &self.resolver,
                        &Metadata {
                            host,
                            dst_port,
                            ..Default::default()
                        },
                    )
                    .await?
                }
                SocksAddr::Ipv4(ip, port) => (ip, port).into(),
                SocksAddr::Ipv6(ip, port) => (ip, port).into(),
            };
            let copied = buffer.len().min(payload.len());
            buffer[..copied].copy_from_slice(&payload[..copied]);
            Ok((copied, source))
        })
    }
}
