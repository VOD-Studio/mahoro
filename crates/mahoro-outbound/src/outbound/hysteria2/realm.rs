use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use futures_util::stream::{FuturesUnordered, StreamExt};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_net::dialer::DialOptions;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_transport::hysteria::udp::PacketCodec;
use mahoro_transport::hysteria2::realm::{
    Datagram, PunchMetadata, discover, punch, resolve_stun_servers,
};
use quinn_jls::Endpoint;
use tokio::net::UdpSocket;

use super::{ClientKeyFiles, quic_socket};
use crate::adapter::{DatagramSocket, DialContext, DirectIpPreference};

mod control;

pub(super) struct RealmConfig {
    server_url: String,
    token: String,
    id: String,
    stun_servers: Vec<String>,
    tls: TlsClientOptions,
    client_files: Option<ClientKeyFiles>,
}

impl RealmConfig {
    pub(super) fn decode(value: Option<&DynValue>, home: &Path) -> Result<Option<Self>, String> {
        let fields = match value {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(map)) => StructureDecoder::new_proxy_or_inbound(map),
            _ => return Err("invalid realm-opts: expected a map".to_owned()),
        };
        if !fields
            .get_bool_opt("enable")
            .map_err(|error| error.to_string())?
            .unwrap_or_default()
        {
            return Ok(None);
        }
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let nonempty = |key| text(key).map(|value| value.filter(|value| !value.is_empty()));
        let strings = |key| {
            fields
                .get_string_slice_opt(key)
                .map_err(|error| error.to_string())
        };
        let server_url = text("server-url")?.unwrap_or_default();
        if server_url.is_empty() {
            return Err("create control client: control server URL is required".to_owned());
        }
        let mut alpn = strings("alpn")?.unwrap_or_default();
        if !alpn.iter().any(|protocol| protocol == "h2") {
            alpn.insert(0, "h2".to_owned());
        }
        if !alpn.iter().any(|protocol| protocol == "http/1.1") {
            alpn.push("http/1.1".to_owned());
        }
        let mut tls = TlsClientOptions {
            server_name: nonempty("sni")?,
            certificate_name: nonempty("name-cert-verify")?,
            alpn,
            skip_cert_verify: fields
                .get_bool_opt("skip-cert-verify")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            fingerprint: nonempty("fingerprint")?,
            ..Default::default()
        };
        let client_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "Hysteria 2 Realm",
        )?;
        if tls.fingerprint.is_some() || tls.client_cert_pem.is_some() {
            TlsClient::new(&tls).map_err(|error| error.to_string())?;
        }
        Ok(Some(Self {
            server_url,
            token: text("token")?.unwrap_or_default(),
            id: text("realm-id")?.unwrap_or_default(),
            stun_servers: strings("stun-servers")?.unwrap_or_default(),
            tls,
            client_files,
        }))
    }

    pub(super) async fn endpoint(
        &self,
        context: &DialContext,
        options: &DialOptions,
        preference: DirectIpPreference,
        codec: Option<PacketCodec>,
    ) -> io::Result<(Endpoint, SocketAddr)> {
        let (v4, v6) = tokio::join!(
            PacketPath::open(
                context,
                options,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            ),
            PacketPath::open(
                context,
                options,
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            ),
        );
        if let (Err(v4), Err(v6)) = (&v4, &v6) {
            return Err(io::Error::other(format!(
                "listen UDP for realm: v4: {v4}; v6: {v6}"
            )));
        }
        let resolver = context.resolver.proxy_server();
        let servers = resolve_stun_servers(
            &self.stun_servers,
            v4.is_ok(),
            v6.is_ok(),
            |host, ipv4, ipv6| async move {
                let result = match (ipv4, ipv6) {
                    (true, false) => resolver.resolve_real_ip_family(&host, IpFamily::V4).await,
                    (false, true) => resolver.resolve_real_ip_family(&host, IpFamily::V6).await,
                    _ => resolver.resolve_real_ip(&host).await,
                };
                result.map(|records| records.ips).map_err(io::Error::other)
            },
        )
        .await
        .map_err(|error| io::Error::other(format!("resolve STUN servers: {error}")))?;
        let (v4, v6) = tokio::join!(
            discover_family(v4, &servers, true),
            discover_family(v6, &servers, false)
        );
        if let (Err(v4), Err(v6)) = (&v4, &v6) {
            return Err(io::Error::other(format!(
                "realm STUN discovery: v4: {v4}; v6: {v6}"
            )));
        }
        let local: Vec<_> = [&v4, &v6]
            .into_iter()
            .filter_map(|result| result.as_ref().ok())
            .flat_map(|(_, addresses)| addresses.iter().copied())
            .collect();
        let (peers, metadata) = control::connect(self, context, options, preference, &local)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("realm connect: {error}")))?;

        let mut races: FuturesUnordered<_> = [v4, v6]
            .into_iter()
            .zip([true, false])
            .filter_map(|(result, ipv4)| result.ok().map(|(path, _)| (path, ipv4)))
            .map(|(path, ipv4)| {
                let peers = &peers;
                async move {
                    let candidates: Vec<_> = peers
                        .iter()
                        .copied()
                        .filter(|address| address.is_ipv4() == ipv4)
                        .collect();
                    let outcome = punch(&path, &candidates, metadata).await;
                    (path, outcome)
                }
            })
            .collect();
        let mut failures = Vec::new();
        while let Some((path, result)) = races.next().await {
            match result {
                Ok(result) => return Ok((path.endpoint(result.peer, codec)?, result.peer)),
                Err(error) => failures.push(error.to_string()),
            }
        }
        Err(io::Error::other(format!(
            "realm punch: {}",
            failures.join("; ")
        )))
    }
}

async fn discover_family(
    path: io::Result<PacketPath>,
    servers: &[SocketAddr],
    ipv4: bool,
) -> io::Result<(PacketPath, Vec<SocketAddr>)> {
    let path = path?;
    let targets: Vec<_> = servers
        .iter()
        .copied()
        .filter(|address| address.is_ipv4() == ipv4)
        .collect();
    let addresses = discover(&path, &targets).await?;
    Ok((path, addresses))
}

enum PacketPath {
    Direct(UdpSocket),
    Routed(Box<dyn DatagramSocket>),
}

impl PacketPath {
    async fn open(
        context: &DialContext,
        options: &DialOptions,
        local: SocketAddr,
    ) -> io::Result<Self> {
        if let Some(socket) = context.dial_datagram_via_proxy(local).await? {
            Ok(Self::Routed(socket))
        } else {
            context
                .dialer
                .bind_udp(local, Some(options))
                .map(Self::Direct)
        }
    }

    fn endpoint(self, peer: SocketAddr, codec: Option<PacketCodec>) -> io::Result<Endpoint> {
        match self {
            Self::Direct(socket) => quic_socket::bound_endpoint(socket, codec),
            Self::Routed(socket) => quic_socket::routed_endpoint(socket, peer, codec),
        }
    }
}

impl Datagram for PacketPath {
    async fn send_to(&self, packet: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.send_to(packet, target).await,
            Self::Routed(socket) => socket.send_to(packet, target).await,
        }
    }

    async fn recv_from(&self, packet: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Direct(socket) => socket.recv_from(packet).await,
            Self::Routed(socket) => socket.recv_from(packet).await,
        }
    }
}
