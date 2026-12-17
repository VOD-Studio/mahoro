//! Shadowsocks carriers using native Kcptun packets, Snappy compression, and SMUX.

use std::collections::HashMap;
use std::ffi::c_int;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_kcptun::Config;
use mahoro_kcptun::carrier::{PacketSession, configured_fec_shards, effective_udp_mtu};
use mahoro_kcptun::packet::PacketEnvelope;
use mahoro_kcptun::session::SessionSettings;
use mahoro_kcptun::udp::{KcpStream, PacketFuture, RoutedDatagrams, UdpStreamOptions};
use mahoro_kcptun_snappy::SnappyIo;
use mahoro_net::datagram_queue::wildcard_addr;
use mahoro_transport::smux::{ClientSession, KcptunOptions};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use super::DatagramRelay;
use crate::adapter::{BoxedStream, DialContext, DirectIpPreference, PooledDialContext};

const SCAVENGE_PERIOD: Duration = Duration::from_secs(5);

pub(super) struct Client {
    profile: Profile,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
    pool: Mutex<Pool>,
    scavenger: OnceLock<mpsc::Sender<TimedSession>>,
}

struct Profile {
    envelope: PacketEnvelope,
    fec: Option<(usize, usize)>,
    mtu: u16,
    session: SessionSettings,
    send_rate_bytes_per_second: u32,
    sock_buf: c_int,
    dscp: c_int,
    no_comp: bool,
    mux: KcptunOptions,
    connections: Option<NonZeroU16>,
    expiry: Option<Expiry>,
}

#[derive(Default)]
struct Pool {
    context: Option<PooledDialContext>,
    next: u16,
    sessions: HashMap<u16, PooledSession>,
}

struct PooledSession {
    mux: Arc<ClientSession>,
    peer: IpAddr,
    opened: Instant,
}

struct TimedSession {
    mux: Weak<ClientSession>,
    opened: Instant,
}

#[derive(Clone, Copy)]
struct Expiry {
    replace_after_ns: i64,
    retire_after_ns: i128,
}

impl Expiry {
    fn configured(auto_expire: i64, scavenge_ttl: i64) -> Option<Self> {
        if auto_expire <= 0 {
            return None;
        }
        // Each conversion to time.Duration wraps separately. Go adds the TTL
        // to a time.Time, so the sum of the two durations must not wrap.
        let nanos = |seconds: i64| seconds.wrapping_mul(1_000_000_000);
        let replace_after_ns = nanos(auto_expire);
        Some(Self {
            replace_after_ns,
            retire_after_ns: i128::from(replace_after_ns) + i128::from(nanos(scavenge_ttl)),
        })
    }

    fn reusable(self, age: Duration) -> bool {
        age.as_nanos() as i128 <= i128::from(self.replace_after_ns)
    }

    fn start(self, started: Instant) -> mpsc::Sender<TimedSession> {
        let (sender, mut incoming) = mpsc::channel(128);
        tokio::spawn(async move {
            let mut sessions = Vec::<TimedSession>::new();
            let mut ticks = interval_at(started + SCAVENGE_PERIOD, SCAVENGE_PERIOD);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    session = incoming.recv() => match session {
                        Some(session) => sessions.push(session),
                        None => break,
                    },
                    _ = ticks.tick() => {
                        let now = Instant::now();
                        sessions.retain(|session| {
                            let Some(mux) = session.mux.upgrade() else {
                                return false;
                            };
                            if now.duration_since(session.opened).as_nanos() as i128 > self.retire_after_ns {
                                mux.close();
                                return false;
                            }
                            mux.accepts_new_streams()
                        });
                    }
                }
            }
        });
        sender
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KcptunClient").finish_non_exhaustive()
    }
}

fn server_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl Client {
    pub(super) fn parse(
        value: Option<&DynValue>,
        proxy: &StructureDecoder<'_>,
        server: &str,
        port: u16,
    ) -> Result<Self, String> {
        let address = server_address(server, port);
        let invalid =
            |error: String| format!("ss {address} initialize kcptun-plugin error: {error}");
        let empty = IndexMap::new();
        let options = match value {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(fields)) => fields,
            Some(_) => return Err(invalid("plugin options must be a mapping".to_owned())),
        };
        let options = StructureDecoder::new_weak(options);
        let (config, raw_key) = decode_options(&options).map_err(invalid)?;
        let interface = proxy
            .get_string_opt("interface-name")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        let mark = proxy
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?
            .map(|mark| mark as u32)
            .filter(|mark| *mark != 0);
        let preference = DirectIpPreference::from_config(
            &proxy
                .get_string_opt("ip-version")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
        );
        Ok(Self {
            profile: Profile::new(config, raw_key.as_deref())?,
            interface,
            mark,
            preference,
            pool: Mutex::default(),
            scavenger: OnceLock::new(),
        })
    }

    pub(super) async fn open(
        &self,
        host: &str,
        port: u16,
        context: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let connections = self.profile.connections.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Kcptun connection count",
            )
        })?;
        let scavenger = self
            .profile
            .expiry
            .map(|expiry| self.scavenger.get_or_init(|| expiry.start(Instant::now())));
        let (session, peer) = {
            let mut pool = self.pool.lock().await;
            if !pool
                .context
                .as_ref()
                .is_some_and(|route| route.matches(context))
            {
                *pool = Pool {
                    context: Some(PooledDialContext::new(context)),
                    ..Pool::default()
                };
            }
            let now = Instant::now();
            let index = pool.next % connections;
            if !pool.sessions.get(&index).is_some_and(|session| {
                session.mux.accepts_new_streams()
                    && self
                        .profile
                        .expiry
                        .is_none_or(|expiry| expiry.reusable(now.duration_since(session.opened)))
            }) {
                let (mux, peer) = self.connect(host, port, context).await.map_err(|error| {
                    let address = server_address(host, port);
                    io::Error::new(error.kind(), format!("{address} connect error: {error}"))
                })?;
                let opened = Instant::now();
                if let Some(scavenger) = scavenger {
                    scavenger
                        .send(TimedSession {
                            mux: Arc::downgrade(&mux),
                            opened,
                        })
                        .await
                        .map_err(|_| io::Error::other("Kcptun scavenger stopped"))?;
                }
                pool.sessions
                    .insert(index, PooledSession { mux, peer, opened });
            }
            pool.next = pool.next.wrapping_add(1);
            let entry = &pool.sessions[&index];
            (entry.mux.clone(), entry.peer)
        };
        Ok((Box::new(session.open_stream().await?), Some(peer)))
    }

    async fn connect(
        &self,
        host: &str,
        port: u16,
        context: &DialContext,
    ) -> io::Result<(Arc<ClientSession>, IpAddr)> {
        let resolver = context.resolver.proxy_server();
        let resolved = if let Some(family) = self.preference.only() {
            resolver.resolve_real_ip_family(host, family).await
        } else {
            resolver.resolve_real_ip(host).await
        }
        .map_err(io::Error::other)?;
        let ip = resolved
            .choose_ip(self.preference.preferred().unwrap_or(IpFamily::V4))
            .ok_or_else(|| io::Error::other("Shadowsocks kcptun relay server did not resolve"))?
            .to_canonical();
        let address = SocketAddr::new(ip, port);
        let profile = &self.profile;
        let mut session = PacketSession::with_settings(
            rand::random(),
            profile.mtu,
            profile.session,
            profile.envelope.clone(),
            profile.fec,
        )?;
        session.enable_receive_fec_adaptation();
        let clocks = UdpStreamOptions {
            update_interval: Duration::from_millis(profile.session.interval_ms().into()),
            send_rate_bytes_per_second: profile.send_rate_bytes_per_second,
            ..UdpStreamOptions::default()
        };
        let carrier = if let Some(socket) = context.dial_datagram_via_proxy(address).await? {
            KcpStream::start_routed(DatagramRelay { socket, address }, session, clocks)?
        } else {
            let mut options = context.dialer.default_options().clone();
            options.interface_name = self.interface.clone().or(options.interface_name);
            options.routing_mark = self.mark.or(options.routing_mark);
            let socket =
                context
                    .dialer
                    .bind_udp_for(wildcard_addr(address), address, Some(&options))?;
            configure_socket(&socket, address, profile.sock_buf, profile.dscp);
            socket.connect(address).await?;
            KcpStream::start(socket, session, clocks)?
        };
        let options = profile.mux.session()?;
        let mux = if profile.no_comp {
            ClientSession::start_with_options(carrier, options)
        } else {
            ClientSession::start_with_options(SnappyIo::new(carrier), options)
        };
        Ok((mux, ip))
    }
}

impl Profile {
    fn new(mut config: Config, raw_key: Option<&[u8]>) -> Result<Self, String> {
        config.fill_defaults();
        let session = SessionSettings::configured(&config);
        let unavailable = |setting: &str| format!("Shadowsocks kcptun {setting} is unavailable");
        let crypt = match config.crypt.as_str() {
            "aes" | "aes-128" | "aes-192" | "aes-128-gcm" | "salsa20" | "twofish" | "3des"
            | "cast5" | "blowfish" | "xtea" | "tea" | "xor" | "none" | "null" => {
                config.crypt.as_str()
            }
            _ => "aes",
        };
        let passphrase = raw_key
            .filter(|key| !key.is_empty())
            .unwrap_or(config.key.as_bytes());
        let envelope =
            PacketEnvelope::from_crypt(crypt, passphrase).ok_or_else(|| unavailable("cipher"))?;
        let fec = configured_fec_shards(config.data_shard, config.parity_shard);
        let mtu = effective_udp_mtu(crypt, config.mtu, fec.is_some())
            .ok_or_else(|| unavailable("cipher"))?;
        Ok(Self {
            envelope,
            fec,
            mtu,
            session,
            send_rate_bytes_per_second: config.rate_limit as u32,
            sock_buf: config.sock_buf as c_int,
            dscp: config.dscp as c_int,
            no_comp: config.no_comp,
            mux: KcptunOptions {
                version: config.smux_ver,
                keep_alive_seconds: config.keep_alive,
                max_frame_size: config.frame_size,
                receive_buffer: config.smux_buf,
                stream_buffer: config.stream_buf,
            },
            connections: NonZeroU16::new(config.conn.max(0) as u16),
            expiry: Expiry::configured(config.auto_expire, config.scavenge_ttl),
        })
    }
}

fn decode_options(options: &StructureDecoder<'_>) -> Result<(Config, Option<Vec<u8>>), String> {
    let number = |key| {
        options
            .get_i64_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let flag = |key| {
        options
            .get_bool_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let (key, binary) = match options.get("key") {
        Some(DynValue::ByteString(key)) => (String::new(), Some(key.clone())),
        _ => (text("key")?, None),
    };
    Ok((
        Config {
            key,
            crypt: text("crypt")?,
            mode: text("mode")?,
            conn: number("conn")?,
            auto_expire: number("autoexpire")?,
            scavenge_ttl: number("scavengettl")?,
            mtu: number("mtu")?,
            rate_limit: number("ratelimit")?,
            snd_wnd: number("sndwnd")?,
            rcv_wnd: number("rcvwnd")?,
            data_shard: number("datashard")?,
            parity_shard: number("parityshard")?,
            dscp: number("dscp")?,
            no_comp: flag("nocomp")?,
            ack_no_delay: flag("acknodelay")?,
            no_delay: number("nodelay")?,
            interval: number("interval")?,
            resend: number("resend")?,
            no_congestion: number("nc")?,
            sock_buf: number("sockbuf")?,
            smux_ver: number("smuxver")?,
            smux_buf: number("smuxbuf")?,
            frame_size: number("framesize")?,
            stream_buf: number("streambuf")?,
            keep_alive: number("keepalive")?,
        },
        binary,
    ))
}

impl RoutedDatagrams for DatagramRelay {
    fn send<'a>(&'a self, packet: &'a [u8]) -> PacketFuture<'a> {
        self.socket.send_to(packet, self.address)
    }

    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> PacketFuture<'a> {
        Box::pin(DatagramRelay::recv(self, buffer))
    }
}

fn configure_socket(socket: &UdpSocket, peer: SocketAddr, buffer: c_int, dscp: c_int) {
    let socket = SockRef::from(socket);
    // socket2 casts the argument back to c_int for SO_RCVBUF and SO_SNDBUF.
    let buffer = buffer as usize;
    let _ = socket.set_recv_buffer_size(buffer);
    let _ = socket.set_send_buffer_size(buffer);
    if peer.is_ipv4() {
        let _ = socket.set_tos_v4(dscp.wrapping_shl(2) as u32);
    }
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos"
    ))]
    if peer.is_ipv6() {
        let _ = socket.set_tclass_v6(dscp as u32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_wraps_each_signed_duration_before_adding_the_grace_period() {
        const WRAP: i64 = 1 << 55;
        assert!(Expiry::configured(0, 1).is_none());
        assert!(Expiry::configured(-1, 1).is_none());
        let expiry = Expiry::configured(WRAP + 6, WRAP - 3).unwrap();
        assert!(expiry.reusable(Duration::from_secs(6)));
        assert!(!expiry.reusable(Duration::from_secs(6) + Duration::from_nanos(1)));
        assert_eq!(expiry.retire_after_ns, 3_000_000_000);
        let immediate = Expiry::configured(WRAP - 1, 8).unwrap();
        assert!(!immediate.reusable(Duration::ZERO));
        assert_eq!(immediate.retire_after_ns, 7_000_000_000);
        let distant = Expiry::configured(1 << 33, 1 << 33).unwrap();
        assert!(distant.reusable(Duration::from_secs(1 << 32)));
        assert_eq!(distant.retire_after_ns, (1_i128 << 34) * 1_000_000_000);
    }

    #[test]
    fn a_zero_rotation_modulus_does_not_reject_configuration_or_divide_by_zero() {
        for (count, expected) in [
            (-1, None),
            (65536, None),
            (65537, Some(1)),
            (65538, Some(2)),
        ] {
            let profile = Profile::new(
                Config {
                    conn: count,
                    crypt: "null".into(),
                    ..Config::default()
                },
                None,
            )
            .unwrap();
            assert_eq!(profile.connections.map(NonZeroU16::get), expected);
        }
    }
}
