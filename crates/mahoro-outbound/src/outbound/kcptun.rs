//! Shadowsocks carriers using native Kcptun packets, Snappy compression, and SMUX.

use std::collections::HashMap;
use std::ffi::c_int;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use kcptun_rs::Config;
use kcptun_rs::carrier::{PacketSession, effective_send_window, effective_udp_mtu};
use kcptun_rs::fec::MAX_SEND_SHARDS;
use kcptun_rs::packet::PacketEnvelope;
use kcptun_rs::udp::{KcpStream, PacketFuture, RoutedDatagrams, UdpStreamOptions};
use kcptun_snappy_rs::SnappyIo;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_net::datagram_queue::wildcard_addr;
use mahoro_transport::smux::{
    ClientSession, KeepAlive, ReceiveBufferLimit, SessionOptions, Version,
};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::DatagramRelay;
use crate::adapter::{BoxedStream, DialContext, DirectIpPreference, PooledDialContext};

const DEFAULT_MUX_TIMEOUT: u64 = 30;
const SCAVENGE_PERIOD: u64 = 5;

pub(super) struct Client {
    profile: Profile,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
    pool: Mutex<Pool>,
    lifetime: CancellationToken,
}

struct Profile {
    envelope: PacketEnvelope,
    fec: Option<(usize, usize)>,
    mtu: u16,
    send_window: u16,
    receive_window: u16,
    no_delay: bool,
    fast_resend: u32,
    congestion_control: bool,
    ack_no_delay: bool,
    interval_ms: u32,
    send_rate_bytes_per_second: u32,
    sock_buf: c_int,
    dscp: c_int,
    no_comp: bool,
    mux: SessionOptions,
    connections: NonZeroU16,
    auto_expire: Option<Duration>,
    scavenge_ttl: i64,
}

#[derive(Default)]
struct Pool {
    context: Option<PooledDialContext>,
    next: u16,
    sessions: HashMap<u16, PooledSession>,
    started: Option<Instant>,
}

struct PooledSession {
    mux: Arc<ClientSession>,
    peer: IpAddr,
    expiry: Option<Instant>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KcptunClient").finish_non_exhaustive()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.lifetime.cancel();
    }
}

impl Client {
    pub(super) fn parse(
        value: Option<&DynValue>,
        proxy: &StructureDecoder<'_>,
        server: &str,
        port: u16,
    ) -> Result<Self, String> {
        let address = if server.contains(':') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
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
            lifetime: CancellationToken::new(),
        })
    }

    pub(super) async fn open(
        &self,
        host: &str,
        port: u16,
        context: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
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
            let started = *pool.started.get_or_insert(now);
            let index = pool.next % self.profile.connections;
            if !pool.sessions.get(&index).is_some_and(|session| {
                session.mux.accepts_new_streams()
                    && session.expiry.is_none_or(|expiry| now <= expiry)
            }) {
                let (mux, peer) = self.connect(host, port, context).await?;
                let expiry = self
                    .profile
                    .auto_expire
                    .map(|duration| Instant::now() + duration);
                if let Some(expiry) = expiry {
                    self.scavenge(&mux, started, expiry);
                }
                pool.sessions
                    .insert(index, PooledSession { mux, peer, expiry });
            }
            pool.next = pool.next.wrapping_add(1);
            let entry = &pool.sessions[&index];
            (entry.mux.clone(), entry.peer)
        };
        Ok((Box::new(session.open_stream().await?), Some(peer)))
    }

    fn scavenge(&self, mux: &Arc<ClientSession>, started: Instant, expiry: Instant) {
        let elapsed = expiry.saturating_duration_since(started);
        let ttl = Duration::from_secs(self.profile.scavenge_ttl.unsigned_abs());
        let retire = if self.profile.scavenge_ttl < 0 {
            elapsed.saturating_sub(ttl)
        } else {
            elapsed + ttl
        };
        let elapsed = retire.as_secs();
        let sweep =
            started + Duration::from_secs((elapsed / SCAVENGE_PERIOD + 1) * SCAVENGE_PERIOD);
        let session = Arc::downgrade(mux);
        let stop = self.lifetime.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => (),
                () = sleep_until(sweep) => {
                    if let Some(session) = session.upgrade() {
                        session.close();
                    }
                }
            }
        });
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
        let mut session = PacketSession::new(
            rand::random(),
            profile.mtu,
            profile.send_window,
            profile.receive_window,
            profile.envelope.clone(),
            profile.fec,
        )?;
        session.enable_receive_fec_adaptation();
        session.tune_retransmission(profile.no_delay, profile.interval_ms, profile.fast_resend);
        session.set_ack_no_delay(profile.ack_no_delay);
        session.set_congestion_control(profile.congestion_control);
        let clocks = UdpStreamOptions {
            update_interval: Duration::from_millis(profile.interval_ms.into()),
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
        let mux = if profile.no_comp {
            ClientSession::start_with_options(carrier, profile.mux)
        } else {
            ClientSession::start_with_options(SnappyIo::new(carrier), profile.mux)
        };
        Ok((mux, ip))
    }
}

impl Profile {
    fn new(mut config: Config, raw_key: Option<&[u8]>) -> Result<Self, String> {
        config.fill_defaults();
        let unavailable = |setting: &str| format!("Shadowsocks kcptun {setting} is unavailable");
        let version = match config.smux_ver {
            1 => Version::V1,
            2 => Version::V2,
            _ => return Err(unavailable("SMUX version")),
        };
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
        let fec = if config.data_shard > 0 && config.parity_shard > 0 {
            if config.data_shard.saturating_add(config.parity_shard) > MAX_SEND_SHARDS as i64 {
                return Err(unavailable("FEC shard count"));
            }
            Some((config.data_shard as usize, config.parity_shard as usize))
        } else {
            None
        };
        let mtu = effective_udp_mtu(crypt, config.mtu, fec.is_some())
            .ok_or_else(|| unavailable("cipher"))?;
        // kcp-go leaves the initial interval in place for negative values.
        let interval_ms = if config.interval < 0 {
            100
        } else {
            config.interval.clamp(10, 5000) as u32
        };
        let receive_window = u16::try_from(if config.rcv_wnd <= 0 {
            32
        } else {
            config.rcv_wnd
        })
        .map_err(|_| unavailable("receive window"))?;
        let send_window =
            effective_send_window(config.snd_wnd).ok_or_else(|| unavailable("send window"))?;
        let keep_alive = u64::try_from(config.keep_alive).map_err(|_| unavailable("keepalive"))?;
        let idle = if keep_alive >= DEFAULT_MUX_TIMEOUT {
            keep_alive
                .checked_mul(3)
                .ok_or_else(|| unavailable("keepalive"))?
        } else {
            DEFAULT_MUX_TIMEOUT
        };
        let keep_alive = KeepAlive::new(Duration::from_secs(keep_alive), Duration::from_secs(idle))
            .map_err(|_| unavailable("keepalive"))?;
        let max_frame_size = u16::try_from(config.frame_size)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| unavailable("frame size"))?;
        let receive_limit = ReceiveBufferLimit::new(config.smux_buf, config.stream_buf)
            .map_err(|error| format!("Shadowsocks kcptun: {error}"))?;
        let connections = u16::try_from(config.conn)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| unavailable("connection count"))?;
        let seconds = |value: i64, name| {
            u32::try_from(value.max(0))
                .map(|seconds| Duration::from_secs(seconds.into()))
                .map_err(|_| unavailable(name))
        };
        let auto_expire = seconds(config.auto_expire, "autoexpire")?;
        let max_ttl = i64::from(u32::MAX);
        if config.scavenge_ttl > max_ttl
            || (!auto_expire.is_zero() && config.scavenge_ttl < -max_ttl)
        {
            return Err(unavailable("scavengettl"));
        }
        Ok(Self {
            envelope,
            fec,
            mtu,
            send_window,
            receive_window,
            no_delay: config.no_delay > 0,
            fast_resend: config.resend.max(0) as u32,
            congestion_control: config.no_congestion <= 0,
            ack_no_delay: config.ack_no_delay,
            interval_ms,
            send_rate_bytes_per_second: config.rate_limit as u32,
            sock_buf: config.sock_buf as c_int,
            dscp: config.dscp as c_int,
            no_comp: config.no_comp,
            mux: SessionOptions {
                version,
                max_frame_size,
                keep_alive: Some(keep_alive),
                receive_limit: Some(receive_limit),
            },
            connections,
            auto_expire: (!auto_expire.is_zero()).then_some(auto_expire),
            scavenge_ttl: config.scavenge_ttl,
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
