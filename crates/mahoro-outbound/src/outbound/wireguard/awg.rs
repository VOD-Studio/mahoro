//! AmneziaWG peer sessions over the WireGuard adapter's existing UDP transport.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun_awg::noise::amnezia::{AmneziaConfig, AwgTimers};
use boringtun_awg::noise::handshake::ObfuscationRanges;
use boringtun_awg::noise::{Tunn, TunnResult};
use gotatun::x25519::StaticSecret;
use ipnet::IpNet;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tun::ip_stack::IpInput;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{self, MissedTickBehavior};

use super::socket::{Binding, Transport};
use super::{PeerConfig, flag, number, string};

const MAX_DATAGRAM: usize = 65_507;

pub(super) struct Config {
    framing: AmneziaConfig,
    headers: ObfuscationRanges,
}

impl Config {
    pub(super) fn parse(config: &StructureDecoder<'_>, mtu: u16) -> Result<Option<Self>, String> {
        let config = match config.get("amnezia-wg-option") {
            Some(DynValue::Map(options)) => StructureDecoder::new_weak(options),
            None | Some(DynValue::Null) => return Ok(None),
            _ => return Err("invalid AmneziaWG configuration".to_owned()),
        };
        for name in ["i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3"] {
            if !string(&config, name)?.is_empty() {
                return Err(format!(
                    "AmneziaWG {name} packet templates are not available in this build"
                ));
            }
        }
        if number(&config, "itime")? != 0 {
            return Err("AmneziaWG itime requires packet template support".to_owned());
        }
        let version = number(&config, "version")?;
        let [h1, h2, h3, h4] = ["h1", "h2", "h3", "h4"].map(|key| range(&config, key));
        let [
            (h1_lo, h1_hi),
            (h2_lo, h2_hi),
            (h3_lo, h3_hi),
            (h4_lo, h4_hi),
        ] = [h1?, h2?, h3?, h4?];
        let headers =
            ObfuscationRanges::new(h1_lo, h1_hi, h2_lo, h2_hi, h3_lo, h3_hi, h4_lo, h4_hi)?;
        let mut framing = AmneziaConfig::new(
            size(&config, "s1")?,
            size(&config, "s2")?,
            size(&config, "s3")?,
            size(&config, "s4")?,
        );
        let count = size(&config, "jc")?;
        let minimum = size(&config, "jmin")?;
        let maximum = size(&config, "jmax")?;
        if count != 0
            && (count > 128
                || minimum > maximum
                || maximum > 1280
                || (minimum == 0 && maximum != 0))
        {
            return Err("invalid AmneziaWG junk packet count or size".to_owned());
        }
        framing = framing.with_pre_handshake_junk(count, minimum, maximum, 0);

        let timer = AwgTimers {
            rekey_after_time: range(&config, "rekey-after-time")?,
            rekey_timeout: range(&config, "rekey-timeout")?,
            reject_after_time: range(&config, "reject-after-time")?,
            keepalive_timeout: range(&config, "keepalive-timeout")?,
            max_handshake_attempts: range(&config, "max-handshake-attempts")?,
        };
        let key = string(&config, "header-protection-key")?;
        let padding = range(&config, "content-padding-addition")?;
        let trailers = flag(&config, "random-trailers")?;
        let disable_cookies = flag(&config, "disable-cookies")?;
        if version != 3
            && (!key.is_empty()
                || padding != (0, 0)
                || trailers
                || disable_cookies
                || timer.rekey_after_time != (0, 0)
                || timer.rekey_timeout != (0, 0)
                || timer.reject_after_time != (0, 0)
                || timer.keepalive_timeout != (0, 0)
                || timer.max_handshake_attempts != (0, 0))
        {
            return Err("AmneziaWG version 3 is required by the configured options".to_owned());
        }
        if !key.is_empty() {
            let key = STANDARD
                .decode(key)
                .map_err(|error| format!("decode header protection key: {error}"))?
                .try_into()
                .map_err(|_| "invalid AmneziaWG header protection key length".to_owned())?;
            framing = framing.with_header_protection(key);
        }
        framing = framing
            .with_content_padding_addition(padding.0, padding.1, mtu)
            .with_tunable_timers(timer)
            .with_random_trailers(trailers)
            .with_disable_cookies(disable_cookies);
        framing.validate()?;
        Ok(Some(Self { framing, headers }))
    }

    pub(super) async fn start(
        &self,
        private_key: &StaticSecret,
        peers: &[PeerConfig],
        keepalive: Option<u16>,
        transport: Transport,
        input: IpInput,
        output: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<JoinSet<()>> {
        let mut sessions = Vec::with_capacity(peers.len());
        for (index, config) in peers.iter().enumerate() {
            let tunnel = Tunn::new_with_obfuscation(
                boringtun_awg::x25519::StaticSecret::from(private_key.to_bytes()),
                boringtun_awg::x25519::PublicKey::from(config.public_key.to_bytes()),
                config.preshared_key,
                keepalive,
                index as u32 + 1,
                None,
                self.headers,
                self.framing.clone(),
            )
            .map_err(io::Error::other)?;
            sessions.push(Session {
                tunnel,
                allowed: config.allowed.clone(),
                roaming: None,
            });
        }
        let [mut ipv4, mut ipv6] = transport.open(0).await?;
        let mut worker = Worker {
            sessions,
            transport,
            input,
            output,
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut tick = time::interval(Duration::from_millis(100));
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut buffer = vec![0; MAX_DATAGRAM];
            loop {
                let received = tokio::select! {
                    received = ipv4.receive() => received,
                    received = ipv6.receive() => received,
                    packet = worker.output.recv() => {
                        let Some(packet) = packet else { return };
                        worker.send_ip(&packet, &mut buffer).await;
                        continue;
                    }
                    _ = tick.tick() => {
                        worker.tick(&mut buffer).await;
                        continue;
                    }
                };
                match received {
                    Ok((packet, source)) => worker.receive(&packet, source, &mut buffer).await,
                    Err(error) => {
                        tracing::debug!(%error, "AmneziaWG UDP receive failed");
                        loop {
                            match worker.transport.rebind().await {
                                Ok(()) => break,
                                Err(error) => {
                                    tracing::debug!(%error, "AmneziaWG UDP rebind failed");
                                    time::sleep(Duration::from_millis(100)).await;
                                }
                            }
                        }
                    }
                }
            }
        });
        Ok(tasks)
    }
}

fn size(config: &StructureDecoder<'_>, name: &str) -> Result<u16, String> {
    u16::try_from(number(config, name)?).map_err(|_| format!("invalid AmneziaWG {name}"))
}

fn range(config: &StructureDecoder<'_>, name: &str) -> Result<(u32, u32), String> {
    let value = string(config, name)?;
    if value.is_empty() {
        return Ok((0, 0));
    }
    let (lower, upper) = value.split_once('-').unwrap_or((&value, &value));
    match (lower.parse::<u32>(), upper.parse::<u32>()) {
        (Ok(lower), Ok(upper)) if lower <= upper => Ok((lower, upper)),
        _ => Err(format!("invalid AmneziaWG {name} range {value:?}")),
    }
}

struct Session {
    tunnel: Tunn,
    allowed: Vec<IpNet>,
    roaming: Option<(SocketAddr, SocketAddr)>,
}

impl Session {
    fn endpoint(&self, configured: SocketAddr) -> SocketAddr {
        match self.roaming {
            Some((old, current)) if configured == old => current,
            _ => configured,
        }
    }
}

struct Worker {
    sessions: Vec<Session>,
    transport: Transport,
    input: IpInput,
    output: mpsc::Receiver<Vec<u8>>,
}

impl Worker {
    fn peer_for(&self, address: IpAddr) -> Option<usize> {
        self.sessions
            .iter()
            .enumerate()
            .filter_map(|(index, session)| {
                let prefix = session
                    .allowed
                    .iter()
                    .filter(|network| network.contains(&address))
                    .map(IpNet::prefix_len)
                    .max()?;
                Some((index, prefix))
            })
            .max_by_key(|&(_, prefix)| prefix)
            .map(|(index, _)| index)
    }

    async fn tick(&mut self, buffer: &mut [u8]) {
        let Ok(binding) = self.transport.current() else {
            return;
        };
        for (index, session) in self.sessions.iter_mut().enumerate() {
            let endpoint = session.endpoint(binding.endpoint(index));
            if let TunnResult::WriteToNetwork(packet) = session.tunnel.update_timers(buffer) {
                send(&binding, packet, endpoint).await;
            }
        }
    }

    async fn send_ip(&mut self, packet: &[u8], buffer: &mut [u8]) {
        let Some(index) = Tunn::dst_address(packet).and_then(|address| self.peer_for(address))
        else {
            return;
        };
        let Ok(binding) = self.transport.current() else {
            return;
        };
        let session = &mut self.sessions[index];
        let endpoint = session.endpoint(binding.endpoint(index));
        if let TunnResult::WriteToNetwork(packet) = session.tunnel.encapsulate(packet, buffer) {
            send(&binding, packet, endpoint).await;
        }
    }

    async fn receive(&mut self, packet: &[u8], source: SocketAddr, buffer: &mut [u8]) {
        let Ok(binding) = self.transport.current() else {
            return;
        };
        let matching_endpoint = self
            .sessions
            .iter()
            .enumerate()
            .any(|(index, session)| session.endpoint(binding.endpoint(index)) == source);
        for (index, session) in self.sessions.iter_mut().enumerate() {
            let configured = binding.endpoint(index);
            if matching_endpoint && session.endpoint(configured) != source {
                continue;
            }
            let (result, received) =
                session
                    .tunnel
                    .decapsulate_from_with_metadata(Some(source), packet, buffer);
            if matches!(result, TunnResult::Err(_)) {
                continue;
            }
            if received.is_some_and(|kind| kind.moves_endpoint()) {
                session.roaming = (source != configured).then_some((configured, source));
            }
            match result {
                TunnResult::WriteToNetwork(packet) if received.is_some() || matching_endpoint => {
                    send(&binding, packet, source).await;
                    while let TunnResult::WriteToNetwork(packet) =
                        session.tunnel.decapsulate(None, &[], buffer)
                    {
                        send(&binding, packet, source).await;
                    }
                }
                TunnResult::WriteToTunnelV4(packet, address) => {
                    self.write_ip(index, packet, address.into()).await;
                }
                TunnResult::WriteToTunnelV6(packet, address) => {
                    self.write_ip(index, packet, address.into()).await;
                }
                TunnResult::Done if received.is_none() => continue,
                _ => {}
            }
            return;
        }
    }

    async fn write_ip(&self, peer: usize, packet: &[u8], source: IpAddr) {
        if self.peer_for(source) == Some(peer) {
            let _ = self.input.send(packet.to_vec()).await;
        }
    }
}

async fn send(binding: &Binding, packet: &[u8], destination: SocketAddr) {
    if let Err(error) = binding.send(packet, destination).await {
        tracing::debug!(%destination, %error, "AmneziaWG UDP send failed");
    }
}
