//! AmneziaWG peer sessions over the WireGuard adapter's existing UDP transport.

mod preamble;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun_awg::noise::amnezia::{AmneziaConfig, AwgTimers};
use boringtun_awg::noise::handshake::ObfuscationRanges;
use boringtun_awg::noise::{AuthenticatedPacketKind, Tunn, TunnResult};
use gotatun::x25519::StaticSecret;
use ipnet::IpNet;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tun::ip_stack::IpInput;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, Id, JoinError, JoinSet};
use tokio::time::{self, Instant, MissedTickBehavior};

use super::socket::{Binding, Transport};
use super::{PeerConfig, flag, number, string};

const MAX_DATAGRAM: usize = 65_507;
const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 90 / 5;

pub(super) struct Config {
    framing: AmneziaConfig,
    headers: ObfuscationRanges,
    preamble: Option<Arc<preamble::Config>>,
}

impl Config {
    pub(super) fn parse(config: &StructureDecoder<'_>, mtu: u16) -> Result<Option<Self>, String> {
        let config = match config.get("amnezia-wg-option") {
            Some(DynValue::Map(options)) => StructureDecoder::new_weak(options),
            None | Some(DynValue::Null) => return Ok(None),
            _ => return Err("invalid AmneziaWG configuration".to_owned()),
        };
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
        let s1 = size(&config, "s1")?;
        let mut framing = AmneziaConfig::new(
            s1,
            size(&config, "s2")?,
            size(&config, "s3")?,
            size(&config, "s4")?,
        );

        let mut timer = AwgTimers {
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
        let header_key = if key.is_empty() {
            None
        } else {
            let key = STANDARD
                .decode(key)
                .map_err(|error| format!("decode header protection key: {error}"))?
                .try_into()
                .map_err(|_| "invalid AmneziaWG header protection key length".to_owned())?;
            framing = framing.with_header_protection(key);
            (key != [0; 32]).then_some(key)
        };
        framing = framing
            .with_content_padding_addition(padding.0, padding.1, mtu)
            .with_random_trailers(trailers)
            .with_disable_cookies(disable_cookies);
        // Validate the wire layout separately. Mihomo admits a zero lower
        // bound on a timer range and the tunnel supports such draws.
        framing.validate()?;
        let preamble =
            preamble::Config::parse(&config, version == 3, s1, trailers, header_key, headers)?;
        if timer.max_handshake_attempts == (0, 0) {
            // Both Go devices use the same default attempt count. Drawing
            // this explicitly also avoids an independent 90-second cutoff
            // during template waits and data-triggered retries.
            timer.max_handshake_attempts = (
                DEFAULT_MAX_HANDSHAKE_ATTEMPTS,
                DEFAULT_MAX_HANDSHAKE_ATTEMPTS,
            );
        }
        framing = framing.with_tunable_timers(timer);
        Ok(Some(Self {
            framing,
            headers,
            preamble,
        }))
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
                config.preshared_key.as_ref().map(|key| *key.as_bytes()),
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
                initiation_mac_key: self
                    .preamble
                    .as_ref()
                    .map(|_| preamble::mac_key(config.public_key.as_bytes())),
                pending_initiation: None,
                retry: None,
            });
        }
        let [mut ipv4, mut ipv6] = transport.open(0).await?;
        let mut worker = Worker {
            sessions,
            transport,
            input,
            output,
            preamble: self
                .preamble
                .clone()
                .map(|config| preamble::Sender::new(config, keepalive)),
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
                    completion = async {
                        if let Some(preamble) = &mut worker.preamble {
                            preamble.tasks.join_next_with_id().await
                        } else {
                            None
                        }
                    }, if worker.preamble.as_ref().is_some_and(|preamble| !preamble.tasks.is_empty()) => {
                        if let Some(completion) = completion
                            && let Some(index) = worker.complete_initiation(completion)
                        {
                            worker.handshake_for_queued_data(index, &mut buffer).await;
                        }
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
    initiation_mac_key: Option<[u8; 32]>,
    pending_initiation: Option<PendingInitiation>,
    retry: Option<Instant>,
}

struct PendingInitiation {
    task: AbortHandle,
    queued_data: bool,
    rekey: bool,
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
    preamble: Option<preamble::Sender>,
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
        let now = Instant::now();
        for index in 0..self.sessions.len() {
            let session = &mut self.sessions[index];
            if session
                .retry
                .map_or(session.pending_initiation.is_some(), |deadline| {
                    now < deadline
                })
            {
                session.tunnel.expire_sessions();
                continue;
            }
            session.retry = None;
            if let TunnResult::WriteToNetwork(packet) = session.tunnel.update_timers(buffer) {
                let endpoint = session.endpoint(binding.endpoint(index));
                self.send_wire(&binding, index, endpoint, packet).await;
            }
        }
    }

    fn complete_initiation(
        &mut self,
        result: Result<(Id, preamble::Completion), JoinError>,
    ) -> Option<usize> {
        match result {
            Ok((id, completion)) => {
                if let Some(preamble) = &mut self.preamble {
                    preamble.complete(&completion);
                }
                let session = &mut self.sessions[completion.peer];
                if let Some(pending) = session.pending_initiation.as_ref() {
                    // Even an earlier, superseded initiation arms the wire
                    // retry clock while its successor is still being built.
                    session.retry = completion.retry;
                    if pending.task.id() != id {
                        return None;
                    }
                    let queued_data = pending.queued_data;
                    session.pending_initiation = None;
                    return queued_data.then_some(completion.peer);
                }
            }
            Err(error) => {
                if let Some(session) = self.sessions.iter_mut().find(|session| {
                    session
                        .pending_initiation
                        .as_ref()
                        .is_some_and(|pending| pending.task.id() == error.id())
                }) {
                    session.pending_initiation = None;
                }
                tracing::debug!(%error, "AmneziaWG initiation task stopped");
            }
        }
        None
    }

    async fn handshake_for_queued_data(&mut self, index: usize, buffer: &mut [u8]) {
        let Ok(binding) = self.transport.current() else {
            return;
        };
        let session = &mut self.sessions[index];
        if let TunnResult::WriteToNetwork(packet) = session.tunnel.handshake_for_queued_data(buffer)
        {
            session.retry = None;
            let endpoint = session.endpoint(binding.endpoint(index));
            self.send_wire(&binding, index, endpoint, packet).await;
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
        if session.pending_initiation.is_some() || session.retry.is_some() {
            session.tunnel.expire_sessions();
        }
        match session.tunnel.encapsulate(packet, buffer) {
            TunnResult::WriteToNetwork(packet) => {
                self.send_wire(&binding, index, endpoint, packet).await;
            }
            TunnResult::Done => {
                // A template started by the TUN reader blocks its next send.
                // A rekey on an existing session runs independently, so the
                // first packet after key expiry observes the throttle now.
                if let Some(pending) = &mut session.pending_initiation
                    && !pending.rekey
                {
                    pending.queued_data = true;
                } else {
                    self.handshake_for_queued_data(index, buffer).await;
                }
            }
            _ => {}
        }
    }

    async fn send_wire(
        &mut self,
        binding: &Binding,
        index: usize,
        endpoint: SocketAddr,
        packet: &[u8],
    ) {
        let session = &mut self.sessions[index];
        if let Some(preamble) = &mut self.preamble
            && let Some(key) = &session.initiation_mac_key
            && preamble.is_initiation(packet, key)
        {
            let task = preamble.schedule(
                self.transport.clone(),
                index,
                binding.endpoint(index),
                endpoint,
                packet.to_vec(),
            );
            // Superseded templates still finish on the wire. Only the newest
            // initiation can authenticate a response and drain queued data.
            session.tunnel.retain_latest_initiation();
            session.pending_initiation = Some(PendingInitiation {
                task,
                queued_data: false,
                rekey: session.tunnel.time_since_last_handshake().is_some(),
            });
            return;
        }
        if send(binding, packet, endpoint).await
            && let Some(preamble) = &self.preamble
        {
            preamble.record();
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
        for index in 0..self.sessions.len() {
            let session = &mut self.sessions[index];
            let configured = binding.endpoint(index);
            if matching_endpoint && session.endpoint(configured) != source {
                continue;
            }
            if session.pending_initiation.is_some() || session.retry.is_some() {
                session.tunnel.expire_sessions();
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
            if matches!(received, Some(AuthenticatedPacketKind::HandshakeResponse)) {
                session.pending_initiation = None;
                session.retry = None;
            }
            match result {
                TunnResult::WriteToNetwork(packet) if received.is_some() || matching_endpoint => {
                    if received.is_some() {
                        self.send_wire(&binding, index, source, packet).await;
                    } else {
                        // Cookie replies are sent directly and do not advance
                        // the device's template packet counter.
                        send(&binding, packet, source).await;
                    }
                    while let TunnResult::WriteToNetwork(packet) =
                        self.sessions[index].tunnel.decapsulate(None, &[], buffer)
                    {
                        self.send_wire(&binding, index, source, packet).await;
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

async fn send(binding: &Binding, packet: &[u8], destination: SocketAddr) -> bool {
    if let Err(error) = binding.send(packet, destination).await {
        tracing::debug!(%destination, %error, "AmneziaWG UDP send failed");
        return false;
    }
    true
}
