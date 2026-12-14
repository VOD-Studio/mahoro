//! AmneziaWG handshake packet templates and ordered emission of the preamble.

use mahoro_common::atomic::AtomicU64;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use blake2::digest::Mac;
use blake2::digest::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest};
use boringtun_awg::noise::handshake::ObfuscationRanges;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use mahoro_common::structure::StructureDecoder;
use rand::RngExt as _;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep};

use super::super::socket::Transport;
use super::{MAX_DATAGRAM, number, send, string};

const INITIATION_LEN: usize = 148;
const LEGACY_REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const LEGACY_REKEY_JITTER_MS: u64 = 334;

pub(super) struct Config {
    special: Vec<Template>,
    controlled: Vec<Template>,
    interval: Duration,
    junk_count: u32,
    junk_min: usize,
    junk_max: usize,
    prefix: usize,
    trailers: bool,
    header_key: Option<[u8; 32]>,
    headers: ObfuscationRanges,
}

impl Config {
    pub(super) fn parse(
        config: &StructureDecoder<'_>,
        v3: bool,
        prefix: u16,
        trailers: bool,
        header_key: Option<[u8; 32]>,
        headers: ObfuscationRanges,
    ) -> Result<Option<Arc<Self>>, String> {
        let special = templates(config, &["i1", "i2", "i3", "i4", "i5"], v3)?;
        let controlled = templates(config, &["j1", "j2", "j3"], false)?;
        let interval = number(config, "itime")?;
        if v3 && (interval != 0 || !controlled.is_empty()) {
            return Err("AmneziaWG version 3 does not accept j1–j3 or itime".to_owned());
        }
        let count = u32::try_from(number(config, "jc")?)
            .map_err(|_| "invalid AmneziaWG junk packet count".to_owned())?;
        let minimum = junk_size(config, "jmin")?;
        let maximum = junk_size(config, "jmax")?;
        if maximum < minimum {
            return Err("AmneziaWG jmax must be greater than or equal to jmin".to_owned());
        }
        let interval = Duration::from_nanos(interval.wrapping_mul(1_000_000_000).max(0) as u64);
        Ok(
            (count != 0 || !special.is_empty() || !controlled.is_empty()).then(|| {
                Arc::new(Self {
                    special,
                    controlled,
                    interval,
                    junk_count: count,
                    junk_min: minimum,
                    junk_max: maximum,
                    prefix: usize::from(prefix),
                    trailers,
                    header_key,
                    headers,
                })
            }),
        )
    }

    fn is_initiation(&self, wire: &[u8], mac_key: &[u8; 32]) -> bool {
        let end = self.prefix + INITIATION_LEN;
        if !self.trailers && wire.len() != end {
            return false;
        }
        let Some(message) = wire.get(self.prefix..end) else {
            return false;
        };
        let Some((tag, untyped)) = message.split_first_chunk::<4>() else {
            return false;
        };
        let mut tag = *tag;
        let mut mask = if let Some(key) = &self.header_key {
            let Ok(mut cipher) = ChaCha20::new_from_slices(key, &wire[..12]) else {
                return false;
            };
            cipher.apply_keystream(&mut tag);
            Some(cipher)
        } else {
            None
        };
        if !self.headers.matches_h1(u32::from_le_bytes(tag)) {
            return false;
        }
        let mut decoded = [0; INITIATION_LEN];
        let message = if let Some(mask) = &mut mask {
            decoded[..4].copy_from_slice(&tag);
            decoded[4..].copy_from_slice(untyped);
            mask.apply_keystream(&mut decoded[4..]);
            &decoded[..]
        } else {
            message
        };
        // Authenticate the frame shape as well as checking its type. With S1
        // and S4 at different offsets, a transport packet can have these same
        // leading bytes at S1 even though its real type is at S4.
        let (body, macs) = message.split_at(INITIATION_LEN - 32);
        let Ok(mac) = <Blake2sMac<U16> as Mac>::new_from_slice(mac_key) else {
            return false;
        };
        mac.chain_update(body).verify_slice(&macs[..16]).is_ok()
    }

    pub(super) fn has_wait(&self) -> bool {
        self.special
            .iter()
            .chain(&self.controlled)
            .any(|template| !template.delay.is_zero())
    }
}

pub(super) fn mac_key(public_key: &[u8; 32]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(b"mac1----")
        .chain_update(public_key)
        .finalize()
        .into()
}

fn junk_size(config: &StructureDecoder<'_>, name: &str) -> Result<usize, String> {
    usize::try_from(number(config, name)?)
        .ok()
        .filter(|length| *length <= MAX_DATAGRAM)
        .ok_or_else(|| format!("invalid AmneziaWG {name} packet length"))
}

pub(super) struct Sender {
    config: Arc<Config>,
    next_special: Option<Instant>,
    counter: Arc<AtomicU64>,
    persistent_keepalive: Option<Duration>,
    pub(super) tasks: JoinSet<Completion>,
}

pub(super) struct Completion {
    pub(super) peer: usize,
    pub(super) retry: Option<Retry>,
}

pub(super) struct Retry {
    pub(super) deadline: Instant,
    pub(super) data_eligible_at: Instant,
}

impl Sender {
    pub(super) fn new(config: Arc<Config>, keepalive: Option<u16>) -> Self {
        Self {
            config,
            next_special: None,
            counter: Arc::new(AtomicU64::new(0)),
            persistent_keepalive: keepalive.map(|seconds| Duration::from_secs(u64::from(seconds))),
            tasks: JoinSet::new(),
        }
    }

    pub(super) fn record(&self) {
        self.counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn is_initiation(&self, wire: &[u8], mac_key: &[u8; 32]) -> bool {
        self.config.is_initiation(wire, mac_key)
    }

    pub(super) fn schedule(
        &mut self,
        transport: Transport,
        index: usize,
        configured: SocketAddr,
        endpoint: SocketAddr,
        initiation: Vec<u8>,
    ) -> AbortHandle {
        let config = self.config.clone();
        let counter = self.counter.clone();
        let persistent_keepalive = self.persistent_keepalive;
        let now = Instant::now();
        let special = !config.special.is_empty() && self.next_special.is_none_or(|next| now > next);
        if special {
            let delay: Duration = config.special.iter().map(|template| template.delay).sum();
            self.next_special = now.checked_add(delay + config.interval);
        }
        self.tasks.spawn(async move {
            let mut completion = Completion {
                peer: index,
                retry: None,
            };
            let templates = if special {
                &config.special
            } else {
                &config.controlled
            };
            let mut packets = Vec::with_capacity(templates.len());
            // Wait tags run while building the entire template group. The
            // reference sends the finished packets consecutively afterwards.
            for template in templates {
                packets.push(template.render(&counter).await);
                counter.fetch_sub(1, Ordering::Relaxed);
            }
            if !templates.is_empty() {
                counter.fetch_add(u64::from(config.junk_count), Ordering::Relaxed);
            }
            let Ok(binding) = transport.current() else {
                return completion;
            };
            let updated = binding.endpoint(index);
            let destination = if updated == configured {
                endpoint
            } else {
                updated
            };
            for packet in packets {
                if !send(&binding, &packet, destination).await {
                    return completion;
                }
            }
            let mut junk = Vec::with_capacity(config.junk_max);
            for _ in 0..config.junk_count {
                let len = if config.junk_min == config.junk_max {
                    config.junk_min
                } else {
                    rand::random_range(config.junk_min..config.junk_max)
                };
                junk.resize(len, 0);
                rand::rng().fill(junk.as_mut_slice());
                if !send(&binding, &junk, destination).await {
                    return completion;
                }
            }
            if send(&binding, &initiation, destination).await {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            if templates.iter().any(|template| !template.delay.is_zero()) {
                let sent = Instant::now();
                // For a delay longer than the backend's jitter window its
                // deadline is always earlier, so draw the jitter at egress.
                // Short waits keep the backend's draw with a wire-time floor.
                let jitter =
                    if sent.duration_since(now) >= Duration::from_millis(LEGACY_REKEY_JITTER_MS) {
                        Duration::from_millis(rand::random_range(0..LEGACY_REKEY_JITTER_MS))
                    } else {
                        Duration::ZERO
                    };
                let data_eligible_at = now + LEGACY_REKEY_TIMEOUT;
                let mut deadline = sent + LEGACY_REKEY_TIMEOUT + jitter;
                // Persistent keepalive is armed when the initiation is sent.
                // It can trigger a handshake itself once the five-second
                // minimum since formatting the last initiation has passed.
                if let Some(interval) = persistent_keepalive {
                    let keepalive = sent + interval;
                    if keepalive >= data_eligible_at {
                        deadline = deadline.min(keepalive);
                    }
                }
                completion.retry = Some(Retry {
                    deadline,
                    data_eligible_at,
                });
            }
            completion
        })
    }
}

fn templates(
    config: &StructureDecoder<'_>,
    names: &[&str],
    v3: bool,
) -> Result<Vec<Template>, String> {
    let mut templates = Vec::with_capacity(names.len());
    for (index, &name) in names.iter().enumerate() {
        let spec = string(config, name)?;
        if spec.is_empty() {
            continue;
        }
        if !v3 && index != templates.len() {
            return Err(format!(
                "invalid AmneziaWG {name}: junk packet index should be consecutive"
            ));
        }
        let template = Template::parse(&spec, v3)
            .map_err(|error| format!("invalid AmneziaWG {name}: {error}"))?;
        if let Some(template) = template {
            templates.push(template);
        }
    }
    Ok(templates)
}

enum Part {
    Bytes(Vec<u8>),
    Random(usize, &'static [u8]),
    Timestamp,
    Counter,
    Wait(Duration),
    Zeros(usize),
}

struct Template {
    parts: Vec<Part>,
    length: usize,
    delay: Duration,
    v3: bool,
}

impl Template {
    fn parse(spec: &str, v3: bool) -> Result<Option<Self>, String> {
        let mut parts = Vec::new();
        let mut length = 0;
        let mut delay = Duration::ZERO;
        let mut remaining = spec;
        let mut counter_seen = false;
        let mut timestamp_seen = false;
        while let Some((_, tag)) = remaining.split_once('<') {
            let (tag, tail) = tag.split_once('>').ok_or("missing enclosing >")?;
            if !v3
                && tail
                    .split('<')
                    .next()
                    .is_some_and(|text| text.contains('>'))
            {
                return Err("ill formed legacy tag".to_owned());
            }
            remaining = tail;
            let mut fields = tag.trim().splitn(2, char::is_whitespace);
            let kind = fields
                .next()
                .filter(|kind| !kind.is_empty())
                .ok_or("empty tag")?;
            let argument = fields.next().unwrap_or("").trim();
            let argument = if v3 {
                argument.split_whitespace().next().unwrap_or("")
            } else {
                argument
            };
            let (part, size) = match kind {
                "b" => {
                    let bytes = parse_bytes(argument, v3)?;
                    let size = bytes.len();
                    (Part::Bytes(bytes), size)
                }
                "t" if v3 || (argument.is_empty() && !timestamp_seen) => {
                    timestamp_seen = true;
                    (Part::Timestamp, if v3 { 4 } else { 8 })
                }
                "c" if !v3 && argument.is_empty() && !counter_seen => {
                    counter_seen = true;
                    (Part::Counter, 8)
                }
                "r" | "rc" | "rd" => {
                    let size = limit(argument, if v3 { MAX_DATAGRAM } else { 1000 })?;
                    let alphabet: &[u8] = match kind {
                        "rc" if v3 => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                        "rc" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                        "rd" => b"0123456789",
                        _ => b"",
                    };
                    (Part::Random(size, alphabet), size)
                }
                "wt" if !v3 => {
                    let millis = argument
                        .parse::<i64>()
                        .map_err(|_| "invalid wait duration")?;
                    if millis > 5000 {
                        return Err("wait duration exceeds 5000 ms".to_owned());
                    }
                    let wait = Duration::from_millis(millis.max(0) as u64);
                    delay += wait;
                    (Part::Wait(wait), 0)
                }
                "dz" if v3 => {
                    let size = limit(argument, MAX_DATAGRAM)?;
                    (Part::Zeros(size), size)
                }
                "d" | "ds" if v3 => (Part::Zeros(0), 0),
                _ => return Err(format!("invalid or repeated tag <{kind}>")),
            };
            length += size;
            if length > MAX_DATAGRAM {
                return Err("template exceeds the maximum UDP datagram length".to_owned());
            }
            parts.push(part);
        }
        if parts.is_empty() && !v3 {
            return Err("empty legacy template".to_owned());
        }
        Ok((!parts.is_empty()).then_some(Self {
            parts,
            length,
            delay,
            v3,
        }))
    }

    async fn render(&self, counter: &AtomicU64) -> Vec<u8> {
        let mut packet = Vec::with_capacity(self.length);
        for part in &self.parts {
            match part {
                Part::Bytes(bytes) => packet.extend_from_slice(bytes),
                Part::Random(len, alphabet) => {
                    let offset = packet.len();
                    packet.resize(offset + len, 0);
                    rand::rng().fill(&mut packet[offset..]);
                    if !alphabet.is_empty() {
                        for byte in &mut packet[offset..] {
                            *byte = alphabet[usize::from(*byte) % alphabet.len()];
                        }
                    }
                }
                Part::Timestamp => {
                    let seconds = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |time| time.as_secs());
                    if self.v3 {
                        packet.extend_from_slice(&(seconds as u32).to_be_bytes());
                    } else {
                        packet.extend_from_slice(&seconds.to_be_bytes());
                    }
                }
                Part::Counter => {
                    packet.extend_from_slice(&counter.load(Ordering::Relaxed).to_be_bytes())
                }
                Part::Wait(duration) => sleep(*duration).await,
                Part::Zeros(len) => packet.resize(packet.len() + len, 0),
            }
        }
        packet
    }
}

fn limit(value: &str, maximum: usize) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|length| *length <= maximum)
        .ok_or_else(|| format!("invalid template field length {value:?}"))
}

fn parse_bytes(value: &str, v3: bool) -> Result<Vec<u8>, String> {
    let hex = if v3 {
        let data = value.strip_prefix("0x").unwrap_or(value);
        if data.is_empty() || !data.len().is_multiple_of(2) {
            return Err("expected an even number of hex digits".to_owned());
        }
        data
    } else {
        value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .ok_or("expected a 0x-prefixed byte string")?
    };
    if hex.len().is_multiple_of(2) {
        hex::decode(hex).map_err(|error| error.to_string())
    } else {
        hex::decode(format!("0{hex}")).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_errors_respect_the_protocol_version() {
        for input in [
            "<c><c>",
            "<t val>",
            "<r -1>",
            "<r 1001>",
            "<wt 5001>",
            "<wr>",
            "<b zz>",
            "<",
        ] {
            assert!(Template::parse(input, false).is_err(), "{input}");
        }
        for input in ["<b 0xf>", "<c>", "<wt 30>", "<dz 65508>", "<r 65507><b ff>"] {
            assert!(Template::parse(input, true).is_err(), "{input}");
        }
        assert!(
            Template::parse("text outside any tag", true)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn templates_render_legacy_counters_and_v3_payload_lengths() {
        let counter = AtomicU64::new(u64::MAX);
        let legacy = Template::parse("<b 0Xabc><c><r 0><wt 5>", false)
            .unwrap()
            .unwrap();
        let started = Instant::now();
        assert_eq!(
            legacy.render(&counter).await,
            [0x0a, 0xbc, 255, 255, 255, 255, 255, 255, 255, 255]
        );
        assert!(started.elapsed() >= Duration::from_millis(5));
        let v3 = Template::parse("prefix <b 0102><d><ds><dz 3>ignored", true)
            .unwrap()
            .unwrap();
        assert_eq!(v3.render(&counter).await, [1, 2, 0, 0, 0]);
    }
}
