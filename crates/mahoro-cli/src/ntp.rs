//! NTP polling and the optional system-clock update configured by `ntp:`.

use std::io;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use mahoro_api::RunningConfig;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::ntp;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

const PACKET_SIZE: usize = 48;
const NTP_EPOCH: i64 = 2_208_988_800;
const NANOS_PER_SECOND: i64 = 1_000_000_000;

pub(crate) struct Service<'a> {
    current: &'a RunningConfig,
    log: &'a (dyn Fn(LogLevel, String) + Sync),
    period: Duration,
    write_to_system: bool,
}

impl<'a> Service<'a> {
    pub(crate) fn new(
        current: &'a RunningConfig,
        log: &'a (dyn Fn(LogLevel, String) + Sync),
    ) -> Option<Self> {
        let config = &current.raw.ntp;
        let period = config.interval.wrapping_mul(60 * NANOS_PER_SECOND);
        (config.enable && config.interval > 0 && period > 0).then(|| Self {
            current,
            log,
            period: Duration::from_nanos(period as u64),
            write_to_system: config.write_to_system,
        })
    }

    pub(crate) async fn run(mut self) {
        self.log(
            LogLevel::Info,
            format!(
                "NTP service start, sync system time is {}",
                self.write_to_system
            ),
        );
        let mut ticks = interval(self.period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if let Err(error) = self.update().await {
                self.log(LogLevel::Warning, format!("Sync time failed: {error}"));
            }
        }
    }

    async fn update(&mut self) -> io::Result<()> {
        let mut result = exchange(self.current).await;
        for _ in 1..3 {
            if result.is_ok() {
                break;
            }
            result = exchange(self.current).await;
        }
        self.apply(result?);
        Ok(())
    }

    fn apply(&mut self, reply: Reply) {
        if reply.offset != 0 {
            let direction = if reply.offset > 0 {
                "ahead of"
            } else {
                "behind"
            };
            let duration = format_duration(reply.offset.unsigned_abs());
            self.log(
                LogLevel::Info,
                format!("System clock is {direction} NTP time by {duration}"),
            );
        }
        ntp::set_offset(reply.offset);
        if self.write_to_system {
            match set_system_time(reply.transmitted) {
                Ok(()) => self.log(
                    LogLevel::Info,
                    format!(
                        "Sync system time success: {}",
                        mahoro_common::local_time::system_time_log(reply.transmitted)
                    ),
                ),
                Err(error) => {
                    self.log(LogLevel::Error, format!("Write time to system: {error}"));
                    self.write_to_system = false;
                }
            }
        }
    }

    fn log(&self, level: LogLevel, message: impl Into<String>) {
        (self.log)(level, message.into());
    }
}

impl Drop for Service<'_> {
    fn drop(&mut self) {
        ntp::set_offset(0);
        self.log(LogLevel::Info, "NTP service stop");
    }
}

struct Reply {
    transmitted: DateTime<Utc>,
    offset: i64,
}

async fn exchange(current: &RunningConfig) -> io::Result<Reply> {
    let config = &current.raw.ntp;
    let host = config.server.as_str();
    let ip = host.parse().ok();
    let metadata = Metadata {
        network: Network::Udp,
        inbound_type: InboundType::Inner,
        dst_ip: ip,
        dst_port: config.port as u16,
        host: if ip.is_none() {
            host.to_owned()
        } else {
            String::new()
        },
        ..Default::default()
    };
    let (socket, target) = current
        .tunnel
        .dial_service_udp(&config.dialer_proxy, metadata)
        .await?;
    timeout(Duration::from_secs(5), async {
        let mut request = [0; PACKET_SIZE];
        request[0] = 0xe3; // Unsynchronized, NTPv4, client mode
        let mut token = [0; 8];
        let random = getrandom::fill(&mut token).is_ok();
        let start = Instant::now();
        let sent = Utc::now();
        if !random {
            token = encode_time(sent).to_be_bytes();
        }
        request[40..].copy_from_slice(&token);
        socket.send_to(&request, target).await?;

        let mut packet = [0; PACKET_SIZE];
        let mut filled = 0;
        while filled < packet.len() {
            let (count, peer) = socket.recv_from(&mut packet[filled..]).await?;
            if peer == target {
                filled += count;
            }
        }
        let elapsed = TimeDelta::from_std(start.elapsed()).map_err(io::Error::other)?;
        let received = sent + elapsed;
        parse_reply(&packet, sent, received)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"))?
}

fn encode_time(time: DateTime<Utc>) -> u64 {
    let seconds = (time.timestamp() + NTP_EPOCH) as u64;
    let nanos = u64::from(time.timestamp_subsec_nanos());
    let fraction = ((nanos << 32) + 500_000_000) / NANOS_PER_SECOND as u64;
    (seconds << 32) | fraction
}

fn decode_time(wire: u64) -> i64 {
    let seconds = (wire >> 32) as i64;
    let fraction = (wire as u32) as u64 * NANOS_PER_SECOND as u64;
    seconds * NANOS_PER_SECOND + ((fraction + (1 << 31)) >> 32) as i64
}

fn parse_reply(
    packet: &[u8; PACKET_SIZE],
    sent: DateTime<Utc>,
    received: DateTime<Utc>,
) -> io::Result<Reply> {
    let server_receive = decode_time(u64::from_be_bytes(
        packet[32..40].try_into().map_err(io::Error::other)?,
    ));
    let server_transmit = decode_time(u64::from_be_bytes(
        packet[40..48].try_into().map_err(io::Error::other)?,
    ));
    let client_send = decode_time(encode_time(sent));
    let client_receive = decode_time(encode_time(received));
    // The two local timestamps are measured independently of the random request token.
    let offset = ((server_receive - client_send) + (server_transmit - client_receive)) / 2;
    let nanos = (server_transmit % NANOS_PER_SECOND) as u32;
    let transmitted =
        DateTime::from_timestamp(server_transmit / NANOS_PER_SECOND - NTP_EPOCH, nanos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid NTP timestamp"))?;
    Ok(Reply {
        transmitted,
        offset,
    })
}

fn format_duration(nanos: u64) -> String {
    let seconds = nanos / 1_000_000_000;
    if seconds < 60 {
        return format!("{:?}", Duration::from_nanos(nanos));
    }
    let hours = seconds / 3600;
    let minutes = seconds / 60 % 60;
    let remaining = Duration::from_nanos(nanos % 60_000_000_000);
    // The seconds component always uses seconds when the duration spans a minute.
    let fraction = format!("{:09}", remaining.subsec_nanos());
    let fraction = fraction.trim_end_matches('0');
    let seconds = remaining.as_secs();
    let seconds = if fraction.is_empty() {
        format!("{seconds}s")
    } else {
        format!("{seconds}.{fraction}s")
    };
    if hours != 0 {
        format!("{hours}h{minutes}m{seconds}")
    } else {
        format!("{minutes}m{seconds}")
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[expect(unsafe_code, reason = "settimeofday is the platform system-clock API")]
fn set_system_time(time: DateTime<Utc>) -> io::Result<()> {
    let micros = time.timestamp_subsec_nanos().div_ceil(1_000);
    let value = libc::timeval {
        tv_sec: (time.timestamp() + i64::from(micros / 1_000_000)) as libc::time_t,
        tv_usec: (micros % 1_000_000) as libc::suseconds_t,
    };
    // SAFETY: value is initialized and the obsolete timezone parameter is null.
    let result = unsafe { libc::settimeofday(&value, std::ptr::null()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "SetSystemTime is the Windows system-clock API")]
fn set_system_time(time: DateTime<Utc>) -> io::Result<()> {
    use chrono::{Datelike, Timelike};
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::SetSystemTime;

    let value = SYSTEMTIME {
        wYear: time.year() as u16,
        wMonth: time.month() as u16,
        wDayOfWeek: 0,
        wDay: time.day() as u16,
        wHour: time.hour() as u16,
        wMinute: time.minute() as u16,
        wSecond: time.second() as u16,
        wMilliseconds: time.timestamp_subsec_millis() as u16,
    };
    // SAFETY: value is an initialized UTC system time valid for the duration of the call.
    let result = unsafe { SetSystemTime(&value) };
    if result != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn set_system_time(_: DateTime<Utc>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid argument",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_offset_accounts_for_both_directions_and_server_processing() {
        let sent = DateTime::from_timestamp(1_800_000_000, 987_654_321).unwrap();
        let received = sent + TimeDelta::milliseconds(225);
        for offset in [-12_345_678_901, 12_345_678_901] {
            let server_receive =
                sent + TimeDelta::milliseconds(100) + TimeDelta::nanoseconds(offset);
            let server_transmit = server_receive + TimeDelta::milliseconds(25);
            let mut packet = [0; PACKET_SIZE];
            packet[32..40].copy_from_slice(&encode_time(server_receive).to_be_bytes());
            packet[40..48].copy_from_slice(&encode_time(server_transmit).to_be_bytes());
            let reply = parse_reply(&packet, sent, received).unwrap();
            assert_eq!(reply.offset, offset);
            assert_eq!(reply.transmitted, server_transmit);
        }
    }
}
