//! TLS certificate validation uses the daemon's shared NTP-adjusted clock.

use std::time::UNIX_EPOCH;

use rustls::pki_types::UnixTime;

#[derive(Debug)]
pub struct NtpTime;

fn current_time() -> Option<UnixTime> {
    mahoro_common::ntp::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(UnixTime::since_unix_epoch)
}

impl rustls::time_provider::TimeProvider for NtpTime {
    fn current_time(&self) -> Option<UnixTime> {
        current_time()
    }
}

impl rustls_shaped::time_provider::TimeProvider for NtpTime {
    fn current_time(&self) -> Option<UnixTime> {
        current_time()
    }
}

impl rustls_jls::time_provider::TimeProvider for NtpTime {
    fn current_time(&self) -> Option<UnixTime> {
        current_time()
    }
}
