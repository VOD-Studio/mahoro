//! TLSMirror key derivation, wire records, and TLS carrier streams.

mod codec;
mod config;
pub mod enrollment;
mod mirror;
mod record;
mod traffic;

pub use codec::{Direction, HandshakeKeys, OpenedRecord, Receiver, RecordOptions, Sender};
pub use config::{CarrierOptions, EnrollmentOptions};
pub use mirror::{
    MirrorConfig, MirrorStream, RECOMMENDED_EXPLICIT_NONCE_SUITES, accept, accept_with_enrollment,
    dial, dial_with_traffic,
};
pub use record::{
    ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, HandshakePrefix, MAX_RECORD_PAYLOAD,
    Record, RecordReader, client_random, has_zero_explicit_nonce, peek_first_handshake,
    server_hello,
};
pub use traffic::TrafficGenerator;

use std::io;

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, PAD};

const PRIMARY_KEY: GeneralPurpose =
    GeneralPurpose::new(&STANDARD, PAD.with_decode_allow_trailing_bits(true));

#[must_use]
pub fn generate_primary_key() -> String {
    PRIMARY_KEY.encode(rand::random::<[u8; 32]>())
}

pub fn decode_primary_key(value: &str) -> io::Result<[u8; 32]> {
    if value.is_empty() {
        return Err(invalid("missing tlsmirror primary key"));
    }
    let filtered;
    let value = if value.contains(['\r', '\n']) {
        filtered = value.replace(['\r', '\n'], "");
        &filtered
    } else {
        value
    };
    PRIMARY_KEY
        .decode(value)
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| {
            invalid("tlsmirror primary key must be standard base64 and decode to 32 bytes")
        })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod stream_tests;
#[cfg(test)]
mod tests;
