// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The public TCP relay carries physical packets inside length-prefixed records.

mod policy;
mod record;
mod session;
pub use session::{IDLE_TIMEOUT, MAX_QUEUED_BYTES, Session};

pub use policy::{
    CONNECT_AFTER, Decision, FALLBACK_AFTER, Policy, direct_evidence, eligible,
    is_global_physical_address,
};
pub use record::{Record, encode_packet, hello_record, read_record, write_record};

pub const DEFAULT_RELAY: &str = "204.80.128.1:443";
const FRAGMENT_HEADER_SIZE: usize = 16;
