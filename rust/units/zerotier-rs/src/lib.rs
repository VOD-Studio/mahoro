// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Native Rust ZeroTier leaf protocol. Network I/O belongs to the embedding adapter.

mod address;
pub mod fragment;
mod gmac_siv;
mod identity;
pub mod packet;

pub use address::{
    address_bytes, controller, is_ad_hoc, is_reserved, parse_address, parse_network_id,
};
pub use identity::Identity;

pub type Result<T> = std::result::Result<T, String>;

pub mod credential;
pub mod dictionary;
pub mod wire;
pub mod world;
