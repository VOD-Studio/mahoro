// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! IP-to-Ethernet translation for a single ZeroTier network.

mod address;

pub use address::{
    Mac, address_from_rfc4193, address_from_six_plane, rfc4193_address, six_plane_address,
};
