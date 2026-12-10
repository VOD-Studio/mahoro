//! Inner TLS ClientHello / ServerHello inspector for VLESS Vision (`xtls-rprx-vision`).
//!
//! Ported from `reference/mihomo/transport/vless/vision/filter.go`.

pub(super) const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
pub(super) const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
pub(super) const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
pub(super) const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];

const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

const INITIAL_PACKETS_TO_FILTER: i32 = 8;

/// Shared read/write TLS inspection state for a single Vision connection.
#[derive(Debug, Clone)]
pub(super) struct TlsFilter {
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: u16,
}

impl Default for TlsFilter {
    fn default() -> Self {
        Self {
            packets_to_filter: INITIAL_PACKETS_TO_FILTER,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: 0,
        }
    }
}

impl TlsFilter {
    #[must_use]
    pub(super) const fn is_tls(&self) -> bool {
        self.is_tls
    }

    #[must_use]
    pub(super) const fn is_tls12_or_above(&self) -> bool {
        self.is_tls12_or_above
    }

    #[must_use]
    pub(super) const fn enable_xtls(&self) -> bool {
        self.enable_xtls
    }

    #[must_use]
    pub(super) const fn packets_to_filter(&self) -> i32 {
        self.packets_to_filter
    }

    /// Inspects up to the first 8 read/write payload buffers to detect an inner
    /// TLS 1.3 handshake with a Vision-compatible cipher suite.
    pub(super) fn filter_tls(&mut self, buffer: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        let len_p = buffer.len();
        self.packets_to_filter -= 1;

        let mut found_index: Option<usize> = None;
        if let Some(index) = find_subslice(buffer, &TLS_SERVER_HANDSHAKE_START) {
            found_index = Some(index);
            if len_p > index + 5 && buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
                self.is_tls = true;
                if buffer[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO {
                    let record_len = u16::from_be_bytes([buffer[index + 3], buffer[index + 4]]);
                    self.remaining_server_hello = record_len.wrapping_add(5);
                    self.is_tls12_or_above = true;
                    if len_p - index >= 79 && self.remaining_server_hello >= 79 {
                        let session_id_len = usize::from(buffer[index + 43]);
                        let cipher_offset = index + 43 + session_id_len + 1;
                        if cipher_offset + 2 <= len_p {
                            self.cipher = u16::from_be_bytes([
                                buffer[cipher_offset],
                                buffer[cipher_offset + 1],
                            ]);
                        }
                    }
                }
            }
        } else if let Some(index) = find_subslice(buffer, &TLS_CLIENT_HANDSHAKE_START) {
            found_index = Some(index);
            if len_p > index + 5 && buffer[index + 5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let start = found_index.unwrap_or(0);
            let remaining = usize::from(self.remaining_server_hello);
            let end = if start + remaining > len_p {
                let consumed = (len_p - start) as u16;
                self.remaining_server_hello = self.remaining_server_hello.saturating_sub(consumed);
                len_p
            } else {
                self.remaining_server_hello = 0;
                start + remaining
            };
            if start <= end
                && find_subslice(&buffer[start..end], &TLS13_SUPPORTED_VERSIONS).is_some()
            {
                // TLS_AES_128_CCM_8_SHA256 (0x1305) is excluded, matching Xray/mihomo.
                if matches!(self.cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello == 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub(super) fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}
