//! UUID text and credential mapping shared by the proxy protocols.

use sha1::{Digest, Sha1};
use uuid::Uuid;

/// Parses the six text forms accepted by mihomo's gofrs UUID parser.
#[must_use]
pub fn parse_uuid(value: &[u8]) -> Option<Uuid> {
    let body = match value.len() {
        32 | 36 => value,
        34 | 38 => value.strip_prefix(b"{")?.strip_suffix(b"}")?,
        41 | 45 => value.strip_prefix(b"urn:uuid:")?,
        _ => return None,
    };
    Uuid::try_parse_ascii(body).ok()
}

/// Maps a credential to its UUID as mihomo does with UUIDMap.
#[must_use]
pub fn map_uuid(value: &str) -> Uuid {
    map_uuid_bytes(value.as_bytes())
}

/// Maps URL credentials after percent decoding, including non-UTF-8 input.
#[must_use]
pub fn map_uuid_bytes(value: &[u8]) -> Uuid {
    parse_uuid(value).unwrap_or_else(|| {
        let mut digest = Sha1::new();
        digest.update(Uuid::nil().as_bytes());
        digest.update(value);
        let hash = digest.finalize();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&hash[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid::from_bytes(bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_six_pinned_uuid_text_forms() {
        let expected = uuid::uuid!("4a07b40a-4d43-4136-a19a-e45d2271641a");
        for text in [
            "4A07B40A4D434136A19AE45D2271641A",
            "4a07b40a-4d43-4136-a19a-e45d2271641a",
            "{4A07B40A4D434136A19AE45D2271641A}",
            "{4a07b40a-4d43-4136-a19a-e45d2271641a}",
            "urn:uuid:4a07b40a4d434136a19ae45d2271641a",
            "urn:uuid:4a07b40a-4d43-4136-a19a-e45d2271641a",
        ] {
            assert_eq!(parse_uuid(text.as_bytes()), Some(expected), "{text}");
        }
    }

    #[test]
    fn maps_the_original_bytes_for_non_uuid_credentials() {
        for (text, expected) in [
            (
                "URN:UUID:4a07b40a-4d43-4136-a19a-e45d2271641a".as_bytes(),
                uuid::uuid!("e17c242d-b4c1-5f5e-9618-1149f3093e15"),
            ),
            (
                "proxy-中文".as_bytes(),
                uuid::uuid!("b0b8bd75-5b26-569e-be18-2dcf859ed73c"),
            ),
            (
                b"\xff\0",
                uuid::uuid!("232bb3ba-0a87-54c6-a426-b7ec561b5fe2"),
            ),
        ] {
            assert_eq!(parse_uuid(text), None);
            assert_eq!(map_uuid_bytes(text), expected);
        }
    }
}
