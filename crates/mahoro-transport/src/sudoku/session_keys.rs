//! Initial and post-handshake Sudoku record keys.

use std::io;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// The two traffic directions use distinct keys at each stage of the handshake.
pub struct DirectionalKeys {
    pub client_to_server: [u8; 32],
    pub server_to_client: [u8; 32],
}

impl DirectionalKeys {
    /// Derives the initial record keys from the shared seed.
    pub fn initial(seed: &str) -> Self {
        let seed_hash = Sha256::digest(seed.as_bytes());
        let hkdf = Hkdf::<Sha256>::from_prk(&seed_hash).expect("SHA-256 PRK length");
        expand_keys(hkdf, b"sudoku-psk-c2s", b"sudoku-psk-s2c")
    }

    /// Derives new record keys from the shared seed, ephemeral X25519 exchange and KIP nonce.
    pub fn for_session(
        seed: &str,
        ephemeral: &StaticSecret,
        peer: &PublicKey,
        nonce: &[u8; 16],
    ) -> io::Result<Self> {
        let shared = ephemeral.diffie_hellman(peer);
        if !shared.was_contributory() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "X25519 peer has low order",
            ));
        }
        let mut ikm = [0; 48];
        ikm[..32].copy_from_slice(shared.as_bytes());
        ikm[32..].copy_from_slice(nonce);
        let seed_hash = Sha256::digest(seed.as_bytes());
        let hkdf = Hkdf::<Sha256>::new(Some(&seed_hash), &ikm);
        Ok(expand_keys(
            hkdf,
            b"sudoku-session-c2s",
            b"sudoku-session-s2c",
        ))
    }
}

fn expand_keys(hkdf: Hkdf<Sha256>, client_label: &[u8], server_label: &[u8]) -> DirectionalKeys {
    let mut client_to_server = [0; 32];
    let mut server_to_client = [0; 32];
    hkdf.expand(client_label, &mut client_to_server)
        .expect("32-byte HKDF output");
    hkdf.expand(server_label, &mut server_to_client)
        .expect("32-byte HKDF output");
    DirectionalKeys {
        client_to_server,
        server_to_client,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_and_session_keys_match_pinned_mihomo_vectors() {
        // Recorded from session_keys.go at 0455d0d28c4526937380505153e65a843d8612e8.
        let client = StaticSecret::from([0x35; 32]);
        let server = StaticSecret::from([0x81; 32]);
        let server_public = PublicKey::from(&server);
        let client_public = PublicKey::from(&client);
        let nonce = std::array::from_fn(|index| index as u8);
        let scalar = format!("02{}", "00".repeat(31));
        let recovered = mahoro_crypto::sudoku::canonical_key_seed(&scalar);
        for (seed, initial_c2s, initial_s2c, session_c2s, session_s2c) in [
            (
                "",
                "f9305736ff1179c26275192221d5356f94a556312cf88e5a5431412d2cddfccb",
                "261601d52bede7a94b7cc36e4c03b2eb10da1aa862d5452fdb827a9a0f5a8154",
                "9bdb282af7d4de14da6bcc80c79c96b7b0d58c44731a0cc87c09c6376f3a72b2",
                "3cb395f4b8ef935d8c69f86d7f6b348ca784a3ad8fcc4a30a37bcdcc54735da7",
            ),
            (
                "密钥/sudoku",
                "8a4e9d7591d36c20944ec9077b0395d40f6d1e1afa88113c88cec79b1bfcc4cd",
                "4abaeb16c010b5dd3f0e7a6aa80bb482777f8912d4ef88efcfc0bf9b204f3bd0",
                "7ba04b07531941aaf491384394c4e08bb7a2dccff51d110328555b0ff976a04a",
                "d169916c9104906619882b5ec46871506bf077f21f0649c28f5a681cd496b7b3",
            ),
            (
                &recovered,
                "bc6b59393679226f2c217bfbaf3fb3c32f43a8b5a33532a450bb069f6d617871",
                "e3f90557b35bacaf0f2dff568dd965fc4eafe8ddc18ab554d2c16b4f17dd0a9a",
                "18a900dac83e1090d7ffe1d0e043a108dfdeea5c032e0a041b655e6fac461833",
                "909b142032ceaafff76261b2d3c16c26eb13184389ec06f816db6b75e9bc503d",
            ),
        ] {
            let initial = DirectionalKeys::initial(seed);
            assert_eq!(hex::encode(initial.client_to_server), initial_c2s);
            assert_eq!(hex::encode(initial.server_to_client), initial_s2c);
            for session in [
                DirectionalKeys::for_session(seed, &client, &server_public, &nonce).unwrap(),
                DirectionalKeys::for_session(seed, &server, &client_public, &nonce).unwrap(),
            ] {
                assert_eq!(hex::encode(session.client_to_server), session_c2s);
                assert_eq!(hex::encode(session.server_to_client), session_s2c);
            }
        }
    }

    #[test]
    fn rejects_a_non_contributory_peer() {
        let private = StaticSecret::from([0x35; 32]);
        let peer = PublicKey::from([0; 32]);
        assert!(matches!(
            DirectionalKeys::for_session("shared seed", &private, &peer, &[0; 16]),
            Err(error) if error.kind() == io::ErrorKind::InvalidData,
        ));
    }
}
