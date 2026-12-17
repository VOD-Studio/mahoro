use std::io;

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

use super::{PRE_MASTER_SIZE, RandomPair};
use crate::SessionId;

const SLOT_SIZE: usize = 64;
const DIRECTION_SIZE: usize = SLOT_SIZE * 2;

pub struct DirectionKeys {
    pub cipher: Zeroizing<Vec<u8>>,
    pub hmac: Zeroizing<[u8; SLOT_SIZE]>,
}

pub struct SessionKeys {
    pub send: DirectionKeys,
    pub receive: DirectionKeys,
}

/// Derives the initial data-channel key block from the TLS-protected key-method exchange.
pub fn derive_client_keys(
    pre_master: &[u8; PRE_MASTER_SIZE],
    client: &RandomPair,
    server: &RandomPair,
    client_session: SessionId,
    server_session: SessionId,
    cipher_length: usize,
) -> io::Result<SessionKeys> {
    if !matches!(cipher_length, 16 | 24 | 32) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported OpenVPN data cipher key length",
        ));
    }
    let mut master = Zeroizing::new([0; PRE_MASTER_SIZE]);
    let mut key_block = Zeroizing::new([0; DIRECTION_SIZE * 2]);
    let master_seed = [
        b"OpenVPN master secret".as_slice(),
        &client.first,
        &server.first,
    ]
    .concat();
    let expansion_seed = [
        b"OpenVPN key expansion".as_slice(),
        &client.second,
        &server.second,
        &client_session,
        &server_session,
    ]
    .concat();
    prf(pre_master, &master_seed, master.as_mut_slice());
    prf(&master, &expansion_seed, key_block.as_mut_slice());

    let (send, receive) = key_block.split_at(DIRECTION_SIZE);
    Ok(SessionKeys {
        send: direction(send, cipher_length),
        receive: direction(receive, cipher_length),
    })
}

fn direction(block: &[u8], cipher_length: usize) -> DirectionKeys {
    let mut hmac = Zeroizing::new([0; SLOT_SIZE]);
    hmac.copy_from_slice(&block[SLOT_SIZE..]);
    DirectionKeys {
        cipher: Zeroizing::new(block[..cipher_length].to_vec()),
        hmac,
    }
}

fn prf(secret: &[u8; PRE_MASTER_SIZE], seed: &[u8], output: &mut [u8]) {
    let (left, right) = secret.split_at(PRE_MASTER_SIZE / 2);
    let mut sha = Zeroizing::new(vec![0; output.len()]);
    p_hash::<Hmac<Md5>>(left, seed, output);
    p_hash::<Hmac<Sha1>>(right, seed, &mut sha);
    for (byte, other) in output.iter_mut().zip(sha.iter()) {
        *byte ^= other;
    }
}

fn p_hash<M: KeyInit + Mac + Clone>(secret: &[u8], seed: &[u8], output: &mut [u8]) {
    let base = <M as KeyInit>::new_from_slice(secret).expect("HMAC accepts any key length");
    let mut initial = base.clone();
    initial.update(seed);
    let mut a = initial.finalize().into_bytes();
    for chunk in output.chunks_mut(a.len()) {
        let mut block = base.clone();
        block.update(a.as_slice());
        block.update(seed);
        let mut block = block.finalize().into_bytes();
        chunk.copy_from_slice(&block[..chunk.len()]);
        block.as_mut_slice().zeroize();
        let mut advance = base.clone();
        advance.update(a.as_slice());
        a.as_mut_slice().zeroize();
        a = advance.finalize().into_bytes();
    }
    a.as_mut_slice().zeroize();
}
