use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes::Aes256;
use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use blake3::hazmat::HasherExt;
use chacha20poly1305::ChaCha20Poly1305;
use ctr::Ctr128BE;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const ERR_INVALID_HEADER: &str = "invalid header";
pub const MAX_NONCE: [u8; 12] = [255; 12];
pub const AEAD_TAG_LEN: usize = 16;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(state: [u32; 16]) -> [u32; 8] {
    [
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    ]
}

fn words_from_le_bytes(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    words
}

fn hash_derive_key_context_bytes(mut input: &[u8]) -> [u8; 32] {
    struct Output {
        input_cv: [u32; 8],
        block_words: [u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            first_8_words(compress(
                &self.input_cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags,
            ))
        }

        fn root_hash(&self) -> [u8; 32] {
            let words = first_8_words(compress(
                &self.input_cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags | ROOT,
            ));
            let mut out = [0u8; 32];
            for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *dst = word.to_le_bytes();
            }
            out
        }
    }

    fn parent_output(left: [u32; 8], right: [u32; 8]) -> Output {
        let mut block_words = [0u32; 16];
        block_words[..8].copy_from_slice(&left);
        block_words[8..].copy_from_slice(&right);
        Output {
            input_cv: IV,
            block_words,
            counter: 0,
            block_len: BLOCK_LEN as u32,
            flags: PARENT | DERIVE_KEY_CONTEXT,
        }
    }

    fn chunk_output(mut chunk: &[u8], counter: u64) -> Output {
        let mut cv = IV;
        let mut blocks_compressed = 0u8;
        while chunk.len() > BLOCK_LEN {
            let (head, tail) = chunk.split_at(BLOCK_LEN);
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(head);
            let flags = DERIVE_KEY_CONTEXT
                | if blocks_compressed == 0 {
                    CHUNK_START
                } else {
                    0
                };
            cv = first_8_words(compress(
                &cv,
                &words_from_le_bytes(&block),
                counter,
                BLOCK_LEN as u32,
                flags,
            ));
            blocks_compressed += 1;
            chunk = tail;
        }
        let mut block = [0u8; BLOCK_LEN];
        block[..chunk.len()].copy_from_slice(chunk);
        let flags = DERIVE_KEY_CONTEXT
            | CHUNK_END
            | if blocks_compressed == 0 {
                CHUNK_START
            } else {
                0
            };
        Output {
            input_cv: cv,
            block_words: words_from_le_bytes(&block),
            counter,
            block_len: chunk.len() as u32,
            flags,
        }
    }

    let mut cv_stack = [[0u32; 8]; 54];
    let mut stack_len = 0usize;
    let mut chunk_counter = 0u64;

    while input.len() > CHUNK_LEN {
        let (chunk, rest) = input.split_at(CHUNK_LEN);
        let mut new_cv = chunk_output(chunk, chunk_counter).chaining_value();
        chunk_counter += 1;
        let mut total_chunks = chunk_counter;
        while total_chunks & 1 == 0 {
            stack_len -= 1;
            new_cv = parent_output(cv_stack[stack_len], new_cv).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack[stack_len] = new_cv;
        stack_len += 1;
        input = rest;
    }

    let mut output = chunk_output(input, chunk_counter);
    while stack_len > 0 {
        stack_len -= 1;
        output = parent_output(cv_stack[stack_len], output.chaining_value());
    }
    output.root_hash()
}

/// BLAKE3 `DeriveKey` supporting arbitrary raw byte contexts (matching Go's `string([]byte)`).
pub(crate) fn blake3_derive_key_raw(ctx: &[u8], key_material: &[u8]) -> [u8; 32] {
    let context_key = hash_derive_key_context_bytes(ctx);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(key_material);
    *hasher.finalize().as_bytes()
}

pub(crate) type Aes256Ctr = Ctr128BE<Aes256>;

pub(crate) fn new_ctr(key: &[u8], iv: &[u8; 16]) -> Aes256Ctr {
    let derived = blake3_derive_key_raw(b"VLESS", key);
    Aes256Ctr::new(&derived.into(), iv.into())
}

/// Detects AES-GCM hardware acceleration matching Go's `HasAESGCMHardwareSupport`.
#[must_use]
pub fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(any(target_arch = "powerpc64", target_arch = "s390x"))]
    {
        true
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "powerpc64",
        target_arch = "s390x"
    )))]
    {
        false
    }
}

enum CipherBackend {
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

pub(crate) struct AeadCipher {
    backend: CipherBackend,
    pub(crate) nonce: [u8; 12],
}

impl AeadCipher {
    pub(crate) fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let derived = blake3_derive_key_raw(ctx, key);
        let backend = if use_aes {
            CipherBackend::Aes256Gcm(Box::new(Aes256Gcm::new(&derived.into())))
        } else {
            CipherBackend::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new(&derived.into())))
        };
        Self {
            backend,
            nonce: [0u8; 12],
        }
    }

    pub(crate) fn seal(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let nonce = match explicit_nonce {
            Some(n) => n,
            None => increase_nonce(&mut self.nonce),
        };
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let res = match &self.backend {
            CipherBackend::Aes256Gcm(c) => c.encrypt(&nonce.into(), payload),
            CipherBackend::ChaCha20Poly1305(c) => c.encrypt(&nonce.into(), payload),
        };
        res.map_err(|_| io::Error::other("VLESS encryption AEAD seal failed"))
    }

    pub(crate) fn open(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let nonce = match explicit_nonce {
            Some(n) => n,
            None => increase_nonce(&mut self.nonce),
        };
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let res = match &self.backend {
            CipherBackend::Aes256Gcm(c) => c.decrypt(&nonce.into(), payload),
            CipherBackend::ChaCha20Poly1305(c) => c.decrypt(&nonce.into(), payload),
        };
        res.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cipher: message authentication failed",
            )
        })
    }
}

pub(crate) fn increase_nonce(nonce: &mut [u8; 12]) -> [u8; 12] {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    *nonce
}

#[must_use]
pub const fn encode_length(len: usize) -> [u8; 2] {
    [(len >> 8) as u8, len as u8]
}

#[must_use]
pub const fn decode_length(bytes: &[u8; 2]) -> usize {
    ((bytes[0] as usize) << 8) | (bytes[1] as usize)
}

pub const fn encode_header(header: &mut [u8; 5], len: usize) {
    header[0] = 23;
    header[1] = 3;
    header[2] = 3;
    header[3] = (len >> 8) as u8;
    header[4] = len as u8;
}

/// Decodes a 5-byte TLS-like application data header.
///
/// Always returns the extracted length (`0` if the 3-byte magic does not match `[23, 3, 3]`)
/// together with `Err` if the length is outside `17..=17000`.
pub fn decode_header(header: &[u8; 5]) -> (usize, Result<(), String>) {
    let mut len = ((header[3] as usize) << 8) | (header[4] as usize);
    if header[0] != 23 || header[1] != 3 || header[2] != 3 {
        len = 0;
    }
    if !(17..=17000).contains(&len) {
        return (
            len,
            Err(format!(
                "{ERR_INVALID_HEADER}: [{} {} {} {} {}]",
                header[0], header[1], header[2], header[3], header[4]
            )),
        );
    }
    (len, Ok(()))
}

const XOR_WRITE_CHUNK: usize = 32 * 1024;

/// Header-only AES-256-CTR obfuscating wrapper (`xorMode == "random"`).
pub(crate) struct XorStream<IO> {
    inner: IO,
    ctr: Aes256Ctr,
    peer_ctr: Option<Aes256Ctr>,
    out_skip: usize,
    out_header: [u8; 5],
    out_header_len: usize,
    in_skip: usize,
    in_header: [u8; 5],
    in_header_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<IO> XorStream<IO> {
    pub(crate) fn new(
        inner: IO,
        ctr: Aes256Ctr,
        peer_ctr: Option<Aes256Ctr>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            inner,
            ctr,
            peer_ctr,
            out_skip,
            out_header: [0u8; 5],
            out_header_len: 0,
            in_skip,
            in_header: [0u8; 5],
            in_header_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    pub(crate) fn set_peer_ctr(&mut self, peer_ctr: Aes256Ctr) {
        self.peer_ctr = Some(peer_ctr);
    }

    fn transform_out_buf(&mut self) {
        let mut slice = self.write_buf.as_mut_slice();
        loop {
            if slice.len() <= self.out_skip {
                self.out_skip -= slice.len();
                break;
            }
            slice = &mut slice[self.out_skip..];
            self.out_skip = 0;
            let need = 5 - self.out_header_len;
            if slice.len() < need {
                self.out_header[self.out_header_len..self.out_header_len + slice.len()]
                    .copy_from_slice(slice);
                self.out_header_len += slice.len();
                self.ctr.apply_keystream(slice);
                break;
            }
            self.out_header[self.out_header_len..5].copy_from_slice(&slice[..need]);
            let (skip, _) = decode_header(&self.out_header);
            self.out_skip = skip;
            self.out_header_len = 0;
            self.ctr.apply_keystream(&mut slice[..need]);
            slice = &mut slice[need..];
        }
    }

    fn transform_in(&mut self, mut slice: &mut [u8]) -> io::Result<()> {
        loop {
            if slice.len() <= self.in_skip {
                self.in_skip -= slice.len();
                break;
            }
            slice = &mut slice[self.in_skip..];
            self.in_skip = 0;
            let peer_ctr = self
                .peer_ctr
                .as_mut()
                .ok_or_else(|| io::Error::other("VLESS encryption XorStream missing peer CTR"))?;
            let need = 5 - self.in_header_len;
            if slice.len() < need {
                peer_ctr.apply_keystream(slice);
                self.in_header[self.in_header_len..self.in_header_len + slice.len()]
                    .copy_from_slice(slice);
                self.in_header_len += slice.len();
                break;
            }
            peer_ctr.apply_keystream(&mut slice[..need]);
            self.in_header[self.in_header_len..5].copy_from_slice(&slice[..need]);
            let (skip, _) = decode_header(&self.in_header);
            self.in_skip = skip;
            self.in_header_len = 0;
            slice = &mut slice[need..];
        }
        Ok(())
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS encryption XorStream write closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for XorStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let filled = buf.filled_mut();
                if filled.len() > before {
                    this.transform_in(&mut filled[before..])?;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for XorStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let take = buf.len().min(XOR_WRITE_CHUNK);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf.extend_from_slice(&buf[..take]);
        this.transform_out_buf();
        // Best-effort immediate push to underlying stream; remainder flushes on next poll/flush.
        let _ = this.poll_drain_write_buf(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
