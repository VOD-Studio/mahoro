//! Sudoku v2 (`tsudoku`) session cryptography, 0-RTT handshake, stream carrier,
//! and native UDP packet framing.

pub mod conn;
pub mod packet;

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_RAW_URL;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, XofReader};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use super::codec::{
    Ascii, AsciiDecoder, Dir, Keys, Layout, PackedDecoder, PackedEncoder, layout_of,
};

pub use conn::SessionConn;
pub use packet::{MAX_PACKET, Packets};

/// A user identifier: the first 8 bytes of `SHA-256(user_private_key)`.
pub type Uid = [u8; 8];

const PROTOCOL: &[u8] = b"tsudoku/1";
const TAG_SIZE: usize = 16;
const MAX_BODY: usize = 1024;
const MAX_SKEW_MS: i64 = 2 * 60 * 1000;
const REPLAY_WINDOW: Duration = Duration::from_secs(4 * 60);

type HmacSha256 = Hmac<Sha256>;

fn auth_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "session: handshake failed")
}

fn key_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "session: malformed key")
}

/// Generates a fresh `(private_key, public_key)` pair encoded with unpadded base64url.
pub fn generate_key() -> io::Result<(String, String)> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(io::Error::other)?;
    let pub_key = X25519Public::from(&X25519Secret::from(raw));
    Ok((
        BASE64_RAW_URL.encode(raw),
        BASE64_RAW_URL.encode(pub_key.as_bytes()),
    ))
}

/// Computes `base64url(uid || public_key)` for a user's encoded private key.
pub fn credential(private_key: &str) -> io::Result<String> {
    let raw = parse_private(private_key)?;
    let uid = uid_of(&raw);
    let pub_key = X25519Public::from(&X25519Secret::from(raw));
    let mut buf = [0u8; 40];
    buf[..8].copy_from_slice(&uid);
    buf[8..].copy_from_slice(pub_key.as_bytes());
    Ok(BASE64_RAW_URL.encode(buf))
}

/// Returns the encoded public key corresponding to an encoded private key.
pub fn public_key(private_key: &str) -> io::Result<String> {
    let raw = parse_private(private_key)?;
    let pub_key = X25519Public::from(&X25519Secret::from(raw));
    Ok(BASE64_RAW_URL.encode(pub_key.as_bytes()))
}

/// Extracts the 8-byte UID from a user's encoded credential.
pub fn credential_uid(cred: &str) -> io::Result<Uid> {
    let (uid, _) = parse_credential(cred)?;
    Ok(uid)
}

fn uid_of(private_raw: &[u8; 32]) -> Uid {
    let hash = Sha256::digest(private_raw);
    let mut uid = [0u8; 8];
    uid.copy_from_slice(&hash[..8]);
    uid
}

fn parse_private(s: &str) -> io::Result<[u8; 32]> {
    let bytes = BASE64_RAW_URL.decode(s).map_err(|_| key_err())?;
    bytes.try_into().map_err(|_| key_err())
}

fn parse_public(s: &str) -> io::Result<[u8; 32]> {
    let bytes = BASE64_RAW_URL.decode(s).map_err(|_| key_err())?;
    bytes.try_into().map_err(|_| key_err())
}

fn parse_credential(s: &str) -> io::Result<(Uid, [u8; 32])> {
    let bytes = BASE64_RAW_URL.decode(s).map_err(|_| key_err())?;
    if bytes.len() != 40 {
        return Err(key_err());
    }
    let mut uid = [0u8; 8];
    let mut pub_bytes = [0u8; 32];
    uid.copy_from_slice(&bytes[..8]);
    pub_bytes.copy_from_slice(&bytes[8..]);
    Ok((uid, pub_bytes))
}

fn x25519_dh(priv_raw: &[u8; 32], pub_raw: &[u8; 32]) -> io::Result<[u8; 32]> {
    let secret = X25519Secret::from(*priv_raw);
    let peer = X25519Public::from(*pub_raw);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(auth_err());
    }
    Ok(shared.to_bytes())
}

#[derive(Clone)]
pub(crate) struct Transcript {
    h: [u8; 32],
    ck: [u8; 32],
}

impl Transcript {
    fn new(server_pub: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(PROTOCOL);
        hasher.update(server_pub);
        let h: [u8; 32] = hasher.finalize().into();
        Self { h, ck: h }
    }

    fn absorb(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix(&mut self, dh: &[u8; 32]) -> [u8; 32] {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&self.ck), dh);
        let hk = Hkdf::<Sha256>::from_prk(&prk).expect("SHA-256 PRK is 32 bytes");
        hk.expand(b"ck", &mut self.ck).expect("32-byte expand");
        let mut k = [0u8; 32];
        hk.expand(b"k", &mut k).expect("32-byte expand");
        k
    }

    pub(crate) fn key(&self, label: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::from_prk(&self.ck).expect("SHA-256 PRK is 32 bytes");
        let mut k = [0u8; 32];
        hk.expand(label, &mut k).expect("32-byte expand");
        k
    }

    fn tag(&self, k: &[u8; 32], data: &[u8]) -> [u8; TAG_SIZE] {
        let mut mac = HmacSha256::new_from_slice(k).expect("HMAC key");
        mac.update(&self.h);
        mac.update(data);
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; TAG_SIZE];
        out.copy_from_slice(&full[..TAG_SIZE]);
        out
    }
}

fn xor_mask(k: &[u8; 32], label: &[u8], buf: &mut [u8]) {
    let mut xof = Shake256::default();
    shake::Update::update(&mut xof, label);
    shake::Update::update(&mut xof, k);
    let mut reader = xof.finalize_xof();
    let mut ks = vec![0u8; buf.len()];
    reader.read(&mut ks);
    for (b, m) in buf.iter_mut().zip(ks.iter()) {
        *b ^= *m;
    }
}

fn ascii_tables(server_pub: &[u8; 32]) -> (Arc<Ascii>, Arc<Ascii>) {
    (
        Arc::new(Ascii::new(server_pub, "tsudoku ascii up")),
        Arc::new(Ascii::new(server_pub, "tsudoku ascii down")),
    )
}

fn extensions(prefix: usize, max_pad: usize) -> Vec<u8> {
    let mut x = [0u8; 1];
    let _ = getrandom::fill(&mut x);
    let n = (usize::from(x[0])) % (max_pad + 1);
    let mut b = vec![0u8; prefix + 2 + n];
    b[prefix] = 0; // padding extension type
    b[prefix + 1] = n as u8;
    b
}

fn unix_millis_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Client handshake factory for one server and one user. Safe for concurrent use.
pub struct Client {
    server_pub: [u8; 32],
    priv_raw: [u8; 32],
    uid: Uid,
    ss: [u8; 32],
    up: Arc<Ascii>,
    down: Arc<Ascii>,
    rate: f64,
    layout: Layout,
}

impl Client {
    pub fn new(server_key: &str, private_key: &str, padding_rate: f64) -> io::Result<Self> {
        let server_pub = parse_public(server_key)?;
        let priv_raw = parse_private(private_key)?;
        let ss = x25519_dh(&priv_raw, &server_pub)?;
        let uid = uid_of(&priv_raw);
        let (up, down) = ascii_tables(&server_pub);
        Ok(Self {
            server_pub,
            priv_raw,
            uid,
            ss,
            up,
            down,
            rate: padding_rate.clamp(0.0, 1.0),
            layout: Layout::Dense,
        })
    }

    pub fn with_layout(mut self, layout: Layout) -> Self {
        self.layout = layout;
        self
    }

    /// Starts a 0-RTT session on `io` without blocking.
    /// The client hello travels with the first write; the server hello is verified on first read.
    pub fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> io::Result<SessionConn<IO>> {
        let (hello_wire, c2s, finish) = self.build_hello(255)?;
        let encoder = PackedEncoder::new(Keys::up_only(c2s), Dir::Up, self.layout, self.rate);
        Ok(SessionConn::client(io, encoder, hello_wire, finish))
    }

    /// Starts a native UDP session, returning the encoded client hello, `Packets`,
    /// and a verifier for the server hello datagram.
    pub fn packet_hello(&self) -> io::Result<(Vec<u8>, Arc<Packets>, PacketHelloFinish)> {
        let (hello_wire, c2s, finish) = self.build_hello(udp_pad(self.rate))?;
        let packets = Arc::new(Packets::new(
            Keys::up_only(c2s),
            Dir::Up,
            self.layout,
            self.rate,
        ));
        Ok((
            hello_wire,
            packets.clone(),
            PacketHelloFinish {
                finish,
                packets,
                c2s,
                layout: self.layout,
            },
        ))
    }

    fn build_hello(&self, max_pad: usize) -> io::Result<(Vec<u8>, [u8; 32], ClientHelloFinish)> {
        let mut e_raw = [0u8; 32];
        getrandom::fill(&mut e_raw).map_err(io::Error::other)?;
        let e_pub = X25519Public::from(&X25519Secret::from(e_raw)).to_bytes();
        let es = x25519_dh(&e_raw, &self.server_pub)?;

        let mut t = Transcript::new(&self.server_pub);
        t.absorb(&e_pub);
        let k = t.mix(&es);

        let mut body = extensions(8, max_pad);
        let now_ms = unix_millis_now() as u64;
        body[..8].copy_from_slice(&now_ms.to_be_bytes());

        let mut head = [0u8; 10];
        head[..8].copy_from_slice(&self.uid);
        head[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        xor_mask(&k, b"head", &mut head);
        t.absorb(&head);

        let k = t.mix(&self.ss);
        xor_mask(&k, b"body", &mut body);
        let tag = t.tag(&k, &body);
        let mut body_and_tag = Vec::with_capacity(body.len() + TAG_SIZE);
        body_and_tag.extend_from_slice(&body);
        body_and_tag.extend_from_slice(&tag);
        t.absorb(&body_and_tag);

        let mut msg = Vec::with_capacity(32 + 10 + body_and_tag.len());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&head);
        msg.extend_from_slice(&body_and_tag);

        let c2s = t.key(b"c2s");
        let mut wire = Vec::new();
        self.up
            .encoder(self.layout, self.rate)
            .append(&mut wire, &msg);

        let finish = ClientHelloFinish {
            transcript: t,
            e_raw,
            priv_raw: self.priv_raw,
            down: self.down.clone(),
            layout: self.layout,
            c2s,
        };
        Ok((wire, c2s, finish))
    }
}

pub(crate) struct ClientHelloFinish {
    transcript: Transcript,
    e_raw: [u8; 32],
    priv_raw: [u8; 32],
    down: Arc<Ascii>,
    layout: Layout,
    c2s: [u8; 32],
}

impl ClientHelloFinish {
    pub(crate) fn verify_slice(&self, pkt: &[u8]) -> io::Result<(Transcript, usize)> {
        let mut decoder = self.down.decoder(self.layout);
        let mut header = [0u8; 34];
        let mut got = 0usize;
        let mut pos = 0usize;
        while got < 34 {
            if pos >= pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated server hello header",
                ));
            }
            let (n, used) = decoder.decode(&mut header[got..], &pkt[pos..])?;
            got += n;
            pos += used;
        }
        let mut t = self.transcript.clone();
        let f_pub: [u8; 32] = header[..32].try_into().expect("32 bytes");
        t.absorb(&f_pub);
        let ee = x25519_dh(&self.e_raw, &f_pub)?;
        let se = x25519_dh(&self.priv_raw, &f_pub)?;
        let _ = t.mix(&ee);
        let k = t.mix(&se);
        t.absorb(&header[32..34]);
        xor_mask(&k, b"head", &mut header[32..34]);
        let body_len = usize::from(u16::from_be_bytes([header[32], header[33]]));
        if body_len > MAX_BODY {
            return Err(auth_err());
        }
        let mut body = vec![0u8; body_len + TAG_SIZE];
        let mut body_got = 0usize;
        while body_got < body.len() {
            if pos >= pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated server hello body",
                ));
            }
            let (n, used) = decoder.decode(&mut body[body_got..], &pkt[pos..])?;
            body_got += n;
            pos += used;
        }
        let expected_tag = t.tag(&k, &body[..body_len]);
        if !bool::from(expected_tag.ct_eq(&body[body_len..])) {
            return Err(auth_err());
        }
        t.absorb(&body);
        Ok((t, pos))
    }

    pub(crate) fn c2s(&self) -> [u8; 32] {
        self.c2s
    }

    pub(crate) fn layout(&self) -> Layout {
        self.layout
    }

    pub(crate) fn down(&self) -> &Arc<Ascii> {
        &self.down
    }

    pub(crate) fn process_header(
        &self,
        header: &mut [u8; 34],
    ) -> io::Result<(Transcript, [u8; 32], usize)> {
        let mut t = self.transcript.clone();
        let f_pub: [u8; 32] = header[..32].try_into().expect("32 bytes");
        t.absorb(&f_pub);
        let ee = x25519_dh(&self.e_raw, &f_pub)?;
        let se = x25519_dh(&self.priv_raw, &f_pub)?;
        let _ = t.mix(&ee);
        let k = t.mix(&se);
        t.absorb(&header[32..34]);
        xor_mask(&k, b"head", &mut header[32..34]);
        let body_len = usize::from(u16::from_be_bytes([header[32], header[33]]));
        if body_len > MAX_BODY {
            return Err(auth_err());
        }
        Ok((t, k, body_len))
    }

    pub(crate) fn finish_body(
        t: &mut Transcript,
        k: &[u8; 32],
        body: &[u8],
        body_len: usize,
    ) -> io::Result<[u8; 32]> {
        let expected_tag = t.tag(k, &body[..body_len]);
        if !bool::from(expected_tag.ct_eq(&body[body_len..])) {
            return Err(auth_err());
        }
        t.absorb(body);
        Ok(t.key(b"s2c"))
    }
}

/// Verifies a native UDP server hello datagram and activates the client's `Packets`.
pub struct PacketHelloFinish {
    finish: ClientHelloFinish,
    packets: Arc<Packets>,
    c2s: [u8; 32],
    layout: Layout,
}

impl PacketHelloFinish {
    pub fn finish(&self, pkt: &[u8]) -> io::Result<()> {
        let (t, _) = self.finish.verify_slice(pkt)?;
        let export = t.key(b"export");
        let s2c = t.key(b"s2c");
        self.packets.activate_client(
            export,
            Keys {
                up: self.c2s,
                down: s2c,
            },
            self.layout,
        );
        Ok(())
    }
}

struct VerifiedClientHeader<'a> {
    transcript: Transcript,
    k: [u8; 32],
    user: &'a ServerUser,
    body_len: usize,
    e_pub: [u8; 32],
}

struct ServerUser {
    uid: Uid,
    pub_raw: [u8; 32],
    ss: [u8; 32],
}

/// Server handshake acceptor for a set of registered users. Safe for concurrent use.
pub struct Server {
    priv_raw: [u8; 32],
    pub_raw: [u8; 32],
    users: HashMap<Uid, ServerUser>,
    up: Arc<Ascii>,
    down: Arc<Ascii>,
    rate: f64,
    seen: Mutex<ReplayCache>,
}

struct Accepted {
    reply: Vec<u8>,
    c2s: [u8; 32],
    s2c: [u8; 32],
    export: [u8; 32],
    rest: Vec<u8>,
    uid: Uid,
    layout: Layout,
}

impl Server {
    pub fn new(private_key: &str, credentials: &[String], padding_rate: f64) -> io::Result<Self> {
        let priv_raw = parse_private(private_key)?;
        let pub_raw = X25519Public::from(&X25519Secret::from(priv_raw)).to_bytes();
        let (up, down) = ascii_tables(&pub_raw);
        let mut users = HashMap::with_capacity(credentials.len());
        for cred in credentials {
            let (uid, user_pub) = parse_credential(cred)?;
            let ss = x25519_dh(&priv_raw, &user_pub)?;
            users.insert(
                uid,
                ServerUser {
                    uid,
                    pub_raw: user_pub,
                    ss,
                },
            );
        }
        Ok(Self {
            priv_raw,
            pub_raw,
            users,
            up,
            down,
            rate: padding_rate.clamp(0.0, 1.0),
            seen: Mutex::new(ReplayCache::new()),
        })
    }

    /// Reads and verifies a client hello without writing to `io`.
    /// On success, the server hello is queued to travel with the server's first write.
    pub async fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: IO,
    ) -> io::Result<(SessionConn<IO>, Uid)> {
        let accepted = self.accept_async(&mut io, 255).await?;
        let keys = Keys {
            up: accepted.c2s,
            down: accepted.s2c,
        };
        let encoder = PackedEncoder::new(keys, Dir::Down, accepted.layout, self.rate);
        let decoder = PackedDecoder::new(keys, Dir::Up, accepted.layout);
        let conn = SessionConn::server(io, encoder, decoder, accepted.reply, accepted.rest);
        Ok((conn, accepted.uid))
    }

    /// Reads and verifies a client hello through a [`super::probe::ProbeStream`],
    /// returning the raw carrier and recorded bytes on failure for HTTP/fallback replay.
    pub async fn handshake_probe<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut probe: super::probe::ProbeStream<IO>,
    ) -> Result<(SessionConn<IO>, Uid), (io::Error, IO, Vec<u8>)> {
        match self.accept_async(&mut probe, 255).await {
            Ok(accepted) => {
                let (io, _) = probe.into_parts();
                let keys = Keys {
                    up: accepted.c2s,
                    down: accepted.s2c,
                };
                let encoder = PackedEncoder::new(keys, Dir::Down, accepted.layout, self.rate);
                let decoder = PackedDecoder::new(keys, Dir::Up, accepted.layout);
                let conn = SessionConn::server(io, encoder, decoder, accepted.reply, accepted.rest);
                Ok((conn, accepted.uid))
            }
            Err(err) => {
                let (io, sent) = probe.into_parts();
                Err((err, io, sent))
            }
        }
    }

    /// Verifies a native UDP client hello datagram and returns `(reply, packets, uid)`.
    pub fn accept_packet(&self, hello: &[u8]) -> io::Result<(Vec<u8>, Arc<Packets>, Uid)> {
        let accepted = self.accept_slice(hello, udp_pad(self.rate))?;
        let keys = Keys {
            up: accepted.c2s,
            down: accepted.s2c,
        };
        let packets = Arc::new(Packets::new_server(
            keys,
            accepted.layout,
            self.rate,
            accepted.export,
        ));
        Ok((accepted.reply, packets, accepted.uid))
    }

    async fn accept_async<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
        max_pad: usize,
    ) -> io::Result<Accepted> {
        let mut raw = Vec::new();
        let mut raw_pos = 0usize;
        let mut buf = [0u8; 4096];
        let mut layout = Layout::Dense;
        let mut decoder: Option<AsciiDecoder<'_>> = None;

        let mut header = [0u8; 42];
        let mut got = 0usize;
        while got < 42 {
            if raw_pos >= raw.len() {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during Sudoku v2 client hello",
                    ));
                }
                raw.clear();
                raw.extend_from_slice(&buf[..n]);
                raw_pos = 0;
            }
            if decoder.is_none() {
                layout = layout_of(raw[raw_pos]);
                decoder = Some(self.up.decoder(layout));
            }
            let (n, used) = decoder
                .as_mut()
                .expect("initialized")
                .decode(&mut header[got..], &raw[raw_pos..])?;
            got += n;
            raw_pos += used;
        }

        let mut hdr = self.verify_client_header(&header)?;
        let mut body = vec![0u8; hdr.body_len + TAG_SIZE];
        let mut body_got = 0usize;
        while body_got < body.len() {
            if raw_pos >= raw.len() {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during Sudoku v2 client hello body",
                    ));
                }
                raw.clear();
                raw.extend_from_slice(&buf[..n]);
                raw_pos = 0;
            }
            let (n, used) = decoder
                .as_mut()
                .expect("initialized")
                .decode(&mut body[body_got..], &raw[raw_pos..])?;
            body_got += n;
            raw_pos += used;
        }

        let rest = raw[raw_pos..].to_vec();
        self.finish_accept(
            &mut hdr.transcript,
            &hdr.k,
            hdr.user,
            &mut body,
            hdr.body_len,
            &hdr.e_pub,
            layout,
            rest,
            max_pad,
        )
    }

    fn accept_slice(&self, hello: &[u8], max_pad: usize) -> io::Result<Accepted> {
        if hello.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty client hello",
            ));
        }
        let layout = layout_of(hello[0]);
        let mut decoder = self.up.decoder(layout);
        let mut header = [0u8; 42];
        let mut got = 0usize;
        let mut pos = 0usize;
        while got < 42 {
            if pos >= hello.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated client hello header",
                ));
            }
            let (n, used) = decoder.decode(&mut header[got..], &hello[pos..])?;
            got += n;
            pos += used;
        }
        let mut hdr = self.verify_client_header(&header)?;
        let mut body = vec![0u8; hdr.body_len + TAG_SIZE];
        let mut body_got = 0usize;
        while body_got < body.len() {
            if pos >= hello.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated client hello body",
                ));
            }
            let (n, used) = decoder.decode(&mut body[body_got..], &hello[pos..])?;
            body_got += n;
            pos += used;
        }
        let rest = hello[pos..].to_vec();
        self.finish_accept(
            &mut hdr.transcript,
            &hdr.k,
            hdr.user,
            &mut body,
            hdr.body_len,
            &hdr.e_pub,
            layout,
            rest,
            max_pad,
        )
    }

    fn verify_client_header<'a>(
        &'a self,
        header: &[u8; 42],
    ) -> io::Result<VerifiedClientHeader<'a>> {
        let e_pub: [u8; 32] = header[..32].try_into().expect("32 bytes");
        let es = x25519_dh(&self.priv_raw, &e_pub)?;
        let mut transcript = Transcript::new(&self.pub_raw);
        transcript.absorb(&e_pub);
        let k = transcript.mix(&es);

        let mut head = [0u8; 10];
        head.copy_from_slice(&header[32..42]);
        transcript.absorb(&head);
        xor_mask(&k, b"head", &mut head);

        let uid: Uid = head[..8].try_into().expect("8 bytes");
        let body_len = usize::from(u16::from_be_bytes([head[8], head[9]]));
        let Some(user) = self.users.get(&uid) else {
            return Err(auth_err());
        };
        if !(8..=MAX_BODY).contains(&body_len) {
            return Err(auth_err());
        }
        let k = transcript.mix(&user.ss);
        Ok(VerifiedClientHeader {
            transcript,
            k,
            user,
            body_len,
            e_pub,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_accept(
        &self,
        t: &mut Transcript,
        k: &[u8; 32],
        user: &ServerUser,
        body: &mut [u8],
        body_len: usize,
        e_pub: &[u8; 32],
        layout: Layout,
        rest: Vec<u8>,
        max_pad: usize,
    ) -> io::Result<Accepted> {
        let expected_tag = t.tag(k, &body[..body_len]);
        if !bool::from(expected_tag.ct_eq(&body[body_len..])) {
            return Err(auth_err());
        }
        t.absorb(body);
        xor_mask(k, b"body", &mut body[..body_len]);

        let sent_ms = i64::from_be_bytes(body[..8].try_into().expect("8 bytes"));
        let diff_ms = unix_millis_now().saturating_sub(sent_ms);
        if diff_ms.abs() > MAX_SKEW_MS {
            return Err(auth_err());
        }
        let mut replay_key = [0u8; 16];
        replay_key.copy_from_slice(&e_pub[..16]);
        if self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replayed(replay_key)
        {
            return Err(auth_err());
        }

        let c2s = t.key(b"c2s");

        let mut f_raw = [0u8; 32];
        getrandom::fill(&mut f_raw).map_err(io::Error::other)?;
        let f_pub = X25519Public::from(&X25519Secret::from(f_raw)).to_bytes();
        let ee = x25519_dh(&f_raw, e_pub)?;
        let se = x25519_dh(&f_raw, &user.pub_raw)?;

        t.absorb(&f_pub);
        let _ = t.mix(&ee);
        let k = t.mix(&se);

        let mut reply_body = extensions(0, max_pad);
        let mut reply_head = (reply_body.len() as u16).to_be_bytes();
        xor_mask(&k, b"head", &mut reply_head);
        t.absorb(&reply_head);
        xor_mask(&k, b"body", &mut reply_body);
        let tag = t.tag(&k, &reply_body);

        let mut body_and_tag = Vec::with_capacity(reply_body.len() + TAG_SIZE);
        body_and_tag.extend_from_slice(&reply_body);
        body_and_tag.extend_from_slice(&tag);
        t.absorb(&body_and_tag);

        let mut msg = Vec::with_capacity(32 + 2 + body_and_tag.len());
        msg.extend_from_slice(&f_pub);
        msg.extend_from_slice(&reply_head);
        msg.extend_from_slice(&body_and_tag);

        let mut reply_wire = Vec::new();
        self.down
            .encoder(layout, self.rate)
            .append(&mut reply_wire, &msg);

        let s2c = t.key(b"s2c");
        let export = t.key(b"export");

        Ok(Accepted {
            reply: reply_wire,
            c2s,
            s2c,
            export,
            rest,
            uid: user.uid,
            layout,
        })
    }
}

fn udp_pad(rate: f64) -> usize {
    let clamped = rate.clamp(0.0, 1.0);
    let bound = (MAX_PACKET as f64 / (4.0 * (1.0 + clamped))) as isize - 70;
    bound.clamp(0, 255) as usize
}

struct ReplayCache {
    cur: HashSet<[u8; 16]>,
    prev: HashSet<[u8; 16]>,
    rotated: Instant,
}

impl ReplayCache {
    fn new() -> Self {
        Self {
            cur: HashSet::new(),
            prev: HashSet::new(),
            rotated: Instant::now(),
        }
    }

    fn replayed(&mut self, key: [u8; 16]) -> bool {
        let now = Instant::now();
        if now.duration_since(self.rotated) > REPLAY_WINDOW {
            self.prev = std::mem::take(&mut self.cur);
            self.rotated = now;
        }
        if self.prev.contains(&key) || self.cur.contains(&key) {
            return true;
        }
        self.cur.insert(key);
        false
    }
}
