mod key_exchange;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use mahoro_tls::client::{TlsClientOptions, shaped_client_config};
use mahoro_tls::fingerprint;
use mahoro_tls::shaped;
use rand::RngExt;
use shaped::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, ClientHelloSessionId,
    FinalizesClientHello, Resumption,
};
use shaped::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::PollSender;

use self::key_exchange::{PreparedKeys, supported_groups};
use super::hello::{ClientHello, RETRY_RANDOM, ServerHello};
use super::records::{self, Direction, MAX_PLAINTEXT, PAYLOAD_OFFSET, Reader};
use super::script::{Command, Line, client_script};
use super::{ALERT, APPLICATION, CCS, HANDSHAKE, HEADER_LEN, Session, invalid, send};
use crate::sing_mux::MuxStream;

#[cfg(test)]
mod tests {
    use super::{RestlsClient, TlsClientOptions, io};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn force_tls12_with_tls13_hint_rejects_without_writing() {
        let (carrier, mut peer) = duplex(1024);
        let options = TlsClientOptions::default();
        let client = RestlsClient::new("fixture", "", "tls13", true)
            .unwrap()
            .with_browser_profile(&options)
            .unwrap();
        let error = client
            .connect(carrier, &options, "localhost")
            .await
            .err()
            .expect("contradictory TLS settings must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[test]
    fn each_client_config_owns_its_fixed_random_script() {
        let first = RestlsClient::new("fixture", "100?512", "tls12", false).unwrap();
        let second = RestlsClient::new("fixture", "100?512", "tls12", false).unwrap();
        assert!(!Arc::ptr_eq(&first.script, &second.script));
        for client in [first, second] {
            let length = client.script[0].length();
            assert!((100..612).contains(&length));
            assert_eq!(client.script[0].length(), length);
        }
    }
}

pub struct RestlsClient {
    secret: [u8; 32],
    script: Arc<[Line]>,
    tls12_hint: bool,
    force_tls12: bool,
    omit_server_name: bool,
    browser_config: Option<Box<Mutex<BrowserConfig>>>,
}

struct BrowserConfig {
    roots: Vec<String>,
    config: shaped::ClientConfig,
}

impl std::fmt::Debug for RestlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestlsClient").finish_non_exhaustive()
    }
}

impl RestlsClient {
    pub fn new(
        password: &str,
        script: &str,
        version_hint: &str,
        force_tls12: bool,
    ) -> Result<Self, String> {
        let tls12_hint = match version_hint.to_ascii_lowercase().as_str() {
            "tls12" => true,
            "tls13" => false,
            _ => return Err("invalid version hint: should be either tls12 or tls13".to_owned()),
        };
        Ok(Self {
            secret: blake3::derive_key("restls-traffic-key", password.as_bytes()),
            script: client_script(script)?,
            tls12_hint,
            force_tls12,
            omit_server_name: false,
            browser_config: None,
        })
    }

    pub fn with_browser_profile(mut self, options: &TlsClientOptions) -> Result<Self, String> {
        self.browser_config = Some(Box::new(Mutex::new(BrowserConfig {
            roots: options.custom_ca_pems.clone(),
            config: self.build_browser_config(options)?,
        })));
        Ok(self)
    }

    pub fn with_plugin_browser_profile(
        mut self,
        options: &TlsClientOptions,
    ) -> Result<Self, String> {
        self.omit_server_name = options.server_name.as_deref() == Some("");
        self.with_browser_profile(options)
    }

    fn build_browser_config(
        &self,
        options: &TlsClientOptions,
    ) -> Result<shaped::ClientConfig, String> {
        let mut provider = shaped::crypto::ring::default_provider();
        if self.tls12_hint || self.force_tls12 {
            provider.kx_groups = supported_groups();
        }
        fingerprint::restls_client_config(options, provider, self.tls12_hint, self.force_tls12)
            .map_err(|error| error.to_string())
    }

    pub async fn connect(
        &self,
        mut carrier: impl MuxStream + 'static,
        options: &TlsClientOptions,
        server: &str,
    ) -> io::Result<RestlsStream> {
        if self.force_tls12 && !self.tls12_hint {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "restls: force-tls12 requires a tls12 version hint",
            ));
        }
        let name = if self.omit_server_name {
            if !options.skip_cert_verify
                && options.fingerprint.is_none()
                && options.certificate_name.is_none()
            {
                return Err(invalid(
                    "tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config",
                ));
            }
            // An IP identity suppresses SNI. Pinning and explicit name policies
            // still verify the certificate independently of the dial hostname.
            ServerName::from(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            let name = options
                .server_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(server);
            ServerName::try_from(name.to_owned())
                .map_err(|_| invalid("restls: invalid TLS server name"))?
        };
        let (mut keys, signer) = if self.tls12_hint {
            let (keys, id) = PreparedKeys::generate(&self.secret).map_err(io::Error::other)?;
            (
                keys,
                SignHello::Tls12 {
                    id,
                    secret: self.secret,
                },
            )
        } else {
            (PreparedKeys::default(), SignHello::Tls13(self.secret))
        };
        let mut config = if let Some(cache) = &self.browser_config {
            let mut cache = cache.lock().unwrap();
            // Share the verifier and ticket cache while the configured trust roots match.
            if cache.roots != options.custom_ca_pems {
                cache.config = self
                    .build_browser_config(options)
                    .map_err(io::Error::other)?;
                cache.roots.clone_from(&options.custom_ca_pems);
            }
            cache.config.clone()
        } else {
            let mut provider = shaped::crypto::ring::default_provider();
            if self.tls12_hint {
                provider.kx_groups = supported_groups();
            }
            let versions: &[_] = if self.force_tls12 {
                &[&shaped::version::TLS12]
            } else {
                shaped::DEFAULT_VERSIONS
            };
            let mut config = shaped_client_config(options, Arc::new(provider), versions)
                .map_err(io::Error::other)?;
            config.resumption = Resumption::disabled();
            config
        };
        config.client_hello_customizer = Some(Arc::new(RestlsHello {
            profile: config.client_hello_customizer.take(),
            signer,
        }));
        let mut tls =
            shaped::ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;

        let mut reader = Reader::default();
        let mut outgoing = Vec::new();
        tls.write_tls(&mut outgoing)?;
        send(&mut carrier, &outgoing).await?;

        let first = reader.next(&mut carrier).await?;
        let reply = ServerHello::parse(&first)
            .filter(|hello| hello.random != RETRY_RANDOM)
            .ok_or_else(|| invalid("restls: expected a ServerHello"))?;
        let mut session = Session {
            secret: self.secret,
            server_random: reply.random,
            tls12_gcm: reply.tls12_gcm,
            parrot_gcm: false,
        };
        receive_tls(&mut tls, &first)?;
        let mut authenticated = false;
        let mut peer_ccs = false;
        while tls.is_handshaking() {
            let mut record = reader.next(&mut carrier).await?;
            if record[0] == CCS {
                peer_ccs = true;
            }
            let server_auth = if reply.tls13 {
                record[0] == APPLICATION
            } else {
                peer_ccs && record[0] == HANDSHAKE
            };
            if !authenticated && server_auth {
                session.mask_server_auth(&mut record);
                authenticated = true;
            }
            keys.with(|| receive_tls(&mut tls, &record))?;
            if tls.is_handshaking() && tls.wants_write() {
                outgoing.clear();
                tls.write_tls(&mut outgoing)?;
                send(&mut carrier, &outgoing).await?;
            }
        }
        if !authenticated {
            return Err(invalid("restls: server authentication missing"));
        }

        outgoing.clear();
        tls.write_tls(&mut outgoing)?;
        // Restls authenticates its first data record with the abbreviated handshake's Finished.
        let finished = if reply.tls13 {
            client_finished(&outgoing, APPLICATION)?.to_vec()
        } else if tls.handshake_kind() == Some(shaped::HandshakeKind::Resumed) {
            client_finished(&outgoing, HANDSHAKE)?.to_vec()
        } else {
            Vec::new()
        };
        if !outgoing.is_empty() {
            send(&mut carrier, &outgoing).await?;
        }
        Ok(relay(
            carrier,
            reader,
            tls,
            session,
            finished,
            self.script.clone(),
        ))
    }
}

#[derive(Clone)]
enum SignHello {
    Tls12 { id: [u8; 32], secret: [u8; 32] },
    Tls13([u8; 32]),
}

impl std::fmt::Debug for SignHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Restls ClientHello signer")
    }
}

#[derive(Debug)]
struct RestlsHello {
    profile: Option<Arc<dyn ClientHelloCustomizer>>,
    signer: SignHello,
}

impl ClientHelloCustomizer for RestlsHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, shaped::Error> {
        let plan = match &self.profile {
            Some(profile) => profile.build_client_hello_plan(context)?,
            None => None,
        }
        .unwrap_or_else(ClientHelloPlan::new);
        let plan = match &self.signer {
            SignHello::Tls12 { id, .. } => {
                let plan = plan.with_session_id(ClientHelloSessionId::try_from(id.to_vec())?);
                if context.offers_tls12_ticket {
                    plan.with_finalizer(Arc::new(self.signer.clone()))
                } else {
                    plan
                }
            }
            SignHello::Tls13(_) => plan.with_finalizer(Arc::new(self.signer.clone())),
        };
        Ok(Some(plan))
    }
}

impl FinalizesClientHello for SignHello {
    fn finalize_client_hello(&self, message: &mut Vec<u8>) -> Result<(), shaped::Error> {
        let error = || shaped::Error::General("restls: invalid ClientHello".to_owned());
        let hello = ClientHello::parse_body(message.get(4..).ok_or_else(error)?)
            .filter(|hello| hello.id.len() == 32)
            .ok_or_else(error)?;
        match self {
            Self::Tls12 { id, secret } => {
                if hello.ticket.is_empty() {
                    return Err(error());
                }
                let digest = blake3::keyed_hash(secret, hello.ticket);
                // An offered ticket adds a fourth authentication tag. Each tag then uses
                // eight bytes, including the first eight of the existing key-share tags.
                message[39..47].copy_from_slice(&id[..8]);
                message[47..55].copy_from_slice(&id[11..19]);
                message[55..63].copy_from_slice(&id[22..30]);
                message[63..71].copy_from_slice(&digest.as_bytes()[..8]);
            }
            Self::Tls13(secret) => {
                let digest = hello.client_auth(secret).ok_or_else(error)?;
                message[39..55].copy_from_slice(&digest.as_bytes()[..16]);
            }
        }
        Ok(())
    }
}

fn receive_tls(
    tls: &mut shaped::ClientConnection,
    mut record: &[u8],
) -> io::Result<shaped::IoState> {
    loop {
        if tls.read_tls(&mut record)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let state = tls.process_new_packets().map_err(io::Error::other)?;
        if record.is_empty() || state.peer_has_closed() {
            return Ok(state);
        }
    }
}

fn client_finished(mut flight: &[u8], record_type: u8) -> io::Result<&[u8]> {
    while let Some(header) = flight.first_chunk::<HEADER_LEN>() {
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let (record, next) = flight
            .split_at_checked(HEADER_LEN + len)
            .ok_or_else(|| invalid("restls: invalid client TLS flight"))?;
        match header[0] {
            CCS => flight = next,
            kind if kind == record_type && next.is_empty() => return Ok(record),
            _ => break,
        }
    }
    Err(invalid("restls: encrypted ClientFinished missing"))
}

pub struct RestlsStream {
    input: DuplexStream,
    writes: PollSender<Vec<u8>>,
}

impl AsyncRead for RestlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_read(cx, output)
    }
}

impl AsyncWrite for RestlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = bytes.len().min(32 * 1024);
        let closed = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        ready!(self.writes.poll_reserve(cx)).map_err(closed)?;
        self.writes
            .send_item(bytes[..length].to_vec())
            .map_err(closed)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writes.close();
        Poll::Ready(Ok(()))
    }
}

fn relay(
    carrier: impl MuxStream + 'static,
    reader: Reader,
    tls: shaped::ClientConnection,
    session: Session,
    finished: Vec<u8>,
    script: Arc<[Line]>,
) -> RestlsStream {
    let (input, plain_write) = tokio::io::duplex(32 * 1024);
    // Retain the upper layer's write boundaries for the opening script records.
    let (writes, plain_read) = mpsc::channel(4);
    let (wire_read, wire_write) = tokio::io::split(carrier);
    let (sequence, incoming) = watch::channel(0);
    let (respond, responses) = mpsc::channel(8);
    tokio::spawn(async move {
        let read = Receive {
            reader,
            tls,
            session: session.clone(),
            sequence,
            respond,
        }
        .run(wire_read, plain_write);
        let write = Transmit {
            session,
            finished,
            script,
            counter: 0,
            incoming,
            responses,
        }
        .run(plain_read, wire_write);
        tokio::pin!(read, write);
        tokio::select! {
            _ = &mut read => {}
            result = &mut write => {
                if result.is_ok() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), read).await;
                }
            }
        }
    });
    RestlsStream {
        input,
        writes: PollSender::new(writes),
    }
}

struct Receive {
    reader: Reader,
    tls: shaped::ClientConnection,
    session: Session,
    sequence: watch::Sender<u64>,
    respond: mpsc::Sender<u8>,
}

impl Receive {
    async fn run(
        mut self,
        mut input: impl AsyncRead + Unpin,
        mut plain: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut counter = 0_u64;
        let mut cover_counter = 0_u64;
        loop {
            let mut record = match self.reader.next(&mut input).await {
                Ok(record) if record[0] != ALERT => record,
                Ok(_) => return plain.shutdown().await,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return plain.shutdown().await;
                }
                Err(error) => return Err(error),
            };
            let sequence = counter.wrapping_add(1);
            let frame = records::open(&self.session, Direction::ToClient, counter, &record, &[]);
            counter = sequence;
            if let Ok((data, command)) = frame {
                self.sequence.send_replace(sequence);
                let responses = command.responses();
                if responses != 0 && self.respond.send(responses).await.is_err() {
                    return Ok(());
                }
                plain.write_all(&data).await?;
            } else {
                if self.session.parrot_gcm {
                    cover_counter = cover_counter.wrapping_add(1);
                    let nonce = record
                        .get_mut(HEADER_LEN..HEADER_LEN + 8)
                        .ok_or_else(|| invalid("restls: missing explicit TLS nonce"))?;
                    nonce.copy_from_slice(&cover_counter.to_be_bytes());
                }
                let status = receive_tls(&mut self.tls, &record)?;
                if status.peer_has_closed() {
                    return plain.shutdown().await;
                }
                // The cover may send TLS tickets or application records after the handshake.
                io::copy(&mut self.tls.reader(), &mut io::sink()).or_else(|error| {
                    if error.kind() == io::ErrorKind::WouldBlock {
                        Ok(0)
                    } else {
                        Err(error)
                    }
                })?;
            }
        }
    }
}

struct Transmit {
    session: Session,
    finished: Vec<u8>,
    script: Arc<[Line]>,
    counter: u64,
    incoming: watch::Receiver<u64>,
    responses: mpsc::Receiver<u8>,
}

impl Transmit {
    async fn run(
        mut self,
        mut plain: mpsc::Receiver<Vec<u8>>,
        mut output: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut consumed = 0;
        let mut buffer = Vec::new();
        let mut awaiting = None;
        loop {
            let sequence = *self.incoming.borrow_and_update();
            let paused = awaiting == Some(sequence) && self.incoming.has_changed().is_ok();
            if !paused && consumed < buffer.len() {
                let (count, command) = self.write(&mut output, &buffer[consumed..]).await?;
                consumed += count;
                awaiting = (command.responses() != 0).then_some(sequence);
                continue;
            }
            tokio::select! {
                Some(count) = self.responses.recv() => {
                    for _ in 0..count {
                        self.write(&mut output, &[]).await?;
                    }
                }
                _ = self.incoming.changed(), if paused => {}
                next = plain.recv(), if consumed == buffer.len() => {
                    let Some(next) = next else { return output.shutdown().await; };
                    buffer = next;
                    consumed = 0;
                }
            }
        }
    }

    async fn write(
        &mut self,
        output: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> io::Result<(usize, Command)> {
        let (target, command) = self
            .script
            .get(self.counter as usize)
            .map_or((data.len(), Command::None), |line| {
                (line.length(), line.command)
            });
        let max = MAX_PLAINTEXT - PAYLOAD_OFFSET - if self.session.tls12_gcm { 8 } else { 0 };
        let target = target.min(max);
        let length = target.min(data.len());
        let padding = if target == 0 {
            rand::rng().random_range(19..119)
        } else {
            target - length
        };
        let record = records::seal(
            &self.session,
            Direction::ToServer,
            self.counter,
            &data[..length],
            padding,
            command,
            &self.finished,
        );
        send(output, &record).await?;
        self.counter = self.counter.wrapping_add(1);
        self.finished.clear();
        Ok((length, command))
    }
}
