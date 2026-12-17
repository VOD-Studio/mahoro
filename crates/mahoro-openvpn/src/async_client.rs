//! TLS negotiation and packet exchange on an asynchronous OpenVPN carrier.

mod carrier;
mod rekey;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::Duration;

use bytes::Bytes;
use rustls::ClientConnection;
use tokio::time::{Instant, timeout_at};

pub use carrier::{Carrier, CarrierEvent};

use crate::cipher_policy::{CipherPolicy, DataCipher};
use crate::client_control::{MAX_CONTROL_PAYLOAD, PeerReset};
use crate::data_epochs::{DEFAULT_TRANSITION_WINDOW, DataEpochs};
use crate::data_payload::{DataPayload, PING_PACKET, PayloadCodec};
use crate::invalid;
use crate::key_method::{ClientRecord, RandomPair, ServerRecord};
use crate::negotiation::{MAX_CONTROL_BUFFER, Negotiated, NegotiationOptions, finish_initial};
use crate::push::{PushReply, PushStream};

const MAX_QUEUED_DATA: usize = 256;
const INITIAL_CONTINUATION_TIMEOUT: Duration = Duration::from_secs(30);

pub struct AsyncClient<C> {
    carrier: C,
    tls: ClientConnection,
    queued_data: VecDeque<Bytes>,
    queued_reset: Option<PeerReset>,
    epochs: DataEpochs,
    payload: PayloadCodec,
    active_pushes: PushStream,
    pub negotiated: SessionOptions,
}

pub struct SessionOptions {
    pub push: PushReply,
    pub cipher: DataCipher,
    pub auth_pending_timeout: Option<Duration>,
    pub control_remainder: Vec<u8>,
}

pub enum ClientEvent {
    Data(DataPayload),
    Control(Vec<u8>),
    PeerReset(PeerReset),
}

impl<C: Carrier> AsyncClient<C> {
    /// Negotiates addressing and data keys after the carrier exchanges its first resets.
    pub async fn negotiate(
        mut carrier: C,
        mut tls: ClientConnection,
        record: &ClientRecord<'_>,
        policy: &CipherPolicy<'_, impl AsRef<str>>,
        options: NegotiationOptions<'_>,
    ) -> io::Result<Self> {
        let sessions = carrier.session_ids();
        let mut queued_data = VecDeque::new();
        let mut initial = InitialTls {
            carrier: &mut carrier,
            tls: &mut tls,
            queued_data: &mut queued_data,
        };
        initial.handshake().await?;
        let (server, control) = initial.exchange_key_method(record).await?;
        let established = Instant::now();
        initial.write(b"PUSH_REQUEST\0").await?;
        let mut pushes = PushStream::default();
        let mut reply = pushes.input(&control)?;
        let mut continuation_deadline = None;
        let mut chunk = [0; 4096];
        while reply.is_none() {
            if pushes.awaiting_continuation() && continuation_deadline.is_none() {
                continuation_deadline = Some(Instant::now() + INITIAL_CONTINUATION_TIMEOUT);
            }
            let auth_deadline = pushes
                .auth_pending_timeout()
                .map(|timeout| established + timeout);
            let deadline = auth_deadline.into_iter().chain(continuation_deadline).min();
            let count = match deadline {
                Some(deadline) => timeout_at(deadline, initial.read(&mut chunk))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "OpenVPN push reply deadline")
                    })??,
                None => initial.read(&mut chunk).await?,
            };
            reply = pushes.input(&chunk[..count])?;
        }
        let push = reply.expect("the loop waits for a complete push");
        let Negotiated {
            push,
            cipher,
            data,
            auth_pending_timeout,
            control_remainder,
            payload,
        } = finish_initial(record, server, policy, options, sessions, push, pushes)?;
        let mut active_pushes = PushStream::default();
        active_pushes.input(&control_remainder)?;
        let queued_reset = carrier.pending_peer_reset();
        Ok(Self {
            carrier,
            tls,
            queued_data,
            queued_reset,
            epochs: DataEpochs::new(data, DEFAULT_TRANSITION_WINDOW),
            payload,
            active_pushes,
            negotiated: SessionOptions {
                push,
                cipher,
                auth_pending_timeout,
                control_remainder,
            },
        })
    }

    pub fn set_transition_window(&mut self, window: Duration) {
        self.epochs.set_transition_window(window);
    }

    /// Applies late TLS control text, including token updates for the next rekey.
    pub fn input_control(&mut self, plaintext: &[u8]) -> io::Result<()> {
        if let Some(update) = self.active_pushes.input(plaintext)? {
            self.negotiated.push.merge_segment(update);
        }
        if let Some(timeout) = self.active_pushes.auth_pending_timeout() {
            self.negotiated.auth_pending_timeout = Some(timeout);
        }
        Ok(())
    }

    pub async fn send_ip(&mut self, packet: &[u8]) -> io::Result<()> {
        let encrypted = self
            .epochs
            .encrypt(&self.payload.encode(packet), Instant::now().into_std())?;
        self.carrier.send_data(encrypted.into()).await
    }

    pub async fn send_ping(&mut self) -> io::Result<()> {
        let encrypted = self
            .epochs
            .encrypt(&PING_PACKET, Instant::now().into_std())?;
        self.carrier.send_data(encrypted.into()).await
    }

    /// Receives the next frame and leaves its handling to the caller.
    /// Select on this method when the same task services outgoing application packets.
    pub async fn next_carrier_event(&mut self) -> io::Result<Option<CarrierEvent>> {
        if let Some(packet) = self.queued_data.pop_front() {
            return Ok(Some(CarrierEvent::Data(packet)));
        }
        if self.queued_reset.is_some() {
            return Ok(self
                .carrier
                .take_control()
                .or_else(|| self.queued_reset.take().map(CarrierEvent::PeerReset)));
        }
        self.carrier.next_event().await
    }

    /// Consumes an event selected by the caller and flushes its control replies.
    pub async fn handle_carrier_event(
        &mut self,
        event: CarrierEvent,
    ) -> io::Result<Option<ClientEvent>> {
        match event {
            CarrierEvent::Data(packet) => {
                match self.epochs.decrypt(&packet, Instant::now().into_std()) {
                    Ok(payload) => self
                        .payload
                        .decode(payload)
                        .map(ClientEvent::Data)
                        .map(Some),
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
                    Err(error) => Err(error),
                }
            }
            CarrierEvent::Control(bytes) => {
                feed_tls(&mut self.tls, &bytes)?;
                self.carrier.send_pending_ack().await?;
                flush_tls(&mut self.carrier, &mut self.tls).await?;
                let mut plaintext = Vec::new();
                match self.tls.reader().read_to_end(&mut plaintext) {
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                    Err(error) => return Err(error),
                }
                Ok((!plaintext.is_empty()).then_some(ClientEvent::Control(plaintext)))
            }
            CarrierEvent::ControlProgress => {
                self.carrier.send_pending_ack().await?;
                Ok(None)
            }
            CarrierEvent::PeerReset(reset) => Ok(Some(ClientEvent::PeerReset(reset))),
        }
    }

    pub async fn write_control(&mut self, plaintext: &[u8]) -> io::Result<()> {
        write_tls_plaintext(&mut self.carrier, &mut self.tls, plaintext).await
    }
}

struct InitialTls<'a, C> {
    carrier: &'a mut C,
    tls: &'a mut ClientConnection,
    queued_data: &'a mut VecDeque<Bytes>,
}

impl<C: Carrier> InitialTls<'_, C> {
    async fn handshake(&mut self) -> io::Result<()> {
        while self.tls.is_handshaking() {
            self.receive().await?;
        }
        flush_tls(self.carrier, self.tls).await
    }

    async fn exchange_key_method(
        &mut self,
        record: &ClientRecord<'_>,
    ) -> io::Result<(RandomPair, Vec<u8>)> {
        self.write(&record.encode()).await?;
        let mut buffer = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            match ServerRecord::decode(&buffer) {
                Ok((server, control)) => return Ok((server.random, control.to_vec())),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    let count = self.read(&mut chunk).await?;
                    if count > MAX_CONTROL_BUFFER - buffer.len() {
                        return Err(invalid("OpenVPN key-method buffer exceeds 1 MiB"));
                    }
                    buffer.extend_from_slice(&chunk[..count]);
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn write(&mut self, plaintext: &[u8]) -> io::Result<()> {
        write_tls_plaintext(self.carrier, self.tls, plaintext).await
    }

    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.tls.reader().read(output) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
            self.receive().await?;
        }
    }

    async fn receive(&mut self) -> io::Result<()> {
        flush_tls(self.carrier, self.tls).await?;
        match self.carrier.next_event().await? {
            Some(CarrierEvent::Control(bytes)) => feed_tls(self.tls, &bytes)?,
            Some(CarrierEvent::Data(packet)) => {
                if self.queued_data.len() == MAX_QUEUED_DATA {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "OpenVPN early data queue is full",
                    ));
                }
                self.queued_data.push_back(packet);
            }
            // The carrier saves a future reset until this TLS exchange completes.
            Some(CarrierEvent::ControlProgress | CarrierEvent::PeerReset(_)) => (),
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        self.carrier.send_pending_ack().await
    }
}

fn feed_tls(tls: &mut ClientConnection, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        if tls.read_tls(&mut bytes)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        tls.process_new_packets().map_err(io::Error::other)?;
    }
    Ok(())
}

async fn flush_tls(carrier: &mut impl Carrier, tls: &mut ClientConnection) -> io::Result<()> {
    let mut wire = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut wire)?;
    }
    for part in wire.chunks(MAX_CONTROL_PAYLOAD) {
        carrier.send_control(part.to_vec()).await?;
    }
    Ok(())
}

async fn write_tls_plaintext(
    carrier: &mut impl Carrier,
    tls: &mut ClientConnection,
    mut bytes: &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = tls.writer().write(bytes)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
        flush_tls(carrier, tls).await?;
    }
    Ok(())
}
