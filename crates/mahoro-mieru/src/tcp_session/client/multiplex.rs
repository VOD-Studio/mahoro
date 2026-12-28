mod early;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::io::{self as async_io, AsyncRead, AsyncWrite, DuplexStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{self, MissedTickBehavior, timeout};

use super::{
    SingleSessionClient, decode_reply, encode_request, random_session_id, reserve_response,
    session_closed,
};
use crate::tcp_carrier::{self, Record};
use crate::tcp_metadata::{DataDirection, SegmentKind, SessionControl, TcpMetadata};
use crate::tcp_session::multiplex::{
    CARRIER_QUEUE, Outgoing, Pending, REAP_INTERVAL, SESSION_QUEUE, data_chunks, enqueue,
    flush_pending, relay_application, write_carrier,
};
use crate::tcp_session::replay::{PREFIX_LEN, ReplayWindow};
use crate::tcp_session::{
    CLOSE_TIMEOUT, ConnectTarget, HANDSHAKE_TIMEOUT, MAX_DATA, control_kind, current_minute,
    invalid_session, read_until,
};
pub use early::EarlySession;

const MAX_OPEN_PAYLOAD: usize = 1024;

/// A handle for opening logical sessions on one driven carrier.
#[derive(Clone)]
pub struct MultiplexClient {
    pub(in crate::tcp_session) opens: mpsc::Sender<Open>,
}

/// One authenticated logical stream on a multiplexed carrier.
pub struct MultiplexSession {
    pub(in crate::tcp_session) bound_address: ConnectTarget,
    pub(in crate::tcp_session) stream: DuplexStream,
}

impl MultiplexSession {
    pub fn bound_address(&self) -> &ConnectTarget {
        &self.bound_address
    }

    /// Closing or dropping this stream closes its logical session.
    pub fn into_stream(self) -> DuplexStream {
        self.stream
    }
}

impl SingleSessionClient {
    /// Creates a multiplexed client for an already connected carrier. Run
    /// the returned future while using the handle. Dropping the last handle
    /// ends the carrier and its remaining sessions.
    pub fn multiplexed<IO>(
        &self,
        carrier: IO,
    ) -> io::Result<(
        MultiplexClient,
        impl Future<Output = io::Result<()>> + use<IO>,
    )>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, writer) =
            tcp_carrier::client(&self.username, &self.password, current_minute()?)?;
        let responses = Arc::clone(&self.responses);
        let profile = self.profile.clone();
        let (opens, requested) = mpsc::channel(CARRIER_QUEUE);
        Ok((MultiplexClient { opens }, async move {
            let (peer_input, peer_output) = async_io::split(carrier);
            let (frames, outgoing) = mpsc::channel(CARRIER_QUEUE);
            let mut state = ClientDriver::new(frames);
            state.low_entropy = profile.mode != 0;
            state.max_payload = profile.max_payload(false);
            tokio::try_join!(
                state.run(peer_input, reader, requested, responses),
                write_carrier(peer_output, writer, outgoing, &profile),
            )?;
            Ok(())
        }))
    }
}

impl MultiplexClient {
    /// Waits for both the logical open response and a successful SOCKS reply.
    pub async fn connect(&self, target: &ConnectTarget) -> io::Result<MultiplexSession> {
        self.open(encode_request(1, target)?, "Mieru CONNECT handshake")
            .await
    }

    /// Defers the authenticated CONNECT request until the first application write.
    pub fn connect_early(&self, target: &ConnectTarget) -> io::Result<EarlySession> {
        self.early(encode_request(1, target)?, "Mieru CONNECT handshake")
    }

    /// Opens a SOCKS UDP association carried by the authenticated TCP stream.
    /// Use `tcp_session::udp::split` to exchange addressed datagrams.
    pub async fn associate_udp(&self) -> io::Result<MultiplexSession> {
        self.associate_udp_to(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            .await
    }

    /// Opens a UDP association with the first destination as the SOCKS hint.
    /// Each datagram still specifies its own destination.
    pub async fn associate_udp_to(&self, hint: SocketAddr) -> io::Result<MultiplexSession> {
        self.open(
            encode_request(3, &ConnectTarget::Socket(hint))?,
            "Mieru UDP ASSOCIATE handshake",
        )
        .await
    }

    /// Defers UDP ASSOCIATE until the first encoded datagram is written.
    pub fn associate_udp_early(&self, hint: SocketAddr) -> io::Result<EarlySession> {
        self.early(
            encode_request(3, &ConnectTarget::Socket(hint))?,
            "Mieru UDP ASSOCIATE handshake",
        )
    }

    fn early(&self, request: Vec<u8>, operation: &'static str) -> io::Result<EarlySession> {
        if self.opens.is_closed() {
            return Err(carrier_closed());
        }
        Ok(EarlySession::new(self.clone(), request, operation))
    }

    async fn open(
        &self,
        request: Vec<u8>,
        operation: &'static str,
    ) -> io::Result<MultiplexSession> {
        let (result, received) = oneshot::channel();
        timeout(HANDSHAKE_TIMEOUT, async {
            self.opens
                .send(Open { request, result })
                .await
                .map_err(|_| carrier_closed())?;
            received.await.map_err(|_| carrier_closed())?
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, operation))?
    }
}

pub(in crate::tcp_session) struct Open {
    pub(in crate::tcp_session) request: Vec<u8>,
    pub(in crate::tcp_session) result: OpenResult,
}

type OpenResult = oneshot::Sender<io::Result<MultiplexSession>>;

struct ClientDriver {
    low_entropy: bool,
    max_payload: usize,
    sessions: HashMap<u32, LogicalSession>,
    retired: HashMap<u32, Instant>,
    output: mpsc::Sender<Outgoing>,
    events: mpsc::Sender<WorkerEvent>,
    worker_events: mpsc::Receiver<WorkerEvent>,
    workers: JoinSet<()>,
    next_generation: u64,
}

struct LogicalSession {
    next_receive: u32,
    next_send: u32,
    stage: Stage,
}

enum Stage {
    Opening(OpenResult),
    SocksReply { result: OpenResult, bytes: Vec<u8> },
    Forwarding(Worker),
}

struct Worker {
    generation: u64,
    input: mpsc::Sender<Vec<u8>>,
    close: oneshot::Sender<()>,
}

struct WorkerEvent {
    id: u32,
    generation: u64,
    event: ApplicationOutput,
}

enum ApplicationOutput {
    Data(Vec<u8>),
    Finished,
}

impl ClientDriver {
    fn new(output: mpsc::Sender<Outgoing>) -> Self {
        let (events, worker_events) = mpsc::channel(CARRIER_QUEUE);
        Self {
            low_entropy: false,
            max_payload: MAX_DATA,
            sessions: HashMap::new(),
            retired: HashMap::new(),
            output,
            events,
            worker_events,
            workers: JoinSet::new(),
            next_generation: 0,
        }
    }

    async fn run(
        mut self,
        mut carrier: impl AsyncRead + Unpin,
        mut reader: tcp_carrier::RecordReader,
        mut requested: mpsc::Receiver<Open>,
        responses: Arc<Mutex<ReplayWindow>>,
    ) -> io::Result<()> {
        let mut pending = None;
        let mut buffer = Vec::new();
        let mut first = true;
        let mut closing = None;
        let mut reap = time::interval_at(time::Instant::now() + REAP_INTERVAL, REAP_INTERVAL);
        reap.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let can_read = pending.is_none();
            tokio::select! {
                request = requested.recv(), if closing.is_none() => {
                    if let Some(request) = request {
                        self.open(request).await?;
                    } else {
                        for (id, session) in std::mem::take(&mut self.sessions) {
                            self.local_close(id, session, None).await?;
                        }
                        pending.take();
                        // Let the peer finish the logical closes before sending TCP EOF.
                        closing = Some(time::Instant::now() + CLOSE_TIMEOUT);
                    }
                }
                _ = async {
                    if let Some(deadline) = closing {
                        time::sleep_until(deadline).await;
                    }
                }, if closing.is_some() => break,
                Some(message) = self.worker_events.recv() => {
                    self.application_output(message, &mut pending).await?;
                }
                finished = self.workers.join_next(), if !self.workers.is_empty() => {
                    if let Some(Err(error)) = finished {
                        return Err(io::Error::other(error));
                    }
                }
                _ = flush_pending(&mut pending), if !can_read => {}
                frame = read_until(&mut carrier, &mut buffer, |input, minute| {
                    reader.decode(input, minute)
                }), if can_read => {
                    let frame = match frame {
                        Ok(frame) => frame,
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof && buffer.is_empty() => break,
                        Err(error) => return Err(error),
                    };
                    if first {
                        self.admit_first(&responses, &buffer, &frame)?;
                        first = false;
                    }
                    buffer.drain(..frame.consumed);
                    self.input(frame, &mut pending).await?;
                }
                _ = reap.tick() => self.reap().await?,
            }
        }
        self.workers.shutdown().await;
        Ok(())
    }

    fn admit_first(
        &self,
        responses: &Mutex<ReplayWindow>,
        bytes: &[u8],
        frame: &Record,
    ) -> io::Result<()> {
        let id = frame.metadata.session_id;
        let response = match frame.metadata.kind {
            SegmentKind::Session {
                control: SessionControl::OpenResponse,
                ..
            } => true,
            SegmentKind::Session {
                control: SessionControl::CloseRequest,
                ..
            } => frame.payload.is_empty(),
            _ => false,
        };
        if !(self.sessions.contains_key(&id) || self.retired.contains_key(&id))
            || frame.metadata.sequence != 0
            || !response
        {
            return Err(invalid_session());
        }
        let prefix = *bytes
            .first_chunk::<PREFIX_LEN>()
            .ok_or_else(invalid_session)?;
        reserve_response(responses, prefix)
    }

    async fn open(&mut self, request: Open) -> io::Result<()> {
        if request.result.is_closed() {
            return Ok(());
        }
        let id = loop {
            let id = random_session_id()?;
            if !self.sessions.contains_key(&id) && !self.retired.contains_key(&id) {
                break id;
            }
        };
        let mut session = LogicalSession {
            next_receive: 0,
            next_send: 0,
            stage: Stage::Opening(request.result),
        };
        let mut application = request.request;
        let piggybacked = if !self.low_entropy && application.len() <= MAX_OPEN_PAYLOAD {
            std::mem::take(&mut application)
        } else {
            Vec::new()
        };
        session
            .write(
                &self.output,
                id,
                control_kind(SessionControl::OpenRequest),
                piggybacked,
            )
            .await?;
        for chunk in application.chunks(MAX_DATA) {
            session
                .write_data(&self.output, id, chunk.to_vec(), self.max_payload)
                .await?;
        }
        self.sessions.insert(id, session);
        Ok(())
    }

    async fn input(&mut self, record: Record, pending: &mut Option<Pending>) -> io::Result<()> {
        let metadata = record.metadata;
        let id = metadata.session_id;
        let Some(mut session) = self.sessions.remove(&id) else {
            if self.retired.contains_key(&id) {
                return Ok(());
            }
            return match metadata.kind {
                SegmentKind::Data {
                    direction: DataDirection::ServerToClient,
                    acknowledged_before,
                    ..
                } => {
                    let mut metadata = metadata;
                    metadata.kind = control_kind(SessionControl::CloseRequest);
                    metadata.sequence = acknowledged_before;
                    metadata.payload_len = 0;
                    metadata.suffix_padding = 0;
                    metadata.minute = current_minute()?;
                    enqueue(
                        &self.output,
                        Outgoing {
                            low_entropy: false,
                            metadata,
                            payload: Vec::new(),
                        },
                    )
                    .await
                }
                SegmentKind::Session {
                    control: SessionControl::CloseRequest | SessionControl::CloseResponse,
                    ..
                } => Ok(()),
                _ => Err(invalid_session()),
            };
        };
        match metadata.kind {
            SegmentKind::Session {
                control: SessionControl::OpenResponse,
                status,
            } => {
                if !matches!(session.stage, Stage::Opening(_)) {
                    return Err(invalid_session());
                }
                session.receive_sequence(metadata.sequence)?;
                if status != 0 {
                    self.local_close(id, session, Some(session_closed(status)))
                        .await?;
                } else {
                    self.socks_reply(id, session, record.payload).await?;
                }
            }
            SegmentKind::Data {
                direction: DataDirection::ServerToClient,
                ..
            } => {
                session.receive_sequence(metadata.sequence)?;
                match &session.stage {
                    Stage::Opening(_) => return Err(invalid_session()),
                    Stage::SocksReply { .. } => {
                        self.socks_reply(id, session, record.payload).await?
                    }
                    Stage::Forwarding(worker) => {
                        if let Err(mpsc::error::TrySendError::Full(payload)) =
                            worker.input.try_send(record.payload)
                        {
                            *pending = Some(Pending {
                                id,
                                input: worker.input.clone(),
                                payload,
                            });
                        }
                        self.sessions.insert(id, session);
                    }
                }
            }
            SegmentKind::Session {
                control: SessionControl::CloseRequest,
                status,
            } if record.payload.is_empty() => {
                session
                    .write(
                        &self.output,
                        id,
                        control_kind(SessionControl::CloseResponse),
                        Vec::new(),
                    )
                    .await?;
                self.local_close(id, session, Some(session_closed(status)))
                    .await?;
            }
            SegmentKind::Session {
                control: SessionControl::CloseResponse,
                status,
            } if record.payload.is_empty() => {
                self.retire(id, session.stage, Some(session_closed(status)));
            }
            _ => return Err(invalid_session()),
        }
        Ok(())
    }

    async fn socks_reply(
        &mut self,
        id: u32,
        mut session: LogicalSession,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        let previous = session.stage;
        let (result, bytes) = match previous {
            Stage::Opening(result) => (result, payload),
            Stage::SocksReply { result, mut bytes } => {
                bytes.extend_from_slice(&payload);
                (result, bytes)
            }
            Stage::Forwarding(_) => return Err(invalid_session()),
        };
        match decode_reply(&bytes) {
            Ok(Some((bound_address, consumed))) => {
                let (stream, worker) = async_io::duplex(2 * MAX_DATA);
                if result
                    .send(Ok(MultiplexSession {
                        bound_address,
                        stream,
                    }))
                    .is_err()
                {
                    self.close_output(id, &mut session.next_send).await?;
                    self.retired.insert(id, Instant::now());
                    return Ok(());
                }
                session.stage = Stage::Forwarding(self.forward(id, worker, bytes, consumed));
                self.sessions.insert(id, session);
            }
            Ok(None) => {
                session.stage = Stage::SocksReply { result, bytes };
                self.sessions.insert(id, session);
            }
            Err(error) => {
                let _ = result.send(Err(error));
                self.close_output(id, &mut session.next_send).await?;
                self.retired.insert(id, Instant::now());
            }
        }
        Ok(())
    }

    fn forward(
        &mut self,
        id: u32,
        application: DuplexStream,
        initial: Vec<u8>,
        offset: usize,
    ) -> Worker {
        let generation = self.next_generation;
        self.next_generation = generation.wrapping_add(1);
        let (input, received) = mpsc::channel(SESSION_QUEUE);
        let (close, mut closed) = oneshot::channel();
        let events = self.events.clone();
        self.workers.spawn(async move {
            let notify = |event| async {
                events
                    .send(WorkerEvent {
                        id,
                        generation,
                        event,
                    })
                    .await
                    .map_err(io::Error::other)
            };
            let work = relay_application(application, received, &initial[offset..], |data| {
                notify(ApplicationOutput::Data(data))
            });
            tokio::pin!(work);
            tokio::select! {
                biased;
                _ = &mut closed => { let _ = timeout(CLOSE_TIMEOUT, &mut work).await; }
                _ = &mut work => {
                    tokio::select! {
                        _ = closed => {}
                        _ = notify(ApplicationOutput::Finished) => {}
                    }
                }
            }
        });
        Worker {
            generation,
            input,
            close,
        }
    }

    async fn application_output(
        &mut self,
        message: WorkerEvent,
        pending: &mut Option<Pending>,
    ) -> io::Result<()> {
        let id = message.id;
        let Some(session) = self.sessions.get_mut(&id) else {
            return Ok(());
        };
        if !matches!(&session.stage, Stage::Forwarding(worker) if worker.generation == message.generation)
        {
            return Ok(());
        }
        match message.event {
            ApplicationOutput::Data(data) => {
                session
                    .write_data(&self.output, id, data, self.max_payload)
                    .await
            }
            ApplicationOutput::Finished => {
                if pending.as_ref().is_some_and(|record| record.id == id) {
                    pending.take();
                }
                if let Some(session) = self.sessions.remove(&id) {
                    self.local_close(id, session, None).await?;
                }
                Ok(())
            }
        }
    }

    async fn local_close(
        &mut self,
        id: u32,
        mut session: LogicalSession,
        failure: Option<io::Error>,
    ) -> io::Result<()> {
        self.retire(id, session.stage, failure);
        self.close_output(id, &mut session.next_send).await
    }

    async fn close_output(&self, id: u32, sequence: &mut u32) -> io::Result<()> {
        send_frame(
            &self.output,
            id,
            sequence,
            control_kind(SessionControl::CloseRequest),
            Vec::new(),
        )
        .await
    }

    fn retire(&mut self, id: u32, stage: Stage, failure: Option<io::Error>) {
        self.retired.insert(id, Instant::now());
        match stage {
            Stage::Opening(result) | Stage::SocksReply { result, .. } => {
                let _ = result.send(Err(failure.unwrap_or_else(carrier_closed)));
            }
            Stage::Forwarding(worker) => {
                let _ = worker.close.send(());
            }
        }
    }

    async fn reap(&mut self) -> io::Result<()> {
        self.retired.retain(|_, at| at.elapsed() < REAP_INTERVAL);
        let canceled: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(&id, session)| match &session.stage {
                Stage::Opening(result) | Stage::SocksReply { result, .. } if result.is_closed() => {
                    Some(id)
                }
                _ => None,
            })
            .collect();
        for id in canceled {
            if let Some(session) = self.sessions.remove(&id) {
                self.local_close(id, session, None).await?;
            }
        }
        Ok(())
    }
}

fn outbound_data() -> SegmentKind {
    SegmentKind::Data {
        direction: DataDirection::ClientToServer,
        acknowledged_before: 0,
        receive_window: 4096,
        fragment: 0,
        prefix_padding: 0,
    }
}

impl LogicalSession {
    async fn write_data(
        &mut self,
        output: &mpsc::Sender<Outgoing>,
        id: u32,
        bytes: Vec<u8>,
        max_payload: usize,
    ) -> io::Result<()> {
        for (fragment, payload) in data_chunks(bytes, max_payload) {
            let mut data = outbound_data();
            if let SegmentKind::Data {
                fragment: index, ..
            } = &mut data
            {
                *index = fragment;
            }
            self.write(output, id, data, payload).await?;
        }
        Ok(())
    }

    fn receive_sequence(&mut self, sequence: u32) -> io::Result<()> {
        if sequence != self.next_receive {
            return Err(invalid_session());
        }
        self.next_receive = self.next_receive.wrapping_add(1);
        Ok(())
    }

    async fn write(
        &mut self,
        output: &mpsc::Sender<Outgoing>,
        id: u32,
        kind: SegmentKind,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        send_frame(output, id, &mut self.next_send, kind, payload).await
    }
}

async fn send_frame(
    output: &mpsc::Sender<Outgoing>,
    id: u32,
    sequence: &mut u32,
    kind: SegmentKind,
    payload: Vec<u8>,
) -> io::Result<()> {
    let metadata = TcpMetadata {
        minute: current_minute()?,
        session_id: id,
        sequence: *sequence,
        payload_len: u16::try_from(payload.len()).map_err(io::Error::other)?,
        suffix_padding: 0,
        kind,
    };
    enqueue(
        output,
        Outgoing {
            metadata,
            payload,
            low_entropy: true,
        },
    )
    .await?;
    *sequence = sequence.wrapping_add(1);
    Ok(())
}

fn carrier_closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "Mieru multiplexed carrier closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn first_write_and_reads_wait_for_the_same_socks_refusal() {
        let (opens, mut requested) = mpsc::channel(1);
        let client = MultiplexClient { opens };
        let target = ConnectTarget::Socket("127.0.0.1:8080".parse().unwrap());
        let stream = client.connect_early(&target).unwrap();
        let (mut reader, mut writer) = async_io::split(stream);
        tokio::select! {
            biased;
            _ = reader.read_u8() => panic!("read completed before the first write"),
            _ = ready(()) => {}
        }
        assert!(matches!(
            requested.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let write = writer.write(b"first application bytes");
        tokio::pin!(write);
        let open = tokio::select! {
            biased;
            _ = &mut write => panic!("first write completed before the SOCKS reply"),
            open = requested.recv() => open.unwrap(),
        };
        let mut expected = encode_request(1, &target).unwrap();
        expected.extend_from_slice(b"first application bytes");
        assert_eq!(open.request, expected);
        let Err(refused) = decode_reply(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]) else {
            panic!("expected a SOCKS refusal");
        };
        assert!(open.result.send(Err(refused)).is_ok());
        assert_eq!(
            write.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        let read_error = reader.read_u8().await.unwrap_err();
        assert_eq!(
            read_error.to_string(),
            "server returned socks5 error code 5"
        );
    }

    async fn cancel_first_write() -> (EarlySession, Open) {
        let (opens, mut requested) = mpsc::channel(1);
        let client = MultiplexClient { opens };
        let target = ConnectTarget::Socket("127.0.0.1:8080".parse().unwrap());
        let mut stream = client.connect_early(&target).unwrap();
        let open = tokio::select! {
            biased;
            result = stream.write(b"ab") => panic!("write preceded the reply: {result:?}"),
            open = requested.recv() => open.unwrap(),
        };
        assert_eq!(
            &open.request[encode_request(1, &target).unwrap().len()..],
            b"ab"
        );
        (stream, open)
    }

    fn accept(open: Open) -> DuplexStream {
        let (stream, peer) = async_io::duplex(32);
        let session = MultiplexSession {
            bound_address: ConnectTarget::Socket((Ipv4Addr::UNSPECIFIED, 0).into()),
            stream,
        };
        assert!(open.result.send(Ok(session)).is_ok());
        peer
    }

    #[tokio::test]
    async fn canceled_first_write_cannot_credit_a_different_buffer() {
        for retry in [b"a".as_slice(), b"cd", b"", b"abc"] {
            let (mut stream, open) = cancel_first_write().await;
            let _peer = accept(open);
            assert_eq!(
                stream.write(retry).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                stream.flush().await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[tokio::test]
    async fn retry_or_flush_settles_a_canceled_first_write_exactly_once() {
        for flush in [false, true] {
            let (mut stream, open) = cancel_first_write().await;
            let mut peer = if flush {
                tokio::select! {
                    biased;
                    result = stream.flush() => panic!("flush preceded the reply: {result:?}"),
                    _ = ready(()) => {}
                }
                let peer = accept(open);
                stream.flush().await.unwrap();
                peer
            } else {
                let peer = accept(open);
                assert_eq!(stream.write(b"ab").await.unwrap(), 2);
                peer
            };
            stream.write_all(b"next").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"next");
        }
    }

    #[tokio::test]
    async fn opening_message_uses_the_pinned_piggyback_limit_and_data_order() {
        let (frames, mut wire) = mpsc::channel(4);
        let mut driver = ClientDriver::new(frames);
        let target = ConnectTarget::Socket("127.0.0.1:8080".parse().unwrap());
        let request = encode_request(1, &target).unwrap();
        for total in [MAX_OPEN_PAYLOAD, MAX_OPEN_PAYLOAD + 1, MAX_DATA + 123] {
            let (result, _waiting) = oneshot::channel();
            let mut bytes = request.clone();
            bytes.extend(std::iter::repeat_n(0x5a, total - bytes.len()));
            driver
                .open(Open {
                    request: bytes.clone(),
                    result,
                })
                .await
                .unwrap();
            let first = wire.recv().await.unwrap();
            assert_eq!(
                first.metadata.kind,
                control_kind(SessionControl::OpenRequest)
            );
            assert_eq!(first.metadata.sequence, 0);
            if total <= MAX_OPEN_PAYLOAD {
                assert_eq!(first.payload, bytes);
            } else {
                assert!(first.payload.is_empty());
                for (offset, chunk) in bytes.chunks(MAX_DATA).enumerate() {
                    let frame = wire.recv().await.unwrap();
                    assert_eq!(frame.metadata.session_id, first.metadata.session_id);
                    assert_eq!(frame.metadata.sequence as usize, offset + 1);
                    assert_eq!(frame.metadata.kind, outbound_data());
                    assert_eq!(frame.payload, chunk);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_late_first_response_to_a_canceled_open_keeps_the_sibling_live() {
        let (frames, mut wire) = mpsc::channel(4);
        let mut driver = ClientDriver::new(frames);
        let request = encode_request(
            1,
            &ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))),
        )
        .unwrap();
        let (result_a, canceled) = oneshot::channel();
        let (result_b, connected) = oneshot::channel();
        driver
            .open(Open {
                request: request.clone(),
                result: result_a,
            })
            .await
            .unwrap();
        driver
            .open(Open {
                request,
                result: result_b,
            })
            .await
            .unwrap();
        let a = wire.recv().await.unwrap().metadata.session_id;
        let b = wire.recv().await.unwrap().metadata.session_id;
        drop(canceled);
        driver.reap().await.unwrap();
        assert_eq!(wire.recv().await.unwrap().metadata.session_id, a);

        let minute = current_minute().unwrap();
        let opened = TcpMetadata {
            minute,
            session_id: a,
            sequence: 0,
            payload_len: 0,
            suffix_padding: 0,
            kind: control_kind(SessionControl::OpenResponse),
        };
        let late = Record {
            metadata: opened,
            payload: Vec::new(),
            consumed: 0,
            low_entropy: false,
        };
        let replay = Mutex::new(ReplayWindow::default());
        // The caller supplies the decoded authenticated record and its prefix.
        driver
            .admit_first(&replay, &[1; PREFIX_LEN], &late)
            .unwrap();
        let mut pending = None;
        driver.input(late, &mut pending).await.unwrap();
        assert!(!driver.sessions.contains_key(&a));

        driver
            .input(
                Record {
                    metadata: TcpMetadata {
                        session_id: b,
                        ..opened
                    },
                    payload: Vec::new(),
                    consumed: 0,
                    low_entropy: false,
                },
                &mut pending,
            )
            .await
            .unwrap();
        driver
            .input(
                Record {
                    metadata: TcpMetadata {
                        minute,
                        session_id: b,
                        sequence: 1,
                        payload_len: 10,
                        suffix_padding: 0,
                        kind: SegmentKind::Data {
                            direction: DataDirection::ServerToClient,
                            acknowledged_before: 0,
                            receive_window: 4096,
                            fragment: 0,
                            prefix_padding: 0,
                        },
                    },
                    payload: vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                    consumed: 0,
                    low_entropy: false,
                },
                &mut pending,
            )
            .await
            .unwrap();
        let session = connected.await.unwrap().unwrap();
        assert_eq!(
            session.bound_address(),
            &ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),)
        );
    }
}
