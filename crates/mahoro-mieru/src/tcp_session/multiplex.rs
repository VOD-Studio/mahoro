mod stream;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{self, MissedTickBehavior, timeout};

use super::{
    CLOSE_TIMEOUT, ConnectTarget, HANDSHAKE_TIMEOUT, MAX_DATA, SessionRequest,
    SingleSessionListener, control_kind, current_minute, decode_request, invalid_session,
    read_until,
};
use crate::tcp_carrier::{Record, RecordWriter};
use crate::tcp_metadata::{SegmentKind, SessionControl, TcpMetadata};
use crate::tcp_mux::{ServerSessions, SessionInput, SessionOutput};
use crate::traffic::TrafficPattern;
pub use stream::SessionStream;

pub(super) const SESSION_QUEUE: usize = 16;
pub(super) const CARRIER_QUEUE: usize = 32;
pub(super) const REAP_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const SOCKS_SUCCESS: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

impl SingleSessionListener {
    /// Serves ordinary CONNECT sessions over one authenticated TCP carrier.
    /// The connector receives the account authenticated for that carrier and
    /// the requested target of each logical session.
    pub async fn serve_multiplexed<IO, UP, Dial, Dialed>(
        &self,
        carrier: IO,
        connect: Dial,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        UP: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn(Arc<str>, ConnectTarget) -> Dialed + Send + Sync + 'static,
        Dialed: Future<Output = io::Result<UP>> + Send + 'static,
    {
        let connect = Arc::new(connect);
        self.serve_carrier(carrier, move |username, request, payload| {
            let connect = Arc::clone(&connect);
            async move {
                let SessionRequest::Connect(target) = request else {
                    return Err(invalid_session());
                };
                payload.events.send(ApplicationEvent::Ready).await?;
                let upstream = connect(username, target).await?;
                relay_application(upstream, payload.incoming, &payload.initial, |data| {
                    payload.events.send(ApplicationEvent::Data(data))
                })
                .await
            }
        })
        .await
    }

    /// Serves CONNECT and UDP ASSOCIATE sessions over one authenticated TCP carrier.
    /// Each session receives its own stream after the synthetic SOCKS success reply.
    /// For UDP, use `tcp_session::udp::split` to exchange addressed datagrams.
    pub async fn serve_multiplexed_sessions<IO, Serve, Served>(
        &self,
        carrier: IO,
        serve: Serve,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        Serve: Fn(Arc<str>, SessionRequest, SessionStream) -> Served + Send + Sync + 'static,
        Served: Future<Output = io::Result<()>> + Send + 'static,
    {
        let serve = Arc::new(serve);
        self.serve_carrier(carrier, move |username, request, payload| {
            let serve = Arc::clone(&serve);
            async move {
                payload.events.send(ApplicationEvent::Ready).await?;
                serve(username, request, SessionStream::new(payload)).await
            }
        })
        .await
    }

    async fn serve_carrier<IO, Serve, Served>(
        &self,
        mut carrier: IO,
        serve: Serve,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        Serve: Fn(Arc<str>, SessionRequest, SessionPayload) -> Served + Send + Sync + 'static,
        Served: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut buffer = Vec::new();
        let (username, first) = timeout(
            HANDSHAKE_TIMEOUT,
            read_until(&mut carrier, &mut buffer, |input, minute| {
                self.admit_first(input, minute)
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mieru carrier authentication"))??;
        buffer.drain(..first.record.consumed);
        let (mut from_peer, to_peer) = async_io::split(carrier);
        let (output, outgoing) = mpsc::channel(CARRIER_QUEUE);
        let (events, mut worker_events) = mpsc::channel(CARRIER_QUEUE);
        let mut driver = Driver {
            username: username.into(),
            max_payload: self.profile.max_payload(false),
            serve: Arc::new(serve),
            sessions: ServerSessions::default(),
            workers: JoinSet::new(),
            active: HashMap::new(),
            next_generation: 0,
            events,
            output,
        };
        let (initial, mut reader, writer) = (first.record, first.reader, first.writer);
        let read_carrier = async move {
            let mut pending = None;
            driver.input(initial, &mut pending).await?;
            let mut reap = time::interval_at(time::Instant::now() + REAP_INTERVAL, REAP_INTERVAL);
            reap.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                let can_read = pending.is_none();
                tokio::select! {
                    // Let backpressure pause reads while output and worker
                    // cleanup continue.
                    message = worker_events.recv() => {
                        if let Some(message) = message {
                            driver.event(message, &mut pending).await?;
                        }
                    }
                    finished = driver.workers.join_next(), if !driver.workers.is_empty() => {
                        if let Some(Err(error)) = finished {
                            return Err(io::Error::other(error));
                        }
                    }
                    _ = flush_pending(&mut pending), if !can_read => {}
                    frame = read_until(&mut from_peer, &mut buffer, |input, minute| {
                        reader.decode(input, minute)
                    }), if can_read => {
                        let frame = match frame {
                            Ok(frame) => frame,
                            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && buffer.is_empty() => break,
                            Err(e) => return Err(e),
                        };
                        buffer.drain(..frame.consumed);
                        driver.input(frame, &mut pending).await?;
                    }
                    _ = reap.tick() => { driver.sessions.reap_closed(); }
                }
            }
            driver.workers.shutdown().await;
            Ok(())
        };
        tokio::try_join!(
            read_carrier,
            write_carrier(to_peer, writer, outgoing, &self.profile)
        )?;
        Ok(())
    }
}

struct Driver<Serve> {
    max_payload: usize,
    username: Arc<str>,
    serve: Arc<Serve>,
    sessions: ServerSessions,
    workers: JoinSet<()>,
    active: HashMap<u32, Worker>,
    next_generation: u64,
    events: mpsc::Sender<WorkerEvent>,
    output: mpsc::Sender<Outgoing>,
}

struct Worker {
    low_entropy: bool,
    generation: u64,
    input: mpsc::Sender<Vec<u8>>,
    close: oneshot::Sender<()>,
}

pub(super) struct Pending {
    pub(super) id: u32,
    pub(super) input: mpsc::Sender<Vec<u8>>,
    pub(super) payload: Vec<u8>,
}

struct WorkerEvent {
    id: u32,
    generation: u64,
    event: ApplicationEvent,
}

#[derive(Clone)]
struct WorkerEvents {
    id: u32,
    generation: u64,
    events: mpsc::Sender<WorkerEvent>,
}

struct SessionPayload {
    initial: Vec<u8>,
    incoming: mpsc::Receiver<Vec<u8>>,
    events: WorkerEvents,
}

impl WorkerEvents {
    async fn send(&self, event: ApplicationEvent) -> io::Result<()> {
        self.events
            .send(WorkerEvent {
                id: self.id,
                generation: self.generation,
                event,
            })
            .await
            .map_err(io::Error::other)
    }
}

enum ApplicationEvent {
    Ready,
    Data(Vec<u8>),
    Finished,
}

pub(super) struct Outgoing {
    pub(super) low_entropy: bool,
    pub(super) metadata: TcpMetadata,
    pub(super) payload: Vec<u8>,
}

impl<Serve, Served> Driver<Serve>
where
    Serve: Fn(Arc<str>, SessionRequest, SessionPayload) -> Served + Send + Sync + 'static,
    Served: Future<Output = io::Result<()>> + Send + 'static,
{
    async fn input(&mut self, record: Record, pending: &mut Option<Pending>) -> io::Result<()> {
        let client_low_entropy = record.low_entropy;
        match self.sessions.dispatch(record)? {
            Some(SessionInput::Open { id, payload }) => {
                self.send(id, SessionOutput::OpenResponse, Vec::new())
                    .await?;
                self.start(id, payload);
            }
            Some(SessionInput::Data { id, payload }) => {
                let Some(worker) = self.active.get_mut(&id) else {
                    return Ok(());
                };
                worker.low_entropy |= client_low_entropy;
                if let Err(mpsc::error::TrySendError::Full(payload)) =
                    worker.input.try_send(payload)
                {
                    *pending = Some(Pending {
                        id,
                        input: worker.input.clone(),
                        payload,
                    });
                }
            }
            Some(SessionInput::Close { id, control, .. }) => {
                self.stop(id);
                if control == SessionControl::CloseRequest {
                    self.send(id, SessionOutput::CloseResponse, Vec::new())
                        .await?;
                    self.send(id, SessionOutput::CloseRequest, Vec::new())
                        .await?;
                }
            }
            Some(SessionInput::UnregisteredData { id, sequence }) => {
                enqueue(
                    &self.output,
                    Outgoing {
                        low_entropy: false,
                        metadata: TcpMetadata {
                            minute: current_minute()?,
                            session_id: id,
                            sequence,
                            payload_len: 0,
                            suffix_padding: 0,
                            kind: control_kind(SessionControl::CloseRequest),
                        },
                        payload: Vec::new(),
                    },
                )
                .await?;
            }
            None => {}
        }
        Ok(())
    }

    fn start(&mut self, id: u32, initial: Vec<u8>) {
        let generation = self.next_generation;
        self.next_generation = generation.wrapping_add(1);
        let (input, received) = mpsc::channel(SESSION_QUEUE);
        let (close, mut closed) = oneshot::channel();
        self.active.insert(
            id,
            Worker {
                low_entropy: false,
                generation,
                input,
                close,
            },
        );
        let serve = Arc::clone(&self.serve);
        let username = Arc::clone(&self.username);
        let events = WorkerEvents {
            id,
            generation,
            events: self.events.clone(),
        };
        self.workers.spawn(async move {
            let work = run_session(initial, received, username, serve, &events);
            tokio::pin!(work);
            tokio::select! {
                biased;
                _ = &mut closed => { let _ = timeout(CLOSE_TIMEOUT, &mut work).await; }
                _ = &mut work => {
                    tokio::select! {
                        _ = closed => {}
                        _ = events.send(ApplicationEvent::Finished) => {}
                    }
                }
            }
        });
    }

    fn stop(&mut self, id: u32) {
        if let Some(worker) = self.active.remove(&id) {
            let _ = worker.close.send(());
        }
    }

    async fn event(
        &mut self,
        message: WorkerEvent,
        pending: &mut Option<Pending>,
    ) -> io::Result<()> {
        let id = message.id;
        if !self
            .active
            .get(&id)
            .is_some_and(|worker| worker.generation == message.generation)
        {
            return Ok(());
        }
        match message.event {
            ApplicationEvent::Ready => self.send_data(id, SOCKS_SUCCESS.to_vec()).await,
            ApplicationEvent::Data(payload) => self.send_data(id, payload).await,
            ApplicationEvent::Finished => {
                self.stop(id);
                if pending.as_ref().is_some_and(|item| item.id == id) {
                    pending.take();
                }
                self.send(id, SessionOutput::CloseRequest, Vec::new()).await
            }
        }
    }

    async fn send_data(&mut self, id: u32, payload: Vec<u8>) -> io::Result<()> {
        // Server data stays ordinary until this specific logical session sent
        // a low entropy data record. Other sessions on the carrier are independent.
        let low_entropy = self
            .active
            .get(&id)
            .is_some_and(|worker| worker.low_entropy);
        let max_payload = if low_entropy {
            self.max_payload
        } else {
            MAX_DATA
        };
        for (fragment, payload) in data_chunks(payload, max_payload) {
            let kind = SessionOutput::Data {
                payload_len: u16::try_from(payload.len()).map_err(io::Error::other)?,
                receive_window: 4096,
            };
            let mut metadata = self.sessions.prepare_output(id, current_minute()?, kind)?;
            if let SegmentKind::Data {
                fragment: index, ..
            } = &mut metadata.kind
            {
                *index = fragment;
            }
            enqueue(
                &self.output,
                Outgoing {
                    metadata,
                    payload,
                    low_entropy,
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn send(&mut self, id: u32, kind: SessionOutput, payload: Vec<u8>) -> io::Result<()> {
        let metadata = self.sessions.prepare_output(id, current_minute()?, kind)?;
        enqueue(
            &self.output,
            Outgoing {
                metadata,
                payload,
                low_entropy: false,
            },
        )
        .await
    }
}

/// The 32-bit mode is four bytes short of encoding a complete 32 KiB PDU.
pub(super) fn data_chunks(
    mut payload: Vec<u8>,
    max_payload: usize,
) -> impl Iterator<Item = (u8, Vec<u8>)> {
    debug_assert!(payload.len() <= MAX_DATA && max_payload >= MAX_DATA - 4);
    let tail = (payload.len() > max_payload).then(|| payload.split_off(max_payload));
    std::iter::once((u8::from(tail.is_some()), payload)).chain(tail.map(|bytes| (0, bytes)))
}

pub(super) async fn flush_pending(pending: &mut Option<Pending>) {
    if let Some(item) = pending.as_ref() {
        let permit = item.input.clone().reserve_owned().await;
        if let (Some(item), Ok(permit)) = (pending.take(), permit) {
            permit.send(item.payload);
        }
    }
}

pub(super) async fn enqueue(output: &mpsc::Sender<Outgoing>, frame: Outgoing) -> io::Result<()> {
    output
        .send(frame)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mieru carrier writer"))
}

pub(super) async fn write_carrier(
    mut carrier: impl AsyncWrite + Unpin,
    mut cipher: RecordWriter,
    mut outgoing: mpsc::Receiver<Outgoing>,
    profile: &TrafficPattern,
) -> io::Result<()> {
    let mut buffer = Vec::new();
    let mut first_write = true;
    while let Some(frame) = outgoing.recv().await {
        buffer.clear();
        cipher.append_profiled(
            &mut buffer,
            frame.metadata,
            &frame.payload,
            profile,
            frame.low_entropy,
        )?;
        let is_session = matches!(frame.metadata.kind, SegmentKind::Session { .. });
        profile
            .write_segment(&mut carrier, &buffer, is_session, first_write)
            .await?;
        first_write = false;
    }
    carrier.shutdown().await
}

async fn run_session<Serve, Served>(
    mut initial: Vec<u8>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    username: Arc<str>,
    serve: Arc<Serve>,
    events: &WorkerEvents,
) -> io::Result<()>
where
    Serve: Fn(Arc<str>, SessionRequest, SessionPayload) -> Served,
    Served: Future<Output = io::Result<()>>,
{
    let request = timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some((request, consumed)) = decode_request(&initial)? {
                initial.drain(..consumed);
                return Ok::<_, io::Error>(request);
            }
            let bytes = incoming.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "Mieru SOCKS request")
            })?;
            initial.extend_from_slice(&bytes);
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mieru SOCKS request"))??;
    serve(
        username,
        request,
        SessionPayload {
            initial,
            incoming,
            events: events.clone(),
        },
    )
    .await
}

pub(super) async fn relay_application<IO, Notify, Sent>(
    application: IO,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    initial: &[u8],
    notify: Notify,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Notify: Fn(Vec<u8>) -> Sent,
    Sent: Future<Output = io::Result<()>>,
{
    let (mut from_application, mut to_application) = async_io::split(application);
    let upload = async {
        to_application.write_all(initial).await?;
        while let Some(bytes) = incoming.recv().await {
            to_application.write_all(&bytes).await?;
        }
        to_application.shutdown().await
    };
    let download = async {
        let mut data = vec![0; MAX_DATA];
        loop {
            let bytes = from_application.read(&mut data).await?;
            if bytes == 0 {
                return Ok(());
            }
            notify(data[..bytes].to_vec()).await?;
        }
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[tokio::test]
    async fn cancellation_keeps_a_queued_input_until_the_session_can_receive_it() {
        let (input, mut received) = mpsc::channel(1);
        input.send(vec![1]).await.unwrap();
        let mut queued = Some(Pending {
            id: 1,
            input,
            payload: vec![2],
        });
        tokio::select! {
            biased;
            _ = flush_pending(&mut queued) => panic!("full queue accepted an extra payload"),
            _ = ready(()) => {}
        }
        assert_eq!(received.recv().await.unwrap(), [1]);
        flush_pending(&mut queued).await;
        assert!(queued.is_none());
        assert_eq!(received.recv().await.unwrap(), [2]);
    }

    #[tokio::test]
    async fn peer_close_bounds_cleanup_of_a_stalled_connector() {
        struct Hold(Arc<AtomicBool>);
        impl Drop for Hold {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let released = Arc::new(AtomicBool::new(false));
        let serve = {
            let released = Arc::clone(&released);
            move |_: Arc<str>, _: SessionRequest, payload: SessionPayload| {
                let hold = Hold(Arc::clone(&released));
                async move {
                    let _hold = hold;
                    payload.events.send(ApplicationEvent::Ready).await?;
                    pending::<io::Result<()>>().await
                }
            }
        };
        let (events, mut received) = mpsc::channel(1);
        let (output, _outgoing) = mpsc::channel(1);
        let mut driver = Driver {
            username: "fixture".into(),
            max_payload: MAX_DATA,
            serve: Arc::new(serve),
            sessions: ServerSessions::default(),
            workers: JoinSet::new(),
            active: HashMap::new(),
            next_generation: 0,
            events,
            output,
        };
        driver.start(1, vec![5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90]);
        let ready = timeout(CLOSE_TIMEOUT, received.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ready.event, ApplicationEvent::Ready));
        driver.stop(1);
        timeout(CLOSE_TIMEOUT * 2, driver.workers.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(released.load(Ordering::Relaxed));
    }
}
