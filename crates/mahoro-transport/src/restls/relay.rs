use std::io;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, watch};

use super::records::{self, Direction, MAX_PLAINTEXT, Reader};
use super::script::{Command, Line};
use super::{ALERT, Established, HEADER_LEN, Session, send};
use crate::sing_mux::MuxStream;

#[expect(
    clippy::too_many_arguments,
    reason = "the relay takes ownership of the negotiated streams, record state and listener lifetime"
)]
pub(super) fn start(
    client: impl MuxStream + 'static,
    upstream: impl MuxStream + 'static,
    (client_records, upstream_records): (Reader, Reader),
    session: Session,
    state: Established,
    script: Arc<[Line]>,
    minimum: usize,
    listener_shutdown: Option<watch::Receiver<()>>,
) -> DuplexStream {
    let (proxy, plain) = tokio::io::duplex(32 * 1024);
    let (plain_read, plain_write) = tokio::io::split(plain);
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let (sequence, incoming) = watch::channel(0);
    let (respond, responses) = mpsc::channel(8);
    tokio::spawn(async move {
        let _upstream_write = upstream_write;
        let upload = Upload {
            records: client_records,
            session: session.clone(),
            finished: state.client_finished,
            first: state.first,
            sequence,
            respond,
        }
        .run(client_read, plain_write);
        let download = Download {
            records: upstream_records,
            session,
            counter: state.server_counter,
            script,
            minimum,
            incoming,
            responses,
        }
        .run(upstream_read, plain_read, client_write);
        let forwarding = async {
            tokio::pin!(upload, download);
            tokio::select! {
                result = &mut upload => {
                    if result.is_ok() {
                        let _ = download.await;
                    }
                }
                _ = &mut download => {
                    let _ = tokio::time::timeout(Duration::from_secs(1), upload).await;
                }
            }
        };
        if let Some(mut shutdown) = listener_shutdown {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {}
                () = forwarding => {}
            }
        } else {
            forwarding.await;
        }
    });
    proxy
}

struct Upload {
    records: Reader,
    session: Session,
    finished: Vec<u8>,
    first: Option<(Vec<u8>, Command)>,
    sequence: watch::Sender<u64>,
    respond: mpsc::Sender<u8>,
}

impl Upload {
    async fn run(
        mut self,
        mut client: impl AsyncRead + Unpin,
        mut plain: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut counter = 0_u64;
        loop {
            let (payload, command) = if let Some(first) = self.first.take() {
                first
            } else {
                let record = match self.records.next(&mut client).await {
                    Ok(record) if record[0] != ALERT => record,
                    Ok(_) => return plain.shutdown().await,
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        return plain.shutdown().await;
                    }
                    Err(error) => return Err(error),
                };
                let data = records::open(
                    &self.session,
                    Direction::ToServer,
                    counter,
                    &record,
                    &self.finished,
                )?;
                self.finished.clear();
                data
            };
            counter = counter.wrapping_add(1);
            self.sequence.send_replace(counter);
            let responses = command.responses();
            if responses != 0 && self.respond.send(responses).await.is_err() {
                return Ok(());
            }
            plain.write_all(&payload).await?;
        }
    }
}

struct Download {
    records: Reader,
    session: Session,
    counter: u64,
    script: Arc<[Line]>,
    minimum: usize,
    incoming: watch::Receiver<u64>,
    responses: mpsc::Receiver<u8>,
}

impl Download {
    async fn run(
        mut self,
        mut upstream: impl AsyncRead + Unpin,
        mut plain: impl AsyncRead + Unpin,
        mut client: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut length = 0;
        let mut consumed = 0;
        let mut buffer = vec![0; MAX_PLAINTEXT];
        let mut awaiting = None;
        let mut cover_open = true;
        let mut close_notify = Vec::new();
        loop {
            let sequence = *self.incoming.borrow_and_update();
            let paused = awaiting == Some(sequence) && self.incoming.has_changed().is_ok();
            if !paused && consumed < length {
                let (count, command) = self
                    .write(&mut client, &buffer[consumed..length], false)
                    .await?;
                consumed += count;
                awaiting = (command.responses() != 0).then_some(sequence);
                continue;
            }
            tokio::select! {
                Some(count) = self.responses.recv() => {
                    for _ in 0..count {
                        self.write(&mut client, &[], true).await?;
                    }
                }
                record = self.records.next(&mut upstream), if cover_open => {
                    match record {
                        Ok(record) if record.len() < 50 => close_notify.extend(record),
                        Ok(mut record) => {
                            self.set_nonce(&mut record);
                            send(&mut client, &record).await?;
                            self.counter = self.counter.wrapping_add(1);
                        }
                        Err(_) => cover_open = false,
                    }
                }
                _ = self.incoming.changed(), if paused => {}
                read = plain.read(&mut buffer), if consumed == length => {
                    length = read?;
                    consumed = 0;
                    if length == 0 {
                        if !close_notify.is_empty() {
                            self.set_nonce(&mut close_notify);
                            send(&mut client, &close_notify).await?;
                        }
                        return client.shutdown().await;
                    }
                }
            }
        }
    }

    async fn write(
        &mut self,
        client: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
        fake: bool,
    ) -> io::Result<(usize, Command)> {
        let (target, command) = self.script.get(self.counter as usize).map_or_else(
            || {
                (
                    data.len()
                        .max(self.minimum + rand::rng().random_range(0..100)),
                    Command::None,
                )
            },
            |line| (line.length(), line.command),
        );
        let max = MAX_PLAINTEXT - 12 - if self.session.parrot_gcm { 8 } else { 0 };
        let target = target.min(max);
        let length = target.min(data.len());
        let padding = if fake && target < 12 + self.minimum {
            self.minimum.min(max)
        } else {
            target - length
        };
        let record = records::seal(
            &self.session,
            Direction::ToClient,
            self.counter,
            &data[..length],
            padding,
            command,
            &[],
        );
        send(client, &record).await?;
        self.counter = self.counter.wrapping_add(1);
        Ok((length, command))
    }

    fn set_nonce(&self, record: &mut [u8]) {
        if self.session.parrot_gcm
            && let Some(nonce) = record.get_mut(HEADER_LEN..HEADER_LEN + 8)
        {
            nonce.copy_from_slice(&self.counter.wrapping_add(1).to_be_bytes());
        }
    }
}
