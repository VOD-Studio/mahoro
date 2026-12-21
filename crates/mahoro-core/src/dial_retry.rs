//! Bounded retries while opening the outbound for an inbound tunnel session.

use std::error::Error;
use std::future::Future;
use std::io;
use std::time::Duration;

use mahoro_common::backoff::Backoff;
use mahoro_common::notes;
use mahoro_dns::resolver::DnsError;
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_net::loopback::LoopbackRejection;
use tokio::time::{Instant, sleep, timeout_at};

const MAX_ATTEMPTS: u32 = 10;

#[derive(Debug)]
struct Committed(io::Error);

impl std::fmt::Display for Committed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for Committed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

/// A zero-byte handshake failure can be retried. Once any application byte
/// has been accepted, neither a short write nor a failed flush is replayable.
pub(crate) async fn write_handshake(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &[u8],
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let sent = writer.write(payload).await?;
    if sent == 0 {
        if !payload.is_empty() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        return writer.flush().await;
    }
    let committed = |error: io::Error| io::Error::new(error.kind(), Committed(error));
    writer
        .write_all(&payload[sent..])
        .await
        .map_err(committed)?;
    writer.flush().await.map_err(committed)
}

pub(crate) struct DialRetry {
    deadline: Instant,
    attempts: u32,
}

impl DialRetry {
    pub(crate) fn new() -> Self {
        Self {
            deadline: Instant::now() + DEFAULT_TCP_TIMEOUT,
            attempts: 0,
        }
    }

    /// Returns the established outbound or waits until another attempt is due.
    pub(crate) async fn attempt<T>(
        &mut self,
        establish: impl Future<Output = io::Result<T>> + Send,
        on_error: impl FnOnce(&io::Error) + Send,
    ) -> io::Result<Option<T>> {
        notes::number("dial", "attempt", u64::from(self.attempts) + 1);
        let error = match timeout_at(self.deadline, establish).await {
            Ok(Ok(outbound)) => {
                notes::mark("dial", "connected");
                return Ok(Some(outbound));
            }
            Ok(Err(error)) => error,
            Err(elapsed) => {
                let error = io::Error::from(elapsed);
                notes::mark("dial", "timeout");
                on_error(&error);
                return Err(error);
            }
        };
        notes::mark("dial", notes::error_code(&error));
        on_error(&error);
        if permanent(&error) {
            return Err(error);
        }
        let backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1), true);
        let delay = backoff.for_attempt(self.attempts);
        self.attempts += 1;
        if timeout_at(self.deadline, sleep(delay)).await.is_err() || self.attempts == MAX_ATTEMPTS {
            return Err(error);
        }
        Ok(None)
    }
}

fn permanent(error: &io::Error) -> bool {
    let mut cause: &(dyn Error + 'static) = error;
    loop {
        if cause.is::<Committed>()
            || cause.is::<LoopbackRejection>()
            || matches!(
                cause.downcast_ref::<DnsError>(),
                Some(
                    DnsError::NoAddresses(_) | DnsError::IpVersionMismatch | DnsError::Ipv6Disabled
                )
            )
        {
            return true;
        }
        let Some(next) = cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|error| error as &(dyn Error + 'static))
            .or_else(|| cause.source())
        else {
            return false;
        };
        cause = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn short_handshake_and_failed_flush_never_schedule_payload_replay() {
        use tokio::io::{AsyncReadExt, BufWriter, duplex};
        let (mut tx, mut rx) = duplex(2);
        let read = async move {
            let mut data = [0; 2];
            rx.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ab");
        };
        let (result, ()) = tokio::join!(write_handshake(&mut tx, b"abcd"), read);
        assert!(permanent(&result.unwrap_err()));
        let (tx, rx) = duplex(2);
        drop(rx);
        let mut buffered = BufWriter::new(tx);
        let error = write_handshake(&mut buffered, b"abcd").await.unwrap_err();
        assert!(permanent(&error));
    }

    #[test]
    fn permanent_failures_are_recognized_through_wrappers() {
        for error in [
            DnsError::IpVersionMismatch,
            DnsError::Ipv6Disabled,
            DnsError::NoAddresses("empty answer".into()),
        ] {
            let wrapped = io::Error::other(io::Error::other(DnsError::Shared(Arc::new(error))));
            assert!(permanent(&wrapped));
        }
        assert!(permanent(&io::Error::other(LoopbackRejection(
            "loopback".into()
        ))));
        assert!(!permanent(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
    }
}
