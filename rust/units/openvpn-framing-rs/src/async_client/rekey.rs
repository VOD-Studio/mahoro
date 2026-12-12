use std::io;
use std::time::Duration;

use rustls::ClientConnection;
use tokio::time::{Instant, timeout_at};

use crate::cipher_policy::CipherPolicy;
use crate::key_method::ClientRecord;
use crate::negotiation::{rekey_exchange, rekey_record};
use crate::push::PushStream;

use super::{AsyncClient, Carrier, InitialTls, SessionOptions};

const TOKEN_PROBE: Duration = Duration::from_millis(300);

impl<C: Carrier> AsyncClient<C> {
    /// Starts the next TLS and data epoch for a saved peer reset.
    /// Drain the previous TLS control data before calling. An error terminates
    /// this control exchange and the owner must close the carrier.
    pub async fn renegotiate(
        &mut self,
        fresh: ClientConnection,
        record: &ClientRecord<'_>,
        policy: &CipherPolicy<'_>,
        auth: &str,
        deadline: Instant,
    ) -> io::Result<()> {
        let reset = self.carrier.pending_peer_reset().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "no OpenVPN peer soft reset is pending",
            )
        })?;
        self.epochs.prepare_rekey(reset.received_at)?;
        timeout_at(deadline, async {
            self.carrier.respond_to_peer_reset().await?;
            self.tls = fresh;
            let sessions = self.carrier.session_ids();
            let previous = &self.negotiated.push;
            let record = rekey_record(record, previous);
            let mut tls = InitialTls {
                carrier: &mut self.carrier,
                tls: &mut self.tls,
                queued_data: &mut self.queued_data,
            };
            tls.handshake().await?;
            let (server, control) = tls.exchange_key_method(&record).await?;
            let established = Instant::now();
            let mut exchange = rekey_exchange(&record, previous, server, &control, sessions)?;
            let mut buffer = [0; 4096];
            let mut probes = 0;
            while !exchange.has_push_update() && (exchange.awaiting_continuation() || probes < 2) {
                let awaiting_continuation = exchange.awaiting_continuation();
                let read_until = if awaiting_continuation {
                    exchange
                        .auth_pending_timeout()
                        .map_or(deadline, |timeout| deadline.min(established + timeout))
                } else {
                    deadline.min(Instant::now() + TOKEN_PROBE)
                };
                match timeout_at(read_until, tls.read(&mut buffer)).await {
                    Ok(read) => {
                        exchange.input_control(&buffer[..read?])?;
                        probes += 1;
                    }
                    Err(_) => break,
                }
            }
            let new = exchange.finish(policy, auth, reset.key_id)?;
            let mut active_pushes = PushStream::default();
            active_pushes.input(&new.control_remainder)?;
            self.epochs.install(new.data, Instant::now().into_std())?;
            self.queued_reset = self.carrier.pending_peer_reset();
            self.active_pushes = active_pushes;
            self.negotiated = SessionOptions {
                push: new.push,
                cipher: new.cipher,
                auth_pending_timeout: new.auth_pending_timeout,
                control_remainder: new.control_remainder,
            };
            Ok(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "OpenVPN rekey deadline"))?
    }
}
