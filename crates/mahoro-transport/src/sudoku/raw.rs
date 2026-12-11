//! Sudoku handshakes over a raw carrier, including table probing and fallback replay.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use mahoro_crypto::sudoku::canonical_key_seed;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

use super::RecordStream;
use super::kip::{self, ALL_FEATURES, ClientHello};
use super::obfs::{AsciiMode, ObfsStream, Table};

mod early;
mod legacy;

pub use early::{EarlyClient, EarlyServer};
pub use legacy::validate_legacy_path_root;
pub(crate) use legacy::{HTTPMASK_COVER_PATHS, random_cover_headers};

const MAX_PROBE_BYTES: usize = 64 * 1024;
const PROBE_CHUNK: usize = 4096;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Options {
    pub key: String,
    pub method: String,
    pub table_type: String,
    pub custom_table: String,
    pub custom_tables: Vec<String>,
    pub padding_min: i32,
    pub padding_max: i32,
    pub pure_downlink: bool,
    pub handshake_timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            key: String::new(),
            method: "chacha20-poly1305".to_owned(),
            table_type: String::new(),
            custom_table: String::new(),
            custom_tables: Vec::new(),
            padding_min: 10,
            padding_max: 30,
            pure_downlink: true,
            handshake_timeout: DEFAULT_TIMEOUT,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone)]
pub struct Config {
    options: Options,
    seed: String,
    tables: Vec<Table>,
}

pub type ClientStream<IO> = RecordStream<ObfsStream<IO>>;
pub type ServerStream<IO> = RecordStream<ObfsStream<PrefixedIo<IO>>>;

impl Config {
    pub fn new(mut options: Options, role: Role) -> io::Result<Self> {
        if options.key.is_empty() {
            return Err(invalid_input("key cannot be empty"));
        }
        if !matches!(
            options.method.as_str(),
            "aes-128-gcm" | "chacha20-poly1305" | "none"
        ) {
            return Err(invalid_input(format!(
                "invalid aead-method: {}, must be one of: aes-128-gcm, chacha20-poly1305, none",
                options.method
            )));
        }
        for (name, padding) in [
            ("padding-min", options.padding_min),
            ("padding-max", options.padding_max),
        ] {
            if !(0..=100).contains(&padding) {
                return Err(invalid_input(format!(
                    "{name} must be between 0 and 100, got {padding}"
                )));
            }
        }
        if options.padding_max < options.padding_min {
            return Err(invalid_input(format!(
                "padding-max ({}) must be >= padding-min ({})",
                options.padding_max, options.padding_min
            )));
        }
        if options.handshake_timeout.is_zero() {
            options.handshake_timeout = DEFAULT_TIMEOUT;
        }
        let mode = AsciiMode::parse(&options.table_type).map_err(|_| invalid_input(
            "table-type must be prefer_ascii, prefer_entropy, up_ascii_down_entropy, or up_entropy_down_ascii"
        ))?;
        let mut patterns = if options.custom_tables.is_empty() {
            vec![options.custom_table.clone()]
        } else {
            options.custom_tables.clone()
        };
        if matches!(role, Role::Server) && !mode.uplink_is_ascii && !patterns[0].trim().is_empty() {
            patterns.insert(0, String::new());
        }
        let seed = canonical_key_seed(&options.key).into_owned();
        let tables = Table::new_set(&seed, mode.canonical(), &patterns)?;
        Ok(Self {
            options,
            seed,
            tables,
        })
    }

    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> io::Result<ClientStream<IO>> {
        let (table, hint) = self.client_table()?;
        let obfs = ObfsStream::client(
            io,
            table,
            self.options.padding_min,
            self.options.padding_max,
            self.options.pure_downlink,
        );
        kip::client_handshake(
            obfs,
            &self.options.method,
            &self.options.key,
            ALL_FEATURES,
            hint,
        )
        .await
        .map(|(stream, _)| stream)
    }

    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<(ServerStream<IO>, [u8; 8]), Rejected<IO>> {
        self.accept_with_timeout(io, false, self.options.handshake_timeout)
            .await
    }

    /// Allows the tunneled handshake the same 15-second minimum as the reference.
    pub async fn accept_tunneled<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<(ServerStream<IO>, [u8; 8]), Rejected<IO>> {
        let timeout = self.options.handshake_timeout.max(Duration::from_secs(15));
        self.accept_with_timeout(io, false, timeout).await
    }

    /// Send the legacy HTTP request prefix and then negotiate Sudoku over the same carrier.
    pub async fn connect_legacy<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: IO,
        host: &str,
        path_root: &str,
    ) -> io::Result<ClientStream<IO>> {
        legacy::write_header(&mut io, host, path_root).await?;
        self.connect(io).await
    }

    /// Accept Sudoku with or without a legacy HTTP request prefix.
    pub async fn accept_legacy<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<(ServerStream<IO>, [u8; 8]), Rejected<IO>> {
        self.accept_with_timeout(io, true, self.options.handshake_timeout)
            .await
    }

    async fn accept_with_timeout<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: IO,
        legacy_mask: bool,
        timeout: Duration,
    ) -> Result<(ServerStream<IO>, [u8; 8]), Rejected<IO>> {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(Rejected {
                error: invalid_input("handshake timeout too large"),
                fallback: None,
            });
        };
        let mut probe = Vec::new();
        let mut mask = Vec::new();
        if legacy_mask {
            match timeout_at(deadline, legacy::read_header(&mut io, &mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(length)) => {
                    mask = probe;
                    probe = mask.split_off(length);
                }
                Ok(Err(error)) => return Err(Rejected::with_fallback(error, io, probe)),
                Err(_) => {
                    let mut error = timeout_error();
                    if legacy::looks_like_header(&probe) {
                        // The reference consumes the incomplete line on a read timeout.
                        probe.truncate(
                            probe
                                .iter()
                                .rposition(|&byte| byte == b'\n')
                                .map_or(0, |end| end + 1),
                        );
                        error =
                            io::Error::new(error.kind(), format!("invalid http header: {error}"));
                    }
                    return Err(Rejected::with_fallback(error, io, probe));
                }
            }
        }
        let table = match timeout_at(deadline, self.probe_table(&mut io, &mut probe))
            .await
            .unwrap_or_else(|_| Err(timeout_error()))
        {
            Ok(table) => table,
            Err(error) => {
                mask.append(&mut probe);
                return Err(Rejected::with_fallback(error, io, mask));
            }
        };

        let obfs = self.server_obfs(PrefixedIo::new(io, probe), table.clone(), true);
        let mut records =
            kip::server_records(obfs, &self.options.method, &self.seed).map_err(|error| {
                Rejected {
                    error,
                    fallback: None,
                }
            })?;
        let handshake = kip::server_handshake(&mut records, &self.seed, |obfs, hello| {
            let resolved = self.resolve_table(table, hello)?;
            if table != resolved {
                obfs.replace_server_table(
                    resolved.clone(),
                    self.options.padding_min,
                    self.options.padding_max,
                    self.options.pure_downlink,
                )?;
            }
            Ok(())
        });
        let error = match timeout_at(deadline, handshake).await {
            Ok(Ok(user_hash)) => {
                records.get_mut().stop_recording();
                return Ok((records, user_hash));
            }
            Ok(Err(error)) => error,
            Err(_) => timeout_error(),
        };
        let obfs = records.into_inner();
        let replay = obfs.buffered_and_recorded();
        let mut fallback = obfs.into_inner();
        fallback.prepend(replay);
        fallback.prepend(mask);
        Err(Rejected {
            error,
            fallback: Some(fallback),
        })
    }

    fn client_table(&self) -> io::Result<(Table, Option<u32>)> {
        if let [only] = self.tables.as_slice() {
            return Ok((only.clone(), None));
        }
        let mut random = [0; 1];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let table = &self.tables[usize::from(random[0]) % self.tables.len()];
        Ok((table.clone(), Some(table.hint())))
    }

    fn server_obfs<IO>(&self, io: IO, table: Table, record: bool) -> ObfsStream<IO> {
        ObfsStream::server(
            io,
            table,
            self.options.padding_min,
            self.options.padding_max,
            self.options.pure_downlink,
            record,
        )
    }

    fn resolve_table<'a>(
        &'a self,
        selected: &'a Table,
        hello: &ClientHello,
    ) -> io::Result<&'a Table> {
        let Some(hint) = hello.table_hint else {
            return Ok(selected);
        };
        if selected.hint() == hint {
            return Ok(selected);
        }
        let hinted = self
            .tables
            .iter()
            .find(|table| table.hint() == hint)
            .ok_or_else(|| invalid_data(format!("unknown table hint: {hint}")))?;
        if !hinted.is_ascii() || !selected.is_ascii() {
            return Err(invalid_data(format!(
                "table hint {hint} mismatches probed uplink table"
            )));
        }
        Ok(hinted)
    }

    async fn probe_table<'a>(
        &'a self,
        raw: &mut (impl AsyncRead + Unpin),
        probe: &mut Vec<u8>,
    ) -> io::Result<&'a Table> {
        if self.tables.len() > 255 {
            return Err(invalid_data(format!(
                "too many table candidates: {}",
                self.tables.len()
            )));
        }
        let mut candidates: Vec<_> = self.tables.iter().collect();
        let mut chunk = [0; PROBE_CHUNK];
        loop {
            if let [only] = candidates.as_slice() {
                return Ok(only);
            }
            let mut possible = Vec::new();
            for table in candidates {
                let obfs = self.server_obfs(probe.as_slice(), table.clone(), false);
                let mut records = kip::server_records(obfs, &self.options.method, &self.seed)?;
                let result = kip::read_client_hello(&mut records)
                    .await
                    .and_then(|hello| kip::validate_client_time(&hello));
                match result {
                    Ok(()) => return Ok(table),
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        possible.push(table)
                    }
                    Err(_) => {}
                }
            }
            if possible.is_empty() {
                return Err(invalid_data("handshake table selection failed"));
            }
            if probe.len() >= MAX_PROBE_BYTES {
                return Err(invalid_data(format!(
                    "handshake probe exceeded {MAX_PROBE_BYTES} bytes"
                )));
            }
            let n = raw.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            probe.extend_from_slice(&chunk[..n]);
            candidates = possible;
        }
    }
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Sudoku handshake timed out")
}

/// The rejected carrier can be forwarded to the listener's configured fallback.
pub struct Rejected<IO> {
    pub error: io::Error,
    pub fallback: Option<PrefixedIo<IO>>,
}

impl<IO> Rejected<IO> {
    fn with_fallback(error: io::Error, io: IO, prefix: Vec<u8>) -> Self {
        Self {
            error,
            fallback: Some(PrefixedIo::new(io, prefix)),
        }
    }
}

impl<IO> fmt::Debug for Rejected<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejected")
            .field("error", &self.error)
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

/// Presents consumed probe bytes ahead of the unread carrier.
pub struct PrefixedIo<IO> {
    io: IO,
    prefix: Bytes,
}

impl<IO> PrefixedIo<IO> {
    pub(crate) fn new(io: IO, prefix: Vec<u8>) -> Self {
        Self {
            io,
            prefix: Bytes::from(prefix),
        }
    }

    fn prepend(&mut self, prefix: Vec<u8>) {
        if prefix.is_empty() {
            return;
        }
        if self.prefix.is_empty() {
            self.prefix = Bytes::from(prefix);
        } else {
            let mut combined = BytesMut::with_capacity(prefix.len() + self.prefix.len());
            combined.extend_from_slice(&prefix);
            combined.extend_from_slice(&self.prefix);
            self.prefix = combined.freeze();
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.prefix.is_empty() {
            return Pin::new(&mut this.io).poll_read(cx, output);
        }
        let n = output.remaining().min(this.prefix.len());
        output.put_slice(&this.prefix[..n]);
        this.prefix.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
