//! The TLS-shaped TCP records used by Simple Obfs.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngExt;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

const CHUNK_SIZE: usize = 16 * 1024;
const CLIENT_HELLO_BODY: usize = 212;
const CLIENT_EXTENSIONS_AFTER_SNI: usize = 66;
const APPLICATION_DATA: &[u8] = &[0x17, 0x03, 0x03];
const CIPHER_SUITES: &[u8] = &[
    0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
    0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
    0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
    0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
];
const CLIENT_EXTENSIONS: &[u8] = &[
    // EC point formats, supported groups, signature algorithms.
    0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d,
    0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02,
    0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
    0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    // Encrypt-then-MAC and extended master secret.
    0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
];

enum OutgoingHello {
    Client(String),
    Server,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Record {
    ClientTicket,
    ServerName,
    ServerFirstData,
    ApplicationData,
}

impl Record {
    fn prefix_len(self) -> usize {
        match self {
            Self::ClientTicket => 140,
            Self::ServerName => 7,
            Self::ServerFirstData => 105,
            Self::ApplicationData => 3,
        }
    }
}

enum Incoming {
    Header {
        record: Record,
        received: usize,
        length: u16,
    },
    Body {
        record: Record,
        remaining: usize,
    },
    ClientExtensions(usize),
}

impl Incoming {
    fn header(record: Record) -> Self {
        Self::Header {
            record,
            received: 0,
            length: 0,
        }
    }
}

pub struct TlsObfs<IO> {
    io: BufReader<IO>,
    incoming: Incoming,
    hello: Option<OutgoingHello>,
    outgoing: Vec<u8>,
    written: usize,
}

impl<IO: AsyncRead> TlsObfs<IO> {
    pub fn client(io: IO, host: &str) -> io::Result<Self> {
        if host.len() + CLIENT_HELLO_BODY >= usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple Obfs host is too long",
            ));
        }
        Ok(Self::new(
            io,
            Record::ServerFirstData,
            OutgoingHello::Client(host.to_owned()),
        ))
    }

    pub fn server(io: IO) -> Self {
        Self::new(io, Record::ClientTicket, OutgoingHello::Server)
    }

    fn new(io: IO, first_record: Record, hello: OutgoingHello) -> Self {
        Self {
            io: BufReader::new(io),
            incoming: Incoming::header(first_record),
            hello: Some(hello),
            outgoing: Vec::new(),
            written: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for TlsObfs<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut io = Pin::new(&mut this.io);
        loop {
            match &mut this.incoming {
                Incoming::Header {
                    record,
                    received,
                    length,
                } => {
                    let prefix = record.prefix_len();
                    let data = ready!(io.as_mut().poll_fill_buf(cx))?;
                    if data.is_empty() {
                        return Poll::Ready(if *received == 0 {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::UnexpectedEof.into())
                        });
                    }
                    let count = data.len().min(prefix + 2 - *received);
                    let length_start = prefix.saturating_sub(*received).min(count);
                    for &byte in &data[length_start..count] {
                        *length = (*length << 8) | u16::from(byte);
                    }
                    io.as_mut().consume(count);
                    *received += count;
                    if *received == prefix + 2 {
                        this.incoming = Incoming::Body {
                            record: *record,
                            remaining: usize::from(*length),
                        };
                    }
                }
                Incoming::Body { record, remaining } => {
                    if *remaining == 0 {
                        this.incoming = match record {
                            Record::ClientTicket => Incoming::header(Record::ServerName),
                            Record::ServerName => {
                                Incoming::ClientExtensions(CLIENT_EXTENSIONS_AFTER_SNI)
                            }
                            _ => Incoming::header(Record::ApplicationData),
                        };
                        continue;
                    }
                    let data = ready!(io.as_mut().poll_fill_buf(cx))?;
                    if data.is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let available = data.len().min(*remaining);
                    if *record == Record::ServerName {
                        *remaining -= available;
                        io.as_mut().consume(available);
                    } else {
                        let count = available.min(output.remaining());
                        output.put_slice(&data[..count]);
                        *remaining -= count;
                        io.as_mut().consume(count);
                        return Poll::Ready(Ok(()));
                    }
                }
                Incoming::ClientExtensions(remaining) => {
                    let data = ready!(io.as_mut().poll_fill_buf(cx))?;
                    if data.is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let count = data.len().min(*remaining);
                    io.as_mut().consume(count);
                    *remaining -= count;
                    if *remaining == 0 {
                        this.incoming = Incoming::header(Record::ApplicationData);
                    }
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TlsObfs<IO> {
    fn poll_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = Pin::new(self.io.get_mut());
        while self.written < self.outgoing.len() {
            let count = ready!(io.as_mut().poll_write(cx, &self.outgoing[self.written..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.outgoing.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsObfs<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_outgoing(cx))?;
        let max_payload = match &this.hello {
            Some(OutgoingHello::Client(host)) => {
                CHUNK_SIZE.min(usize::from(u16::MAX) - CLIENT_HELLO_BODY - host.len())
            }
            _ => CHUNK_SIZE,
        };
        let payload = &input[..input.len().min(max_payload)];
        match this.hello.take() {
            Some(OutgoingHello::Client(host)) => client_hello(&mut this.outgoing, &host, payload),
            Some(OutgoingHello::Server) => server_hello(&mut this.outgoing, payload),
            None => {
                this.outgoing.extend_from_slice(APPLICATION_DATA);
                append_length(&mut this.outgoing, payload.len());
                this.outgoing.extend_from_slice(payload);
            }
        }
        // The wrapper owns this chunk once queued. Flush completes a short socket write.
        if let Poll::Ready(result) = this.poll_outgoing(cx) {
            result?;
        }
        Poll::Ready(Ok(payload.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_outgoing(cx))?;
        Pin::new(this.io.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_outgoing(cx))?;
        Pin::new(this.io.get_mut()).poll_shutdown(cx)
    }
}

fn append_length(out: &mut Vec<u8>, length: usize) {
    out.extend_from_slice(&(length as u16).to_be_bytes());
}

fn append_random_and_session(out: &mut Vec<u8>, time: SystemTime) {
    let timestamp = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as u32);
    let mut random = [0u8; 60];
    rand::rng().fill(&mut random);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&random[..28]);
    out.push(32);
    out.extend_from_slice(&random[28..]);
}

fn client_hello(out: &mut Vec<u8>, host: &str, payload: &[u8]) {
    let variable_len = host.len() + payload.len();
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    append_length(out, CLIENT_HELLO_BODY + variable_len);
    out.extend_from_slice(&[0x01, 0x00]);
    append_length(out, CLIENT_HELLO_BODY - 4 + variable_len);
    out.extend_from_slice(&[0x03, 0x03]);
    append_random_and_session(out, mahoro_common::ntp::now());
    append_length(out, CIPHER_SUITES.len());
    out.extend_from_slice(CIPHER_SUITES);
    out.extend_from_slice(&[0x01, 0x00]);
    append_length(out, 79 + variable_len);
    out.extend_from_slice(&[0x00, 0x23]);
    append_length(out, payload.len());
    out.extend_from_slice(payload);
    out.extend_from_slice(&[0x00, 0x00]);
    append_length(out, host.len() + 5);
    append_length(out, host.len() + 3);
    out.push(0x00);
    append_length(out, host.len());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(CLIENT_EXTENSIONS);
}

fn server_hello(out: &mut Vec<u8>, payload: &[u8]) {
    const SUITE_AND_EXTENSIONS: &[u8] = &[
        0xcc, 0xa8, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x01, 0x00,
    ];
    out.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 91, 0x02, 0x00, 0x00, 87, 0x03, 0x03]);
    append_random_and_session(out, SystemTime::now());
    out.extend_from_slice(SUITE_AND_EXTENSIONS);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03]);
    append_length(out, payload.len());
    out.extend_from_slice(payload);
}
