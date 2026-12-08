//! HTTP/1.1 transport for VMess and VLESS. The first write is an HTTP request.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http::header::HeaderName;
use rand::seq::IndexedRandom;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

use crate::http_path::request_path;

#[derive(Clone, Debug, Default)]
pub struct Http1Options {
    pub method: String,
    pub paths: Vec<String>,
    pub headers: Vec<(String, Vec<String>)>,
}

impl Http1Options {
    fn request(&self, server: &str) -> io::Result<RequestHead> {
        let mut rng = rand::rng();
        let method = if self.method.is_empty() {
            http::Method::GET
        } else {
            http::Method::from_bytes(self.method.as_bytes())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
        };
        let path = self.paths.choose(&mut rng).map_or("/", String::as_str);
        let mut host = server;
        let mut headers = BTreeMap::new();
        let mut user_agent = "Go-http-client/1.1";
        for (key, values) in &self.headers {
            let Some(value) = values.choose(&mut rng) else {
                continue;
            };
            if key == "Host" {
                host = value;
            }
            // Request.Write emits its own authority and length for this first write.
            let name = match HeaderName::from_bytes(key.as_bytes()) {
                Ok(name) => name,
                Err(_) => continue,
            };
            match name.as_str() {
                "user-agent" => user_agent = value,
                "host" | "content-length" | "transfer-encoding" | "trailer" => {}
                key => {
                    headers.insert(canonical_name(key), value);
                }
            }
        }
        let host = request_host(host)?;
        let path = if method == http::Method::CONNECT && path.is_empty() {
            Cow::Borrowed(host.as_ref())
        } else {
            request_path(path)
        };
        let mut prefix = Vec::new();
        write!(prefix, "{method} {path} HTTP/1.1\r\nHost: {host}\r\n")?;
        if !user_agent.is_empty() {
            write!(prefix, "User-Agent: {}\r\n", header_value(user_agent))?;
        }
        let mut fields = Vec::new();
        for (name, value) in headers {
            write!(fields, "{name}: {}\r\n", header_value(value))?;
        }
        fields.extend_from_slice(b"\r\n");
        Ok(RequestHead { prefix, fields })
    }
}

fn canonical_name(name: &str) -> String {
    let mut uppercase = true;
    name.bytes()
        .map(|byte| {
            let output = if uppercase {
                byte.to_ascii_uppercase()
            } else {
                byte
            };
            uppercase = byte == b'-';
            char::from(output)
        })
        .collect()
}

fn header_value(value: &str) -> String {
    value
        .replace(['\r', '\n'], " ")
        .trim_matches([' ', '\t'])
        .to_owned()
}

fn request_host(host: &str) -> io::Result<Cow<'_, str>> {
    let mut host = Cow::Borrowed(host);
    if !host.is_ascii() {
        let (name, port) = host.rsplit_once(':').unwrap_or((&host, ""));
        let mut ascii = idna::domain_to_ascii(name)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if !port.is_empty() {
            ascii.push(':');
            ascii.push_str(port);
        }
        host = Cow::Owned(ascii);
    }
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&byte))
    {
        return Ok(Cow::Borrowed(""));
    }
    if host.starts_with('[')
        && let Some((address, port)) = host.split_once(']')
        && let Some((address, _)) = address.split_once('%')
    {
        return Ok(Cow::Owned(format!("{address}]{port}")));
    }
    Ok(host)
}

struct RequestHead {
    prefix: Vec<u8>,
    fields: Vec<u8>,
}

enum RequestState {
    Unsent(RequestHead),
    Sending(Bytes),
    Sent,
}

#[derive(Default)]
struct ResponseHead {
    line: Vec<u8>,
    status_read: bool,
    has_header: bool,
}

impl ResponseHead {
    fn finish_line(&mut self) -> io::Result<bool> {
        let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
        if !self.status_read {
            // The reference discards the status line and skips one MIME header block.
            self.status_read = true;
        } else if line.is_empty() {
            return Ok(true);
        } else {
            let value = if matches!(line.first(), Some(b' ' | b'\t')) && self.has_header {
                line
            } else {
                let colon = line.iter().position(|byte| *byte == b':').unwrap_or(0);
                let name = &line[..colon];
                if name.is_empty()
                    || name.starts_with(b" ")
                    || name.starts_with(b"\t")
                    || name
                        .split(|byte| *byte == b' ')
                        .any(|part| !part.is_empty() && HeaderName::from_bytes(part).is_err())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HTTP response header",
                    ));
                }
                self.has_header = true;
                &line[colon + 1..]
            };
            if !value
                .iter()
                .all(|byte| *byte == b'\t' || (*byte >= b' ' && *byte != 127))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid HTTP response header value",
                ));
            }
        }
        self.line.clear();
        Ok(false)
    }
}

pub struct Http1Stream<IO> {
    io: BufReader<IO>,
    request: RequestState,
    response: Option<ResponseHead>,
}

impl<IO: AsyncRead> Http1Stream<IO> {
    pub fn new(io: IO, server: &str, options: &Http1Options) -> io::Result<Self> {
        Ok(Self {
            io: BufReader::new(io),
            request: RequestState::Unsent(options.request(server)?),
            response: Some(ResponseHead::default()),
        })
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Http1Stream<IO> {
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
        while let Some(response) = &mut this.response {
            let data = ready!(io.as_mut().poll_fill_buf(cx))?;
            if data.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let newline = data.iter().position(|byte| *byte == b'\n');
            let end = newline.unwrap_or(data.len());
            response.line.extend_from_slice(&data[..end]);
            io.as_mut().consume(end + usize::from(newline.is_some()));
            if newline.is_some() && response.finish_line()? {
                this.response = None;
            }
        }
        io.poll_read(cx, output)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Http1Stream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if let RequestState::Unsent(head) = &mut this.request {
            write!(head.prefix, "Content-Length: {}\r\n", input.len())?;
            head.prefix.extend_from_slice(&head.fields);
            this.request = RequestState::Sending(Bytes::from(std::mem::take(&mut head.prefix)));
        }
        let mut io = Pin::new(this.io.get_mut());
        if let RequestState::Sending(header) = &mut this.request {
            while !header.is_empty() {
                let written = ready!(io.as_mut().poll_write(cx, header))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                header.advance(written);
            }
            this.request = RequestState::Sent;
        }
        io.poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.get_mut()).poll_shutdown(cx)
    }
}
