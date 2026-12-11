use std::io;
use std::ops::Range;

use tokio::io::{AsyncRead, AsyncReadExt};

const BUFFER_SIZE: usize = 4096;
const MAX_REQUEST_HEADER: usize = 32 * 1024;

#[derive(Default)]
pub(super) struct Head {
    pub bytes: Vec<u8>,
    cursor: usize,
}

impl Head {
    /// Read one HTTP line while keeping read-ahead bytes for the upgraded stream or fallback.
    pub async fn line(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        max_line: usize,
    ) -> io::Result<Range<usize>> {
        let start = self.cursor;
        let mut cursor = start;
        let limit = start.saturating_add(max_line);
        let mut chunk = [0u8; BUFFER_SIZE];
        loop {
            let end = self.bytes.len().min(limit);
            if let Some(newline) = self.bytes[cursor..end].iter().position(|&b| b == b'\n') {
                self.cursor = cursor + newline + 1;
                return Ok(start..self.cursor);
            }
            if end == limit {
                return Err(invalid_http("bufio: buffer full"));
            }
            cursor = end;
            let count = chunk.len().min(limit - end);
            let count = io.read(&mut chunk[..count]).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.bytes.extend_from_slice(&chunk[..count]);
        }
    }

    pub async fn request(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<Option<usize>> {
        let mut sniff = [0; 4];
        while self.bytes.len() < sniff.len() {
            let count = io.read(&mut sniff[self.bytes.len()..]).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.bytes
                .extend_from_slice(&sniff[self.bytes.len()..][..count]);
        }
        if !matches!(
            &self.bytes[..4],
            b"GET " | b"POST" | b"HEAD" | b"PUT " | b"OPTI" | b"PATC" | b"DELE"
        ) {
            return Ok(None);
        }
        let line = self.request_line(io).await?;
        if request_line(trim_request_line(&self.bytes[line])).is_none() {
            return Err(invalid_http("invalid request line"));
        }
        loop {
            let line = self.request_line(io).await?;
            if trim_request_line(&self.bytes[line]).is_empty() {
                return Ok(Some(self.cursor));
            }
        }
    }

    async fn request_line(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<Range<usize>> {
        let start = self.cursor;
        let line = self.line(io, BUFFER_SIZE).await;
        let end = line.as_ref().map_or_else(
            |_| self.bytes.len().min(start + BUFFER_SIZE),
            |line| line.end,
        );
        if end > MAX_REQUEST_HEADER {
            // Mihomo's recorder omits the line that exceeded its aggregate header limit.
            self.bytes.drain(start..end);
            return Err(invalid_http("http header too large"));
        }
        line
    }

    pub fn take_read_ahead(mut self) -> Vec<u8> {
        self.bytes.split_off(self.cursor)
    }

    pub fn take_after_server_upgrade(mut self, header_end: usize) -> Vec<u8> {
        let mut read = 0;
        let mut start = 0;
        for line in self.bytes[..header_end].split_inclusive(|&byte| byte == b'\n') {
            let end = start + line.len();
            if end > read {
                // The Go upgrader consumes from the replay prefix using a 4096-byte
                // reader and discards any data still in that reader after replying 101.
                read = self.bytes.len().min(start + BUFFER_SIZE);
            }
            start = end;
        }
        self.bytes.split_off(read)
    }
}

pub(super) fn strip_line_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

pub(super) fn trim_request_line(mut line: &[u8]) -> &[u8] {
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line = &line[..line.len() - 1];
    }
    line
}

pub(super) fn request_line(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut fields = line.splitn(3, |&byte| byte == b' ');
    Some((fields.next()?, fields.next()?, fields.next()?))
}

pub(super) fn version(bytes: &[u8]) -> Option<(u32, u32)> {
    let version = bytes.strip_prefix(b"HTTP/")?;
    let version = str::from_utf8(version).ok()?;
    let (major, minor) = version.split_once('.')?;
    if !major.bytes().all(|byte| byte.is_ascii_digit())
        || !minor.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

pub(super) fn header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&byte| byte == b':')?;
    Some((trim_ows(&line[..colon]), trim_ows(&line[colon + 1..])))
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let trim = |&byte: &u8| byte == b' ' || byte == b'\t';
    let start = bytes.iter().take_while(|byte| trim(byte)).count();
    let bytes = &bytes[start..];
    let trailing = bytes.iter().rev().take_while(|byte| trim(byte)).count();
    &bytes[..bytes.len() - trailing]
}

pub(super) fn invalid_http(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
