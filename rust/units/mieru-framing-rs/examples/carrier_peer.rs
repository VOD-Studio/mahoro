//! Loopback-only peer for the pinned Go encrypted carrier regression.

use std::env;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::{Duration, SystemTime};

use mieru_framing_rs::tcp_carrier::{self, Record, RecordReader, RecordWriter, ServerKeys};
use mieru_framing_rs::tcp_metadata::{DataDirection, SegmentKind, SessionControl, TcpMetadata};

const USERNAME: &str = "loopback-user";
const PASSWORD: &[u8] = b"fixture-password";
const SESSION_ID: u32 = 0x4a61c392;
const REQUEST: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
const REPLY: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let [_, role, port, key_minute] = args.as_slice() else {
        return Err("expected role, loopback port and key minute".into());
    };
    let address = (Ipv4Addr::LOCALHOST, port.parse()?);
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut carrier = Carrier {
        stream,
        input: Vec::new(),
        output: Vec::new(),
    };
    let key_minute = key_minute.parse()?;
    match role.as_str() {
        "client" => client(&mut carrier, key_minute)?,
        "server" => server(&mut carrier, key_minute)?,
        _ => return Err("fixture role must be client or server".into()),
    }
    Ok(())
}

fn client(carrier: &mut Carrier, key_minute: u32) -> io::Result<()> {
    use DataDirection::{ClientToServer, ServerToClient};
    use SessionControl::{CloseRequest, CloseResponse, OpenRequest, OpenResponse};

    let (mut reader, mut writer) = tcp_carrier::client(USERNAME, PASSWORD, key_minute)?;
    carrier.send(&mut writer, control(OpenRequest), 0, REQUEST)?;
    carrier.expect(&mut reader, control(OpenResponse), 0, b"")?;
    carrier.expect(&mut reader, data(ServerToClient), 1, REPLY)?;
    let payload = ordinary_data();
    carrier.send(&mut writer, data(ClientToServer), 1, &payload)?;
    carrier.expect(&mut reader, data(ServerToClient), 2, &payload)?;
    carrier.send(&mut writer, control(CloseRequest), 2, b"")?;
    carrier.expect(&mut reader, control(CloseResponse), 3, b"")
}

fn server(carrier: &mut Carrier, key_minute: u32) -> io::Result<()> {
    use DataDirection::{ClientToServer, ServerToClient};
    use SessionControl::{CloseRequest, CloseResponse, OpenRequest, OpenResponse};

    let keys = ServerKeys::new(USERNAME, PASSWORD, key_minute)?;
    let initial = carrier.read_until(|input, minute| keys.accept(input, minute))?;
    carrier.check(initial.record, control(OpenRequest), 0, REQUEST)?;
    let (mut reader, mut writer) = (initial.reader, initial.writer);
    carrier.send(&mut writer, control(OpenResponse), 0, b"")?;
    carrier.send(&mut writer, data(ServerToClient), 1, REPLY)?;
    let payload = ordinary_data();
    carrier.expect(&mut reader, data(ClientToServer), 1, &payload)?;
    carrier.send(&mut writer, data(ServerToClient), 2, &payload)?;
    carrier.expect(&mut reader, control(CloseRequest), 2, b"")?;
    carrier.send(&mut writer, control(CloseResponse), 3, b"")
}

struct Carrier {
    stream: TcpStream,
    input: Vec<u8>,
    output: Vec<u8>,
}

impl Carrier {
    fn read_until<T>(
        &mut self,
        mut decode: impl FnMut(&[u8], u32) -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        let mut incoming = [0; 4096];
        loop {
            if let Some(value) = decode(&self.input, current_minute()?)? {
                return Ok(value);
            }
            let read = self.stream.read(&mut incoming)?;
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TCP record"));
            }
            self.input.extend_from_slice(&incoming[..read]);
        }
    }

    fn expect(
        &mut self,
        reader: &mut RecordReader,
        kind: SegmentKind,
        sequence: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let record = self.read_until(|input, minute| reader.decode(input, minute))?;
        self.check(record, kind, sequence, payload)
    }

    fn check(
        &mut self,
        record: Record,
        kind: SegmentKind,
        sequence: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let same_kind = match (kind, record.metadata.kind) {
            (
                SegmentKind::Data { direction, .. },
                SegmentKind::Data {
                    direction: peer, ..
                },
            ) => direction == peer,
            _ => kind == record.metadata.kind,
        };
        if !same_kind
            || record.metadata.session_id != SESSION_ID
            || record.metadata.sequence != sequence
            || record.payload != payload
        {
            return Err(io::Error::other(format!(
                "unexpected peer record {:?} with {} payload bytes",
                record.metadata,
                record.payload.len()
            )));
        }
        self.input.drain(..record.consumed);
        Ok(())
    }

    fn send(
        &mut self,
        writer: &mut RecordWriter,
        kind: SegmentKind,
        sequence: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let metadata = TcpMetadata {
            minute: current_minute()?,
            session_id: SESSION_ID,
            sequence,
            payload_len: u16::try_from(payload.len()).map_err(io::Error::other)?,
            suffix_padding: 7,
            kind,
        };
        self.output.clear();
        let prefix = &b"prefix!"[..usize::from(metadata.prefix_padding())];
        writer.append(&mut self.output, &metadata, payload, prefix, b"suffix!")?;
        self.stream.write_all(&self.output)
    }
}

fn data(direction: DataDirection) -> SegmentKind {
    SegmentKind::Data {
        direction,
        acknowledged_before: 1,
        receive_window: 4096,
        fragment: 0,
        prefix_padding: 7,
    }
}

fn control(control: SessionControl) -> SegmentKind {
    SegmentKind::Session { control, status: 0 }
}

fn current_minute() -> io::Result<u32> {
    let seconds = SystemTime::UNIX_EPOCH.elapsed().map_err(io::Error::other)?;
    u32::try_from(seconds.as_secs() / 60).map_err(io::Error::other)
}

fn ordinary_data() -> Vec<u8> {
    b"ordinary Mieru\x00\xff data".repeat(1024)
}
