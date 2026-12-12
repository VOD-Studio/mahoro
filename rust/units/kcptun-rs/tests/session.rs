use std::env;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use kcptun_rs::session::Session;
use kcptun_rs::wire::{Command as SegmentCommand, Segment};

const CONVERSATION: u32 = 0xf382_a163;

#[test]
fn fills_the_window_and_retransmits_missing_data_in_order() {
    let mut sender = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut plain = [0; 80];
    for (index, byte) in plain.iter_mut().enumerate() {
        *byte = index as u8;
    }
    assert_eq!(sender.write(&plain[..10]), 10);
    assert_eq!(sender.write(&plain[10..]), 70);
    assert_eq!(sender.write(b"next"), 0);
    let first = sender.flush(0);
    assert_eq!(first.len(), 2);
    receiver.input(&first[1]).unwrap();
    let mut received = [0; 80];
    assert_eq!(receiver.read(&mut received), 0);
    for ack in receiver.flush(5) {
        sender.input(&ack).unwrap();
    }
    assert_eq!(sender.pending_segments(), 1);
    assert!(sender.flush(199).is_empty());
    let retry = sender.flush(200);
    assert_eq!(retry.len(), 1);
    receiver.input(&retry[0]).unwrap();
    assert_eq!(receiver.read(&mut received[..17]), 17);
    assert_eq!(receiver.read(&mut received[17..]), 63);
    assert_eq!(received, plain);
    for ack in receiver.flush(205) {
        sender.input(&ack).unwrap();
    }
    assert_eq!(sender.pending_segments(), 0);
}

#[test]
fn advertises_window_reopening_after_a_partial_read_and_discards_duplicates() {
    let mut sender = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    assert_eq!(sender.write(b"one"), 3);
    let initial = sender.flush(0);
    receiver.input(&initial[0]).unwrap();
    let close_window = receiver.flush(1);
    let mut packet = close_window[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().receiving_window, 0);
    sender.input(&close_window[0]).unwrap();
    assert_eq!(sender.write(b"two"), 3);
    assert!(sender.flush(2).is_empty());

    let mut received = [0; 3];
    assert_eq!(receiver.read(&mut received[..2]), 2);
    assert!(receiver.flush(3).is_empty());
    assert_eq!(receiver.read(&mut received[2..]), 1);
    assert_eq!(&received, b"one");
    let open_window = receiver.flush(4);
    let mut packet = open_window[0].as_slice();
    let advertisement = Segment::decode(&mut packet).unwrap();
    assert_eq!(advertisement.command, SegmentCommand::WindowTell);
    assert_eq!(advertisement.receiving_window, 1);
    sender.input(&open_window[0]).unwrap();

    receiver.input(&initial[0]).unwrap();
    assert_eq!(receiver.read(&mut received), 0);
    let next = sender.flush(5);
    receiver.input(&next[0]).unwrap();
    assert_eq!(receiver.read(&mut received), 3);
    assert_eq!(&received, b"two");
}

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(executable: &std::ffi::OsStr, length: usize) -> Self {
        let mut child = Command::new(executable)
            .arg(length.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start pinned Go UDP echo peer");
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    fn next_line(&mut self) -> String {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn finish(&mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn echo_with_pinned_go(executable: &std::ffi::OsStr, drop_first: bool) {
    let plain: Vec<_> = (0usize..5918)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    let mut peer = GoPeer::start(executable, plain.len());
    let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();

    let mut session = Session::new(CONVERSATION, 128, 4, 4).unwrap();
    let mut sent = 0;
    let mut received = Vec::new();
    let mut packet_buffer = [0; 1500];
    let mut receive_buffer = [0; 117];
    let started = Instant::now();
    let mut dropped = false;
    let mut sent_later_sequence = false;
    let mut retry_time = None;
    while started.elapsed() < Duration::from_secs(5) {
        sent += session.write(&plain[sent..]);
        let now = started.elapsed().as_millis() as u32;
        for packet in session.flush(now) {
            let mut remaining = packet.as_slice();
            let mut contains_first = false;
            while let Some(segment) = Segment::decode(&mut remaining) {
                if segment.command == SegmentCommand::Push {
                    contains_first |= segment.sequence == 0;
                    if dropped && retry_time.is_none() && segment.sequence > 0 {
                        sent_later_sequence = true;
                    }
                }
            }
            if drop_first && contains_first && !dropped {
                dropped = true;
                continue;
            }
            if dropped && contains_first {
                retry_time.get_or_insert(now);
            }
            assert_eq!(socket.send(&packet).unwrap(), packet.len());
        }
        if received.len() == plain.len() && session.pending_segments() == 0 {
            break;
        }
        match socket.recv(&mut packet_buffer) {
            Ok(size) => session.input(&packet_buffer[..size]).unwrap(),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("read loopback UDP: {error}"),
        }
        let size = session.read(&mut receive_buffer);
        received.extend_from_slice(&receive_buffer[..size]);
    }
    assert_eq!(sent, plain.len());
    assert_eq!(received.len(), plain.len());
    assert_eq!(received, plain);
    assert_eq!(session.pending_segments(), 0);
    assert_eq!(peer.next_line(), "echoed");
    peer.finish();
    if drop_first {
        assert!(dropped && sent_later_sequence);
        assert!(retry_time.is_some_and(|when| when >= 200));
    }
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_stream_echo_survives_lost_first_datagram() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    echo_with_pinned_go(&executable, false);
    echo_with_pinned_go(&executable, true);
}
