use crate::{Duration, Instant};

/// Update receive credit once the peer has consumed a quarter of the window.
pub(super) fn window_update_due(advertised: u64, consumed: u64, window: u64) -> bool {
    advertised.saturating_sub(consumed) <= window - window.div_ceil(4)
}

#[derive(Debug, Default)]
pub(super) struct ReceiveEpoch(Option<(Instant, u64)>);

impl ReceiveEpoch {
    pub(super) fn start(&mut self, now: Instant, consumed: u64) {
        self.0 = Some((now, consumed));
    }

    pub(super) fn tune(
        &mut self,
        now: Instant,
        rtt: Option<Duration>,
        consumed: u64,
        window: u64,
        maximum: u64,
    ) -> u64 {
        let (Some((started, offset)), Some(rtt)) = (self.0, rtt) else {
            return window;
        };
        let read = consumed.saturating_sub(offset);
        if read <= window / 2 || rtt.is_zero() {
            return window;
        }
        self.start(now, consumed);
        let limit = (4.0 * (read as f64 / window as f64) * rtt.as_nanos() as f64) as u128;
        if now.saturating_duration_since(started).as_nanos() < limit {
            window.saturating_mul(2).min(maximum)
        } else {
            window
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FlowMeasurement {
    pub(crate) now: Instant,
    pub(crate) rtt: Option<Duration>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    use crate::{
        Dir, Side, StreamId, TransportErrorCode, VarInt,
        connection::{FrameStats, StreamsState, streams::Chunks},
        frame::{self, Frame},
    };

    use super::super::{Retransmits, ThinRetransmits};

    #[test]
    fn matches_pinned_jls_quic_receive_window_trace() {
        let start = Instant::now();
        let number = |value: &str| value.parse::<u64>().unwrap();
        let credit = |value| VarInt::from_u64(number(value)).unwrap();
        let at = |value| start + Duration::from_millis(number(value));
        let id = |value| StreamId::new(Side::Client, Dir::Bi, number(value));
        let init = |stream, conn| {
            StreamsState::new(Side::Server, 2u8.into(), 2u8.into(), 4096, conn, stream)
        };
        let mut streams = init(0u8.into(), 0u8.into());
        let mut pending = Retransmits::default();
        let mut offsets = [0u64; 2];
        let mut rtt = None;
        let mut checks = 0;

        for line in
            include_str!("../../../../../rust/app-cases/fixtures/shadowquic-window-trace.txt")
                .lines()
        {
            let words: Vec<_> = line.split_ascii_whitespace().collect();
            match words.as_slice() {
                ["start", stream_initial, stream_max, conn_initial, conn_max] => {
                    streams = init(credit(stream_initial), credit(conn_initial));
                    streams.enable_receive_window_tuning(
                        credit(stream_max),
                        credit(conn_max),
                        start,
                    );
                    pending = Retransmits::default();
                    offsets = [0; 2];
                    rtt = None;
                }
                ["recv", time, stream, len] => {
                    streams.set_receive_time(at(time));
                    let len = number(len) as usize;
                    let offset = &mut offsets[number(stream) as usize];
                    let frame = frame::Stream {
                        id: id(stream),
                        offset: *offset,
                        data: Bytes::from(vec![0; len]),
                        fin: false,
                    };
                    *offset += len as u64;
                    pending.max_data |= streams.received(frame, len).unwrap().should_transmit();
                }
                ["read", stream, len] => {
                    let len = number(len) as usize;
                    let mut chunks =
                        Chunks::new(id(stream), true, &mut streams, &mut pending).unwrap();
                    let mut remaining = len;
                    while remaining != 0 {
                        remaining -= chunks.next(remaining).unwrap().unwrap().bytes.len();
                    }
                    let _ = chunks.finalize();
                }
                ["check", time, sample, conn, stream0, stream1, followup] => {
                    if number(sample) != 0 {
                        rtt = Some(Duration::from_millis(number(sample)));
                    }
                    let measurement = FlowMeasurement { now: at(time), rtt };
                    let first = flush(&mut streams, &mut pending, measurement);
                    let second = flush(&mut streams, &mut pending, measurement);
                    assert_eq!(
                        [first[0], first[1], first[2], second[0]],
                        [
                            number(conn),
                            number(stream0),
                            number(stream1),
                            number(followup)
                        ],
                        "{line}"
                    );
                    assert_eq!(second[1..], [0; 2], "{line}");
                    checks += 1;
                }
                _ => panic!("invalid flow control trace row {line}"),
            }
        }
        assert_eq!(checks, 14);
    }

    #[test]
    fn connection_credit_takes_effect_when_advertised() {
        let now = Instant::now();
        let mut streams = StreamsState::new(
            Side::Server,
            1u8.into(),
            1u8.into(),
            4096,
            1000u16.into(),
            2000u16.into(),
        );
        streams.enable_receive_window_tuning(8000u16.into(), 8000u16.into(), now);
        let id = StreamId::new(Side::Client, Dir::Bi, 0);
        let frame = |offset, len| frame::Stream {
            id,
            offset,
            data: Bytes::from(vec![0; len]),
            fin: false,
        };
        let _ = streams.received(frame(0, 1000), 1000).unwrap();
        let mut pending = Retransmits::default();
        let mut chunks = Chunks::new(id, true, &mut streams, &mut pending).unwrap();
        assert_eq!(chunks.next(300).unwrap().unwrap().bytes.len(), 300);
        assert!(chunks.finalize().should_transmit());
        assert_eq!(
            streams.received(frame(1000, 1), 1).unwrap_err().code,
            TransportErrorCode::FLOW_CONTROL_ERROR
        );
        assert_eq!(
            flush(
                &mut streams,
                &mut pending,
                FlowMeasurement { now, rtt: None }
            ),
            [1300, 0, 0]
        );
        let _ = streams.received(frame(1000, 1), 1).unwrap();
    }

    fn flush(
        streams: &mut StreamsState,
        pending: &mut Retransmits,
        measurement: FlowMeasurement,
    ) -> [u64; 3] {
        let mut buffer = Vec::new();
        streams.write_control_frames(
            &mut buffer,
            pending,
            &mut ThinRetransmits::default(),
            &mut FrameStats::default(),
            1350,
            measurement,
        );
        let mut offsets = [0; 3];
        if !buffer.is_empty() {
            for frame in frame::Iter::new(Bytes::from(buffer)).unwrap() {
                match frame.unwrap() {
                    Frame::MaxData(offset) => offsets[0] = offset.into_inner(),
                    Frame::MaxStreamData { id, offset } => {
                        offsets[1 + id.index() as usize] = offset
                    }
                    frame => panic!("unexpected test frame {frame:?}"),
                }
            }
        }
        offsets
    }
}
