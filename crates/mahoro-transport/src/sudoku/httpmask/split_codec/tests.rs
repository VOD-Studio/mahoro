use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader, duplex};
use tokio::time::timeout;

use super::*;

#[tokio::test]
async fn stream_and_poll_frames_match_the_pinned_wire() {
    let payload = [255, 0, 10, 26, 128];
    for (mode, upload, chunk) in [
        (
            SplitMode::Stream,
            payload.as_slice(),
            b"5\r\n\xff\x00\n\x1a\x80\r\n".as_slice(),
        ),
        (
            SplitMode::Poll,
            b"/wAKGoA=\n".as_slice(),
            b"8\r\n/wAKGoA=\r\n1\r\n\n\r\n".as_slice(),
        ),
    ] {
        let mut encoded = Vec::new();
        mode.append_upload(&mut encoded, &payload);
        assert_eq!(mode.encoded_len(payload.len()), encoded.len());
        assert_eq!(encoded, upload);
        let mut input = upload;
        assert_eq!(mode.read_upload(&mut input, None).await.unwrap(), payload);

        let mut encoded = Vec::new();
        mode.append_pull_frame(&mut encoded, &payload);
        assert_eq!(encoded, chunk);
        encoded.extend(mode.pull_end(PullEnd::Eof));
        let input = BufReader::with_capacity(1, encoded.as_slice());
        let mut chunks = ChunkedReader::with_trailers(input);
        let mut decoder = mode.pull_decoder();
        let mut decoded = Vec::new();
        while let Some(part) = decoder.read_next(&mut chunks).await.unwrap() {
            decoded.extend(part);
        }
        assert_eq!(decoded, payload);
        assert!(chunks.stream_eof());
    }
    assert_eq!(
        SplitMode::Poll.pull_end(PullEnd::Idle),
        b"1\r\n\n\r\n0\r\n\r\n"
    );
    assert_eq!(SplitMode::Stream.pull_end(PullEnd::Normal), b"0\r\n\r\n");
    assert_eq!(
        SplitMode::Stream.pull_end(PullEnd::Eof),
        b"0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n"
    );
}

#[tokio::test]
async fn poll_payload_modes_match_go_on_padding_whitespace_and_limits() {
    let data = b" \tQR== \r\n\n Q\rQ==\nQg==\r";
    assert_eq!(
        SplitMode::Poll
            .read_upload(&mut data.as_slice(), None)
            .await
            .unwrap(),
        b"AAB",
    );
    let mut data = "\u{a0}QQ==\u{2009}\n\x0bQQ==\x0c".as_bytes();
    assert_eq!(
        SplitMode::Poll.read_upload(&mut data, None).await.unwrap(),
        b"AA",
    );
    let mut body = b"\n\r\nQR==\r\nQ\rQ==\nQg==\r".as_slice();
    let mut decoder = SplitMode::Poll.pull_decoder();
    for each in [b"A", b"A", b"B"] {
        assert_eq!(
            decoder
                .read_next(&mut body)
                .await
                .unwrap()
                .unwrap()
                .as_ref(),
            each
        );
    }
    assert!(decoder.read_next(&mut body).await.unwrap().is_none());

    for (input, offset) in [
        (" QQ==", 0),
        ("QQ", 0),
        ("QUI", 0),
        ("QU==A", 4),
        ("QQ=A", 2),
    ] {
        let mut decoder = SplitMode::Poll.pull_decoder();
        let error = decoder.read_next(&mut input.as_bytes()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("decode: illegal base64 data at input byte {offset}")
        );
    }
    let oversized = vec![b'\r'; POLL_SCANNER_LIMIT];
    let mut decoder = SplitMode::Poll.pull_decoder();
    let error = decoder
        .read_next(&mut oversized.as_slice())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "bufio.Scanner: token too long");

    let mut raw = vec![0u8; MAX_UPLOAD_BYTES + 1];
    assert!(matches!(
        SplitMode::Stream
            .read_upload(&mut raw.as_slice(), None)
            .await,
        Err(UploadError::TooLarge)
    ));
    raw[..MAX_UPLOAD_BYTES].fill(b' ');
    raw[MAX_UPLOAD_BYTES] = b'!';
    assert!(
        SplitMode::Poll
            .read_upload(&mut raw.as_slice(), Some(raw.len() as u64))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn raw_request_body_matches_go_and_leaves_following_bytes() {
    let cases = [
        ("", "3", "abcDE", "abc", "DE", ""),
        ("", "4", "abc", "abc", "", ""),
        ("", "+2", "abc", "ab", "c", ""),
        ("", "-1", "abc", "", "abc", "invalid content-length"),
        ("", "", "abc", "abc", "", ""),
        (
            "gzip, CHUNKED",
            "bad",
            "1;x=y\r\na\r\n2\t\r\nbc\r\n0\r\nX-Test: yes\r\n\r\n",
            "abc",
            "X-Test: yes\r\n\r\n",
            "",
        ),
        (
            "chunked",
            "",
            "1\nx\r\n0\r\n\r\n",
            "",
            "x\r\n0\r\n\r\n",
            "chunked line ends with bare LF",
        ),
        (
            "chunked",
            "",
            "1\r\tx\r\nx\r\n0\r\n\r\n",
            "",
            "x\r\n0\r\n\r\n",
            "invalid CR in chunked line",
        ),
        (
            "chunked",
            "",
            "1\r\nx00\r\n",
            "x",
            "\r\n",
            "malformed chunked encoding",
        ),
        ("chunked", "", "2\r\nx", "x", "", "unexpected EOF"),
    ];
    for (transfer, length, wire, data, remainder, error) in cases {
        let mut raw = BufReader::with_capacity(1, wire.as_bytes());
        let mut decoded = Vec::new();
        let read = match RequestBody::from_headers(transfer, length) {
            Ok(kind) => kind.reader(&mut raw).read_to_end(&mut decoded).await,
            Err(error) => Err(error),
        };
        assert_eq!(decoded, data.as_bytes(), "{wire:?}");
        assert_eq!(
            read.err()
                .map_or_else(String::new, |error| error.to_string()),
            error,
            "{wire:?}"
        );
        let mut trailing = Vec::new();
        raw.read_to_end(&mut trailing).await.unwrap();
        assert_eq!(trailing, remainder.as_bytes(), "{wire:?}");
    }
}

#[tokio::test]
async fn cancelled_body_reads_resume_partial_chunk_and_poll_line() {
    let (mut tx, rx) = duplex(64);
    let mut body = ChunkedReader::with_trailers(BufReader::with_capacity(2, rx));
    tx.write_all(b"2;ex").await.unwrap();
    assert!(
        timeout(Duration::from_millis(5), body.read_u8())
            .await
            .is_err()
    );
    tx.write_all(b"t\r\nok\r\n0\r\nx-sudoku-stream-eof: 1\r\n\r\nrest")
        .await
        .unwrap();
    let mut decoded = Vec::new();
    body.read_to_end(&mut decoded).await.unwrap();
    assert_eq!(decoded, b"ok");
    assert!(body.stream_eof());
    let mut raw = body.into_inner();
    let mut next = [0; 4];
    raw.read_exact(&mut next).await.unwrap();
    assert_eq!(&next, b"rest");

    let (mut tx, rx) = duplex(64);
    let mut body = BufReader::with_capacity(1, rx);
    let mut poll = SplitMode::Poll.pull_decoder();
    tx.write_all(b"Q").await.unwrap();
    assert!(
        timeout(Duration::from_millis(5), poll.read_next(&mut body))
            .await
            .is_err()
    );
    tx.write_all(b"Q==\n").await.unwrap();
    assert_eq!(
        poll.read_next(&mut body).await.unwrap().unwrap().as_ref(),
        b"A"
    );
}

#[test]
fn upload_sequence_is_unsigned_decimal_and_url_preserves_query() {
    for (raw, want) in [("1", 1), (" 0001 ", 1), ("18446744073709551615", u64::MAX)] {
        assert_eq!(parse_sequence(raw).unwrap(), want);
    }
    for raw in ["0", "+1", "-1", "١", "18446744073709551616"] {
        assert_eq!(
            parse_sequence(raw).unwrap_err().to_string(),
            "invalid upload sequence"
        );
    }
    assert_eq!(
        parse_sequence("").unwrap_err().to_string(),
        "missing upload sequence"
    );
    assert_eq!(
        upload_url("/root/api/v1/upload?token=abc&x=a%20b", 42),
        "/root/api/v1/upload?seq=42&token=abc&x=a%20b",
    );
    assert_eq!(
        upload_url("/root/api/v1/upload", 42),
        "/root/api/v1/upload?seq=42&"
    );
}
