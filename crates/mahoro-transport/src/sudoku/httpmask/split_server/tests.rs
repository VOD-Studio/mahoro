use std::time::Duration;

use tokio::io::AsyncReadExt;

use super::super::split_authorize::parse_response;
use super::*;

struct Tape<'a> {
    input: &'a [u8],
    output: &'a mut Vec<u8>,
}

impl AsyncRead for Tape<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = self.input.len().min(buf.remaining());
        buf.put_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tape<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().output.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn request(method: &str, path: &str, fields: &str, body: &str, mode: SplitMode) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: example.test\r\nX-Sudoku-Tunnel: {}\r\n{fields}\r\n{body}",
        mode.as_str(),
    )
}

async fn accept_io<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    config: SplitServer<'_>,
) -> io::Result<SplitAccept<IO, &'static str>> {
    let mut head = Head::default();
    let end = head.request(&mut io).await?.expect("complete request");
    accept_split(io, head, end, config, |early| async move {
        if early != b"client" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((b"early-response".to_vec(), "early state"))
    })
    .await
}

async fn accept_tape<'a>(
    wire: &'a str,
    response: &'a mut Vec<u8>,
    mode: SplitMode,
    fallback: bool,
    sessions: &SplitSessions,
) -> io::Result<SplitAccept<Tape<'a>, &'static str>> {
    accept_io(
        Tape {
            input: wire.as_bytes(),
            output: response,
        },
        SplitServer {
            mode,
            path_root: "mask",
            fallback,
            sessions,
        },
    )
    .await
}

async fn assert_reply(
    wire: &str,
    mode: SplitMode,
    fallback: bool,
    sessions: &SplitSessions,
    rejected: bool,
    status: &str,
    body: &str,
) {
    let mut response = Vec::new();
    match accept_tape(wire, &mut response, mode, fallback, sessions)
        .await
        .unwrap()
    {
        SplitAccept::PassThrough {
            mut stream,
            rejected: true,
        } if fallback && rejected => {
            let mut replay = Vec::new();
            stream.read_to_end(&mut replay).await.unwrap();
            assert_eq!(replay, wire.as_bytes());
            assert!(response.is_empty());
            return;
        }
        SplitAccept::Done if !fallback || !rejected => {}
        _ => panic!(
            "unexpected split route for {}",
            wire.lines().next().unwrap()
        ),
    }
    let expected = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len(),
    );
    assert_eq!(
        str::from_utf8(&response).unwrap(),
        expected,
        "{}",
        wire.lines().next().unwrap()
    );
}

#[tokio::test]
async fn split_routes_replay_or_respond_at_the_pinned_boundary() {
    const BAD: (&str, &str) = ("400 Bad Request", "bad request");
    const NOT_FOUND: (&str, &str) = ("404 Not Found", "not found");
    const FORBIDDEN: (&str, &str) = ("403 Forbidden", "forbidden");
    const GONE: (&str, &str) = ("410 Gone", "gone");
    const OK: (&str, &str) = ("200 OK", "OK");
    for mode in [SplitMode::Stream, SplitMode::Poll] {
        for fallback in [false, true] {
            let sessions = SplitSessions::new(Duration::from_millis(5));
            let (token, _app) = sessions.create().unwrap();
            let unknown_pull = if fallback { NOT_FOUND } else { FORBIDDEN };
            let missing_pull = if mode == SplitMode::Stream {
                BAD
            } else {
                unknown_pull
            };
            let upload = format!("/mask/api/v1/upload?token={token}");
            let with_seq = format!("{upload}&seq=1");
            let gap = format!("{upload}&seq=2");
            let bad_seq = format!("{upload}&seq=%2B1&seq=1");
            let cases = [
                ("GET", "/bad/session", "", "tail", true, NOT_FOUND),
                ("GET", "/maskmore/session", "", "", true, NOT_FOUND),
                ("GET", "/mask/upload", "", "", true, NOT_FOUND),
                ("PUT", "/mask/session", "", "", true, BAD),
                ("GET", "/mask/%XX", "", "", true, BAD),
                ("GET", "/mask/session?ed=x!", "", "tail", true, BAD),
                ("GET", "/mask/session?ed=eA", "", "tail", true, NOT_FOUND),
                ("GET", "/mask/stream", "", "", true, missing_pull),
                (
                    "GET",
                    "/mask/stream?token=unknown",
                    "",
                    "",
                    true,
                    unknown_pull,
                ),
                ("GET", "/mask/data/sync", "", "", true, BAD),
                (
                    "POST",
                    "/mask/api/v1/upload?token=unknown&seq=1",
                    "Content-Length: 0\r\n",
                    "",
                    true,
                    unknown_pull,
                ),
                (
                    "POST",
                    &with_seq,
                    "Content-Length: -1\r\n",
                    "broken",
                    mode == SplitMode::Poll,
                    BAD,
                ),
                ("POST", &upload, "Content-Length: 4\r\n", "data", true, BAD),
                ("POST", &bad_seq, "Content-Length: 4\r\n", "data", true, BAD),
                (
                    "POST",
                    &with_seq,
                    "Transfer-Encoding: chunked\r\n",
                    "BADCHUNK\r\n",
                    false,
                    BAD,
                ),
                (
                    "POST",
                    &gap,
                    "Content-Length: 0\r\n",
                    "",
                    false,
                    ("409 Conflict", "sequence gap"),
                ),
                ("POST", &with_seq, "Content-Length: 0\r\n", "", false, OK),
                ("POST", &with_seq, "Content-Length: 0\r\n", "", false, OK),
                (
                    "POST",
                    "/mask/api/v1/upload?token=unknown&close=1",
                    "Content-Length: bad\r\n",
                    "body",
                    false,
                    OK,
                ),
                (
                    "POST",
                    "/mask/api/v1/upload?token=unknown&fin=1",
                    "Content-Length: bad\r\n",
                    "body",
                    false,
                    OK,
                ),
            ];
            for (method, path, fields, upload, rejected, (status, body)) in cases {
                let wire = request(method, path, fields, upload, mode);
                assert_reply(&wire, mode, fallback, &sessions, rejected, status, body).await;
            }
            if mode == SplitMode::Poll {
                for (path, message) in [
                    ("/mask/api/v1/upload", "missing token"),
                    ("/mask/uploads/raw", "bad request"),
                ] {
                    let wire = request("POST", path, "Content-Length: 4\r\n", "bodytail", mode);
                    assert_reply(&wire, mode, fallback, &sessions, true, BAD.0, message).await;
                }
            } else {
                let body = "x".repeat(1_048_577);
                let wire = request("POST", &gap, "Content-Length: 1048577\r\n", &body, mode);
                assert_reply(
                    &wire,
                    mode,
                    fallback,
                    &sessions,
                    false,
                    "413 Request Entity Too Large",
                    "too large",
                )
                .await;
            }

            let fin = request("POST", &format!("{upload}&fin=1"), "", "", mode);
            assert_reply(&fin, mode, fallback, &sessions, false, OK.0, OK.1).await;
            let (fields, data) = match mode {
                SplitMode::Stream => ("Content-Length: 1\r\n", "x"),
                SplitMode::Poll => ("Content-Length: 4\r\n", "eA=="),
            };
            let gone = request("POST", &gap, fields, data, mode);
            assert_reply(&gone, mode, fallback, &sessions, false, GONE.0, GONE.1).await;
            assert!(!sessions.contains(&token));

            let (token, _app) = sessions.create().unwrap();
            let close = format!("/mask/api/v1/upload?token={token}&close=1&fin=1");
            let wire = request("POST", &close, "", "", mode);
            assert_reply(&wire, mode, fallback, &sessions, false, OK.0, OK.1).await;
            assert!(!sessions.contains(&token));
        }
    }
}

#[tokio::test]
async fn authorization_preserves_early_state_and_response_bytes() {
    for mode in [SplitMode::Stream, SplitMode::Poll] {
        let sessions = SplitSessions::new(Duration::ZERO);
        for (query, expected_early) in [("", None), ("?ed=Y2xpZW50", Some("early state"))] {
            let wire = request("GET", &format!("/mask/%73ession{query}"), "", "", mode);
            let mut response = Vec::new();
            let SplitAccept::Authorized { stream, early } =
                accept_tape(&wire, &mut response, mode, true, &sessions)
                    .await
                    .unwrap()
            else {
                panic!("authorization did not create a channel")
            };
            assert_eq!(early, expected_early);
            let response = str::from_utf8(&response).unwrap();
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            let contents = parse_response(body).unwrap();
            assert_eq!(contents.token.len(), 22);
            assert!(sessions.contains(contents.token));
            let early = if expected_early.is_some() {
                "\ned=ZWFybHktcmVzcG9uc2U"
            } else {
                ""
            };
            let expected = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\n\
                 Pragma: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n\
                 token={}{early}\ncap=upload-seq",
                body.len(),
                contents.token,
            );
            assert_eq!(response, expected);
            drop(stream);
            sessions.close(contents.token);
        }
    }
}

#[tokio::test]
async fn stream_post_preserves_read_ahead_and_terminates_its_write_half() {
    let sessions = SplitSessions::new(Duration::ZERO);
    let mode = SplitMode::Stream;
    for (path, fields, body) in [
        ("/mask/api/v1/upload", "Content-Length: 4\r\n", "bodytail"),
        (
            "/mask/uploads/raw?token=unknown",
            "Transfer-Encoding: chunked\r\n",
            "4\r\nbody\r\n0\r\n\r\ntail",
        ),
        ("/mask/data/sync", "", "body"),
    ] {
        let wire = request("POST", path, fields, body, mode);
        let mut response = Vec::new();
        let accepted = accept_tape(&wire, &mut response, mode, true, &sessions)
            .await
            .unwrap();
        let SplitAccept::FullDuplex { mut stream } = accepted else {
            panic!("stream POST did not enter full-duplex mode")
        };
        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut read = Vec::new();
        stream.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"body");
        drop(stream);
        assert_eq!(
            response,
            [STREAM_ONE_HEADER, b"5\r\nreply\r\n0\r\n\r\n"].concat()
        );
    }

    let wire = request(
        "POST",
        "/mask/data/sync",
        "Content-Length: bad\r\n",
        "bodytail",
        mode,
    );
    let mut response = Vec::new();
    assert!(
        accept_tape(&wire, &mut response, mode, true, &sessions)
            .await
            .is_err()
    );
    assert_eq!(response, STREAM_ONE_HEADER);
}

#[tokio::test]
async fn invalid_utf8_content_length_keeps_the_stream_and_poll_error_boundaries() {
    for mode in [SplitMode::Stream, SplitMode::Poll] {
        let sessions = SplitSessions::new(Duration::ZERO);
        let (token, _app) = sessions.create().unwrap();
        let mut request = format!(
            "POST /mask/api/v1/upload?token={token}&seq=1 HTTP/1.1\r\n\
             X-Sudoku-Tunnel: {}\r\nContent-Length: ",
            mode.as_str(),
        )
        .into_bytes();
        request.extend_from_slice(b"\xff\r\n\r\nbody");
        let mut response = Vec::new();
        let accepted = accept_io(
            Tape {
                input: &request,
                output: &mut response,
            },
            SplitServer {
                mode,
                path_root: "mask",
                fallback: true,
                sessions: &sessions,
            },
        )
        .await
        .unwrap();
        match accepted {
            SplitAccept::Done if mode == SplitMode::Stream => {
                assert_eq!(response, b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request");
            }
            SplitAccept::PassThrough {
                mut stream,
                rejected: true,
            } if mode == SplitMode::Poll => {
                let mut replay = Vec::new();
                stream.read_to_end(&mut replay).await.unwrap();
                assert_eq!(replay, request);
                assert!(response.is_empty());
            }
            _ => panic!("wrong response to malformed content length"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pull_frames_end_with_the_pinned_idle_and_eof_bytes() {
    for mode in [SplitMode::Stream, SplitMode::Poll] {
        let sessions = SplitSessions::new(Duration::from_millis(5));
        let (token, mut app) = sessions.create().unwrap();
        let wire = request("GET", &format!("/mask/stream?token={token}"), "", "", mode);
        let mut response = Vec::new();
        let payload = async {
            app.write_all(b"abc").await.unwrap();
            app.flush().await.unwrap();
        };
        let (accepted, ()) = tokio::join!(
            accept_tape(&wire, &mut response, mode, false, &sessions),
            payload
        );
        assert!(matches!(accepted.unwrap(), SplitAccept::Done));
        let body: &[u8] = match mode {
            SplitMode::Stream => b"3\r\nabc\r\n0\r\n\r\n",
            SplitMode::Poll => b"4\r\nYWJj\r\n1\r\n\n\r\n1\r\n\n\r\n0\r\n\r\n",
        };
        assert_eq!(response, [PULL_HEADER, body].concat());

        response.clear();
        app.shutdown().await.unwrap();
        assert!(matches!(
            accept_tape(&wire, &mut response, mode, false, &sessions)
                .await
                .unwrap(),
            SplitAccept::Done
        ));
        assert_eq!(
            response,
            [PULL_HEADER, b"0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n"].concat()
        );
    }
}
