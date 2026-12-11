use std::io;

use mahoro_transport::http_connect::read_response;
use tokio::io::{AsyncReadExt, BufReader};

#[tokio::test]
async fn connect_response_head_cannot_exceed_ten_mibibytes() {
    const LIMIT: u64 = 10 << 20;
    let status = &b"HTTP/1.1 200 Connection Established\r\nX-Relay-Metadata: "[..];
    let terminator = &b"\r\n\r\n"[..];
    for oversized in [false, true] {
        let metadata_len =
            LIMIT - status.len() as u64 - terminator.len() as u64 + u64::from(oversized);
        let metadata = tokio::io::repeat(b'a').take(metadata_len);
        let wire = status
            .chain(metadata)
            .chain(terminator)
            .chain(&b"ready"[..]);
        let mut reader = BufReader::new(wire);
        let result = read_response(&mut reader).await;
        if oversized {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::UnexpectedEof);
        } else {
            assert_eq!(result.unwrap().status_code, 200);
            let mut first = [0; 5];
            reader.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"ready");
        }
    }
}
