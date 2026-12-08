//! ShadowTLS record relay for the TLS 1.2 handshake in protocol version 1.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const HEADER_LEN: usize = 5;
const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;

/// Relay one TLS 1.2 handshake, leaving both streams at the first byte after
/// their Finished flight. The caller drops the upstream and keeps the client stream.
pub async fn relay_v1(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<()> {
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    tokio::try_join!(
        relay_finished(client_read, upstream_write),
        relay_finished(upstream_read, client_write),
    )?;
    Ok(())
}

async fn relay_finished(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut saw_change_cipher_spec = false;
    let mut record = vec![0; HEADER_LEN];
    loop {
        src.read_exact(&mut record[..HEADER_LEN]).await?;
        let body_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        record.resize(HEADER_LEN + body_len, 0);
        src.read_exact(&mut record[HEADER_LEN..]).await?;
        dst.write_all(&record).await?;
        dst.flush().await?;
        match record[0] {
            HANDSHAKE if !saw_change_cipher_spec => {}
            CHANGE_CIPHER_SPEC if !saw_change_cipher_spec => saw_change_cipher_spec = true,
            HANDSHAKE | CHANGE_CIPHER_SPEC => return Ok(()),
            kind => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shadow-tls: unexpected TLS record type: {kind}"),
                ));
            }
        }
    }
}
