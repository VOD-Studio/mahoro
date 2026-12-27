//! TrustTunnel requests over a QUIC HTTP/3 connection.

use std::io;
use std::sync::Arc;

use http::Version;
use quinn_jls::Connection;
use tokio::io::AsyncWriteExt;

use crate::http_tunnel::{self, H3BodyStream, H3Request};

use super::{Handler, IDLE_TIMEOUT, dispatch_stream};

const MAX_FIELD_SECTION_SIZE: u64 = 1 << 20;

/// Serves one accepted QUIC connection, with the endpoint owned by the caller.
pub async fn serve_h3(connection: Connection, handler: Arc<impl Handler>) -> io::Result<()> {
    http_tunnel::serve_h3(
        connection,
        MAX_FIELD_SECTION_SIZE,
        IDLE_TIMEOUT,
        move |request| serve_request(request, handler.clone()),
    )
    .await
}

async fn serve_request(request: H3Request, handler: Arc<impl Handler>) -> io::Result<()> {
    let (request, mut stream) = request.resolve_request().await.map_err(io::Error::other)?;
    let (result, response) = dispatch_stream(handler.as_ref(), &request, Version::HTTP_3)?;
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    let mut stream = H3BodyStream::new(stream);
    result.relay(handler.as_ref(), &mut stream).await;
    stream.shutdown().await
}
