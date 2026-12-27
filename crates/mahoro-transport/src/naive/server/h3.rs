//! NaiveProxy HTTP/3 CONNECT request handling over QUIC.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use quinn_jls::Connection;

use crate::http_tunnel::{self, H3BodyStream, H3Request};

use super::{Dispatch, Handler, IDLE_TIMEOUT, MAX_HEADER_BYTES, dispatch_h2_or_h3, relay_tunnel};

/// Serves one accepted QUIC HTTP/3 connection for NaiveProxy.
pub async fn serve_h3(connection: Connection, handler: Arc<impl Handler>) -> io::Result<()> {
    http_tunnel::serve_h3(
        connection,
        MAX_HEADER_BYTES as u64,
        IDLE_TIMEOUT,
        move |request| serve_request(request, handler.clone()),
    )
    .await
}

async fn serve_request(request: H3Request, handler: Arc<impl Handler>) -> io::Result<()> {
    let (request, mut stream) = request.resolve_request().await.map_err(io::Error::other)?;
    let result = dispatch_h2_or_h3(handler.as_ref(), &request);
    stream
        .send_response(result.response()?)
        .await
        .map_err(io::Error::other)?;
    match result {
        Dispatch::Reply { body, .. } => {
            if !body.is_empty() {
                stream
                    .send_data(Bytes::from_static(body))
                    .await
                    .map_err(io::Error::other)?;
            }
            stream.finish().await.map_err(io::Error::other)
        }
        Dispatch::Tunnel {
            target,
            user,
            padded,
            ..
        } => {
            let mut stream = H3BodyStream::new(stream);
            relay_tunnel(handler.as_ref(), target, user, padded, &mut stream).await
        }
    }
}
