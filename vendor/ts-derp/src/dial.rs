//! Logic for connecting to a derp server.

use core::net::{IpAddr, SocketAddr};
use std::{io, time::Duration};

use ts_tls_util::{BoxAsyncStream, NetUnderlay, ServerName, TlsStream, unbracket_host};

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Currently, self-signed server certs are unsupported, so servers with that configuration
/// are filtered out of the server set.
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    underlay: &NetUnderlay,
) -> Result<Option<(TlsStream<BoxAsyncStream>, &'c ServerConnInfo, SocketAddr)>, Error> {
    let Some((conn, server, remote_addr)) = dial_region_tcp(servers, underlay).await else {
        return Ok(None);
    };

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(unbracket_host(common_name)).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
                underlay,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { .. } => {
            return Err(Error::InvalidParam);
        }
    };

    Ok(Some((tls_conn, server, remote_addr)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted serially; both IPv4 and IPv6 connections are concurrently
/// attempted for each server (if respectively enabled in the [`ServerConnInfo`]).
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
/// As a temporary measure, a self-signed TLS certificate configuration also causes server
/// disablement, as this is unsupported.
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    underlay: &NetUnderlay,
) -> Option<(BoxAsyncStream, &'c ServerConnInfo, SocketAddr)> {
    for server in servers {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // TODO(npry): self-signed certs
        if matches!(
            server.tls_validation_config,
            TlsValidationConfig::SelfSigned { .. }
        ) {
            tracing::warn!(
                %server.hostname,
                "self-signed derp server certs are currently unsupported, skipping server",
            );
            continue;
        }

        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        // 单节点拨号超时后继续尝试本区域的其他节点。
        match tokio::time::timeout(Duration::from_millis(1500), dial_server(server, underlay)).await
        {
            Ok(Ok(Some((conn, peer)))) => return Some((conn, server, peer)),
            Ok(Ok(None)) => continue,
            Ok(Err(e)) => tracing::debug!(error = %e, "failed tcp dialing server"),
            Err(_) => tracing::debug!("derp tcp dial timed out"),
        }
    }

    None
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(
    server: &ServerConnInfo,
    underlay: &NetUnderlay,
) -> Result<Option<(BoxAsyncStream, SocketAddr)>, Error> {
    match (server.ipv4, server.ipv6) {
        (IpUsage::Disable, IpUsage::Disable) => return Ok(None),
        // 主机名拨号已经包含双栈选择，避免重复触发代理和 DNS 请求。
        (IpUsage::UseDns, IpUsage::UseDns) => {
            return Ok(Some(
                underlay
                    .dial_tcp(&server.hostname, server.https_port)
                    .await?,
            ));
        }
        _ => {}
    }

    // 直接竞争两个拨号 Future。任一成功或运行时关闭时，未完成的拨号随之取消。
    tokio::select! {
        Ok(Some(conn)) = dial_by_ipusage(server.ipv4, server, underlay) => Ok(Some(conn)),
        Ok(Some(conn)) = dial_by_ipusage(server.ipv6, server, underlay) => Ok(Some(conn)),
        else => Err(Error::Io),
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    ip: IpUsage<impl Into<IpAddr>>,
    server: &ServerConnInfo,
    underlay: &NetUnderlay,
) -> io::Result<Option<(BoxAsyncStream, SocketAddr)>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => {
            let ip: IpAddr = ip.into();
            underlay
                .dial_tcp(&ip.to_string(), server.https_port)
                .await
                .map(Some)
        }
        IpUsage::UseDns => underlay
            .dial_tcp(&server.hostname, server.https_port)
            .await
            .map(Some),
    }
}
