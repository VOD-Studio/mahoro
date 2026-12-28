//! 设备独立的底层网络和信任配置。

use std::{
    fmt, io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

use crate::RootCertStore;

/// 可由直连或代理提供的双向字节流。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// 底层 TCP 拨号返回的字节流。
pub type BoxAsyncStream = Box<dyn AsyncStream>;

/// 控制面、DERP 和网络探测共用的设备拨号策略。
pub trait UnderlayTcpDialer: Send + Sync {
    /// 返回连接及远端地址。代理在远端解析时，地址可以是未指定地址。
    fn dial_tcp(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<(BoxAsyncStream, SocketAddr)>> + Send + '_>>;

    /// 使用设备的底层解析器选择 STUN 服务器的 IPv4 地址。
    fn resolve_ipv4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Ipv4Addr>> + Send + '_>>;
}

/// 仅在未提供设备策略时使用系统网络和公开根证书。
#[derive(Clone, Default)]
pub struct NetUnderlay {
    /// 设备的底层拨号和解析策略。
    pub tcp_dialer: Option<Arc<dyn UnderlayTcpDialer>>,
    /// 设备信任的完整根证书集合。
    pub root_cert_store: Option<Arc<RootCertStore>>,
    /// 仅当用户明确配置 HTTP 控制地址时允许通过 HTTP 获取公钥。
    pub allow_http_key_fetch: bool,
}

impl fmt::Debug for NetUnderlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetUnderlay")
            .field("has_tcp_dialer", &self.tcp_dialer.is_some())
            .field("has_root_cert_store", &self.root_cert_store.is_some())
            .field("allow_http_key_fetch", &self.allow_http_key_fetch)
            .finish()
    }
}

impl NetUnderlay {
    /// 自定义拨号失败时直接返回错误，避免绕过设备代理或接口绑定。
    pub async fn dial_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<(BoxAsyncStream, SocketAddr)> {
        let host = unbracket_host(host);
        if let Some(dialer) = &self.tcp_dialer {
            return dialer.dial_tcp(host.to_owned(), port).await;
        }
        let stream = TcpStream::connect((host, port)).await?;
        let peer = stream.peer_addr()?;
        Ok((Box::new(stream), peer))
    }
}

/// URL 中的 IPv6 地址带方括号，拨号和证书校验需要裸地址。
pub fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}
