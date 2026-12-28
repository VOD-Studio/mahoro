//! 嵌入端提供的物理网络订阅及 UDP 底层传输。每台设备独立持有订阅。

use std::{
    fmt, io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::Instant,
};

/// 宿主提供的异步数据报套接字，可经上游代理转发。
pub trait PacketSocket: Send + Sync {
    /// 代理没有可公布的本地端点时，返回相应地址族的通配地址和端口 0。
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// 发送一个数据报。
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

    /// 接收一个数据报并返回长度和来源。
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>>;
}

/// 已按宿主策略完成绑定的 UDP 传输。
pub enum BoundUdpSocket {
    /// 支持批量接收的系统套接字。
    Os(UdpSocket),
    /// 宿主自定义的数据报传输。
    Packet(Arc<dyn PacketSocket>),
}

impl BoundUdpSocket {
    /// 仅系统套接字可用。
    pub fn as_os(&self) -> Option<&UdpSocket> {
        match self {
            Self::Os(sock) => Some(sock),
            Self::Packet(_) => None,
        }
    }

    /// 查询实际绑定地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Os(sock) => sock.local_addr(),
            Self::Packet(sock) => sock.local_addr(),
        }
    }

    /// 发送一个数据报；双栈套接字可使用映射后的 IPv4 地址。
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Os(sock) => {
                let target = match target {
                    SocketAddr::V4(v4) if sock.local_addr()?.is_ipv6() => {
                        SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
                    }
                    other => other,
                };
                sock.send_to(buf, target).await
            }
            Self::Packet(sock) => sock.send_to(buf, target).await,
        }
    }

    /// 接收一个数据报。Windows 的未连接 UDP 会将 ICMP 端口不可达报告为连接重置。
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let result = match self {
                Self::Os(sock) => sock.recv_from(buf).await,
                Self::Packet(sock) => sock.recv_from(buf).await,
            };
            match result {
                Err(error)
                    if error.kind() == io::ErrorKind::ConnectionReset && self.as_os().is_some() =>
                {
                    continue;
                }
                other => return other,
            }
        }
    }
}

/// 宿主必须在返回前为每个套接字应用网络选择、保护或代理策略。
pub trait UdpSocketBinder: Send + Sync {
    /// 绑定指定地址，`reuse_port` 表示是否请求端口复用。
    fn bind_udp(
        &self,
        addr: SocketAddr,
        reuse_port: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoundUdpSocket>> + Send + '_>>;
}

/// 一条物理网络接口地址。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddr {
    /// 接口名称。
    pub name: String,
    /// 接口地址。
    pub ip: IpAddr,
    /// 地址前缀长度。
    pub prefix_len: u8,
    /// 接口已启用。
    pub up: bool,
    /// 接口为回环接口。
    pub loopback_iface: bool,
}

/// 同步读取最新物理地址快照，不做阻塞查询；离线时返回空列表。
pub type InterfaceAddrSource = Arc<dyn Fn() -> io::Result<Vec<InterfaceAddr>> + Send + Sync>;

/// 最后一次原始通知后的静默期。
pub const DEBOUNCE_SETTLE: Duration = Duration::from_millis(250);
/// 连续通知期间单次合并的时间上限。
pub const DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(1);

/// 一次已合并的网络变化。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkChangeEvent {
    action: LinkAction,
}

impl LinkChangeEvent {
    /// 返回该变化要求的处理方式。
    pub fn action(self) -> LinkAction {
        self.action
    }
}

impl From<LinkAction> for LinkChangeEvent {
    fn from(action: LinkAction) -> Self {
        Self { action }
    }
}

/// 网络变化要求的操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkAction {
    /// 暂时没有可用链路。
    Offline,
    /// 只刷新地址。
    Minor {
        /// 延迟中的重绑是否仍然有效。
        viable: bool,
    },
    /// 重新绑定并刷新地址。
    Major,
}

/// 物理网络变化来源。成功返回时第一份地址快照应已可读。
pub trait LinkMonitor: Send + Sync + 'static {
    /// 开始订阅；关闭信号为真或发送端销毁时停止。
    fn watch(
        &self,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<(mpsc::Receiver<LinkChangeEvent>, LinkMonitorHandle)>;
}

/// 拥有监听任务，释放时取消任务及其平台订阅。
#[derive(Debug)]
pub struct LinkMonitorHandle {
    task: JoinHandle<()>,
}

impl LinkMonitorHandle {
    /// 接管监听任务。
    pub fn new(task: JoinHandle<()>) -> Self {
        Self { task }
    }
}

impl Drop for LinkMonitorHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 按静默期合并事件，持续抖动时不超过 `max_wait`。输入关闭前冲刷待发事件；
/// 即使输出阻塞，关闭信号和消费端退出也优先终止任务。
pub async fn debounce(
    mut raw: mpsc::Receiver<()>,
    out: mpsc::Sender<LinkChangeEvent>,
    settle: Duration,
    max_wait: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let run = async {
        while raw.recv().await.is_some() {
            let limit = Instant::now() + max_wait;
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(limit.min(Instant::now() + settle)) => break,
                    next = raw.recv() => if next.is_none() { break; },
                }
            }
            if out.send(LinkAction::Major.into()).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stop| *stop) => {},
        _ = out.closed() => {},
        _ = run => {},
    }
}

const CHANNEL_BOUND: usize = 16;

/// 每台设备独占、由宿主手动触发的监听器。
pub struct ManualLinkMonitor {
    raw: Mutex<Option<mpsc::Receiver<()>>>,
    settle: Duration,
    max_wait: Duration,
}

/// 手动触发句柄。所有句柄销毁时，监听器发出最后一次待处理的变化后退出。
#[derive(Clone, Debug)]
pub struct ManualTrigger {
    tx: mpsc::Sender<()>,
}

impl ManualTrigger {
    /// 非阻塞地投递一次通知，队列满或监听已结束时返回假。
    pub fn trigger(&self) -> bool {
        self.tx.try_send(()).is_ok()
    }
}

impl ManualLinkMonitor {
    /// 使用默认的合并窗口。
    pub fn new() -> (Self, ManualTrigger) {
        Self::with_settle(DEBOUNCE_SETTLE)
    }

    /// 指定静默期。
    pub fn with_settle(settle: Duration) -> (Self, ManualTrigger) {
        Self::with_settle_and_max_wait(settle, DEBOUNCE_MAX_WAIT)
    }

    /// 指定静默期和连续通知期间的最大等待时间。
    pub fn with_settle_and_max_wait(settle: Duration, max_wait: Duration) -> (Self, ManualTrigger) {
        let (tx, raw) = mpsc::channel(CHANNEL_BOUND);
        (
            Self {
                raw: Mutex::new(Some(raw)),
                settle,
                max_wait,
            },
            ManualTrigger { tx },
        )
    }
}

impl LinkMonitor for ManualLinkMonitor {
    fn watch(
        &self,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<(mpsc::Receiver<LinkChangeEvent>, LinkMonitorHandle)> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let raw = self
            .raw
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or(io::ErrorKind::AlreadyExists)?;
        let (tx, events) = mpsc::channel(CHANNEL_BOUND);
        let task = runtime.spawn(debounce(raw, tx, self.settle, self.max_wait, shutdown));
        Ok((events, LinkMonitorHandle::new(task)))
    }
}

/// 同一设备的运行时副本共享一次平台订阅；不同设备不得复用。
#[derive(Clone)]
pub struct Network(Arc<Subscription>);

struct Subscription {
    shutdown: watch::Sender<bool>,
    _watcher: LinkMonitorHandle,
    _monitor: Arc<dyn LinkMonitor>,
    source: InterfaceAddrSource,
    initial: Mutex<Option<Vec<InterfaceAddr>>>,
    events: tokio::sync::Mutex<mpsc::Receiver<LinkChangeEvent>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
    }
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network").finish_non_exhaustive()
    }
}

impl Network {
    /// 先订阅再读首份快照，任一步失败均不允许回退到系统网络。
    pub fn new(monitor: Arc<dyn LinkMonitor>, source: InterfaceAddrSource) -> io::Result<Self> {
        let (shutdown, stop) = watch::channel(false);
        let (events, watcher) = monitor.watch(stop)?;
        let initial = source()?;
        Ok(Self(Arc::new(Subscription {
            shutdown,
            _watcher: watcher,
            _monitor: monitor,
            source,
            initial: Mutex::new(Some(initial)),
            events: tokio::sync::Mutex::new(events),
        })))
    }

    // Kameo 的重启工厂会留在已停机的 ActorRef 中，不能让它延长平台订阅的寿命。
    pub(crate) fn restart_source(&self) -> impl Fn() -> Option<Self> + use<> {
        let weak = Arc::downgrade(&self.0);
        move || weak.upgrade().map(Self)
    }

    pub(crate) fn addresses(&self) -> io::Result<Vec<InterfaceAddr>> {
        let first = self
            .0
            .initial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match first {
            Some(addresses) => Ok(addresses),
            None => (self.0.source)(),
        }
    }

    // 只有直连传输消费宿主事件。接收端归设备所有，传输重启无需重复注册平台回调。
    pub(crate) fn changes(&self) -> impl futures::Stream<Item = LinkChangeEvent> + use<> {
        futures::stream::unfold(self.clone(), async |network| {
            let event = network.0.events.lock().await.recv().await?;
            Some((event, network))
        })
    }
}
