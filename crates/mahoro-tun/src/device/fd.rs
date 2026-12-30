use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::mem;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, read, retry_on_intr, writev};
use smallvec::SmallVec;
use tcpip::buffer::{BlockMut, CLASSES, Pool};
use tcpip::drive::{Read, Write};
use tcpip::{Clock, Data, Offload, Port, Received, Transmit};
use tokio::io::unix::AsyncFd;
use tokio::task::JoinSet;
use tokio::time::Instant;
use xtun::Checksum;

use super::{TunDevice, loopback};

#[derive(Clone)]
pub struct TunFdOptions {
    /// 仅在非 OHOS 且未开启监测时允许 xtun 探测 io_uring。
    pub allow_io_uring: bool,
    /// 每次挂载使用独立计数器，普通转发和 TCP 回环共用同一写故障窗口。
    pub health: Option<Arc<TunHealthCounters>>,
}

impl Default for TunFdOptions {
    fn default() -> Self {
        Self {
            allow_io_uring: !cfg!(target_env = "ohos"),
            health: None,
        }
    }
}

/// 单次挂载的设备级 I/O 计数，包含普通转发与 TCP 回环，不表示单个连接或对端的收发结果。
pub struct TunHealthCounters {
    reads: AtomicU64,
    read_eofs: AtomicU64,
    read_errors: AtomicU64,
    writes: AtomicU64,
    short_writes: AtomicU64,
    write_errors: AtomicU64,
    write_would_block: AtomicU64,
    window: Duration,
    on_write_failure: Box<dyn Fn() + Send + Sync>,
}

impl TunHealthCounters {
    /// 连续失败持续一个窗口时在驱动任务内同步通知。回调只能非阻塞投递，不能等待设备关闭。
    /// 成功即重置；距首次失败超过两个窗口的孤立错误重新起算。零窗口立即通知每次失败。
    pub fn new(window: Duration, on_write_failure: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            reads: AtomicU64::new(0),
            read_eofs: AtomicU64::new(0),
            read_errors: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            short_writes: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            write_would_block: AtomicU64::new(0),
            window,
            on_write_failure: Box::new(on_write_failure),
        }
    }

    /// 已从系统队列取出的非空 IP 包数，包含回环包，不以协议栈是否接纳为准。
    pub fn read_packets(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// 读到 EOF 而终止驱动的次数，无需等到关闭设备即可读取。
    pub fn read_eofs(&self) -> u64 {
        self.read_eofs.load(Ordering::Relaxed)
    }

    /// 等待读就绪或读取失败而终止驱动的次数，不含 EOF。
    pub fn read_errors(&self) -> u64 {
        self.read_errors.load(Ordering::Relaxed)
    }

    /// 一次写入系统队列的完整 IP 包数。
    pub fn write_packets(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    /// 短写后丢弃的包数，不重发剩余部分。
    pub fn short_writes(&self) -> u64 {
        self.short_writes.load(Ordering::Relaxed)
    }

    /// 写入报错后丢弃的包数，不含短写和背压。
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// 写入返回 EAGAIN 的次数；包仍在队列中，同一个包可多次遇到背压。
    pub fn write_would_block(&self) -> u64 {
        self.write_would_block.load(Ordering::Relaxed)
    }
}

impl TunDevice {
    /// 在启用了 I/O 和计时器的 Tokio 运行时内接管一条已配置的队列。
    /// 成败都消耗 fd；若原件归系统，请传入独立副本。O_NONBLOCK 与原件共享，
    /// 接管期间不得清除。关闭时用 `close().await` 等待驱动释放副本。
    ///
    /// OHOS、禁用 io_uring 或开启监测时，只接受无 PI、无 VNET 头的原始 IP 包，
    /// 不查询设备信息（`name()` 不可用，`index()` 为 0）。其他情况沿用 xtun。
    pub fn from_fd_with_options(
        fd: OwnedFd,
        mtu: u32,
        loopback_addresses: &[IpAddr],
        options: TunFdOptions,
    ) -> io::Result<Self> {
        // xtun 0.2.1 的 Builder::uring 只影响新建设备，from_fd 会自行探测。
        #[cfg(not(target_env = "ohos"))]
        if options.allow_io_uring && options.health.is_none() {
            let (device, queue) = xtun::Device::from_fd(fd)?;
            return Self::start_stack(device, vec![queue], mtu, loopback_addresses);
        }

        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let (stack, interface) = Self::build_stack(mtu, 1, Offload::default())?;
        let queue = register(fd)?;
        let mut drivers = JoinSet::new();
        let addresses = loopback_addresses.to_vec();
        let pool = stack.pool().clone();
        drivers.spawn(async move {
            let port = interface.port(0);
            let reflected = (!addresses.is_empty()).then(|| Mutex::new(VecDeque::new()));
            let reader = Reader {
                fd: &queue,
                health: options.health.as_deref(),
                addresses: &addresses,
                reflected: reflected.as_ref(),
                pool: &pool,
                buffer: pool.whole(CLASSES[0].max(mtu as usize)),
            };
            let writer = Writer {
                fd: &queue,
                health: options.health.as_deref(),
                first_failure: None,
                reflected: reflected.as_ref(),
                pending: VecDeque::new(),
            };
            tcpip::drive(port, reader, writer).await
        });
        Ok(Self {
            device: None,
            stack,
            drivers,
        })
    }
}

fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    let flags = fcntl_getfl(&fd)?;
    let changed = !flags.contains(OFlags::NONBLOCK);
    if changed {
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)?;
    }
    // 安全性：注册对象独占 OwnedFd，驱动只借用，直到注销前不会替换或关闭它。
    #[expect(unsafe_code, reason = "Tokio 要求调用方保证注册期间 fd 有效且不变")]
    let registration = unsafe { AsyncFd::register(fd) };
    match registration {
        Ok(queue) => Ok(queue),
        Err(error) => {
            let (fd, cause) = error.into_parts();
            if changed {
                fcntl_setfl(&fd, flags)?;
            }
            Err(cause)
        }
    }
}

type Reflected = Mutex<VecDeque<Bytes>>;

struct Reader<'a> {
    fd: &'a AsyncFd<OwnedFd>,
    health: Option<&'a TunHealthCounters>,
    addresses: &'a [IpAddr],
    reflected: Option<&'a Reflected>,
    pool: &'a Pool,
    buffer: BlockMut,
}

impl Read for Reader<'_> {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let result = loop {
            let mut ready = match ready!(self.fd.poll_read_ready(cx)) {
                Ok(ready) => ready,
                Err(error) => break Err(error),
            };
            if let Ok(result) = ready.try_io(|fd| {
                retry_on_intr(|| read(fd.get_ref(), self.buffer.spare())).map_err(Into::into)
            }) {
                break result;
            }
        };
        if let Some(health) = self.health {
            let counter = match result {
                Ok(0) => &health.read_eofs,
                Ok(_) => &health.reads,
                Err(_) => &health.read_errors,
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let len = result?;
        if len == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let memory = self.buffer.capacity();
        let packet = &mut self.buffer.spare()[..len];
        let reflect = self
            .reflected
            .filter(|_| loopback::reflect_tcp(packet, self.addresses, Checksum::Unverified));
        if reflect.is_none() && Pool::worth_copying(len, memory) {
            port.input(clock.now(), [Received::borrowed(packet)]);
        } else {
            self.buffer.advance(len);
            let (bytes, memory) = mem::replace(&mut self.buffer, self.pool.whole(memory)).freeze();
            if let Some(reflected) = reflect {
                let mut frames = reflected.lock().expect("TUN loopback frames");
                if frames.len() < loopback::MAX_PENDING {
                    frames.push_back(bytes);
                }
            } else {
                port.input(
                    clock.now(),
                    [Received {
                        data: Data::Owned { bytes, memory },
                        checksum: Checksum::Unverified,
                        gso: None,
                    }],
                );
            }
        }
        Poll::Ready(Ok(1))
    }
}

struct Writer<'a> {
    fd: &'a AsyncFd<OwnedFd>,
    health: Option<&'a TunHealthCounters>,
    first_failure: Option<Instant>,
    reflected: Option<&'a Reflected>,
    pending: VecDeque<Bytes>,
}

impl Writer<'_> {
    // 每次 writev 对应一个包；短写不能把剩余字节当作另一个 IP 包重发。
    // 仅背压需要保留包，其他失败按丢包处理，否则 drive 会在首次写错时退出。
    fn send(&mut self, pieces: &[IoSlice<'_>], len: usize) -> bool {
        let result = retry_on_intr(|| writev(self.fd.get_ref(), pieces));
        let Some(health) = self.health else {
            return result != Err(Errno::AGAIN);
        };
        let dropped = match result {
            Err(Errno::AGAIN) => {
                health.write_would_block.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Ok(n) if n == len => {
                health.writes.fetch_add(1, Ordering::Relaxed);
                self.first_failure = None;
                return true;
            }
            Ok(_) => &health.short_writes,
            Err(_) => &health.write_errors,
        };
        dropped.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let first = self.first_failure.get_or_insert(now);
        let elapsed = now.duration_since(*first);
        if !health.window.is_zero() && elapsed > health.window.saturating_mul(2) {
            *first = now;
        } else if elapsed >= health.window {
            self.first_failure = None;
            (health.on_write_failure)();
        }
        true
    }
}

impl Write for Writer<'_> {
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while let Some(packet) = self.pending.pop_front() {
                if !self.send(&[IoSlice::new(&packet)], packet.len()) {
                    self.pending.push_front(packet);
                    ready!(self.fd.poll_write_ready(cx))?.clear_ready();
                }
            }
            let Some(reflected) = self.reflected else {
                break;
            };
            let mut frames = reflected.lock().expect("TUN loopback frames");
            if frames.is_empty() {
                break;
            }
            mem::swap(&mut self.pending, &mut frames);
        }
        Poll::Ready(Ok(()))
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        for packet in packets {
            let len = packet.head.len() + packet.body.iter().map(Bytes::len).sum::<usize>();
            // Linux writev 最多接受 1024 段，首段留给包头。
            if self.pending.is_empty() && packet.body.len() < 1024 {
                let mut pieces = SmallVec::<[IoSlice<'_>; 4]>::new();
                pieces.push(IoSlice::new(packet.head));
                pieces.extend(packet.body.iter().map(|bytes| IoSlice::new(bytes)));
                if self.send(&pieces, len) {
                    continue;
                }
            }
            // drive 只在上批清空后才给下一批，因此背压最多暂存一个批次。
            let mut bytes = Vec::with_capacity(len);
            bytes.extend_from_slice(packet.head);
            for body in packet.body {
                bytes.extend_from_slice(body);
            }
            self.pending.push_back(bytes.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn short_write_drops_the_packet_and_signals_failure_without_retrying() {
        // 空的非阻塞管道只接纳前缀。重复引用同一块内存即可超过默认管道容量。
        let (mut reader, pipe) = io::pipe().unwrap();
        let queue = register(pipe.into()).unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let count = calls.clone();
        let health = TunHealthCounters::new(Duration::ZERO, move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        let mut writer = Writer {
            fd: &queue,
            health: Some(&health),
            first_failure: None,
            reflected: None,
            pending: VecDeque::new(),
        };
        let chunk = [0; 4096];
        let pieces = [IoSlice::new(&chunk); 1024];
        let len = pieces.len() * chunk.len();
        assert!(writer.send(&pieces, len));
        assert!(writer.pending.is_empty());
        drop(queue);
        let written = io::copy(&mut reader, &mut io::sink()).unwrap();
        assert!(written > 0 && written < len as u64);
        assert_eq!(health.short_writes(), 1);
        assert_eq!(health.write_packets(), 0);
        assert_eq!(health.write_errors(), 0);
        assert_eq!(health.write_would_block(), 0);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
