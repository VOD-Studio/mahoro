# Mihomo TUN, Redir, TProxy & Rust (`smoltcp` / `tun-rs`) Research Report

## 1. Mihomo Baseline: TUN, Redir, TProxy & Interface Binding

### 1.1 TUN Configuration & Stack Modes
- **Supported stacks**: `gVisor`, `System`, `Mixed`, `Mips` (`reference/mihomo/constant/tun.go:8-20,39-51`); default in config is `C.TunMips` (`reference/mihomo/config/config.go:548`). `sing-tun` version is `github.com/metacubex/sing-tun v0.4.29` (`reference/mihomo/go.mod:42`).
- **Defaults**:
  - `Inet4Address`: derived from `dns.FakeIPRange` (default `198.18.0.1/16`, `reference/mihomo/config/config.go:513`) narrowed to `/30` (`198.18.0.1/30`, `reference/mihomo/config/config.go:1687-1692,1706`).
  - `Inet6Address`: `fdfe:dcba:9876::1/126` (`reference/mihomo/config/config.go:552`).
  - `MTU`: `9000` when unset (`reference/mihomo/listener/sing_tun/server.go:192-195`); `GSOMaxSize`: `65536` when unset (`server.go:145-147`).
  - `UDPTimeout`: `5m` (`reference/mihomo/listener/sing/sing.go:32`, wired in `server.go:196-201`); `ICMPTimeout`: `10s` (`sing.go:33`, wired in `server.go:202-207`).
  - `DNSHijack`: `["0.0.0.0:53"]` (`config/config.go:549`), plus auto-appended `<tun_addr.Next()>:53` for every `Inet4Address`/`Inet6Address` (e.g., `198.18.0.2:53`, `fdfe:dcba:9876::2:53`), which are blacklisted from system DNS via `resolver.AddSystemDnsBlacklist` (`server.go:298-308,492-494`).
  - `ProcessorsPerChannel`: `1` to cut gVisor memory usage (`config/config.go:555`).
  - `RecvMsgX: true`, `SendMsgX: false` (Darwin kernel freeze warning under multi-thread downloads, `config/config.go:553-554`).

### 1.2 Redir (`listener/redir/`) & TProxy (`listener/tproxy/`)
- **Redir (TCP-only NAT original-dst recovery)**:
  - **Linux**: `getsockopt(fd, IPPROTO_IP, SO_ORIGINAL_DST=80)` for IPv4 and `getsockopt(fd, IPPROTO_IPV6, IP6T_SO_ORIGINAL_DST=80)` for IPv6 (`reference/mihomo/listener/redir/tcp_linux.go:16-64`). On `linux/386`, invokes `SYS_SOCKETCALL` with `GETSOCKOPT=15` (`listener/redir/tcp_linux_386.go:8-17`); other Linux arches call `SYS_GETSOCKOPT` directly (`listener/redir/tcp_linux_other.go:7-14`).
  - **macOS (Darwin)**: Opens `/dev/pf` (`O_RDONLY`) and issues `ioctl(fd, DIOCNATLOOK, &pfioc_natlook)` with `direction=PfOut`, `af=AF_INET`, `proto=IPPROTO_TCP` (`listener/redir/tcp_darwin.go:11-58`). Note: mihomo's Darwin redir is **IPv4-only** (`tcp_darwin.go:38,54-56`).
  - **FreeBSD**: `listener/redir/tcp_freebsd.go:16-66` uses Linux's `SO_ORIGINAL_DST=80` / `IP6T_SO_ORIGINAL_DST=80` via `SYS_GETSOCKOPT` (note: native FreeBSD `pf` uses `/dev/pf` `DIOCNATLOOK` like Darwin; Rust port should support `/dev/pf` on FreeBSD rather than blindly copying the Linux constant).
  - **Other OSes**: unsupported stub (`listener/redir/tcp_other.go:12-14`).
- **TProxy (Linux-only TCP + UDP, `listener/tproxy/`)**:
  - **Socket options** (`listener/tproxy/setsockopt_linux.go:10-56`, `udp_linux.go:16-19`): `SO_REUSEADDR`, `IP_TRANSPARENT`, `IPV6_TRANSPARENT` (`0x4b`), `IP_RECVORIGDSTADDR`, `IPV6_RECVORIGDSTADDR` (`0x4a`), plus `IP_RECVTOS` / `IPV6_RECVTCLASS` for DSCP extraction (`udp_linux.go:133-165`).
  - **MPTCP trap**: `listener/tproxy/tproxy.go:51-54` explicitly disables MPTCP on the TCP listener because Go 1.24+ enables MPTCP by default, breaking TProxy on certain Linux kernels.
  - **TCP**: Original destination is directly `conn.LocalAddr()`; listener address is passed via `WithInAddr(l.listener.Addr())` (`tproxy.go:36-42`).
  - **UDP**: `ReadMsgUDPAddrPort` reads ancillary `oob[1024]`, extracts original dst via `ParseOrigDstAddr` (`udp.go:67-93`, `udp_linux.go:99-131`), unmaps IPv4-in-IPv6 `lAddr`. `WriteBack` creates a per-`(local, remote)` non-local-bound socket (`IP_TRANSPARENT` + `bind(rAddr)` + `connect(lAddr)` in `udp_linux.go:23-70`), cached in `tunnel.NatTable()` with a reader goroutine (`packet.go:28-117`).
  - **Automated iptables (`tproxy_iptables.go`)**: Mutually exclusive with TUN (`reference/mihomo/hub/executor/executor.go:485-488`). Sets `DefaultRoutingMark` to `2158` (`executor.go:522`, cleaned in `tproxy_iptables.go:122`), uses `PROXY_FWMARK = PROXY_ROUTE_TABLE = 0x2d0` (`tproxy_iptables.go:21-24`), installs `ip rule add fwmark 0x2d0 lookup 0x2d0` + `ip route add local default dev <iface> table 0x2d0` (`tproxy_iptables.go:41-42`), `mangle` chains (`mihomo_divert` with `-m socket`, `mihomo_prerouting` `TPROXY --on-port`, `mihomo_output` `MARK --set-mark 0x2d0` bypassing `DefaultRoutingMark` and RFC1918/multicast/docker `172.17.0.0/16`), optional `nat` DNS `REDIRECT` (`tproxy_iptables.go:53-110`), and `MASQUERADE`/`ip_forward=1` when `inbound-interface != "lo"` (`tproxy_iptables.go:45-51,81-83`).

### 1.3 Interface Discovery & Loop-Avoidance Dialer
- **`component/iface/`**: Caches `ifMapByName`, `ifMapByAddr`, and a `bart.Table[*Interface]` LPM prefix table behind a 20s `singledo` cache (`reference/mihomo/component/iface/iface.go:29-35,89-92,122-138`), flushed on default-interface change (`listener/sing_tun/server.go:372`).
- **`auto-detect-interface`**: Registers `cDialerInterfaceFinder` via CAS into `dialer.DefaultInterfaceFinder` (forbids two TUN listeners using it, `server.go:381-390`). Resolves egress interface by destination -> `0.0.0.0` -> `::`, rejecting `tunName` and returning `"<invalid>"` on failure to prevent routing loops (`server.go:614-643`).
- **Outbound socket loop avoidance (`component/dialer/`)**:
  - **Linux**: `SO_BINDTODEVICE` (`bind_linux.go:21`) and/or `SO_MARK` (`mark_linux.go:29`).
  - **macOS**: `IP_BOUND_IF` / `IPV6_BOUND_IF` by `iface.Index` (`bind_darwin.go:25-27`).
  - **Windows**: `IP_UNICAST_IF` (**big-endian** `uint32` interface index, `bind_windows.go:20-29`) and `IPV6_UNICAST_IF` (host-order `ifaceIdx`, `bind_windows.go:31-37`), with IPv4-only fallback on wildcard `udp6` (`bind_windows.go:56-68`). Windows < 10 forces `EnforceBindInterface = true` (`server_windows.go:32-35`).
  - **FreeBSD / other**: Falls back to setting `LocalAddr` from the interface's IP (`bind_others.go:10-20`, `bind.go:12-92`).
  - **Android CMFA**: `DefaultSocketHook` overrides all interface/mark/TFO bindings (`dialer.go:103-105,160-162,196-198`, `socket_hook.go:10-27`).

---

## 2. `smoltcp` + `tokio` Integration for `tun.stack: gvisor / mixed`

### 2.1 Stack Mode Mapping in Rust
| Mihomo `tun.stack` | TCP Path | UDP Path | ICMP Path | Primary Use |
|---|---|---|---|---|
| `gvisor` (pure userspace) | `smoltcp` TCP state machine | L3 direct parse + NAT table | L3 direct parse + echo/forward | Portable default, Android/iOS, unprivileged/fd TUN |
| `mixed` | System kernel TCP (local NAT/listener or `auto-redirect`) | L3 direct parse + NAT table | L3 direct parse + echo/forward | Desktop Linux/macOS/Windows high TCP throughput without userspace TCP |
| `system` | System kernel TCP | System kernel UDP | L3/kernel ICMP | Native stack where OS routing permits |

*Design note*: Neither `gvisor` nor `mixed` should route UDP or ICMP through `smoltcp::socket::udp::SocketSet`—handling UDP and ICMP directly at the L3 packet boundary before `smoltcp::Interface` eliminates per-flow `SocketSet` scans and unlocks full RFC 4787 Endpoint-Independent NAT.

### 2.2 Single-Actor `smoltcp` + `tokio` Architecture
`smoltcp` is synchronous, poll-driven, and designed for `no_std` ([docs.rs/smoltcp](https://docs.rs/smoltcp/)). It does not spawn threads or implement `AsyncRead`/`AsyncWrite`. The clean Tokio integration pattern is a **single dedicated actor task** owning:
1. **`smoltcp::iface::Interface`**: Initialized with `Config::new(HardwareAddress::Ip)` over a virtual `Device` with `Medium::Ip` ([docs.rs/smoltcp/phy/Medium](https://docs.rs/smoltcp/latest/smoltcp/phy/enum.Medium.html)), `iface.set_any_ip(true)` ([docs.rs/smoltcp/iface/Interface](https://docs.rs/smoltcp/latest/smoltcp/iface/struct.Interface.html#method.set_any_ip)), and default routes (`0.0.0.0/0`, `::/0`) so `smoltcp` accepts packets addressed to arbitrary remote IPs.
2. **Virtual `Device` (`VecDeque<Vec<u8>>` RX/TX rings)**: `receive()` pops one IP packet from the RX ring; `transmit()` pushes one serialized IP packet into the TX ring for flushing to `tun_rs::AsyncDevice`. Set `DeviceCapabilities::max_transmission_unit = tun_mtu` and `ChecksumCapabilities` carefully (see §4).
3. **Event loop (`tokio::select!`)**:
   - **TUN RX branch**: Read packet(s) from `tun_rs::AsyncDevice` (or `recv_multiple` on Linux offload). Demux IPv4/IPv6 header (`version`, `protocol`/`next_header`):
     - **UDP** -> DNS hijack check -> L3 UDP NAT table (bypass `smoltcp`).
     - **ICMPv4 / ICMPv6** -> L3 ICMP handler (bypass `smoltcp`).
     - **TCP** -> Check for SYN (`SYN && !ACK`) targeting an unknown 4-tuple -> **Dynamic Accept** (below) -> push into virtual `Device` RX queue -> drain via `iface.poll_ingress_single()` + `iface.poll_egress()` ([docs.rs/smoltcp/iface/Interface](https://docs.rs/smoltcp/latest/smoltcp/iface/struct.Interface.html#method.poll_ingress_single)).
   - **App wakeup branch**: Notified (`tokio::sync::Notify` / mpsc) whenever any `SmolTcpStream` reads from its RX ring (freeing TCP receive window -> needs ACK/window update) or writes to its TX ring (needs segment emission via `poll_egress`).
   - **Timer branch**: `tokio::time::sleep_until(deadline)` derived from `iface.poll_delay(now, &sockets)` ([docs.rs/smoltcp/iface/Interface](https://docs.rs/smoltcp/latest/smoltcp/iface/struct.Interface.html#method.poll_delay)) for TCP retransmissions, delayed ACK, TIME_WAIT, and keepalive.

### 2.3 Dynamic TCP Accept & `AsyncRead`/`AsyncWrite` Bridge
`smoltcp` has no wildcard `accept()` socket; each `tcp::Socket` binds a single endpoint. To mirror gVisor's `tcp.NewForwarder`:
1. On ingress TCP packet with `SYN=1, ACK=0` and no existing `(src_ip, src_port, dst_ip, dst_port)` entry:
   - Allocate `tcp::Socket::new(SocketBuffer::new(vec![0; rx_cap]), SocketBuffer::new(vec![0; tx_cap]))`.
   - Map `tun.congestion-controller` (`server.go:507`) via `socket.set_congestion_control(CongestionControl::Cubic | Reno | None)` (requires `socket-tcp-cubic` / `socket-tcp-reno` Cargo features; [docs.rs/smoltcp/socket/tcp/Socket](https://docs.rs/smoltcp/latest/smoltcp/socket/struct.Socket.html#method.set_congestion_control)). Note: BBR is not built into `smoltcp` ([smoltcp-rs/smoltcp](https://github.com/smoltcp-rs/smoltcp)).
   - Call `socket.listen(dst_endpoint)` (because `any_ip=true`, `smoltcp` matches the SYN against `dst_endpoint`), insert into `SocketSet`, and push the SYN into the virtual `Device` RX queue so `poll_ingress_single` immediately transitions `Listen -> SynReceived` and emits `SYN-ACK`.
   - Wrap the `SocketHandle` + shared ring/waker pair into a `SmolTcpStream` implementing `tokio::io::AsyncRead + AsyncWrite`, and dispatch into the tunnel (or TCP DNS hijack).
2. **Half-close & teardown**: Forward `poll_shutdown` -> `socket.close()` (FIN); drop of `SmolTcpStream` -> `socket.abort()` (RST) if ungraceful; reap `State::Closed` handles on poll to reclaim buffers promptly.

### 2.4 UDP Endpoint-Independent NAT (RFC 4787 EIM)
- **Mihomo semantics**: `EndpointIndependentNat` (`listener/sing_tun/server.go:500`, `config/tun.go:53`) determines NAT session keying:
  - **EIM enabled (`true`)**: Key UDP session by `src_ip:src_port` only (reuses one outbound NAT mapping/port across distinct destinations, matching `listener/sing/sing.go:215-232` where `C.TUN` omits `connID` override so `NatTable` keys by `src_addr`).
  - **EIM disabled (`false`)**: Key by 4-tuple `(src_ip, src_port, dst_ip, dst_port)` or per-connection UUID (`sing.go:158,202`).
- **Rust L3 fast-path**: Parse IPv4/IPv6 + UDP header directly (zero `smoltcp` involvement), verify/strip checksum, dispatch datagram with `(src, dst)` to the NAT/tunnel layer. On `WriteBack(payload, remote_src)`, synthesize IPv4/IPv6 + UDP packet with `src=remote_src, dst=client_src` and push to TUN TX. Enforce idle expiry per `udp-timeout` (default 300s, `sing.go:32`).

### 2.5 ICMP Forwarding & Fake Ping Echo
Exact parity with `reference/mihomo/listener/sing_tun/prepare.go:18-52`:
- Intercept ICMPv4 Echo Request (type 8) and ICMPv6 Echo Request (type 128) at L3.
- **Fake ping echo** (synthesize Echo Reply locally and inject into TUN TX) if ANY of:
  1. `disable-icmp-forwarding == true` (`prepare.go:21`),
  2. `dst` falls inside TUN `Inet4Address` or `Inet6Address` (`prepare.go:38-47`),
  3. `resolver.IsFakeIP(dst)` (`prepare.go:48-50`).
- **Direct ICMP forward**: Otherwise open/reuse a direct ICMP socket (`SOCK_DGRAM`/`IPPROTO_ICMP` unprivileged where supported, else `SOCK_RAW`) bound with loop-avoidance control (`dialer.ICMPControl`, `dialer.go:194-220`) and timeout `icmp-timeout` (default 10s, `sing.go:33`), relaying Echo Replies back to TUN TX.

### 2.6 DNS Hijack
Exact parity with `reference/mihomo/listener/sing_tun/dns.go:21-138` & `server.go:283-308,494`:
- **Match rule (`ShouldHijackDns`)**: Match if `dst == entry` OR (`entry.ip.is_unspecified() && dst.port() == 53`) (`dns.go:21-28`). Automatically append `<tun_inet4.next>:53` and `<tun_inet6.next>:53` to the hijack list (`server.go:298-308`) and blacklist those IPs from system DNS to prevent DNS recursion (`server.go:494`).
- **TCP hijack**: In the TCP accept path, if `ShouldHijackDns(dst)` is true, route `SmolTcpStream` straight to `relay_dns_tcp` (`dns.go:30-35`) with read timeout instead of the proxy tunnel.
- **UDP hijack**: In the L3 UDP fast-path, if `ShouldHijackDns(dst)` is true, bypass NAT table allocation completely and spawn a bounded-timeout DNS relay task (`dns.go:38-51,106-138`), writing the DNS response straight back to TUN TX with swapped `src`/`dst`.

---

## 3. OS-Specific TUN & Auto-Route / Auto-Redirect Matrix

### 3.1 Linux (`rtnetlink` / `nftnl` / `iptables`)
- **TUN device**: `tun-rs` (`DeviceBuilder::new().name(...).mtu(...).offload(gso).build_async()`, [docs.rs/tun-rs](https://docs.rs/tun-rs/)); retrieve name of pre-opened fd via `ioctl(fd, TUNGETIFF)` (`listener/sing_tun/tun_name_linux.go:12-25`).
- **`auto-route` via `rtnetlink`** ([docs.rs/rtnetlink](https://docs.rs/rtnetlink/)):
  - Bring link up (`handle.link()`), assign `Inet4Address`/`Inet6Address` (`handle.address()`), install default routes in custom table `IPRoute2TableIndex` (default `2022`) via `handle.route().add(...)` (`RTM_NEWROUTE`, [docs.rs/rtnetlink/route/RouteAddRequest](https://docs.rs/rtnetlink/latest/rtnetlink/struct.RouteAddRequest.html)), and install policy rules starting at `IPRoute2RuleIndex` (default `9000`) via `handle.rule().add()` (`RTM_NEWRULE`, [docs.rs/rtnetlink/rule/RuleAddRequest](https://docs.rs/rtnetlink/latest/rtnetlink/struct.RuleAddRequest.html)) for `include/exclude-uid`, `include/exclude-interface`, `strict-route`, and `fwmark` bypass.
  - Subscribe to netlink multicast groups (`RTNLGRP_LINK`, `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE`) to drive default-interface change callbacks (`server.go:343-379`).
- **`auto-redirect` (Linux-only, `redirect_linux.go:3`, requires `auto-route`, `server.go:431-479`)**:
  - Uses **`nftables`** by default (table `"mihomo"`, `server.go:446`), falling back to `iptables` when `DISABLE_NFTABLES=1` (`server.go:438,447`).
  - Default marks: `AutoRedirectInputMark = 0x2023`, `AutoRedirectOutputMark = 0x2024` ([SagerNet/sing-tun](https://github.com/SagerNet/sing-tun), wired in `server.go:220-227`). When `route-address-set` or `route-exclude-address-set` is configured, enables `AutoRedirectMarkMode = true` (`server.go:456-477`), CAS-sets `DefaultRoutingMark = outputMark` (rejecting conflict with manual `routing-mark`, `server.go:535-540`), and hooks rule-provider reload callbacks to call `UpdateRouteAddressSet()` (`server.go:541-543,558-603`).
  - **Rust implementation choice**:
    - `nftnl` ([docs.rs/nftnl](https://docs.rs/nftnl/), [github.com/mullvad/nftnl-rs](https://github.com/mullvad/nftnl-rs)): Safe wrapper over `libnftnl` + `mnl` supporting atomic `Batch`, `Table`, `Chain`, `Rule`, named/anonymous `Set`, `Meta`, `Bitwise`, `Payload`, `Ct`, `Socket`. **Caveats**: links C `libnftnl`/`libmnl` (harder static musl cross-compile) and lacks some high-level helpers for `tproxy`/`redirect`/interval-set edge cases (note `sing-tun`'s known `EEXIST` interval-end bug on `240.0.0.0/4` and `ff00::/8` in nftables netlink batches).
    - Alternative: pure-Rust `NETLINK_NETFILTER` encoding (zero C deps for static Linux builds) or `nft -j` (`nftables` crate) fallback; keep `iptables` CLI fallback for legacy kernels without `nf_tables`.

### 3.2 macOS (Darwin: `utun` / `PF_ROUTE` / `pf`)
- **TUN device**: `utun` via `tun-rs` (`AF_SYSTEM` / `SYSPROTO_CONTROL` `com.apple.net.utun_control`). Device name MUST match `utun<N>` (`server.go:81-82,122-132`); existing fd name queried via `getsockopt(fd, SYSPROTO_CONTROL=2, UTUN_OPT_IFNAME=2)` (`tun_name_darwin.go:5-11`). `tun-rs` strips the 4-byte `AF_INET`/`AF_INET6` PI header when `packet_information(false)` ([docs.rs/tun-rs](https://docs.rs/tun-rs/)).
- **Batch I/O trap**: `recvmsg_x` is safe (default `true`), but `sendmsg_x` MUST stay `false` by default because Darwin's kernel can freeze under multi-threaded downloads (`config/config.go:553-554`).
- **`auto-route`**: Configure IPv4/IPv6 split default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1` minus `route-exclude-address`) via BSD `PF_ROUTE` socket (`RTM_ADD`/`RTM_DELETE`) without destroying the DHCP default gateway; monitor default interface via `PF_ROUTE` / `SystemConfiguration` (`SCDynamicStore`). Outbound loop avoidance uses `IP_BOUND_IF`/`IPV6_BOUND_IF` (`bind_darwin.go:25-27`).
- **`redir`**: `/dev/pf` `DIOCNATLOOK` (`tcp_darwin.go:11-58`); extend to support `AF_INET6` as well as `AF_INET`.

### 3.3 Windows (`WinTun` / IPHelper)
- **TUN device**: `wintun` crate ([docs.rs/wintun](https://docs.rs/wintun/)) or `tun-rs` Windows backend (loads `wintun.dll`). Start session via `Adapter::start_session(capacity)` where `capacity` is a power of two in `[MIN_RING_CAPACITY = 0x2_0000 (128 KiB), MAX_RING_CAPACITY = 0x400_0000 (64 MiB)]` ([docs.rs/wintun/constant.MAX_RING_CAPACITY](https://docs.rs/wintun/latest/wintun/constant.MAX_RING_CAPACITY.html)). Use `allocate_send_packet`/`send_packet`, `try_receive`/`receive_blocking`, and `session.shutdown()` on close. Mirror `server_windows.go:12-27` (retry up to 3x if creation fails after >=1s due to transient adapter cleanup race) and set `TunnelType` (`server_windows.go:30`).
- **`auto-route` via IPHelper (`windows-sys` `Win32::NetworkManagement::IpHelper`)**:
  - Add routes with `CreateIpForwardEntry2` (`MIB_IPFORWARD_ROW2`, [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2)).
  - Set MTU and lowest interface metric (highest route priority) with `SetIpInterfaceEntry` (`MIB_IPINTERFACE_ROW`, [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setipinterfaceentry)).
  - Watch default-interface / route changes with `NotifyRouteChange2` ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2)).
  - Bind outbound sockets with `IP_UNICAST_IF` (**big-endian** index, [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options), `bind_windows.go:20-29`) and `IPV6_UNICAST_IF` (host-order index, `bind_windows.go:31-37`).

### 3.4 FreeBSD
- **TUN device**: `/dev/tun` via `tun-rs` with `packet_information(false)` ([docs.rs/tun-rs](https://docs.rs/tun-rs/)).
- **`auto-route` & gaps**: `sing-tun` historically lacked full FreeBSD `NetworkUpdateMonitor`/`auto-route` support ([SagerNet/sing-tun](https://github.com/SagerNet/sing-tun)). In Rust, implement `PF_ROUTE` (`RTM_ADD`/`RTM_DELETE` + route monitor) and `SIOCSIFADDR`/`SIOCSIFMTU` directly; outbound loop avoidance falls back to interface IP binding (`bind_others.go:10-20`, `bind.go:55-92`) unless `SO_SETFIB` is used.
- **`redir`**: Implement `/dev/pf` `DIOCNATLOOK` (fixing `tcp_freebsd.go`'s Linux `SO_ORIGINAL_DST=80` copy) and optionally `IP_BINDANY`/`IPV6_BINDANY` for FreeBSD TProxy.

### 3.5 Android (`file-descriptor` + `cmfa`)
- **Pre-opened fd**: Android `VpnService.Builder.establish()` yields a TUN fd (`server.go:157-165`); wrap in Rust with `unsafe { tun_rs::AsyncDevice::from_fd(fd) }` (transfers ownership) or `BorrowedAsyncDevice` (caller retains ownership, [docs.rs/tun-rs/AsyncDevice](https://docs.rs/tun-rs/latest/tun_rs/struct.AsyncDevice.html#method.from_fd)). Resolve interface name with `TUNGETIFF` (`tun_name_linux.go:12-25`).
- **Android 14+ SELinux netlink ban**:
  - Do NOT start `NetworkUpdateMonitor` when `!auto-route && !auto-detect-interface` (`server.go:343`).
  - `RTM_GETLINK` is denied on Android 14+; mirror `component/iface/anet/interface_android.go:126-367` & `netlink_android.go:55-106`: dump `RTM_GETADDR` (`AF_UNSPEC`) to collect active `ifindex`es, then resolve name/MTU/flags via `SIOCGIFNAME`, `SIOCGIFMTU`, `SIOCGIFFLAGS` ioctls on a `SOCK_DGRAM` socket.
- **`cmfa` vs standalone Android**:
  - **Standalone (`android && !cmfa`, `server_android.go:1,49-77`)**: Runs `PackageManager` to map `uid % 100000` (multi-user Android UID offset, `server_android.go:64,67`) to package/shared names for `include/exclude-package` iproute2 UID rules and process matching.
  - **Embedded `cmfa` (`!android || cmfa`, `server_notandroid.go:1-11`)**: `buildAndroidRules` is a no-op (app filtering done in Kotlin `VpnService.Builder`), and `dialer.DefaultSocketHook` (`socket_hook.go:10-27`, `dialer.go:103,160,196`) invokes `VpnService.protect(fd)` instead of `SO_BINDTODEVICE`/`SO_MARK`.

---

## 4. Throughput, GSO & MTU Traps + `lwip` Fallback Criteria

### 4.1 Critical Traps
1. **GSO/GRO vs `smoltcp` boundary**: Linux `tun-rs` `.offload(true)` enables `IFF_VNET_HDR` + `VIRTIO_NET_HDR_LEN` (10 bytes) with `recv_multiple`/`send_multiple` + `GROTable` (up to 4x Linux TUN throughput, [docs.rs/tun-rs](https://docs.rs/tun-rs/)). **Trap**: `offload(true)` cannot be combined with `packet_information(true)` or TAP, and `smoltcp` does NOT accept GSO super-packets (> MTU) or `virtio_net_hdr`. You MUST use `tun-rs::recv_multiple` to segment incoming GSO frames into `<= MTU` packets before feeding `smoltcp`, and batch `smoltcp`'s TX packets through `tun-rs::send_multiple(&mut gro_table, ...)` to coalesce them back into GSO writes.
2. **MTU & MSS alignment**: Mihomo defaults TUN MTU to `9000` (`server.go:192-195`). Higher MTU cuts per-byte syscall and `smoltcp::poll` overhead dramatically, **provided** `DeviceCapabilities::max_transmission_unit` matches the kernel TUN MTU (and on Android/fd mode, matches the actual fd MTU queried via `SIOCGIFMTU`). Any mismatch causes silent drops or IP fragmentation hitting `smoltcp`'s fixed `ASSEMBLER_MAX_SEGMENT_COUNT` / reassembly buffer caps ([smoltcp-rs/smoltcp](https://github.com/smoltcp-rs/smoltcp)).
3. **Checksum CPU hotspot vs kernel drops**: Software 1's-complement checksums are a top CPU consumer in `smoltcp` ([smoltcp-rs/smoltcp](https://github.com/smoltcp-rs/smoltcp)). Setting `ChecksumCapabilities` RX to `Checksum::None` is safe only when packets originate from the local kernel via TUN; setting TX to `Checksum::None` is **only** valid if `IFF_VNET_HDR` `VIRTIO_NET_HDR_F_NEEDS_CSUM` metadata is populated—otherwise Linux silently drops injected packets with invalid TCP/UDP checksums.
4. **`smoltcp` $O(N)$ `SocketSet` poll & static buffer RAM**: `smoltcp::iface::Interface::poll` linearly iterates `SocketSet` ([smoltcp-rs/smoltcp](https://github.com/smoltcp-rs/smoltcp)), and every TCP socket pre-allocates fixed RX/TX ring buffers. Sizing buffers too small (e.g., 4 KiB) bottlenecks high-BDP throughput even with window scaling; sizing them large (e.g., 128 KiB RX + 128 KiB TX = 256 KiB/conn) consumes **256 MiB at 1,000 concurrent connections**, blowing past iOS `NEPacketTunnelProvider`'s ~50 MiB memory limit.
5. **Single-actor head-of-line blocking**: Because `smoltcp` is single-threaded, calling blocking I/O or doing DNS/rule evaluation inside the `smoltcp` poll task stalls every TCP connection on the TUN device. Keep the actor strictly non-blocking (`poll_ingress_single` + bounded batch yield).
6. **Platform-specific landmines**: macOS `sendmsg_x` kernel freeze (`config.go:554`); Linux TProxy + MPTCP failure (`tproxy.go:51-54`); Linux `nftables` `EEXIST` on max-boundary CIDRs (`240.0.0.0/4`, `ff00::/8`); Windows `IP_UNICAST_IF` big-endian byte-order requirement (`bind_windows.go:22-24`).

### 4.2 Concrete Fallback Criteria: `smoltcp` -> `lwip` (or `mixed`/`system`)
Default to **pure-Rust `smoltcp` (TCP) + direct L3 (UDP/ICMP)** for `tun.stack: gvisor` to avoid C FFI (`cc` / NDK / MSVC cross-compile hazards) and `lwip`'s single-threaded callback/patched-`tcp_in.c` maintenance burden (cf. `eycorsican/leaf`'s forked `lwip-leaf`, [github.com/eycorsican/leaf](https://github.com/eycorsican/leaf)). Trigger a fallback to **`lwip`** (via `netstack-lwip` / C FFI) or **`mixed` (kernel TCP)** if benchmarking/profiling hits any of these quantitative gates:
1. **Memory ceiling on mobile/embedded (iOS/Android)**: If `smoltcp` per-socket static RX/TX buffers cannot sustain >= 300 Mbps per flow while keeping RSS < 25 MiB at 500 concurrent idle/active TCP flows -> fall back to `lwip` (whose shared `pbuf` pool allocates memory only for in-flight segments, giving substantially lower idle RAM per connection).
2. **High-concurrency CPU scaling**: If `smoltcp` $O(N)$ `SocketSet` polling causes > 2x CPU usage vs mihomo `gVisor`/`Mips` or > 5 ms p99 poll-loop latency at >= 2,000 concurrent TCP sockets -> shard/replace TCP stack with `lwip` (hash/PCB lookup) or `mixed` (kernel TCP).
3. **Throughput / BDP regression**: If `smoltcp` + `tun-rs` GSO/GRO (MTU 9000, `Cubic`) achieves < 70% of mihomo's `gVisor`/`Mips` loopback/LAN TCP throughput (e.g., due to missing BBR or copy overhead) -> prefer `mixed` (native OS TCP) on desktop and evaluate `lwip` for pure-userspace deployments.
4. **TCP compatibility regressions**: If real-world packet captures expose unfixable `smoltcp` state-machine issues (e.g., half-open/simultaneous close, out-of-order reassembly exhaustion under lossy cellular links, or required TCP options) -> provide a compile-time `lwip` backend behind a Cargo feature flag (`tun-lwip`).
