# Mahoro on OpenWrt

This directory maintains two native packages. `mahoro` installs the unmodified
Linux musl executable, its license notices and an opt-in procd service.
`luci-app-mahoro` adds **Services → Mahoro** to an existing LuCI installation.
Neither the standalone binary nor the service requires LuCI.

[Package workflow](../.github/workflows/openwrt.yml) · [Upstream binary workflow](../.github/workflows/release.yml) · [Pinned release](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.34)

## Release matrix

| OpenWrt package architecture | Linux release asset suffix | Profile | `.ipk` / `.apk` coverage |
| --- | --- | --- | --- |
| `x86_64` | `amd64-musl` | default | OpenWrt 24.10.8 (opkg) and 25.12.6 (apk) guest tests |
| `aarch64_generic` | `arm64-musl` | default | package builds only |
| `arm_cortex-a7_neon-vfpv4` | `armv7-musl-low-memory` | hard-float, reduced | package builds only |
| `riscv64_generic` | `riscv64-musl-low-memory` | RV64GC, reduced | package builds only |

Use the **exact** architecture reported by `opkg print-architecture` or
`apk --print-arch`. Don't force an ABI or use glibc binaries. The pinned default
build includes userspace TUN, FakeTCP, WireGuard, EasyTier, MASQUE and OpenVPN;
`--no-default-features --features low-memory` omits these. See the
[tagged features](https://github.com/VOD-Studio/mahoro/blob/v1.19.34/crates/mahoro-cli/Cargo.toml).
A source checkout may be ahead of the latest published artifacts.

Use a stock writable OpenWrt installation with base-files (BusyBox, procd,
jsonfilter), UCI, ubus and firewall4 (nftables-json, NAT/fib modules, ucode
with fs, ubus and uci). The managed service needs root and hard links between
`/usr/bin` and `/usr/libexec`; allow room for **two** uncompressed releases
while upgrading, plus config and provider data. The UI needs LuCI and rpcd.
No packages are installed by the daemon.

## Build

On x86-64 Linux use Python 3.11+, GNU tar, curl and SHA-256. The builder runs
offline, verifies the full release tarball against [pinned hashes](build.py)
before extraction, and installs its upstream URL and hash in
`/usr/share/mahoro/source`. When updating the pins, match the tag, asset names,
`SHA256SUMS.txt` and release asset digests; update the workflow and matrix
together. Use `--revision 2` etc. for packaging-only changes.

```sh
work=$(mktemp -d)
cd "$work"
curl -fsSLO https://github.com/VOD-Studio/mahoro/releases/download/v1.19.34/mahoro-linux-amd64-musl-v1.19.34.tar.gz
# APKv3 needs apk-tools 3.x. Skip this block for ipk-only builds.
curl -fsSLo apk-tools.apk https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/apk-tools-static-3.0.13-r0.apk
echo '69bed81c8fb0912e5fd0e069804d148dfcca6f00cc004b50c87cf68246a7461f  apk-tools.apk' | sha256sum -c - && tar -xzf apk-tools.apk sbin/apk.static
export APK="$work/sbin/apk.static"
cd -
for format in ipk apk; do
  python3 openwrt/build.py --cache "$work" --arch x86_64 --format "$format" --output "$work/packages"
done
(cd "$work/packages" && sha256sum *.ipk *.apk > SHA256SUMS.txt)
```

The `.apk` builder maps your uid to root in a private user namespace. It does
not require sudo. `APK` may also point to an existing `apk` with `mkpkg`.
For other targets substitute the asset suffix and `--arch`, and use separate
output directories. The workflow archives both package formats and checksums
for each target. These are local packages, **not** a signed distribution feed.

## Install and manage

Download a trusted build and verify the checksums on the builder before
transferring just the desired packages over SSH. On the router, install the
matching pair, or omit `luci-app-mahoro` for headless use. In these examples
`/tmp/mahoro-pkgs` contains only the verified files for this release and target.

```sh
cd /tmp/mahoro-pkgs
opkg install ./*.ipk                      # 24.10 only
apk add --allow-untrusted ./*.apk         # 25.12 only, verified local files only
```

The init script is enabled on installation but `mahoro.main.enabled=0` keeps
it inactive. Edit `/etc/mahoro/policy.json` as root (mode 0600). This is a JSON
subset of the Mihomo configuration: `proxies`, `proxy-groups`, `rules`, `hosts`,
`proxy-providers` and `rule-providers` only. The example is `MATCH,DIRECT`;
configure your own proxy and rules **before** enabling interception. The service
owns listeners, Controller, secret and logging; it does not accept arbitrary
TUN, DNS or external management settings. Use the standalone CLI for other
profiles. Service data and generated configs live in `/var/run/mahoro` and are
recreated on activation; keep durable inputs outside it.

```sh
uci set mahoro.main.enabled=1
uci commit mahoro
/etc/init.d/mahoro validate && /etc/init.d/mahoro start
/etc/init.d/mahoro status
# After editing the policy:
/etc/init.d/mahoro validate && /etc/init.d/mahoro reload
```

Without interception the mixed HTTP/SOCKS proxy listens on `127.0.0.1:17890`.
The service probes the authenticated Controller on `127.0.0.1:19090`; no token
is passed to LuCI. Set a router password, use HTTPS and restrict LuCI/ubus to
your management LAN. This package does not change uhttpd or open any WAN
ports. The `luci-app-mahoro` rpcd read ACL grants health, client settings and
the last 32 non-sensitive service events. Write access adds validation and
apply, not shell, file or general UCI access. Refresh the LuCI session after
installing. The UI never returns raw config, keys or proxy logs.

### Optional gateway or side-router interception

Keep a second management session open. On a gateway confirm the LAN device
and its IPv4 address. On a side router, route only selected clients through it
and configure forwarding, return routes and any required NAT in fw4 yourself.
Keep DHCP, DNS and the management path on the original router if appropriate.
Do not set the side router's own default route back through itself. Use the
trusted LAN input zone and retain WAN rejection. Reserve port 17892 on this LAN.

```sh
uci set mahoro.main.device=br-lan
uci set mahoro.main.address=192.168.1.1
uci add_list mahoro.main.client=192.168.1.20
uci add_list mahoro.main.client=192.168.1.21
uci add_list mahoro.main.bypass=192.168.1.21
uci set mahoro.main.intercept=1
uci commit mahoro
/etc/init.d/mahoro validate && /etc/init.d/mahoro reload
nft list table inet mahoro
```

This **replaces** the mixed listener with a TCP redirection listener bound to
the LAN address. Only new IPv4 TCP connections from listed RFC1918 clients on
the specified device are eligible. Bypass wins. Existing DNAT, locally addressed
traffic, private/local ranges and TCP port 53 are excluded. UDP, IPv6 and router
output are untouched. This is not a kill switch or a DNS/IPv6 leak prevention
mode. The package replaces its own `inet mahoro` table atomically and never
flushes fw4 or changes policy routing, DNS or sysctls. It refuses to replace a
foreign table of the same name. Stop interception immediately with
`/etc/init.d/mahoro stop`; set `enabled=0` and commit for subsequent boots.

### Updates and recovery

Keep the prior package pair and private backups of both configuration files.
Use the same package-manager commands with the new files, **not** the Controller
core updater. A running service validates the candidate before switching procd
instances. It checks both listener ownership and the authenticated Controller
before installing the new firewall transaction. Invalid candidates leave the
old process running; a failed start restores the previous executable and
configuration. A switch may interrupt connections. This is live recovery,
not persistent rollback across power loss: an unsuccessful post-install may
leave the new package unpacked. Restore the working policy and reinstall the
prior verified packages before rebooting if activation fails.

```sh
cd /tmp/previous-mahoro-pkgs
opkg --force-downgrade install ./*.ipk    # 24.10
apk add --allow-untrusted ./*.apk         # 25.12
/etc/init.d/mahoro status
```

To uninstall, use `opkg remove luci-app-mahoro` then `opkg remove mahoro`, or
`apk del luci-app-mahoro mahoro`. Omit the UI if not installed. Review retained
modified conffiles and `.apk-new`/`-opkg` files separately; they may be private.

## Repeat the isolated tests

Use the build inputs above plus unprivileged user/network/PID/mount namespaces,
`iproute2`, `unshare`, `nsenter`, `chroot`, a kernel with veth and nftables NAT,
Node.js, npm and Chromium. The runner verifies the official rootfs checksums,
then runs each real package manager, procd, ubus, fw4, dnsmasq, rpcd, uhttpd,
LuCI and Mahoro in disposable namespaces. LAN and WAN are separate veth peers;
no host network settings or root privileges are needed. The guests share the
host kernel; these are not tests of target-specific drivers or flash storage.

```sh
export NODE_PATH="$work/node_modules" CHROMIUM="$(command -v chromium)"
npm install --ignore-scripts --prefix "$work" playwright-core@1.55.0
for format in ipk apk; do
  python3 openwrt/build.py --cache "$work" --arch x86_64 --format "$format" --revision 2 --output "$work/packages"
done
for release in 24.10.8 25.12.6; do
  curl -fsSL "https://downloads.openwrt.org/releases/$release/targets/x86/64/openwrt-$release-x86-64-rootfs.tar.gz" \
    -o "$work/openwrt-$release-x86-64-rootfs.tar.gz"
  python3 openwrt/tests/lifecycle.py --cache "$work" --release "$release" --packages "$work/packages"
done
```

Expect one deliberately rejected upgrade per guest. The test checks the old
PID and real traffic, downgrades, upgrades successfully, forces an inbound bind
failure, and checks removal with interception active. Browser actions use a real
LuCI login; separate HTTP RPC calls check anonymous and read-only denial.
