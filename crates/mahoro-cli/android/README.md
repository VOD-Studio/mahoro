# Embedding the Android VPN service

Build the shared library with the Android NDK linker for the chosen Rust
target. For example, after configuring the x86-64 Android toolchain, run

```sh
cargo rustc -p mahoro-cli --target x86_64-linux-android --release \
    --features android-cmfa --lib --crate-type cdylib
```

Package `libmahoro_cli.so` in the matching ABI directory. The native interface
is declared in [mahoro.h](mahoro.h). Start one service per process on a
background thread. Pass the absolute application data directory, YAML or
JSON profile bytes, a live TUN descriptor from the VPN service, and a socket
protection callback. The service copies the profile and duplicates the
descriptor before returning. The app can close its original descriptor.

The VPN service owns addresses, routes, app selection and VPN lifetime.
Mahoro enables the supplied TUN and disables automatic route management,
redirection and interface detection for this listener. It retains the
profile's packet stack, DNS settings and interface alias. A failed TUN open
or controller bind fails startup and releases the worker. The embedded
controller permits reading configuration and connections. It rejects
configuration replacement and patching. Stop and start to replace a profile.

The protection callback runs before TCP connect or UDP bind. Only return
success after the socket has been protected. The optional owner callback
receives numeric endpoints and the IP protocol number. Return a UID and,
when known, the application package name for process rules. Callbacks can
run concurrently. They must finish promptly and leave each descriptor open.
Keep the callbacks alive until `mahoro_android_stop()` returns. Stop waits
for workers and can be repeated. The library leaves process signal handlers
under the host's control.

## Java host

Include [Mahoro.java](java/org/mahoro/android/Mahoro.java) in the application
and apply [consumer-rules.pro](consumer-rules.pro) when shrinking the app.
Load the library once and call the blocking methods from the VPN service's
background thread. For an established `ParcelFileDescriptor` named `tun`,
the following starts the daemon and returns its numeric status.

```java
System.loadLibrary("mahoro_cli");
int status = Mahoro.start(getFilesDir().getAbsolutePath(), configBytes,
                          tun.getFd(), new Mahoro.VpnHost(this));
```

Release the service with `Mahoro.stop()` before discarding the callbacks.
The default host calls `VpnService.protect(int)` on each outbound socket.
On Android 10 or later it asks `ConnectivityManager` for the owning UID
and uses the first package the app can see for that UID. Override
`connectionOwnerUid` or `packageName` for another attribution policy.
An unavailable UID leaves the flow unattributed. A false result or Java
exception from `protect` blocks the socket.

## Network changes

Supply the network's DNS servers with `Mahoro.updateSystemDNS(String[])` or
`mahoro_android_update_system_dns()`. Use numeric endpoints with ports, such
as `192.0.2.1:53` or `[2001:db8::1]:53`. The host can replace the list before
startup and while the service is running. The list belongs to the process
and persists across service restarts. An empty list clears it. With no
servers, an explicit `system` upstream has no DNS targets. The implicit
system resolver used when the profile disables DNS keeps its defaults.

Replacing the list leaves cached answers in place. To discard cached
answers and close pooled resolver connections on a network change, call
`Mahoro.flushDNS()` or `mahoro_android_flush_dns()` separately.

## Emulator check

For DNS replacement and connection reset, run this from the repository
root on a disposable rooted emulator. The probe builds the pinned Go CMFA
resolver and compares it with both host APIs inside private networks.

```sh
python3 rust/app-cases/android-dns-parity.py --serial "$ANDROID_SERIAL" \
    --cc "$CC_x86_64_linux_android" --library "$LIBMAHORO" \
    --android-jar "$ANDROID_JAR" --d8 "$D8"
```

Use a disposable rooted emulator with `adb root`, a pinned Android Mihomo
binary built with `with_gvisor,cmfa`, and Rust binaries built with
`android-cmfa`. The NDK clang wrapper must match the emulator ABI. From the
repository root, run

```sh
python3 rust/app-cases/tun-android-parity.py --serial "$ANDROID_SERIAL" \
    --cc "$CC_x86_64_linux_android" --cmfa --original "$GO_REFERENCE" \
    --build "$MAHORO" --front-door "$FRONT_DOOR" --library "$LIBMAHORO" \
    --android-jar "$ANDROID_JAR" --d8 "$D8"
```

The probe creates a temporary TUN in a private network namespace and sends
IPv4 and IPv6 traffic to a local echo peer. It checks the controller, owner
metadata, protection failures, descriptor lifetime and restart. The Java
fixture uses the framework's `VpnService.protect(int)` and supplies a known
test identity for the private namespace. It does not establish a device-wide
VPN. Omit both SDK flags to run only the daemon and C checks.
