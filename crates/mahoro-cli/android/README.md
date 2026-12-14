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

## Emulator check

Use a disposable rooted emulator with `adb root`, a pinned Android Mihomo
binary built with `with_gvisor,cmfa`, and Rust binaries built with
`android-cmfa`. The NDK clang wrapper must match the emulator ABI. From the
repository root, run

```sh
python3 rust/app-cases/tun-android-parity.py --serial "$ANDROID_SERIAL" \
    --cc "$CC_x86_64_linux_android" --cmfa --original "$GO_REFERENCE" \
    --build "$MAHORO" --front-door "$FRONT_DOOR" --library "$LIBMAHORO"
```

The probe creates a temporary TUN in a private network namespace and sends
IPv4 and IPv6 traffic to a local echo peer. It checks the controller, owner
metadata, protection failures, descriptor lifetime and restart. It does not
establish a device-wide VPN.
