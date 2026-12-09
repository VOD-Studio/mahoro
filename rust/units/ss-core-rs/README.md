# ss-core-rs

The rust-anything bridge checks the native registry and legacy password derivation in `mahoro-crypto` against the pinned Go core. The daemon calls the Rust implementation directly.

## Functions

- `ListCipher` (`transport/shadowsocks/core/cipher.go:79`)
- `Kdf` (`transport/shadowsocks/core/cipher.go:175`)

Go returns a nil slice for a zero key length. The bridge represents it as `None` and the native Rust API returns an empty byte vector.

`PickCipher` returns a Go connection interface. The native workspace tests compare selected cipher families, derived and explicit keys, IV or salt sizes, and errors against [the Go selection vectors](../../app-cases/fixtures/shadowsocks-core-vectors.txt).

## Run from the repository root

```sh
.codex/bin/rust-anything record rust/units/ss-core-rs --count 0 --inputs rust/units/ss-core-rs/inputs.jsonl
.codex/bin/rust-anything build rust/units/ss-core-rs
.codex/bin/rust-anything gate rust/units/ss-core-rs
cargo test -p mahoro-transport shadowsocks::embedded::tests
```
