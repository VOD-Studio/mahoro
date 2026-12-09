# ssr-tools-rs

The rust-anything differential bridge calls the same digest and HMAC implementation in `mahoro-crypto` as the native SSR transport.

## Functions

- `HmacMD5` (`transport/ssr/tools/crypto.go:11`)
- `HmacSHA1` (`transport/ssr/tools/crypto.go:17`)
- `MD5Sum` (`transport/ssr/tools/crypto.go:23`)
- `SHA1Sum` (`transport/ssr/tools/crypto.go:29`)

The native transport uses Cargo dependencies directly. The bridge exists to compare the four exports against the pinned Go sources.

The Go cgo generator cannot bridge the buffer pointer in `AppendRandBytes` or the stateful XorShift methods. The native workspace tests compare their behavior with [Go-generated vectors](../../app-cases/fixtures/ssr-tools-vectors.txt). These cover the random append length and preserved prefix, plus complete XorShift outputs from the seed lengths used by the transport.

## Run from the repository root

```sh
.codex/bin/rust-anything record rust/units/ssr-tools-rs --inputs rust/units/ssr-tools-rs/inputs.jsonl
.codex/bin/rust-anything build rust/units/ssr-tools-rs
.codex/bin/rust-anything gate rust/units/ssr-tools-rs
cargo test -p mahoro-transport ssr::tools::tests
```
