# Local changes to crabtables 0.1.0

The sources come from the [published crate](https://crates.io/crates/crabtables/0.1.0).
The library uses the original package metadata and feature set. Examples, integration
test targets and the upstream CLI workspace are omitted.

In `src/lang/datatype.rs`, `tz_offset` widens `tm_gmtoff` to `i64`. The libc field
is a signed 32-bit value on Linux ARMv7 and MIPS32. This keeps time-based rule
compilation available on those targets.
