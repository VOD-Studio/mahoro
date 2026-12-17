# Changelog

## [v1.19.34](docs/releases/v1.19.34.md)

First stable Mahoro release for Linux, macOS and Windows. The version follows
the Mihomo v1.19.34 compatibility baseline.

- Ship one native CLI and daemon with separate application and compatibility banners.
- Package ten platform variants, including Linux musl and low-memory builds.
- Keep the installed Linux variant when the controller updates the core.
- Build all production crates from one Cargo workspace. Run CLI cases, recorded
  protocol vectors and interoperability tests against the production code.
