# ZeroTier leaf protocol

The implementation follows the MPL-2.0 [pinned Go engine](https://github.com/metacubex/zerotier-go/tree/13fa6f45da5f)
used by Mihomo v1.19.34. The Go module supplies test oracles only.
See [LICENSE](LICENSE) and [NOTICE](NOTICE) for attribution.

Run the following command from the repository root. The fixture exchanges
disposable identities over standard input and output and opens no external network.

```sh
python3 rust/app-cases/zerotier-protocol-parity.py
```
