# Partial writes in tokio-rustls-jls

Mahoro vendors [tokio-rustls-jls 0.1.0](https://crates.io/crates/tokio-rustls-jls/0.1.0), revision `2b77d19bcd34e2b700ea1328d678f1fea5bb5f77`, with its original licenses. The published archive has SHA-256 `48ecadb6eccd7be9c54152ee09392ce7046596cfa94211ba01d64af58a265df8`.

The TLS session owns ciphertext awaiting a transport write. The short-lived stream adapter is recreated on each poll. Reporting Pending after accepting plaintext caused the next poll to append the same bytes again. The scalar write path now reports the number of bytes accepted, as in the vectored path and tokio-rustls 0.26.6. The server trace omits decrypted data and JLS identifiers. Rejected JLS handshakes and early data read failures return I/O errors. Mahoro handles JLS fallback separately in its inbound crate.

[Backpressure regression test](../../crates/mahoro-tls/src/server_ech/tests.rs) · [VMess over mKCP with ECH](../../rust/app-cases/vmess-inbound-parity.py)
