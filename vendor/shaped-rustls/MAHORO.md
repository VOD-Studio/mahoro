# Mahoro's shaped-rustls dependency

This directory contains the published `shaped-rustls` 0.23.4600 sources from upstream revision `474a31b7cb158a681970d048734abc7d7b4d1adc`. The upstream license files are included. [Upstream revision](https://github.com/aimalygin/shaped-rustls/tree/474a31b7cb158a681970d048734abc7d7b4d1adc)

The local ECH changes make the inner transcript match the exact extension bytes a peer reconstructs from the outer ClientHello. Outer version overrides stay outside the inner TLS 1.3 offer. Mahoro's browser fingerprint connector opts into uTLS-compatible inner cipher filtering and padding. The VMess TLSMirror ECH replay tests these changes against the pinned Go peer. [Live parity fixture](../../rust/app-cases/vmess-tlsmirror-ech-parity.py)

The Android OkHttp profile omits `supported_versions` from its TLS 1.2 ClientHello. The extension plan permits that omission for offers without TLS 1.3. The Android profile selects TLS 1.2 explicitly. [RFC 8446, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.1) · [Live parity fixture](../../rust/app-cases/vmess-tlsmirror-fingerprint-parity.py)

The Chrome 120 ECH profile places the encrypted extension in its shuffled order. The ECH client finalizes outer padding at the ciphertext length before authenticating `ClientHelloOuter`. The profile opts into pinned uTLS's initial outer key-share reuse on an ECH-accepted retry with a new group. The live test checks the resulting P-256 retry rejection against Mihomo. [RFC 9849, section 6.1.1](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.1) · [Live parity fixture](../../rust/app-cases/vmess-tlsmirror-ech-parity.py)
