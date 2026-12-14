# Optional Tailscale netcheck dependency

The source is the published `geiserx_ts_netcheck-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `220b5d69314802c08c928c87a6c642779a236c6b94520fd2b64df39d6fda17e1`.

The local changes add `measure_derp_map_with` and `https::measure_https_latency_with` accepting `&ts_derp::NetUnderlay` so DERP latency probes honor Mahoro's underlay dialer and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
