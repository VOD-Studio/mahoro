# Optional Tailscale netcheck dependency

The source is the published `geiserx_ts_netcheck-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `e4e27570010e40fa1e90151b8bff95f66942956aefba4fac42e5245ecea17f5b`.

The local changes add `measure_derp_map_with` and `https::measure_https_latency_with` accepting `&ts_derp::NetUnderlay` so DERP latency probes honor Mahoro's underlay dialer and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
