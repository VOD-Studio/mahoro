#!/usr/bin/env python3
"""Compare Mieru option decoding and diagnostics with the pinned Mihomo executable."""

import json
from pathlib import Path
import runpy
import tempfile


shared = runpy.run_path(str(Path(__file__).with_name("mieru-outbound-parity.py")))
proxy = shared["proxy"](17831)
listener = {
    "name": "Mieru-profile", "type": "mieru", "listen": "127.0.0.1",
    "port": 17832, "transport": "TCP", "users": {"fixture": "password"},
}


def profiles():
    proxy_fields = (
        "name", "server", "username", "password", "transport", "port", "port-range", "udp",
        "multiplexing", "handshake-mode", "traffic-pattern", "tfo", "mptcp", "interface-name",
        "routing-mark", "ip-version", "dialer-proxy",
    )
    listener_fields = (
        "name", "listen", "port", "users", "transport", "traffic-pattern",
        "tcp-idle-timeout", "user-hint-is-mandatory",
    )
    for group, base, keys in (("proxies", proxy, proxy_fields), ("listeners", listener, listener_fields)):
        for key in keys:
            for value in (None, True, False, "", "0", "a", 0, 1.5, [], ["A"], {}, {"a": "b"}):
                entries = [base | {key: value}]
                if key == "dialer-proxy":
                    # Keep upstream name resolution independent of scalar conversion.
                    entries.extend({"name": name, "type": "direct"} for name in ("0", "1.5E+00", "a"))
                yield {group: entries}
            yield {group: [{field: value for field, value in base.items() if field != key}]}
    for password in (True, False, None, 1.5, [], {}, ["a"]):
        yield {"listeners": [listener | {"users": {"fixture": password}}]}
    for port in ("077", "0o77", "0b1", "+5", "0x10", "_2", "0.1", "3_0", " 3", "x3",
                 "9" * 24, "8" * 20, "-9", "９", "1\u00a02"):
        yield {"proxies": [proxy | {"port": port}]}
    yield {"proxies": [{"type": "mieru"}]}
    yield {"proxies": [{"type": "mieru", "server": False, "port": "?", "udp": "true",
                        "tfo": "abc", "routing-mark": []}]}
    yield {"proxies": [proxy | {"tfo": "no", "mptcp": "yes", "interface-name": True,
                                 "routing-mark": False, "ip-version": [], "dialer-proxy": True,
                                 "username": False, "port": "x", "udp": "yes"}]}
    for ports in (
        "", "1010", "1010-1011", "1010-1011x", "1010-1011 ", " 1010-1011", "1010 -1011",
        "1010- 1011", "01010-01011", "+1010-+1011", "-1-0", "1--2", "2020-1020", "0-1",
        "1-0", "65536-65537", "65535-65536", "9" * 21 + "-2", "1-" + "9" * 21,
        "1010-1011-1012", "1010-1011,1012", "\t1010-1011", "1010-001011", "1010-1011\n",
        "1010-1011/%", "1010-001011.10", "\u00a01010-1011",
    ):
        yield {"proxies": [proxy | {"port": 0, "port-range": ports}]}
    for overrides in ({"password": ""}, {"username": "u" * 65}, {"transport": "bad"},
                      {"traffic-pattern": "%%x"}):
        yield {"proxies": [proxy | {"port": 0, "port-range": "1000-1001!"} | overrides]}


def observed(binary, home, config, fallback):
    result = binary.test_config(home, config, fallback)
    assert not fallback.exists() or not fallback.read_bytes(), config.read_text()
    messages = [line.partition("level=error msg=")[2] for line in (result.stdout + result.stderr).splitlines()
                if "level=error msg=" in line]
    assert result.returncode in (0, 1) and bool(messages) == bool(result.returncode), result
    return result.returncode, messages


def main():
    binaries = shared["parse_binaries"](__doc__)
    reference = binaries.pop("go")
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-profiles-") as home:
        config = Path(home, "config.yaml")
        fallback = Path(home, "fallback")
        for count, body in enumerate(profiles(), 1):
            config.write_text(json.dumps(body))
            expected = observed(reference, home, config, fallback)
            for name, binary in binaries.items():
                actual = observed(binary, home, config, fallback)
                assert expected == actual, (name, body, expected, actual)
        print(f"{count} Mieru profiles matched status and diagnostics for {', '.join(binaries)}")


if __name__ == "__main__":
    main()
