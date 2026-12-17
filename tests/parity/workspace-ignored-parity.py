#!/usr/bin/env python3
"""Run ignored workspace tests on Linux with pinned peers in a private network."""

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
REFERENCE = ROOT / "reference/mihomo"
FIXTURES = CASES.parent / "fixtures"
NAMESPACE = Path("/proc/self/ns/net")
PEERS = {
    "MAHORO_ANYTLS_SESSION_PROBE": "anytls-session-probe",
    "MAHORO_HYSTERIA_REALM_PEER": "hysteria-realm-peer",
    "MAHORO_HYSTERIA_UDP_PEER": "hysteria-udp-peer",
    "MAHORO_IFACE_PROBE": "interface-probe",
    "MAHORO_MEKYA_PEER": "mekya-client-probe",
    "MAHORO_MKCP_PEER": "mkcp-stream-probe",
    "MAHORO_SINGLEDO_PROBE": "singledo-probe",
    "MAHORO_TLSMIRROR_PEER": "tlsmirror-stream-probe",
    "MAHORO_TUIC_CLIENT": "tuic-client-probe",
    "MAHORO_TUIC_PEER": "tuic-peer",
    "MAHORO_VLESS_ENC_PEER": "vless-encryption-peer",
    "TRUSTTUNNEL_ICMP_GO_PEER": "trusttunnel-icmp-peer",
}


def prepare(work):
    env = dict(os.environ, TMPDIR=str(work), MAHORO_IFACE_PARENT_NAMESPACE=str(NAMESPACE.readlink()))
    for variable, name in PEERS.items():
        binary = work / name
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", binary, FIXTURES / f"{name}.go"],
            cwd=REFERENCE, check=True,
        )
        env[variable] = str(binary)
    for protocol, peers in {
        "kcptun": {
            "KCPTUN_GO_SMUX_PEER": "smux-peer",
            "KCPTUN_GO_SESSION_PEER": "session-peer",
            "KCPTUN_GO_PACKET_PEER": "packet-peer",
            "KCPTUN_GO_PACING_PEER": "pacing-peer",
            "KCPTUN_GO_FEC_PEER": "fec-peer",
            "KCPTUN_GO_WIDE_FEC_PEER": "wide-fec-peer",
        },
        "openvpn": {
            "OPENVPN_CONTROL_GO_PEER": "control-peer",
            "OPENVPN_TCP_TLS_GO_PEER": "tcp-tls-peer",
            "OPENVPN_DATA_CBC_GO_PEER": "data-cbc-peer",
        },
    }.items():
        for key, peer in peers.items():
            source = ROOT / f"crates/mahoro-{protocol}/tests/{peer}.go"
            binary = work / peer
            subprocess.run(["go", "build", "-mod=readonly", "-o", binary, source],
                           cwd=REFERENCE, check=True)
            env[key] = str(binary)
    for kind, script in {
        "REFERENCE": CASES / "zerotier-protocol-parity.py",
        "BONDING": FIXTURES / "zerotier-bonding-parity.py",
        "TRACE": FIXTURES / "zerotier-trace-parity.py",
    }.items():
        directory = work / kind.lower()
        directory.mkdir()
        env[f"MAHORO_ZEROTIER_{kind}"] = str(runpy.run_path(str(script))["build"](directory))
    # Both fixtures use the reference's private Sudoku record and handshake APIs.
    overlay = work / "sudoku.json"
    overlay.write_text(json.dumps({"Replace": {
        str(REFERENCE / f"transport/sudoku/mahoro_{kind}_peer_test.go"):
            str(FIXTURES / f"sudoku-{kind}-peer_test.go") for kind in ("early", "kip")
    }}))
    sudoku = work / "sudoku"
    subprocess.run(
        ["go", "test", "-mod=readonly", "-overlay", overlay, "-c", "-o", sudoku, "./transport/sudoku"],
        cwd=REFERENCE, check=True,
    )
    env.update(MAHORO_KIP_GO_PEER=str(sudoku), MAHORO_SUDOKU_EARLY_GO_PEER=str(sudoku))
    return env


def inside():
    if str(NAMESPACE.readlink()) == os.environ["MAHORO_IFACE_PARENT_NAMESPACE"]:
        raise RuntimeError("network namespace did not change")

    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    runpy.run_path(str(CASES / "interface-parity.py"))["configure_network"](ip)
    ip("addr", "add", "10.241.73.2/32", "dev", "lo")
    ip("-6", "addr", "add", "fd43:241:73::2/128", "dev", "lo", "nodad")
    command = ["cargo", "test", "--workspace", "--offline", "--", "--ignored"]
    listing = subprocess.check_output([*command, "--list"], text=True)
    count = sum(line.endswith(": test") for line in listing.splitlines())
    if not count:
        raise RuntimeError("no ignored tests found")
    # Serialize tests using the same firewall and loopback addresses.
    with subprocess.Popen([*command, "--test-threads=1"], text=True, stdout=subprocess.PIPE) as proc:
        passed = 0
        for line in proc.stdout:
            if line.startswith("test result:"):
                match = re.search(r"(\d+) passed", line)
                if match:
                    passed += int(match[1])
            elif line.strip() and not line.startswith("running "):
                print(line.rstrip(), flush=True)
    if proc.returncode or passed != count:
        raise RuntimeError(f"{passed}/{count} ignored tests passed (cargo exit {proc.returncode})")
    print(f"Passed all {passed} ignored workspace tests in a private network")


def main():
    os.chdir(ROOT)
    if sys.argv[1:] == ["--inside"]:
        inside()
        return
    if sys.argv[1:]:
        raise SystemExit("usage: workspace-ignored-parity.py")
    subprocess.run(["cargo", "test", "--workspace", "--no-run"], check=True)
    with tempfile.TemporaryDirectory(prefix="mahoro-workspace-peers-") as directory:
        env = prepare(Path(directory).resolve())
        subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
             sys.executable, "-B", str(Path(__file__).resolve()), "--inside"],
            env=env, check=True,
        )


if __name__ == "__main__":
    main()
