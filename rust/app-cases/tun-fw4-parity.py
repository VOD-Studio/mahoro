#!/usr/bin/env python3
"""Compare the OpenWrt firewall4 include in private network and mount namespaces."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile

nft = runpy.run_path(str(Path(__file__).with_name("tun-auto-redirect-nft-parity.py")))
base, strict, tun = (nft[key] for key in ("base", "strict", "tun"))
controller, device = base["controller"], base["device"]
TARGETS = nft["TARGETS"]
RULE_PATH = Path("/etc/nftables.d/0-mihomo-auto-redirect.nft")
FW4 = """#!/bin/sh
set -eu
test "$1" = reload
printf 'reload\n' >> "$FW4_TEST_LOG"
if test -s "$FW4_TEST_LOG.fail"; then
  : > "$FW4_TEST_LOG.fail"
  echo 'test reload failure' >&2
  exit 23
fi
include=""
if test -f /etc/nftables.d/0-mihomo-auto-redirect.nft; then
  include='include "/etc/nftables.d/0-mihomo-auto-redirect.nft"'
fi
LD_LIBRARY_PATH="$FW4_TEST_NFT_LIBS" "$FW4_TEST_NFT" -f - <<EOF
flush table inet fw4
table inet fw4 {
  $include
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    meta l4proto 58 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
EOF
"""


def installed_rules():
    table = nft["nft"]("-j", "list", "table", "inet", "fw4").stdout
    return [row["rule"] for row in json.loads(table)["nftables"]
            if "rule" in row and row["rule"].get("comment", "").startswith("!mihomo:")]


def run(binary, parent_net, parent_mount, native, backend):
    assert str(Path("/proc/self/ns/net").readlink()) != parent_net
    assert str(Path("/proc/self/ns/mnt").readlink()) != parent_mount
    os.umask(0o022)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-fw4-") as scratch:
        directory = Path(scratch)
        private_etc = directory / "etc"
        includes = private_etc / "nftables.d"
        includes.mkdir(parents=True)
        protocols = Path("/etc/protocols")
        if protocols.exists():
            (private_etc / "protocols").write_bytes(protocols.read_bytes())
        subprocess.run(["mount", "--bind", private_etc, "/etc"], check=True)
        try:
            assert RULE_PATH.parent.stat().st_ino == includes.stat().st_ino
            checks = exercise(binary, directory, native, backend)
        finally:
            subprocess.run(["umount", "/etc"], check=True)
    print(json.dumps(checks), flush=True)


def exercise(binary, directory, native, backend):
    fallback, trace = directory / "fallback.log", directory / "fw4.log"
    fw4 = directory / "fw4"
    fw4.write_text(FW4)
    fw4.chmod(0o755)
    resolver = directory / "resolvectl"
    resolver.write_text("#!/bin/sh\nexit 0\n")
    resolver.chmod(0o755)
    path = str(directory) if backend != "path" else str(directory) + os.pathsep + os.environ["PATH"]
    env = {"DISABLE_NFTABLES": "false", "PATH": path, "FW4_TEST_NFT": shutil.which("nft"),
           "FW4_TEST_NFT_LIBS": os.environ.get("LD_LIBRARY_PATH", ""),
           "RUST_ANYTHING_FALLBACK_LOG": str(fallback), "FW4_TEST_LOG": str(trace)}
    if backend == "netlink":
        nft["isolate_nft_dependencies"](directory, env)
    nft["nft"]("add", "table", "inet", "fw4")
    subprocess.run([fw4, "reload"], check=True, env=os.environ | env)
    baseline = strict["policy"]()
    assert not installed_rules() and not RULE_PATH.exists()
    ctl, mixed = controller["free_ports"](2)
    config = strict["config"](mixed, enabled=False, **{
        "auto-redirect": True,
        "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
    })
    config["interface-name"] = base["VETH"]
    checks = []
    with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
        config["tun"]["enable"] = True
        assert strict["update"](ctl, config)["enable"]
        contents = RULE_PATH.read_text()
        assert RULE_PATH.stat().st_mode & 0o777 == 0o644
        assert len(installed_rules()) == 4
        nft["verify_tcp"](ctl, TARGETS[0], "127.0.0.1")
        for family, target in zip((socket.AF_INET, socket.AF_INET6), TARGETS, strict=True):
            nft["verify_udp"](family, target)
        assert any(expr["counter"]["packets"] > 0 for rule in installed_rules() for expr in rule["expr"]
                   if "counter" in expr)
        checks.append(["fw4-include-and-traffic", contents])

        index = device()["ifindex"]
        assert trace.read_text().splitlines() == ["reload"] * 2
        assert strict["update"](ctl, config)["enable"]
        assert device()["ifindex"] == index and RULE_PATH.read_text() == contents
        assert trace.read_text().splitlines() == ["reload"] * 2
        checks.append(["identical-reload", contents])

        config["tun"]["mtu"] = 1420
        assert strict["update"](ctl, config)["enable"] and device()["ifindex"] != index
        assert RULE_PATH.read_text() == contents and len(installed_rules()) == 4
        assert trace.read_text().splitlines() == ["reload"] * 4
        checks.append(["recreate", contents])

        response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
        assert response[0] == 204
        assert device() is None and strict["policy"]() == baseline and not nft["table"]()
        assert not RULE_PATH.exists() and not installed_rules()
        checks.append(["disable", len(trace.read_text().splitlines())])

        trace.with_suffix(".log.fail").write_text("fail\n")
        assert strict["update"](ctl, config).get("enable") is False
        assert "test reload failure" in Path(home, "process.log").read_text()
        assert device() is None and strict["policy"]() == baseline and not nft["table"]()
        assert not RULE_PATH.exists() and not installed_rules()
        checks.append(["reload-failure-rollback", len(trace.read_text().splitlines())])

        if native:
            external = "# administrator-owned fw4 include\n"
            RULE_PATH.write_text(external)
            try:
                assert strict["update"](ctl, config).get("enable") is False
                assert RULE_PATH.read_text() == external
                assert device() is None and strict["policy"]() == baseline and not nft["table"]()
            finally:
                RULE_PATH.unlink()

        assert strict["update"](ctl, config)["enable"]
        assert RULE_PATH.read_text() == contents and len(installed_rules()) == 4
        checks.append(["restore", contents])
    assert device() is None and strict["policy"]() == baseline and not nft["table"]()
    assert not RULE_PATH.exists() and not installed_rules()
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    checks.append(["exit", len(trace.read_text().splitlines())])
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    backends = parser.add_mutually_exclusive_group()
    backends.add_argument("--without-nft-command", action="store_true")
    backends.add_argument("--without-nft-dependencies", action="store_true")
    args = parser.parse_args()
    parent = [str(Path(f"/proc/self/ns/{kind}").readlink()) for kind in ("net", "mnt")]
    backend = "path"
    if args.without_nft_dependencies:
        backend = "netlink"
    elif args.without_nft_command:
        backend = "library"
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build), ("front-door", args.front_door)):
        if binary is None:
            continue
        command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation",
                   "private", sys.executable, __file__, "--isolated", str(Path(binary).resolve()), *parent, kind,
                   backend]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        observed = json.loads(result.stdout)
        if expected is None:
            expected = observed
        else:
            for want, got in zip(expected, observed, strict=True):
                assert got == want, (binary, want, got)
        print(f"{binary}: {len(observed)} TUN firewall4 checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent_net, parent_mount, kind, backend]:
            run(binary, parent_net, parent_mount, kind != "reference", backend)
        case _:
            main()
