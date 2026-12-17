#!/usr/bin/env python3
"""Compare the pinned Android CLI and native Tailscale against a private Headscale.

Requires the static Linux Headscale 0.29.8 binary for the emulator ABI and
an adb-root AVD. No user account, app installation or system network changes.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import shlex
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
transparent = runpy.run_path(str(CASES / "android-transparent-parity.py"))
private = runpy.run_path(str(CASES / "tailscale-private-parity.py"))


def isolated_network(device, ns):
    device.shell(*ns, "ip", "link", "add", "underlay", "type", "veth", "peer", "name", "internal")
    for name in ("lo", "underlay", "internal"):
        device.shell(*ns, "ip", "link", "set", name, "up")
    device.shell(*ns, "ip", "addr", "add", f"{private['LOCAL_IP']}/24", "dev", "underlay")
    for family in ("-4", "-6"):
        assert "default" not in device.shell(*ns, "ip", family, "route", "show")


def exercise(args, device, stack, work, base, ns):
    isolated_network(device, ns)
    arch = {"x86_64": "amd64", "arm64-v8a": "arm64"}[device.shell("getprop", "ro.product.cpu.abi")]

    def install(path, name, mode="700"):
        target = base / name
        device.adb("push", path.resolve(), target)
        device.shell("chmod", mode, target)
        return target

    def fixture(source, name):
        output = work / name
        subprocess.run(["go", "build", "-mod=readonly", "-ldflags=-s -w", "-o", output,
                        CASES.parent / "fixtures" / source], check=True, cwd=ROOT / "reference/mihomo",
                       env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=args.cc))
        return install(output, name)

    def document(name, content):
        path = work / name
        path.write_text(content)
        return install(path, name, "600")

    headscale = install(args.headscale, "headscale")
    probe = fixture("android-tailscale-probe.go", "probe")
    seed = fixture("tailscale/peer.go", "peer")
    private["control_certificates"](work)
    for name in ("ca.pem", "cert.pem", "key.pem"):
        install(work / name, name, "600")
    config = private["headscale_settings"](base, 19443, 19504, 13478, "100.66.77.250", base / "control.sock",
                                           split={private["SPLIT_DOMAIN"]: ["100.66.77.1"],
                                                  "v6split.mahoro.test": [private["V6_PEER"]]})
    env = [*ns, "env", f"HOME={base}", f"TMPDIR={base}", f"SSL_CERT_FILE={base}/ca.pem",
           f"TS_RS_EXTRA_CA_PEM={base}/ca.pem", "TS_RS_EXPERIMENT=this_is_unstable_software",
           "TS_NO_LOGS_NO_SUPPORT=true", "MAHORO_TAIL_SPLIT_DNS=1", "MAHORO_TAIL_IPV6=1"]
    cli = [*env, headscale, "--config", document("headscale.json", json.dumps(config))]

    def start(tasks, command, log):
        # Avoid dumping ephemeral credentials or service logs on a test failure.
        script = f"exec {shlex.join(map(str, command))} >{shlex.quote(str(log))} 2>&1"
        tasks.enter_context(device.running(["sh", "-c", script], "/dev/null"))

    def admin(*arguments):
        return json.loads(device.shell(*cli, *arguments, "--output", "json", check=False))

    device.shell(*cli, "configtest")
    start(stack, [*cli, "serve"], base / "control.log")
    private["wait_until"](lambda: admin("users", "list"), "local Headscale")
    user = admin("users", "create", "replay")
    uid = user.get("id") or user["ID"]
    token = admin("preauthkeys", "create", "--user", str(uid), "--reusable", "--expiration", "15m")
    key = token.get("key") or token["Key"]
    url = config["server_url"]
    start(stack, [*env, seed, base / "seed-state", url, "seed", document("preauth.key", key)], base / "seed.log")

    def identity():
        line = device.shell("grep", "^{", base / "seed.log", check=False)
        assert line.startswith("{"), "peer did not register"
        return json.loads(line)

    peer = private["wait_until"](identity, "local seed peer", timeout=45)
    assert peer["ipv4"] == "100.66.77.1"
    assert peer["ipv6"] == private["V6_PEER"]

    def traces():
        return device.shell("grep", "^split DNS ", base / "seed.log", check=False).splitlines()

    print("Android private Headscale and dual-stack seed ready", flush=True)
    for label in ("original", "native", "front"):
        binary = getattr(args, label)
        if not binary:
            continue
        app = install(binary, label)
        home = base / f"home-{label}"
        device.shell("mkdir", home)
        fallback = home / "fallback.log"
        settings = document(f"{label}.json", json.dumps({
            "mode": "rule", "mixed-port": 17890, "ipv6": True, "log-level": "warning",
            "proxies": [{"type": "tailscale", "name": "Private", "hostname": f"{label}-android",
                         "control-url": url, "state-dir": "state", "auth-key": key,
                         "ip-version": "dual", "udp": True, "accept-routes": False}],
            "rules": ["MATCH,Private"],
            "dns": {"enable": True, "ipv6": True, "enhanced-mode": "redir-host",
                    "listen": "127.0.0.1:19553", "nameserver": ["ts://Private"],
                    "default-nameserver": ["127.0.0.1:19953"]},
        }))
        cmd = [*env, f"RUST_ANYTHING_FALLBACK_LOG={fallback}", app, "-d", home, "-f", settings]
        with ExitStack() as tasks:
            offset = len(traces())
            device.shell(*cmd, "-t")
            assert device.adb("shell", "test", "!", "-d", home / "state", check=False).returncode == 0
            start(tasks, cmd, home / "app.log")
            check = [*env, probe, json.dumps(peer)]
            result = subprocess.run([*device.command, "shell", shlex.join(map(str, check))],
                                    capture_output=True, timeout=90, text=True)
            assert result.returncode == 0, (label, result.stdout, result.stderr)
            observed = set(traces()[offset:])
            expected = {f"split DNS {transport} {name}.mahoro.test."
                        for name in ("forward.split", "truncate.split", "forward.v6split", "stream.v6split")
                        for transport in ("tcp", "udp")}
            assert observed == expected, (label, observed, expected)
            assert not device.shell("cat", fallback, check=False), label
            print(f"{label}: {result.stdout.strip()}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang wrapper matching the emulator ABI")
    for name in ("headscale", "original", "native", "front"):
        parser.add_argument(f"--{name}", type=Path, required=name in ("headscale", "original"))
    args = parser.parse_args()
    device = transparent["Device"](args.serial)
    if device.shell("id", "-u") != "0" or device.shell("getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("requires adb root on a disposable Android emulator")
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-android-ts-")))
        base = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-ts.XXXXXX"))
        assert base.parent == PurePosixPath("/data/local/tmp") and base.name.startswith("mahoro-ts.")
        stack.callback(device.shell, "rm", "-rf", base)
        _, ns = stack.enter_context(transparent["namespace"](device, base / "ns.pid"))
        exercise(args, device, stack, work, base, ns)


if __name__ == "__main__":
    main()
