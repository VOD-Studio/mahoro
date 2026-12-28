#!/usr/bin/env python3
"""Run stock OpenWrt userspace against throwaway PID, mount and network namespaces."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

IMAGES = {
    "24.10.8": ("ipk", "6c94190246a54088e3984fc0c4cbbb518972abb2b10a28e30a0c41554eea8b9d"),
    "25.12.6": ("apk", "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4"),
}
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
BASE = Path(__file__).resolve().parent
INIT = "/etc/init.d/mahoro"
CLIENT = "192.168.1.2"
BYPASS = "192.168.1.3"
WAN = "198.51.100.2"


def run(*cmd, check=True, **kwargs):
    return subprocess.run(cmd, check=check, text=True, timeout=30, **kwargs)


def guest(*cmd, **kwargs):
    return run("chroot", root, *cmd, env={"PATH": PATH}, **kwargs)


def read(*cmd):
    return guest(*cmd, stdout=subprocess.PIPE).stdout.strip()


def wait_for(test, description):
    for _ in range(60):
        if test():
            return
        time.sleep(0.05)
    raise RuntimeError(f"not ready: {description}")


def wait_running(description):
    wait_for(lambda: guest(INIT, "running", check=False).returncode == 0, description)


def install(revision, *, ui=False, downgrade=False):
    def local(name):
        path = next(packages.glob(f"{name}[-_]*-r{revision}*.{fmt}"))
        shutil.copyfile(path, root / "tmp" / path.name)
        return f"/tmp/{path.name}"

    paths = [local("mahoro")]
    if ui:
        paths.append(local("luci-app-mahoro"))
    if fmt == "ipk":
        flags = ["--force-downgrade"] if downgrade else []
        return guest("opkg", *flags, "install", *paths, check=False).returncode
    # A throwaway rootfs on tmpfs intentionally has no persistent package cache.
    return guest("apk", "--no-network", "--allow-untrusted", "--force-non-repository",
                 "add", *paths, check=False).returncode


def package_version():
    if fmt == "ipk":
        return read("opkg", "status", "mahoro")
    return read("apk", "--no-network", "list", "--installed", "mahoro")


def start_services():
    run("mount", "-t", "proc", "proc", root / "proc")
    for name in ["null", "zero", "random", "urandom"]:
        dest = root / "dev" / name
        dest.touch()
        run("mount", "--bind", f"/dev/{name}", dest)
    guest("mkdir", "-p", "/var/run/ubus", "/var/lock", "/tmp/uci", "/tmp/luci-modulecache")
    if fmt == "apk":
        (root / "etc/apk/repositories.d/distfeeds.list").write_text("")
    password = read("uhttpd", "-m", "guest-only")
    shadow = root / "etc/shadow"
    shadow.write_text(shadow.read_text().replace("root::", f"root:{password}:"))
    with (root / "etc/config/rpcd").open("a") as f:
        f.write("\nconfig login\n option username 'viewer'\n option password '$p$root'\n"
                " list read 'luci-app-mahoro'\n")

    def daemon(*cmd):
        subprocess.Popen(["chroot", root, *cmd], env={"PATH": PATH})

    daemon("ubusd")
    wait_for(lambda: (root / "var/run/ubus/ubus.sock").exists(), "ubusd")
    daemon("procd", "-S")
    guest("ubus", "-t", "3", "wait_for", "service")
    guest("/etc/init.d/rpcd", "start")
    guest("ubus", "-t", "3", "wait_for", "session")
    daemon("uhttpd", "-f", "-p", "127.0.0.1:8080", "-p", "192.168.1.1:8080", "-h", "/www", "-u", "/ubus")
    daemon("dnsmasq", "-d", "--log-facility=-", "--conf-file=/dev/null", "--no-resolv",
           "--no-hosts", "--address=/fixture.test/192.0.2.1", "--pid-file=/tmp/dnsmasq.pid")
    guest("uci", "set", "firewall.@zone[0].device=br-lan")
    guest("uci", "set", "firewall.@zone[1].device=wan")
    guest("uci", "commit", "firewall")
    guest("fw4", "start")


def endpoint(name, local_ip, remote_ip):
    # Hold the network namespace by PID; do not create anything in /run/netns.
    ns = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
    wait_for(lambda: os.readlink(f"/proc/{ns.pid}/ns/net") != os.readlink("/proc/self/ns/net"), name)
    enter = ["nsenter", "-t", str(ns.pid), "-n"]
    run("ip", "link", "add", name, "type", "veth", "peer", "name", "peer", "netns", str(ns.pid))
    run("ip", "addr", "add", local_ip + "/24", "dev", name)
    run("ip", "link", "set", name, "up")
    run(*enter, "ip", "link", "set", "peer", "up")
    run(*enter, "ip", "addr", "add", remote_ip + "/24", "dev", "peer")
    run(*enter, "ip", "route", "add", "default", "via", local_ip)
    return enter


def fetch(peer, source, dest, port, path="/"):
    result = run(*peer, "curl", "--noproxy", "*", "--interface", source, "--max-time", "2", "-s",
                 "-o", "/dev/null", "-w", "%{http_code}", f"http://{dest}:{port}{path}",
                 stdout=subprocess.PIPE, check=False)
    if port == 18080:
        assert result.returncode != 28, "traffic timed out instead of reaching proxy or origin"
    return int(result.stdout)


def network():
    global lan, wan
    run("ip", "link", "set", "lo", "up")
    lan = endpoint("br-lan", "192.168.1.1", CLIENT)
    run(*lan, "ip", "addr", "add", BYPASS + "/24", "dev", "peer")
    run(*lan, "ip", "addr", "add", "192.168.1.4/24", "dev", "peer")
    wan = endpoint("wan", "198.51.100.1", WAN)
    # This sysctl is network-namespaced. Only the fresh router namespace is modified.
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    run("ip", "route", "add", "blackhole", "203.0.113.0/24")
    guest("nft", "add", "table", "inet", "other")
    guest("nft", "add", "chain", "inet", "other", "unrelated")
    guest("nft", "add", "rule", "inet", "other", "unrelated", "counter", "return")
    # Serve a fixed page without a reverse DNS lookup in the isolated WAN.
    origin = root / "tmp/origin"
    origin.mkdir()
    (origin / "index.html").write_text("ok\n")
    server = subprocess.Popen([*wan, "chroot", root, "uhttpd", "-f", "-h", "/tmp/origin",
                               "-p", f"{WAN}:18080", "-p", f"{WAN}:53"], env={"PATH": PATH})

    def ready(port):
        if server.poll() is not None:
            raise RuntimeError(f"WAN uhttpd exited with status {server.returncode}")
        return fetch(lan, CLIENT, WAN, port) == 200

    for port in [18080, 53]:
        wait_for(lambda: ready(port), f"origin {port}")


def connectivity(intercept, *, reject=True):
    assert fetch(lan, CLIENT, WAN, 18080) == (0 if intercept and reject else 200)
    assert fetch(lan, BYPASS, WAN, 18080) == 200
    assert fetch(lan, "192.168.1.4", WAN, 18080) == 200
    assert fetch(lan, CLIENT, WAN, 53) == 200
    dns = run(*lan, "chroot", root, "/usr/bin/nslookup", "-type=A", "fixture.test", "192.168.1.1",
              stdout=subprocess.PIPE)
    assert "192.0.2.1" in dns.stdout
    assert fetch(lan, CLIENT, "192.168.1.1", 8080, "/cgi-bin/luci/") in (200, 302, 403)
    assert fetch(wan, WAN, "198.51.100.1", 19090) == 0
    assert fetch(wan, WAN, "198.51.100.1", 8080) == 0
    assert fetch(wan, WAN, "192.168.1.1", 8080) == 0
    assert "blackhole 203.0.113.0/24" in run("ip", "route", stdout=subprocess.PIPE).stdout
    assert "counter packets" in read("nft", "list", "chain", "inet", "other", "unrelated")
    assert "input_wan" in read("nft", "list", "chain", "inet", "fw4", "input")
    rules = read("nft", "list", "ruleset")
    assert rules.count("table inet mahoro") == int(intercept)
    if intercept:
        assert rules.count("dnat ip to 192.168.1.1:17892") == 1
        assert "counter packets 0 bytes 0 dnat" not in rules


def rpc(token, obj, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "call", "params": [token, obj, method, params]})
    request = urllib.request.Request("http://127.0.0.1:8080/ubus", data=body.encode(),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        reply = json.load(response)
    assert "policy-secret" not in str(reply) and "PRIVATE KEY" not in str(reply)
    if "error" in reply:
        assert reply["error"]["code"] == -32002, reply["error"]
        return [6]  # UBUS_STATUS_PERMISSION_DENIED
    return reply["result"]


def login(username):
    result = rpc("0" * 32, "session", "login", {"username": username, "password": "guest-only"})
    return result[1]["ubus_rpc_session"]


def authorized_ui():
    guest("ubus", "-t", "4", "wait_for", "mahoro")
    assert rpc("0" * 32, "mahoro", "status", {})[0] == 6
    reader = login("viewer")
    assert rpc(reader, "mahoro", "status", {})[1]["running"] is False
    assert rpc(reader, "mahoro", "apply", {})[0] == 6
    assert rpc(reader, "file", "read", {"path": "/etc/mahoro/policy.json"})[0] == 6
    owner = login("root")
    bad = {"enabled": True, "intercept": True, "clients": "192.168.1.2; flush ruleset", "bypass": ""}
    assert not rpc(owner, "mahoro", "apply", bad)[1]["ok"]
    assert read("uci", "get", "mahoro.main.enabled") == "0"
    run("node", BASE / "luci.cjs")
    assert read("uci", "get", "mahoro.main.bypass") == BYPASS
    slot = (root / "var/run/mahoro/active").read_text()
    config = root / f"var/run/mahoro/{slot}/config.json"
    assert config.stat().st_mode & 0o077 == 0
    assert json.loads(config.read_text())["secret"] not in str(rpc(owner, "mahoro", "status", {}))
    assert fetch([], "127.0.0.1", "127.0.0.1", 19090, "/version") == 401

    # A mount point cannot be replaced by rename, even as namespace root.
    # Fail each publication step after the service and firewall have gone live.
    marker = root / "var/run/mahoro/active"
    changed = {"enabled": True, "intercept": True, "clients": CLIENT, "bypass": ""}
    for target, message in [(marker, "Unable to publish active service"),
                            (root / "etc/config/mahoro", "Unable to persist client settings")]:
        run("mount", "--bind", target, target)
        try:
            result = rpc(owner, "mahoro", "apply", changed)[1]
            assert not result["ok"] and result["message"] == message, result
        finally:
            run("umount", target)
        assert marker.read_text() == slot
        assert read("uci", "get", "mahoro.main.bypass") == BYPASS
        wait_running("previous service after failed publication")
        connectivity(True)


def lifecycle():
    network()
    start_services()
    assert install(1, ui=True) == 0
    assert "-r1" in package_version()
    guest(INIT, "validate")
    guest(INIT, "start")
    assert guest(INIT, "running", check=False).returncode != 0
    connectivity(False)
    guest("uci", "set", "mahoro.main.enabled=1")
    guest("uci", "commit", "mahoro")
    guest(INIT, "start")
    wait_running("initial start")
    run("curl", "--proxy", "http://127.0.0.1:17890", "--noproxy", "", "--max-time", "3",
        "-fsS", "-o", "/dev/null", f"http://{WAN}:18080/")
    assert fetch(lan, CLIENT, "192.168.1.1", 17890) == 0
    guest("uci", "set", "mahoro.main.enabled=0")
    guest("uci", "commit", "mahoro")
    guest(INIT, "reload")
    policy = root / "etc/mahoro/policy.json"
    good = json.dumps({"rules": ["MATCH,REJECT"], "proxies": [
        {"name": "private", "type": "http", "server": "127.0.0.1", "port": 19999,
         "username": "user", "password": "policy-secret PRIVATE KEY"}]})
    policy.write_text(good)
    authorized_ui()
    connectivity(True)
    guest("fw4", "reload")
    connectivity(True)
    policy.write_text('{"rules":["MATCH,DIRECT"]}')
    guest(INIT, "reload")
    connectivity(True, reject=False)
    policy.write_text(good)
    for action in ["reload", "reload", "restart"]:
        guest(INIT, action)
        wait_running(action)
        connectivity(True)
    print("Repeated apply, bypass, local management, DNS port and unrelated state passed", flush=True)
    previous = read("ubus", "call", "service", "list", '{"name":"mahoro"}')
    previous_pid = json.loads(previous)["mahoro"]["instances"]["main"]["pid"]
    policy.write_text('{"rules":["MATCH,missing-node"]}')
    assert guest(INIT, "reload", check=False).returncode != 0
    assert read("ubus", "call", "service", "list", '{"name":"mahoro"}') == previous
    # An actual native package upgrade with an invalid policy must leave the
    # active executable and service reachable even if the manager reports failure.
    assert install(2) != 0
    assert "-r2" in package_version()
    assert read("ubus", "call", "service", "list", '{"name":"mahoro"}') == previous
    wait_running("last-good service after failed upgrade")
    connectivity(True)
    # The old executable and generated config must survive the package swap,
    # not merely remain mapped into one process that can never respawn.
    guest("ubus", "call", "service", "signal", '{"name":"mahoro","instance":"main","signal":9}')
    wait_running("last-good respawn")
    current = json.loads(read("ubus", "call", "service", "list", '{"name":"mahoro"}'))
    assert current["mahoro"]["instances"]["main"]["pid"] != previous_pid
    connectivity(True)
    policy.write_text(good)
    assert install(1, downgrade=True) == 0
    assert "-r1" in package_version()
    assert install(2) == 0
    assert "-r2" in package_version()
    assert policy.read_text() == good
    assert read("uci", "get", "mahoro.main.bypass") == BYPASS
    wait_running("upgraded service")
    connectivity(True)
    # A valid config with an unavailable bind address fails *after* validation.
    guest("uci", "set", "mahoro.main.address=192.168.1.254")
    guest("uci", "commit", "mahoro")
    assert guest(INIT, "reload", check=False).returncode != 0
    wait_running("bind rollback")
    connectivity(True)
    guest("uci", "set", "mahoro.main.address=192.168.1.1")
    guest("uci", "commit", "mahoro")
    guest(INIT, "stop")
    connectivity(False)
    guest("nft", "add", "table", "inet", "mahoro")
    guest("nft", "add", "chain", "inet", "mahoro", "foreign")
    assert guest(INIT, "start", check=False).returncode != 0
    guest(INIT, "stop")
    assert "foreign" in read("nft", "list", "table", "inet", "mahoro")
    guest("nft", "delete", "table", "inet", "mahoro")
    guest(INIT, "start")
    connectivity(True)
    if fmt == "ipk":
        guest("opkg", "remove", "luci-app-mahoro")
        guest("opkg", "remove", "mahoro")
    else:
        guest("apk", "--no-network", "del", "luci-app-mahoro", "mahoro")
    connectivity(False)
    assert not (root / "usr/bin/mahoro").exists()
    assert not (root / "var/run/mahoro").exists()
    assert not list((root / "usr/libexec/mahoro").glob("core-*"))
    assert "mahoro" not in read("ubus", "list").splitlines()
    print(f"{fmt}: install, update failure, downgrade, upgrade, bind rollback, stop and uninstall passed")


def main():
    global root, packages, fmt
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, choices=IMAGES)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--packages", type=Path, required=True)
    args = parser.parse_args()
    fmt, expected = IMAGES[args.release]
    packages = args.packages.resolve()
    image = args.cache / f"openwrt-{args.release}-x86-64-rootfs.tar.gz"
    if not __debug__:
        raise SystemExit("Python assertions must be enabled")
    if not os.environ.get("MAHORO_GUEST"):
        with image.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != expected:
                raise SystemExit("Incorrect OpenWrt rootfs SHA-256")
        with tempfile.TemporaryDirectory() as workspace:
            run("tar", "-xzf", image, "--no-same-owner", "-C", workspace)
            env = {**os.environ, "MAHORO_GUEST": workspace}
            subprocess.run(["unshare", "-Urnmpf", "--mount-proc", sys.executable, *sys.argv],
                           env=env, timeout=120, check=True)
        return
    if os.getpid() != 1 or os.getuid() != 0 or socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("expected an isolated, fresh user/PID/network namespace")
    root = Path(os.environ["MAHORO_GUEST"])
    lifecycle()


if __name__ == "__main__":
    main()
