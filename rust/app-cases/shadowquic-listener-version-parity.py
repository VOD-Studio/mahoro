#!/usr/bin/env python3
"""Check named ShadowQUIC version validation at listener startup and reload."""

import argparse
from contextlib import contextmanager, suppress
import errno
import http.client
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import tempfile
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
free_ports, request, websocket = (controller[key] for key in ("free_ports", "request", "websocket"))
LOOPBACK, SECRET, BEARER = (controller[key] for key in ("LOOPBACK", "SECRET", "BEARER"))
OMITTED = object()
UNKNOWN = 'Listener Relay listen err: unsupported QUIC version "v3" (supported: v1, v2)'
STRUCTURAL = "listener 0: 'quic-versions' is not a slice"


def listener(name, port, versions=OMITTED, address="127.0.0.1:9"):
    entry = {"name": name, "type": "shadowquic", "listen": LOOPBACK, "port": port,
             "jls-upstream": {"addr": address}}
    if versions is not OMITTED:
        entry["quic-versions"] = versions
    return entry


def config(ctl, mixed, listeners, mode="rule"):
    return json.dumps({"external-controller": f"{LOOPBACK}:{ctl}", "secret": SECRET,
                       "mixed-port": mixed, "mode": mode, "log-level": "warning",
                       "rules": ["MATCH,DIRECT"], "listeners": listeners})


def await_result(check):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with suppress(OSError, http.client.HTTPException):
            if check():
                return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for ShadowQUIC daemon state")


@contextmanager
def daemon(binary, ctl, mixed, contents):
    with tempfile.TemporaryDirectory(prefix="shadowquic-listener-versions-") as directory:
        home = Path(directory)
        path, log, fallback = (home / name for name in ("config.yaml", "process.log", "fallback.log"))
        path.write_text(contents)
        env = {**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with log.open("w") as output, subprocess.Popen(
            [binary, "-d", home, "-f", path], stdout=output, stderr=subprocess.STDOUT,
            env=env, start_new_session=os.name == "posix",
        ) as process:
            def ready():
                assert process.poll() is None, log.read_text()
                assert not fallback.exists() or not fallback.read_bytes(), fallback
                status, _, settings = request(ctl, "GET", "/configs", timeout=0.4)
                return status == 200 and settings["mixed-port"] == mixed

            try:
                await_result(ready)
                yield process, path, log
                assert not fallback.exists() or not fallback.read_bytes(), fallback
            except Exception:
                print(log.read_text())
                raise
            finally:
                if process.poll() is None:
                    if os.name == "posix":
                        with suppress(ProcessLookupError):
                            os.killpg(process.pid, signal.SIGTERM)
                    else:
                        process.terminate()
                    try:
                        process.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        if os.name == "posix":
                            with suppress(ProcessLookupError):
                                os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                        process.wait(timeout=4)


def occupied(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as candidate:
        try:
            candidate.bind((LOOPBACK, port))
        except OSError as error:
            if error.errno in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", None)):
                return True
            raise
        return False


def log_messages(log, start=0):
    lines = log.read_bytes()[start:].decode().splitlines()
    return [json.loads(line.split(" msg=", 1)[1]) for line in lines if " level=error msg=" in line]


def verify_startup(binary):
    ctl, mixed, blank, good = free_ports(4)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind((LOOPBACK, 0))
        busy = holder.getsockname()[1]
        quoted = 'unknown "label" %s \x00'
        contents = config(ctl, mixed, [
            listener("Relay", busy, ["v1", quoted, "v3"]),
            listener("Blank", blank, ["v3"], ""),
            listener("Good", good, ["v2", " RFC_9369 "]),
        ])
        expected = {
            r'Listener Relay listen err: unsupported QUIC version "unknown \"label\" %s \x00" (supported: v1, v2)',
            "Listener Blank listen err: shadowquic: jls-upstream.addr is required",
        }
        with daemon(binary, ctl, mixed, contents) as (_, _, log):
            await_result(lambda: expected.issubset(log_messages(log)))
            assert sorted(log_messages(log)) == sorted(expected), log_messages(log)
            assert not occupied(blank)
            assert occupied(good)
            holder.close()
            assert not occupied(busy), log.read_text()
            corrected = config(ctl, mixed, [listener("Relay", busy, ["v1"]), listener("Good", good, ["v2"])])
            assert request(ctl, "PUT", "/configs", {"payload": corrected})[0] == 204
            assert occupied(busy) and occupied(good)


def verify_reload(binary):
    ctl, mixed, port, sibling = free_ports(4)
    other = listener("Sibling", sibling, ["v2"])

    def settings(versions=OMITTED, *, mode="rule", remove=False):
        listeners = [] if remove else [listener("Relay", port, versions)]
        return config(ctl, mixed, [*listeners, other], mode)

    with daemon(binary, ctl, mixed, settings()) as (process, path, log):
        assert occupied(port) and occupied(sibling)
        with websocket(ctl, "/logs?level=error", BEARER) as receive:
            def update(versions=OMITTED, *, mode="rule", bound, remove=False):
                contents = settings(versions, mode=mode, remove=remove)
                assert request(ctl, "PUT", "/configs", {"payload": contents})[0] == 204
                assert occupied(port) == bound
                assert occupied(sibling)
                assert request(ctl, "GET", "/configs")[2]["mode"] == mode

            def reject_version():
                previous = log.stat().st_size
                update(["v3"], mode="global", bound=False)
                assert receive() == {"type": "error", "payload": UNKNOWN}
                await_result(lambda: log_messages(log, previous) == [UNKNOWN])

            response = request(ctl, "PUT", "/configs", {"payload": settings("v3", mode="global")})
            assert (response[0], response[2]) == (400, {"message": STRUCTURAL}), response
            assert occupied(port) and request(ctl, "GET", "/configs")[2]["mode"] == "rule"
            reject_version()
            reject_version()
            update(None, bound=False)
            update([], bound=True)
            reject_version()
            update([], bound=False)
            update(bound=True)
            update(["v2", "RFC_9369"], bound=True)
            reject_version()
            update(["v2", "RFC_9369"], bound=False)
            update(["v2"], bound=True)
            reject_version()
            update(bound=False, remove=True)
            update(["v2"], bound=True)

            if os.name == "posix":
                previous = log.stat().st_size
                path.write_text(settings("v3", mode="global"))
                process.send_signal(signal.SIGHUP)
                await_result(lambda: f"Parse config error: {STRUCTURAL}" in log_messages(log, previous))
                assert occupied(port)
                assert request(ctl, "GET", "/configs")[2]["mode"] == "rule"

                path.write_text(settings(["v3"], mode="global"))
                process.send_signal(signal.SIGHUP)
                await_result(lambda: UNKNOWN in log_messages(log, previous))
                assert not occupied(port)
                await_result(lambda: request(ctl, "GET", "/configs")[2]["mode"] == "global")

                path.write_text(settings(["v1"]))
                process.send_signal(signal.SIGHUP)
                await_result(lambda: (occupied(port) and occupied(sibling)
                                      and request(ctl, "GET", "/configs")[2]["mode"] == "rule"))
                assert log_messages(log, previous).count(UNKNOWN) == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()

    for binary in (args.original, args.build, args.front_door):
        if binary is not None:
            binary = binary.resolve()
            verify_startup(binary)
            verify_reload(binary)
            print(f"{binary}: named ShadowQUIC version startup and reload passed", flush=True)


if __name__ == "__main__":
    main()
