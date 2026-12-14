#!/usr/bin/env python3
"""Compare the named pipe controller on Windows or Wine."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[2]
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK, SECRET = controller["LOOPBACK"], controller["SECRET"]
REQUEST = controller["request"]
ORIGIN = "https://pipe-panel.example"
DEFAULT_SDDL = "D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)"
CUSTOM_SDDL = "D:P(A;;GWGR;;;BU)(A;;GWGR;;;SY)"
PIPE_ERROR = "External controller pipe listen error:"


def pipe_name():
    return "\\\\.\\pipe\\mahoro-parity-" + uuid.uuid4().hex


class Runner:
    def __init__(self, probe, wine):
        self.probe = probe
        self.prefix = [wine] if wine else []
        self.default_acl = self.access(pipe_name(), "expected-security", DEFAULT_SDDL)
        self.custom_acl = self.access(pipe_name(), "expected-security", CUSTOM_SDDL)
        assert self.default_acl and self.custom_acl and self.default_acl != self.custom_acl
        if wine:
            assert (self.default_acl, self.custom_acl) == (DEFAULT_SDDL, CUSTOM_SDDL)
        print(f"Local pipe ACLs {self.default_acl!r}, {self.custom_acl!r}", flush=True)

    def path(self, path):
        path = path.resolve()
        return "Z:" + str(path).replace("/", "\\") if self.prefix else str(path)

    def access(self, pipe, *args):
        completed = subprocess.run(
            [*self.prefix, str(self.probe), pipe, *args],
            check=True, capture_output=True, text=True, timeout=12,
        )
        return json.loads(completed.stdout)

    @contextlib.contextmanager
    def daemon(self, binary, home, port, pipe, *, sddl="", override="", env=None):
        home.mkdir()
        (home / "config.yaml").write_text(
            f"external-controller: {LOOPBACK}:{port}\n"
            f"external-controller-pipe: '{pipe}'\n"
            f"secret: {SECRET}\n"
            "log-level: info\n"
            "external-controller-cors:\n"
            f"  allow-origins: [{ORIGIN}]\n",
        )
        log_path = home / "process.log"
        args = ["-d", self.path(home)]
        if override:
            args.extend(("-ext-ctl-pipe", override))
        with log_path.open("w") as output, subprocess.Popen(
            [*self.prefix, str(binary), *args],
            stdout=output, stderr=subprocess.STDOUT,
            env=dict(os.environ, LISTEN_NAMEDPIPE_SDDL=sddl, **(env or {})),
        ) as process:
            try:
                def ready():
                    if process.poll() is not None:
                        raise AssertionError(f"{binary.name} exited with {process.returncode}")
                    return REQUEST(port, "GET", "/configs")[0] == 200

                await_result(ready)
                yield log_path
            except Exception:
                print(log_path.read_text(errors="replace"))
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def await_result(check):
    deadline = time.monotonic() + 12
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (OSError, subprocess.CalledProcessError) as error:
            last_error = error
        time.sleep(0.025)
    raise AssertionError("timed out waiting for the controller") from last_error


def request_pipe(runner, pipe, method, path, body=""):
    return runner.access(pipe, method, path, body)


def verify(runner, binary, home, *, front_door=False):
    home.mkdir()
    pipe, override = pipe_name(), pipe_name()
    port, second_port, custom_port, invalid_path_port, invalid_sddl_port = controller["free_ports"](5)
    fallback = home / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": runner.path(fallback)} if front_door else {}
    with runner.daemon(binary, home / "default", port, pipe, override=override, env=env):
        response = await_result(lambda: request_pipe(runner, override, "GET", "/"))
        assert response == {
            "status": 200, "body": {"hello": "mihomo"}, "origin": ORIGIN,
        }, response
        observed = runner.access(override, "security")
        assert observed == runner.default_acl, (binary, observed, runner.default_acl)
        try:
            runner.access(pipe, "GET", "/", "")
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("the CLI pipe override left the YAML pipe listening")
        assert REQUEST(port, "GET", "/", auth=None)[0] == 401
        assert request_pipe(runner, override, "PATCH", "/configs", '{"mode":"global"}')["status"] == 204
        assert REQUEST(port, "GET", "/configs")[2]["mode"] == "global"

        with ThreadPoolExecutor(max_workers=4) as pool:
            websocket = pool.submit(request_pipe, runner, override, "GET", "/traffic")
            connections = [
                pool.submit(request_pipe, runner, override, "GET", "/connections")
                for _ in range(3)
            ]
            assert all(connection.result()["status"] == 200 for connection in connections)
            frame = websocket.result()
            assert frame["status"] == 101 and {"up", "down"} <= frame["body"].keys(), frame

        with runner.daemon(binary, home / "conflict", second_port, override, env=env) as log:
            await_result(lambda: PIPE_ERROR in log.read_text(errors="replace"))
            assert request_pipe(runner, override, "GET", "/configs")["body"]["mode"] == "global"
            assert REQUEST(second_port, "GET", "/configs")[2]["mode"] == "rule"

    with runner.daemon(binary, home / "custom", custom_port, override, sddl=CUSTOM_SDDL, env=env):
        observed = await_result(lambda: runner.access(override, "security"))
        assert observed == runner.custom_acl, (binary, observed, runner.custom_acl)
        assert request_pipe(runner, override, "GET", "/configs")["body"]["mode"] == "rule"
        observed = runner.access(override, "security")
        assert observed == runner.custom_acl, (binary, observed, runner.custom_acl)

    for case_port, label, bad_pipe, sddl in (
        (invalid_path_port, "bad-address", "missing-pipe-prefix", ""),
        (invalid_sddl_port, "bad-sddl", pipe_name(), "invalid SDDL"),
    ):
        with runner.daemon(binary, home / label, case_port, bad_pipe, sddl=sddl, env=env) as log:
            await_result(lambda: PIPE_ERROR in log.read_text(errors="replace"))
            assert REQUEST(case_port, "GET", "/configs")[0] == 200
    if front_door:
        assert not fallback.read_bytes()
    print(f"{binary.name}: pipe REST, WebSocket, ACLs, CLI override and listener lifecycle passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--wine", help="Wine executable to run the Windows targets")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-pipe-parity-") as directory:
        home = Path(directory)
        probe = home / "pipe-probe.exe"
        subprocess.run(
            [
                "go", "build", "-o", str(probe),
                str(ROOT / "rust/app-cases/fixtures/controller-pipe-probe.go"),
            ],
            cwd=ROOT / "reference/mihomo",
            env=dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0"), check=True,
        )
        runner = Runner(probe, args.wine)
        verify(runner, args.original.resolve(), home / "original")
        verify(runner, args.build.resolve(), home / "native")
        if args.front_door:
            verify(runner, args.front_door.resolve(), home / "front-door", front_door=True)


if __name__ == "__main__":
    main()
