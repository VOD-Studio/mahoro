#!/usr/bin/env python3
"""Compare the embedded External Controller on an Android ADB target."""

import argparse
from contextlib import ExitStack
import http.client
import http.server
import json
from pathlib import Path, PurePosixPath
import runpy
import time


CASES = Path(__file__).resolve().parent
android = runpy.run_path(str(CASES / "process-routing-android-parity.py"))
ui = runpy.run_path(str(CASES / "controller-ui-parity.py"))
config, daemon = android["config"], android["daemon"]
controller = android["controller"]
LOOPBACK, BEARER = controller["LOOPBACK"], controller["BEARER"]
ORIGIN = "https://panel.example"
NOT_FOUND = "404 page not found\n"
UNAUTHORIZED = {"message": "Unauthorized"}
NO_BODY = ""


def request(port, method, path, body=None, *, auth=BEARER, headers=None):
    fields = {} if headers is None else dict(headers)
    if auth is not None:
        fields["Authorization"] = auth
    if isinstance(body, dict):
        body = json.dumps(body)
        fields["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=5)
    try:
        connection.request(method, path, body, fields)
        response = connection.getresponse()
        headers = {name.lower(): value for name, value in response.getheaders()}
        text = response.read().decode()
        parsed = json.loads(text) if text and headers.get("content-type") == "application/json" else text
        return response.status, headers, parsed
    finally:
        connection.close()


class ControllerChecks:
    def __init__(self, port):
        self.port = port
        self.count = 0

    def check(self, method, path, status, body=None, *, data=None, auth=BEARER, **headers):
        response = request(self.port, method, path, data, auth=auth)
        actual, actual_headers, payload = response
        assert actual == status, (method, path, response)
        if body is not None:
            assert payload == body, (method, path, response)
        if status == 404:
            headers.update(content_type="text/plain; charset=utf-8", x_content_type_options="nosniff")
        for name, value in headers.items():
            assert actual_headers.get(name.replace("_", "-")) == value, (method, path, response)
        self.count += 1
        return payload

    def verify_embedded(self, upstream):
        for path, field in (("/configs", "mode"), ("/configs/", "mode"),
                            ("/rules", "rules"), ("/rules/", "rules")):
            assert field in self.check("GET", path, 200), path
            checks = ("PATCH", "PUT", "HEAD", "OPTIONS") if field == "mode" else ("PATCH", "HEAD")
            for method in checks:
                data = {"mode": "direct"} if method in ("PUT", "PATCH") else None
                self.check(method, path, 401, NO_BODY if method == "HEAD" else UNAUTHORIZED,
                           data=data, auth=None)
                self.check(method, path, 405, NO_BODY, data=data, allow="GET")

        for method, prefix in (
            ("POST", "/configs/geo"), ("PATCH", "/rules/disable"),
            ("POST", "/upgrade"), ("POST", "/upgrade/geo"), ("POST", "/restart"),
        ):
            for path in (prefix, prefix + "/"):
                # Check the route with a non-mutating method before trying POST.
                self.check("GET", path, 404, NOT_FOUND)
                self.check(method, path, 404, NOT_FOUND)
                if prefix == "/restart":
                    self.check(method, path, 404, NOT_FOUND, auth=None)
                    self.check(method, path, 404, NOT_FOUND, auth="Bearer wrong")
                else:
                    self.check(method, path, 401, UNAUTHORIZED, auth=None)
                    self.check(method, path, 401, UNAUTHORIZED, auth="Bearer wrong")
        for path in ("/configs/missing", "/rules/missing", "/upgrade/missing"):
            self.check("GET", path, 404, NOT_FOUND)
            self.check("GET", path, 401, UNAUTHORIZED, auth=None)
        self.check("GET", "/configsx/missing", 404, NOT_FOUND, auth=None)

        actual, headers, body = request(self.port, "OPTIONS", "/configs", auth=None, headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization, content-type",
        })
        assert actual == 200 and body == NO_BODY, (actual, headers, body)
        assert headers.get("access-control-allow-origin") == ORIGIN, headers
        assert headers.get("access-control-allow-methods") == "PATCH", headers
        assert headers.get("access-control-allow-headers") == "Authorization, Content-Type", headers
        assert headers.get("access-control-max-age") == "300", headers
        self.count += 1

        self.check("GET", "/upgrade/ui", 405, NO_BODY, allow="POST")
        self.check("POST", "/upgrade/ui", 401, UNAUTHORIZED, auth=None)
        self.check("GET", "/ui/panel/", 200, "original panel", auth=None)
        upstream.archive = ui["archive"]({"latest/index.html": "updated panel"}, "zip")
        self.check("POST", "/upgrade/ui", 200, {"status": "ok"})
        self.check("GET", "/ui/panel/", 200, "updated panel", auth=None)

        self.check("PUT", "/storage/cmfa-probe", 204, NO_BODY, data={"pinned": True})
        self.check("GET", "/storage/cmfa-probe", 200, {"pinned": True})
        self.check("DELETE", "/storage/cmfa-probe", 204, NO_BODY)
        self.check("DELETE", "/connections", 204, NO_BODY)
        assert self.check("GET", "/configs", 200)["mode"] == "rule"
        assert self.check("GET", "/rules", 200)["rules"][0]["extra"]["disabled"] is False

        with controller["websocket"](self.port, f"/connections?token={android['SECRET']}") as receive:
            snapshot = receive()
            assert {"downloadTotal", "uploadTotal", "connections"} <= snapshot.keys(), snapshot
        self.count += 1


def verify(device, binary, home, upstream, ui_port, *, front_door, embedded=True):
    directory = home / (binary.name + "-config")
    device.shell("mkdir", directory)
    fallback = directory / "fallback.log" if front_door else None
    remote_ctl, mixed = controller["free_ports"](2)
    with ExitStack() as stack:
        ctl = int(device.adb("forward", "tcp:0", f"tcp:{remote_ctl}").stdout)
        stack.callback(device.adb, "forward", "--remove", f"tcp:{ctl}", check=False)
        checks = ControllerChecks(ctl)
        base = {
            "external-controller-cors": {"allow-origins": [ORIGIN]},
            "rules": ["MATCH,DIRECT"],
        }
        if embedded:
            upstream.archive = ui["archive"]({"initial/index.html": "original panel"}, "zip")
            settings = {
                **base, "external-ui": "ui", "external-ui-name": "panel",
                "external-ui-url": f"http://{LOOPBACK}:{ui_port}/archive",
            }
            with daemon(device, binary, directory, config(mixed, **settings), ctl, remote_ctl, mixed, fallback):
                # Wait for the initial panel to become visible if startup provisioning is asynchronous.
                for _ in range(100):
                    if request(ctl, "GET", "/ui/panel/", auth=None)[0] == 200:
                        break
                    time.sleep(0.025)
                checks.verify_embedded(upstream)
            with daemon(device, binary, directory,
                        config(mixed, **base, **{"external-doh-server": "/configs/geo"}),
                        ctl, remote_ctl, mixed, fallback):
                for path in ("/configs/geo", "/configs/geo/nested"):
                    checks.check("GET", path, 500, "DNS section is disabled", auth=None)
                checks.check("GET", "/configs/missing", 401, UNAUTHORIZED, auth=None)
                checks.check("GET", "/rules/missing", 404, NOT_FOUND)
        else:
            with daemon(device, binary, directory, config(mixed, **base), ctl, remote_ctl, mixed, None):
                checks.check("PATCH", "/configs", 204, NO_BODY, data={"mode": "global"})
                assert checks.check("GET", "/configs", 200)["mode"] == "global"
                checks.check("PUT", "/configs", 400, {"message": "Body invalid"}, data="{")
                checks.check("GET", "/restart", 405, NO_BODY)
        if fallback:
            assert not device.shell("cat", fallback)
    print(f"{binary.name}: passed {checks.count} {'embedded' if embedded else 'standalone'} controller checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--original", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--original-standalone", type=Path)
    parser.add_argument("--build-standalone", type=Path)
    args = parser.parse_args()
    binaries = (
        (args.original, "reference", True), (args.build, "mahoro", True),
        (args.front_door, "front-door", True), (args.original_standalone, "reference-standalone", False),
        (args.build_standalone, "mahoro-standalone", False),
    )
    if not any(binary for binary, _, _ in binaries):
        parser.error("provide at least one binary to check")
    device = android["Device"](args.serial)
    with ExitStack() as stack:
        upstream, ui_port = None, None
        if any(binary and embedded for binary, _, embedded in binaries):
            upstream = http.server.ThreadingHTTPServer((LOOPBACK, 0), ui["ArchiveServer"])
            upstream.archive_status = 200
            upstream.archive = b""
            host_port = stack.enter_context(controller["serving"](upstream))
            ui_port = int(device.adb("reverse", "--no-rebind", "tcp:0", f"tcp:{host_port}").stdout)
            stack.callback(device.adb, "reverse", "--remove", f"tcp:{ui_port}", check=False)
        home = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-cmfa-controller.XXXXXX"))
        assert home.parent == PurePosixPath("/data/local/tmp") and home.name.startswith("mahoro-cmfa-controller.")
        stack.callback(device.shell, "rm", "-rf", home)
        for binary, name, embedded in binaries:
            if binary:
                remote = home / name
                device.adb("push", binary.resolve(), remote)
                device.shell("chmod", "700", remote)
                verify(device, remote, home, upstream, ui_port, embedded=embedded, front_door=name == "front-door")


if __name__ == "__main__":
    main()
