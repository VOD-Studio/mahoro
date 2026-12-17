#!/usr/bin/env python3
"""Compare rule provider startup from a local BundleMRS.7z archive."""

import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


provider = runpy.run_path(str(Path(__file__).with_name("rule-provider-parity.py")))
# The rule-provider helper reloads the config and reads the freshly written
# cache. Check the archive timestamps on the initial load instead.
daemon = provider["controller"]["daemon"]
free_ports, request, serving, LOOPBACK = (
    provider[name] for name in ("free_ports", "request", "serving", "LOOPBACK")
)
wait_for_provider = provider["wait_for_provider"]
ARCHIVE = "bundlemrs.7Z"
LOCAL = b"payload:\n  - local.test\n"
BUNDLED = b"payload:\n  - archive.test\n  - archive-other.test\n"
REMOTE = b"payload:\n  - remote.test\n"
INVALID = b"payload: [\n"
ARCHIVE_TIMESTAMP = 1_700_000_000


class Remote(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        payload = self.server.compiled if self.path == "/invalid" else REMOTE
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def build_archives(directory):
    entries = Path(directory, "entries")
    entries.mkdir()
    compiled = (Path(__file__).resolve().parents[2] / "crates/mahoro-cli/tests/cases/convert-ruleset-domain-text.out").joinpath("domains.mrs")
    (entries / "compiled.mrs").write_bytes(compiled.read_bytes())
    (entries / "rules.yaml").write_bytes(BUNDLED)
    (entries / "invalid.yaml").write_bytes(INVALID)
    for path in entries.iterdir():
        os.utime(path, (ARCHIVE_TIMESTAMP, ARCHIVE_TIMESTAMP))
    archives = {}
    for codec in ("lzma2", "zstd"):
        archive = Path(directory, f"bundle-{codec}.7z")
        subprocess.run(
            ["bsdtar", "--format", "7zip", "--options", f"compression={codec}",
             "-cf", str(archive), "entries"],
            cwd=directory,
            check=True,
        )
        archives[codec] = archive.read_bytes()
    return archives, compiled.read_bytes()


def exercise(binary, server, archive, compiled, codec):
    control, mixed = free_ports(2)
    remote = f"http://{LOOPBACK}:{server.server_address[1]}"
    def config_file(name, entry, extra="", directory="rules"):
        return f"""
  {name}:
    type: file
    behavior: domain
    path: {directory}/{name}
    path-in-bundle: entries/{entry}
{extra}"""

    def config_http(name, entry, extra=""):
        return f"""
  {name}:
    type: http
    behavior: domain
    url: {remote}/{name}
    proxy: DIRECT
    path: rules/{name}
    path-in-bundle: entries/{entry}
{extra}"""

    config = f"""
mixed-port: {mixed}
log-level: warning
rule-providers:
"""
    config += config_file("local", "rules.yaml")
    config += config_file("broken", "compiled.mrs", "    format: mrs\n")
    config += config_file("compiled", "compiled.mrs", "    format: mrs\n")
    config += config_file("watched", "rules.yaml", directory="missing-directory")
    config += config_http("seeded", "rules.yaml")
    config += config_http("invalid", "invalid.yaml", "    format: mrs\n") + config_http("absent", "absent.yaml")
    config += """
rules:
  - RULE-SET,compiled,REJECT
  - RULE-SET,seeded,REJECT
  - MATCH,REJECT
"""
    server.paths.clear()
    server.compiled = compiled
    fixtures = {ARCHIVE: archive, "rules/local": LOCAL, "rules/broken": INVALID}
    with daemon(binary, config, control, mixed, fixtures) as home:
        for name, count in (("local", 1), ("broken", 2), ("compiled", 2), ("watched", 2), ("seeded", 2),
                            ("invalid", 2), ("absent", 1)):
            wait_for_provider(control, name, count)
        assert sorted(server.paths) == ["/absent", "/invalid"], server.paths

        for name, expected in (
            ("local", LOCAL), ("broken", compiled), ("compiled", compiled),
            ("seeded", BUNDLED), ("invalid", compiled), ("absent", REMOTE),
        ):
            assert (home / "rules" / name).read_bytes() == expected, name
        provider["connect_for_hit"](control, mixed, "example.com", 0)
        provider["connect_for_hit"](control, mixed, "archive.test", 1)

        _, updated = provider["provider_list"](control)
        assert updated["watched"].timestamp() == ARCHIVE_TIMESTAMP, updated
        watched = home / "missing-directory" / "watched"
        assert watched.read_bytes() == BUNDLED
        watched.write_bytes(LOCAL)
        wait_for_provider(control, "watched", 1)

        response = request(control, "PUT", "/providers/rules/seeded")
        assert response[0] == 204, response
        wait_for_provider(control, "seeded", 1)
        assert (home / "rules" / "seeded").read_bytes() == REMOTE
        assert server.paths.count("/seeded") == 1, server.paths
        provider["connect_for_hit"](control, mixed, "remote.test", 1, hits=2)
        provider["connect_for_hit"](control, mixed, "archive.test", 2)
    print(f"{binary}: 7z {codec} rule bundle startup, compiled rules, cache precedence and HTTP refresh passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-rule-bundle-"))
        archives, compiled = build_archives(directory)
        server = ThreadingHTTPServer((LOOPBACK, 0), Remote)
        server.paths = []
        stack.enter_context(serving(server))
        for binary in (args.original, args.build):
            if binary:
                for codec, archive in archives.items():
                    exercise(str(Path(binary).resolve()), server, archive, compiled, codec)


if __name__ == "__main__":
    main()
