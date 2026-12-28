#!/usr/bin/env python3
"""Check External UI provisioning and updates using local archives."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.server
import io
from pathlib import Path
import runpy
import tarfile
import zipfile


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
request = controller["request"]
LOOPBACK = controller["LOOPBACK"]


class ArchiveServer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/archive")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.server.archive
        self.send_response(self.server.archive_status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def archive(files, format):
    result = io.BytesIO()
    if format == "zip":
        with zipfile.ZipFile(result, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for path, text in files.items():
                bundle.writestr(path, text)
    else:
        with tarfile.open(fileobj=result, mode="w:gz") as bundle:
            for path, text in files.items():
                contents = text.encode()
                entry = tarfile.TarInfo(path)
                entry.size = len(contents)
                bundle.addfile(entry, io.BytesIO(contents))
    return result.getvalue()


def verify(binary, upstream, *, reference):
    port, mixed = controller["free_ports"](2)
    config = f"""mixed-port: {mixed}
log-level: warning
external-ui: panel
external-ui-name: example
external-ui-url: http://{LOOPBACK}:{upstream.server_port}/redirect
"""
    url = "/ui/example/"
    upstream.archive_status = 200
    upstream.archive = archive({"example-release/index.html": "original panel",
                                "example-release/old.txt": "old file"}, "zip")
    with controller["daemon"](binary, config, port, mixed) as home:
        assert request(port, "GET", url, auth=None)[::2] == (200, "original panel")
        assert request(port, "GET", url + "old.txt", auth=None)[::2] == (200, "old file")
        assert request(port, "POST", "/upgrade/ui", auth=None)[0] == 401
        assert request(port, "GET", "/upgrade/ui")[0] == 405
        assert request(port, "GET", "/ui", auth=None)[0] == 307
        upstream.archive = archive({"dashboard/index.html": "updated panel",
                                    "dashboard/new.txt": "new file"}, "tar.gz")
        assert request(port, "POST", "/upgrade/ui")[::2] == (200, {"status": "ok"})
        assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")
        assert request(port, "GET", url + "new.txt", auth=None)[::2] == (200, "new file")
        assert request(port, "GET", url + "old.txt", auth=None)[0] == 404

        with ThreadPoolExecutor(max_workers=2) as pool:
            updates = [pool.submit(request, port, "POST", "/upgrade/ui") for _ in range(2)]
            assert [update.result()[::2] for update in updates] == [(200, {"status": "ok"})] * 2
        assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")

        upstream.archive = b"not an archive"
        expected = {"message": "can't extract compressed file: unknown or unsupported file type"}
        assert request(port, "POST", "/upgrade/ui")[::2] == (500, expected)
        assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")

        upstream.archive = archive({"../escaped.txt": "outside the archive directory"}, "zip")
        status, _, error = request(port, "POST", "/upgrade/ui")
        assert status == 500 and error["message"].startswith(
            "can't extract compressed file: invalid file path:"
        ), (status, error)
        assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")

        upstream.archive = archive({"index.html": "another panel", "build.txt": "new"}, "zip")
        upstream.archive_status = 503
        # Mihomo installs even a 503 body. Mahoro must not replace a working UI
        # with an upstream error document that happens to be a valid archive.
        if not reference:
            status, _, error = request(port, "POST", "/upgrade/ui")
            assert status == 500 and "503" in error["message"], (status, error)
            assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")
            upstream.archive_status = 200
        new_config = config.replace("example", "second")
        assert request(port, "PUT", "/configs", {"payload": new_config})[0] == 204
        assert request(port, "GET", "/ui/second/", auth=None)[::2] == (200, "another panel")
        assert request(port, "GET", url, auth=None)[::2] == (200, "updated panel")
        assert (home / "panel" / "second" / "build.txt").read_text() == "new"

    upstream.archive = b"not an archive"
    with controller["daemon"](binary, config, port, mixed, {"panel/example/index.html": b"local panel"}):
        assert request(port, "GET", url, auth=None)[::2] == (200, "local panel")
    no_download_url = config[:config.index("external-ui-url:")] + 'external-ui-url: ""\n'
    with controller["daemon"](binary, no_download_url, port, mixed):
        error = {"message": "can't download file: Get \"\": unsupported protocol scheme \"\""}
        assert request(port, "POST", "/upgrade/ui")[::2] == (500, error)
    print(f"{binary}: External UI startup, ZIP, tar.gz, reload and failed update passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), ArchiveServer)
    with controller["serving"](server):
        verify(args.original, server, reference=True)
        verify(args.build, server, reference=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
