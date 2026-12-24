"""Loopback-only fixture server. It is not the production workspace web shell."""

from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class FixtureHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=Path(__file__).resolve().parents[1], **kwargs)

    def do_GET(self):
        if urlsplit(self.path).path in {"/", "/workbench", "/schemas", "/review", "/benchmarks", "/api-keys"}:
            self.path = "/tests/command-palette.html"
        super().do_GET()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), FixtureHandler) as server:
        server.serve_forever()
