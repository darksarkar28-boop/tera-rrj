"""Verify the sample workflow in Chromium with network switched off."""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright


class Handler(SimpleHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/api/private":
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"synthetic private response")
        else:
            super().do_GET()


def main():
    root = Path(__file__).resolve().parent / "web"
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(root)))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as playwright:
            chrome = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM_BIN") or None)
            context = chrome.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            page = context.new_page()
            page.goto(url)
            page.wait_for_function("() => Boolean(navigator.serviceWorker.controller)")
            expect(page.locator("#queue-status")).to_have_text("No pending review")
            assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
            assert page.evaluate("fetch('/api/private').then(r => r.text())") == "synthetic private response"
            assert page.evaluate("caches.match('/api/private').then(r => !r)")
            context.set_offline(True)
            page.reload()
            expect(page.get_by_text("Offline • actions stay on this device")).to_be_visible()
            page.get_by_role("button", name="Mark sample reviewed").click()
            expect(page.locator("#queue-status")).to_have_text("Review saved on this device")
            assert page.evaluate("fetch('/api/private').then(() => false, () => true)")
            page.close()
            reopened = context.new_page()
            reopened.goto(url)
            expect(reopened.locator("#queue-status")).to_have_text("Review saved on this device")
            reopened.get_by_role("button", name="Clear local review").click()
            expect(reopened.locator("#queue-status")).to_have_text("No pending review")
            reopened.reload()
            expect(reopened.locator("#queue-status")).to_have_text("No pending review")
            chrome.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    print("Chromium offline shell, IndexedDB persistence and private-cache exclusion passed.")


if __name__ == "__main__":
    main()
