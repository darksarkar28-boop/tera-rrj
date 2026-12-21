"""Exercise the real DOM and browser history against the loopback fixture."""

import os
import re
import unittest
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = "http://127.0.0.1:8765"


class PaletteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        cls.browser = cls.playwright.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH") or None)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        context = self.browser.new_context(viewport={"width": 390, "height": 844})
        self.addCleanup(context.close)
        self.page = context.new_page()
        self.page.goto(BASE + "/workbench")
        self.dialog = self.page.get_by_role("dialog")
        self.search = self.page.get_by_role("searchbox", name="Search routes")

    def test_all_routes_and_history(self):
        for path, title in [
            ("/schemas", "Schemas"), ("/review", "Review"), ("/benchmarks", "Benchmarks"),
            ("/api-keys", "API keys"), ("/workbench", "Workbench"),
        ]:
            self.page.keyboard.press("Control+k")
            expect(self.search).to_be_focused()
            expect(self.dialog.get_by_role("listitem")).to_have_count(5)
            self.search.fill(title)
            self.search.press("Enter")
            expect(self.page).to_have_url(BASE + path)
            expect(self.page.get_by_role("heading", name=title)).to_be_focused()
            expect(self.dialog).not_to_be_visible()
        self.page.go_back()
        expect(self.page.get_by_role("heading", name="API keys")).to_be_visible()
        self.page.reload()
        expect(self.page.get_by_role("heading", name="API keys")).to_be_visible()

    def test_empty_filter_escape_and_arrow_navigation(self):
        opener = self.page.get_by_role("button", name="Find a route")
        opener.click()
        self.search.fill("https://example.invalid")
        self.search.press("Enter")
        expect(self.dialog).to_be_visible()
        expect(self.dialog.get_by_role("status")).to_have_text("No matching routes")
        expect(self.page).to_have_url(BASE + "/workbench")
        self.page.keyboard.press("Escape")
        expect(opener).to_be_focused()
        self.page.keyboard.press("Meta+k")
        self.search.press("ArrowUp")
        expect(self.dialog.get_by_role("button", name="API keys")).to_be_focused()
        self.page.keyboard.press("ArrowDown")
        expect(self.dialog.get_by_role("button", name="Workbench")).to_be_focused()
        self.page.keyboard.press("ArrowUp")
        expect(self.search).to_be_focused()
        self.dialog.get_by_role("button", name="Cancel").click()
        expect(opener).to_be_focused()

    def test_browser_and_rust_route_contract_match(self):
        root = Path(__file__).resolve().parents[1]
        service = (root / 'src/lib.rs').read_text(encoding='utf-8')
        start = service.index('pub const ALLOWED_ROUTES')
        allowed = service[start:service.index('];', start)]
        expected = re.findall(r'"(/[^" ]+)"', allowed)
        actual = self.page.evaluate("async () => (await import('/src/shell/command-palette.mjs')).workspaceRoutes.map(r => r.path)")
        self.assertEqual(actual, expected)

    def test_host_route_visibility(self):
        self.page.goto(BASE + "/workbench?restricted")
        self.page.keyboard.press("Control+k")
        expect(self.dialog.get_by_role("listitem")).to_have_count(4)
        self.search.fill("API keys")
        expect(self.dialog.get_by_role("button", name="API keys")).to_have_count(0)
        self.search.fill("queue")
        self.search.press("Enter")
        expect(self.page).to_have_url(re.compile(r"/review\?restricted$"))
        self.page.goto(BASE + "/api-keys?restricted")
        expect(self.page.get_by_role("heading", name="Route unavailable")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
