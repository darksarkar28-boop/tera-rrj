// End-to-end regression for the local demo, including WASM object lifetime.
// Requires a built packages/wasm/pkg and Playwright with Chromium.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const root = resolve(fileURLToPath(import.meta.url), "../../../..");
const mime = { ".html": "text/html", ".js": "application/javascript", ".wasm": "application/wasm" };
const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const pathname = url.pathname.replace(/^\/wasm-demo-site\/pkg\//, "/packages/wasm/pkg/");
  const path = resolve(root, "." + pathname);
  if (!path.startsWith(root + sep)) { res.writeHead(403).end(); return; }
  try {
    const data = await readFile(path);
    res.writeHead(200, { "Content-Type": mime[extname(path)] || "application/octet-stream" }).end(data);
  } catch { res.writeHead(404).end(); }
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  const page = await browser.newPage();
  page.setDefaultTimeout(120_000);
  await page.goto(`http://127.0.0.1:${server.address().port}/wasm-demo-site/index.html`);
  await page.waitForFunction(() => document.querySelector("#status").textContent.startsWith("Ready."));
  await page.evaluate(async () => {
    const { PdfOcr } = await import("./pkg/pdfocr_wasm.js");
    const free = PdfOcr.prototype.free;
    window.freedParsers = 0;
    PdfOcr.prototype.free = function () { window.freedParsers++; return free.call(this); };
  });
  await page.locator("#pdf-input").setInputFiles(resolve(root, "integration_tests_data/sample.pdf"));
  await page.waitForFunction(() => document.querySelector("#status").textContent.startsWith("Parsed "));
  assert.match(await page.locator("#output").textContent(), /Sample/);
  assert.equal(await page.evaluate(() => window.freedParsers), 1, "release successful parser");
  await page.locator("#format-select").selectOption("json");
  await page.waitForFunction(() => window.freedParsers === 2);
  assert.ok(JSON.parse(await page.locator("#output").textContent()).pages[0].textItems.length > 0);
  await page.locator("#format-select").selectOption("markdown");
  assert.equal(await page.evaluate(() => window.freedParsers), 2, "reuse cached result");
  await page.locator("#pdf-input").setInputFiles({ name: "corrupt.pdf", mimeType: "application/pdf", buffer: Buffer.from("invalid document") });
  await page.waitForFunction(() => document.querySelector("#status").textContent.startsWith("Parse error:"));
  assert.equal(await page.evaluate(() => window.freedParsers), 3, "release rejected parser");
  console.log("PASS: demo local module load, real PDF, JSON boxes, cached format, and WASM cleanup on success/failure (6 checks)");
} finally {
  if (browser) await browser.close();
  await new Promise((done) => server.close(done));
}
