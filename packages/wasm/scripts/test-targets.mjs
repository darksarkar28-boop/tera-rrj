// Compile-target regression using the actual Rust WASM and generated JS glue.
// Run after npm run build; WASM_BINDGEN can select a matching wasm-bindgen CLI.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir, homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../../..");
const lock = await readFile(join(root, "Cargo.lock"), "utf8");
const version = lock.match(/name = "wasm-bindgen"\nversion = "([^"]+)"/)[1];
const candidates = [process.env.WASM_BINDGEN, "wasm-bindgen"].filter(Boolean);
const cache = join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), ".wasm-pack");
try {
  for (const entry of await readdir(cache)) candidates.push(join(cache, entry, "wasm-bindgen"));
} catch (error) { if (error.code !== "ENOENT") throw error; }
const bindgen = candidates.find((path) => {
  try { return execFileSync(path, ["--version"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() === `wasm-bindgen ${version}`; }
  catch { return false; }
});
assert.ok(bindgen, `Install wasm-bindgen-cli ${version} or set WASM_BINDGEN to the matching binary`);
const temp = await mkdtemp(join(tmpdir(), "pdfocr-wasm-targets-"));
try {
  for (const target of ["web", "nodejs", "bundler"]) {
    const output = join(temp, target);
    execFileSync(bindgen, ["--target", target, "--out-dir", output, "--out-name", "pdfocr_wasm", join(root, "target/wasm32-unknown-unknown/release/pdfocr_wasm.wasm")]);
    const glue = join(output, "pdfocr_wasm.js");
    execFileSync(process.execPath, [join(root, "packages/wasm/scripts/patch-wasi-imports.js"), glue]);
    assert.equal(await readFile(join(output, "LICENSE"), "utf8"), await readFile(join(root, "LICENSE"), "utf8"));
    const first = await readFile(glue, "utf8");
    execFileSync(process.execPath, [join(root, "packages/wasm/scripts/patch-wasi-imports.js"), glue]);
    assert.equal(await readFile(glue, "utf8"), first, `${target} patch is repeatable`);
    const esm = target !== "nodejs";
    if (esm) await writeFile(join(output, "package.json"), '{"type":"module"}\n');
    const moduleUrl = pathToFileURL(glue).href;
    const init = target === "web" ? `const module = await import(${JSON.stringify(moduleUrl)}); await module.default({module_or_path: readFileSync(${JSON.stringify(join(output, "pdfocr_wasm_bg.wasm"))})}); const { PdfOcr } = module;` :
      `const { PdfOcr } = await import(${JSON.stringify(moduleUrl)});`;
    const script = `import assert from "node:assert/strict"; import { readFileSync } from "node:fs";
      ${init}
      const parser = new PdfOcr({ocrEnabled: false, outputFormat: "json"});
      try {
        const result = await parser.parse(readFileSync(${JSON.stringify(join(root, "integration_tests_data/sample.pdf"))}));
        assert.equal(result.pages.length, 1); assert.match(result.text, /Sample/);
        assert.ok(result.pages[0].textItems.length > 0);
      } finally { parser.free(); }
      console.log("PASS: ${target} generated target imports, parses real PDF, returns boxes, and patches repeatably");`;
    const args = ["--input-type=module"];
    if (target === "bundler") args.push("--experimental-wasm-modules");
    const result = execFileSync(process.execPath, [...args, "-e", script], { encoding: "utf8" });
    process.stdout.write(result);
  }
} finally { await rm(temp, { recursive: true, force: true }); }

// Test the publishable outer package, including npm's nested ignore handling.
const distribution = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--ignore-scripts", "--json"], {
  cwd: join(root, "packages/wasm"), encoding: "utf8",
}))[0];
const included = distribution.files.map((entry) => entry.path);
for (const path of ["LICENSE", "pkg/LICENSE", "pkg/pdfocr_wasm.js", "pkg/pdfocr_wasm_bg.wasm", "pkg/pdfocr_wasm.d.ts"]) {
  assert.ok(included.includes(path), `Missing public distribution file ${path}`);
}
console.log("PASS: npm package includes JS, WASM, types and root/generated Apache licenses");

const installDir = await mkdtemp(join(tmpdir(), "pdfocr-wasm-install-"));
try {
  const packed = JSON.parse(execFileSync("npm", ["pack", "--ignore-scripts", "--json", "--pack-destination", installDir], {
    cwd: join(root, "packages/wasm"), encoding: "utf8",
  }))[0];
  execFileSync("npm", ["install", "--prefix", installDir, "--ignore-scripts", "--no-package-lock", "--no-audit", "--no-fund", "--offline", join(installDir, packed.filename)], { stdio: "pipe" });
  const script = `import assert from "node:assert/strict"; import { readFileSync } from "node:fs";
    import init, { PdfOcr } from "pdfocr-wasm";
    await init({module_or_path: readFileSync(${JSON.stringify(join(installDir, "node_modules/pdfocr-wasm/pkg/pdfocr_wasm_bg.wasm"))})});
    const parser = new PdfOcr({ocrEnabled: false});
    try { assert.match((await parser.parse(readFileSync(${JSON.stringify(join(root, "integration_tests_data/sample.pdf"))}))).text, /Sample/); }
    finally { parser.free(); }
    console.log("PASS: packed npm package installs offline, imports through exports and parses a real PDF");`;
  process.stdout.write(execFileSync(process.execPath, ["--input-type=module", "-e", script], { cwd: installDir, encoding: "utf8" }));
} finally { await rm(installDir, { recursive: true, force: true }); }
