import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const helper = resolve(dirname(fileURLToPath(import.meta.url)), "../scripts/prepare-platform-dependencies.mjs");
const platforms = ["darwin-arm64", "darwin-x64", "linux-arm64-gnu", "linux-x64-gnu", "linux-x64-musl", "win32-arm64-msvc", "win32-x64-msvc"];
function withPackages(callback) {
  const directory = mkdtempSync(join(tmpdir(), "pdfocr-release-metadata-"));
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name: "pdfocr", version: "1.2.3" }));
  for (const platform of platforms) {
    const path = join(directory, "npm", platform);
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, "package.json"), JSON.stringify({
      name: `pdfocr-${platform}`, version: "1.2.3", main: `pdfocr.${platform}.node`,
    }));
    writeFileSync(join(path, `pdfocr.${platform}.node`), "test artifact");
  }
  try { callback(directory); } finally { rmSync(directory, { recursive: true, force: true }); }
}

test("release metadata connects all verified platform packages at the release version", () => {
  withPackages((directory) => {
    execFileSync(process.execPath, [helper], { cwd: directory });
    const manifest = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
    assert.equal(Object.keys(manifest.optionalDependencies).length, platforms.length);
    for (const platform of platforms) assert.equal(manifest.optionalDependencies[`pdfocr-${platform}`], "1.2.3");
  });
});

test("release metadata refuses absent native artifacts before changing the main manifest", () => {
  withPackages((directory) => {
    const manifestPath = join(directory, "package.json");
    const original = readFileSync(manifestPath, "utf8");
    rmSync(join(directory, "npm", "linux-x64-gnu", "pdfocr.linux-x64-gnu.node"));
    const run = spawnSync(process.execPath, [helper], { cwd: directory, encoding: "utf8" });
    assert.notEqual(run.status, 0);
    assert.equal(readFileSync(manifestPath, "utf8"), original);
  });
});
