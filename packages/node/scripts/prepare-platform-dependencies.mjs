// Release-only metadata: development installs must not depend on unpublished
// platform packages. Use the actual artifacts' manifests when preparing npm.
import { readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

const packagePath = join(process.cwd(), "package.json");
const pkg = JSON.parse(await readFile(packagePath, "utf8"));
const platforms = [
  "darwin-arm64",
  "darwin-x64",
  "linux-arm64-gnu",
  "linux-x64-gnu",
  "linux-x64-musl",
  "win32-arm64-msvc",
  "win32-x64-msvc",
];
const optionalDependencies = {};
for (const platform of platforms) {
  const directory = join(process.cwd(), "npm", platform);
  const manifest = JSON.parse(await readFile(join(directory, "package.json"), "utf8"));
  const expectedName = `pdfocr-${platform}`;
  if (manifest.name !== expectedName || manifest.version !== pkg.version) {
    throw new Error(`Invalid platform package ${platform}: expected ${expectedName}@${pkg.version}`);
  }
  if (manifest.main !== `pdfocr.${platform}.node`) {
    throw new Error(`Invalid native entry point for ${expectedName}`);
  }
  // Refuse to publish metadata pointing at an absent native artifact.
  if (!(await stat(join(directory, manifest.main))).isFile()) {
    throw new Error(`Missing native artifact for ${expectedName}`);
  }
  optionalDependencies[expectedName] = pkg.version;
}
pkg.optionalDependencies = optionalDependencies;
await writeFile(packagePath, `${JSON.stringify(pkg, null, 2)}\n`);
console.log(`Prepared ${platforms.length} platform dependencies for ${pkg.name}@${pkg.version}`);
