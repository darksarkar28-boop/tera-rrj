#!/usr/bin/env node
/**
 * Post-build script that patches the wasm-bindgen generated JS glue to
 * provide stub implementations of WASI preview1 syscalls and any remaining
 * "env" imports.
 *
 * The WASI syscalls (wasi_snapshot_preview1::*) are baked into the WASM binary
 * by wasi-libc and cannot be resolved at Rust link time. Instead we inject
 * no-op / error-returning stubs at the JS level so the WASM module can
 * instantiate in the browser.
 */

import { copyFileSync, readFileSync, writeFileSync } from "fs";
import { join, dirname, resolve } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const GLUE_PATH = process.argv[2] ? resolve(process.argv[2]) : join(__dirname, "..", "pkg", "pdfocr_wasm.js");

let source = readFileSync(GLUE_PATH, "utf-8");

// WASI errno constants
const ERRNO_SUCCESS = 0;
const ERRNO_BADF = 8;
const ERRNO_NOENT = 44;
const ERRNO_NOSYS = 52;

// The stubs object we'll inject into the JS source
const STUBS_CODE = `
// --- WASI / env stubs (injected by patch-wasi-imports.js) ---
const __wasi_stubs = {
  // wasi_snapshot_preview1
  environ_sizes_get(count, buf_size) {
    const view = new DataView(wasm.memory.buffer);
    view.setUint32(count, 0, true);
    view.setUint32(buf_size, 0, true);
    return ${ERRNO_SUCCESS};
  },
  environ_get() { return ${ERRNO_SUCCESS}; },
  clock_time_get(clock_id, precision, time) {
    const view = new DataView(wasm.memory.buffer);
    view.setBigUint64(time, BigInt(0), true);
    return ${ERRNO_SUCCESS};
  },
  fd_close(fd) { return fd <= 2 ? ${ERRNO_SUCCESS} : ${ERRNO_BADF}; },
  fd_fdstat_get(fd, stat) {
    if (fd > 2) return ${ERRNO_BADF};
    // Report stdio fds as character devices (filetype=2, no special flags)
    const view = new DataView(wasm.memory.buffer);
    view.setUint8(stat, 2);       // filetype = CHARACTER_DEVICE
    view.setUint16(stat + 2, 0, true); // fdflags = 0
    view.setBigUint64(stat + 8, BigInt(0), true);  // rights_base
    view.setBigUint64(stat + 16, BigInt(0), true); // rights_inheriting
    return ${ERRNO_SUCCESS};
  },
  fd_fdstat_set_flags() { return ${ERRNO_NOSYS}; },
  fd_filestat_get() { return ${ERRNO_BADF}; },
  fd_filestat_set_size() { return ${ERRNO_BADF}; },
  fd_prestat_get() { return ${ERRNO_BADF}; },
  fd_prestat_dir_name() { return ${ERRNO_BADF}; },
  fd_read() { return ${ERRNO_BADF}; },
  fd_readdir() { return ${ERRNO_BADF}; },
  fd_seek() { return ${ERRNO_NOSYS}; },
  fd_sync() { return ${ERRNO_NOSYS}; },
  fd_write(fd, iovs, iovs_len, nwritten) {
    // Support stdout (1) and stderr (2) — compute total bytes and discard
    if (fd !== 1 && fd !== 2) return ${ERRNO_BADF};
    const view = new DataView(wasm.memory.buffer);
    const mem = new Uint8Array(wasm.memory.buffer);
    let total = 0;
    for (let i = 0; i < iovs_len; i++) {
      const ptr = view.getUint32(iovs + i * 8, true);
      const len = view.getUint32(iovs + i * 8 + 4, true);
      // Optionally log stderr to console
      if (fd === 2 && len > 0) {
        try {
          const text = new TextDecoder().decode(mem.subarray(ptr, ptr + len));
          console.warn("[pdfium]", text);
        } catch (_) {}
      }
      total += len;
    }
    view.setUint32(nwritten, total, true);
    return ${ERRNO_SUCCESS};
  },
  path_filestat_get() { return ${ERRNO_NOENT}; },
  path_open() { return ${ERRNO_NOENT}; },
  path_remove_directory() { return ${ERRNO_NOSYS}; },
  path_unlink_file() { return ${ERRNO_NOSYS}; },
  proc_exit(code) { throw new Error("WASI proc_exit called with code " + code); },
};

const __env_stubs = {
  // __c_longjmp is a WASM exception handling tag used for setjmp/longjmp.
  // It must be a WebAssembly.Tag, not a function.
  __c_longjmp: new WebAssembly.Tag({ parameters: ["i32"] }),
};
// --- end stubs ---
`;

// The web and Node targets instantiate through __wbg_get_imports; bundler
// targets import the .wasm statically and expose JS bindings in a separate file.
if (source.includes("// --- WASI / env stubs (injected by patch-wasi-imports.js) ---")) {
  console.log("WASI/env stubs already present in", GLUE_PATH);
} else if (source.includes("function __wbg_get_imports() {")) {
  source = source.replace(/^import \* as import\d+ from "(?:env|wasi_snapshot_preview1)";?\n/gm, "");
  source = source.replace(/^const import\d+ = require\("(?:env|wasi_snapshot_preview1)"\);?\n/gm, "");
  source = source.replace("function __wbg_get_imports() {", STUBS_CODE + "\nfunction __wbg_get_imports() {");
  const wasiBefore = source;
  source = source.replace(/(?:[ \t]*"wasi_snapshot_preview1": import\d+,\n)+/, `        "wasi_snapshot_preview1": __wasi_stubs,\n`);
  if (source === wasiBefore) {
    throw new Error("patch-wasi-imports: missing WASI import entries; wasm-bindgen glue changed");
  }
  source = source.replace(/[ \t]*"env": import\d+,\n/, `        "env": __env_stubs,\n`);
  writeFileSync(GLUE_PATH, source, "utf-8");
  console.log("Patched WASI/env stubs into", GLUE_PATH);
} else if (source.includes('from "./pdfocr_wasm_bg.js"')) {
  const backgroundPath = join(dirname(GLUE_PATH), "pdfocr_wasm_bg.js");
  const wasmPath = join(dirname(GLUE_PATH), "pdfocr_wasm_bg.wasm");
  let background = readFileSync(backgroundPath, "utf8");
  if (!background.includes("// --- WASI / env stubs (injected by patch-wasi-imports.js) ---")) {
    const rewritten = rewriteImportModules(readFileSync(wasmPath), "./pdfocr_wasm_bg.js");
    const names = [...new Map(rewritten.names.map((entry) => [entry.name, entry])).values()];
    const exports = names.map(({ module, name }) => {
      if (!/^[A-Za-z_$][\w$]*$/.test(name)) throw new Error(`Unsupported WASI export name ${name}`);
      return `export const ${name} = ${module === "env" ? "__env_stubs" : "__wasi_stubs"}.${name};`;
    });
    background += STUBS_CODE + "\n" + exports.join("\n") + "\n";
    writeFileSync(wasmPath, rewritten.bytes);
    writeFileSync(backgroundPath, background, "utf8");
  }
  console.log("Patched bundler WASI/env imports into", backgroundPath);
} else {
  throw new Error("patch-wasi-imports: unsupported wasm-bindgen output layout");
}

// Rewrite only import-module strings in the generated WASM import section.
// Types, function names, code, custom sections and all other bytes are retained.
function rewriteImportModules(bytes, replacement) {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let position = 8;
  const names = [];
  const read = () => {
    let value = 0, shift = 0, byte;
    do {
      if (position >= bytes.length || shift > 49) throw new Error("Invalid WASM integer");
      byte = bytes[position++];
      value += (byte & 127) * 2 ** shift;
      shift += 7;
    } while (byte & 128);
    return value;
  };
  const encode = (value) => {
    const out = [];
    do { const byte = value % 128; value = Math.floor(value / 128); out.push(byte | (value ? 128 : 0)); } while (value);
    return Buffer.from(out);
  };
  const string = () => { const length = read(); const text = decoder.decode(bytes.subarray(position, position + length)); position += length; return text; };
  const valueType = () => { const type = bytes[position++]; if (type === 0x63 || type === 0x64) read(); };
  const limits = () => { const flags = read(); read(); if (flags & 1) read(); };
  while (position < bytes.length) {
    const sectionStart = position;
    const kind = bytes[position++];
    const size = read();
    const end = position + size;
    if (end > bytes.length) throw new Error("Truncated WASM section");
    if (kind !== 2) { position = end; continue; }
    const count = read();
    const chunks = [encode(count)];
    for (let i = 0; i < count; i++) {
      const module = string();
      const nameStart = position;
      const name = string();
      const importKind = bytes[position++];
      switch (importKind) {
        case 0: read(); break;
        case 1: valueType(); limits(); break;
        case 2: limits(); break;
        case 3: valueType(); position++; break;
        case 4: read(); read(); break;
        default: throw new Error(`Unsupported WASM import kind ${importKind}`);
      }
      const rewritten = module === "env" || module === "wasi_snapshot_preview1";
      const moduleBytes = encoder.encode(rewritten ? replacement : module);
      chunks.push(encode(moduleBytes.length), moduleBytes, bytes.subarray(nameStart, position));
      if (rewritten) names.push({ module, name });
    }
    if (position !== end || names.length === 0) throw new Error("Unexpected WASM import section");
    const section = Buffer.concat(chunks);
    return { bytes: Buffer.concat([bytes.subarray(0, sectionStart), Buffer.from([2]), encode(section.length), section, bytes.subarray(end)]), names };
  }
  throw new Error("Missing WASM import section");
}

// wasm-pack emits a gitignore containing '*'. Keep generated files out of Git,
// while ensuring npm's nested ignore handling includes the public artifacts.
writeFileSync(join(dirname(GLUE_PATH), ".npmignore"), "");
copyFileSync(join(__dirname, "..", "LICENSE"), join(dirname(GLUE_PATH), "LICENSE"));
