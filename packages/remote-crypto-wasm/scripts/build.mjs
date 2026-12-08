// Development tooling only. Builds the server verifier (raw C ABI, no imports) and records provenance.
import { readFileSync, readdirSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { resolve, dirname, relative, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
const pkg = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const root = resolve(pkg, '../..');
const check = process.argv.includes('--check');
if (process.argv.slice(2).some(arg => arg !== '--check')) throw Error('usage: build.mjs [--check]');
const run = (bin, args) => execFileSync(bin, args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function sourceSnapshot() {
  const files = [];
  function collect(dir) {
    for (const e of readdirSync(resolve(root, dir), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = `${dir}/${e.name}`;
      if (e.isSymbolicLink()) throw Error(`source symlink: ${path}`);
      if (e.isDirectory()) collect(path);
      else if (path.endsWith('.rs')) files.push(path);
    }
  }
  collect('crates/lomi-remote-crypto/src');
  collect('crates/lomi-remote-crypto/vendor/snow/src');
  collect('crates/lomi-remote-protocol/src');
  files.push('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'crates/lomi-remote-crypto/Cargo.toml', 'crates/lomi-remote-crypto/vendor/snow/Cargo.toml', 'crates/lomi-remote-protocol/Cargo.toml',
    'packages/remote-crypto-wasm/scripts/build.mjs', 'packages/remote-crypto-wasm/src/index.mjs', 'packages/remote-crypto-wasm/src/index.d.ts', 'packages/remote-crypto-wasm/package.json');
  return Object.fromEntries(files.sort().map(name => [name, sha(readFileSync(resolve(root, name)))]));
}
const sources = sourceSnapshot();
const cli = run('wasm-bindgen', ['--version']);
if (cli !== 'wasm-bindgen 0.2.126') throw Error('wasm-bindgen CLI must be 0.2.126');
// wasm-bindgen is used only to link away the getrandom glue so the module has no imports.
run('cargo', ['rustc', '--locked', '-p', 'lomi-remote-crypto', '--lib', '--release', '--target', 'wasm32-unknown-unknown', '--features', 'server-wasm', '--crate-type', 'cdylib',
  '--config', 'profile.release.opt-level="z"', '--config', 'profile.release.lto="fat"', '--config', 'profile.release.strip="symbols"']);
const target = process.env.CARGO_TARGET_DIR ? resolve(root, process.env.CARGO_TARGET_DIR) : resolve(root, 'target');
const binary = resolve(target, 'wasm32-unknown-unknown/release/lomi_remote_crypto.wasm');
const temporary = mkdtempSync(join(tmpdir(), 'lomi-remote-crypto-'));
try {
  const inputBytes = readFileSync(binary);
  const input = join(temporary, 'input.wasm');
  writeFileSync(input, inputBytes, { flag: 'wx', mode: 0o600 });
  run('wasm-bindgen', [input, '--target', 'web', '--out-dir', temporary, '--out-name', 'remote_crypto', '--remove-name-section', '--remove-producers-section']);
  const wasm = readFileSync(join(temporary, 'remote_crypto_bg.wasm'));
  const module = new WebAssembly.Module(wasm);
  if (WebAssembly.Module.imports(module).length) throw Error('server verifier must have no imports');
  if (JSON.stringify(sourceSnapshot()) !== JSON.stringify(sources)) throw Error('source changed during build');
  const provenance = {
    format: 1, package: '@lomi/remote-crypto-wasm', target: 'wasm32-unknown-unknown', profile: 'release',
    features: ['server-wasm'], tools: { rustc: run('rustc', ['--version']), cargo: run('cargo', ['--version']), wasmBindgen: cli },
    sourceInputMode: 'live workspace guarded by equal pre-build and post-bindgen source digests',
    sourceSha256: sources, inputWasmSha256: sha(inputBytes), generatedSha256: { 'remote_crypto_bg.wasm': sha(wasm) },
    exports: WebAssembly.Module.exports(module).map(e => e.name).sort(),
    scope: 'Server-side composite (Ed25519 + ML-DSA-65) signature and signed public bundle verification, plus Host enrollment/refresh proof verification. No imports, no randomness, no I/O.',
    provenanceSelfHash: false
  };
  const outputs = { 'remote_crypto_bg.wasm': wasm, 'provenance.json': Buffer.from(`${JSON.stringify(provenance, null, 2)}\n`) };
  const output = join(pkg, 'generated');
  mkdirSync(output, { recursive: true });
  for (const [name, data] of Object.entries(outputs)) {
    if (check) {
      if (!data.equals(readFileSync(join(output, name)))) throw Error(`WASM artifact drift: ${relative(root, join(output, name))}`);
    } else writeFileSync(join(output, name), data);
  }
  if (readdirSync(output).some(name => !(name in outputs))) throw Error('unexpected remote-crypto generated artifact');
} finally { rmSync(temporary, { recursive: true, force: true }); }
console.log(check ? 'Remote crypto WASM artifacts verified' : 'Remote crypto WASM artifacts generated');
