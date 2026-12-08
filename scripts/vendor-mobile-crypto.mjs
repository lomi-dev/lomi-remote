#!/usr/bin/env node
// Refresh mobile-app/modules/lomi-remote-{crypto,core} from this repo.
// usage: node scripts/vendor-mobile-crypto.mjs [path-to-mobile-app (default ../mobile-app)] [--check]
// Vendored: crates/lomi-remote-crypto (incl. vendor/snow), lomi-remote-protocol, lomi-remote-core and the
// pruned Cargo.lock. Third-party crates (ml-dsa, x-wing, ml-kem, ...) are not vendored: they resolve from
// the lockfile at build time, so a dropped dependency (hpke) disappears with the lock rewrite.
import { cp, readFile, readdir, rm } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const check = args.includes('--check');
const mobile = resolve(args.find(a => !a.startsWith('--')) ?? join(root, '../mobile-app'));
const crypto = join(mobile, 'modules/lomi-remote-crypto');
await readFile(join(crypto, 'PROVENANCE.json')).catch(() => { throw new Error(`not a mobile-app checkout: ${mobile}`); });
// The generic sync refuses edited snow trees on purpose; here the whole tree is replaced
// from the canonical copy (it carries the hfs/X-Wing changes), then hash-verified by the sync step.
if (!check) {
  const snow = join(crypto, 'vendor/core/vendor');
  await rm(snow, { recursive: true, force: true });
  await cp(join(root, 'crates/lomi-remote-crypto/vendor'), snow, { recursive: true });
  if (!(await readdir(snow)).includes('snow')) throw new Error('snow copy failed');
}
execFileSync('node', [join(root, 'scripts/sync-remote-web-packages.mjs'), '--mobile-only', ...(check ? ['--check'] : [])],
  { stdio: 'inherit', env: { ...process.env, LOMI_MOBILE_APP: mobile } });
if (!check) console.log(`Vendored into ${mobile}.\nNext, in ${mobile}: python3 scripts/check-crypto.py --write && python3 scripts/check-crypto.py`);
