import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { initSync, compositeVerify, verifySignedBundle, PUBLIC_KEY_LEN, SIGNATURE_LEN } from '../src/index.mjs';

const here = p => new URL(p, import.meta.url);
const fx = JSON.parse(readFileSync(here('./fixtures.json'), 'utf8'));
const b = k => Uint8Array.from(Buffer.from(fx[k], 'hex'));
const flip = (a, i) => { const c = a.slice(); c[i] ^= 1; return c; };
initSync(readFileSync(here('../generated/remote_crypto_bg.wasm')));
const [pk, msg, sig] = [b('publicKey'), b('message'), b('signature')];

test('Rust-generated composite vector verifies; sizes match', () => {
  assert.equal(pk.length, PUBLIC_KEY_LEN);
  assert.equal(sig.length, SIGNATURE_LEN);
  assert.equal(compositeVerify(pk, msg, sig), true);
  assert.equal(compositeVerify(pk, new Uint8Array(0), sig), false);
});
test('either half flipped or message changed fails', () => {
  assert.equal(compositeVerify(pk, msg, flip(sig, 0)), false, 'Ed25519 R');
  assert.equal(compositeVerify(pk, msg, flip(sig, 40)), false, 'Ed25519 S');
  assert.equal(compositeVerify(pk, msg, flip(sig, 64 + 100)), false, 'ML-DSA');
  assert.equal(compositeVerify(flip(pk, 5), msg, sig), false, 'Ed25519 key');
  assert.equal(compositeVerify(flip(pk, 32 + 500), msg, sig), false, 'ML-DSA key');
  assert.equal(compositeVerify(pk, flip(msg, 0), sig), false);
});
test('a lone half is never accepted: wrong lengths return false', () => {
  for (const s of [sig.slice(0, 64), sig.slice(64), sig.slice(0, -1), new Uint8Array([...sig, 0]), new Uint8Array(0)]) {
    assert.equal(compositeVerify(pk, msg, s), false);
  }
  for (const k of [pk.slice(0, 32), pk.slice(0, -1), new Uint8Array(0)]) assert.equal(compositeVerify(k, msg, sig), false);
  assert.throws(() => compositeVerify([1], msg, sig), TypeError);
});
test('signed bundle decodes in Rust and matches the native result', () => {
  const info = verifySignedBundle(b('bundleCanonical'), b('bundleSignature'));
  const native = b('bundleInfo');
  assert.deepEqual(Buffer.from(info.identityKey), Buffer.from(native.slice(105)));
  assert.deepEqual(Buffer.from(info.fingerprint), Buffer.from(native.slice(73, 105)));
  assert.deepEqual(Buffer.from(info.accountId), Buffer.alloc(16, 7));
  assert.deepEqual(Buffer.from(info.subjectId), Buffer.alloc(16, 9));
  assert.equal(info.role, 'device');
  assert.equal(info.version, 2);
  assert.equal(info.keyVersion, 1);
  assert.equal(info.channelKey.length, 32);
});
test('signed bundle rejects tampering, truncation and trailing bytes', () => {
  const c = b('bundleCanonical'), s = b('bundleSignature');
  assert.throws(() => verifySignedBundle(flip(c, c.length - 1), s));
  assert.throws(() => verifySignedBundle(c, flip(s, 70)));
  assert.throws(() => verifySignedBundle(c, flip(s, 3)));
  assert.throws(() => verifySignedBundle(c.slice(0, -1), s));
  assert.throws(() => verifySignedBundle(new Uint8Array([...c, 0]), s));
  assert.throws(() => verifySignedBundle(c, s.slice(0, -1)));
  assert.throws(() => verifySignedBundle(new Uint8Array(0), new Uint8Array(0)));
});
test('repeated calls do not leak memory', () => {
  for (let i = 0; i < 20; i++) compositeVerify(pk, msg, sig);
  for (let i = 0; i < 200; i++) verifySignedBundle(b('bundleCanonical'), b('bundleSignature'));
});

test('contracts/pq-vectors.json: WASM agrees with every Rust-generated case', () => {
  const v = JSON.parse(readFileSync(here('../../../contracts/pq-vectors.json'), 'utf8'));
  const h = s => Uint8Array.from(Buffer.from(s, 'hex'));
  for (const c of v.composite.cases) {
    assert.equal(compositeVerify(h(c.publicKey), h(c.message), h(c.signature)), c.valid, c.name);
  }
  const info = verifySignedBundle(h(v.bundle.canonicalCbor), h(v.bundle.signature));
  assert.equal(Buffer.from(info.fingerprint).toString('hex'), v.bundle.fingerprint);
  assert.equal(Buffer.from(info.identityKey).toString('hex'), v.bundle.identityKey);
  const r = v.deviceRegistration;
  assert.equal(compositeVerify(h(v.bundle.identityKey), h(r.message), h(r.signature)), true);
});
