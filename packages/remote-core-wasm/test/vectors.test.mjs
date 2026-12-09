// Shared vectors against the built WASM package (same files as crates/lomi-remote-core/tests/shared_vectors.rs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { _guard, initializeRemoteCore, coreCall, coreJson, coreFree, decodeRecords, CoreError } from '../src/index.mjs';

const dir = new URL('../../../crates/lomi-remote-core/test-vectors/', import.meta.url);
const relay = JSON.parse(readFileSync(new URL('relay-frames.json', dir), 'utf8'));
const scenarios = JSON.parse(readFileSync(new URL('core-scenarios.json', dir), 'utf8'));
initializeRemoteCore(readFileSync(fileURLToPath(new URL('../generated/remote_core_bg.wasm', import.meta.url))));

const hex = s => Uint8Array.from(s.match(/../g) ?? [], b => parseInt(b, 16));
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const errorOf = fn => { try { fn(); } catch (e) { assert.ok(e instanceof CoreError); return e.detail; } assert.fail('expected an error'); };
const json = data => JSON.parse(new TextDecoder().decode(data));

test('relay vectors', () => {
  const args = v => ({ fromRelay: v.direction === 'relay' });
  for (const v of relay.valid) {
    const bytes = hex(v.hex), a = args(v);
    assert.deepEqual(coreJson(0, 'frame.decode', a, bytes), v.frame, v.name);
    const canon = coreCall(0, 'frame.canonical', a, bytes);
    if (v.canonical) assert.equal(toHex(canon), v.hex, v.name);
    assert.equal(toHex(coreCall(0, 'frame.canonical', a, canon)), toHex(canon), v.name);
    assert.deepEqual(coreJson(0, 'frame.decode', a, canon), v.frame, v.name);
  }
  const classes = { EMPTY_FRAME: 'framing', FRAME_TOO_LARGE: 'framing', UNKNOWN_TYPE: 'framing', WRONG_DIRECTION: 'framing', BAD_UTF8: 'encoding', BAD_JSON: 'encoding', BAD_SHAPE: 'shape' };
  for (const v of relay.invalid) assert.equal(errorOf(() => coreCall(0, 'frame.decode', args(v), hex(v.hex))).code, classes[v.error], v.name);
});

function payload(spec, lastSeal) {
  if (spec === undefined) return new Uint8Array(0);
  if (spec.startsWith('hex:')) {
    const h = spec.slice(4), tail = h.endsWith('@last');
    const head = hex(tail ? h.slice(0, -5) : h);
    return tail ? Uint8Array.from([...head, ...lastSeal]) : head;
  }
  if (spec.startsWith('utf8:')) return new TextEncoder().encode(spec.slice(5));
  if (spec.startsWith('vector:')) return hex(relay.valid.find(v => v.name === spec.slice(7)).hex);
  throw new Error(`payload ${spec}`);
}
function records(data) {
  return decodeRecords(data).map(r => r.type === 'send'
    ? { t: 'send', frame: coreJson(0, 'frame.decode', { fromRelay: false }, r.bytes) }
    : r.type === 'event' ? { t: 'event', event: r.event } : { t: r.type });
}

for (const sc of scenarios.scenarios) {
  test(`scenario ${sc.name}`, () => {
    const handles = {};
    let lastSeal = new Uint8Array(0);
    try {
      sc.steps.forEach((step, n) => {
        const at = `${sc.name} step ${n} (${step.op})`;
        const run = () => coreCall(step.on ? handles[step.on] : 0, step.op, step.args, payload(step.payload, lastSeal));
        const want = step.expect ?? {};
        if (want.error) return assert.deepEqual(errorOf(run), want.error, at);
        const data = run();
        if (step.as) handles[step.as] = json(data).handle;
        if (step.op === 'directory.seal') lastSeal = data.slice();
        if (want.json) assert.deepEqual(json(data), want.json, at);
        else if (want.records) assert.deepEqual(records(data), want.records, at);
        else if (want.hex) assert.equal(toHex(data), want.hex, at);
      });
    } finally {
      for (const h of Object.values(handles)) { coreFree(h); coreFree(h); }
    }
  });
}

test('key payloads are wiped after the call', () => {
  const payload = Uint8Array.from({ length: 60 }, () => 7);
  const { handle } = coreJson(0, 'directory.new', { accountId: 'a', deviceId: 'd' });
  coreCall(handle, 'directory.seal', undefined, payload);
  assert.ok(payload.every(b => b === 0));
  coreFree(handle);
});

test('pairing vectors (contracts/pairing-vectors.json) give the same bytes as Rust', () => {
  const v = JSON.parse(readFileSync(new URL('../../../contracts/pairing-vectors.json', import.meta.url), 'utf8'));
  for (const p of v.parse) {
    if (p.code === null) assert.equal(errorOf(() => coreCall(0, 'pair.parseCode', { input: p.input })).code, 'invalidCode', p.input);
    else assert.equal(coreJson(0, 'pair.parseCode', { input: p.input }).code, p.code, p.input);
  }
  for (const c of v.cases) {
    assert.deepEqual(coreJson(0, 'pair.parseCode', { input: c.display }), { code: c.code, display: c.display }, c.name);
  }
});

test('pairing args are wiped after the call', () => {
  const args = { input: 'K7Q4-M2XD' };
  const seen = [];
  const original = TextEncoder.prototype.encode;
  TextEncoder.prototype.encode = function (s) { const out = original.call(this, s); seen.push(out); return out; };
  try { coreCall(0, 'pair.parseCode', args); } finally { TextEncoder.prototype.encode = original; }
  assert.ok(seen.length > 0 && seen.every(b => b.every(x => x === 0)));
});

// Keep last: it retires the instance.
test('the viewer holds a code, retries a typo, and refuses a pair.created it cannot accept', () => {
  const { handle } = coreJson(0, 'directory.new', { accountId: '6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7', deviceId: 'd' });
  const nowMs = 1765031300000;
  const fps = { deviceFingerprint: 'ab'.repeat(32), name: 'iPhone', hostId: null, nowMs };
  assert.deepEqual(coreJson(handle, 'directory.pairCodeState', { nowMs }), { open: false });
  const offer = coreJson(handle, 'directory.pairCodeNew', fps);
  assert.match(offer.code, /^[0-9A-HJKMNP-TV-Z]{8}$/);
  assert.match(offer.request.sid, /^[0-9a-f]{32}$/);
  assert.match(offer.request.ya, /^[0-9a-f]{64}$/);
  assert.equal(offer.request.name, 'iPhone');
  assert.equal(offer.request.hostId, null);
  assert.equal(offer.expiresAt, String(nowMs + 600000));
  const held = coreJson(handle, 'directory.pairCodeState', { nowMs });
  assert.deepEqual([held.code, held.exchange], [offer.code, 1]);
  assert.deepEqual(coreJson(handle, 'directory.pairCodeState', { nowMs: nowMs + 600000 }), { open: false });
  const second = coreJson(handle, 'directory.pairCodeNew', fps);
  const event = sid => ({ seq: '1', pairId: '5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60', epoch: '1', you: 2,
    partner: { slot: 1, kind: 'host', name: 'woro-server', deviceId: null, hostId: 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
      deviceFingerprint: null, hostFingerprint: 'cd'.repeat(32), lastSeenAt: null },
    sid, yb: '00'.repeat(32), hostConfirm: '00'.repeat(32) });
  const apply = (data, at = nowMs) => coreJson(handle, 'directory.applyPairCreated', { data, nowMs: at });
  assert.deepEqual(apply(event('11'.repeat(16))), { outcome: 'ignored' });
  const retry = apply(event(second.request.sid));
  assert.equal(retry.outcome, 'retry');
  assert.equal(retry.exchange, 2);
  assert.equal(retry.code, second.code);
  assert.notEqual(retry.retry.sid, second.request.sid);
  assert.match(retry.retry.ya, /^[0-9a-f]{64}$/);
  const retry3 = apply(event(retry.retry.sid));
  assert.equal(retry3.exchange, 3);
  assert.deepEqual(apply(event(retry3.retry.sid)), { outcome: 'failed', reason: 'exhausted',
    message: 'The code did not match. Generate a new code.' });
  assert.deepEqual(coreJson(handle, 'directory.pairCodeCancel'), { cancelled: false }, 'exhausted code is wiped');
  assert.equal(errorOf(() => apply(event(retry3.retry.sid))).code, 'proofMismatch', 'no held code');
  const third = coreJson(handle, 'directory.pairCodeNew', fps);
  assert.equal(errorOf(() => apply({ ...event(third.request.sid), you: 1 })).code, 'proofMismatch');
  assert.deepEqual(coreJson(handle, 'directory.pairCodeCancel'), { cancelled: false }, 'a refused event used the code up');
  coreFree(handle);
});

test('a WebAssembly trap retires the instance', () => {
  assert.throws(() => _guard(() => { throw new WebAssembly.RuntimeError('unreachable'); }), /CORE_BROKEN/);
  assert.throws(() => coreCall(0, 'version'), /CORE_BROKEN/);
  assert.throws(() => initializeRemoteCore(new Uint8Array(0)), /CORE_BROKEN/);
  coreFree(1); // must not throw once broken
});
