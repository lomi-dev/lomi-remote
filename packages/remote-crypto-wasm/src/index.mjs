// Raw C-ABI loader for the server verifier; the module has no imports. See docs/specs/pq-crypto.md section 7.
export const PUBLIC_KEY_LEN = 1984;
export const SIGNATURE_LEN = 3373;
const INFO_LEN = 4 + 16 + 16 + 1 + 4 + 32 + 32 + PUBLIC_KEY_LEN;
let x;
export function initSync(wasm) {
  if (x) return;
  x = new WebAssembly.Instance(new WebAssembly.Module(wasm), {}).exports;
}
function put(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Uint8Array expected');
  const p = x.lomi_alloc(bytes.length);
  new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  return p;
}
function withBuffers(inputs, fn) {
  if (!x) throw new Error('remote-crypto-wasm: call initSync first');
  const ptrs = [];
  try {
    for (const b of inputs) ptrs.push(put(b));
    return fn(ptrs);
  } finally {
    ptrs.forEach((p, i) => x.lomi_free(p, inputs[i].length));
  }
}
export function compositeVerify(publicKey, message, signature) {
  return withBuffers([publicKey, message, signature], ([a, b, c]) =>
    x.lomi_composite_verify(a, publicKey.length, b, message.length, c, signature.length) === 1);
}
export function verifySignedBundle(canonical, signature) {
  return withBuffers([canonical, signature], ([a, b]) => {
    const out = x.lomi_alloc(INFO_LEN);
    try {
      if (x.lomi_verify_signed_bundle(a, canonical.length, b, signature.length, out) !== 1) throw new Error('invalid signed bundle');
      const r = new Uint8Array(x.memory.buffer, out, INFO_LEN).slice();
      const v = new DataView(r.buffer);
      return {
        version: v.getUint32(0, true), accountId: r.slice(4, 20), subjectId: r.slice(20, 36),
        role: r[36] === 1 ? 'host' : 'device', keyVersion: v.getUint32(37, true),
        channelKey: r.slice(41, 73), fingerprint: r.slice(73, 105), identityKey: r.slice(105),
      };
    } finally { x.lomi_free(out, INFO_LEN); }
  });
}

// ---- Host enrollment/refresh verification. Same names, argument order and JSON shapes as the retired
// @lomi/authority-crypto-wasm; every call is one `lomi_host_op` with length-prefixed arguments.
const MAX_JSON = 128 * 1024;
const U64_MAX = (1n << 64n) - 1n;
const OP = { init: 1, prepare: 2, enrollment: 3, refresh: 4, identity: 5 };
const encoder = new TextEncoder();
const json = value => {
  // isWellFormed: a lone surrogate must be rejected, never repaired to U+FFFD.
  if (typeof value !== 'string' || !value.isWellFormed()) throw new Error('invalid JSON input');
  return encoder.encode(value);
};
const fixed = (value, length) => {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new Error('wrong byte array length');
  return value;
};
const u64 = value => {
  if (typeof value !== 'bigint' || value < 0n || value > U64_MAX) throw new Error('invalid time');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, true);
  return out;
};
function hostCall(op, args) {
  if (!x) throw new Error('remote-crypto-wasm: call initSync first');
  let size = 0;
  for (const a of args) {
    if (a.length > MAX_JSON) throw new Error('JSON size limit');
    size += 4 + a.length;
  }
  const input = new Uint8Array(size);
  const view = new DataView(input.buffer);
  let at = 0;
  for (const a of args) { view.setUint32(at, a.length, true); input.set(a, at + 4); at += 4 + a.length; }
  return withBuffers([input, new Uint8Array(4)], ([inPtr, lenPtr]) => {
    const ptr = x.lomi_host_op(op, inPtr, input.length, lenPtr);
    const len = new DataView(x.memory.buffer).getUint32(lenPtr, true);
    try {
      const reply = new Uint8Array(x.memory.buffer, ptr, len).slice();
      const text = new TextDecoder().decode(reply.subarray(1));
      if (reply[0] !== 0) throw new Error(text);
      return text;
    } finally { x.lomi_free(ptr, len); }
  });
}

/** Public commitment consistency and proof of possession only; grants no account or session class. */
export function verifyHostKeyInitiation(initJson) {
  return hostCall(OP.init, [json(initJson)]);
}
/** Trusted server state only; derives host ID/fingerprint and canonical bytes. */
export function prepareHostEnrollmentChallenge(storedCommitmentJson, initialPin, approvedAccount, contextJson) {
  return hostCall(OP.prepare, [json(storedCommitmentJson), fixed(initialPin, 32), fixed(approvedAccount, 16), json(contextJson)]);
}
/** All expected values must come from independently retained authority state. */
export function verifyHostEnrollmentProof(proofJson, expectedChallengeJson, storedCommitmentJson, initialPin, approvedAccount, now) {
  hostCall(OP.enrollment, [json(proofJson), json(expectedChallengeJson), json(storedCommitmentJson),
    fixed(initialPin, 32), fixed(approvedAccount, 16), u64(now)]);
}
/** Context, commitment, pin and account must come from independent server state. */
export function verifyHostRefreshProof(proofJson, storedCommitmentJson, initialPin, approvedAccount, trustedContextJson) {
  hostCall(OP.refresh, [json(proofJson), json(storedCommitmentJson), fixed(initialPin, 32),
    fixed(approvedAccount, 16), json(trustedContextJson)]);
}
/** Returns JSON {identity: SignedBundle, fingerprint: number[32]} after native verification. */
export function verifyRegisteredHostIdentity(proofJson, storedCommitmentJson, initialPin, approvedAccount) {
  return hostCall(OP.identity, [json(proofJson), json(storedCommitmentJson), fixed(initialPin, 32), fixed(approvedAccount, 16)]);
}
