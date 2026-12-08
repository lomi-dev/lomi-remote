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
