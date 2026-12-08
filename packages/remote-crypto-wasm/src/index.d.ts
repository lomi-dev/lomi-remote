export const PUBLIC_KEY_LEN: 1984;
export const SIGNATURE_LEN: 3373;
export interface SignedBundleInfo {
  version: number;
  accountId: Uint8Array; // 16 bytes
  subjectId: Uint8Array; // 16 bytes
  role: 'host' | 'device';
  keyVersion: number;
  channelKey: Uint8Array; // 32 bytes, X25519
  fingerprint: Uint8Array; // 32 bytes, SHA-256 of the canonical bundle
  identityKey: Uint8Array; // 1984 bytes, Ed25519 || ML-DSA-65
}
/** Instantiate synchronously from the .wasm bytes. Idempotent; must be called before any other function. */
export function initSync(wasm: BufferSource): void;
/** Composite Ed25519 || ML-DSA-65 verification; both halves must verify. Never throws on bad input (wrong lengths included). */
export function compositeVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
/** Strictly decode a canonical public bundle and verify its composite self-signature. Throws if either fails. */
export function verifySignedBundle(canonical: Uint8Array, signature: Uint8Array): SignedBundleInfo;
