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

// Host enrollment/refresh verification. Same names, argument order and JSON shapes as the retired
// @lomi/authority-crypto-wasm. Every function throws Error(message) on any failure.
/** Returns canonical public SignedHostKeyCommitment JSON; does not approve an account. */
export function verifyHostKeyInitiation(initJson: string): string;
/** Returns JSON {challenge, canonicalCbor}; canonicalCbor is lowercase hex; context is trusted server state. */
export function prepareHostEnrollmentChallenge(storedCommitmentJson: string, initialPin: Uint8Array,
  approvedAccount: Uint8Array, contextJson: string): string;
/** Expected challenge, stored commitment, pin and approved account are trusted DB inputs. `now` is unsigned u64 seconds. */
export function verifyHostEnrollmentProof(proofJson: string, expectedChallengeJson: string,
  storedCommitmentJson: string, initialPin: Uint8Array, approvedAccount: Uint8Array, now: bigint): void;
/** Trusted context derives account-bound host claims inside Rust. */
export function verifyHostRefreshProof(proofJson: string, storedCommitmentJson: string,
  initialPin: Uint8Array, approvedAccount: Uint8Array, trustedContextJson: string): void;
/** Returns JSON {identity: SignedBundle, fingerprint: number[32]} containing verified full public keys. */
export function verifyRegisteredHostIdentity(proofJson: string, storedCommitmentJson: string,
  initialPin: Uint8Array, approvedAccount: Uint8Array): string;
