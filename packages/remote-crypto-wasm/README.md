# @lomi/remote-crypto-wasm

Server-side verifier built from `lomi-remote-crypto` (feature `server-wasm`): raw C ABI, no imports,
no randomness. Call `initSync(bytes)` once with `generated/remote_crypto_bg.wasm`.

- `compositeVerify`, `verifySignedBundle`: composite Ed25519 + ML-DSA-65 checks.
- `verifyHostKeyInitiation`, `prepareHostEnrollmentChallenge`, `verifyHostEnrollmentProof`,
  `verifyHostRefreshProof`, `verifyRegisteredHostIdentity`: Host enrollment/refresh verification with the
  JSON shapes of the retired `@lomi/authority-crypto-wasm`. Errors throw `Error(message)`.

Types: `src/index.d.ts`. Spec: `docs/specs/pq-crypto.md` section 7.
Rebuild: `node scripts/build.mjs` (`--check` verifies). Tests: `npm test` / `bun test`.
