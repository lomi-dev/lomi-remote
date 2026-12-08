# Post-quantum hybrid cryptography

Contract for stage PQ (plan: `remote-pairing/09-kryptografia-pq.md`, decisions D11–D17,
2026-12-08). Where the plan and this file differ, this file wins. There is no backward
compatibility: old seeds, bundles, signatures and tunnels are rejected, never migrated.

## 1. Primitives

| Use | Primitive | Crate (pinned `=`) |
|---|---|---|
| Key exchange (tunnel ephemeral KEM) | **X-Wing** (ML-KEM-768 + X25519, SHA3-256 combiner), `draft-connolly-cfrg-xwing-kem` | `x-wing` (or own combiner over `ml-kem` + `x25519-dalek`, exactly per draft) |
| Signatures | **Composite Ed25519 ‖ ML-DSA-65** (§3) | `ed25519-dalek` (strict verify), `ml-dsa` (FIPS 204) |
| Symmetric, hashes, MACs, KDFs | unchanged: ChaCha20-Poly1305, XChaCha20-Poly1305, AES-256-GCM, SHA-256, HMAC-SHA256, HKDF-SHA256 | — |

All crates are pure Rust and build for native, `wasm32-unknown-unknown` (browser, Bun) and the
mobile targets from the same source.

Sizes (bytes):

| Value | Size |
|---|---|
| X-Wing public key / ciphertext / shared secret | 1216 / 1120 / 32 |
| ML-DSA-65 public key / signature | 1952 / 3309 |
| Composite public key `ed25519_pk ‖ mldsa65_pk` | **1984** |
| Composite signature `ed25519_sig ‖ mldsa65_sig` | **3373** |
| Identity seed blob (§2) | 97 |
| Fingerprint (SHA-256 of canonical bundle) | 32 (unchanged) |

The mailbox (HPKE X25519, `mailbox.rs`, `mailbox_key`) is removed (D14).

## 2. Identity seed blob

```
blob = 0x02 | ed25519_seed (32) | mldsa65_seed ξ (32) | channel_seed (32)      -- 97 bytes
```

- `ed25519_seed`: RFC 8032 secret key. `mldsa65_seed`: the FIPS 204 `KeyGen_internal` seed ξ.
  `channel_seed`: the X25519 Noise static private key (tunnel, §5).
- Leading byte `0x02` is the format tag. Any other tag or length is rejected
  (`invalid identity seed blob`); old `0x01` blobs therefore fail and the client must delete
  them and register a fresh identity.
- The blob is secret: held only in `Zeroizing` buffers, wiped on `dispose`/drop. Storage at rest
  is unchanged (Keychain/DPAPI/Secret Service, IndexedDB AES-GCM wrap, mobile secure store).

## 3. Composite signature (D12)

```
M'  = "lomi-remote/composite-sig/ed25519+ml-dsa-65" | 0x00 | M
sig = Ed25519.Sign(sk_ed, M')  (64)  ‖  ML-DSA-65.Sign_deterministic(sk_ml, M', ctx = "")  (3309)
pk  = ed25519_pk (32) ‖ mldsa65_pk (1952)
```

- Verification parses exact lengths (`pk` 1984, `sig` 3373; anything else is rejected before any
  math), then requires **both** `Ed25519.verify_strict` and `ML-DSA-65.Verify` to succeed. There
  is no path that accepts one component alone and no algorithm identifier on the wire (no
  downgrade surface).
- The prefix binds both components to the composite construction; the component keys are never
  used alone. Every signed message `M` keeps its own domain label (e.g. CBOR
  `[PROFILE, "public-bundle", …]`), as today.
- ML-DSA signing is deterministic (FIPS 204 §3.4, `rnd = 0^32`), like Ed25519, so vectors are
  byte-identical across Rust, WASM and mobile.
- Rust API (`lomi_remote_crypto::sig`): `SigningKey::from_seeds(&[u8;32], &[u8;32])`,
  `SigningKey::sign(&[u8]) -> [u8; 3373]`, `SigningKey::public_key() -> PublicKey`,
  `PublicKey::from_bytes(&[u8]) -> Result<PublicKey>`, `PublicKey::verify(&[u8], &[u8]) -> Result<()>`,
  `verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>`, constants `PUBLIC_KEY_LEN`,
  `SIGNATURE_LEN`.

## 4. Public bundle

Canonical CBOR (definite lengths, shortest integers), fingerprint = SHA-256 of it:

```
[ "lomi-remote-live-v1", "public-bundle", version = 2, account_id (16), subject_id (16),
  role (1 host | 2 device), key_version (≥1), identity_key (1984, composite pk),
  channel_key (32, X25519) ]                                   -- array(9), ~2.1 KiB
```

`version` other than 2 is rejected. `SignedBundle.signature` is the composite signature (3373)
over the canonical bytes. JSON wire (`EnrollmentProof` / `SignedIdentityWire`): `canonicalCbor`
lowercase hex (≤ 16384 chars), `signature` lowercase hex of exactly 6746 chars.

Every former Ed25519 signature uses the composite signature over the unchanged message:
device registration (`device_registration_message`), Host key commitment
(`HostKeyCommitmentDescriptor`: `identity_key` 1984 bytes, no `mailbox_key`; `CommitmentSignature`
3373 bytes), enrollment proof, Host refresh proof, Host self-retirement proof.

## 5. Tunnel handshake (D13)

```
Noise_XXhfs_25519+XWing_ChaChaPoly_SHA256
  -> e, e1
  <- e, ee, ekem1, s, es        payload: host_sas_commit (32) ‖ host_auth_sig (3373)
  -> s, se                      payload: device_sas (32) ‖ device_auth_sig (3373) ‖ hello
```

- `e1`/`ekem1` carry an ephemeral X-Wing key and its ciphertext (vendored `snow`, feature `hfs`,
  `KemChoice::XWing` resolved by `lomi-remote-crypto`). Session keys mix X25519 `ee` and the
  X-Wing secret, so confidentiality holds if either X25519 or ML-KEM-768 holds.
- Authentication: the static `s` keys stay X25519 and stay pinned through the bundle
  (`channel_key`), as today. Each side also signs with its composite identity key:

  ```
  auth_sig = Sign(sk, CBOR ["lomi-remote/tunnel-auth", role (1 host | 2 device), h])
  ```

  where `h` is the Noise handshake hash **after the message's tokens and before its payload**
  (vendored snow exposes it to the writer and reader). The Host's `h` covers the prologue, both
  ephemerals, the KEM ciphertext and the Host static; the device's covers everything up to its
  own static. The device verifies `host_auth_sig` with the pinned Host bundle before writing
  message 3; the Host verifies `device_auth_sig` in `verify_device` with the bundle from
  `hello`. Either failure closes the handshake.
- `hello.deviceBundle` carries `SignedBundle::to_bytes()`: canonical CBOR ‖ composite signature
  (≈5.5 KB; `SignedBundle::from_bytes` splits off the fixed-length signature and checks the
  self-signature). The direct path's first frame grows to 1328 B (80 B header + message 1).
- Prologue, SAS commit/reveal, confirmation code, rekeying and the transport frame are unchanged.
- Limits: `MAX_HELLO_PAYLOAD` 16384; `MAX_HANDSHAKE_MESSAGE` = 32 + 3373 + 16384 + Noise
  overhead (≤ 2 × 1216 + 1120 + 4 × 16 + 2 × 32), rounded up to 24576. Protocol
  `MAX_HANDSHAKE_PAYLOAD` 24 KiB, `MAX_DEVICE_BUNDLE` 12 KiB.

## 6. Release signatures (D17)

Release manifests and desktop update artifacts carry a composite signature (§3) made with
release keys that only the owner generates and holds:

```
M = CBOR ["lomi-release", kind ("host-manifest" | "desktop-artifact"), SHA-256(file bytes)]
signature file: <file>.pqsig = 3373 raw bytes
```

Exact encoding of `M` (definite-length CBOR): `0x83`, text `"lomi-release"` (`0x6c` + 12
bytes), text `kind` (`0x6d "host-manifest"` or `0x70 "desktop-artifact"`), bytes `0x58 0x20` +
32-byte digest. Keys: secret = 64 bytes `ed25519_seed ‖ mldsa65_seed` (lowercase hex, 128 chars,
in a GitHub environment secret); public = composite public key, 1984 bytes (hex, 3968 chars,
compiled into the verifier). One key pair per product: `lomiremote` and `lomi-desktop`.

**Host.** Each Host release publishes `lomiremote-release.json` (UTF-8 JSON, signed as exact
bytes) and `lomiremote-release.json.pqsig` (kind `host-manifest`), both also as TUF targets:

```json
{"product":"lomiremote","version":"0.5.0",
 "artifacts":[{"target":"aarch64-apple-darwin","name":"lomiremote-…","sha256":"<64 hex>","size":123}]}
```

`lomi-update-trust` verifies the `.pqsig` over the manifest, then that the manifest's `product`
and `version` equal the update being installed and that the downloaded artifact's name, size and
SHA-256 match its entry; only then does TUF verification proceed. Unknown fields are rejected.

**Desktop.** Each updater artifact (the file the Tauri updater downloads) has `<artifact>.pqsig`
(kind `desktop-artifact`) next to it, fetched from `<artifact URL>.pqsig`. The updater verifies it
in Rust before installing, in addition to minisign.

Both verifiers refuse to install when the signature is missing or invalid. Tests use keys
generated at test time; production public keys are supplied by the owner (D17). Signing and test
key generation use the Rust tool in `release/` (PQ1F), never a second implementation.

## 7. Server verification (D16)

auth-app verifies through WASM built from `lomi-remote-crypto` with feature `server-wasm`
(`packages/remote-crypto-wasm`, `node packages/remote-crypto-wasm/scripts/build.mjs [--check]`,
provenance in `generated/provenance.json`). The module is a raw C ABI (`lomi_alloc`, `lomi_free`,
`lomi_composite_verify`, `lomi_verify_signed_bundle`, `lomi_host_op`) with no imports: wasm-bindgen 0.2.126 is
run only to link away the getrandom glue and the glue JS is discarded. Size about 0.2 MiB.

```ts
initSync(wasmBytes: BufferSource): void            // synchronous; Bun/Node read generated/remote_crypto_bg.wasm
compositeVerify(pk, msg, sig): boolean             // exact lengths, both halves, never throws on bad lengths
verifySignedBundle(canonical, sig): SignedBundleInfo // strict Rust CBOR decode + self-signature; throws
```

`SignedBundleInfo` = `{version, accountId, subjectId, role, keyVersion, channelKey, fingerprint,
identityKey}`; `fingerprint` is SHA-256 of the canonical bytes, computed in Rust. TypeScript keeps
the other canonical message builders (device registration, approvals) and checks them against the
shared vectors in `contracts/pq-vectors.json`.

Host enrollment and refresh (replaces the retired `@lomi/authority-crypto-wasm`; same names,
argument order and JSON shapes, so auth-app only swaps the import and calls `initSync` instead of
`initializeAuthorityCrypto`). All take trusted server state (stored commitment, pin, account, context)
and use the Rust protocol DTOs; nothing is reimplemented in JS. Failures throw `Error(message)`.

```ts
verifyHostKeyInitiation(initJson): string                       // canonical SignedHostKeyCommitment JSON
prepareHostEnrollmentChallenge(commitmentJson, pin32, account16, contextJson): string // {challenge, canonicalCbor(hex)}
verifyHostEnrollmentProof(proofJson, expectedChallengeJson, commitmentJson, pin32, account16, now: bigint): void
verifyHostRefreshProof(proofJson, commitmentJson, pin32, account16, trustedContextJson): void // also self-retirement
verifyRegisteredHostIdentity(proofJson, commitmentJson, pin32, account16): string // {identity: SignedBundle, fingerprint}
```

ABI: `lomi_host_op(op, in_ptr, in_len, out_len_ptr) -> ptr`. The input is exactly the op's
arguments as `u32le length || bytes` (each at most 128 KiB, no trailing bytes); the reply is
`status (0 ok | 1 error) || UTF-8 payload` (JSON, or the error message), length written to
`out_len_ptr`, freed with `lomi_free(ptr, len)`. Ops: 1 initiation, 2 prepare challenge,
3 enrollment proof, 4 refresh proof, 5 registered identity. Malformed input yields an error reply,
never a panic. Signed bundles in these JSON shapes keep Rust field names (`account_id`,
`identity_key`, ...). Fixtures: `packages/remote-crypto-wasm/test/fixtures.json` (`host`), written by
`LOMI_WRITE_FIXTURES=1 cargo test -p lomi-remote-crypto server_wasm`.

Mobile: `node scripts/vendor-mobile-crypto.mjs [mobile-app path]` refreshes
`modules/lomi-remote-{crypto,core}` (including the whole vendored `snow`), then
`python3 scripts/check-crypto.py --write` in mobile-app records the hashes.

## 8. Size limits (DoS)

Every decoder checks exact or maximum lengths before allocation or verification: composite pk
1984, signature 3373, canonical bundle ≤ 8192, hello ≤ 16384, handshake message ≤ 24576. JSON
bodies that carry bundles or signatures are bounded by these plus their fixed fields.
