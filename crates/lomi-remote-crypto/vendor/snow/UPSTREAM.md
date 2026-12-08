Snow 0.10.0 crates.io archive SHA-256: 599b506ccc4aff8cf7844bc42cf783009a434c1e26c964432560fb6d6ad02d82
Upstream https://github.com/mcginty/snow ; MIT OR Apache-2.0 (licenses retained).
Local changes: owned key Drop erasure; scoped DH/HMAC/HKDF/rekey buffers; non-Copy symmetric checkpoints; all-zero DH rejection; SHA-2 0.11 zeroize backend.
Only the selected XX/25519/ChaChaPoly/SHA256 profile is exercised by this project; qualification remains false.

The standalone workspace marker was removed for the enclosing native workspace.
The package test profile was removed because profiles belong to the native workspace root.
Rust 1.98 lint compatibility removes the retired match_on_vec_items allow and uses the configured integer suffix style for all-zero DH rejection.
Integrated Cargo.toml SHA-256: 3d366decd8240eb15435940b08efb8089c75840d24abb85d1c6dd264aa9fc59e

## Changed files (audit 2026-12 H3-6)

Everything not listed here equals `UPSTREAM-SHA256.json`. The full diff against the crates.io
archive is `../snow-vs-upstream.patch`; the current hashes are in `../snow-local-sha256.json`. Verify with
`python3 tools/check_snow_vendor.py` (run from the repository root; `--update` after a reviewed change).

Security changes:
- `src/handshakestate.rs`, `src/symmetricstate.rs`, `src/types.rs`, `src/resolvers/default.rs`: key Drop erasure, scoped DH/HMAC/HKDF/rekey buffers, non-Copy checkpoints, all-zero DH rejection, SHA-2 0.11 zeroize backend.
- `src/builder.rs`: PSK buffers are `Zeroizing`.
- `Cargo.toml`: sha2 0.11 pinned, `zeroize` dependency, `sha2/std` and the test profile removed.

Post-quantum hybrid tunnel (stage PQ0, spec `docs/specs/pq-crypto.md` section 5; no pqcrypto dependency):
- `src/params/mod.rs`: `KemChoice::XWing`, parsed from `XWing` (so `Noise_XXhfs_25519+XWing_ChaChaPoly_SHA256` parses with feature `hfs`). The implementation comes from the caller's `CryptoResolver::resolve_kem`; the default resolver returns `None` for it.
- `src/resolvers/default.rs`: `_ => None` arm in `resolve_kem` for the new variant.
- `src/handshakestate.rs`: handshake hash "after this message's tokens, before its payload" is recorded on write and read. Reader: `HandshakeState::payload_hash(&self) -> &[u8]` after a successful `read_message`. Writer: `HandshakeState::write_message_with(payload_fn: impl FnOnce(&[u8]) -> Result<P, Error>, message: &mut [u8]) -> Result<usize, Error>` (`P: AsRef<[u8]>`) calls `payload_fn(h)` after the tokens and encrypts the returned payload; `write_message` is a wrapper. `MAXKEMPUBLEN`/`MAXKEMCTLEN` (4096) already cover 1216/1120.
- `Cargo.toml`: `[[test]] xxhfs` entry (`autotests = false`).
- `tests/xxhfs.rs`: XXhfs with a toy KEM (equal handshake hashes, equal payload hash on writer and reader for all three messages, tampered KEM ciphertext fails).
Required features for the crypto crate: `default-resolver use-curve25519 use-chacha20poly1305 use-sha2 use-getrandom hfs` (+ `std` on native).

Formatting and lint only (rustfmt of the integrated workspace, Rust 1.98 lints; no behaviour change):
- `benches/benches.rs`, `build.rs`, `tests/general.rs`, `tests/vectors.rs` (import order, wrapping),
  `src/cipherstate.rs`, `src/transportstate.rs`, `src/utils.rs` (one-line `if`/`else`),
  `src/params/mod.rs` (retired `match_on_vec_items` allow), `src/resolvers/ring.rs` (import order).

Removed: `Cargo.lock` (the enclosing workspace owns the lockfile).

The KEM shared-secret stack buffers in `handshakestate.rs` are `Zeroizing`, so the X-Wing secret
is wiped after `mix_key` (PQ0 security review L1).
