# Hybrid PQ release keys (owner instructions)

Release manifests and desktop update artifacts carry a composite Ed25519 + ML-DSA-65
signature (`docs/specs/pq-crypto.md` section 6). The existing TUF root and minisign keys stay
unchanged; the PQ signature is an additional check. Two key pairs exist, one per product:

| Product | Signs | Kind | GitHub environment secret |
|---|---|---|---|
| `lomiremote` (Host) | `lomiremote-release.json` | `host-manifest` | `LOMI_RELEASE_PQ_HOST_KEY` |
| `lomi-desktop` | each updater artifact | `desktop-artifact` | `LOMI_RELEASE_PQ_DESKTOP_KEY` |

A secret is 64 bytes as 128 lowercase hex characters (`ed25519_seed || mldsa65_seed`). A public
key is 1984 bytes as 3968 hex characters. A signature file `<file>.pqsig` is 3373 raw bytes.

## 1. Generate the production keys (offline, once per product)

On an offline machine outside any git checkout (the tool refuses to write inside a repository):

```sh
cargo run --locked --manifest-path release/pq-sign/Cargo.toml -- keygen --out-dir ~/lomi-pq-host
cargo run --locked --manifest-path release/pq-sign/Cargo.toml -- keygen --out-dir ~/lomi-pq-desktop
```

Each directory gets `release-key.secret.hex` (mode 0600) and `release-key.public.hex`. Back the
secret files up offline (as for the TUF root key), then delete them from the working machine.

## 2. Store the secrets

Paste the content of each `release-key.secret.hex` into the GitHub environment secret named
above, in the `lomi-release` environment of the repository that runs the release (Host:
`lomi-remote`; desktop: `lomi`). Never commit, log or echo them. The workflow jobs must export
the secret into the job environment:

- Host publish job (runs `release/ci_publish.py assemble`): `LOMI_RELEASE_PQ_HOST_KEY: ${{ secrets.LOMI_RELEASE_PQ_HOST_KEY }}`.
  Without it, `publish_release.py assemble` fails; no Host release can be assembled unsigned.
  The job also needs a Rust toolchain (the tool is built with `cargo run --locked`), or set
  `LOMI_PQ_SIGN` to a prebuilt `lomi-pq-sign` binary.
- Desktop release job: `LOMI_RELEASE_PQ_DESKTOP_KEY`, see section 4.

Both workflows already pass these secrets. The production keys were generated on 2026-12-30; the
public halves are in `crates/lomi-update-trust/src/release_manifest.rs` and `updater.rs`.

## 3. Put the public keys into the verifiers

Each `release-key.public.hex` is compiled into the code that verifies it:

- Host key: constant in `crates/lomi-update-trust` (lomi-remote), set by the PQ1A change.
- Desktop key: constant in the desktop updater, `src-tauri` of the `lomi` repository (PQ1C).

Replace the test/placeholder constant with the 3968-character hex string and rebuild. Test builds
use keys generated at test time, never the production ones.

## 4. Signing commands

```sh
# Host (done by publish_release.py assemble; manual equivalent)
LOMI_RELEASE_PQ_HOST_KEY=$(cat release-key.secret.hex) \
  cargo run --locked --quiet --manifest-path release/pq-sign/Cargo.toml -- \
  sign --kind host-manifest --key-env LOMI_RELEASE_PQ_HOST_KEY lomiremote-release.json

# Desktop updater artifact (called from the lomi release scripts, once per artifact)
LOMI_RELEASE_PQ_DESKTOP_KEY=... \
  cargo run --locked --quiet --manifest-path <lomi-remote>/release/pq-sign/Cargo.toml -- \
  sign --kind desktop-artifact --key-env LOMI_RELEASE_PQ_DESKTOP_KEY <artifact>
# -> writes <artifact>.pqsig next to the artifact; refuses to overwrite an existing one

# Verify anything
lomi-pq-sign verify --kind host-manifest|desktop-artifact --public-key <hex|file> <file>
```

Host releases publish `lomiremote-release.json` and `lomiremote-release.json.pqsig` as release
assets and as TUF targets (signed by the existing TUF targets key). Manifest format:
`{"product":"lomiremote","version":"X.Y.Z","artifacts":[{"target":<rust triple>,"name":<TUF target name>,"sha256":...,"size":...}]}`
with canonical (sorted, compact) JSON; `name` is the TUF target path, for example
`linux/x86_64/lomiremote`.

## 5. Rotation

A key change means shipping new verifiers (new public key in the binaries) while old clients
still trust the old key. There is no multi-key or revocation list yet; plan a transition release
signed by the old key that carries the new public key.
