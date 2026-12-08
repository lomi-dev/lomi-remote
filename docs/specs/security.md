# Security model

The full model, threat reasoning and the negative-test table are in
`remote-server/plan-1.0/04-bezpieczenstwo.md` (sibling of this repository). This file lists
what the code enforces and where. Decisions: `07-decyzje.md` (D1 device not window, D3 consent
without short term, D4 one tunnel for all workspaces, D5 variant 2, D6 variant 2, D9 no
backwards compatibility).

## Invariants and where they hold

| Invariant | Enforced by |
| --- | --- |
| Content is end-to-end encrypted between device and Host | Noise XXhfs tunnel (X25519 + ML-KEM-768 hybrid) inside opaque relay `DATA` ([tunnel.md](tunnel.md), [pq-crypto.md](pq-crypto.md)); relay forwards bytes only |
| The server knows no names or content | Relay and API carry ids, epochs, fingerprints, sizes; names arrive in the directory stream; the push hook carries no text |
| Host key pinned by the client | TOFU pin in the core; `tunnel.new` refuses without a matching pin; Noise static key check; the Host also signs the handshake hash with its composite identity key |
| Device key pinned by the Host | Prologue binds attested device fingerprint and account; `verify_device` on the `hello` bundle and the device's composite signature over the handshake hash; consent keyed by device key |
| Relay cannot swap identities | Both sides put fingerprints and account in the prologue; mismatch fails the handshake |
| Relay handshake cannot be replayed on the direct path or on another circuit | `path` and `circuitId`, `nonce` in the prologue; direct first-frame nonce served once |
| Revocation in about 5 s, refuse when unsure | Authorization feed, `authority.fresh` every 2 s, relay stops `DATA` after 5 s, Host closes after 8 s, device list reconciled at each uplink connect, 24 h server confirmation ([identity-consent.md](identity-consent.md)) |
| Host checks permissions on every request and stream | `tunnel_authz.rs`: one function, applied to rpc, stream open and control messages; the unshare resets the stream |
| Mutations and terminal input are never replayed | Closed tunnel is never resumed; pending rpc becomes `outcomeUnknown`; `operationId` and receipts remain |
| Secrets stay out of URLs, logs and telemetry | Tokens in frames and bodies only; relay refuses `authorization`, `cookie` headers on `/relay`; relay metrics have closed label sets |
| Execution stays on the Host | API keys in Host secret storage, CLI provider logins untouched; dangerous modes need a typed code on the Host (D5) |
| Dangerous access needs local consent | Control-only capabilities need `control_confirmed_at`; chat modes above the workspace ceiling are refused |
| Direct path adds little surface | Private and Tailscale addresses only, budgets before any costly work, fresh uplink required, per-frame freshness check |

Key material: seeds and keys cross the bridge as raw bytes, never JSON; the core wipes its
copies. The directory is stored sealed (XChaCha20-Poly1305) under a platform key that is
destroyed on logout or revocation. Contents of terminals, files, diffs and chats are never
stored by the core.

## Not covered

Side channels (frame sizes, timing) are out of scope. In `auto` mode the first binding of a
device still trusts the account API (a hostile server could register its own device and read);
`confirm` mode removes that. Read access in `auto` mode is by design (D5); `confirm` is the default. A bug in the shared
core affects every client; the answers are core-level tests and fuzzing.

Same-user limits (audit 2026-12, G1-1, X3-4). A terminal the Host starts for a remote device is
a process of the Host's own user, so it can reach everything that user can: the Host's local IPC
socket (`host.sock`, authenticated by uid only) and the profile database. Through the socket it
can approve devices, change the device mode or sharing, and stop the Host; editing
`device_grants` directly can mark a device as control-confirmed. Terminal control is therefore
account-level trust in that device, and revoking the device does not undo what it did from its
shell. Closing this needs a boundary the Host does not have yet: a sandboxed terminal child
without access to the profile directory, or an operator token for the IPC calls that change
consent (`devices.approve|deny|revoke|mode.set`, `share`, `workspace add`, `daemon.stop`) that
only the desktop UI and the CLI TTY can present (`lomi-platform`, `lomi-remote-protocol`).

Hard links (audit 2026-12, A4). The Host refuses to read a file with more than one hard link
(`files.read`), so a linked file outside the workspace cannot be read through a workspace path.
Git snapshots fail closed the same way: a tracked working-tree file with `nlink != 1` makes
`git.status` fail instead of reporting it. Skipping such a file is only safe for read-only status
and `GitStatusResult` has no field to report it as omitted. Fixing this needs a protocol change
(`omitted_entries` in `GitStatusResult`) and a read-only snapshot mode in `lomi-git`.

## Reviews and tests

- **G3s** (tunnel, relay, Host consent), closed 2026-11-28 per `plan-1.0/08-wdrozenie.md` row
  P3a.15: two independent reviews (trust chain, robustness), 4 high and 10 medium findings, all
  fixed, repeat review confirmed. The findings and fixes are recorded in the plan, not in this
  repository; the commit messages do not name them individually.
- **Chat attachments**: review with 6 findings, fixed in `8e458f4` (per-thread CLI folder,
  2 GiB profile cap, idle reset, upload off the streams worker, sanitized names).
- **P6.8 direct listener**: review fixes in `50cca80` (selector covers the circuit id, nonce
  replay memory, separate budgets, peer tracking cap, Tailscale interface check, race pinning)
  and `ce146e5` (unreadable `direct_enabled` means off).
- **Fuzzing**: targets in `fuzz/fuzz_targets` (`bridge_call`, `noise`, `payloads`, `relay_frame`,
  `stream_table`, `tunnel_frames`). Per the plan, 6 targets for 631 s each without a crash;
  the 1 h per target run (P8.1) is open.
- **Vectors**: `crates/lomi-remote-crypto/test-vectors/tunnel.json`,
  `crates/lomi-remote-core/test-vectors/`, run natively and in WASM
  (`scripts/test-remote-core-targets.sh`).
- Tests of negative cases: `crates/lomi-host-http/tests/tunnel_engine.rs`,
  `tests/direct_listener.rs`, `crates/lomi-host/src/unix/tunnel_consent.rs` (tests),
  `tunnel_authz.rs` (tests).
- **Open**: final security review of the whole (P8.7), release decisions D12, D7.
