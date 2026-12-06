# Lomi Remote specification

State: code at `792a84d` (origin/main of this repository), 2026-11-29. The
relay and the account API live in `auth-app`, not here; those parts are read
from branch `feat/p8-relay-metrics-load` (`13ff7d3`) and marked as such.
Where this set and `plan-1.0` (sibling `remote-server/plan-1.0/`) disagree,
this set follows the code; see [differences-from-plan-1.0.md](differences-from-plan-1.0.md).

The October 2026 specification (channels, pairings, grants, consumer windows,
LMF2, the old ticket relay endpoint, per-channel relay connections) is removed. It is in git
history at `792a84d:docs/specs/remote-server/`.

| File | Covers |
| --- | --- |
| [architecture.md](architecture.md) | Parts, shared core, bridge ops, record order, contract hash |
| [identity-consent.md](identity-consent.md) | Device identity, Host key pin, D5 consent, revocation |
| [relay.md](relay.md) | `/relay` link, circuits, flow control, limits, metrics |
| [tunnel.md](tunnel.md) | Noise XX tunnel, frames, windows, priority classes |
| [streams.md](streams.md) | directory, terminal, chat, files/git, transfer |
| [direct-path.md](direct-path.md) | Direct TCP listener, race, path memory |
| [limits.md](limits.md) | Every numeric limit with its source |
| [security.md](security.md) | Security model summary and reviews |
| [pairing.md](pairing.md) | Device pairing 0.9: one pair per account, codes, access presets, API, events, IPC |
| [differences-from-plan-1.0.md](differences-from-plan-1.0.md) | Code versus plan |

## Inventory of `docs/`

| File | Status | Note |
| --- | --- | --- |
| `docs/specs/remote-server/*` (16 files: 00-10, AUDYT, README, STAN-WDROZENIA, SOURCE.json, prompt) | obsolete, deleted | Polish October snapshot; describes channels, pairings, grants, windows, per-channel relay |
| `docs/specs/README.md` | current | rewritten as this index |
| `docs/implementation/grant-context-v3.md` | obsolete, deleted | grant/context 3 format, removed with grants |
| `docs/implementation/host-key-enrollment.md` | current | account-independent Host key commitment; code in `lomi-remote-crypto/src/host_key_enrollment.rs` |
| `docs/implementation/host-uplink.md` | outdated, trimmed | pending-poll, wake-hint and peer-activity sections removed (no code left); rest verified |
| `docs/operations/recovery.md` | outdated, one paragraph fixed | "consumer window" revoke replaced by device revoke |
| `docs/operations/local-dev-tls.md` | current | `--relay-endpoint .../relay` is the configuration form |

Crate READMEs are not part of this set. Known stale ones:
`crates/lomi-remote-protocol/README.md` ("E0", grant/context 3),
`crates/lomi-host-http/README.md` (lists nine data methods; four remain),
`crates/lomi-host-store/README.md` and `crates/lomi-remote-crypto/README.md`
(grant and window material). `crates/lomi-remote-core/README.md` is current and
is the reference for the bridge operations.
