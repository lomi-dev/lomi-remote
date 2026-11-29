# Versioned names that stay

P3e.3 removed version suffixes from routes, types, constants, files and Tauri
commands. These strings keep a version on purpose.

| Item | Where | Reason |
|---|---|---|
| `lomi-host-self-retirement-context-v1\0POST /v2/remote/hosts/{hostId}/retire\0` | `lomi-remote-crypto/src/host_refresh.rs` | Signed bytes. auth-app `host-self-retirement.ts` verifies this exact context. The HTTP call itself uses `/remote/hosts/{id}/retire`. |
| `lomi-host-self-retirement-v1:` | `host_refresh.rs` | Audience domain separator (hashed). |
| `{origin}/v2/remote/host-authorizations/{exchange,refresh}` | `lomi-host-auth/src/lib.rs` (`exchange_audience`, `refresh_audience`), `host_refresh.rs` tests | Signed audience strings. auth-app config still issues them with `/v2/`. The HTTP routes are `/remote/host-authorizations/*`. |
| Domain separators `*-v1` (`lomi-remote-host-refresh-proof-v1` etc.) | `lomi-remote-crypto` | Hashed or signed input. |
| `lomi-activation-v1/v2`, `lomi-shell-profile-v1/v2`, `before-vN.sqlite`, `lomi-update-trust-state-v1`, settings v1/v2 | Host, platform, update-trust, chat | Stored formats and migrations. |
| `lomi-rust-grid-v1-experimental`, `lomi-remote-live-v1`, `live-atomic-renew-v1` | protocol, crypto | Wire profile values. |
| `lomiremote-login-v1`, keyring service names, `TASK_COMPATIBILITY_V2` | platform | OS-level names. |
| `/v1/me`, `/v1/mobile-auth/*`, `/v1/account/*`, `/v1/desktop/*`, `/v1/remote-login/*`, `/v1/remote-logout` | Host probe, clients | Public identity APIs, not renamed on the server. |
| `https://api.anthropic.com/v1/...`, `https://api.openai.com/v1/` | `lomi-chat` | Third-party APIs. |
| `relay-frames.v1.json` in auth-app | `scripts/check-relay-vectors.sh`, `tests/vectors.rs` | External file; the local copy is `relay-frames.json`. |
| `.../v2/relay` accepted when reading a stored relay endpoint | `lomi-remote-protocol/src/ipc.rs` (`LocalRelayEndpoint`) | Stored format: profiles written before the rename keep `/v2/relay` and must still load. It is read as `/relay`. |
| `productTarget: "v1"` | `compatibility-manifest.json` | Product name, not an API version. |
