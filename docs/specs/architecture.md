# Architecture

## Parts

| Part | Where | Role |
| --- | --- | --- |
| Host | `crates/lomi-host`, `lomi-host-http`, `lomi-host-store`, `lomiremote` | Owns workspaces, PTYs, files, Git, chats. Terminates device tunnels. Runs as a daemon; `lomiremote` is the CLI/TUI over local IPC. |
| Relay | `auth-app` (`src/remote/relay`), not in this repo | WebSocket `/relay`. Authenticates links, pairs circuits, forwards opaque `DATA`. Sees no content. |
| Account API | `auth-app` (`src/remote/api`) | `POST /remote/session`, `/remote/devices`, Host enrollment, revocation, authorization event log. |
| Device clients | `remote-web`, `mobile-app`, `lomi` desktop (other repos) | One device identity per install. UI over the shared core. |
| Shared core | `crates/lomi-remote-core` | Sans-I/O client: link state machine, session request/response, sealed directory, tunnel, race. |

Data path: device core, relay link, circuit, Host uplink, Noise tunnel. Content
(terminal, chat, files, Git, names) is encrypted end to end between device and
Host; the relay and API see identifiers, epochs and sizes only. The Host also
accepts the same tunnel over a direct TCP connection ([direct-path.md](direct-path.md)).

Host-side uplink: `crates/lomi-host-http/src/uplink.rs` (link, token, freshness),
`uplink/tunnels.rs` (tunnel engine), `uplink/direct.rs` (listener). Host service
for the streams: `crates/lomi-host/src/unix/tunnel_service.rs`; consent:
`tunnel_consent.rs`; authorization: `tunnel_authz.rs`.

Host HTTP that remains (prefix `/remote`, `crates/lomi-remote-protocol/src/http.rs:7`):
enrollment and credential exchange/refresh, `runtime` get and claim,
`heartbeat`, `publication`, revoke and acknowledgement routes, and the chat push
hook (`lomi-host-http/src/data.rs:248`, `POST /remote/hosts/{id}/push/events`).

## The core and its bridge

One boundary for every platform: `bridge::call(handle, op, args, payload)` and
`bridge::free(handle)` (`crates/lomi-remote-core/src/bridge.rs`).
Bindings: wasm-bindgen for web (`packages/remote-core-wasm`), C ABI
`lomi_core_call` for iOS (`src/ffi.rs`), JNI plus the same C symbols for Android.
The full operation list, argument shapes and error names are in
`crates/lomi-remote-core/README.md`; this file does not repeat them.

- Handles: `u32`, 0 for stateless ops; at most 64 live (`bridge.rs:45`).
  Instances: link, directory, tunnel, race.
- Result: first byte `0` ok then data, `1` error then JSON `{"code"}`.
- The core has no clock, socket, timer or RNG. Time (`monoMs`, `wallMs`) and
  seeds come from the platform. Exception: Noise ephemeral keys use the OS RNG
  (`getrandom`).
- Link/tunnel ops return a record list: `tag u8 | len u32 BE | body`; 1 connect,
  2 send, 3 close, 4 event (JSON), 5 stream message, 7 direct-socket write.
- Raw key bytes never go through JSON; the core wipes its copies (`Zeroizing`).
  Handles are process-global: all callers of one process must share a trust domain.

### Record-order rule

Send records carry Noise ciphertexts whose nonces follow the order the core
produced them. The platform must write records to the socket in exactly that
order. If handling an event or stream message calls the core again while a record
list is being executed (for example `tunnel.openStream` on a directory message),
queue the nested records behind the remaining ones; never execute them in the
middle. Violation makes the Host fail to decrypt and close the tunnel
(`closed: decrypt`). The same rule holds for tag 7 (direct sockets).

## Compatibility

There is no version negotiation, no compatibility level and no fallback format.
Each party holds one contract hash (64 lowercase hex):

- sent in relay `AUTH` (`lomi-remote-core/src/frame.rs:236`);
- sent in the `POST /remote/session` body (`session.rs:44`);
- element 2 of the tunnel prologue (`lomi-remote-crypto/src/tunnel.rs:48`).

A mismatch yields `UPDATE_REQUIRED`: HTTP 409 on session, `READY` error on the
relay, `HostGreeting::UpdateRequired {olderSide: host|client}` in the tunnel, or
a prologue mismatch that fails the handshake. Clients then show "update the
Host" or "refresh the app". Between stages of the rebuild nothing stays
backwards compatible (decision D9).

The hash is configuration, not computed in this repository: relay
`REMOTE_RELAY_CONTRACT_HASH`, API `REMOTE_SESSION_CONTRACT_HASH` (must be equal),
Host build-time pin `LOMI_HOST_RELAY_CONTRACT_HASH` (release; debug may override with `LOMI_REMOTE_UPLINK`), web/mobile build-time
`PUBLIC_REMOTE_CONTRACT_HASH` / `EXPO_PUBLIC_REMOTE_CONTRACT_HASH`.
`contracts/compatibility-manifest.json` hashes each generated schema file
(`cargo run -p lomi-remote-protocol --bin generate-contracts -- --check`).
`CROSS-TARGET-PROVENANCE.json` ties web, desktop and mobile copies of the core
and contracts to the same sources (`scripts/check-cross-target-provenance.mjs`).

## Test and tooling

`lomiremote probe` (`crates/lomiremote/src/probe.rs`) is a headless device on
the core. Shared vectors: `crates/lomi-remote-core/test-vectors/`,
`crates/lomi-remote-crypto/test-vectors/tunnel.json`. Fuzz targets in
`fuzz/fuzz_targets`: `bridge_call`, `noise`, `payloads`, `relay_frame`,
`stream_table`, `tunnel_frames`.
