# Differences from plan-1.0

Where the code at `792a84d` (and, for the relay, `auth-app` `13ff7d3`) differs from
`remote-server/plan-1.0/` (`03-protokol.md`, `04-bezpieczenstwo.md`, `05-etapy.md`,
`07-decyzje.md`, `08-wdrozenie.md`). This set follows the code. Items 1 to 5 matter for release.

## Delivery state

1. **The uplink is debug-only on `main`.** `lomi-host-http/src/uplink.rs:287-300` returns `None`
   in release builds and reads `LOMI_REMOTE_UPLINK` (the contract hash) only with
   `debug_assertions`. Tunnels, the direct listener, `devices`, and `direct` commands depend on
   it, so a release Host has none of them. Plan P2.20 (uplink default in release) is branch
   `feat/p2-uplink-default` (`b931e19`, not merged).
2. **Relay features are not on `auth-app` `main`.** Circuits, `/remote/devices` attestation,
   the metrics route (`13ff7d3`), host push (`feat/p5-host-push`) and legacy route removal
   (`feat/p3e1-server-removal`) live on branches and behind flags
   (`REMOTE_RELAY_LINK_ENABLED`, `..._DEVICE_LINK_ENABLED`, `..._DEVICES_ENABLED`,
   `REMOTE_DEVICES_ENABLED`). The relay still serves `/v2/relay` next to `/relay`.
3. **Plan status row P6 says "not started".** The Host listener, the core race, path memory and
   `lomiremote direct` are on `main` with the review fixes. Client socket adapters (mobile,
   desktop, P6.5-P6.7) and P6.9 (network change measurement) are not in this repository and were
   not verified.
4. **Plan 05 P2.20/P3e** expect `heartbeat` and `publication` HTTP gone. They remain:
   `DataTransport` has `runtime_get`, `runtime_get_cached`, `runtime_claim`, `heartbeat`,
   `publication` (`lomi-host-http/src/data.rs`); the uplink answers them locally while it is up.
5. **Open plan items** touching this spec: P8.1 (1 h fuzz per target), P8.5 (Linux/Windows Host),
   P8.7 (final review), P8.8, P8.9, D7, D12.

## Contract and naming

6. **No contract hash derivation in this repository.** Plan 03 section 1 defines it as the SHA-256
   of the generated schemas. The code only passes a 64-hex string configured in each party
   ([architecture.md](architecture.md)). `contracts/compatibility-manifest.json` hashes files
   individually and states `"status": "draft-e0"`.
7. **Version axes remain.** `RemoteApiMajor` (2), `ApplicationMajor`, `GrantContextVersion` (3)
   still exist in `lomi-remote-protocol/src/lib.rs:52-54,416-418` and in the manifest, although
   plan 03 says they disappear. The old `Handshake::new` prologue is gone.
8. **Dead contract surface.** `http.rs:48-53` still lists `consumer-authorizations` and
   `consumer-windows` routes, with schemas in `contracts/`, `contracts/openapi.json` and
   `packages/remote-contracts/generated/`. No Host code calls them. Crate READMEs (protocol,
   host-http, host-store, crypto) still describe E0, grants and windows.
9. **HTTP prefix.** Plan: `/remote` without a version. Client routes `/remote/session` and
   `/remote/devices` follow it. Host routes keep `/v2/remote` (`http.rs:7`), including the push
   hook `/v2/remote/hosts/{id}/push/events` (plan: rename in P3e.3).
10. **Relay endpoint setting.** The configured relay endpoint keeps the form
    `wss://host/v2/relay` (`ipc.rs:336,397`); the Host derives `/relay` from it
    (`relay.rs:102`). Plan: the address is `wss://relay.lomi.dev/relay`.

## Protocol

11. **Encodings.** Plan sections 5-9 say binary for terminal and chat. Code: `directory` and
    `terminal` are postcard; `chat`, `files.watch`, rpc and upload answers are JSON
    (`tunnel_service.rs` header).
12. **`Control` frame (type 6) and the D5 prompt** are not in plan 03. Added: `ControlPending`
    on stream 0, local approval budget (3 open, 10 per hour, 5 wrong codes then 60 s lockout),
    `RESOURCE_EXHAUSTED` when exhausted.
13. **Confirmation code.** Plan: 6 digits from the handshake hash. Code: SHA-256 over CBOR
    `["lomi-remote/tunnel-confirm", h]`, first 8 bytes mod 10^6.
14. **`Hello`** also carries `deviceBundle` (at most 4096 B), verified by the Host before
    transport. `hello` payload cap is 4096 B in crypto, 8 KiB in the protocol crate.
15. **Reassembly cap.** `MAX_REASSEMBLY` 4 MiB per tunnel is not in the plan limits table.
16. **Directory shape** (plan 03 section 7): code has `host.direct` (not top-level
    `directEndpoints`), a per-workspace `context` including `grantRevision`, tabs with layout, and
    separate `terminals[]` and `chats[]` instead of `sessions[]`; chats limited to 50 per workspace;
    changes replace whole workspaces; the directory is a snapshot on connect, not a resume by `seq`.
17. **Terminal snapshot size.** Plan: up to 8 MiB. Wire: 1 MiB message and 32 768 cells; 8 MiB
    remains as a model constant (`lomi-terminal-state`). Terminal resume works only at the
    model's current `seq`. The view rule is `(2*rows + history)*cols <= 32768`: the Host trims
    history instead of refusing a large view.
18. **Scheduling.** Plan: interactive, control, bulk. Code adds a first tier for `OPEN`, `CREDIT`
    and `RESET`; `media` is class bulk but never openable.
19. **`transfer`** has a 16 KiB inline threshold and an 8 MiB cap per transfer (not in plan);
    uploads use the same kind in the other direction.
20. **Closing reasons** `authorizationExpired`, `deviceRevoked` and the relay's `flow_violation`
    are additions.

## Relay (auth-app)

21. **Buffer rule.** Plan: circuits x 256 KiB + 256 KiB per socket. Code: a per-circuit flow
    limit of 256 + 64 KiB that closes only that circuit (`flow_violation`), and a socket cap fixed
    at `(8*8+1) * 256 KiB`. The interplay with `REMOTE_RELAY_MAX_BUFFERED_BYTES` (default
    131072) was not verified.
22. **Metrics** (P8.4) report circuits, bytes by direction, close reasons, circuit-open and
    first-`DATA` latency, link auth and event-loop lag. The relay cannot measure Noise
    handshake time; plan 08 P8.4 lists "handshake times".
23. **Device link token** is a 5 minute HMAC token from `/remote/session`, re-checked live on
    every `AUTH` and `token.update` (plan: not specified).

## Host and consent

24. **Consent store.** 16 grants (plan: 16), at most 8 devices connected, but admission with an
    unknown device list (server flag off) lets only devices with a valid stored grant in; plan
    does not describe this fallback.
25. **Direct path.** Plan: first frame carries `circuitId`, `nonce`, `hostId`, message 1. Code
    adds a 32-byte `selector` instead of the device fingerprint, nonce replay memory (10 min),
    per-peer rate limit (20 per minute, 1024 peers), separate direct budgets, interface
    filtering and a default of on with fail-closed storage (D6 variant 2; plan notes it still
    needs owner confirmation before G2).
26. **Host in non-Unix builds**: no interface scan, so no listener (`direct.rs` module note).
27. **Terminal lease renewal cadence** (plan: every 2 s) is client-driven and not enforced by the
    Host; the Host enforces the 5 s TTL only.

## Docs state

28. `docs/implementation/host-uplink.md` described channel and pairing wake hints and the debug
    switch as shipped design; trimmed to what the code does. Crate READMEs listed in
    [README.md](README.md) are stale.
