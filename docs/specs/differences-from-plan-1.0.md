# Differences from plan-1.0

Where the code at `792a84d` (and, for the relay, `auth-app` `13ff7d3`) differs from
`remote-server/plan-1.0/` (`03-protokol.md`, `04-bezpieczenstwo.md`, `05-etapy.md`,
`07-decyzje.md`, `08-wdrozenie.md`). This set follows the code. Items 1 to 5 matter for release.

## Delivery state

1. **The uplink runs in release builds (`feat/g2-uplink-default`).** The contract hash is the
   build-time pin `LOMI_HOST_RELAY_CONTRACT_HASH` (required by release builds, set by
   `release/build_release.py` to the manifest sha256); `LOMI_REMOTE_UPLINK` is a debug-only
   override. HTTP publication is removed from the Host.
2. **Relay features are not on `auth-app` `main`.** Circuits, `/remote/devices` attestation,
   the metrics route (`13ff7d3`), host push (`feat/p5-host-push`) and legacy route removal
   (`feat/p3e1-server-removal`) live on branches and behind flags
   (`REMOTE_RELAY_LINK_ENABLED`, `..._DEVICE_LINK_ENABLED`, `..._DEVICES_ENABLED`,
   `REMOTE_DEVICES_ENABLED`).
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
7. **Version axes.** `RemoteApiMajor` and `GrantContextVersion` (unused outside the manifest
   schema) were removed in P3e.3. `ApplicationMajor` stays: it is the wire `v` field. The old
   `Handshake::new` prologue is gone.
8. **Dead contract surface.** `http.rs:48-53` still lists `consumer-authorizations` and
   `consumer-windows` routes, with schemas in `contracts/`, `contracts/openapi.json` and
   `packages/remote-contracts/generated/`. No Host code calls them. Crate READMEs (protocol,
   host-http, host-store, crypto) still describe E0, grants and windows.
9. **HTTP prefix.** `/remote` without a version, for client and Host routes (P3e.3, `http.rs:7`).
   The signed audiences and the self-retirement context keep their old `/v2/remote` strings,
   see [versioned-names.md](versioned-names.md).
10. **Relay endpoint setting.** The configured relay endpoint is `wss://host/relay`
    (`ipc.rs:336`), used as is. A stored `/v2/relay` value from an older profile is read as `/relay`.

## Protocol

11. **Encodings.** Plan sections 5-9 say binary for terminal and chat. Code: `directory` and
    `terminal` are postcard; `chat`, `files.watch`, rpc and upload answers are JSON
    (`tunnel_service.rs` header).
12. **`Control` frame (type 6) and the D5 prompt** are not in plan 03. Added: `ControlPending`
    on stream 0, local approval budget (3 open, 10 per hour, 5 wrong codes then 60 s lockout),
    `RESOURCE_EXHAUSTED` when exhausted.
13. **Confirmation code.** Plan: 6 digits from the handshake hash. Code: commit-then-reveal
    SAS (audit H3-1): SHA-256 over CBOR `["lomi-remote/tunnel-confirm-v2", h, device_sas,
    host_sas]`, first 8 bytes mod 10^6; the Host commits in message 2 and reveals after message
    3 (`tunnel.md`). A transcript-hash-only code could be ground by the last writer.
14. **`Hello`** also carries `deviceBundle` (at most 12 KiB), verified by the Host before
    transport. `hello` payload cap is 16384 B in crypto, 24 KiB handshake payload in the protocol crate (stage PQ).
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

## Known limits (audit 2026-12)

- **UPDATE_REQUIRED on the tunnel path (H3-4).** Plan 03 section 1 wants `UPDATE_REQUIRED`
  before data. The contract hash is part of the Noise prologue, so a device and a Host with
  different contracts cannot even read message 2: the device sees `handshake`. The relay
  checks the hash in AUTH/session (a readable refusal there); the direct path has no such
  check. `HostGreeting::UpdateRequired` is decoded by clients but never sent by the Host.
- **Flow control (H3-5).** Plan 03 section 8 makes `CREDIT` the renderer's acknowledgement.
  Both sides re-grant credit as soon as data is received and hand it to the service, so
  overload shows up as `RESET` (busy) or a closed tunnel, not backpressure. Memory stays
  bounded (1 MiB per stream, 4 MiB reassembly, 64 streams).
- **Direct listener budget (H3-3).** Whoever knows a device fingerprint (it is not secret)
  can build a valid first-frame selector and hold that device's 2 pre-handshake slots for the
  10 s handshake deadline (4 unauthenticated and 20 attempts a minute per peer address). The
  relay path has its own budgets and is not affected. Accepted for the first release; the
  listener is limited to private and Tailscale addresses. A fix needs a secret shared at
  pairing to MAC the first frame.
