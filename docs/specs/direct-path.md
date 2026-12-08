# Direct path (P6)

The same tunnel over plain TCP on a private or Tailscale address. Noise provides
confidentiality and authentication; there is no TLS. Host listener:
`crates/lomi-host-http/src/uplink/direct.rs`. Client: `crates/lomi-remote-core/src/direct.rs`,
`race.rs`. The client socket is opened by native code (mobile module, desktop adapter), never a
WebView or browser; those adapters are not in this repository and are not covered here.

## Host listener (decision D6, variant 2)

- **Default on**, stored as `direct_enabled` in the Host store; an unreadable or malformed value
  means off (`device_grants.rs:274`). `lomiremote direct status|enable|disable` (IPC
  `direct.status`, `direct.set`); disabling closes live connections at once. Needs the uplink
  and the tunnel engine; with no uplink there is no listener (no work without internet).
- **Addresses.** One listener per up interface address that is RFC 1918, IPv4 link-local, ULA
  `fc00::/7`, or Tailscale (`100.64.0.0/10` only on a Tailscale interface, `fd7a:115c:a1e0::/48`).
  Never a wildcard or a public address; a peer that is not on such an address is dropped. Docker,
  veth, bridge and hypervisor interfaces are skipped. Port 47615 or the first free one;
  interfaces are rescanned about every 5 s. Not built off Unix (no interface scan; listener off).
- **Advertising.** `DirectoryHost.direct = {listener, port, addresses (at most 4)}` inside the
  directory stream only; the server never sees an address. `listener` is
  `SHA-256("lomi-remote/direct-listener" | hostId | hostFingerprint)[..16]`, so a listing cached
  for another key is dropped. The core accepts only addresses that pass `direct::allowed` and
  re-checks when dialling; the directory lists them ordered LAN, then Tailscale.
- **First frame** (device, at most 1328 B: 80 B header + Noise message 1 with the X-Wing ephemeral, within 5 s): `circuitId | nonce | hostId | selector |
  Noise message 1`, length-prefixed (`u32 BE | bytes`; later frames at most one Noise message,
  65 518 B, refused at the length header). `selector = SHA-256(domain | circuit | nonce |
  hostId | deviceFingerprint)`: a bystander on the LAN reads no device identity; the Host tries
  it against its device list. A first-frame nonce is served once (10 min, 4096 remembered).
- **Prologue** has `path = 2`; a relay handshake does not verify here and the reverse.
- **Freshness and device list.** Served only while the relay confirmed the account's authority
  in the last 8 s; when that lapses the engine closes every tunnel, direct included, and each
  connection also checks freshness per frame. Only devices on the agreed device list with a
  valid authorization are admitted: with no relay to attest, a revoked, unknown or expired
  device never reaches the engine. An authorization deadline passing closes the tunnel.
- **Budgets** are the engine's own for direct (not shared with the relay): 8 handshakes not
  yet live, 2 per device, 4 live tunnels per device. Listener: 16 connections, 4 unauthenticated
  per peer address (IPv6 per /64), 20 attempts per peer per minute, at most 1024 peers tracked
  (when full, unknown peers are refused), first frame 5 s, handshake 10 s, approval 120 s. A
  live connection is watched by TCP keepalive (10 s plus 5 s probes), not an idle timer.
  Known limit (audit H3-3): a LAN peer that knows a device fingerprint can hold that device's
  2 pre-handshake slots for 10 s repeatedly; the relay path is unaffected
  ([differences-from-plan-1.0.md](differences-from-plan-1.0.md)).
  Consent, approval codes, stale epochs and streams are the relay path's, unchanged.

## Race and path memory (core)

`race.new` builds one relay tunnel plus one direct tunnel per listed endpoint (at most 3).

- **First greeting wins.** The first member whose Host greeting arrives (`Welcome` or
  `ApprovalPending`) wins; the others close. A member that fails, times out (3 s TCP connect,
  `CONNECT_MS`) or shows another key loses without the platform seeing a closed tunnel; only if
  every member fails does the last `closed` reach it.
- **Memory.** The directory keeps the path that last completed a tunnel per `(Host, network)`
  (`directory.pathMemory`, `rememberPath`; at most 64 entries, sealed with the directory;
  `network` is a platform label of 1..64 chars, for example a hash of the Wi-Fi gateway).
  After `direct`, both start at once but the relay waits 300 ms (`RELAY_STAGGER_MS`), so a
  working LAN never touches the relay. Otherwise everything starts at once, so a failed or
  forged-reset direct attempt never pins the client to the relay. If every started member
  dies, those still waiting start immediately: a blocked port or a vanished LAN is invisible.
- **Fallback keeps no stream state.** When the winner closes, the core reports `pathLost` with
  the stream cursors; the platform starts a new race with `hello.resume` and reopens streams.
  A direct tunnel ignores relay link loss; `StaleEpoch` closes it.
- Direct-socket records are tag 7 and obey the record-order rule ([architecture.md](architecture.md)).

## Reviewed

Security review of the listener (P6.8) found replayed first frames, shared budgets, unbounded
attempt tracking, interface selection and a race pinning issue; fixed in `50cca80` and
`ce146e5`. Tests: `crates/lomi-host-http/tests/direct_listener.rs`.
