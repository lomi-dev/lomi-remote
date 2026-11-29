# Host uplink (plan 1.0, P2.1 / P2.14 / P2.15)

One WebSocket from the Host to the relay (`wss://<relay>/relay`) that replaces
the periodic HTTP traffic of an idle Host: the heartbeat and the two pending
polls. It also carries `publication.put` and `token.update`. Code:
`crates/lomi-host-http/src/uplink.rs`. Frames come from `lomi-remote-core`
(`frame`); there is no second codec.

## Switch

Off unless `LOMI_REMOTE_UPLINK=<64 lowercase hex>` (the relay's
`REMOTE_RELAY_CONTRACT_HASH`) is set in the environment of a **debug build**:
release builds do not read the variable at all, until a configuration field
exists. Off means the
module is never initialised: every hook returns "use HTTP" and the Host behaves
exactly as before. The relay URL is not configured separately: it is the
configured `--relay-endpoint` with `/v2/relay` replaced by `/relay`. A persistent
configuration field and a build-time contract hash are open (see Risks).

## Design: the uplink is subordinate to the actor

The Host's runtime/publication state machine (fence, gate, publication
barrier, peer cutoff) is unchanged. It still calls the same four
`DataTransport` methods with its own token and runtime binding:

| Call | Uplink off, down, stale or not matching the binding | Uplink admitted for this runtime |
| --- | --- | --- |
| `heartbeat` | HTTP | answered locally: same runtime, `lease_ms` = relay-confirmed lease left (at least 5 s, else HTTP), `freshness_ms` 5000 |
| `runtime_get` | HTTP, always | HTTP, except `runtime_get_cached`, used only by the read right after a worker-unit rotation (see below) |
| `publication` | HTTP | chunked `publication.put` CALLs, same single-attempt rule |
| `pairing_pending`, `channel_pending` | HTTP | "nothing pending" without a request, unless a wake hint is set |

Consequences:

- The actor, not the uplink thread, decides everything that is security
  relevant. A synthesized heartbeat is the same `HeartbeatResult` the HTTP route
  returns, so lease, freshness and the peer cutoff are computed by the existing
  code from the existing observation.
- The actor owns the token. Every heartbeat call carries the current access
  token and runtime binding; that call is the only thing that keeps the link
  alive (`OFFER_TTL`, 10 s). A paused, gated, logged-out or blocked actor stops
  calling and the link closes by itself; the Host is then offline exactly as
  when the HTTP heartbeat stops.
- The first runtime GET and claim stay HTTP (once per start or re-claim). The
  AUTH claim is the idempotent form of that claim: same `runtimeId`,
  `expectedGeneration = runtimeGeneration - 1`. READY must echo exactly the
  binding the actor holds (host, runtime id, generation, epoch), else the link
  is not used. `STALE_EPOCH` or `HOST_BUSY` on AUTH leave the link down and the
  heartbeat on HTTP, where the actor's existing recovery (re-read, re-claim)
  runs; a changed binding reconnects at once.

### Freshness

`authority.fresh` arrives every 2 s while the relay's authorization feed is
confirmed. A heartbeat is answered from the link only if the last one is at most
3 s old, and then grants 5 s (the HTTP value). So the grant ends at most 8 s
after the event was *received*; the relay sends the event when the feed was
confirmed within its last 5 s, so measured from the relay's own confirmation the
bound is up to 13 s, not 8 s (the plan's 8 s is the Host-side silence rule for
tunnels, which P3 applies). A link that hears nothing for 15 s is closed and
reconnected (half-open). When the feed lapses or the link drops, the next
heartbeat is a normal HTTP heartbeat with the server's own freshness.

On system sleep (`Instant` does not count it) the actor's existing suspend
detection calls `uplink::link_reset`: the link is dropped at once, so the first
heartbeat after wake is HTTP, and the thread reconnects.

### Lease

A synthesized heartbeat never invents a lease. The Host keeps `lease_until` from
what the relay confirmed: READY `leaseMs` (remaining lease at connect), then the
host-link `authority.fresh` field `leaseRemainingMs` (below), and a real HTTP
heartbeat (its `lease_ms`). Heartbeats and runtime reads are synthesized only
while at least 5 s of confirmed lease is left (the DTO needs
`freshness_ms <= lease_ms`); otherwise they go to HTTP.

Server contract needed (not yet emitted by the relay; until it is, a Host falls
back to one HTTP heartbeat about every 25 s): the host-link `authority.fresh`
EVENT data gains `leaseRemainingMs` (decimal string): milliseconds left on
`host_runtime.leaseExpiresAt` as of the relay's last *successful* batched
presence write, computed at emission, and `"0"` (or absent) when no write
succeeded within the last write interval plus retry (`presenceWriteMs + 3 s`).

### Runtime reads

The actor re-reads the runtime whenever a worker unit rotates (every ~15 s, even
idle). Only that read may come from the link: at the rotation point the actor
calls `uplink::allow_cached_runtime_read` (a one-shot grant valid 2 s), and only
`configured_cloud_get_send` uses `runtime_get_cached`. Every other runtime read
(logout epoch, started-Git control plane, claim reconciliation, after an unknown
publication) is HTTP; a fresh-read demand or an unknown outcome revokes the grant.
Even when granted it is answered locally only while the link is admitted for the
binding the actor last used, fresh, with a publication sequence this link still
knows. The sequence comes from READY, advances with our own acknowledged
publications, and is cleared by any non-Ok link publication (including a caller
giving up after the final chunk) and by every HTTP publication while a link
exists; any real HTTP runtime read restores it.

### Peer activity keeps heartbeats on HTTP (until P3)

Pairing and channel routes (pending, get, decision, admission, ticket) still
require the server's 5 s freshness, and the relay's batched availability write
leaves gaps in it (it only covers 5 s of every `REMOTE_RELAY_PRESENCE_WRITE_MS`).
So, from a wake hint or any peer-scope HTTP call until 30 s after the last one,
heartbeats and runtime reads go to HTTP again, and a hinted pending read waits
(its hint is kept) until an HTTP heartbeat has succeeded in the last 3 s. Cold
latency therefore grows by up to one heartbeat period (measured: first channel
admission 2.07 s against 1.33 s on HTTP; later ones 1.4 s). Every connect sets both wake hints, so the first pending read after each
(re)connect opens a 30 s window of HTTP heartbeats; after that an idle Host is
out of the mode, an active one behaves as before. Removing it is part
of P3 (channels over the link).

### Pending reads (wake hints)

`channel.pending` / `pairing.pending` set a flag. The next pending read hits
HTTP once (and again until the server answers an empty list, so a proposal that
was fetched but not yet handled is never forgotten); with no flag the read
returns an empty list locally. Both flags are set on every connect. The actor's
own cadence (500 ms) is unchanged, so discovery latency is the same as today;
only the requests are gone.

### Publication

`PublicationParams` is split into chunks of at most ~60 KB of JSON (relay rule:
a workspace may continue as the first entry of the next chunk), sent one CALL
at a time. Outcomes map to what the HTTP route gives the actor: `STALE_EPOCH`
-> `StaleEpoch`, `AUTH_FAILED` -> `AuthRequired`, `INVALID_ARGUMENT` ->
`InvalidArgument`; an uncertain final write (`UNAVAILABLE`/`TIMEOUT` on the last
chunk, wrong sequence in the reply, link lost after the last chunk was sent,
caller gave up after sending it) -> `OutcomeUnknown`, which the actor reconciles
with a fresh GET exactly as for HTTP. Nothing is replayed. While a
`token.update` is pending the publication goes to HTTP (the relay would still
check the old token hash).

### Token rotation (P2.15)

Rotation stays in the actor (HTTP, durable). Right after `accept_rotation`
succeeds, the actor calls `uplink::offer_token`; the uplink sends `token.update`
on the live link (the relay re-times the link and replaces its stored hash; the
old hash is tolerated for 20 s). The link is not closed. If the update is
refused, the link closes and reconnects with the new token. The next heartbeat
carries the token too, so a missed hand-off self-heals within a second.

### Threading and waits

One thread `lomi-uplink` (blocking `tungstenite` over the Host's rustls
client, including `LOMI_REMOTE_DEV_EXTRA_CA` in debug builds). The socket is
`RelayConnection` from `relay.rs` (`RelayTransport::connect_link`), so the
existing budget, resolver and TLS code is reused. Waits are `poll(2)` on the
socket plus a wake pipe (publication job, token hand-off); no `sleep` or
`recv_timeout` stretching. Reconnect: 0.5 s doubling to 30 s, 50-100 % jitter,
reset after a link that lived 10 s. Other HTTP paths keep their single-attempt
rule; only this thread retries.

## Device tunnels (P3a.7)

`uplink/tunnels.rs` is the sans-I/O Host engine for device circuits (one Noise tunnel per
circuit, many streams). `drive` routes EVENT `circuit.open` / `circuit.closed` and binary DATA
(`0x10 | circuitId | bytes`, handled before `decode_frame`) into it, writes what it returns
(DATA frames, `CALL circuit.close` whose reply is ignored) and uses its deadline for the poll
timeout. A dropped link closes every tunnel. `uplink::install_tunnels` hands it the Host identity,
a `Policy` (P3a.10) and a `TunnelService` (P3a.9); nothing is installed by default, so today's
behaviour is unchanged, and release builds still never create the uplink.

- Per circuit: handshake (10 s) -> optional approval (120 s) -> live. Limits: 8 devices, 8
  tunnels per device, 16 tunnels not yet live.
- Sending order: urgent frames (OPEN, CREDIT, RESET), then interactive, control, bulk streams,
  round-robin inside a class, packed into Noise messages up to `MAX_TUNNEL_PLAINTEXT`, within the
  stream and tunnel windows. A frame that does not fit ends the message (no overtaking).
- Service threads push through `Handle` (queue plus the uplink wake pipe); callbacks run on the
  uplink thread and must not block.
- Credit is returned as soon as a message is handed to the service, so a slow service must bound
  its own queue.
- Tests: `tests/tunnel_engine.rs` runs the real device core against the engine.

## Direct listener (P6.1, `uplink/direct.rs`)

A framing adapter in front of the same engine: a TCP connection becomes a circuit id the engine
knows, and the engine's `Out::DirectData` / `Out::DirectClose` for it go back to the socket
(`flush_tunnels` routes them before the relay write). Noise XX, consent, approvals, streams and the
`TunnelService` are the relay path's, unchanged; the prologue says `direct`, so a relay handshake
does not verify here. Direct tunnels live in the same engine tables (8 per device, 8 devices, 16
not yet live), and the relay cannot feed, close or reuse a direct circuit (and the other way
round).

- **Where:** one listener per up interface address that is RFC 1918, ULA, IPv4 link-local or
  Tailscale (`lomi_remote_core::direct::allowed`); never a wildcard or a public address, and a peer
  that is not on such an address is dropped. 100.64.0.0/10 only on a Tailscale interface
  (`tailscale*`, or `utun*` that also has an fd7a:115c:a1e0::/48 address); Docker, veth, bridge and
  hypervisor interfaces are skipped (`select`, with the remaining risk). The directory listing is
  ordered LAN, then Tailscale. Port 47615 or the first free one. Interfaces are
  rescanned every 5 s; a changed address list reaches devices with the next directory snapshot.
  Not built off Unix yet (no interface scan; the listener stays off).
- **Limits:** 16 connections; 4 not yet live per peer (address, IPv6 per /64); 20 attempts per
  peer per minute, at most 1024 peers tracked (full: unknown peers are refused), pruned on a timer;
  direct handshakes have their own budgets in the engine (8 total, 2 per device, 4 live per
  device) so they never use the relay's; a first-frame nonce is served once (10 min memory, the
  selector also covers the circuit id); first frame within 5 s and at most 256 bytes; later frames at most one Noise message
  (65 518 B), refused at the length header; handshake 10 s and approval 120 s are the engine's.
  A live connection is watched by TCP keepalive (10 s + 5 s probes), not an idle timer.
- **Service rule:** only while the relay confirmed the account's authority within 8 s; the engine
  closes every tunnel, direct included, when that lapses, `link_down` closes all sockets and each
  connection checks freshness per frame itself, in case the uplink thread is stuck. Service
  callbacks for direct tunnels therefore run on the connection's thread under the engine lock.
  Only devices on the agreed device list (`Roster::devices`) with a valid authorization are
  admitted: with no relay to attest a device, a revoked, unknown or expired one never reaches the
  engine. The first frame carries a selector (`SHA-256(domain | nonce | hostId | fingerprint)`)
  instead of the fingerprint the prologue needs.
- **Switch:** `lomiremote direct status|enable|disable` (IPC `direct.status` / `direct.set`),
  stored in the Host store (`direct_enabled`, default on, decision D6; an unreadable value means off). Disabling closes the
  connections at once.
- **Advertising:** `uplink::direct_endpoints()` fills `DirectoryHost.direct` of the directory
  snapshot, inside the tunnel only.
- Tests: `tests/direct_listener.rs` runs the device core's race and direct tunnel against the
  listener over loopback, with the negative cases of `04-bezpieczenstwo.md`.

## Windows (P2.16)

The module has no Windows-only code: the wake pipe and `poll(2)` are
`cfg(unix)`; elsewhere the thread waits in 10 ms slices (as `wait_ready`
already does on Windows). `ring` needs a C toolchain, which a Mac does not
have for MSVC, but its build script can be stubbed for a type check:

```sh
cargo check -p lomi-host-http --target x86_64-pc-windows-msvc \
  --config 'target.x86_64-pc-windows-msvc.ring_core_0_17_14_.rustc-link-search=[]'
```

`lomi-host` (which holds the actor-side hooks in `unix/cloud.rs` and
`unix/shared_owner.rs`, compiled on Windows too) cannot be checked this way:
`wasmtime-internal-fiber` compiles `windows.c` against `<windows.h>`. Those two
edits only call `uplink::enabled`, `set_endpoint` and `offer_token`; the full
check stays with desktop CI.

## Not changed / not covered

- Channels, tickets and admission stay HTTP and relay data channels (P3).
- `device.revoked`, `devices.changed` and `circuit.*` events are ignored. The
  Host does not learn a device revocation from pending reads. It relies on what
  it relies on today: the per-connection pairing refresh while a channel is
  established (HTTP, so those calls also keep the peer window open), grant expiry,
  and the server refusing new pairings/channels of a revoked device. A device
  revoked while no channel exists is therefore noticed at its next attempt; P3
  reconciles the full device list at every uplink connect. `host.revoked` closes
  the link; the next heartbeat is HTTP and hits the existing revocation handling.
- Legacy readers of the server's freshness (web inventory "online") see an
  uplink Host as live for 5 s of every `REMOTE_RELAY_PRESENCE_WRITE_MS`; the local
  stack was run with 5000 so the e2e does not hit a gap. Clients move to
  `presence` events in P2.17-P2.19.
- The actor's own wake-ups (heartbeat tick, 500 ms peer cadence) still run
  locally; they no longer make requests.

## Token hygiene

The uplink drops the access token (`Desired`) once the actor has not called for
10 s (pause, logout). Copies in the link state, the in-flight `token.update` and
the encoded AUTH bytes are zeroized; the `token.update` frame bytes and its
argument object are plain JSON strings and are not (the codec owns them). `publication` over the
link requires the caller's token to equal the one the link holds, and
`offer_token` requires the same Host id.

## Risks

- Contract hash and relay URL derivation are a development switch, not a
  shipped configuration.
- `lomi-remote-core` enables `serde_json/preserve_order` for the whole Host
  build (key order of `json!` audit lines changes from sorted to insertion).
- Idle CPU wake-ups of the actor were not reduced.
