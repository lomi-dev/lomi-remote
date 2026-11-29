# Relay

The relay is part of `auth-app` (Bun), not of this repository. This file is read from
`auth-app` branch `feat/p8-relay-metrics-load` (`13ff7d3`), `src/remote/relay/` (README.md,
`frames.ts`, `link.ts`, `circuits.ts`, `device-link.ts`, `host-uplink.ts`, `metrics.ts`,
`config.ts`). `auth-app` `main` does not yet contain circuits, `/remote/devices` or the
metrics route; each feature is behind a flag (below). The client codec is
`crates/lomi-remote-core/src/frame.rs`, `link.rs`.

The relay does not look into tunnel bytes. It also keeps serving the old `/v2/relay`
endpoint (ticket protocol) until the server-side removal branch is merged; nothing in this
repository connects to it.

## Link: `wss://<relay>/relay`

Enabled by `REMOTE_RELAY_LINK_ENABLED` and `REMOTE_RELAY_CONTRACT_HASH`. Headers
`authorization`, `cookie` and `sec-websocket-protocol` are refused. All frames are binary
WebSocket messages: type byte, then a JSON object (`DATA`: raw).

| Type | Direction | Body |
| --- | --- | --- |
| `0x01 AUTH` | peer to relay | `{role: host|device, token, contractHash, claim?}` (at most 4096 B) |
| `0x02 READY` | relay to peer | auth result or error code, then the principal's state |
| `0x03 EVENT` | relay to peer | `{name, data}` |
| `0x04 CALL` | peer to relay | `{callId, name, args}` |
| `0x05 REPLY` | relay to peer | answer to a `CALL` |
| `0x10 DATA` | both | `circuitId` (16 B) then opaque tunnel bytes |

`AUTH` must arrive within 5 s (`min(5 s, REMOTE_RELAY_AUTH_TIMEOUT_MS)`), else close 1008.
After `READY` only `CALL` and `DATA` are accepted. Frame size at most 65535 B
(`MAX_FRAME_BYTES`, `frame.rs:16`), 100 frames per second per socket, 8 unanswered `CALL`s
per socket. `READY` errors: `AUTH_FAILED`, `UPDATE_REQUIRED`, `UNAVAILABLE`, `BUSY`; for
Hosts also `HOST_BUSY` and `STALE_EPOCH`.

**Host role.** `AUTH.claim = {hostId, runtimeId, expectedGeneration}` claims the runtime in
the same transaction as token verification. `READY` carries `{hostId, runtime:
{runtimeId, runtimeGeneration, hostAccessEpoch}, leaseMs, publicationSeq}` and, with
`REMOTE_DEVICES_ENABLED`, the full device list (`deviceId, fingerprint, clientClass,
authEpoch, expiresAt`; at most 16). A Host is online exactly while its link is open; the
database gets one batched write every 15 s (`REMOTE_RELAY_PRESENCE_WRITE_MS`), lease 30 s.

**Device role** (`REMOTE_RELAY_DEVICE_LINK_ENABLED`). `AUTH.token` comes from
`POST /remote/session` (HMAC, 5 min window, contract hash inside). Every `AUTH` and every
`token.update` re-reads live state. `READY` carries the account's published Hosts with
`online`, `accessEpoch`, `runtimeGeneration`. The link ends with the token.

| Name | Kind | To | Meaning |
| --- | --- | --- | --- |
| `circuit.open` | EVENT | Host | `{circuitId, nonce, device: {accountId, deviceId, clientClass, attestation}}`; attestation = `{fingerprint, authEpoch, expiresAt}` read from the registration |
| `circuit.closed` | EVENT | both | `{circuitId, reason}`: `peer_closed`, `link_closed`, `stale_authority`, `flow_violation` |
| `device.revoked`, `host.revoked`, `devices.changed` | EVENT | Host | see [identity-consent.md](identity-consent.md) |
| `authority.fresh` | EVENT | both | every 2 s while the relay's authorization feed is confirmed; to Hosts it carries `leaseRemainingMs` |
| `presence`, `inventory.changed`, `host.revoked`, `revoked` | EVENT | device | Host availability with epochs, Host/workspace list, revocation (then close 1008) |
| `publication.put`, `token.update`, `circuit.close` | CALL | from Host | publication (chunks up to about 60 KB), new access token, close a circuit |
| `circuit.open` `{hostId, circuitId, nonce}`, `circuit.close`, `token.update` | CALL | from device | request a circuit (client picks `circuitId` and `nonce`), close it, renew token |

## Circuits and DATA flow control

A circuit joins one device link to the uplink of a Host of the same account; the registry is
in relay memory. `circuit.open` is authorized from relay state; a foreign, offline or unknown
Host all answer `UNAVAILABLE`. With device attestation on, an unregistered, revoked or
expired device is the same `UNAVAILABLE`. `DATA` sent in the same write as `circuit.open` is
forwarded after the Host's event, in order. `DATA` for a circuit the sender does not own
closes the sender's link. A dropped, revoked or superseded link closes its circuits. Without
a confirmed authorization feed for 5 s `DATA` stops and circuits close (`stale_authority`).

Flow control mirrors the tunnel windows ([tunnel.md](tunnel.md)): the relay estimates the
bytes still queued in the receiving socket per circuit and direction. A sender that leaves
more than 256 KiB + 64 KiB unread loses only its circuit (`flow_violation` to both sides),
never the receiver's link. A receiving socket holding unsent bytes beyond
`(8 devices x 8 tunnels + 1) x 256 KiB` is closed. Late `DATA` for a closed circuit is
remembered per link (128 ids, 30 s).

## Relay limits

See [limits.md](limits.md) for numbers (`circuits.ts:29-41`, `config.ts`).

## Metrics

`GET /_internal/relay/v1/metrics`, Prometheus text, bearer `REMOTE_RELAY_SERVICE_SECRET`
(constant-time compare; anything else is a plain 404). No content: closed label sets only.
Series: `lomi_relay_links{role}`, `lomi_relay_link_auth_total{role,outcome}`, `lomi_relay_link_auth_seconds{role}`,
`lomi_relay_circuits`, `lomi_relay_circuit_open_total{outcome}`, `lomi_relay_circuit_open_seconds`,
`lomi_relay_circuit_first_data_seconds`, `lomi_relay_circuits_closed_total{reason}`,
`lomi_relay_data_bytes_total{direction=device_to_host|host_to_device}`, `lomi_relay_event_loop_lag_seconds`.
Route: `server.ts:283`, series: `metrics.ts` and its callers.

## Host side of the link

`crates/lomi-host-http/src/uplink.rs` (docs: `docs/implementation/host-uplink.md`). One thread,
blocking `tungstenite` over the Host's rustls client, reconnect 0.5 s doubling to 30 s with
jitter. The relay URL is the configured relay endpoint with `/v2/relay` replaced by `/relay`
(`relay.rs:102`). The uplink exists only in debug builds with `LOMI_REMOTE_UPLINK=<hash>`;
release builds never create it (`uplink.rs:287-300`, see differences).
