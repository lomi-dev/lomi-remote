# Limits

Every numeric limit in one place. Paths are relative to `crates/` unless they start with
`auth-app:` (branch `feat/p8-relay-metrics-load` `13ff7d3`, `src/remote/relay/`; not in this repo).
A limit not found in code is not listed.

## Frames, windows, tunnel

| Limit | Value | Source |
| --- | --- | --- |
| Relay frame (any type, `DATA` included) | 65 535 B | `lomi-remote-core/src/frame.rs:16` |
| `AUTH` frame | 4096 B | `lomi-remote-core/src/frame.rs:17` |
| Noise ciphertext per transport message | 65 518 B (plaintext 65 502 B) | `lomi-remote-crypto/src/tunnel.rs:19-20` |
| Handshake `hello` payload | 16384 B (protocol handshake payload cap 24 KiB) | `lomi-remote-crypto/src/tunnel.rs:14`, `lomi-remote-protocol/src/tunnel.rs:33` |
| Device bundle in `hello` | 12 KiB (composite bundle about 5.4 KB) | `lomi-remote-protocol/src/tunnel.rs:34` |
| Resume entries in `hello` | 64 | `lomi-remote-protocol/src/tunnel.rs:35` |
| Rekey interval | every 2^20 messages per direction | `lomi-remote-crypto/src/tunnel.rs:22` |
| Frame data | 16 KiB (header 8 B) | `lomi-remote-protocol/src/limits.rs:23`, `tunnel.rs:17-19` |
| Logical message | 1 MiB | `lomi-remote-protocol/src/limits.rs:21` |
| Unfinished messages per tunnel | 4 MiB | `lomi-remote-protocol/src/tunnel.rs:26` |
| Open streams per tunnel / terminal streams | 64 / 32 | `lomi-remote-protocol/src/tunnel.rs:22,29` |
| Stream window / tunnel window | 64 KiB / 256 KiB | `lomi-remote-protocol/src/tunnel.rs:30-31` |
| Queued per stream in the core before `backpressure` | 1 MiB | `lomi-remote-core/README.md` (tunnel.send) |
| Handshake deadline / approval deadline | 10 s / 120 s | `lomi-host-http/src/uplink/tunnels.rs:33`, `lomi-remote-protocol/src/tunnel.rs:36` |
| Core live handles | 64 | `lomi-remote-core/src/bridge.rs:45` |
| Core link: in-flight calls / call timeout / connect / ready | 8 / 15 s / 10 s / 10 s | `lomi-remote-core/src/link.rs:56-68` |
| Core link: backoff / token refresh lead / min refresh interval / silence | 0.5-30 s / 60 s / 30 s / 8 s | `lomi-remote-core/src/link.rs:56-68` |
| Session response parsed | 1 MiB | `lomi-remote-core/src/session.rs:17` |
| Sealed directory plaintext | 1 MiB | `lomi-remote-core/src/directory.rs:55` |

## Relay (auth-app)

| Limit | Value | Source |
| --- | --- | --- |
| `AUTH` deadline | 5 s | `config.ts` (`REMOTE_RELAY_AUTH_TIMEOUT_MS`) |
| Link sockets | 256 | `config.ts` (`REMOTE_RELAY_MAX_LINKS`) |
| Pending sockets / per source | 64 / 8 | `README.md`, `config.ts` |
| Concurrent `AUTH` authority requests | 8 | `config.ts` |
| Unanswered `CALL`s per socket / frames per second | 8 / 100 | `config.ts` |
| Device links per account | 16 | `config.ts` (`REMOTE_RELAY_MAX_DEVICE_LINKS_PER_ACCOUNT`) |
| Device `AUTH` per account / per device per minute | 30 / 10 | `config.ts` |
| Circuits per device link | 16 | `circuits.ts:29` |
| Devices per Host / tunnels per device and Host | 8 / 8 | `circuits.ts:30-31` |
| `circuit.open` per device per minute | 60 | `circuits.ts:32` |
| Circuit window / flow violation threshold | 256 KiB / 256 + 64 KiB | `circuits.ts:34,38` |
| Receiving socket buffer cap | `(8*8+1) * 256 KiB` | `circuits.ts:36` |
| Late-`DATA` memory per link | 128 ids, 30 s | `circuits.ts:41` |
| Authority feed freshness for forwarding `DATA` | 5 s (feed event every 2 s) | `README.md` |
| Device link token window | 5 min | `README.md` |
| Registered devices per account | 16 | `auth-app/src/remote/api/devices.ts:33` |
| Registration challenge | 60 s | `auth-app/src/remote/api/devices.ts:34` |
| Presence write / Host lease | 15 s / 30 s | `config.ts`, `README.md` |

## Host: tunnels, consent, uplink

| Limit | Value | Source |
| --- | --- | --- |
| Devices / tunnels per device | 8 / 8 | `lomi-host-http/src/uplink/tunnels.rs:34-35` |
| Tunnels not yet live / per device | 16 / 4 | `lomi-host-http/src/uplink/tunnels.rs:37,39` |
| Stored device grants | 16 | `lomi-host-store/src/device_grants.rs:22` |
| Server confirmation of a grant | 1 h | `lomi-host-store/src/device_grants.rs:24` |
| Open approvals / prompts per hour (per account) | 3 / 10 | `lomi-host/src/unix/tunnel_consent.rs:45-47` |
| Wrong codes before lockout / window / lockout | 5 / 10 min / 60 s | `lomi-host/src/unix/tunnel_consent.rs:52-54` |
| Control approval wait | 120 s | `lomi-host/src/unix/tunnel_consent.rs:56` |
| Silence before Host closes all tunnels | 8 s (`authority.fresh` every 2 s) | `lomi-host-http/src/uplink.rs:46` |
| Uplink half-open timeout | 15 s | `lomi-host-http/src/uplink.rs:52` |
| Calls per tunnel / device / Host | 16 / 32 / 64 | `lomi-host/src/unix/tunnel_service.rs:132-137` |
| Reads / mutations per workspace and tunnel; concurrent transfers per tunnel | 4 / 1; 4 | `lomi-host/src/unix/tunnel_service.rs:118-119,272` |
| Uploads at once per tunnel / wait for stream / idle reset | 4 / 60 s / 30 s | `lomi-host/src/unix/tunnel_service.rs:121-129` |
| Authorization view age | 1 s | `lomi-host/src/unix/tunnel_service.rs:106` |
| Housekeeping tick / directory fallback rebuild | 250 ms / 2 s | `lomi-host/src/unix/tunnel_service.rs:107-109` |
| Chats listed per workspace | 50 | `lomi-host/src/unix/tunnel_service.rs:102` |
| Directory layout depth | 16 | `lomi-remote-protocol/src/tunnel.rs:869` |

## Terminal

| Limit | Value | Source |
| --- | --- | --- |
| Cells per model (both buffers plus history) | 32 768 (`(2*rows + history) * cols`) | `lomi-terminal-state/src/lib.rs:26,189` |
| Rows / cols / history | 2..256 / 2..512 / at most 4096 | `lomi-terminal-state/src/lib.rs:189-195` |
| Wire message / wire cells | 1 MiB / 32 768 | `lomi-remote-protocol/src/terminal_wire.rs:20-22` |
| Model snapshot cap | 8 MiB | `lomi-terminal-state/src/lib.rs:24` |
| Input per message | 16 384 B | `lomi-remote-protocol/src/terminal_wire.rs:16` |
| Delta coalescing / batch | 4 ms / 48 KiB | `lomi-terminal/src/lib.rs:467-469` |
| Subscriber backlog before `resync` | 1 MiB | `lomi-terminal/src/lib.rs:27` |
| Sessions per Host / lease TTL | 32 / 5 s | `lomi-terminal/src/lib.rs:29,32` |

## Chat, files, transfer

| Limit | Value | Source |
| --- | --- | --- |
| Stream text per frame / `chat.send` text / stored message copy | 12 KiB / 64 KiB / 512 KiB | `lomi-remote-protocol/src/chat.rs:15-19` |
| Chat backlog before `resync` | 128 frames or 1 MiB | `lomi-host/src/unix/remote_chat.rs:46-47` |
| Sends per minute / thread creations per hour / attachment announcements per minute | 20 / 30 / 60 | `lomi-host/src/unix/remote_chat.rs:38-45` |
| Attachments per message | 10 | `lomi-remote-protocol/src/chat.rs:180` |
| Attachment size by type: image / PDF / text | 10 MB / 20 MB / 512 KB | `lomi-chat/src/attachments.rs:7-9` |
| Upload stream payload / chunk | 8 MiB / 32 KiB | `lomi-remote-protocol/src/tunnel.rs:837-839` |
| Attachments per profile | 2 GiB | `lomi-host/src/unix/remote_chat.rs:43` |
| Warm CLI processes per Host / idle kill / stop grace | 8 / 10 min / 5 s | `lomi-chat/src/engine.rs` (`HOST_MAX_LIVE`, `SESSION_IDLE`, `INTERRUPT_WAIT`) |
| Inline rpc result before `transfer` | 16 KiB | `lomi-remote-protocol/src/tunnel.rs:835` |
| File preview / list page | 1 MiB / 200 entries | `lomi-remote-protocol/src/limits.rs:11-12` |
| Push events: queue / per minute / age | 16 / 12 / 60 s | `lomi-host-http/src/push.rs:16-19` |

## Direct path

| Limit | Value | Source |
| --- | --- | --- |
| Connections / unauthenticated per peer / attempts per peer per minute | 16 / 4 / 20 | `lomi-host-http/src/uplink/direct.rs:43-46` |
| Tracked peers (IPv6 per /64), full means refuse | 1024 | `lomi-host-http/src/uplink/direct.rs:48` |
| First frame deadline / size | 5 s / 256 B | `direct.rs:49`, `lomi-remote-core/src/direct.rs:14` |
| First-frame nonce memory | 10 min, 4096 entries | `lomi-host-http/src/uplink/direct.rs:168-169` |
| Direct handshakes: total / per device; live tunnels per device | 8 / 2; 4 | `lomi-host-http/src/uplink/tunnels.rs:43-45` |
| Default port | 47615 | `lomi-host-http/src/uplink/direct.rs:51` |
| Advertised addresses / endpoints tried | 4 / 3 | `lomi-remote-protocol/src/tunnel.rs:857`, `lomi-remote-core/src/direct.rs:19` |
| TCP connect timeout / relay stagger | 3 s / 300 ms | `lomi-remote-core/src/direct.rs:17`, `race.rs:24` |
| Remembered paths | 64 | `lomi-remote-core/src/directory.rs:167` |
