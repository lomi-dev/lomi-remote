# Tunnel

One Noise tunnel per device and Host connection, carrying all workspaces and every stream.
Code: `crates/lomi-remote-crypto/src/tunnel.rs` (handshake, transport),
`crates/lomi-remote-protocol/src/tunnel.rs` (frames, stream table, payloads),
Host engine `crates/lomi-host-http/src/uplink/tunnels.rs`, client `crates/lomi-remote-core/src/tunnel.rs`.

## Handshake

Pattern `Noise_XXhfs_25519+XWing_ChaChaPoly_SHA256` (hybrid X25519 + ML-KEM-768, stage PQ, see
[pq-crypto.md](pq-crypto.md) section 5); the device initiates, the Host responds. The Noise
static key of each side is its identity channel key (X25519); each side also signs the
handshake hash with its composite identity key (`host_auth_sig`, `device_auth_sig`, 3373 B each).

Prologue (canonical CBOR, computed in Rust, `tunnel.rs:42-55` of the crypto crate), nine elements:

```
["lomi-remote/tunnel", contractHash, path, circuitId, nonce, hostId,
 hostFingerprint, deviceFingerprint, accountId]
```

`path` is 1 for relay, 2 for direct, so a relay handshake cannot complete on the direct path
and the reverse. The prologue holds only values the client knows before message 1. The Host
takes `deviceFingerprint` and `accountId` from the relay's attestation on `circuit.open`
(or, on the direct path, from its own device list), so a relay that names another device
fails the handshake. After message 3 the Host verifies the device bundle in `hello` against
the attested fingerprint, the account and the Noise static key (`verify_device`); no
transport without it.

| Step | From | Content |
| --- | --- | --- |
| 1 | device | relay: `CALL circuit.open` and `DATA` with message 1 in one write; direct: first frame ([direct-path.md](direct-path.md)) |
| 2 | Host | message 2; payload = the 32-byte SAS commitment and `host_auth_sig` (written by the crypto layer, callers pass none) |
| 3 | device | message 3 with payload `device_sas` (32 random bytes, added by the crypto layer), `device_auth_sig` and `Hello`; the device may send frames at once |
| 4 | Host | first transport message: a postcard `HostGreeting` |

`Hello` (postcard, at most 16384 B in the handshake): `deviceName`, `deviceKind`
(`web|mobile|desktop`), `authEpoch`, `hostAccessEpoch`, `runtimeGeneration`, `resume`
(at most 64 `{kind, cursor}`), `sendDirectory`, `deviceBundle` (at most 12 KiB; a bundle is about 5.4 KB with its signature).

`HostGreeting`: `Welcome {directory}`; `ApprovalPending {reveal, deadlineMs}` (`reveal` = the
Host's 32-byte SAS secret; the device derives the 6-digit confirmation code from it, see
"Confirmation code" below and [identity-consent.md](identity-consent.md)); `StaleEpoch` with the
Host's current epochs (the client retries once on a new circuit); `UpdateRequired
{olderSide}`. Later, inside a live tunnel, a `Control` frame (type 6, stream 0) carries
`ControlPending`.

Deadlines: handshake 10 s (`HANDSHAKE_MS`), approval 120 s (`APPROVAL_DEADLINE_MS`).
Close reasons (client): `requested`, `handshake`, `handshakeTimeout`, `approvalTimeout`,
`codeMismatch`, `staleEpoch`, `updateRequired`, `decrypt`, `encrypt`, `protocol`, `linkDown`,
the relay's `circuit.closed` reason, and for direct `connectTimeout`, `connectFailed`,
`socketClosed`, `socketError`, `frame`, `badEndpoint`. A closed tunnel is never revived; the
client opens a new one. In-flight rpc requests become `outcomeUnknown` and are not resent.

## Transport and rekey

A transport message is one bare Noise ciphertext (no sequence or routing fields; the Noise
counter is the order, the `circuitId` of the relay `DATA` frame is the routing). Ciphertext at
most 65 518 B so that `0x10 | circuitId | ciphertext` fits a 65 535 B relay frame
(`MAX_TUNNEL_CIPHERTEXT`). Each side calls `rekey` after every 2^20 messages in its
direction (`REKEY_INTERVAL`). Any decrypt or encrypt failure poisons the tunnel; the caller
closes the circuit.

## Confirmation code (commit-then-reveal SAS, audit H3-1)

The code the owner types on the Host must not be grindable by whoever writes the last
handshake message. `lomi-remote-crypto/src/tunnel.rs`:

1. The Host draws `host_sas` (32 random bytes) when it builds the handshake and puts
   `commit = SHA-256(CBOR ["lomi-remote/tunnel-sas-commit", host_sas])` into message 2.
   The device refuses a message 2 whose payload is not exactly 32 bytes.
2. The device draws `device_sas` and sends it in front of its `Hello` in message 3 (the
   Host strips it; `Hello` keeps its 16384 B maximum).
3. `code = SHA-256(CBOR ["lomi-remote/tunnel-confirm-v2", h, device_sas, host_sas])`, first 8
   bytes as u64 mod 10^6, `{:06}`; `h` is the final handshake hash.
4. Only after message 3 the Host reveals `host_sas` inside the encrypted
   `HostGreeting::ApprovalPending.reveal` and the live `ControlPending.reveal`. The device
   checks `SHA-256(... host_sas) == commit` (else it closes with `codeMismatch`) and derives
   the code itself. A code number is never sent; the initiator has no API that yields the
   code before the reveal.

A MITM server that plays "device" towards the Host must fix message 3 before it learns
`host_sas`; one that plays "Host" towards the device must fix `host_sas` before it sees
`device_sas`. Each handshake therefore yields one fresh random code, and guessing is
online: the Host allows a device 3 new approval prompts an hour (and 5 wrong codes in 10
minutes lock `approve`). Limit that stays: a server can still impersonate the Host towards a
brand-new device that has no pin yet (first contact trusts the server for the Host key, see
[identity-consent.md](identity-consent.md)); in `confirm` mode the real Host then never
approves that device, and the owner sees the rejected code.

## Frames and stream table

The plaintext of a transport message is a sequence of frames:

```
streamId u32 BE | type u8 | flags u8 | length u16 BE | data     (8-byte header)
```

| Type | Meaning |
| --- | --- |
| 1 `OPEN` | open a stream: kind and parameters (postcard `OpenParams`), resume cursor inside |
| 2 `DATA` | data; flag `FIN` (0x01) ends a logical message; no other flag is valid |
| 3 `CREDIT` | u32 bytes added to the receiver's window |
| 4 `CLOSE` | orderly close |
| 5 `RESET` | close with a u16 code |
| 6 `Control` | Host to device, stream 0 only |

- Stream 0 always exists and carries rpc: JSON `RpcEnvelope {requestId, timeoutMs, workspaceId?, call}`
  and its answers. The device opens odd ids, the Host even ids; the Host's first stream is
  `directory` (id 2).
- Frame data at most 16 KiB; a logical message at most 1 MiB; unfinished messages at most
  4 MiB per tunnel over all streams (`MAX_REASSEMBLY`), beyond it the tunnel closes with
  `protocol`. At most 64 open streams (32 `terminal`). Fragments of different streams interleave.
- Windows: 64 KiB per stream, 256 KiB per tunnel (equal to the relay's per-circuit allowance,
  so legal traffic never overflows a relay buffer). The sender may not exceed them; a sender
  that does closes the tunnel. The receiver returns credit as it hands data to the platform
  (the core has no `credit` op). Queued data per stream is capped at 1 MiB, then
  `backpressure`.
- Any malformed frame, unknown stream, wrong parity, reused id, window or credit overflow is
  a protocol error and closes the tunnel (`TunnelError`, `tunnel.rs:40-61`).

### Kinds and classes

| Kind | Opened by | Class |
| --- | --- | --- |
| `rpc` (stream 0) | implicit | control |
| `directory` | Host | control |
| `terminal` | device | interactive |
| `chat` | device | interactive |
| `files.watch` | device | control |
| `transfer` | either side | bulk |
| `media` | nobody (reserved, refused) | bulk |

Send order (`uplink/tunnels.rs` scheduler): urgent frames first (`OPEN`, `CREDIT`, `RESET`),
then interactive, then control, then bulk; round-robin between streams of one class; frames are
packed into Noise messages up to 65 502 B plaintext; a frame that does not fit ends the message
(no overtaking). The core applies the same order on the device side. So a file transfer cannot
delay a keystroke.

### RESET codes

Host `RESET` codes follow HTTP: 400 invalid, 401 revoked, 403 scope, 404 workspace unshared
or gone, 408 upload idle, 410 gone (unknown or expired transfer announcement), 429 busy, 501
unsupported, 503 unavailable (`tunnel_service.rs:142-150`).

## Resume

`Hello.resume` carries cursors; the platform reports them with `tunnel.cursors`. The core
cannot read stream payloads. Terminal resume works only when the cursor equals the Host
model's current sequence (no delta history), otherwise the Host sends a snapshot. The
directory is always a full snapshot on connect when `sendDirectory` is set.
Mutations and terminal input are never replayed.
