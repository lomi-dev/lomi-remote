# lomi-remote-core

Sans-I/O client core (relay link state machine, session request/response, sealed Host directory,
client tunnel, the relay/direct race).
One boundary serves every platform: `bridge::call(handle, op, args, payload)` and `bridge::free(handle)`.

| Platform | Binding | Artifact |
|---|---|---|
| Web worker | wasm-bindgen `call`, `free` | `packages/remote-core-wasm` (`generated/remote_core_bg.wasm`) |
| iOS | C ABI `lomi_core_call`, `lomi_core_bytes_free`, `lomi_core_free` (`src/ffi.rs`) | static library, `LomiRemoteCore.xcframework` |
| Android | JNI `dev.lomi.core.LomiRemoteCoreModule.nativeCall/nativeFree` (+ the same C symbols) | `liblomi_remote_core.so` (arm64-v8a, x86_64) |

Build everything with `scripts/build-remote-core.sh`; run the shared vectors in every compilation
with `scripts/test-remote-core-targets.sh`.

## Calling convention

* `handle`: `u32`, 0 for stateless operations and for operations that create an instance. Instances
  (`link.new`, `directory.new`, `directory.open`, `tunnel.new`) return `{"handle": n}`. Call `free(handle)` when done
  (idempotent). At most 64 live instances (`handleLimit`).
* `args`: strict JSON object (UTF-8, empty = `{}`; integers only, safe-integer range, depth <= 8).
* `payload`: raw bytes, meaning per operation.
* Result: first byte `0` = ok, then data; first byte `1` = error, then JSON `{"code": ...}`.

All times come from the platform: `monoMs` (monotonic) and `wallMs` (Unix ms) in `args` of every link
operation that takes time; the core has no clock, socket, RNG or timer (the one exception: Noise
ephemeral keys inside the tunnel handshake come from the OS RNG, `getrandom`, which on the web is
`globalThis.crypto.getRandomValues`). The link seed is a platform
random integer (`link.new`).

## Operations

Stateless (handle 0): `version` (data: text), `frame.decode {fromRelay}` + frame payload (JSON frame),
`frame.canonical {fromRelay}` (canonical bytes), `session.request {contractHash, refreshCredential?}`
(`{method, path, headers, body}`), `session.parse {status}` + body (`{outcome: "full" | "degraded", ...}`;
errors: `unauthorized`, `updateRequired`, `outcomeUnknown`, `http` (+`status`, `retryable`), `tooLarge`,
`malformed`). Errors of `frame.*`: `framing`, `encoding`, `shape`.

Link (`link.new {contractHash, seed, maxInflight?, callTimeoutMs?, connectTimeoutMs?, readyTimeoutMs?,
backoffMinMs?, backoffMaxMs?, refreshLeadMs?, minRefreshIntervalMs?, silenceMs?}`): `link.start {token, expiresAt, +now}`, `link.stop`,
`link.onOpen`, `link.onClose`, `link.onMessage` (payload = one WebSocket binary message), `link.tick`,
`link.call {name, args, +now}`, `link.refreshToken {token, expiresAt, +now}`, `link.nextDeadline`
(`{deadline}`), `link.isReady`, `link.lastServerFrame` (`{monoMs}`: monotonic time of the last relay frame on
this connection, `null` when not connected). Data is a record list: `tag u8 | len u32 BE | body`; 1 connect, 2 send
(body = bytes to put on the socket), 3 close, 4 event (JSON, `type` = `ready`, `server`, `callStarted`,
`callDone`, `tokenRefreshNeeded`, `tokenRefreshed`, `tokenRefreshFailed`, `stale`, `tokenNeeded`, `disconnected`,
`stopped`, plus the tunnel events below), 5 stream message (tunnel, below). The platform executes
connect/send/close and re-arms its timer from `link.nextDeadline`, which also covers the link's tunnels
(`link.tick` ticks them too).

**Record order is part of the protocol.** Send records carry Noise ciphertexts whose nonces follow the
order the core produced them, so the platform must put them on the socket in exactly that order. If an
event or stream-message handler calls the core again while a record list is being executed (for example
`tunnel.openStream` on a directory message, or `tunnel.close` when a sink is gone), queue the records
of that nested call behind the remaining records of the current list; never execute them in the middle.
Otherwise the Host fails to decrypt and closes the tunnel (`closed: decrypt`).

Tunnel (client side of `03-protokol.md` sections 3-6, `src/tunnel.rs`). A tunnel runs on a Ready link and the
bridge wires them together: every link operation (`onMessage`, `onClose`, `tick`, `stop`, ...) also feeds the
link's circuit traffic (`0x10 DATA` frames, `circuit.closed` events, the results of the tunnel's own
`circuit.open`/`circuit.close` calls, link loss) to the tunnels attached to it and returns their records in the
same list, and everything a tunnel sends (calls, DATA) leaves as ordinary `send` records of the link. So the
platform has no `tunnel.onRelay`: it keeps calling `link.onMessage` with every WebSocket message and executes the
records. The tunnel's own call results are not shown as `callDone`; unclaimed `circuit.closed` is shown as `server`.

* `tunnel.new {link, directory, deviceBundle, hostBundle, hostFingerprint, contractHash, accountId, hostId, hello}` +
  payload = the 97-byte device identity seed blob (wipe your copy after the call; the core keeps only a
  zeroizing `Identity` until the tunnel is open or closed). Returns `{handle}`. Bundles are the serde JSON of
  `SignedBundle`; `hostFingerprint` (hex 64) is the pinned Host key, taken from `directory.hostPin`, never from the server;
  `directory` = handle of the directory that holds the pin: the core refuses to create the tunnel unless that
  directory has a pin for the Host (its id is the dashed UUID of `hostId`) equal to `hostFingerprint`.
  Errors: `hostKeyChanged` (the server reported another key, not yet accepted), `hostNotPinned`, `pinMismatch`
  (`hostFingerprint` is not the pin); `accountId`/`hostId` hex 32; `hello` =
  `{deviceName, deviceKind: web|mobile|desktop, authEpoch, hostAccessEpoch, runtimeGeneration,
  resume: [{kind, cursor}], sendDirectory}` (`deviceBundle` is filled in by the core, as serde JSON of the bundle).
* `tunnel.start {random, +now}`: `random` = 64 hex chars (32 platform random bytes: circuit id, nonce). Sends
  `CALL circuit.open` and Noise message 1 as two back-to-back sends. Fails with `started` when run twice.
* `tunnel.tick {+now}`, `tunnel.nextDeadline` (`{deadline}`), `tunnel.close {+now}` (asks the relay to drop the
  circuit, reason `requested`), `tunnel.openStream {kind, params?, +now}` (`terminal`, `chat`, `files.watch`,
  `transfer`; `params` camelCase as in the protocol DTOs; first record is the event `streamStarted {stream}`),
  `tunnel.send {stream, +now}` + payload (one logical message up to 1 MiB; stream 0 takes an `RpcEnvelope` as JSON;
  what the stream/tunnel windows do not allow yet is queued, up to 1 MiB per stream, then `backpressure`),
  `tunnel.closeStream {stream, +now}`, `tunnel.cursors` (no args: `{cursors: [{stream, kind, cursor}]}`; with
  `{stream, cursor}`: records the cursor of a live stream). Errors: `notOpen`, `unknownStream`, `tooLarge`,
  `backpressure`, `badRpc`, `duplicateRequest`, `unknownKind`, `badParams` and the protocol error names
  (`kindNotAllowed`, `tooManyStreams`, ...). There is no `tunnel.credit`: the core returns credit to the Host as
  it hands data to the platform (a message larger than one 64 KiB window could not finish otherwise).
* Uploading a chat attachment needs no op of its own: it is `tunnel.send` on stream 0, `tunnel.openStream`
  with kind `transfer`, then `tunnel.send` on that stream. (1) Send `chat.attachment.begin {threadId, name,
  size}` as an rpc request with the workspace id; it is refused like `chat.send` in that thread (`SCOPE_DENIED`
  for a read-only device, `INVALID_ARGUMENT` for `size` 0 or above 8 MiB). (2) Open `transfer` with params
  `{requestId}` = that request's id. The announcement is single use and expires after 60 s;
  a stream for any other id is reset with 410. (3) Send the file in logical messages of at most 32 KiB
  (`TRANSFER_CHUNK`), exactly `size` bytes; one more byte resets the stream with 400. (4) The Host answers with
  one JSON message on that stream, `{"type":"done","attachment":{attachmentId,name,mime,kind,size}}` or
  `{"type":"failed","code":"INVALID_ARGUMENT"|...}` (`ChatUploadFrame`), then closes it. Type and size limits are
  decided by the Host from the content (images 10 MB, PDFs 20 MB, text 512 KB, at most 8 MiB on this stream, 10
  per thread and message). Pass the ids in `chat.send {attachments: [...]}`; an id works only in the thread it was
  uploaded for, and unsent uploads are deleted after 24 h or with the thread. Up to 4 uploads run at once per tunnel. A stream that sends nothing for 30 s is reset with 408. The Host stores at most 2 GiB of attachments per profile, sent ones included (they live as long as their thread); past it `chat.attachment.begin` and the upload answer `RESOURCE_EXHAUSTED`.
* `chat.thread.setPermissions {operationId, threadId, expectedRevision, permissions}` sets the mode of a thread
  (`read-only|edit|full`; the result is the thread, every device gets a `thread` event). Raising needs the
  mode's `chat.permissions.*` right and workspace ceiling (`SCOPE_DENIED`); lowering needs `chat.send` only.
  A running reply gives `CHAT_BUSY`; an API thread stays `read-only` (`INVALID_ARGUMENT`). `chat.thread.update`
  also changes the `model` of a CLI thread between replies, if the provider lists it, and its `providerId`
  (same kind only). Turn changes, undo, rewind, `/` commands and `@` files: see `docs/specs/streams.md` (chat). In the directory a chat
  state is `Idle|Generating|Error` (`Error`: the last reply failed) and a terminal has `lastActivityAt` (unix ms,
  1 s steps, 0 without a live session).
* Events (type, `tunnel` = handle): `tunnelState {state}` with `opening`, `handshake`, `awaitingGreeting`,
  `approvalPending` (+`code`, `deadline` = monotonic ms), `open` (+`directory`), `closed` (+`reason`);
  `controlPending {code, deadline}` (the owner is asked on the Host to confirm control: the Host sent a `Control`
  frame (type 6, stream 0, postcard `HostGreeting::ControlPending`); `code` is this core's own confirmation code,
  derived from the Host's `reveal` (a reveal that does not match the handshake commitment closes the tunnel with
  `codeMismatch`); show it and let the owner type it on
  the Host; `deadline` = monotonic ms);
    `updateRequired {olderSide}`; `staleEpoch {authEpoch, hostAccessEpoch, runtimeGeneration}`; `outcomeUnknown
  {requestId}` (one per rpc request still unanswered when the tunnel closed; never resent); `streamOpened {stream,
  kind, requestId?}` (Host-opened: `directory`, `transfer`); `streamClosed`; `streamReset {stream, code}`. A complete
  logical message is record tag 5: `tunnel u32 BE | stream u32 BE | bytes` (stream 0 = rpc response JSON).
* A `tunnelState` `closed` event has `reason`: the relay's (`peer_closed`, ...) when its `circuit.closed` ended the
  tunnel, or a local one below. A local `protocol` close also has `detail`, the stream table's error (`UnknownStream`, ...).
* Close reasons: `requested`, `handshake`, `handshakeTimeout` (10 s from `start`), `approvalTimeout` (120 s),
  `codeMismatch`, `staleEpoch` (second one), `updateRequired`, `decrypt`, `encrypt`, `protocol`, `linkDown`, the
  relay's `circuit.closed` reason (`peer_closed`, `link_closed`, `stale_authority`) and the lowercased
  `circuit.open` error (`unavailable`, `busy`, `rate_limited`, `invalid_argument`, `timeout`). A closed tunnel
  stays closed: open a new one (`tunnel.new`); nothing is replayed.
* `StaleEpoch`: the core takes the Host's epochs into `hello`, sends `circuit.close` for the old circuit and
  retries once on a new circuit. Circuit id and nonce of the retry are derived (SHA-256) from the same 32
  random bytes, so no second randomness round trip is needed.
* Resume: the core cannot read stream payloads, so the platform's stream decoder reports cursors with
  `tunnel.cursors {stream, cursor}`; read them back (also after `closed`) to fill `hello.resume` of the next
  `tunnel.new`. A cursor is dropped when its stream closes or resets.
Direct path and race (P6, `03-protokol.md` section 11; `src/direct.rs`, `src/race.rs`). The Host may take the
same tunnel over plain TCP on a private or Tailscale address. The core has no sockets: the platform opens them
(native code, not a WebView) and the core says what to do with them. Once the Host's `directory` stream message
(`directory.applyHostDirectory`) lists endpoints and their listener id matches the pinned key, `directory.snapshot`
shows them as `hosts[].direct = {port, addresses}` and they are sealed with the directory (never taken from the
server; addresses that are not RFC 1918, IPv4 link-local, ULA fc00::/7 or Tailscale 100.64.0.0/10 and
fd7a:115c:a1e0::/48 are dropped, and refused again when dialled).

* `race.new {link, directory, network, +tunnel.new's arguments}` + the identity seed blob: one relay tunnel and one
  direct tunnel per listed endpoint (at most 3, from the directory, none if it lists none), plus the race over
  them. `network` is the platform's label (1..64 chars) for the network it is on, for example a hash of the Wi-Fi
  gateway. Returns `{handle, relay: <tunnel>, direct: [{tunnel, addr, port}]}`; the pin checks of `tunnel.new` apply.
  Freeing the race handle frees its tunnels, so keep it while the winner is in use.
* `race.start {random, +now}` (64 hex chars, as `tunnel.start`) starts the members in the order the remembered path
  asks for (below); `race.close {+now}` closes whatever runs. Members that wait start from `link.tick`
  (`link.nextDeadline` covers them, as it covers tunnels). **The first member whose Host greeting arrives wins**
  (`open`, or `approvalPending`: the Host has shown its pinned key); the others are closed. A member that fails,
  times out or shows another key loses without the platform seeing a closed tunnel; only if every member
  fails does the last `tunnelState closed` reach it.
* A direct member asks for a socket with the event `directConnect {tunnel, addr, port, timeoutMs}`. The platform
  connects (`timeoutMs` is also enforced by `tunnel.tick`: `connectTimeout`) and calls `tunnel.directOpened {+now}`
  on that tunnel handle, then `tunnel.directData {+now}` + payload with every chunk it reads (any chunking; the core
  reassembles the `length(u32 BE) | bytes` frames and closes the tunnel on an empty or oversize one, reason `frame`),
  and `tunnel.directClosed {reason: connectFailed|socketClosed|socketError, +now}` when the socket failed or ended.
  Everything the core wants on the socket arrives as **record tag 7**, `tunnel u32 BE | framed bytes`, and the event
  `directClose {tunnel}` means close it. **Record order is part of the protocol** for tag 7 as for tag 2: write the
  records of a tunnel in the order the core produced them, and queue the records of a nested call behind the list
  being executed. A direct tunnel ignores the relay link: link loss does not close it, `StaleEpoch` closes it
  (the Host ends the connection); inside a race a member's `staleEpoch` is not shown before there is a winner.
* Race events (`race` = handle): `raceState {state: racing|won|failed, path?, tunnel?}`, `pathFailed {path: "direct",
  tunnel, reason}` (informational; also what a blocked port looks like), `pathRemembered {host, network, path}`
  (reseal the directory) and `pathLost {path, tunnel, reason, cursors}` when the winner closed after winning for any
  reason but `tunnel.close`/`race.close`. `tunnelState`, stream and message events of the winner come unchanged,
  with its tunnel handle; the losers' are not shown.
* Memory: the directory keeps the path that last completed a tunnel per `(Host, network)` (`directory.pathMemory
  {hostId, network}` -> `{path: "relay"|"direct"|null}`; `directory.rememberPath {hostId, network, path}` restores a
  stored one; sealed with the directory, at most 64). After `direct` both start at once but the relay waits 300 ms,
  so a working LAN never touches the relay; otherwise everything starts at once, so a failed or forged-reset direct
  attempt never pins the client to the relay (the next race tries direct again, and a direct win restores `direct`).
  When every member that runs has died, those still waiting start at once: a blocked port or a vanished LAN
  costs the user nothing visible.
* Fallback keeps no stream state. The race owns no streams: when the winner closes (`pathLost`), reconnect exactly
  as after a relay loss, a new `race.new` with `hello.resume` built from the `cursors` of the event, and reopen the
  streams on the winner. In-flight rpc requests of the lost tunnel are `outcomeUnknown` and are not resent. The
  remembered path decides how fast the replacement relay tunnel starts.
* Close reasons added: `connectTimeout` (3 s), `connectFailed`, `socketClosed`, `socketError`, `frame`, `badEndpoint`.

* `directory.decodeMessage` (stateless, handle 0) + payload = one `directory` stream message (postcard
  `DirectoryMessage`): its serde JSON (`{"snapshot": {...}}` / `{"change": {...}}`); error `malformed`.
* `directory.applyHostDirectory {hostId}` + payload = one `directory` stream message (postcard): sets the chat
  sessions and terminals of that Host's cached workspaces (`{changed}`; error `malformed`). A workspace whose epoch differs from
  the cached one is skipped. `directory.snapshot` lists them as `workspaces[].chats` and `workspaces[].terminals`
  (`DirectoryTerminal` JSON: `paneId`, `tabId`, `title`, `state`, `sessionEpoch`, `lastActivityAt`; always present,
  possibly empty), and the sealed blob keeps them (optional `chats` and `terminals` keys, no version bump), so the sessions list renders from memory. Metadata only.
* `terminal.decode` (stateless, handle 0) + payload = one Host `terminal` stream message (postcard
  `TerminalHostMessage`), as flat little-endian `u32` words plus a UTF-8 blob. It returns no records, so the record
  order rule above does not apply to it; error `malformed`. The result is the status byte, three zero pad
  bytes, then the buffer, so the words start at byte 4 of the call result and `new Uint32Array(buf.buffer,
  buf.byteOffset + 4, n)` needs no copy (`n` = word 1 + 2). Words 0 and 1 are the kind and the number of words
  after them; the blob starts right behind the last word. 64-bit values are two words, low first. A string is
  `offset, length` into the blob; an optional string is `set, offset, length`. Colours: `0` default,
  `1<<24 | index`, `2<<24 | 0xRRGGBB`, `3<<24` none. Cells are two words: the glyph (a scalar value; `0`
  for an empty spacer; `1<<31 | blob offset` for text of several scalars) and `style | width<<16 | blob
  length<<18`. State is eight words: active (0 normal, 1 alternate), cursor x, cursor y, cursor shape (0
  block, 1 underline, 2 bar), blinking, modes (`MODE_*` bits of `terminal_wire`), mouse tracking, mouse
  encoding. A style table is `count`, then five words per style (fg, bg, underline colour, `flags |
  underline<<8`, link = index + 1 or 0), then `linkCount` and two strings (id, uri) per link. A colour list
  is `count` then `index, 0xRRGGBB` pairs.
  Kinds: `1` snapshot: seq (2), cols, rows, state (8), title (3), cwd (3), colours, styles, then for the
  normal and the alternate buffer `lines`, `lines` wrapped flags and `lines * cols` dense cells.
  `2` delta: seq (2), a presence word (bits: 0 state, 1 title, 2 colours, 3 cwd, 4 normal, 5 alternate), the
  present items in the order state, title (3), colours, cwd (3), the style table, then per present buffer
  `dropFront`, `lines`, `rowCount` and per row `index`, `wrapped`, `segmentCount` and per segment `col`,
  `length`, `length` cells. Apply: drop `dropFront` lines from the front, set the line count to `lines` (new
  lines are complete rows, in order), overwrite the segment cells. `3` exit: seq (2), has code, code. `4`
  control: seq (2), version (2), controlled. `5` resync: reason (0 gap, 1 staleCursor, 2 workspaceEpochChanged,
  3 runtimeChanged, 4 sessionEpochChanged, 5 profileChanged, 6 subscriberOverflow, 7 watchOverflow, 8
  snapshotInvalid, 9 assemblyTimeout); a fresh snapshot follows. `6` lease: version (2), expiresInMs, nextInputSeq
  (2), nextResizeSeq (2). `7` released. `8` inputAck: inputSeq (2), accepted. `9` resizeAck: resizeSeq (2),
  cols, rows. `10` error: code string (`CONTROL_REQUIRED`, ...). Replies (6 to 10) answer client messages in order.
* `terminal.encode {kind, ...}` (stateless): `input {inputSeq}` + payload = the bytes (1 to 16384), `resize
  {resizeSeq, cols, rows}`, `claim`, `renew`, `release`. The result is the postcard `TerminalClientMessage`; send it
  with `tunnel.send` on the terminal stream. OPEN and a first `claim` may be sent back to back; the Host holds
  the claim until the snapshot is out. There is no ack message: credit is the acknowledgement.
* Message 4 (the Host's first transport message) is a postcard `HostGreeting`, not a frame batch.

Directory: `directory.new {accountId, deviceId, pair?}`; `directory.open {accountId, deviceId, minKeyId}`;
`directory.applySession` (payload = the 200 response body), `applyReadyState {state}`,
`applyEvent {name, data}` (all return `{effect: unchanged | changed | revoked | pairRevoked}`), `setHostName`,
`setWorkspaceName`, `snapshot` (`{wiped, pair, hosts}`; `pair` = `null` or `{pairId, epoch, partnerName,
partnerKind, hostId, hostFingerprint}`; Hosts each with `pinMismatch`, `pinFingerprint`, while mismatched
`pendingFingerprint`, and `access` = `{preset, capabilities}` when known), `wipe` (returns `{pair}` for the next
`directory.new`), `seal`.

Pairing (`docs/specs/pairing.md` §5, `src/directory.rs`). This device is the **viewer**: it shows the code, runs
the CPace exchange and verifies the sharer's key confirmation. The directory lists **only the pair partner's
Host** and pins its key **only from a verified `hostConfirm`**, never from the server. The core does no HTTP:
each result names the call the platform makes.

* `pair.parseCode {input}` (stateless): a typed code (case, `-`, spaces, `O/I/L` mix-ups) → `{code, display}`;
  error `invalidCode`.
* `directory.pairCodeNew {deviceFingerprint, viewerHostFingerprint?, name, hostId?, nowMs}` → `{code, display,
  request: {sid, ya, name, hostId}, expiresAt}` (hex; `expiresAt`: decimal Unix ms string, `nowMs` + 10 minutes;
  `hostId` null unless a desktop with an embedded Host; bad `name` is `badArgs`). Generates a code from the OS
  CSPRNG and CPace exchange 1, and holds both in memory (never in `seal`); a new call replaces them. The
  platform sends `POST /remote/pair/codes` with `request` (Device auth); when that fails it calls
  `directory.pairCodeCancel`. `viewerHostFingerprint` only on a desktop with an embedded Host.
* `directory.pairCodeCancel` -> `{cancelled}`; wipes the code, and when `cancelled` is true the platform sends
  `DELETE /remote/pair/codes`.
* `directory.pairCodeState {nowMs}` -> `{open: false}` or `{open: true, code, display, expiresAt, exchange}`
  (`exchange` 1..3); an expired code is wiped.
* `directory.applyPairCreated {data, nowMs}` (`data` = the `pair.created` device-feed event) -> `{outcome, ...}`:
  * `{outcome: "ignored"}`: the event's `sid` is not the current exchange's (stale or missing), or it is for the
    pair already adopted. Nothing changed.
  * `{outcome: "paired", pairId, epoch, partnerName, partnerKind, hostId, hostFingerprint,
    partnerDeviceFingerprint, confirm: {pairId, deviceConfirm}}`: `hostConfirm` verified, the sharer's Host key
    pinned, the code wiped. The platform sends `POST /remote/pair/confirm` with `confirm`. Fingerprints are hex
    (the device key is 64 zeros for a CLI sharer); a desktop viewer passes the fingerprints to its own Host with
    `pair.trust`.
  * `{outcome: "retry", exchange, message: "The code did not match", code, display, expiresAt, retry: {sid,
    ya}}`: wrong confirmation (or a malformed `yb`) on exchange 1 or 2. The code stays on screen; the platform
    sends `PUT /remote/pair/codes` with `retry` (which also revokes the failed pair on the server).
  * `{outcome: "failed", reason: "exhausted", message: "The code did not match. Generate a new code."}`: wrong
    confirmation on exchange 3. The code is wiped; the platform sends `DELETE /remote/pair`.
  * Error `proofMismatch`: no held or an expired code, or a malformed event or member (the code is wiped); the
    platform sends `DELETE /remote/pair` and asks for a new code.
  `applyEvent` ignores `pair.created`.
* `directory.trustPair {pairId, epoch, hostFingerprint?}` (desktop only) -> `{effect}`: the pair as the desktop's
  own Host verified it (`PairView` from `pair.changed` over local IPC). The partner Host id is learned from the
  first server entry reporting that key. Within one pair a known key is never dropped.
* The session's `pair` is authoritative: `null`/absent or another `pairId` ends ours (`pairRevoked`), as does
  the feed event `pair.revoked` with our `pairId` (`directory.applyEvent`). On `pairRevoked` close the tunnels
  and races to that Host (the relay closes the circuits too) and store the directory.
* A different key reported for the partner Host sets `pinMismatch`/`pendingFingerprint` and is never adopted
  (no `acceptHostKey`): `tunnel.new` fails `hostKeyChanged`; the remedy is pairing again.
* Access: the session's `preset` + `capabilities` per Host, and the Host's `access.changed` on the `directory`
  stream (`directory.applyHostDirectory`, `{changed: true}`) update `hosts[].access` without touching the
  tunnel. The blob keeps the pair and access (optional keys, no version bump; pre-pairing `pins` are ignored).
* Secret args: the code travels in `args` of `pair.parseCode`; the core wipes its copies (the WASM `call` takes `args` by value) and the JS wrapper wipes the encoded args.

Device identity (stateless, handle 0; the core has no RNG, so the platform supplies the seed bytes).
`accountId` and `deviceId` are 32 hex chars. The seed blob is the 97-byte `tunnel.new` payload and goes to the
platform's secure storage (Keychain/Keystore; web: IndexedDB wrapped by a non-extractable WebCrypto key); the
bundle is public and can always be re-derived from it.

* `device.create {accountId, deviceId, random}`: `random` = at least 192 hex chars (96 platform random bytes, the
  first 96 are used; `args` holds seed material, so wipe your copy of it). Result = record list (like the link
  ops): record 1 = JSON `{bundle, fingerprint}` (`bundle` = `SignedBundle` JSON, `fingerprint` = hex 64), record 2
  = the seed blob (`0x02 | ed25519 seed | ML-DSA-65 seed | channel seed`; a blob with another tag is `badIdentity`).
* `device.bundle {accountId, deviceId}` + seed blob: `{bundle, fingerprint}`, equal to what `create` returned.
* `device.signRegistration {accountId, deviceId, challenge}` + seed blob: `{signature}` (hex 6746 = composite Ed25519 + ML-DSA-65, 3373 bytes), over
  the registration message for step 2 of `POST /remote/devices` (`deviceId` is needed because the fingerprint in
  the message covers it). `challenge` = hex 64 from step 1.

The core wipes every seed copy it owns (`Zeroizing`); wipe the payload and `args` buffers as for `tunnel.new`.
Errors: `badArgs` (shape, hex, too little random), `badIdentity` (wrong blob or ids).

## Token refresh and liveness

* `tokenRefreshNeeded` fires at `max(now + remaining/2, expiry - refreshLeadMs)` (default lead 60 s,
  so a 300 s device token is refreshed after 240 s) and never twice within `minRefreshIntervalMs`
  (default 30 s). A failed refresh is asked again after that interval until the token expires.
* While Ready, `silenceMs` (default 8000, 0 = off) without any relay frame emits `stale` (`silentMs`),
  closes the socket and reports `disconnected` with cause `silence`; the usual backoff reconnect
  follows. The relay sends `authority.fresh` to device links every 2 s, so a healthy link is never
  silent that long. `link.lastServerFrame` lets the platform bound how stale the last
  authorization confirmation is, for example to gate sensitive actions.

## Keys and nonces

Raw key bytes never go through JSON. They are the platform's, per call, and the core copies them into
a zeroizing `Key` for the duration of the call:

* `directory.seal` payload: `key_id u32 BE | key[32] | nonce[24]` (fresh random nonce per seal).
* `directory.open` payload: `n u8 | n x (key_id u32 BE | key[32]) | blob` (several keys during rotation).

Callers must zero their key buffers right after the call: the JS wrapper and the Kotlin module
wipe the payload of `directory.seal` / `directory.open` for you (so build a fresh payload per call),
and the JNI layer and the core wipe their own copies. Swift cannot wipe the `Data` copy the Expo
bridge makes, so on iOS only the JS array and the core's copy are cleared. The WASM `call` takes its payload by value and wipes the copy in
linear memory itself, so the web key lives in the worker only for the duration of the call.

`tunnel.new` and the `device.*` operations take the identity seed blob as payload like the keys above: the JS wrapper, the JNI layer and the
WASM core wipe their copies, and a C or Swift caller must wipe its own buffer (the C ABI only borrows it).

Reassembly memory: unfinished logical messages are capped at 4 MiB per tunnel over all streams
(`MAX_REASSEMBLY`, the same `StreamTable` on the Host and here); beyond it the tunnel closes with `protocol`.

Handles are process-global: every caller in the process (every worker, module or script sharing the
library) can use or free any handle, so all of them must be in one trust domain. Do not load the
library into a process that runs untrusted code.

Where each platform keeps the key (not implemented here): iOS, a random 32-byte key in the Keychain
(`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), read just before seal/open; Android, a random
key wrapped by a non-exportable AndroidKeyStore AES-GCM key, unwrapped just before seal/open; web, a
non-extractable WebCrypto wrapping key (IndexedDB) around the 32-byte key, unwrapped in the worker just
before the call. Overwrite the key buffer after the call. On logout/revoke: destroy the key, raise
`min_key_id`, call `directory.wipe` and `free`.

## Vectors

`test-vectors/relay-frames.json` (see `PROVENANCE.md`) and `test-vectors/core-scenarios.json`
(owned here) run through `call` in `tests/shared_vectors.rs` (via the C ABI) and
`packages/remote-core-wasm/test/vectors.test.mjs`. The seal output in the scenarios is a golden value
produced by this core (XChaCha20-Poly1305), not an independent reference.
