# Identity, Host key pin, consent, revocation

## Device identity

One key set per install: a browser profile (not per tab), a phone, a desktop
install. Every tab opens its own tunnel with its own ephemeral keys.

- Created by the core: `device.create {accountId, deviceId, random}` returns a
  signed public bundle, its fingerprint (hex 64) and a 97-byte seed blob (tag `0x02`, Ed25519 + ML-DSA-65 + channel seeds)
  (`crates/lomi-remote-core/README.md`, "Device identity"). The platform stores
  the blob in Keychain / Keystore / (web) IndexedDB wrapped by a non-extractable
  WebCrypto key. The bundle can always be re-derived.
- The Noise static key of the device is the bundle's channel key
  (`lomi-remote-crypto/src/tunnel.rs`, `verify_device`).
- Registration, `POST /remote/devices` (account API, `auth-app/src/remote/api/devices.ts`,
  behind `REMOTE_DEVICES_ENABLED`), two steps:
  1. `{bundle}` returns `{challenge, expiresIn}`; challenge = 64 hex, 60 s, single use,
     bound to account and bundle fingerprint.
  2. `{bundle, challenge, signature}` returns `{device}` (idempotent). `signature` = 6746 hex (composite Ed25519 + ML-DSA-65, 3373 B) over CBOR `["lomi-remote/device-registration", challenge, account, fingerprint]`
     (`device.signRegistration`, `lomi-remote-crypto/src/identity.rs:144`).
  Body: a signed bundle is about 5.4 KB of JSON bytes (about 22 KB as number arrays), so auth-app must raise the old 4096-byte limit (32 KiB). Auth is the session route's: cookie (web) or bearer (desktop, mobile).
- `GET /remote/devices` and `DELETE /remote/devices/{id}` need account management rights.
  At most 16 devices per account. Authorization deadline (`expiresAt`, attested by the relay):
  web 12 h idle, sliding, never past the session; desktop and mobile = session expiry.

## Host key pin (trust on first use)

`crates/lomi-remote-core/src/directory.rs`. The Host's key is its Noise static key; its
fingerprint is element 7 of the prologue.

- The session response and `inventory.changed` may carry `hostFingerprint` and/or a signed
  `hostBundle`. The first value seen is pinned; an equal value changes nothing.
- A different value never replaces the pin. The Host shows `pinMismatch: true` in
  `directory.snapshot`; `directory.acceptHostKey {hostId, fingerprint}` pins the pending
  server value only when the displayed fingerprint equals it.
- `tunnel.new` takes the fingerprint from `directory.hostPin`, never from the server, and
  refuses to create a tunnel without a matching pin (`hostNotPinned`, `hostKeyChanged`,
  `pinMismatch`). The handshake itself fails on a different static key
  (`lomi-remote-crypto/src/tunnel.rs`, "Noise static pin mismatch").
- Pins survive `directory.wipe` (logout, revoke, lock): `directory.wipe` replies with the
  pins and `directory.new` takes them back (`pins`), so a new session after a logout does not
  give the server a fresh first contact; a different value stays pending until the owner types
  the displayed fingerprint. What the core cannot do is store them beyond the platform: the
  sealed blob and its key are destroyed at logout, so a platform that keeps no store of its own
  loses the pins when its process ends (desktop keeps them in memory for the process).
- First contact still trusts the server for the Host key. In `confirm` mode (the default) a
  server posing as the Host cannot get the real Host to approve a device, but it can talk to a
  brand-new device as the Host until the owner notices that the Host rejected the code. Compare
  the fingerprint shown on the Host with the one shown on the device to rule that out.
- Pins live apart from the Host list, are sealed with the directory (optional `pins` entry)
  and survive a Host leaving a snapshot. The sealed blob is XChaCha20-Poly1305,
  format version 2, magic `LRDR`, plaintext at most 1 MiB (`directory.rs:49-55`); the key
  stays on the platform and is destroyed on logout or revoke.

## Device consent on the Host

Pure policy in `crates/lomi-host/src/unix/tunnel_consent.rs`; grants in
`crates/lomi-host-store/src/device_grants.rs` (at most 16, `MAX_DEVICE_GRANTS`; a grant
stays valid only while the server confirmed it within 1 h, `SERVER_CONFIRMATION_TTL_MS`; a confirmation stamped in the future is invalid).
A grant has no short term: it lasts until revoked, expired by its authorization deadline,
or unconfirmed for 1 h.

Admission after message 3, first match wins:

1. No `READY` seen, other account, or authorization deadline passed: refuse.
2. Device list known and the device is not on it: refuse. List unknown (server flag off,
   unreadable): only a device with a valid stored grant passes.
3. `hello` auth epoch, Host access epoch or runtime generation differ: `StaleEpoch`
   with the current values; the client retries once on a new circuit.
4. Valid grant: welcome. Control only if control was confirmed on the Host and the account
   ceiling allows it.
5. New device, store full: refuse, owner notice.
6. New device, mode `auto` (opt-in; the default is `confirm`, see `device_mode`): grant stored read-only, welcome at
   read level, owner notice.
7. New device, mode `confirm` (default; an owner choice saved earlier wins): `ApprovalPending`
   with the Host's SAS reveal (the device derives the confirmation code) and a 120 s deadline;
   approval stores a grant with control confirmed.

### D5: read now, control after a typed code

In `auto` mode a new device reads at once. The first control action (terminal control or
manage, file write, Git write or network, `chat.send`, chat permission edits; the eight
control-only capabilities in `tunnel_authz.rs:47`) makes the Host send a `Control` frame
(frame type 6, stream 0, `HostGreeting::ControlPending {reveal, deadlineMs}`). The client
derives the code from the reveal and shows it; the owner types it on the Host (`lomiremote devices
approve CODE` or the TUI). A reveal that does not match the commitment from handshake
message 2 closes the tunnel (`codeMismatch`). On approval the grant records `control_confirmed_at` and the
device's live tunnels become control tunnels.

The code is 6 digits from a commit-then-reveal SAS ([tunnel.md](tunnel.md), "Confirmation
code"): it depends on the handshake hash, a device value and a Host secret that the Host reveals
only after the device's last handshake message, so it binds one tunnel and neither the server
nor the last writer can choose it. Each handshake gives a fresh code, so guessing is online and
bounded (`tunnel_consent.rs`): 3 open approvals and 10 prompts per hour per account, at most 3
prompts an hour per device (a newer prompt of a device replaces its older one, so the owner
compares against the newest), 5 wrong codes in 10 min lock `approve` for 60 s and deny what
waits; control prompts also wait 120 s. When the budget is used up a claim gets
`RESOURCE_EXHAUSTED` (retryable).

CLI: `lomiremote devices list|approve|deny|revoke|mode [auto|confirm]`
(`crates/lomiremote/src/devices.rs`).

### One authorization function

`tunnel_authz.rs` checks every rpc request, stream open and control message in this order:
grant validity, workspace sharing, workspace ceiling, device control level, local consent.
An unknown and an unshared workspace are indistinguishable (`WORKSPACE_UNSHARED`).
The view (grant, shared workspaces) is at most about 1 s old (`VIEW_TTL`) or refreshed when
the Host projection revision moves; a stream whose workspace is unshared is reset with 404.
The request envelope carries `workspaceId`; a call whose own context names another
workspace is denied.

## Revocation

1. Owner revokes a device (`DELETE /remote/devices/{id}`, `lomiremote devices revoke`) or a Host.
2. The API writes the revocation and a new epoch in one transaction and appends to the
   authorization event log.
3. The relay polls the log (default 500 ms) and: closes the device's circuits and link
   (`revoked` event, close 1008); tells the account's Hosts `device.revoked {deviceId,
   fingerprint?}`; for `host.revoked` closes the Host link.
4. The Host removes the grant and closes that device's tunnels, direct ones too
   (`close_where("deviceRevoked")`, `uplink.rs:apply_device`).
5. The client core clears state on `revoked`; the platform destroys the directory key.

`devices.changed {seq, deviceId, fingerprint, clientClass, authEpoch, expiresAt}` goes to
Hosts only: a new registration, a key or epoch change, or an authorization deadline that
moves earlier (any amount) or later by more than 1 hour. The Host treats the deadline as an
upper bound and closes the tunnel when it passes.

Safeguards against a lost event (none depends on a single event):

- Relay forwards `DATA` only while its authorization feed is confirmed within 5 s
  (`stale_authority` otherwise).
- `authority.fresh` every 2 s to every link; the Host closes all tunnels, direct included,
  after 8 s without it (`TUNNEL_FRESH_MAX`, `uplink.rs`). A device link silent for 8 s is
  closed and reconnected by the core (`silenceMs`).
- On every uplink connect the Host reconciles grants with the full device list in `READY`.
- Every `circuit.open` re-reads the device registration at the API.
