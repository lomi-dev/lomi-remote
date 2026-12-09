# Device pairing

Contract for Lomi Remote 0.9 (desktop `v0.9.0`, mobile `v1.0.0`, Host `v0.5.0`).
Plan: `remote-pairing/` (sibling of this repository), decisions D1–D10 approved
2026-12-06, direction reversed 2026-12-07 (`remote-pairing/08-odwrocenie-kierunku.md`: the device
that gets access shows the code, the device that shares types it). Where the plan and this file
differ, this file wins ([Differences from the plan](#differences-from-the-plan)).

Rust types: `crates/lomi-remote-protocol/src/pairing.rs` (re-exported from the
crate root). Every `json <Type>` block below is decoded into that Rust type by
`crates/lomi-remote-protocol/tests/pairing_spec_examples.rs`; JSON Schemas and
TypeScript declarations are generated into `contracts/` and
`packages/remote-contracts/generated/`.

Conventions: `DecimalU64` values (epochs, versions, times) are decimal strings;
times are Unix milliseconds. Fingerprints, CPace messages and confirmations are lowercase
hex characters. Field names are camelCase. Unknown fields are rejected.

## 1. Concepts

- **Device**: a signed-in Lomi install on the account. Kinds
  (`PairMemberKind`): `desktop`, `host` (the `lomiremote` CLI), `mobile`, `web`.
- **Pair**: exactly two devices of one account. An account has at most one
  active pair (R2), enforced by a unique index.
- **Slot**: `1` is the **sharer** (it has a Host and redeems the code), `2` the
  **viewer** (it creates and shows the code).
- **Access**: one direction "B shows its workspaces to A with these
  capabilities" (`PairAccess`). At most two per pair (1→2, 2→1). Only the
  sharing device creates, changes or removes it, on its own Host (R4).
- **Code**: a one-time 8-symbol code shown by the viewing device, valid 10
  minutes (D2).

| Kind | Can share (has a Host) | Can view |
|---|---|---|
| `desktop` | yes (embedded Host) | yes |
| `host` | yes | no |
| `mobile` | no | yes |
| `web` | no | yes |

A pair is valid when the code's creator (the viewer) can view and the redeemer
(the sharer) can share (`PairMemberKind::may_pair(creator, redeemer)`): the
creator is `desktop`, `mobile` or `web`, the redeemer `desktop` or `host`, and
they are not the same install (a desktop cannot redeem its own code, nor can
its own Host). Reverse access (2→1) exists only when both are desktops.

## 2. Decisions (D1–D10, approved 2026-12-06)

| ID | Decision |
|---|---|
| D1 | The code is always shown by the **viewing** device (desktop, web or mobile: "Connect a device") and typed on the sharing one (desktop or CLI: "I have a code"), which chooses the access preset in the same step. |
| D2 | 8 symbols `XXXX-XXXX`, typed, valid 10 minutes, single use. |
| D3 | A `web` member expires 30 days after its last use (instead of 12 h); expiry dissolves the pair (`revokedBy: "expiry"`). |
| D4 | Superseded by D20 (2026-12-09): no check value; CPace key confirmation (§5.5) proves that no key was swapped. |
| D5 | No per-connection consent (`confirm`/`auto` and 6-digit approvals are removed): pairing is the consent; disconnecting is immediate. |
| D6 | Variant B: with `workspace.open` (presets `work`, `full`) the viewer may reopen one of the sharing Host's recent workspaces (`workspace.recent`, `workspace.open`, §9.2). Never a path, never a folder browser. Only the owner closes a workspace, locally. |
| D7 | A closed desktop shares nothing; while it shares, the system does not sleep (as today). |
| D8 | Disconnecting from auth.lomi.dev requires a sign-in at most 15 minutes old (`REAUTH_REQUIRED`). |
| D9 | Mobile version `1.0.0`; `buildNumber`/`versionCode` only grow. |
| D10 | `mobile-app feat/mobile-remote-complete` and `auth-app fix/mobile-me-retired-function` are merged to `main` before E1/E2. |
| Extra | The device name is editable (Settings → Remote → "Name of this device"; `PATCH /remote/devices/me`). |

## 3. Trust model

- **The Host is the source of truth for access.** Access B→A lives in B's Host
  store (`lomi-host-store`). The server keeps a mirror (`remote_pair_access`)
  for UI lists and inventory filtering. A compromised server can remove access
  (disconnect) but cannot grant it: a Host admits a channel only with its own
  local access record.
- **The server is the source of truth for the pair.** A Host admits a circuit
  only if it holds access for that device **and** the relay attestation of the
  circuit names the active `pairId` (§8.3). Disconnecting on the server is
  therefore immediate, even when the Host is offline.
- **The code binds the keys.** The code is generated on the viewing device and
  never leaves the two devices. The devices run CPace, a password-authenticated
  key exchange, over the code (§5): the server and relay only carry the two
  CPace messages and two key confirmations, none of which lets anyone test a
  candidate code offline. A malicious server can only guess online: one guess
  per exchange (probability 2^-40), at most 3 exchanges per code, and a wrong
  guess shows "The code did not match" on the devices. The confirmations cover
  all four key fingerprints, so the server cannot swap a key without the code.
  The sharing Host grants access only after it verified the viewer's
  confirmation; a pair without it dissolves after 10 minutes.

## 4. Data model (auth-app, Postgres)

Additive migration, names without version suffixes.

```sql
CREATE TABLE remote_pair (
  id            uuid PRIMARY KEY,
  "accountId"   uuid NOT NULL REFERENCES remote_account_identity(id),
  epoch         bigint NOT NULL DEFAULT 1 CHECK (epoch > 0),  -- +1 on every access change and on revocation
  "createdAt"   timestamptz NOT NULL DEFAULT clock_timestamp(),
  "revokedAt"   timestamptz,
  "revokedBy"   text CHECK ("revokedBy" IN ('device','account','signout','expiry')),
  CHECK (("revokedAt" IS NULL) = ("revokedBy" IS NULL))
);
CREATE UNIQUE INDEX remote_pair_one_active ON remote_pair("accountId") WHERE "revokedAt" IS NULL;

CREATE TABLE remote_pair_member (
  "pairId"            uuid NOT NULL REFERENCES remote_pair(id),
  slot                smallint NOT NULL CHECK (slot IN (1,2)),
  kind                text NOT NULL CHECK (kind IN ('desktop','host','mobile','web')),
  "deviceId"          uuid,           -- remote_device.id (desktop/mobile/web)
  "hostId"            uuid,           -- host identity (host; desktop when it has an embedded Host identity)
  name                text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
  "deviceFingerprint" bytea CHECK (octet_length("deviceFingerprint") = 32),
  "hostFingerprint"   bytea CHECK (octet_length("hostFingerprint") = 32),
  "lastSeenAt"        timestamptz,
  PRIMARY KEY ("pairId", slot),
  CHECK ((kind = 'host'           AND "hostId" IS NOT NULL AND "deviceId" IS NULL)
      OR (kind IN ('mobile','web') AND "deviceId" IS NOT NULL AND "hostId" IS NULL)
      OR (kind = 'desktop'        AND "deviceId" IS NOT NULL)),
  CHECK (("deviceId" IS NULL) = ("deviceFingerprint" IS NULL)),
  CHECK (("hostId" IS NULL) = ("hostFingerprint" IS NULL)),
  CHECK (slot = 2 OR "hostId" IS NOT NULL)   -- the sharer (slot 1) always has a Host
);

-- One open code per account. The server stores only CPace messages, never the code.
-- Created by the viewer; one row per code, up to 3 exchanges (§5.6).
CREATE TABLE remote_pair_code (
  id                uuid PRIMARY KEY,
  "accountId"       uuid NOT NULL REFERENCES remote_account_identity(id) ON DELETE CASCADE,
  "creatorDeviceId" uuid NOT NULL,    -- the viewer's remote_device
  "creatorHostId"   uuid,             -- set when the viewer is a desktop with a Host identity
  "creatorName"     text NOT NULL,
  sid               bytea NOT NULL CHECK (octet_length(sid) = 16),   -- current exchange
  ya                bytea NOT NULL CHECK (octet_length(ya) = 32),
  exchange          smallint NOT NULL DEFAULT 1 CHECK (exchange BETWEEN 1 AND 3),
  "pairId"          uuid,             -- set by the first open of the current exchange
  yb                bytea CHECK (octet_length(yb) = 32),             -- set by redeem
  "hostConfirm"     bytea CHECK (octet_length("hostConfirm") = 32),  -- set by redeem
  "createdAt"       timestamptz NOT NULL DEFAULT clock_timestamp(),
  "expiresAt"       timestamptz NOT NULL,          -- createdAt + 10 min, not extended by exchanges
  "consumedAt"      timestamptz,
  "consumedBy"      text CHECK ("consumedBy" IN ('confirmed','cancelled','replaced','exhausted','revoked')),
  CHECK (("consumedAt" IS NULL) = ("consumedBy" IS NULL)),
  CHECK ((yb IS NULL) = ("hostConfirm" IS NULL))
);
CREATE UNIQUE INDEX remote_pair_code_one_open ON remote_pair_code("accountId") WHERE "consumedAt" IS NULL;

-- Mirror of the Hosts' access records.
CREATE TABLE remote_pair_access (
  "pairId"      uuid NOT NULL REFERENCES remote_pair(id),
  "fromSlot"    smallint NOT NULL CHECK ("fromSlot" IN (1,2)),
  "toSlot"      smallint NOT NULL CHECK ("toSlot" IN (1,2) AND "toSlot" <> "fromSlot"),
  preset        text NOT NULL CHECK (preset IN ('view','work','full','custom')),
  capabilities  text[] NOT NULL,
  version       bigint NOT NULL CHECK (version > 0),
  "updatedAt"   timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY ("pairId", "fromSlot")
);

ALTER TABLE remote_device ADD COLUMN name text CHECK (char_length(name) BETWEEN 1 AND 40);
```

- `authorization_event.kind` CHECK gains `pair.created`, `pair.revoked`,
  `pair.access_changed` (verify the CHECK also lists `devices.changed`, emitted
  by `202611280001_device_list_events`). Payloads stay ≤ 1024 bytes.
- Revoking a member's `remote_device`, its Host authorization, or
  `account.revoked_all` revokes the pair in the same transaction with
  `revokedBy = 'signout'` and emits `pair.revoked`.
- D3: a pair with a `web` member whose `remote_device."lastSeenAt"` is older
  than 30 days is revoked with `revokedBy = 'expiry'` (checked on every pair
  read and attestation, plus a periodic sweep). Web device expiry in
  `remote_device."expiresAt"` follows the same 30 days while the device is a
  pair member.
- `MAX_DEVICES_PER_ACCOUNT = 16` stays: it limits signed-in installs, not pairs.
- Revoked pairs and their rows are kept (audit); only the active pair matters.

## 5. Code cryptography

Implementation: `lomi-remote-crypto::pairing` and `lomi-remote-crypto::cpace`,
used by the Host and the desktop in Rust, by remote-web through the core WASM,
by mobile through the vendored module. Vectors: `contracts/pairing-vectors.json`,
generated and checked by `crates/lomi-remote-protocol/tests/pairing_vectors.rs`
(`LOMI_WRITE_PAIRING_VECTORS=1` regenerates). Every implementation must
reproduce every field of every case and every `parse` entry. The CPace
primitive is also checked against the ristretto255 vectors of the draft
(appendix B.3) in `lomi-remote-crypto`.

### 5.1 Format

- Alphabet (Crockford base32): `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
- Generation: 5 bytes from the OS CSPRNG = 40 bits, read most significant bit
  first, 5 bits per symbol, 8 symbols (`codeBytes` → `code` in the vectors).
- Canonical form: 8 uppercase symbols, no separator (`K7Q4M2XD`). Displayed as
  `K7Q4-M2XD`.
- Parsing user input: remove `-` and ASCII space, uppercase ASCII, map `O`→`0`,
  `I`→`1`, `L`→`1`; the result must be 8 alphabet symbols, otherwise invalid
  (`U`, other dashes, other characters are invalid). See `parse` in the vectors.
- The code is kept only in memory on the viewing device (core) for 10 minutes
  and is wiped (zeroize) when paired, cancelled, replaced, exhausted or expired.
  The sharer's Host holds the typed code only for the duration of `pair.redeem`.

### 5.2 Entry

The code has no other carrier than the typed characters: the viewer shows it as
`XXXX-XXXX` and the sharer's owner types it. Every client parser applies the
§5.1 normalization to what was typed.

### 5.3 Fingerprints

A fingerprint is `SHA-256(canonical SignedBundle)` (`lomi-remote-crypto`
`identity.rs` `fingerprint()`), 32 raw bytes in the transcript, 64 lowercase
hex on the wire. A missing fingerprint is 32 zero bytes (`NONE`).

| Symbol | Whose key |
|---|---|
| `hostFp` | sharer's Host (embedded desktop Host or CLI Host) |
| `sharerDeviceFp` | sharer's device (desktop `remote_device`), `NONE` for the CLI |
| `deviceFp` | viewer's device (`remote_device`) |
| `viewerHostFp` | viewer's embedded Host (desktop with a Host identity), else `NONE` |

### 5.4 CPace

CPace as specified in `draft-irtf-cfrg-cpace-21`, ciphersuite
`CPACE-RISTR255-SHA512` (group ristretto255, hash SHA-512), initiator-responder
mode, empty associated data (`ADa = ADb = ""`). The viewer (V) is the
initiator, the sharer's Host (S) the responder.

```
PRS = ASCII(canonical code)                          (8 bytes)
CI  = "lomi-pair-v1" ‖ accountId                     (12 + 16 raw UUID bytes)
sid = 16 random bytes, fresh for every exchange (chosen by V)

g    = ristretto255 element_derivation(SHA-512(generator_string("CPaceRistretto255", PRS, CI, sid, 128)))
V:   ya = random scalar, Ya = encode(ya·g)
S:   yb = random scalar, Yb = encode(yb·g)
K    = scalar_mult_vfy(ya, Yb) = scalar_mult_vfy(yb, Ya)  (abort if decoding fails or K = identity)
ISK  = SHA-512(lv_cat("CPaceRistretto255_ISK", sid, K) ‖ lv_cat(Ya, "") ‖ lv_cat(Yb, ""))   (64 bytes)
```

Scalars are 64 bytes from the OS CSPRNG reduced mod the group order. Received
`Ya`/`Yb` must be 32 bytes that decode to a ristretto255 element other than
the identity, otherwise the exchange fails like a wrong code. The scalars,
`K`, `ISK` and the code are wiped after use; `ISK` is never stored, logged or
used for anything but the two confirmations (no tunnel keys).

### 5.5 Key confirmation

```
T              = sid ‖ Ya ‖ Yb ‖ hostFp ‖ sharerDeviceFp ‖ deviceFp ‖ viewerHostFp ‖ pairId
                 (16 + 32 + 32 + 4·32 + 16 = 224 bytes; pairId = 16 raw UUID bytes)
hostConfirm    = HMAC-SHA256(ISK, "lomi-pair-confirm-host"   ‖ SHA-256(T))
deviceConfirm  = HMAC-SHA256(ISK, "lomi-pair-confirm-device" ‖ SHA-256(T))
```

Every field has a fixed length, so `T` is unambiguous. Each side puts its
**own** fingerprints from its local identity into `T` and the partner's as the
server delivered them; a swapped fingerprint, `Ya`, `Yb`, `sid` or `pairId`
gives different transcripts and the confirmation fails. Confirmations are
compared in constant time. Labels are ASCII without terminator.

Who verifies what:

- The **viewer** generates the code and the first exchange (`sid`, `ya`, `Ya`)
  and creates the code (`POST /remote/pair/codes`, §7.1). On `pair.created`
  (§8.2) for its current `sid` it computes `ISK` from `Yb` and verifies
  `hostConfirm` over the sharer's fingerprints in the event. On success it pins
  the sharer's Host fingerprint (the Host bundle later delivered by
  `/remote/session` is accepted only if it hashes to it), wipes the code and
  sends `deviceConfirm` (`POST /remote/pair/confirm`, §7.5). A desktop viewer
  then hands the sharer's fingerprints to its own Host with `pair.trust` (§10).
- The **sharer's Host**, given the code its owner typed, fetches the open
  exchange (`POST /remote/pair/codes/open`, §7.3: `sid`, `Ya`, `pairId` and the
  viewer's fingerprints from the server's own records), computes `Yb`, `ISK`
  and `hostConfirm`, and redeems (`POST /remote/pair/redeem`, §7.4). It stores
  the pair with the chosen access **pending**, the viewer's fingerprints, and
  the expected `deviceConfirm`; `ISK` and the code are wiped. On
  `pair.confirmed` (§8.1) with a matching `deviceConfirm` it pins the viewer's
  keys, turns the pending access into `outgoing`, applies it and publishes the
  mirror (§7.8). A wrong `deviceConfirm` → `DELETE /remote/pair`. A pair not
  confirmed within 10 minutes of the redeem is dissolved by the Host
  (`DELETE /remote/pair`, local record forgotten), also after a Host restart.
- **Reverse access** (desktop↔desktop): the sharer's Host verified `deviceFp`
  and `viewerHostFp`, the viewer verified `hostFp` and `sharerDeviceFp`, all
  four are in `T`. No new code is needed.

There is no check value to compare (D20, 2026-12-09): the confirmations
replace it.

### 5.6 Typos and exchange limit

The server cannot tell a wrong code from a right one, so a typo shows up only
when the viewer verifies `hostConfirm`. One code allows **3 exchanges** (D22):

1. Wrong `hostConfirm` (or a malformed `Yb`) on exchange 1 or 2: the viewer
   keeps the code on screen, generates a fresh `sid`, `ya`, `Ya` for the same
   code and sends them with `PUT /remote/pair/codes` (§7.2). The server revokes
   the pair from the failed exchange (`pair.revoked` to the sharer's Host,
   which reports "The code did not match") and the sharer's owner can type the
   code again.
2. Wrong `hostConfirm` on exchange 3: the viewer wipes the code, calls
   `DELETE /remote/pair` and shows "The code did not match. Generate a new
   code." The server also refuses a 4th exchange.

A malicious server therefore gets at most 3 online guesses per code
(probability 3·2^-40) against the viewer, which enforces the limit itself
(`ViewerExchange::finish` consumes the exchange). Against the sharer's Host each
guess costs one typing of the code by its owner; repeated "The code did not
match" with a code typed correctly is a sign of an attack. The limit of 10 new codes per hour per account stays.

## 6. Presets and capabilities

One function: `AccessPreset::capabilities()` (`pairing.rs`), tested by
`presets_map_to_the_spec_table`; the manifest lists the result under
`accessPresets`.

| Preset | Capabilities |
|---|---|
| `view` | `workspace.read terminal.observe files.read git.read chat.read` |
| `work` (default) | view + `terminal.control terminal.manage files.write git.write chat.send workspace.open` |
| `full` | work + `git.network git.execute chat.permissions.edit chat.permissions.full` |
| `custom` | any non-empty dependency-closed set ("Customize") |

- A named preset always carries exactly its set; anything else is `custom`
  (`PairAccess` rejects a mismatch).
- New capability `workspace.open` (depends on `workspace.read`); it is not in
  `CapabilitySet::control_with_workspace_tools()`.
- The Host chat level follows the access (`PairAccess::chat_level()`):
  view → `off` (chat stays readable through `chat.read`), work → `send`,
  full → `full`. The fixed `ChatLevel::Send` in the desktop goes away.
- auth-app `runtime.ts` capability registry gains `workspace.open`.

```json PairAccess
{"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}
```

## 7. HTTP API (auth-app, prefix `/remote`)

Errors use the existing `RemoteError` body; the status follows the code.
New codes: `PAIR_CODE_INVALID` (400), `PAIR_CODE_CANCELLED` (409), `PAIR_EXISTS` (409), `PAIR_KIND_INVALID`
(409), `REAUTH_REQUIRED` (401). Existing codes used: `INVALID_ARGUMENT` (400),
`AUTH_REQUIRED` (401), `SCOPE_DENIED` (403), `RESOURCE_NOT_FOUND` (404),
`REVISION_CONFLICT` (409), `RESOURCE_EXHAUSTED` (429, retryable),
`SERVICE_UNAVAILABLE` (503, retryable).

```json RemoteError
{"code": "PAIR_EXISTS", "message": "Account already has a device pair.", "retryable": false, "effect": "none", "details": {}}
```

Authentication classes:

| Class | Credential |
|---|---|
| Host | `Authorization: Bearer <host access token>` (as `/remote/hosts/{hostId}/heartbeat`) |
| Device | the `/remote/session` rules: `Authorization: Bearer` (desktop, mobile) or the `lomi_remote` cookie + `x-lomi-request: 1` + same origin (web); the device must be registered in `remote_device` and not revoked |
| Account | auth.lomi.dev account session cookie, `Origin` = the auth.lomi.dev origin, `x-lomi-request: 1` (CSRF) |

Successful responses are `200` with a JSON body. Every response is
`Cache-Control: no-store`.

### 7.1 `POST /remote/pair/codes` — create a code (Device)

Called by the viewing device after generating a code and its first exchange
(§5.4). `sid` is 16 bytes (32 hex), `ya` 32 bytes (64 hex). `hostId` is the
active Host of the account when the viewer is a desktop with an embedded Host
identity, else `null`; a non-desktop device with `hostId` → `INVALID_ARGUMENT`.
`name` becomes the viewer's member name and its `remote_device.name`.

```json PairCodeCreateParams
{"sid": "7e4b4791d6a8ef019b936c79fb7f2c57", "ya": "d40fb265a7abeaee7939d91a585fe59f7053f982c296ec413c624c669308f87a", "name": "iPhone", "hostId": null}
```

```json PairCodeCreateResult
{"expiresAt": "1765031834567"}
```

Rules, in one transaction holding the account lock: active pair → `PAIR_EXISTS`;
`hostId` not an active Host of the account → `INVALID_ARGUMENT`; more than 10
codes per hour per account → `RESOURCE_EXHAUSTED`. Any open code of the account
is consumed (`replaced`) and the new one stored with exchange 1 and
`expiresAt = now + 10 min`.

### 7.2 `PUT /remote/pair/codes` — next exchange (Device)

Called by the viewer after a failed key confirmation (§5.6) with a fresh
exchange for the same code.

```json PairCodeExchangeParams
{"sid": "2f8a0c51d3e94b7a86c1f0e2d4b6a809", "ya": "4c5b2e8a9d1f3b6c7e0a2d4f6b8c1e3a5d7f9b2c4e6a8d0f2b4c6e8a1d3f5b7c"}
```

```json PairCodeExchangeResult
{"exchange": 2, "expiresAt": "1765031834567"}
```

Rules, one transaction holding the account lock: the open code of the account
must have been created by this device, else `PAIR_CODE_INVALID`. If the current
exchange created a pair (`pairId` set and that pair active), the pair is
revoked (`revokedBy = 'device'`, `pair.revoked` as §7.9). Exchange 3 already
used → the code is consumed (`exhausted`), `PAIR_CODE_INVALID`. Otherwise
`sid`, `ya` replace the current exchange, `exchange` grows by 1, `pairId`,
`yb`, `hostConfirm` are cleared. `expiresAt` does not move. Not counted in the
10 codes per hour.

### 7.3 `POST /remote/pair/codes/open` — fetch the open exchange (Host)

Called by the sharing Host after its owner typed a code, before computing
anything. Body `{}`.

```json PairCodeOpenResult
{"sid": "7e4b4791d6a8ef019b936c79fb7f2c57", "ya": "d40fb265a7abeaee7939d91a585fe59f7053f982c296ec413c624c669308f87a", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "exchange": 1, "viewer": {"kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null}}
```

Rules, one transaction holding the account lock: active pair →
`PAIR_EXISTS`; no open, unexpired code → `PAIR_CODE_INVALID`, or
`PAIR_CODE_CANCELLED` when the newest code of the account was cancelled by
the viewer less than 10 minutes ago. The current exchange gets a fresh
`pairId` on its first open; later opens of the same exchange return the same
values. The viewer's fingerprints come from the server's own records
(`remote_device`, `host_identity`). The open itself grants nothing and changes
no limit.

### 7.4 `POST /remote/pair/redeem` — redeem (Host)

Called by the sharing Host with its CPace answer (§5.4) and confirmation (§5.5)
for the exchange it opened. `deviceId` is the sharer desktop's own
`remote_device` id (an active desktop device of the account), `null` for the
CLI (kind `host`). `name` becomes the sharer's member name.

```json PairRedeemParams
{"sid": "7e4b4791d6a8ef019b936c79fb7f2c57", "yb": "a8e1b6e4ecb8e0c8f3c6a6c1b0d4e2f7a9c3b5d7e1f3a5c7b9d1e3f5a7c9b1d3", "hostConfirm": "5658ec5f1da9eb6c343544adb317be8eaf0b96b4f1c00e909f53a723b37bdc8f", "name": "woro-server", "deviceId": null}
```

One transaction holding the account lock:

1. The open, unexpired code of the account whose current exchange has this
   `sid`, a `pairId` and no `yb` yet; otherwise `PAIR_CODE_INVALID` (a newer
   exchange, an expired, used or foreign code all look the same).
2. Active pair → `PAIR_EXISTS`.
3. Creator kind (the code's device kind) and redeemer kind (`desktop` if
   `deviceId`, else `host`) must satisfy `may_pair`, and the redeemer must not
   be the creator's device or Host → otherwise `PAIR_KIND_INVALID`. `deviceId`
   not an active desktop device of the account → `INVALID_ARGUMENT`.
4. Store `yb`, `hostConfirm` on the code (it stays open until confirmed),
   create `remote_pair` with `id = pairId` (epoch 1), slot 1 = redeemer
   (sharer) and slot 2 = code creator (viewer), both with fingerprints read
   from the server's own records, emit `pair.created` (carrying `sid`, `yb`
   and `hostConfirm` to the viewer device, §8.2).

```json PairRedeemResult
{
  "pair": {
    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60",
    "epoch": "1",
    "createdAt": "1765031300000",
    "you": 1,
    "members": [
      {"slot": 1, "kind": "host", "name": "woro-server", "deviceId": null, "hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "deviceFingerprint": null, "hostFingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332", "lastSeenAt": "1765031290000"},
      {"slot": 2, "kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null, "lastSeenAt": "1765031300000"}
    ],
    "access": []
  }
}
```

The Host checks that slot 2 of the answer has the fingerprints it put in `T`
(from the open); a difference is a failed pairing (`DELETE /remote/pair`).
`access` is empty until the sharer's Host verified `deviceConfirm` (§5.5) and
published its mirror (§7.8).

### 7.5 `POST /remote/pair/confirm` — key confirmation (Device)

Called by the viewer after it verified `hostConfirm`.

```json PairConfirmParams
{"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "deviceConfirm": "c38126864065a8ba262a5be09543c8d57a4ccd3d50d9a1d6c4548d115a39e08a"}
```

```json PairConfirmResult
{"confirmed": true}
```

Rules, one transaction holding the account lock: the caller is slot 2 of the
active pair with this `pairId`, and the open code of the account has this
`pairId` and a `yb`; otherwise `PAIR_CODE_INVALID`. The code is consumed
(`confirmed`) and `pair.confirmed` is emitted to the sharer's Host (§8.1). The
server does not check `deviceConfirm` and keeps it only in the
`pair.confirmed` event row (pruned with the event feed, like `sid`, `yb` and
`hostConfirm` in `pair.created`). None of these values lets anyone test a code
offline; the Host stores only SHA-256 of the expected `deviceConfirm`. The code's `expiresAt` is not checked here; the sharer's
Host dissolves a pair left unconfirmed for 10 minutes.

### 7.6 `DELETE /remote/pair/codes` — cancel (Device)

No body. Consumes the open code created by this device (`cancelled`); a pair
created from its current exchange and not yet confirmed is revoked
(`revokedBy = 'device'`).

```json PairCodeCancelResult
{"cancelled": true}
```

`cancelled` is `false` when there was no open code (idempotent).

### 7.7 `GET /remote/pair` — state (Host, Device or Account)

```json PairGetResult
{
  "pair": {
    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60",
    "epoch": "2",
    "createdAt": "1765031300000",
    "you": null,
    "members": [
      {"slot": 1, "kind": "host", "name": "woro-server", "deviceId": null, "hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "deviceFingerprint": null, "hostFingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332", "lastSeenAt": "1765031900000"},
      {"slot": 2, "kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null, "lastSeenAt": "1765031950000"}
    ],
    "access": [
      {"fromSlot": 1, "toSlot": 2, "access": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}, "version": "1765031301000", "updatedAt": "1765031301100"}
    ]
  }
}
```

`you` is the caller's slot, `null` for the account session. Without an active
pair: `{"pair": null}`. One SQL query (index on `accountId`). `lastSeenAt` is
the member's last relay link activity, at most minute precision.

### 7.8 `PUT /remote/pair/access` — publish the mirror (Host)

Only the Host of a member (`hostId` of slot *from*) may call it. `access:
null` removes the mirror. `version` is the Host's monotonic version (Unix ms of
the change, strictly increasing per Host).

```json PairAccessPutParams
{"toSlot": 2, "access": {"preset": "view", "capabilities": ["workspace.read", "terminal.observe", "files.read", "git.read", "chat.read"]}, "version": "1765032000000"}
```

```json PairAccessPutResult
{"epoch": "3", "access": {"fromSlot": 1, "toSlot": 2, "access": {"preset": "view", "capabilities": ["workspace.read", "terminal.observe", "files.read", "git.read", "chat.read"]}, "version": "1765032000000", "updatedAt": "1765032000050"}}
```

Rules: no active pair or the caller is not a member Host → `SCOPE_DENIED`;
`toSlot` equal to the caller's slot or of kind `host` → `INVALID_ARGUMENT`;
`version` not greater than the stored one → `REVISION_CONFLICT` with
`details: {"expectedRevision": <stored>, "actualRevision": <sent>}`. On success
the pair `epoch` grows by 1 and `pair.access_changed` is emitted.

### 7.9 `DELETE /remote/pair` — disconnect (Host, Device or Account)

No body. Revokes the active pair (`revokedBy`: `device` for a member Host or
device, `account` for the account session), consumes the open code (`revoked`) when it revokes a pair (without an active pair the open code stays, so a Host's retried unpair cannot kill a code the viewer is showing), grows the
epoch, emits `pair.revoked`. Idempotent: `revoked` is `false` when there was no
active pair. Account session: sign-in older than 15 minutes →
`REAUTH_REQUIRED` (D8). Not rate-limited.

```json PairDeleteResult
{"revoked": true}
```

### 7.10 `PATCH /remote/devices/me` — rename (Device)

```json DeviceRenameParams
{"name": "woro-macbook"}
```

```json DeviceRenameResult
{"deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "name": "woro-macbook"}
```

Name: 1–40 characters, no control characters, no leading/trailing whitespace
(`DeviceDisplayName`), else `INVALID_ARGUMENT`. Also updates the member name if
the device is in the active pair and emits `inventory.changed` for the partner
device. Default names: `gethostname()` without `.local`, lowercase
(`woro-macbook`); phone = model name (`iPhone`); browser =
`Przeglądarka · Safari`.

### 7.11 `POST /remote/session` — changes

- `hosts[]` contains **only** the partner's Host and only while the mirror has
  access partner→caller. Without a pair, or without that access, `hosts` is
  `[]`. A desktop never sees its own embedded Host here.
- Each `hosts[]` entry gains `SessionPairHost` fields:

```json SessionPairHost
{"name": "woro-server", "kind": "host", "preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}
```

- Top level gains `pair` (`null` without a pair):

```json SessionPairSummary
{"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "2", "you": 2, "partner": {"slot": 1, "kind": "host", "name": "woro-server", "lastSeenAt": "1765031900000"}}
```

Whole response (other fields unchanged):

```json
{
  "account": {"id": "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7"},
  "sessionExpiresAt": 1767623300000,
  "relay": {"token": "…", "expiresAt": 1765035500000},
  "pair": {"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "2", "you": 2, "partner": {"slot": 1, "kind": "host", "name": "woro-server", "lastSeenAt": "1765031900000"}},
  "hosts": [{
    "hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "online": true, "accessEpoch": "4", "runtimeGeneration": "7",
    "workspaces": [{"workspaceId": "11111111-1111-4111-8111-111111111111", "workspaceEpoch": "22222222-2222-4222-8222-222222222222"}],
    "hostBundle": {"bundle": {}, "signature": []}, "hostFingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332",
    "name": "woro-server", "kind": "host", "preset": "work",
    "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]
  }],
  "device": {"state": "registered", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f"}
}
```

Clients pin the partner Host key from the fingerprint they verified at pairing
(§5.5), never from this response alone; a `hostFingerprint` that differs from
the verified one is an error (no tunnel).

## 8. Relay

### 8.1 Feed events to Hosts

Delivered as the existing link frame `{"type": "EVENT", "name": <name>, "data": <data>}`
to each member Host (`subjectId` = its `hostId`). `seq` is the
`authorization_event.seq`.

`pair.created` — `you` is the receiving Host's slot; no key material (the sharer
Host already holds the result of its redeem; a viewer desktop's Host learns the
members and waits for `pair.trust`):

```json PairCreatedEvent
{"seq": "9120", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "you": 1, "partner": {"slot": 2, "kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null, "lastSeenAt": null}, "sid": null, "yb": null, "hostConfirm": null}
```

`pair.confirmed` — to the sharer's Host (slot 1) only, after the viewer's
`POST /remote/pair/confirm` (§7.5):

```json PairConfirmedEvent
{"seq": "9121", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "deviceConfirm": "c38126864065a8ba262a5be09543c8d57a4ccd3d50d9a1d6c4548d115a39e08a"}
```

`pair.revoked`:

```json PairRevokedEvent
{"seq": "9180", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "4", "revokedBy": "account"}
```

`pair.access_changed` (`access: null` = removed):

```json PairAccessChangedEvent
{"seq": "9150", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "3", "fromSlot": 1, "toSlot": 2, "access": {"preset": "view", "capabilities": ["workspace.read", "terminal.observe", "files.read", "git.read", "chat.read"]}, "version": "1765032000000"}
```

### 8.2 Feed events to devices

- `pair.revoked` with the same `data` as above, to each member device; the
  relay closes every circuit between the two members with code 1008. The
  device's own link stays open (it may pair again).
- `pair.created` to the **viewer device** (slot 2) only, with the sharer as
  `partner`, the exchange `sid`, `yb` and `hostConfirm` (§5.5); `data` ≤ 1024 bytes:

```json PairCreatedEvent
{"seq": "9120", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "you": 2, "partner": {"slot": 1, "kind": "host", "name": "woro-server", "deviceId": null, "hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "deviceFingerprint": null, "hostFingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332", "lastSeenAt": null}, "sid": "7e4b4791d6a8ef019b936c79fb7f2c57", "yb": "a8e1b6e4ecb8e0c8f3c6a6c1b0d4e2f7a9c3b5d7e1f3a5c7b9d1e3f5a7c9b1d3", "hostConfirm": "5658ec5f1da9eb6c343544adb317be8eaf0b96b4f1c00e909f53a723b37bdc8f"}
```

- `pair.access_changed`: the viewer device gets `inventory.changed`
  `{seq, hostId}` (partner Host) and refreshes `/remote/session`.
- `PATCH /remote/devices/me` of a member: `inventory.changed` to the partner device.

### 8.3 Attestation

`device-attest` (relay → API) and the circuit gate: a device may open a circuit
to a Host only when both are members of the account's active pair **and** the
mirror has access from that Host's slot to the device's slot. The
`circuit.open` attestation gains `pairId`:
`{fingerprint, authEpoch, expiresAt, pairId}`. The Host refuses a circuit
whose `pairId` differs from its local pair record. A pair revoked between
attestation and Host decision fails at the Host on the next event (≤ 1 s).

## 9. Tunnel

### 9.1 `access.changed` on the `directory` stream

`DirectoryMessage::AccessChanged` (postcard variant 2, JSON name
`access.changed`) tells the device what it may do on this Host. The Host sends
it right after every `Snapshot` and on every access change (same `seq`
sequence), followed by `Change` entries for workspaces whose `capabilities`
changed. The device updates its UI without reconnecting (controls without
rights disappear; open terminals fall back to view). Methods outside the new
set fail with `SCOPE_DENIED`; a terminal control lease ends with
`CONTROL_REVOKED`. When access is turned off or the pair revoked, the Host
closes the tunnel.

```json AccessChanged
{"seq": 12, "access": {"preset": "view", "capabilities": ["workspace.read", "terminal.observe", "files.read", "git.read", "chat.read"]}}
```

### 9.2 `workspace.recent` and `workspace.open` (D6)

Host-level RPC calls on stream 0 (`RpcEnvelope` with `workspaceId: null`; a
non-null `workspaceId` → `INVALID_ARGUMENT`). Both require
`workspace.read` + `workspace.open`.

```json RpcEnvelope
{"requestId": "req-1", "timeoutMs": 10000, "workspaceId": null, "call": {"method": "workspace.recent", "params": {}}}
```

```json WorkspaceRecentResult
{"entries": [
  {"recentId": "3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b", "name": "lomi-remote", "lastOpenedAt": "1765030000000", "workspaceId": "11111111-1111-4111-8111-111111111111"},
  {"recentId": "4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c", "name": "auth-app", "lastOpenedAt": "1764990000000", "workspaceId": null}
]}
```

```json WorkspaceOpenParams
{"recentId": "4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c"}
```

```json WorkspaceOpenResult
{"recentId": "4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c", "workspaceId": null}
```

- The Host keeps at most 20 recent entries in `lomi-host-store`, most recent
  first. An entry is recorded only by owner-local `localWorkspaceAdd` and
  `workspace.import` (desktop auto-share imports every workspace it opens).
  `recentId` is a random UUID per root path, stable while the entry lives. Root
  paths never leave the Host.
- `workspace.open` with an unknown `recentId`, or whose folder no longer
  exists → `RESOURCE_NOT_FOUND` (a missing folder also drops the entry). Already
  open → returns its `workspaceId`, no other effect.
- CLI Host: opens like `workspace add` (shared at once) and returns
  `workspaceId`.
- Desktop: the embedded Host sends `LocalHostEvent::WorkspaceOpen` (§10) to the
  subscribed app and returns `workspaceId: null`; no subscribed app →
  `SERVICE_UNAVAILABLE`. The app opens it like a local workspace without taking
  focus, shows "<partner> opened <name>", and auto-share publishes it; the
  viewer sees it on the `directory` stream (< 1 s).
- Pairing access is the consent; no `operator_intent` is needed on the Host
  for a remote open. Only the owner closes workspaces.

### 9.3 Host decision order

`tunnel_authz::authorize` stays the single decision point:

1. local pairing access exists for the device (`device_grants`, now at most 1);
2. circuit attestation `pairId` equals the local pair;
3. workspace methods: the workspace is shared (desktop: every open workspace;
   CLI: every added one); Host-level methods (`workspace.recent`,
   `workspace.open`): no workspace;
4. method capabilities ⊆ access capabilities (manifest
   `methods[].authorization.requires`).

`ApprovalPending`, `ControlPending`, `control_confirmed_at` and the
`confirm`/`auto` modes are no longer used (§12).

## 10. Local IPC (app/CLI ↔ Host)

New `LocalCall` variants (wire `method`), all owner-local:

| Call | Params | Result |
|---|---|---|
| `pair.status` | `{}` | `PairStatus` |
| `pair.redeem` | `LocalPairRedeem` | `PairStatus` (confirmed, or still awaiting the viewer's confirmation) |
| `pair.trust` | `LocalPairTrust` | `PairStatus` |
| `pair.access.set` | `LocalPairAccessSet` | `PairStatus` |
| `pair.unpair` | `LocalOperatorIntent` | `PairStatus` |
| `host.events` | `{}` | `PairStatus`, then `LocalStreamEvent::Host` events on this connection |

Errors (`LocalError`): `UNAVAILABLE` (signed out, offline or server error),
`CONFLICT` (pair exists for `pair.redeem` (`PAIR_EXISTS`); no pair for
`pair.access.set`, `pair.trust`; `pair.access.set` while the viewer's
confirmation is pending), `INVALID_ARGUMENT` (`pair.redeem`:
`PAIR_CODE_INVALID`, `PAIR_KIND_INVALID` or "the code did not match" when the
pair was revoked before a valid confirmation; reverse access when the partner
cannot view, `pair.trust` for another `pairId`), `CANCELLED` (`pair.redeem`:
`PAIR_CODE_CANCELLED`, the viewer cancelled the code), `PERMISSION_DENIED`.

```json LocalRequest
{"version": {"major": 1, "minor": 0}, "requestId": "r1", "call": {"method": "pair.redeem", "params": {"code": "K7Q4M2XD", "access": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}, "name": "woro-macbook", "device": {"deviceId": "0d1e2f3a-4b5c-4d6e-8f7a-8b9c0d1e2f3a", "fingerprint": "310913755ee1c58c09eef389720086f0fa82078ee52bdc320c3d9e615b4ce2b4"}, "operatorIntent": "confirmed"}}}
```

```json LocalPairRedeem
{"code": "K7Q4M2XD", "access": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}, "name": "woro-macbook", "device": null, "operatorIntent": "confirmed"}
```

`pair.redeem` (the sharer; `device` is null on the CLI) runs: parse the code →
`POST /remote/pair/codes/open` → CPace response and `hostConfirm` (§5.4, §5.5)
→ `POST /remote/pair/redeem` → store the pair with the chosen access
**pending** (`awaitingConfirm: true`, `outgoing: null`) and the expected
`deviceConfirm` → wipe the code and `ISK` → wait for `pair.confirmed` or
`pair.revoked`, at most 30 s. It answers `PairStatus` with `awaitingConfirm:
false` once the viewer's confirmation verified, `INVALID_ARGUMENT` ("The code
did not match") when the pair was revoked or the confirmation was wrong, and
`PairStatus` with `awaitingConfirm: true` after 30 s (the result then arrives
as `pair.changed`). `PAIR_CODE_INVALID` and `PAIR_KIND_INVALID` are
`INVALID_ARGUMENT`, `PAIR_CODE_CANCELLED` is `CANCELLED`, `PAIR_EXISTS` is
`CONFLICT`, an unreachable server or signed-out Host `UNAVAILABLE`. The Host
never stores the code. An unconfirmed pair dissolves after 10 minutes (§5.5).

```json LocalPairTrust
{"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "partnerDeviceFingerprint": "310913755ee1c58c09eef389720086f0fa82078ee52bdc320c3d9e615b4ce2b4", "partnerHostFingerprint": "078eee00ff41beac13f11173644a036d49799cb03c155841cb0384b4756834c6", "operatorIntent": "confirmed"}
```

`pair.trust`: the desktop viewer, right after verifying `hostConfirm`, hands the
sharer's verified fingerprints to its own embedded Host (`partnerDeviceFingerprint`
is 64 zeros for a CLI sharer). Required before `pair.access.set` on the viewer
side.

```json LocalPairAccessSet
{"access": null, "operatorIntent": "confirmed"}
```

`pair.access.set`: store locally (new `version`), recompute open channels,
send `access.changed`, then `PUT /remote/pair/access` (retried from a
persisted outbox until acknowledged; the local record is the truth meanwhile).
`access: null` turns sharing off for the partner.

`pair.unpair`: the Host forgets the pair locally at once (access, pins, open
channels closed, `pair.changed`) and calls `DELETE /remote/pair`. When the
server is unreachable it keeps only a pending deletion of that `pairId` and
retries it with the reconcile backoff (§11.6) until the server answers;
`pair.unpair` succeeds either way. A new `pair.redeem` while a deletion is
pending sends the deletion first.

```json PairStatus
{
  "pair": {
    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "2",
    "me": {"slot": 1, "kind": "host", "name": "woro-server", "lastSeenAt": null},
    "partner": {"slot": 2, "kind": "mobile", "name": "iPhone", "lastSeenAt": "1765031950000"},
    "outgoing": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]},
    "incoming": null,
    "partnerDeviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40",
    "partnerHostFingerprint": null,
    "awaitingConfirm": false
  },
  "host": {"hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "fingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332"}
}
```

`host` is this Host's own identity (`hostId` and identity fingerprint, the
same format as `partnerHostFingerprint`), `null` while the Host is not signed
in. A desktop viewer passes it to `directory.pairCodeNew` as
`viewerHostFingerprint` and sends `hostId` in `POST /remote/pair/codes`.

Host events (`LocalStreamEvent::Host`, adjacently tagged `event`/`data`):

```json LocalStreamEvent
{"stream": "host", "frame": {"event": "workspace.open", "data": {"recentId": "4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c", "name": "auth-app", "rootPath": "/Users/woro/Documents/Lomi/auth-app", "by": "woro-linux"}}}
```

```json LocalHostEvent
{"event": "pair.changed", "data": {"pair": null, "host": null}}
```

`pair.changed` follows every change of `PairStatus` (pair redeemed, confirmed
or dissolved; access changed; pair revoked; partner renamed). Clients do not poll.

Desktop embedded Host lifecycle (R7): it runs while the user is signed in and
(a pair exists, or Settings → Remote performs a pairing action). It starts on
demand for `pair.*` calls. At every start and every relay reconnect it calls
`GET /remote/pair` and reconciles (§11.6). Workspaces are shared automatically
only while `outgoing` is set.

CLI (`lomiremote`): `pair <CODE> --access view|work|full` (`--access` is
required; the code is typed as shown, `K7Q4-M2XD` or `k7q4m2xd`) prints
"Connected: <me> ↔ <partner>" once the viewer's confirmation verified, "The
code did not match" (exit 2) on a wrong code, and "Waiting for <partner> to
confirm" when the 30 s pass (the pair completes or dissolves on its own).
`access`, `access set view|work|full|off`, `unpair`. The CLI never shows a
code: it cannot view.

## 11. Sequences

### 11.1 Pairing (CLI Host shares to a phone)

```
Phone                    auth-app/relay                Host (woro-server)            CLI
 | Connect a device       |                             |                             |
 | code, sid, ya, Ya      |                             |                             |
 |-- POST /pair/codes --->| store sid, Ya (10 min)      |                             |
 | shows K7Q4-M2XD        |                             |                             |
 |                        |                             |<-- pair K7Q4-M2XD ----------| --access work
 |                        |<-- POST /pair/codes/open ---|                             |
 |                        |--- sid, Ya, pairId, viewer ->| CPace: Yb, ISK, hostConfirm |
 |                        |<-- POST /pair/redeem -------| (sid, Yb, hostConfirm)      |
 |                        |   lock account, check,      |                             |
 |                        |   create pair + members     |                             |
 |                        |--- {pair} ----------------->| keep access pending, wait   |
 |<-- EVENT pair.created -| (sid, Yb, hostConfirm)      |                             |
 | ISK, verify            |                             |                             |
 | hostConfirm, pin Host  |                             |                             |
 | key, wipe code         |                             |                             |
 |-- POST /pair/confirm ->| consume code                |                             |
 |                        |-- EVENT pair.confirmed ---->| verify deviceConfirm, pin,  |
 |                        |<-- PUT /pair/access --------| apply access                |--> Connected
 |<-- inventory.changed --| mirror, epoch 2             |                             |
 | POST /remote/session -> hosts:[woro-server]          |                             |
 |<====== circuit (attested pairId), Noise XX, directory + access.changed =====>|
```

Target: code typed → visible workspaces < 2 s.

### 11.2 Desktop ↔ desktop and reverse access

1. B (`woro-macbook`, the viewer): Settings → Remote → "Connect a device" →
   core creates the code and the first exchange with its own device key and its
   embedded Host id → code and countdown shown.
2. A (`woro-linux`, the sharer): "I have a code" → types the code, chooses the
   preset, "Connect" → `pair.redeem` with its own `device`.
3. B's app verifies `hostConfirm` (covers all four keys), sends
   `deviceConfirm` and hands A's keys to B's Host with `pair.trust`. A's Host
   verifies `deviceConfirm`, applies the access and publishes the mirror. B
   sees A's workspaces.
4. Later, B: partner card → "Share with this device" + preset →
   `pair.access.set` on B's Host → `PUT /remote/pair/access` (fromSlot 2,
   toSlot 1) → `pair.access_changed` → A gets `inventory.changed` and sees B's
   workspaces. No new code: keys were verified in steps 2–3.

### 11.3 Preset change or access off

Sharing device: `pair.access.set` → Host updates its record and open channels
at once (`access.changed`, workspace `Change`s, lost control leases →
`CONTROL_REVOKED`; access off → tunnel closed) → `PUT /remote/pair/access` →
`pair.access_changed` to both Hosts, `inventory.changed` to the viewer
(`/remote/session` capabilities). Target: partner UI < 1 s.

### 11.4 Disconnect from a device

Either member: `pair.unpair` on its Host (desktop/CLI) or `DELETE /remote/pair`
from the device (phone, browser) → server revokes, epoch+1 → `pair.revoked`
to both Hosts and both devices, relay closes the members' circuits (1008) →
Hosts wipe access and pins, clients drop the partner and its cached directory.
Target: all channels closed < 1 s; the account slot is free at once.

### 11.5 Disconnect from auth.lomi.dev

Account → Connected devices (`GET /remote/pair`, account session) →
"Disconnect" → confirmation → `DELETE /remote/pair` with CSRF header; sign-in
older than 15 min → `REAUTH_REQUIRED` → re-login → retry. Then as §11.4 with
`revokedBy: "account"`. auth.lomi.dev never creates a pair (R3).

### 11.6 Host offline

- **Disconnect while offline**: relay attestation refuses circuits at once
  (no active pair). On reconnect the Host calls `GET /remote/pair`: no active
  pair, or another `pairId` → wipe local access, pins and recent-open
  permissions, emit `pair.changed`.
- **Access change while offline** (only the Host itself changes access): the
  local record applies at once; the mirror `PUT` waits in the outbox and is sent
  on reconnect. A `REVISION_CONFLICT` means a newer mirror is already stored:
  re-read and send the local record with a new version.
- **Redeem interrupted** (the Host went away between the server creating the
  pair and storing its own record): on reconnect it finds an active pair where
  it is slot 1 without a local record and calls `DELETE /remote/pair`; the
  viewer shows "woro-server did not finish the connection; pair again". A
  `pair.redeem` in flight is never mistaken for this.
- **Viewer reloaded with an open code**: the code is lost (memory only); a
  later `pair.created` arrives without a held code, so the viewer calls
  `DELETE /remote/pair`.
- **Unpair while the server is unreachable**: the Host has already forgotten
  the pair (§10 `pair.unpair`) and retries `DELETE /remote/pair` on every
  reconnect until it succeeds.

### 11.7 Wrong code

Viewer: wrong `hostConfirm` or a malformed `Yb` → next exchange (§5.6, `PUT
/remote/pair/codes`, which revokes the failed pair) or, after the 3rd,
`DELETE /remote/pair` and "The code did not match. Generate a new code."; no
held code or an expired one → `DELETE /remote/pair`. Sharer Host: the pair is
revoked before a valid `deviceConfirm`, or `deviceConfirm` is wrong
(`DELETE /remote/pair`) → `INVALID_ARGUMENT` "The code did not match".
Cancelled code → `PAIR_CODE_CANCELLED` "The other device cancelled the code".

### 11.8 Sign-out, device removal, web expiry

Revoking a member device or Host authorization (sign-out, removal on
auth.lomi.dev, `revoke-all`) or D3 expiry revokes the pair (`signout` /
`expiry`) and runs §11.4 effects.

## 12. Removed or retired

| What | Removed by |
|---|---|
| Account-wide Host visibility in `/remote/session` | E1A |
| Host consent modes `confirm`/`auto`, 6-digit device approval, `control_confirmed_at`, `MAX_DEVICE_GRANTS = 16` (→ 1) | E1C |
| CLI `workspace share/unshare`, `--confirm`, `chat ceiling`, `devices approve` | E1C |
| Desktop "Share remotely / Stop sharing", `StartRemoteSharingDialog`, "Shared remotely" badge, `DeviceApprovals.tsx`, `DevicePairing.tsx` (kept: `CodeDisplay`/`CodeInput`), 5-s refresh, fixed `ChatLevel::Send` | E2A, E2B |
| Mobile 10-s polling (60-s safety net stays while the link is up) | E2D |
| auth.lomi.dev "Remote hosts" (dead `GET /remote/hosts`) → "Connected devices" | E1E |
| Protocol: `LocalCall` `devices.*` and `chat.level.set`, `LocalDevice*` types, `HostGreeting::ApprovalPending`/`ControlPending` | E3, after E1C stops using them (protocol is E0-owned; Host crates still compile against them) |
| `LocalCall::Share`/`Unshare` | stay internal (desktop auto-share) |
| `lookup`, `hostProof`, `deviceProof`, the D4 `check` value, `pair.confirm`, "Codes match" | stage PAKE (2026-12-09, D18–D22) |

## 13. Contract hash

The contract hash is the SHA-256 of `contracts/compatibility-manifest.json`
(`release/build_release.py`); it now also covers
`contracts/pairing-vectors.json`. The Host pin `LOMI_HOST_RELAY_CONTRACT_HASH`,
the relay `REMOTE_RELAY_CONTRACT_HASH` and the API
`REMOTE_SESSION_CONTRACT_HASH` must all move to the new value together
(coordinated release, `04-wdrozenie.md`). New local IPC calls keep IPC major 1.

Regenerate after any change of the Rust types:

```sh
cargo run -p lomi-remote-protocol --bin generate-contracts
npm --prefix packages/remote-contracts run generate
cargo run -p lomi-remote-protocol --bin generate-contracts
cargo run -p lomi-remote-protocol --bin generate-contracts -- --check
npm --prefix packages/remote-contracts run check
```

## Post-quantum (stage PQ)

Normative: [pq-crypto.md](pq-crypto.md); shared vectors: `contracts/pq-vectors.json`.

- Pairing is classic CPace (ristretto255) by decision D21 (stage PAKE, §5.4): it only
  authenticates keys, and a recorded exchange is worthless once the code expired.
- Fingerprints are still SHA-256 over the canonical bundle, 32 bytes (hex 64), so every
  fingerprint field, pin and display in this document keeps its size. The bundle behind them
  is larger: version 2, composite `identity_key` of 1984 bytes, no `mailbox_key`, about 2.1 KiB
  of canonical CBOR.
- Identity seed blob: 97 bytes, tag `0x02` (Ed25519 seed, ML-DSA-65 seed, channel seed). Old
  blobs are rejected; a client with one deletes it and registers a fresh device.
- Signatures (bundle self-signature, device registration, Host key commitment, enrollment,
  refresh and retirement proofs) are composite Ed25519 + ML-DSA-65, 3373 bytes (6746 hex).
- The tunnel handshake is `Noise_XXhfs_25519+XWing`, with composite signatures over the
  handshake hash (`tunnel.md`). The Host bundle that `/remote/session` delivers is the larger
  one, and is still accepted only if it hashes to the pinned fingerprint.
- The contract hash changes with this stage (all three pins move together, section 13).

## Differences from the plan

Plan files: `remote-pairing/02-architektura.md`, `05-decyzje.md`.

1. MAC labels are prefixed (`lomi-pair-lookup`, `lomi-pair-host`,
   `lomi-pair-device`) and the code enters HKDF as its 8 ASCII bytes; salt is the
   16 raw account UUID bytes.
2. `hostProof` also binds the sharer's device key and `deviceProof` the
   viewer's Host key (zeros when absent); `deviceProof` no longer includes
   `hostFingerprint`, which the viewer cannot know before the sharer redeems.
   This makes desktop↔desktop reverse access verifiable on both Hosts; the
   desktop viewer passes the sharer's keys to its Host with the new `pair.trust`.
3. D4 is one shared 8-symbol `check` value instead of each side showing the
   partner's fingerprint, so the two screens can be compared.
4. The server stores no preset with the code (`remote_pair_code.preset`
   dropped): only the Host holds access, chosen when the sharer redeems. `PAIR_CODE_OPEN` is not an error: a new
   code replaces the open one. `NOT_HOST_CAPABLE` is `SCOPE_DENIED` (only a
   Host credential reaches the route).
5. `remote_pair_member` has no surrogate `id` (key `(pairId, slot)`).
6. Real names in code: the event table is `authorization_event` (singular);
   the session handler is `handleRemoteSession` with hosts from
   `lomi_consumer_inventory_v2_ro`; `LocalCall::Share` in the desktop is at
   `shared_host.rs:3988`; `remote_device` has no `name` column yet.
7. Host events reach the desktop through a `host.events` subscription
   (`LocalStreamEvent::Host`), which also carries `pair.changed` so Settings
   need no polling.
8. `workspace.open` returns `workspaceId: null` on the desktop (it opens
   asynchronously); the workspace arrives on the `directory` stream.
9. Direction reversal (2026-12-07): the viewer creates the code and the sharer
   redeems it and chooses the preset; slots, access records, the mirror and the
   attestation are unchanged.
10. Stage PAKE (2026-12-09, `remote-pairing/11-pake.md`): CPace replaces the
    HMAC proofs. `CI` is `"lomi-pair-v1" ‖ accountId` without the contract hash
    of the plan: the label already separates this protocol, and clients would
    otherwise need the contract hash at runtime. `sid` is fresh per exchange
    (not per code). The server allocates `pairId` at open so both transcripts
    can bind it. `pair.redeem` waits up to 30 s for the viewer's confirmation
    so the CLI and the desktop get the outcome from one call.
