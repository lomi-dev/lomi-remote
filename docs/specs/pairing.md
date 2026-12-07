# Device pairing

Contract for Lomi Remote 0.9 (desktop `v0.9.0`, mobile `v1.0.0`, Host `v0.5.0`).
Plan: `remote-pairing/` (sibling of this repository), decisions D1–D10 approved
2026-12-06. Where the plan and this file differ, this file wins
([Differences from the plan](#differences-from-the-plan)).

Rust types: `crates/lomi-remote-protocol/src/pairing.rs` (re-exported from the
crate root). Every `json <Type>` block below is decoded into that Rust type by
`crates/lomi-remote-protocol/tests/pairing_spec_examples.rs`; JSON Schemas and
TypeScript declarations are generated into `contracts/` and
`packages/remote-contracts/generated/`.

Conventions: `DecimalU64` values (epochs, versions, times) are decimal strings;
times are Unix milliseconds. Fingerprints, lookups and proofs are 64 lowercase
hex characters. Field names are camelCase. Unknown fields are rejected.

## 1. Concepts

- **Device**: a signed-in Lomi install on the account. Kinds
  (`PairMemberKind`): `desktop`, `host` (the `lomiremote` CLI), `mobile`, `web`.
- **Pair**: exactly two devices of one account. An account has at most one
  active pair (R2), enforced by a unique index.
- **Slot**: `1` is the device that showed the code (it shares), `2` the device
  that redeemed it.
- **Access**: one direction "B shows its workspaces to A with these
  capabilities" (`PairAccess`). At most two per pair (1→2, 2→1). Only the
  sharing device creates, changes or removes it, on its own Host (R4).
- **Code**: a one-time 8-symbol code shown by the sharing device, valid 10
  minutes (D2).

| Kind | Can share (has a Host) | Can view |
|---|---|---|
| `desktop` | yes (embedded Host) | yes |
| `host` | yes | no |
| `mobile` | no | yes |
| `web` | no | yes |

A pair is valid when the creator can share and the redeemer can view
(`PairMemberKind::may_pair`): desktop→desktop, desktop/host→mobile,
desktop/host→web, host→desktop. Reverse access (2→1) exists only when both are
desktops.

## 2. Decisions (D1–D10, approved 2026-12-06)

| ID | Decision |
|---|---|
| D1 | The code is always shown by the **sharing** device (desktop or CLI) and typed or scanned on the viewing one. |
| D2 | 8 symbols `XXXX-XXXX` + QR + link, valid 10 minutes, single use. |
| D3 | A `web` member expires 30 days after its last use (instead of 12 h); expiry dissolves the pair (`revokedBy: "expiry"`). |
| D4 | After pairing both devices show the same 8-symbol `check` (§5.6); the creating owner must confirm it matches before the Host grants access (F1). |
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
- **The code binds the keys.** The code is generated on the sharing Host and
  never leaves the two devices. Both sides prove knowledge of it with MACs over
  their key fingerprints (§5). The server and relay cannot swap a key without
  the code. Residual risk: the server knows `lookup` and could brute-force the
  40-bit code offline within the 10 minutes and pair its own key. The creating
  Host therefore grants no access until its owner confirms that the D4 `check`
  is the same on both devices (§5.5, `pair.confirm`); an unconfirmed pair
  dissolves after 10 minutes. A swapped key shows a different `check`.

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
  CHECK (slot = 2 OR "hostId" IS NOT NULL)   -- the creator always shares
);

-- The server stores only the lookup, never the code.
CREATE TABLE remote_pair_code (
  lookup            bytea PRIMARY KEY CHECK (octet_length(lookup) = 32),
  "accountId"       uuid NOT NULL,
  "hostId"          uuid NOT NULL,
  "creatorDeviceId" uuid,             -- set when the creator is a desktop
  "creatorName"     text NOT NULL,
  "hostProof"       bytea NOT NULL CHECK (octet_length("hostProof") = 32),
  "createdAt"       timestamptz NOT NULL DEFAULT clock_timestamp(),
  "expiresAt"       timestamptz NOT NULL,          -- createdAt + 10 min
  "consumedAt"      timestamptz                    -- redeemed, cancelled, replaced or locked out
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

Implementation: `lomi-remote-crypto::pairing` (E1D), used by the Host and the
desktop in Rust, by remote-web through the core WASM, by mobile through the
vendored module. Vectors: `contracts/pairing-vectors.json`, generated and
checked by `crates/lomi-remote-protocol/tests/pairing_vectors.rs`
(`LOMI_WRITE_PAIRING_VECTORS=1` regenerates). Every implementation must
reproduce every field of every case and every `parse` entry.

### 5.1 Format

- Alphabet (Crockford base32): `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
- Generation: 5 bytes from the OS CSPRNG = 40 bits, read most significant bit
  first, 5 bits per symbol, 8 symbols (`codeBytes` → `code` in the vectors).
- Canonical form: 8 uppercase symbols, no separator (`K7Q4M2XD`). Displayed as
  `K7Q4-M2XD`.
- Parsing user input: remove `-` and ASCII space, uppercase ASCII, map `O`→`0`,
  `I`→`1`, `L`→`1`; the result must be 8 alphabet symbols, otherwise invalid
  (`U`, other dashes, other characters are invalid). See `parse` in the vectors.
- The code is kept only in memory on the sharing Host for 10 minutes and is
  wiped (zeroize) when redeemed, cancelled, replaced or expired.

### 5.2 Links and QR

| Where | Form |
|---|---|
| Web (`remote.lomi.dev`) | `https://remote.lomi.dev/pair#K7Q4M2XD` |
| Desktop deep link | `lomi://pair?code=K7Q4M2XD` |
| Mobile universal link | `https://mobile.lomi.dev/pair#K7Q4M2XD` |

The QR code shown by desktop and CLI encodes the web link. Every client parser
accepts all three forms and a bare code (then applies §5.1 parsing). The code
travels in the URL fragment, which browsers never send to a server; the
`lomi://` form exists only on the local machine. Pages that read the fragment
remove it from history (`history.replaceState`) after reading.

### 5.3 Fingerprints

A fingerprint is `SHA-256(canonical SignedBundle)` (`lomi-remote-crypto`
`identity.rs` `fingerprint()`), 32 raw bytes in MACs, 64 lowercase hex on the
wire. A missing fingerprint is 32 zero bytes (`NONE`).

| Symbol | Whose key |
|---|---|
| `hostFp` | creator's Host (embedded desktop Host or CLI Host) |
| `creatorDeviceFp` | creator's viewing device (desktop `remote_device`), `NONE` for the CLI |
| `deviceFp` | redeemer's viewing device (`remote_device`) |
| `redeemerHostFp` | redeemer's embedded Host (desktop with a Host identity), else `NONE` |

### 5.4 Derivation

```
K           = HKDF-SHA256(salt = accountId (16 raw UUID bytes),
                          ikm  = ASCII(canonical code) (8 bytes),
                          info = "lomi-pair-key", L = 32)
lookup      = HMAC-SHA256(K, "lomi-pair-lookup")
hostProof   = HMAC-SHA256(K, "lomi-pair-host"   ‖ hostFp   ‖ creatorDeviceFp)
deviceProof = HMAC-SHA256(K, "lomi-pair-device" ‖ deviceFp ‖ redeemerHostFp)
```

Labels are ASCII without terminator; the fixed 32-byte fields that follow keep
the inputs unambiguous. MACs are compared in constant time. `K`, the code,
`lookup` and proofs are never logged (at most a 4-byte prefix of `lookup` in
debug builds).

### 5.5 Who verifies what

- The **redeemer** computes `lookup` and `deviceProof` before redeeming, then
  verifies `hostProof` over the creator's fingerprints returned by the server
  and checks that `hostBundle` hashes to `hostFp`. Only then does it pin the
  Host key. On mismatch it calls `DELETE /remote/pair` and shows "The code did
  not match; try again".
- The **creator's Host** receives `pair.created` with the redeemer's
  fingerprints and `deviceProof` and verifies it with the code it still holds.
  Only then does it store the pair, with the chosen access held as *pending*:
  no access is applied and no mirror is published. On mismatch, or when it no
  longer holds the code, it calls `DELETE /remote/pair`.
- The **creating owner** compares the `check` on both screens. "Codes match"
  (`pair.confirm`, §10) moves the pending access to `outgoing`, applies it and
  publishes the mirror (§7.5). "Codes differ" is `pair.unpair`. A pair not
  confirmed within 10 minutes of `pair.created` is dissolved by the Host
  (`DELETE /remote/pair`, local record forgotten), also after a Host restart.
  Until then `pair.access.set` answers `CONFLICT`.
- **Reverse access** (desktop↔desktop): the creator's Host has verified
  `redeemerHostFp` and `deviceFp` (in `deviceProof`); the redeemer app has
  verified `hostFp` and `creatorDeviceFp` (in `hostProof`) and hands them to its
  own Host with `pair.trust` (§10). No new code is needed.

### 5.6 Check value (D4)

```
check = Crockford8(first 5 bytes of SHA-256("lomi-pair-check" ‖ hostFp ‖ creatorDeviceFp ‖ deviceFp ‖ redeemerHostFp))
```

Both devices compute it from the fingerprints they verified and show it as
`XXXX-XXXX` next to "Connected: woro-macbook ↔ iPhone". Equal values mean no
key was swapped. The creating owner must confirm that they are equal before
the Host grants any access (§5.5); the redeemer only shows the value (and
"Waiting for confirmation on <name>" while it has no access).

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
New codes: `PAIR_CODE_INVALID` (400), `PAIR_EXISTS` (409), `PAIR_KIND_INVALID`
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

### 7.1 `POST /remote/pair/codes` — create a code (Host)

Called by the sharing Host after generating a code. `creatorDeviceId` is the
desktop's own `remote_device` id (the embedded Host knows it from
`pair.code.create`); absent for the CLI, which makes the creator kind `host`.

```json PairCodeCreateParams
{"lookup": "1975fad51e4fcbcf8d74744d6717eb09364e2c70f5a51a9e5422774cbcb84560", "hostProof": "5658ec5f1da9eb6c343544adb317be8eaf0b96b4f1c00e909f53a723b37bdc8f", "name": "woro-server", "creatorDeviceId": null}
```

```json PairCodeCreateResult
{"expiresAt": "1765031834567"}
```

Rules, in one transaction holding the account lock: active pair → `PAIR_EXISTS`;
`creatorDeviceId` not an active `desktop` device of the account →
`INVALID_ARGUMENT`; more than 10 codes per hour per account →
`RESOURCE_EXHAUSTED`. Any open code of the account is consumed (replaced) and
the new one stored with `expiresAt = now + 10 min`.

### 7.2 `DELETE /remote/pair/codes` — cancel (Host)

No body. Consumes the open code created by this Host.

```json PairCodeCancelResult
{"cancelled": true}
```

`cancelled` is `false` when there was no open code (idempotent).

### 7.3 `POST /remote/pair/redeem` — redeem (Device)

`hostId` only from a desktop that has an embedded Host identity (enables
reverse access later). `name` becomes the redeemer's member name and its
`remote_device.name`.

```json PairRedeemParams
{"lookup": "1975fad51e4fcbcf8d74744d6717eb09364e2c70f5a51a9e5422774cbcb84560", "deviceProof": "c38126864065a8ba262a5be09543c8d57a4ccd3d50d9a1d6c4548d115a39e08a", "name": "iPhone", "hostId": null}
```

One transaction holding the account lock:

1. Code with this `lookup` for the caller's account, not consumed, not expired;
   otherwise `PAIR_CODE_INVALID` (no distinction between wrong, expired and
   used). The 5th failure within 10 minutes on an account consumes its open
   code; further attempts get `RESOURCE_EXHAUSTED`.
2. Active pair → `PAIR_EXISTS`.
3. Creator kind (`desktop` if `creatorDeviceId`, else `host`) and redeemer kind
   (`remote_device.clientClass`) must satisfy `may_pair`; the redeemer must not
   be the creator's device or Host → otherwise `PAIR_KIND_INVALID`. `hostId`
   from a non-desktop or not an active Host of the account → `INVALID_ARGUMENT`.
4. Create `remote_pair` (epoch 1) and both members with fingerprints read from
   the server's own records (`host_identity`, `remote_device`), consume the
   code, emit `pair.created` (carrying `deviceProof`).

```json PairRedeemResult
{
  "pair": {
    "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60",
    "epoch": "1",
    "createdAt": "1765031300000",
    "you": 2,
    "members": [
      {"slot": 1, "kind": "host", "name": "woro-server", "deviceId": null, "hostId": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "deviceFingerprint": null, "hostFingerprint": "accae98330c69067bbff530a1d9ffcb22f10a14e117b01f7baf0d963ea866332", "lastSeenAt": "1765031290000"},
      {"slot": 2, "kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null, "lastSeenAt": "1765031300000"}
    ],
    "access": []
  },
  "hostBundle": {"bundle": {"version": 1, "account_id": [111, 28, 43, 58, 77, 94, 79, 96, 138, 113, 146, 179, 196, 213, 230, 247], "subject_id": [161, 178, 195, 212, 229, 246, 74, 123, 140, 157, 14, 31, 42, 59, 76, 93], "role": "host", "key_version": 1, "identity_key": [1, 2, 3], "channel_key": [4, 5, 6], "mailbox_key": [7, 8, 9]}, "signature": [0, 1, 2]},
  "hostProof": "5658ec5f1da9eb6c343544adb317be8eaf0b96b4f1c00e909f53a723b37bdc8f"
}
```

(`hostBundle` has the same JSON as in `/remote/session`; key arrays shortened
here.) `access` is empty until the creator's Host verifies `deviceProof`, its
owner confirms the check value (§5.5) and the Host publishes its mirror (§7.5).

### 7.4 `GET /remote/pair` — state (Host, Device or Account)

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

### 7.5 `PUT /remote/pair/access` — publish the mirror (Host)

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

### 7.6 `DELETE /remote/pair` — disconnect (Host, Device or Account)

No body. Revokes the active pair (`revokedBy`: `device` for a member Host or
device, `account` for the account session), consumes any open code, grows the
epoch, emits `pair.revoked`. Idempotent: `revoked` is `false` when there was no
active pair. Account session: sign-in older than 15 minutes →
`REAUTH_REQUIRED` (D8). Not rate-limited.

```json PairDeleteResult
{"revoked": true}
```

### 7.7 `PATCH /remote/devices/me` — rename (Device)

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

### 7.8 `POST /remote/session` — changes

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

`pair.created` — `you` is the receiving Host's slot; `deviceProof` only to the
slot-1 Host:

```json PairCreatedEvent
{"seq": "9120", "pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "you": 1, "partner": {"slot": 2, "kind": "mobile", "name": "iPhone", "deviceId": "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f", "hostId": null, "deviceFingerprint": "8f19b5654b541d8e28b2d0a5c3dda1175a05d54f312ab5b924f9b4a2f053ab40", "hostFingerprint": null, "lastSeenAt": null}, "deviceProof": "c38126864065a8ba262a5be09543c8d57a4ccd3d50d9a1d6c4548d115a39e08a"}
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
- `pair.created` and `pair.access_changed`: the viewing member device gets the
  existing `inventory.changed` `{seq, hostId}` (partner Host) and refreshes
  `/remote/session`.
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
| `pair.code.create` | `LocalPairCodeCreate` | `PairCode` (`LocalPairCode`) |
| `pair.code.cancel` | `{}` | `PairStatus` |
| `pair.trust` | `LocalPairTrust` | `PairStatus` |
| `pair.access.set` | `LocalPairAccessSet` | `PairStatus` |
| `pair.confirm` | `LocalPairConfirm` | `PairStatus` |
| `pair.unpair` | `LocalOperatorIntent` | `PairStatus` |
| `host.events` | `{}` | `PairStatus`, then `LocalStreamEvent::Host` events on this connection |

Errors (`LocalError`): `UNAVAILABLE` (signed out, offline or server error),
`CONFLICT` (pair exists for `pair.code.create`; no pair for `pair.access.set`,
`pair.trust`; nothing pending for `pair.confirm`, or `pair.access.set` while
access is pending), `INVALID_ARGUMENT` (reverse access when the partner cannot view,
`pair.trust` or `pair.confirm` for another `pairId`), `PERMISSION_DENIED`.

```json LocalRequest
{"version": {"major": 1, "minor": 0}, "requestId": "r1", "call": {"method": "pair.code.create", "params": {"access": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}, "name": "woro-macbook", "device": {"deviceId": "0d1e2f3a-4b5c-4d6e-8f7a-8b9c0d1e2f3a", "fingerprint": "310913755ee1c58c09eef389720086f0fa82078ee52bdc320c3d9e615b4ce2b4"}, "operatorIntent": "confirmed"}}}
```

```json LocalPairCode
{"code": "K7Q4M2XD", "expiresAt": "1765031834567", "access": {"preset": "work", "capabilities": ["workspace.read", "terminal.observe", "terminal.control", "terminal.manage", "files.read", "files.write", "git.read", "git.write", "chat.read", "chat.send", "workspace.open"]}}
```

`pair.code.create` runs: generate code → derive → `POST /remote/pair/codes`
→ keep the code and the chosen access in memory 10 minutes. A new call replaces
the open code. The client renders the code, QR and link and counts down from
`expiresAt`.

```json LocalPairTrust
{"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "partnerDeviceFingerprint": "310913755ee1c58c09eef389720086f0fa82078ee52bdc320c3d9e615b4ce2b4", "partnerHostFingerprint": "078eee00ff41beac13f11173644a036d49799cb03c155841cb0384b4756834c6", "operatorIntent": "confirmed"}
```

`pair.trust`: the desktop redeemer, right after verifying `hostProof`, hands
the creator's verified fingerprints to its own embedded Host. Required before
`pair.access.set` on the redeemer side.

```json LocalPairAccessSet
{"access": null, "operatorIntent": "confirmed"}
```

`pair.access.set`: store locally (new `version`), recompute open channels,
send `access.changed`, then `PUT /remote/pair/access` (retried from a
persisted outbox until acknowledged; the local record is the truth meanwhile).
`access: null` turns sharing off for the partner.

```json LocalPairConfirm
{"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "operatorIntent": "confirmed"}
```

`pair.confirm` (creator only): the owner saw the same `check` on both devices.
The pending access becomes `outgoing` (new `version`), is applied, and the
mirror is published like `pair.access.set`. Until then `PairView` has
`awaitingConfirm: true` and `outgoing: null`; after it `awaitingConfirm` is
`false`.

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
    "check": "QS0TWNFM",
    "awaitingConfirm": false
  },
  "code": null
}
```

Host events (`LocalStreamEvent::Host`, adjacently tagged `event`/`data`):

```json LocalStreamEvent
{"stream": "host", "frame": {"event": "workspace.open", "data": {"recentId": "4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c", "name": "auth-app", "rootPath": "/Users/woro/Documents/Lomi/auth-app", "by": "woro-linux"}}}
```

```json LocalHostEvent
{"event": "pair.changed", "data": {"pair": null, "code": null}}
```

`pair.changed` follows every change of `PairStatus` (code created, redeemed,
expired; access changed; pair revoked; partner renamed). Clients do not poll.

Desktop embedded Host lifecycle (R7): it runs while the user is signed in and
(a pair exists, or a code is being created, or Settings → Remote performs a
pairing action). It starts on demand for `pair.*` calls. At every start and
every relay reconnect it calls `GET /remote/pair` and reconciles (§11.6).
Workspaces are shared automatically only while `outgoing` is set.

CLI (`lomiremote`, E1C): `pair [--access view|work|full]` (code + QR in the
terminal; once connected it shows the check value and, on a terminal, asks
"Does the other device show the same code? [y/N]": y confirms, anything else
unpairs; without a terminal it leaves the pair pending), `pair --confirm`
(confirms a pending pair later), `access`, `access set view|work|full|off`, `unpair`. No "I have a
code": the CLI cannot view.

## 11. Sequences

### 11.1 Pairing (CLI Host shares to a phone)

```
CLI                     Host (woro-server)           auth-app/relay                Phone
 | pair --access work -> |                             |                             |
 |                       | code, K, lookup, hostProof  |                             |
 |                       |-- POST /pair/codes -------->| store lookup (10 min)       |
 |<- code K7Q4-M2XD, QR -|<- {expiresAt} --------------|                             |
 |                       |                             |<-- POST /pair/redeem -------| scan QR, parse, derive
 |                       |                             |   lock account, check,      |
 |                       |                             |   create pair + members     |
 |                       |                             |--- {pair, hostBundle, ----->| verify hostProof + bundle
 |                       |                             |     hostProof}              | pin Host key, show check
 |                       |<- EVENT pair.created -------| (deviceProof)               |
 |                       | verify deviceProof, keep    |                             |
 |                       | access pending, wipe code   |                             |
 | y: same check? ------>| pair.confirm: apply access  |                             |
 |                       |-- PUT /pair/access -------->| mirror, epoch 2             |
 |                       |                             |-- inventory.changed ------->| POST /remote/session
 |                       |                             |                             | -> hosts:[woro-server]
 |                       |<====== circuit (attested pairId), Noise XX, directory + access.changed =====>|
```

Target: confirmation → visible workspaces < 2 s.

### 11.2 Desktop ↔ desktop and reverse access

1. B (`woro-macbook`): Settings → Remote → "Connect a device" → preset →
   `pair.code.create` with its own `device` → code shown.
2. A (`woro-linux`): "I have a code" → redeem with `hostId` of its embedded
   Host → verify `hostProof` (covers B's Host and device keys) → `pair.trust`
   to A's Host with B's fingerprints.
3. B's Host verifies `deviceProof` (covers A's device and Host keys); B's owner
   compares the `check` and confirms; B's Host stores access B→A, publishes the mirror. A sees B's workspaces.
4. Later, A: partner card → "Share with this device" + preset →
   `pair.access.set` on A's Host → `PUT /remote/pair/access` (fromSlot 2,
   toSlot 1) → `pair.access_changed` → B gets `inventory.changed` and sees A's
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
- **Redeem while the creating Host is offline** (it cannot verify
  `deviceProof`): on reconnect it finds an active pair where it is slot 1
  without a verified partner (`GET /remote/pair` carries no proof) and calls
  `DELETE /remote/pair`; the viewer shows "woro-server did not confirm the
  connection; pair again".
- **Host restarted with an open code**: the code is lost (memory only); a
  later redeem of it ends as above.

### 11.7 Proof mismatch

Redeemer: wrong `hostProof` or bundle → `DELETE /remote/pair`, error "The code
did not match". Creator Host: wrong `deviceProof` → `DELETE /remote/pair`,
`pair.changed`, notice on the creating screen.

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

## Differences from the plan

Plan files: `remote-pairing/02-architektura.md`, `05-decyzje.md`.

1. MAC labels are prefixed (`lomi-pair-lookup`, `lomi-pair-host`,
   `lomi-pair-device`) and the code enters HKDF as its 8 ASCII bytes; salt is the
   16 raw account UUID bytes.
2. `hostProof` also binds the creator's device key and `deviceProof` the
   redeemer's Host key (zeros when absent); `deviceProof` no longer includes
   `hostFingerprint`, which the redeemer cannot know before redeeming. This
   makes desktop↔desktop reverse access verifiable on both Hosts; the desktop
   redeemer passes the creator's keys to its Host with the new `pair.trust`.
3. D4 is one shared 8-symbol `check` value instead of each side showing the
   partner's fingerprint, so the two screens can be compared.
4. The server stores no preset with the code (`remote_pair_code.preset`
   dropped): only the Host holds access. `PAIR_CODE_OPEN` is not an error: a new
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
