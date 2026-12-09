//! On-device directory (`04-bezpieczenstwo.md`, decision D2): Hosts, workspaces and
//! their availability, kept between launches so the list shows in the first frame.
//! Names only, never content. The core does no I/O: the platform loads and stores
//! the blob, keeps the key in the OS keystore and supplies the nonce.
//!
//! Merge rules: the server is authoritative. A session response or an
//! `inventory.changed` snapshot (a full one: `seq` is ignored) replaces the Host
//! list, but a Host entry never moves back to an older
//! `(accessEpoch, runtimeGeneration)`, and a revoked Host cannot return below its
//! revocation epoch. For an online Host the snapshot's workspaces are exact; an
//! offline Host (listed without workspaces) keeps its last known ones. A workspace
//! `workspaceEpoch` is an opaque UUID compared for equality only: a cached name is
//! kept while the epoch is unchanged and dropped when it changes. `presence`
//! updates one known Host; the READY state lists the published Hosts without
//! workspaces ([`Directory::apply_ready_state`]). `revoked` wipes the directory.
//!
//! Pairing (`docs/specs/pairing.md`): the directory holds the account's [`Pair`] and lists only
//! the partner's Host. This device is the viewer: it creates the code ([`Directory::pair_code_new`],
//! held in memory for 10 minutes with its CPace exchange, never stored) and the sharer redeems it.
//! The partner Host key is pinned only from a key confirmation: `hostConfirm` of the `pair.created` event verified here
//! ([`Directory::apply_pair_created`]) or the pair as the desktop's own Host verified it
//! ([`Directory::trust_pair`]); the server never sets or replaces it. A different value from
//! the server is kept as pending (`pinMismatch`, no tunnel) and never adopted: a new key means
//! pairing again. Without a pair, or when the server reports no pair or another one, the
//! directory lists no Host ([`Effect::PairRevoked`]). `access.changed` from the Host updates the
//! Host's [`PairAccess`] in place. `wipe` keeps the pair (a logout revokes it on the server; a
//! lock does not): the platform takes it with [`Directory::retained_pair`] and hands it to the
//! next directory ([`Directory::with_pair`]).
//!
//! Blob format v2 (the optional `pair` plaintext key was added without a version bump; blobs
//! from before pairing open without a pair, and their trust-on-first-use `pins` are ignored; v1
//! had decimal workspace epochs; a v1 blob is refused with [`Error::Version`] and must be
//! discarded) (all integers big endian):
//! `"LRDR" | version u8 | key_id u32 | nonce[24] | XChaCha20-Poly1305(plaintext) + tag[16]`.
//! Associated data: header (first 9 bytes) | len u32 | account id | len u32 | device id.
//! Plaintext: strict JSON in a fixed key order with Hosts sorted by id, so equal
//! directories give equal plaintext.
//!
//! Logout, revoke and lock: the platform destroys the key, raises its stored
//! `min_key_id` and calls [`Directory::wipe`]. Without the key the blob cannot be
//! read; with `min_key_id` raised the core also refuses the old blob if a copy of
//! the old key survived somewhere.

use crate::direct::{self, Endpoints, Path};
use crate::json::{self, Object};
use crate::session::{DeviceState, HostEntry, SessionResponse, parse_host};
use crate::tunnel::{hex, unhex};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use lomi_remote_crypto::pairing::{self, Fingerprint, PairCode, ViewerExchange};
use lomi_remote_protocol::tunnel::{
    DirectoryChange, DirectoryChat, DirectoryLogo, DirectoryMessage, DirectoryTerminal,
};
use lomi_remote_protocol::{PairAccess, PairCreatedEvent, PairSlot};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub const FORMAT_VERSION: u8 = 2;
pub const NONCE_LEN: usize = 24;
const MAGIC: &[u8; 4] = b"LRDR";
const HEADER_LEN: usize = 9;
const TAG_LEN: usize = 16;
/// Largest plaintext the core seals or opens.
pub const MAX_PLAINTEXT_BYTES: usize = 1 << 20;

/// A 256-bit key from the OS keystore, tagged with the platform's key id.
/// Wiped from memory on drop.
pub struct Key {
    pub id: u32,
    bytes: [u8; 32],
}

impl Key {
    pub fn new(id: u32, bytes: [u8; 32]) -> Self {
        Key { id, bytes }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Directory was wiped; nothing to seal.
    Wiped,
    /// Not a directory blob (short, wrong magic).
    BadFormat,
    /// Blob from another format version; discard it and refetch from the server.
    Version(u8),
    /// Key id below the platform's floor: the blob predates a logout or rotation.
    Stale,
    /// No key with the blob's id was supplied.
    NoKey,
    /// Authentication failed: tampered blob, wrong key, account or device.
    Auth,
    /// Data or plaintext is malformed or too large.
    Malformed,
    /// The response belongs to another account or device.
    Mismatch,
    /// Pairing: `pair.created` cannot be accepted (no held code or an expired one, a malformed
    /// event or member). Call `DELETE /remote/pair` and ask for a new code.
    ProofMismatch,
    /// The OS entropy source failed.
    Entropy,
}

/// What a merge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Unchanged,
    /// Store the directory again (and render it).
    Changed,
    /// Access was revoked: the directory is already wiped; destroy the key and the stored blob.
    Revoked,
    /// The pair ended (revoked, or the server reports none or another one): the partner and its
    /// Host are gone. Close the tunnels to it and store the directory again.
    PairRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub id: String,
    /// Known only from the Host; kept across server snapshots, which carry no names.
    pub name: Option<String>,
    /// Opaque UUID, equality only.
    pub epoch: String,
    /// Chat sessions from the Host's `directory` stream (metadata only), most recent first.
    pub chats: Vec<DirectoryChat>,
    /// Terminals from the same stream (metadata only), in the Host's order.
    pub terminals: Vec<DirectoryTerminal>,
    /// From the same stream; `None` until the Host says (the platform shows its default icon).
    pub logo: Option<DirectoryLogo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub id: String,
    /// Known only from the Host; kept across server snapshots, which carry no names.
    pub name: Option<String>,
    pub online: bool,
    pub access_epoch: u64,
    pub runtime_generation: u64,
    pub workspaces: Vec<Workspace>,
    /// Where the Host takes direct connections, as it said so itself inside a tunnel (never from
    /// the server) and only while its listener id matches the pinned key.
    pub direct: Option<Endpoints>,
    /// What this device may do there: from the session (server mirror) or, newer, the Host's own
    /// `access.changed`.
    pub access: Option<PairAccess>,
}

impl Host {
    fn stamp(&self) -> (u64, u64) {
        (self.access_epoch, self.runtime_generation)
    }
}

/// The account's pair as this device verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub pair_id: String,
    pub epoch: u64,
    /// The partner's display name and kind (`desktop`, `host`, ...), for the UI.
    pub partner_name: Option<String>,
    pub partner_kind: Option<String>,
    /// The partner Host's key, verified by a pairing MAC; `None` while it shares from no Host.
    pub host_fingerprint: Option<Fingerprint>,
    /// The partner Host's id: from the redeem response, or the first server entry that reports
    /// the verified key.
    pub host_id: Option<String>,
    /// Another key the server reported for that Host since; never trusted.
    pending: Option<Fingerprint>,
}

impl Pair {
    /// Blob and bridge JSON (`directory.wipe` / `directory.new`).
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("pairId".into(), self.pair_id.clone().into());
        o.insert("epoch".into(), self.epoch.to_string().into());
        let mut opt = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                o.insert(k.into(), v.into());
            }
        };
        opt("partnerName", self.partner_name.clone());
        opt("partnerKind", self.partner_kind.clone());
        opt("hostFingerprint", self.host_fingerprint.map(|f| hex(&f)));
        opt("hostId", self.host_id.clone());
        opt("pending", self.pending.map(|f| hex(&f)));
        Value::Object(o)
    }

    pub fn from_json(o: &Object) -> Result<Self, Error> {
        let fp = |k: &str| -> Result<Option<Fingerprint>, Error> {
            opt_str(o, k)?
                .map(|s| unhex(&s).ok_or(Error::Malformed))
                .transpose()
        };
        let p = Pair {
            pair_id: str_of(o, "pairId")?.to_owned(),
            epoch: dec(str_of(o, "epoch")?)?,
            partner_name: opt_str(o, "partnerName")?,
            partner_kind: opt_str(o, "partnerKind")?,
            host_fingerprint: fp("hostFingerprint")?,
            host_id: opt_str(o, "hostId")?,
            pending: fp("pending")?,
        };
        if p.host_id.is_some() && p.host_fingerprint.is_none() {
            return Err(Error::Malformed);
        }
        Ok(p)
    }
}

/// A member's fingerprint as sent by the server; absent = [`pairing::NONE`].
fn member_fp(
    f: Option<&lomi_remote_protocol::IdentityFingerprintHex>,
) -> Result<Fingerprint, Error> {
    f.map_or(Ok(pairing::NONE), |f| {
        pairing::hex32(f.expose_wire()).ok_or(Error::Malformed)
    })
}

fn uuid_bytes(s: &str) -> Result<[u8; 16], Error> {
    unhex(&s.replace('-', "")).ok_or(Error::Malformed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    account_id: String,
    device_id: String,
    hosts: BTreeMap<String, Host>,
    /// Highest revoked epoch per Host id; entries at or below it are ignored.
    revoked: BTreeMap<String, u64>,
    pair: Option<Pair>,
    /// The code this viewer shows; memory only, never in the blob.
    open_code: Option<OpenCode>,
    /// The path that last completed a tunnel, per `(host id, network)`; the network is an opaque
    /// label from the platform (for example a hash of the Wi-Fi's gateway).
    paths: BTreeMap<(String, String), Path>,
    wiped: bool,
}

/// The pairing code this viewer created and waits for the sharer to redeem.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenCode {
    code: PairCode,
    /// The current CPace exchange (shared, never copied: it holds a secret scalar).
    exchange: Held,
    /// 1..=[`MAX_EXCHANGES`].
    number: u8,
    device_fp: Fingerprint,
    viewer_host_fp: Fingerprint,
    expires_at: u64,
}

/// A CPace exchange: `sid` for matching events, the exchange itself until `finish` consumes it.
#[derive(Debug, Clone)]
struct Held {
    sid: [u8; pairing::SID_LEN],
    exchange: Option<Arc<ViewerExchange>>,
}
impl Held {
    fn new(x: ViewerExchange) -> Self {
        Held {
            sid: *x.sid(),
            exchange: Some(Arc::new(x)),
        }
    }
}
impl PartialEq for Held {
    fn eq(&self, o: &Self) -> bool {
        self.sid == o.sid
    }
}
impl Eq for Held {}

/// One code allows this many exchanges (pairing.md 5.6).
pub const MAX_EXCHANGES: u8 = 3;

/// A fresh code and the first exchange for `POST /remote/pair/codes`.
#[derive(Debug)]
pub struct PairCodeOffer {
    pub code: PairCode,
    pub sid: [u8; pairing::SID_LEN],
    pub ya: [u8; 32],
    /// Unix ms; the server's own expiry is never later.
    pub expires_at: u64,
}

/// What a `pair.created` event did.
#[derive(Debug)]
pub enum PairCreatedOutcome {
    /// Not for the current exchange (a stale `sid`) or a pair already adopted: nothing changed.
    Ignored,
    /// `hostConfirm` verified: the Host key is pinned and the code wiped. Platform: `POST
    /// /remote/pair/confirm` with `device_confirm`.
    Paired(PairCreated),
    /// Wrong code (or a malformed `Yb`) on exchange 1 or 2: the code stays; platform: `PUT
    /// /remote/pair/codes` with the new `sid` and `ya`.
    Retry(PairRetry),
    /// Wrong code on the last exchange: the code is wiped; platform: `DELETE /remote/pair`.
    Exhausted,
}

#[derive(Debug)]
pub struct PairRetry {
    pub sid: [u8; pairing::SID_LEN],
    pub ya: [u8; 32],
    /// The exchange now current (2 or 3).
    pub exchange: u8,
}

/// What a verified `pair.created` adopted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCreated {
    pub pair_id: String,
    pub epoch: u64,
    pub partner_name: String,
    pub partner_kind: String,
    pub host_id: String,
    pub host_fingerprint: Fingerprint,
    /// The sharer desktop's device key; [`pairing::NONE`] for the CLI.
    pub partner_device_fingerprint: Fingerprint,
    pub device_confirm: [u8; 32],
}

/// Remembered paths kept; a new one past it replaces the oldest key.
const MAX_PATHS: usize = 64;
const MAX_NETWORK: usize = 64;

fn dec(s: &str) -> Result<u64, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed);
    }
    s.parse().map_err(|_| Error::Malformed)
}

fn str_of<'a>(o: &'a Object, k: &str) -> Result<&'a str, Error> {
    o.get(k).and_then(Value::as_str).ok_or(Error::Malformed)
}

fn opt_str(o: &Object, k: &str) -> Result<Option<String>, Error> {
    o.get(k)
        .map(|v| v.as_str().map(str::to_owned).ok_or(Error::Malformed))
        .transpose()
}

fn to_host(e: HostEntry) -> Result<Host, Error> {
    let mut ids = std::collections::BTreeSet::new();
    let workspaces = e
        .workspaces
        .into_iter()
        .map(|w| {
            if !ids.insert(w.id.clone()) {
                return Err(Error::Malformed);
            }
            Ok(Workspace {
                epoch: w.epoch,
                id: w.id,
                name: w.name,
                chats: Vec::new(),
                terminals: Vec::new(),
                logo: None,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Host {
        access_epoch: dec(&e.access_epoch)?,
        runtime_generation: dec(&e.runtime_generation)?,
        id: e.id,
        name: e.name,
        online: e.online,
        workspaces,
        direct: None,
        access: e.access,
    })
}

impl Directory {
    pub fn new(account_id: impl Into<String>, device_id: impl Into<String>) -> Self {
        Directory {
            account_id: account_id.into(),
            device_id: device_id.into(),
            hosts: BTreeMap::new(),
            revoked: BTreeMap::new(),
            pair: None,
            open_code: None,
            paths: BTreeMap::new(),
            wiped: false,
        }
    }

    /// Hosts sorted by id.
    pub fn hosts(&self) -> impl Iterator<Item = &Host> {
        self.hosts.values()
    }

    pub fn host(&self, id: &str) -> Option<&Host> {
        self.hosts.get(id)
    }

    pub fn is_wiped(&self) -> bool {
        self.wiped
    }

    /// Logout / revoke / lock: drops everything but the pair and refuses further sealing. A
    /// pending server value is dropped (never trusted). The platform must also destroy the key
    /// and the stored blob.
    pub fn wipe(&mut self) {
        self.hosts.clear();
        self.revoked.clear();
        if let Some(p) = &mut self.pair {
            p.pending = None;
        }
        self.paths.clear();
        self.open_code = None;
        self.wiped = true;
    }

    /// The verified pair, to carry across a wipe.
    pub fn retained_pair(&self) -> Option<&Pair> {
        self.pair.as_ref()
    }

    /// Starts from a pair kept across a wipe.
    pub fn with_pair(mut self, pair: Option<Pair>) -> Self {
        self.pair = pair;
        self
    }

    pub fn pair(&self) -> Option<&Pair> {
        self.pair.as_ref()
    }

    /// The pinned fingerprint (the partner Host's verified key) and whether the server now
    /// reports another one. The platform gives the fingerprint to `tunnel.new`, never the
    /// server's value.
    pub fn host_pin(&self, host_id: &str) -> (Option<[u8; 32]>, bool) {
        match &self.pair {
            Some(p) if p.host_id.as_deref() == Some(host_id) => {
                (p.host_fingerprint, p.pending.is_some())
            }
            _ => (None, false),
        }
    }

    /// Viewer: generates the code to show with its first CPace exchange (`sid`, `ya` for
    /// `POST /remote/pair/codes`) and holds both for 10 minutes, replacing an open code. When the
    /// call fails, [`Directory::pair_code_cancel`].
    pub fn pair_code_new(
        &mut self,
        device_fp: &Fingerprint,
        viewer_host_fp: &Fingerprint,
        now: u64,
    ) -> Result<PairCodeOffer, Error> {
        self.live()?;
        let account = uuid_bytes(&self.account_id)?;
        let code = pairing::generate_code().map_err(|_| Error::Entropy)?;
        let exchange = ViewerExchange::start(&code, &account).map_err(|_| Error::Entropy)?;
        let expires_at = now.saturating_add(lomi_remote_protocol::PAIR_CODE_TTL_MS);
        let offer = PairCodeOffer {
            code: code.clone(),
            sid: *exchange.sid(),
            ya: *exchange.ya(),
            expires_at,
        };
        self.open_code = Some(OpenCode {
            code,
            exchange: Held::new(exchange),
            number: 1,
            device_fp: *device_fp,
            viewer_host_fp: *viewer_host_fp,
            expires_at,
        });
        Ok(offer)
    }

    /// Wipes the held code; true when there was one (then `DELETE /remote/pair/codes`).
    pub fn pair_code_cancel(&mut self) -> bool {
        self.open_code.take().is_some()
    }

    /// Whether a code is held (it may have expired; [`Directory::pair_code`] checks).
    pub fn has_pair_code(&self) -> bool {
        self.open_code.is_some()
    }

    /// The held code, its expiry and current exchange number unless it expired (an expired one
    /// is wiped).
    pub fn pair_code(&mut self, now: u64) -> Option<(&PairCode, u64, u8)> {
        if self.open_code.as_ref().is_some_and(|c| c.expires_at <= now) {
            self.open_code = None;
        }
        self.open_code
            .as_ref()
            .map(|c| (&c.code, c.expires_at, c.number))
    }

    /// Viewer: the `pair.created` device-feed event (`data`). An event for another `sid` or for
    /// the pair already adopted is [`PairCreatedOutcome::Ignored`]. Otherwise it verifies
    /// `hostConfirm` over the sharer's keys with the current exchange: on success it pins the
    /// sharer's Host key, wipes the code and returns the `deviceConfirm`; on a wrong code it starts
    /// the next exchange for the same code, or wipes it after the third. Every other failure (no
    /// held or an expired code, a malformed event or member) wipes the code and is
    /// [`Error::ProofMismatch`]: call `DELETE /remote/pair`.
    pub fn apply_pair_created(
        &mut self,
        data: &Object,
        now: u64,
    ) -> Result<PairCreatedOutcome, Error> {
        self.live()?;
        let Ok(e) =
            serde_json::from_value::<PairCreatedEvent>(serde_json::Value::Object(data.clone()))
        else {
            self.open_code = None;
            return Err(Error::ProofMismatch);
        };
        if self
            .pair
            .as_ref()
            .is_some_and(|p| p.pair_id == String::from(e.pair_id))
        {
            return Ok(PairCreatedOutcome::Ignored);
        }
        if self.open_code.as_ref().is_some_and(|c| c.expires_at <= now) {
            self.open_code = None;
        }
        // A stale or replayed event for another pair must not revoke the current one.
        if self.open_code.is_none() && self.pair.is_some() {
            return Ok(PairCreatedOutcome::Ignored);
        }
        let open = self.open_code.as_ref().ok_or(Error::ProofMismatch)?;
        let sid = e.sid.as_ref().and_then(|s| unhex::<16>(s.expose_wire()));
        if sid.as_ref() != Some(&open.exchange.sid) {
            return Ok(PairCreatedOutcome::Ignored);
        }
        // `finish` consumes the exchange: one event is one guess.
        let open = self.open_code.as_mut().expect("held above");
        let exchange = open
            .exchange
            .exchange
            .take()
            .and_then(|x| Arc::try_unwrap(x).ok());
        let verified =
            self.verify_pair_created(self.open_code.as_ref().expect("held above"), exchange, &e);
        let open = self.open_code.as_mut().expect("held above");
        let created = match verified {
            Ok(Some(created)) => created,
            Ok(None) if open.number < MAX_EXCHANGES => {
                let account = uuid_bytes(&self.account_id)?;
                let next =
                    ViewerExchange::start(&open.code, &account).map_err(|_| Error::Entropy)?;
                let retry = PairRetry {
                    sid: *next.sid(),
                    ya: *next.ya(),
                    exchange: open.number + 1,
                };
                open.exchange = Held::new(next);
                open.number += 1;
                return Ok(PairCreatedOutcome::Retry(retry));
            }
            Ok(None) => {
                self.open_code = None;
                return Ok(PairCreatedOutcome::Exhausted);
            }
            Err(e) => {
                self.open_code = None;
                return Err(e);
            }
        };
        self.open_code = None;
        self.hosts.retain(|id, _| *id == created.host_id);
        self.paths.retain(|(h, _), _| *h == created.host_id);
        self.pair = Some(Pair {
            pair_id: created.pair_id.clone(),
            epoch: created.epoch,
            partner_name: Some(created.partner_name.clone()),
            partner_kind: Some(created.partner_kind.clone()),
            host_fingerprint: Some(created.host_fingerprint),
            host_id: Some(created.host_id.clone()),
            pending: None,
        });
        Ok(PairCreatedOutcome::Paired(created))
    }

    /// `Ok(None)`: the code did not match; `Err`: the event is not acceptable at all.
    fn verify_pair_created(
        &self,
        open: &OpenCode,
        exchange: Option<ViewerExchange>,
        e: &PairCreatedEvent,
    ) -> Result<Option<PairCreated>, Error> {
        let sharer = &e.partner;
        if e.you != PairSlot::VIEWER || sharer.slot != PairSlot::SHARER || !sharer.kind.can_share()
        {
            return Err(Error::ProofMismatch);
        }
        let host_id = String::from(sharer.host_id.ok_or(Error::ProofMismatch)?);
        let host_fp = member_fp(sharer.host_fingerprint.as_ref())?;
        let sharer_device_fp = member_fp(sharer.device_fingerprint.as_ref())?;
        let (Some(yb), Some(host_confirm)) = (&e.yb, &e.host_confirm) else {
            return Err(Error::ProofMismatch);
        };
        if host_fp == pairing::NONE {
            return Err(Error::ProofMismatch);
        }
        let pair_id = String::from(e.pair_id);
        let pair_bytes = uuid_bytes(&pair_id)?;
        let (Some(yb), Some(host_confirm)) = (
            pairing::hex32(yb.expose_wire()),
            pairing::hex32(host_confirm.expose_wire()),
        ) else {
            return Err(Error::ProofMismatch);
        };
        let Some(Ok(device_confirm)) = exchange.map(|x| {
            x.finish(
                &yb,
                &host_confirm,
                &host_fp,
                &sharer_device_fp,
                &open.device_fp,
                &open.viewer_host_fp,
                &pair_bytes,
            )
        }) else {
            return Ok(None);
        };
        Ok(Some(PairCreated {
            pair_id,
            epoch: e.epoch.0,
            partner_name: sharer.name.as_str().to_owned(),
            partner_kind: json_name(serde_json::to_value(sharer.kind)),
            host_id,
            host_fingerprint: host_fp,
            partner_device_fingerprint: sharer_device_fp,
            device_confirm,
        }))
    }

    /// Desktop: adopts the pair as the desktop's own Host verified it (`pair.changed` /
    /// `PairStatus` over local IPC: `partnerHostFingerprint` is MAC-verified there). The partner
    /// Host id is learned from the first server entry that reports this key. A different
    /// `pair_id` replaces the pair; the same one only updates what changed and never drops a
    /// known key (`None` keeps it).
    pub fn trust_pair(
        &mut self,
        pair_id: &str,
        epoch: u64,
        host_fingerprint: Option<Fingerprint>,
    ) -> Result<Effect, Error> {
        self.live()?;
        let pair = self.pair.as_ref().filter(|p| p.pair_id == pair_id);
        // Within one pair a key is never dropped (a Host status from before `pair.trust` has none).
        let host_fingerprint = host_fingerprint.or_else(|| pair.and_then(|p| p.host_fingerprint));
        let same = pair.filter(|p| p.host_fingerprint == host_fingerprint);
        let next = Pair {
            pair_id: pair_id.to_owned(),
            epoch: pair.map_or(epoch, |p| p.epoch.max(epoch)),
            partner_name: pair.and_then(|p| p.partner_name.clone()),
            partner_kind: pair.and_then(|p| p.partner_kind.clone()),
            host_fingerprint,
            host_id: same.and_then(|p| p.host_id.clone()),
            pending: same.and_then(|p| p.pending),
        };
        if self.pair.as_ref() == Some(&next) {
            return Ok(Effect::Unchanged);
        }
        let host_id = next.host_id.clone();
        self.hosts
            .retain(|id, _| host_id.as_deref() == Some(id.as_str()));
        self.paths
            .retain(|(h, _), _| host_id.as_deref() == Some(h.as_str()));
        self.pair = Some(next);
        Ok(Effect::Changed)
    }

    /// Drops the pair and its Host (`pair.revoked`, or the server has none or another one).
    fn end_pair(&mut self) -> Effect {
        if self.pair.take().is_none() && self.hosts.is_empty() {
            return Effect::Unchanged;
        }
        self.hosts.clear();
        self.paths.clear();
        Effect::PairRevoked
    }

    /// What the Host advertised for the direct path, if its listener id matches the pin.
    pub fn direct_endpoints(&self, host_id: &str) -> Option<&Endpoints> {
        self.hosts.get(host_id)?.direct.as_ref()
    }

    /// The path that last completed a tunnel to the Host on this network.
    pub fn path_memory(&self, host_id: &str, network: &str) -> Option<Path> {
        self.paths
            .get(&(host_id.to_owned(), network.to_owned()))
            .copied()
    }

    /// Records the path of a completed tunnel (or restores one the platform stored). False when
    /// nothing changed, the Host is unknown or the label is not usable.
    pub fn remember_path(&mut self, host_id: &str, network: &str, path: Path) -> bool {
        let key = (host_id.to_owned(), network.to_owned());
        if self.live().is_err()
            || network.is_empty()
            || network.len() > MAX_NETWORK
            || !self.hosts.contains_key(host_id)
            || self.paths.get(&key) == Some(&path)
        {
            return false;
        }
        if self.paths.len() >= MAX_PATHS && !self.paths.contains_key(&key) {
            self.paths.pop_first();
        }
        self.paths.insert(key, path);
        true
    }

    /// The server's pending fingerprint for the Host, if it differs from the pin.
    pub fn pending_fingerprint(&self, host_id: &str) -> Option<[u8; 32]> {
        self.pair
            .as_ref()
            .filter(|p| p.host_id.as_deref() == Some(host_id))?
            .pending
    }

    fn live(&self) -> Result<(), Error> {
        if self.wiped {
            Err(Error::Wiped)
        } else {
            Ok(())
        }
    }

    fn upsert(&mut self, mut h: Host) -> bool {
        if self
            .revoked
            .get(&h.id)
            .is_some_and(|r| h.access_epoch <= *r)
        {
            return false;
        }
        let old = self.hosts.get(&h.id);
        if let Some(old) = old {
            if h.stamp() < old.stamp() {
                return false;
            }
            h.name = h.name.or_else(|| old.name.clone());
            h.direct = old.direct.clone();
            h.access = h.access.or_else(|| old.access.clone());
            if !h.online {
                // The server lists no workspaces for an offline Host: keep the last known ones.
                h.workspaces = old.workspaces.clone();
            } else {
                for w in &mut h.workspaces {
                    // A new epoch means a different workspace: its cached name and chats do not
                    // carry over.
                    if let Some(o) = old
                        .workspaces
                        .iter()
                        .find(|o| o.id == w.id && o.epoch == w.epoch)
                    {
                        w.name = w.name.take().or_else(|| o.name.clone());
                        w.chats = o.chats.clone();
                        w.terminals = o.terminals.clone();
                        w.logo = o.logo.clone();
                    }
                }
            }
            if *old == h {
                return false;
            }
        }
        self.revoked.remove(&h.id);
        self.hosts.insert(h.id.clone(), h);
        true
    }

    /// Sets names learned from the Host (the server has none). Returns whether anything changed.
    pub fn set_host_name(&mut self, host_id: &str, name: &str) -> bool {
        self.live().is_ok()
            && self.hosts.get_mut(host_id).is_some_and(|h| {
                let c = h.name.as_deref() != Some(name);
                h.name = Some(name.to_owned());
                c
            })
    }

    /// Applies a Host `directory` stream message (postcard) to the chat sessions and terminals of one
    /// Host's workspaces. A snapshot sets every known workspace (those it omits lose their chats); a
    /// change sets or clears one. A workspace whose epoch differs from the cached one is left
    /// alone: the server snapshot has to bring the new epoch first. `seq` is the platform's.
    pub fn apply_host_directory(&mut self, host_id: &str, message: &[u8]) -> Result<bool, Error> {
        self.live()?;
        let message = DirectoryMessage::decode(message).map_err(|_| Error::Malformed)?;
        let pin = self.host_pin(host_id).0;
        let Some(host) = self.hosts.get_mut(host_id) else {
            return Ok(false);
        };
        let mut changed = false;
        if let DirectoryMessage::Snapshot(s) = &message {
            // Only a listing bound to the pinned key counts; none (or another key's) clears it.
            let id = crate::tunnel::unhex::<16>(&host_id.replace('-', ""));
            let direct = s
                .host
                .direct
                .as_ref()
                .zip(id)
                .zip(pin)
                .filter(|((d, id), pin)| d.listener == direct::listener_id(id, pin) && d.port != 0)
                .map(|((d, _), _)| Endpoints {
                    port: d.port,
                    addresses: d
                        .addresses
                        .0
                        .iter()
                        .copied()
                        .filter(|a| direct::allowed(*a))
                        .collect(),
                })
                .filter(|e| !e.addresses.is_empty());
            changed |= host.direct != direct;
            host.direct = direct;
        }
        let mut set = |w: &mut Workspace,
                       chats: Vec<DirectoryChat>,
                       terminals: Vec<DirectoryTerminal>,
                       logo: Option<DirectoryLogo>| {
            // Live agent state stays in the tunnel view; the stored list keeps metadata.
            let terminals: Vec<_> = terminals
                .into_iter()
                .map(|t| DirectoryTerminal { agent: None, ..t })
                .collect();
            changed |= w.chats != chats || w.terminals != terminals || w.logo != logo;
            w.chats = chats;
            w.terminals = terminals;
            w.logo = logo;
        };
        match message {
            DirectoryMessage::Snapshot(s) => {
                for w in &mut host.workspaces {
                    let (chats, terminals, logo) = s
                        .workspaces
                        .iter()
                        .find(|n| String::from(n.id) == w.id && String::from(n.epoch) == w.epoch)
                        .map(|n| (n.chats.clone(), n.terminals.clone(), n.logo.clone()))
                        .unwrap_or_default();
                    set(w, chats, terminals, logo);
                }
            }
            DirectoryMessage::Change(c) => {
                match c.change {
                    DirectoryChange::Workspace(n) => {
                        if let Some(w) = host.workspaces.iter_mut().find(|w| {
                            String::from(n.id) == w.id && String::from(n.epoch) == w.epoch
                        }) {
                            set(w, n.chats, n.terminals, n.logo);
                        }
                    }
                    DirectoryChange::Removed(id) => {
                        if let Some(w) = host
                            .workspaces
                            .iter_mut()
                            .find(|w| String::from(id) == w.id)
                        {
                            set(w, Vec::new(), Vec::new(), None);
                        }
                    }
                }
            }
            // The tunnel stays open; the platform re-renders controls from `access`.
            DirectoryMessage::AccessChanged(a) => {
                changed |= host.access.as_ref() != Some(&a.access);
                host.access = Some(a.access);
            }
        }
        Ok(changed)
    }

    pub fn set_workspace_name(&mut self, host_id: &str, workspace_id: &str, name: &str) -> bool {
        self.live().is_ok()
            && self
                .hosts
                .get_mut(host_id)
                .and_then(|h| h.workspaces.iter_mut().find(|w| w.id == workspace_id))
                .is_some_and(|w| {
                    let c = w.name.as_deref() != Some(name);
                    w.name = Some(name.to_owned());
                    c
                })
    }

    /// Keeps only the partner Host's entry and records a different key the server reports for it
    /// as pending. The id is (re)learned from an entry reporting the verified key whenever the
    /// known id is not listed, so one bogus entry cannot hide the Host for good (the tunnel checks
    /// the pinned key, not the id).
    fn partner_entries(&mut self, mut entries: Vec<HostEntry>) -> Vec<HostEntry> {
        let Some(p) = self.pair.as_mut() else {
            return Vec::new();
        };
        let Some(fp) = p.host_fingerprint else {
            return Vec::new();
        };
        if !entries
            .iter()
            .any(|e| p.host_id.as_deref() == Some(e.id.as_str()))
            && let Some(e) = entries.iter().find(|e| e.fingerprint == Some(fp))
        {
            p.host_id = Some(e.id.clone());
        }
        entries.retain(|e| p.host_id.as_deref() == Some(e.id.as_str()));
        if let Some(e) = entries.first() {
            p.pending = e.fingerprint.filter(|f| *f != fp);
        }
        entries
    }

    /// Server snapshot: entries are merged monotonically, Hosts missing from it are removed.
    fn merge_snapshot(&mut self, entries: Vec<HostEntry>) -> Result<Effect, Error> {
        let before_pair = self.pair.clone();
        let entries = self.partner_entries(entries);
        let hosts = entries
            .into_iter()
            .map(to_host)
            .collect::<Result<Vec<_>, _>>()?;
        let mut seen = std::collections::BTreeSet::new();
        if !hosts.iter().all(|h| seen.insert(h.id.clone())) {
            return Err(Error::Malformed);
        }
        let before = self.hosts.len();
        self.hosts.retain(|id, _| seen.contains(id));
        let mut changed = self.hosts.len() != before || self.pair != before_pair;
        for h in hosts {
            changed |= self.upsert(h);
        }
        Ok(if changed {
            Effect::Changed
        } else {
            Effect::Unchanged
        })
    }

    /// Merges the startup response. Nothing is changed on error.
    pub fn apply_session(&mut self, r: &SessionResponse) -> Result<Effect, Error> {
        self.live()?;
        if r.account.id != self.account_id {
            return Err(Error::Mismatch);
        }
        match &r.device {
            DeviceState::Revoked => {
                self.wipe();
                return Ok(Effect::Revoked);
            }
            DeviceState::Registered { device_id } if *device_id != self.device_id => {
                return Err(Error::Mismatch);
            }
            _ => {}
        }
        let mut next = self.clone();
        // The server is the source of truth for the pair: none or another one ends ours (a new
        // pair is adopted only through `apply_pair_created` / `trust_pair`).
        let mut ended = Effect::Unchanged;
        match (&r.pair, &mut next.pair) {
            (Some(s), Some(p)) if String::from(s.pair_id) == p.pair_id => {
                p.epoch = p.epoch.max(s.epoch.0);
                p.partner_name = Some(s.partner.name.as_str().to_owned());
                p.partner_kind = Some(json_name(serde_json::to_value(s.partner.kind)));
            }
            _ => ended = next.end_pair(),
        }
        let e = next.merge_snapshot(r.hosts.clone())?;
        *self = next;
        Ok(if ended == Effect::PairRevoked {
            ended
        } else {
            e
        })
    }

    /// Merges the link's READY `state` (`{hosts: [{hostId, online, accessEpoch,
    /// runtimeGeneration}]}`): the published Hosts, without workspaces. Hosts missing from it
    /// are removed, known Hosts keep their workspaces and names, new ones start empty until
    /// a session response or `inventory.changed` lists theirs. Nothing is changed on error.
    pub fn apply_ready_state(&mut self, state: &Object) -> Result<Effect, Error> {
        self.live()?;
        let list = state
            .get("hosts")
            .and_then(Value::as_array)
            .ok_or(Error::Malformed)?;
        let mut hosts = Vec::new();
        for v in list {
            let o = v.as_object().ok_or(Error::Malformed)?;
            hosts.push(Host {
                id: str_of(o, "hostId")?.to_owned(),
                name: None,
                online: o
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?,
                access_epoch: dec(str_of(o, "accessEpoch")?)?,
                runtime_generation: dec(str_of(o, "runtimeGeneration")?)?,
                workspaces: Vec::new(),
                direct: None,
                access: None,
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        if !hosts.iter().all(|h| seen.insert(h.id.clone())) {
            return Err(Error::Malformed);
        }
        let partner = self.pair.as_ref().and_then(|p| p.host_id.clone());
        hosts.retain(|h| partner.as_deref() == Some(h.id.as_str()));
        seen.retain(|id| partner.as_deref() == Some(id.as_str()));
        let mut next = self.clone();
        let before = next.hosts.len();
        next.hosts.retain(|id, _| seen.contains(id));
        let mut changed = next.hosts.len() != before;
        for mut h in hosts {
            // `upsert` keeps names; carry the known workspaces so only availability changes.
            if let Some(old) = next.hosts.get(&h.id) {
                h.workspaces = old.workspaces.clone();
            }
            changed |= next.upsert(h);
        }
        *self = next;
        Ok(if changed {
            Effect::Changed
        } else {
            Effect::Unchanged
        })
    }

    /// Merges a relay EVENT (`LinkEvent::Server`). Unknown events are ignored.
    /// Nothing is changed on error.
    pub fn apply_event(&mut self, name: &str, data: &Object) -> Result<Effect, Error> {
        self.live()?;
        let mut next = self.clone();
        let e = match name {
            "revoked" => {
                self.wipe();
                return Ok(Effect::Revoked);
            }
            "pair.revoked" => {
                let id = str_of(data, "pairId")?;
                if next.pair.as_ref().is_some_and(|p| p.pair_id == id) {
                    next.end_pair()
                } else {
                    Effect::Unchanged
                }
            }
            "inventory.changed" => {
                let list = data
                    .get("hosts")
                    .and_then(Value::as_array)
                    .ok_or(Error::Malformed)?;
                let entries = list
                    .iter()
                    .map(|v| {
                        let o = v.as_object().ok_or(Error::Malformed)?;
                        parse_host(o).map_err(|_| Error::Malformed)
                    })
                    .collect::<Result<_, _>>()?;
                next.merge_snapshot(entries)?
            }
            "presence" => {
                let id = str_of(data, "hostId")?;
                let online = data
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?;
                let stamp = (
                    dec(str_of(data, "accessEpoch")?)?,
                    dec(str_of(data, "runtimeGeneration")?)?,
                );
                match next.hosts.get_mut(id) {
                    Some(h) if stamp >= h.stamp() && (h.online, h.stamp()) != (online, stamp) => {
                        (h.online, h.access_epoch, h.runtime_generation) =
                            (online, stamp.0, stamp.1);
                        Effect::Changed
                    }
                    // Unknown Host: its name arrives with the next snapshot.
                    _ => Effect::Unchanged,
                }
            }
            "host.revoked" => {
                let id = str_of(data, "hostId")?;
                let epoch = dec(str_of(data, "accessEpoch")?)?;
                // An entry above the revocation epoch is a later enrolment: keep it.
                if next.hosts.get(id).is_some_and(|h| h.access_epoch > epoch) {
                    Effect::Unchanged
                } else {
                    let r = next.revoked.entry(id.to_owned()).or_insert(0);
                    *r = (*r).max(epoch);
                    next.hosts.remove(id);
                    Effect::Changed
                }
            }
            _ => Effect::Unchanged,
        };
        *self = next;
        Ok(e)
    }

    fn plaintext(&self) -> Vec<u8> {
        let hosts = self.hosts.values().map(|h| {
            let mut o = Map::new();
            o.insert("id".into(), h.id.clone().into());
            if let Some(n) = &h.name {
                o.insert("name".into(), n.clone().into());
            }
            o.insert("online".into(), h.online.into());
            o.insert("epoch".into(), h.access_epoch.to_string().into());
            o.insert("generation".into(), h.runtime_generation.to_string().into());
            if let Some(a) = &h.access {
                o.insert("access".into(), serde_json::to_value(a).unwrap_or_default());
            }
            if let Some(d) = &h.direct {
                o.insert(
                    "direct".into(),
                    serde_json::json!({ "port": d.port, "addresses": d.addresses.iter().map(ToString::to_string).collect::<Vec<_>>() }),
                );
            }
            let ws = h.workspaces.iter().map(|w| {
                let mut o = Map::new();
                o.insert("id".into(), w.id.clone().into());
                if let Some(n) = &w.name {
                    o.insert("name".into(), n.clone().into());
                }
                o.insert("epoch".into(), w.epoch.clone().into());
                if !w.chats.is_empty() {
                    o.insert(
                        "chats".into(),
                        serde_json::to_value(&w.chats).unwrap_or_default(),
                    );
                }
                if let Some(logo) = &w.logo {
                    o.insert(
                        "logo".into(),
                        serde_json::to_value(logo).unwrap_or_default(),
                    );
                }
                if !w.terminals.is_empty() {
                    o.insert(
                        "terminals".into(),
                        serde_json::to_value(&w.terminals).unwrap_or_default(),
                    );
                }
                Value::Object(o)
            });
            o.insert("workspaces".into(), ws.collect::<Vec<_>>().into());
            Value::Object(o)
        });
        let revoked = self.revoked.iter().map(|(id, e)| {
            let mut o = Map::new();
            o.insert("id".into(), id.clone().into());
            o.insert("epoch".into(), e.to_string().into());
            Value::Object(o)
        });
        let mut root = Map::new();
        if !self.paths.is_empty() {
            let paths = self.paths.iter().map(
                |((h, n), p)| serde_json::json!({ "host": h, "network": n, "path": p.name() }),
            );
            root.insert("paths".into(), paths.collect::<Vec<_>>().into());
        }
        root.insert("hosts".into(), hosts.collect::<Vec<_>>().into());
        root.insert("revoked".into(), revoked.collect::<Vec<_>>().into());
        if let Some(p) = &self.pair {
            root.insert("pair".into(), p.to_json());
        }
        // Serializing strings, bools and arrays cannot fail.
        serde_json::to_vec(&Value::Object(root)).unwrap_or_default()
    }

    fn from_plaintext(account: &str, device: &str, bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
        let Ok(Value::Object(root)) = json::parse(text) else {
            return Err(Error::Malformed);
        };
        let list = |o: &Object, k: &str| -> Result<Vec<Object>, Error> {
            o.get(k)
                .and_then(Value::as_array)
                .ok_or(Error::Malformed)?
                .iter()
                .map(|v| v.as_object().cloned().ok_or(Error::Malformed))
                .collect()
        };
        let mut d = Directory::new(account, device);
        for h in list(&root, "hosts")? {
            let host = Host {
                id: str_of(&h, "id")?.to_owned(),
                name: opt_str(&h, "name")?,
                online: h
                    .get("online")
                    .and_then(Value::as_bool)
                    .ok_or(Error::Malformed)?,
                access_epoch: dec(str_of(&h, "epoch")?)?,
                runtime_generation: dec(str_of(&h, "generation")?)?,
                // Absent in blobs written before pairing.
                access: h
                    .get("access")
                    .map(|a| serde_json::from_value(a.clone()).map_err(|_| Error::Malformed))
                    .transpose()?,
                // Absent in blobs written before the direct path.
                direct: match h.get("direct") {
                    None => None,
                    Some(Value::Object(d)) => Some(Endpoints {
                        port: d
                            .get("port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok())
                            .ok_or(Error::Malformed)?,
                        addresses: d
                            .get("addresses")
                            .and_then(Value::as_array)
                            .ok_or(Error::Malformed)?
                            .iter()
                            .map(|a| {
                                a.as_str()
                                    .and_then(|a| a.parse().ok())
                                    .filter(|a| direct::allowed(*a))
                                    .ok_or(Error::Malformed)
                            })
                            .collect::<Result<_, _>>()?,
                    }),
                    Some(_) => return Err(Error::Malformed),
                },
                workspaces: list(&h, "workspaces")?
                    .iter()
                    .map(|w| {
                        Ok(Workspace {
                            id: str_of(w, "id")?.to_owned(),
                            name: opt_str(w, "name")?,
                            epoch: str_of(w, "epoch")?.to_owned(),
                            // Absent in blobs written before chats were cached.
                            chats: match w.get("chats") {
                                None => Vec::new(),
                                Some(c) => serde_json::from_value(c.clone())
                                    .map_err(|_| Error::Malformed)?,
                            },
                            terminals: match w.get("terminals") {
                                None => Vec::new(),
                                Some(c) => serde_json::from_value(c.clone())
                                    .map_err(|_| Error::Malformed)?,
                            },
                            logo: match w.get("logo") {
                                None => None,
                                Some(c) => Some(
                                    serde_json::from_value(c.clone())
                                        .map_err(|_| Error::Malformed)?,
                                ),
                            },
                        })
                    })
                    .collect::<Result<_, Error>>()?,
            };
            if d.hosts.insert(host.id.clone(), host).is_some() {
                return Err(Error::Malformed);
            }
        }
        for r in list(&root, "revoked")? {
            let id = str_of(&r, "id")?.to_owned();
            if d.revoked.insert(id, dec(str_of(&r, "epoch")?)?).is_some() {
                return Err(Error::Malformed);
            }
        }
        // Absent until a path was remembered.
        if root.contains_key("paths") {
            for p in list(&root, "paths")? {
                let path = Path::parse(str_of(&p, "path")?).ok_or(Error::Malformed)?;
                let (host, network) = (str_of(&p, "host")?, str_of(&p, "network")?);
                if d.paths.len() >= MAX_PATHS
                    || network.is_empty()
                    || network.len() > MAX_NETWORK
                    || d.paths
                        .insert((host.to_owned(), network.to_owned()), path)
                        .is_some()
                {
                    return Err(Error::Malformed);
                }
            }
        }
        // Absent in blobs written before pairing (their trust-on-first-use `pins` are ignored).
        if let Some(p) = root.get("pair") {
            d.pair = Some(Pair::from_json(p.as_object().ok_or(Error::Malformed)?)?);
        }
        // Only the partner's Host is ever listed (a blob from before pairing lists none).
        let partner = d.pair.as_ref().and_then(|p| p.host_id.clone());
        d.hosts
            .retain(|id, _| partner.as_deref() == Some(id.as_str()));
        Ok(d)
    }

    /// Encrypts the directory under `key` with a fresh random `nonce` from the platform
    /// (never reuse a nonce with the same key). Returns the bytes to store.
    pub fn seal(&self, key: &Key, nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, Error> {
        self.live()?;
        let plain = Zeroizing::new(self.plaintext());
        if plain.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::Malformed);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plain.len() + TAG_LEN);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&key.id.to_be_bytes());
        out.extend_from_slice(&nonce);
        let aad = aad(&out[..HEADER_LEN], &self.account_id, &self.device_id);
        let ct = XChaCha20Poly1305::new((&key.bytes).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Malformed)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a stored blob for this account and device. `keys` may hold several
    /// keys during rotation (reseal with the new one afterwards); blobs whose key id
    /// is below `min_key_id` are refused. Any `Err` means: discard the blob and use
    /// the server response.
    pub fn open(
        blob: &[u8],
        account_id: &str,
        device_id: &str,
        keys: &[Key],
        min_key_id: u32,
    ) -> Result<Self, Error> {
        if blob.len() < HEADER_LEN + NONCE_LEN + TAG_LEN
            || &blob[..4] != MAGIC
            || blob.len() > MAX_PLAINTEXT_BYTES + HEADER_LEN + NONCE_LEN + TAG_LEN
        {
            return Err(Error::BadFormat);
        }
        if blob[4] != FORMAT_VERSION {
            return Err(Error::Version(blob[4]));
        }
        let key_id = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]);
        if key_id < min_key_id {
            return Err(Error::Stale);
        }
        let key = keys.iter().find(|k| k.id == key_id).ok_or(Error::NoKey)?;
        let aad = aad(&blob[..HEADER_LEN], account_id, device_id);
        let (nonce, ct) = blob[HEADER_LEN..].split_at(NONCE_LEN);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new((&key.bytes).into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| Error::Auth)?,
        );
        Self::from_plaintext(account_id, device_id, &plain)
    }
}

/// The serde (JSON) name of a protocol enum value, e.g. `PairMemberKind::Desktop` → `desktop`.
fn json_name(v: serde_json::Result<Value>) -> String {
    v.ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn aad(header: &[u8], account: &str, device: &str) -> Vec<u8> {
    let mut a = header.to_vec();
    for s in [account, device] {
        a.extend_from_slice(&(s.len() as u32).to_be_bytes());
        a.extend_from_slice(s.as_bytes());
    }
    a
}
