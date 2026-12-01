//! Device consent for the tunnel (P3a.10): which devices the Host lets in, at what level, and
//! what happens when the account revokes one. One [`DeviceConsent`] is the engine's `Policy`, the
//! uplink's `Roster` (device list, `devices.changed`, `device.revoked`, `host.revoked`) and the
//! owner-facing queue of approvals and notices.
//!
//! It lives here, not in `lomi-host-http`, because it needs the grant store and `lomi-host` is
//! where both crates meet (`lomi-host-http` stays free of the store). Not wired in yet: the call
//! site that builds the engine (P3a.9) creates it, passes `policy()` and `roster()` and gives it
//! the engine `Handle` with `set_handle`.
//!
//! Admission, in order (first match wins):
//! - no READY seen yet, other account, `expiresAt` passed (wall clock): `Refuse`;
//! - list known and the device is not on it: `Refuse`; list unknown (server flag off or unreadable
//!   list): only a device with a valid stored grant (24 h server confirmation, deadline) passes,
//!   because a new device cannot be checked against the account;
//! - `hello` auth epoch, Host access epoch or runtime generation differ: `Stale`;
//! - valid grant: refreshed (epoch, deadline), `Welcome` (`Control` only if confirmed on the Host
//!   and the ceiling allows it);
//! - new device, store full: `Refuse` plus a `GrantsFull` notice;
//! - new device, `Auto` (D5 variant 2): grant stored read-only, `Welcome(Read)`, `NewDevice` notice;
//! - new device, `Confirm`: `Pending` with the code (rate limited, else `Refuse`); approval stores
//!   the grant with control confirmed.
//!
//! Control for an `Auto` device: the service calls `request_control(circuit)` when the check says
//! `ControlNotConfirmed`; the owner `approve`s the same code, `confirm_control` is written and the
//! device's live tunnels become `Control`.

use lomi_host_http::uplink::tunnels::{
    Admission, AttestedDevice, CircuitId, Closing, Command, DeviceEntry, DeviceEvent, Handle,
    Level, Policy, Roster,
};
use lomi_host_store::{DeviceGrant, HostStore, MAX_DEVICE_GRANTS, StoreError};
use lomi_remote_crypto::Permissions;
use lomi_remote_protocol::{
    ipc::LocalDeviceMode,
    tunnel::{DeviceKind, Hello, StaleEpoch},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

/// Open approvals per account.
pub(super) const MAX_PENDING: usize = 3;
/// Approval prompts per account and hour (the code has only 20 bits).
pub(super) const MAX_PROMPTS_PER_HOUR: usize = 10;
/// Of those, what one device may use up, so it cannot block the others' prompts.
pub(super) const MAX_PROMPTS_PER_DEVICE_HOUR: usize = 3;
const HOUR_MS: u64 = 3_600_000;
const MAX_NOTICES: usize = 32;
/// Wrong codes typed in `approve` within `WRONG_WINDOW_MS` lock `approve` for `LOCKOUT_MS` and
/// deny what waits (the code has only 20 bits).
const MAX_WRONG_CODES: usize = 5;
const WRONG_WINDOW_MS: u64 = 600_000;
const LOCKOUT_MS: u64 = 60_000;
/// A control request waits this long, like a new device (`APPROVAL_DEADLINE_MS`).
const CONTROL_APPROVAL_MS: u64 = 120_000;
/// A device's server confirmation is refreshed at most this often.
const CONFIRM_EVERY_MS: u64 = 60_000;

type Id = [u8; 16];
type Key = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    /// D5 variant 2: read at once, control after the code is confirmed on the Host.
    Auto,
    /// Every new device waits for the owner.
    Confirm,
}
impl From<LocalDeviceMode> for Mode {
    fn from(m: LocalDeviceMode) -> Self {
        match m {
            LocalDeviceMode::Auto => Self::Auto,
            LocalDeviceMode::Confirm => Self::Confirm,
        }
    }
}
impl From<Mode> for LocalDeviceMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Auto => Self::Auto,
            Mode::Confirm => Self::Confirm,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    NewDevice,
    Control,
}
/// Something the owner has to answer; the TUI lists these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Approval {
    pub(super) circuit: CircuitId,
    pub(super) kind: Kind,
    pub(super) code: String,
    pub(super) grant: DeviceGrant,
    pub(super) at: u64,
}
/// Something the owner should know; drained by the TUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Notice {
    NewDevice {
        device_name: String,
        fingerprint: Key,
        waiting: bool,
    },
    ControlRequested {
        device_name: String,
        fingerprint: Key,
    },
    /// A new device was refused: all 16 grants are in use.
    GrantsFull { device_name: String },
    /// Too many prompts: the device was refused without asking.
    RateLimited { device_name: String },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ControlError {
    UnknownCircuit,
    /// The account's ceiling for this device is read-only.
    Ceiling,
    AlreadyConfirmed,
    Limited,
}

struct Inner {
    store: Arc<Mutex<HostStore>>,
    account: Id,
    mode: Mode,
    clock: Box<dyn Fn() -> u64 + Send>,
    host_fingerprint: Option<[u8; 32]>,
    handle: Option<Handle>,
    /// `(host access epoch, runtime generation)` of the current link; `None` before READY.
    epochs: Option<(u64, u64)>,
    list: Option<BTreeMap<Key, DeviceEntry>>,
    /// Last time the listed devices' server confirmation was refreshed on `authority.fresh`.
    confirmed: u64,
    /// Devices the account revoked by event since the last READY: never admitted implicitly.
    revoked: (BTreeSet<Id>, BTreeSet<Key>),
    pending: Vec<Approval>,
    /// Welcomed tunnels: device and the code both sides display.
    live: BTreeMap<CircuitId, (Key, String)>,
    prompts: VecDeque<u64>,
    device_prompts: HashMap<Key, VecDeque<u64>>,
    /// Times of wrong codes in `approve`, and until when `approve` is refused.
    wrong: VecDeque<u64>,
    locked_until: u64,
    notices: VecDeque<Notice>,
}
impl Inner {
    fn store(&self) -> MutexGuard<'_, HostStore> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn notice(&mut self, n: Notice) {
        if self.notices.len() == MAX_NOTICES {
            self.notices.pop_front();
        }
        self.notices.push_back(n);
    }
    /// The engine times out a new device's tunnel itself; a control request has no tunnel to lose.
    fn expire(&mut self, now: u64) {
        self.pending.retain(|p| {
            p.kind == Kind::NewDevice || now.saturating_sub(p.at) < CONTROL_APPROVAL_MS
        });
    }
    /// One outstanding approval per device (a new prompt replaces the older one: the owner always
    /// compares against the newest, audit H3-1), `MAX_PENDING` per account, `MAX_PROMPTS_PER_HOUR`
    /// and `MAX_PROMPTS_PER_DEVICE_HOUR` (3 an hour, stricter than the 5 per 10 minutes the pairing
    /// design asks for: each handshake has a fresh code, so prompts are the guessing budget).
    fn allow_prompt(&mut self, device: &Key, now: u64) -> bool {
        self.expire(now);
        self.prompts.retain(|t| now.saturating_sub(*t) < HOUR_MS);
        self.device_prompts.retain(|_, v| {
            v.retain(|t| now.saturating_sub(*t) < HOUR_MS);
            !v.is_empty()
        });
        if self
            .device_prompts
            .get(device)
            .is_some_and(|v| v.len() >= MAX_PROMPTS_PER_DEVICE_HOUR)
            || self
                .pending
                .iter()
                .filter(|p| p.grant.device_key != *device)
                .count()
                >= MAX_PENDING
            || self.prompts.len() >= MAX_PROMPTS_PER_HOUR
        {
            return false;
        }
        // The older prompt of this device ends; a waiting new device's circuit is closed.
        let (old, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.grant.device_key == *device);
        self.pending = rest;
        for p in old {
            if p.kind == Kind::NewDevice
                && let Some(h) = &self.handle
            {
                let _ = h.push(Command::Deny { circuit: p.circuit });
            }
        }
        self.prompts.push_back(now);
        self.device_prompts
            .entry(*device)
            .or_default()
            .push_back(now);
        true
    }
    fn revoke_where(&mut self, pick: impl Fn(&DeviceGrant) -> bool) {
        let mut store = self.store();
        for g in store
            .list_grants()
            .unwrap_or_default()
            .iter()
            .filter(|g| pick(g))
        {
            let _ = store.revoke(&g.device_key);
        }
    }

    fn admit(
        &mut self,
        circuit: CircuitId,
        d: &AttestedDevice,
        h: &Hello,
        code: &str,
    ) -> Admission {
        let now = (self.clock)();
        let Some((host_access_epoch, runtime_generation)) = self.epochs else {
            return Admission::Refuse;
        };
        let mut on_list = self.list.as_ref().map(|l| l.contains_key(&d.fingerprint));
        if d.account_id != self.account || d.expires_at <= now {
            return Admission::Refuse;
        }
        // The relay attested this device from its database a moment ago (the engine only admits
        // while the authority is fresh), possibly before `devices.changed` reached us. Waiting
        // buys nothing: whoever could lie here could forge that event too. Treat it as one;
        // a later READY or event without the device removes it again.
        if on_list == Some(false) {
            if self.revoked.0.contains(&d.device_id) || self.revoked.1.contains(&d.fingerprint) {
                return Admission::Refuse;
            }
            let (id, key) = (d.device_id, d.fingerprint);
            self.revoke_where(|g| g.device_id == id && g.device_key != key);
            if let Some(list) = &mut self.list {
                list.retain(|_, x| x.device_id != id);
                list.insert(
                    key,
                    DeviceEntry {
                        device_id: id,
                        fingerprint: key,
                        client_class: d.client_class.clone(),
                        auth_epoch: d.auth_epoch,
                        expires_at: d.expires_at,
                    },
                );
            }
            on_list = Some(true);
        }
        let Ok(grant) = self.store().get_grant(&d.fingerprint) else {
            return Admission::Refuse;
        };
        let mut grant = grant.filter(|g| g.account_id == self.account);
        // The signed key now shows up under another device id: a different device, so nothing
        // it held (control included) carries over.
        if grant.as_ref().is_some_and(|g| g.device_id != d.device_id) {
            if self.store().revoke(&d.fingerprint).is_err() {
                return Admission::Refuse;
            }
            grant = None;
        }
        // A key the owner revoked on this Host needs an explicit approval with a code.
        let Ok(tombstoned) = self.store().is_tombstoned(&d.fingerprint) else {
            return Admission::Refuse;
        };
        if tombstoned {
            grant = None;
        }
        // The server just vouched for this device (list known, link fresh): refresh at most
        // once a minute, so a long-lived uplink keeps its grants valid.
        if on_list == Some(true)
            && let Some(g) = &mut grant
            && now.saturating_sub(g.server_confirmed_at) >= CONFIRM_EVERY_MS
        {
            g.server_confirmed_at = now;
        }
        if on_list.is_none() && !grant.as_ref().is_some_and(|g| g.is_valid(now)) {
            return Admission::Refuse;
        }
        if h.auth_epoch != d.auth_epoch
            || h.host_access_epoch != host_access_epoch
            || h.runtime_generation != runtime_generation
        {
            return Admission::Stale {
                epochs: StaleEpoch {
                    auth_epoch: d.auth_epoch,
                    host_access_epoch,
                    runtime_generation,
                },
            };
        }
        if let Some(mut grant) = grant {
            grant.authorization_epoch = d.auth_epoch;
            grant.authorization_expires_at = d.expires_at;
            if !grant.is_valid(now) || self.store().upsert_grant(&grant).is_err() {
                return Admission::Refuse;
            }
            self.live.insert(circuit, (d.fingerprint, code.to_owned()));
            return Admission::Welcome {
                level: level_of(&grant),
            };
        }
        let new = DeviceGrant {
            device_key: d.fingerprint,
            account_id: d.account_id,
            device_id: d.device_id,
            device_name: h.device_name.as_str().to_owned(),
            device_kind: match h.device_kind {
                DeviceKind::Web => "web",
                DeviceKind::Mobile => "mobile",
                DeviceKind::Desktop => "desktop",
            }
            .to_owned(),
            ceiling: Permissions::Control,
            granted_at: now,
            authorization_expires_at: d.expires_at,
            authorization_epoch: d.auth_epoch,
            server_confirmed_at: now,
            control_confirmed_at: None,
        };
        let full = self
            .store()
            .list_grants()
            .map_or(true, |g| g.len() >= MAX_DEVICE_GRANTS);
        if full {
            self.notice(Notice::GrantsFull {
                device_name: new.device_name,
            });
            return Admission::Refuse;
        }
        match if tombstoned { Mode::Confirm } else { self.mode } {
            Mode::Auto => {
                if self.store().upsert_grant(&new).is_err() {
                    return Admission::Refuse;
                }
                self.notice(Notice::NewDevice {
                    device_name: new.device_name,
                    fingerprint: d.fingerprint,
                    waiting: false,
                });
                self.live.insert(circuit, (d.fingerprint, code.to_owned()));
                Admission::Welcome { level: Level::Read }
            }
            Mode::Confirm => {
                if !self.allow_prompt(&d.fingerprint, now) {
                    self.notice(Notice::RateLimited {
                        device_name: new.device_name,
                    });
                    return Admission::Refuse;
                }
                self.notice(Notice::NewDevice {
                    device_name: new.device_name.clone(),
                    fingerprint: d.fingerprint,
                    waiting: true,
                });
                self.pending.push(Approval {
                    circuit,
                    kind: Kind::NewDevice,
                    code: code.to_owned(),
                    grant: new,
                    at: now,
                });
                Admission::Pending
            }
        }
    }

    fn apply(&mut self, event: &DeviceEvent) -> Option<Closing> {
        let now = (self.clock)();
        match event {
            DeviceEvent::Ready {
                host_access_epoch,
                runtime_generation,
                devices,
            } => {
                self.epochs = Some((*host_access_epoch, *runtime_generation));
                self.revoked = Default::default();
                let Some(devices) = devices else {
                    self.list = None; // unknown: nothing is wiped, only valid grants are let in
                    return None;
                };
                let keys: Vec<Key> = devices.iter().map(|e| e.fingerprint).collect();
                {
                    let mut store = self.store();
                    let _ = store.revoke_account_devices_not_in(&self.account, &keys);
                    let _ = store.mark_server_confirmed(&keys, now);
                }
                self.list = Some(devices.iter().map(|e| (e.fingerprint, e.clone())).collect());
                Some(Box::new(move |d| !keys.contains(&d.fingerprint)))
            }
            DeviceEvent::Changed(e) => {
                let (id, key) = (e.device_id, e.fingerprint);
                self.revoked.0.remove(&id);
                self.revoked.1.remove(&key);
                // The same device with another key: the old key is gone.
                self.revoke_where(|g| g.device_id == id && g.device_key != key);
                if let Some(list) = &mut self.list {
                    list.retain(|_, x| x.device_id != id);
                    list.insert(key, e.clone());
                }
                let grant = self.store().get_grant(&key).ok().flatten();
                if let Some(mut g) = grant.filter(|g| g.account_id == self.account) {
                    g.authorization_epoch = e.auth_epoch;
                    g.authorization_expires_at = e.expires_at;
                    g.server_confirmed_at = now;
                    let _ = self.store().upsert_grant(&g);
                }
                Some(Box::new(move |d| d.device_id == id && d.fingerprint != key))
            }
            DeviceEvent::Revoked {
                device_id,
                fingerprint,
            } => {
                let (id, key) = (*device_id, *fingerprint);
                self.revoked.0.insert(id);
                self.revoked.1.extend(key);
                self.revoke_where(|g| g.device_id == id || Some(g.device_key) == key);
                if let Some(list) = &mut self.list {
                    list.retain(|k, x| x.device_id != id && Some(*k) != key);
                }
                Some(Box::new(move |d| {
                    d.device_id == id || Some(d.fingerprint) == key
                }))
            }
            DeviceEvent::Fresh => {
                if let Some(list) = &self.list
                    && now.saturating_sub(self.confirmed) >= CONFIRM_EVERY_MS
                {
                    let keys: Vec<Key> = list.keys().copied().collect();
                    if self.store().mark_server_confirmed(&keys, now).is_ok() {
                        self.confirmed = now;
                    }
                }
                None
            }
            DeviceEvent::HostRevoked => {
                self.revoke_where(|_| true);
                (self.list, self.epochs) = (None, None);
                Some(Box::new(|_| true))
            }
        }
    }
}

fn level_of(g: &DeviceGrant) -> Level {
    if g.ceiling == Permissions::Control && g.control_confirmed_at.is_some() {
        Level::Control
    } else {
        Level::Read
    }
}

/// Cheap to clone; every clone is the same consent state.
#[derive(Clone)]
pub(super) struct DeviceConsent(Arc<Mutex<Inner>>);

impl DeviceConsent {
    pub(super) fn new(store: Arc<Mutex<HostStore>>, account: Id, mode: Mode) -> Self {
        Self::with_clock(store, account, mode, || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
        })
    }
    pub(super) fn with_clock(
        store: Arc<Mutex<HostStore>>,
        account: Id,
        mode: Mode,
        clock: impl Fn() -> u64 + Send + 'static,
    ) -> Self {
        Self(Arc::new(Mutex::new(Inner {
            store,
            account,
            mode,
            clock: Box::new(clock),
            host_fingerprint: None,
            handle: None,
            epochs: None,
            list: None,
            confirmed: 0,
            revoked: Default::default(),
            pending: Vec::new(),
            live: BTreeMap::new(),
            prompts: VecDeque::new(),
            device_prompts: HashMap::new(),
            wrong: VecDeque::new(),
            locked_until: 0,
            notices: VecDeque::new(),
        })))
    }
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// For `install_tunnels(.., Box::new(c.policy()), ..)`.
    pub(super) fn policy(&self) -> Box<dyn Policy> {
        Box::new(self.clone())
    }
    /// For `uplink::install_roster`.
    pub(super) fn roster(&self) -> Box<dyn Roster> {
        Box::new(self.clone())
    }
    /// The engine handle `install_tunnels` returned; approvals need it.
    pub(super) fn set_host_fingerprint(&self, fingerprint: [u8; 32]) {
        self.inner().host_fingerprint = Some(fingerprint);
    }

    pub(super) fn host_fingerprint(&self) -> Option<[u8; 32]> {
        self.inner().host_fingerprint
    }

    pub(super) fn set_handle(&self, handle: Handle) {
        self.inner().handle = Some(handle);
    }

    pub(super) fn mode(&self) -> Mode {
        self.inner().mode
    }
    /// Stores the mode, then applies it to the next new device.
    pub(super) fn set_mode(&self, mode: Mode) -> bool {
        let mut g = self.inner();
        let saved = g.store().save_device_mode(mode.into()).is_ok();
        if saved {
            g.mode = mode;
        }
        saved
    }
    /// The owner's switch for the direct listener (D6: on until turned off). A switch that
    /// cannot be read is off: the listener is the one attack surface this setting guards.
    pub(super) fn direct_enabled(&self) -> bool {
        self.inner().store().direct_enabled().unwrap_or(false)
    }
    pub(super) fn set_direct_enabled(&self, on: bool) -> bool {
        self.inner().store().save_direct_enabled(on).is_ok()
    }
    pub(super) fn grants(&self) -> Vec<DeviceGrant> {
        self.inner().store().list_grants().unwrap_or_default()
    }
    /// The owner ends a grant: it is deleted and every live tunnel of the device is closed. The
    /// account may still list the device; if so its next connection waits for an explicit approval
    /// with a code (a tombstone, whatever the mode).
    pub(super) fn revoke(&self, key: &Key) -> bool {
        let mut g = self.inner();
        let now = (g.clock)();
        // Only a device that had a grant is marked: an unknown key would evict real tombstones.
        let Ok(had_grant) = g.store().get_grant(key).map(|x| x.is_some()) else {
            return false;
        };
        // The mark first: without it the device would come back at Read in `Auto` mode.
        if had_grant && g.store().tombstone_device(key, now).is_err() {
            return false;
        }
        let Ok(existed) = g.store().revoke(key) else {
            return false;
        };
        g.pending.retain(|p| p.grant.device_key != *key);
        if let Some(h) = &g.handle {
            let _ = h.push(Command::CloseDevice { fingerprint: *key });
        }
        existed
    }

    /// The service asks for control on `circuit` (check said `ControlNotConfirmed`). Returns the
    /// code the owner must see on both screens. Asking again on the same circuit repeats it.
    pub(super) fn request_control(&self, circuit: CircuitId) -> Result<String, ControlError> {
        let mut g = self.inner();
        let now = (g.clock)();
        let (key, code) = g
            .live
            .get(&circuit)
            .cloned()
            .ok_or(ControlError::UnknownCircuit)?;
        if let Some(p) = g.pending.iter().find(|p| p.circuit == circuit) {
            return Ok(p.code.clone());
        }
        let grant = match g.store().get_grant(&key) {
            Ok(Some(grant)) => grant,
            _ => return Err(ControlError::UnknownCircuit),
        };
        if grant.ceiling != Permissions::Control {
            return Err(ControlError::Ceiling);
        }
        if grant.control_confirmed_at.is_some() {
            return Err(ControlError::AlreadyConfirmed);
        }
        if !g.allow_prompt(&key, now) {
            g.notice(Notice::RateLimited {
                device_name: grant.device_name,
            });
            return Err(ControlError::Limited);
        }
        g.notice(Notice::ControlRequested {
            device_name: grant.device_name.clone(),
            fingerprint: key,
        });
        g.pending.push(Approval {
            circuit,
            kind: Kind::Control,
            code: code.clone(),
            grant,
            at: now,
        });
        Ok(code)
    }
    /// The owner typed the code the device shows. It must equal the Host's own code of exactly one
    /// waiting approval (the Host never displays it). False: nothing waits for that code, or it
    /// could not be stored or delivered (then it stays open).
    pub(super) fn approve(&self, typed: &str) -> bool {
        let mut g = self.inner();
        let now = (g.clock)();
        g.expire(now);
        if now < g.locked_until {
            return false;
        }
        let mut hits = g
            .pending
            .iter()
            .enumerate()
            .filter(|(_, p)| !typed.is_empty() && p.code == typed);
        let hit = match (hits.next(), hits.next()) {
            (Some((i, _)), None) => Some(i),
            _ => None,
        };
        let Some(i) = hit else {
            g.wrong.retain(|t| now.saturating_sub(*t) < WRONG_WINDOW_MS);
            g.wrong.push_back(now);
            if g.wrong.len() >= MAX_WRONG_CODES {
                g.wrong.clear();
                g.locked_until = now + LOCKOUT_MS;
                for p in std::mem::take(&mut g.pending) {
                    if p.kind == Kind::NewDevice
                        && let Some(h) = &g.handle
                    {
                        let _ = h.push(Command::Deny { circuit: p.circuit });
                    }
                }
            }
            return false;
        };
        let Some(handle) = g.handle.clone() else {
            return false;
        };
        let a = g.pending[i].clone();
        let circuit = a.circuit;
        let key = a.grant.device_key;
        let sent = match a.kind {
            Kind::NewDevice => {
                let grant = DeviceGrant {
                    server_confirmed_at: now,
                    control_confirmed_at: Some(now),
                    ..a.grant
                };
                let stored = g.store().upsert_grant(&grant);
                if matches!(stored, Err(StoreError::DeviceGrantsFull)) {
                    g.notice(Notice::GrantsFull {
                        device_name: grant.device_name.clone(),
                    });
                }
                stored.is_ok()
                    && g.store().clear_tombstone(&key).is_ok()
                    && handle
                        .push(Command::Approve {
                            circuit,
                            level: level_of(&grant),
                        })
                        .is_ok()
            }
            Kind::Control => {
                g.store().confirm_control(&key, now).is_ok()
                    && handle
                        .push(Command::SetLevel {
                            fingerprint: key,
                            level: Level::Control,
                        })
                        .is_ok()
            }
        };
        if sent {
            g.pending.remove(i);
            g.live.insert(circuit, (key, a.code));
        }
        sent
    }
    /// The owner said no. A new device's tunnel is closed; a control request just ends (the device
    /// stays read-only).
    pub(super) fn deny(&self, circuit: CircuitId) -> bool {
        let mut g = self.inner();
        let Some(i) = g.pending.iter().position(|p| p.circuit == circuit) else {
            return false;
        };
        if g.pending.remove(i).kind == Kind::NewDevice
            && let Some(h) = &g.handle
        {
            let _ = h.push(Command::Deny { circuit });
        }
        true
    }
    /// True while `approve` is refused after too many wrong codes.
    pub(super) fn approve_locked(&self) -> bool {
        let g = self.inner();
        (g.clock)() < g.locked_until
    }
    pub(super) fn pending(&self) -> Vec<Approval> {
        let mut g = self.inner();
        let now = (g.clock)();
        g.expire(now);
        g.pending.clone()
    }
    pub(super) fn take_notices(&self) -> Vec<Notice> {
        self.inner().notices.drain(..).collect()
    }
}

impl Policy for DeviceConsent {
    fn admit(&self, d: &AttestedDevice, h: &Hello, code: &str) -> Admission {
        self.admit_circuit([0; 16], d, h, code)
    }
    fn admit_circuit(
        &self,
        circuit: CircuitId,
        d: &AttestedDevice,
        h: &Hello,
        code: &str,
    ) -> Admission {
        self.inner().admit(circuit, d, h, code)
    }
    fn closed(&self, circuit: CircuitId) {
        let mut g = self.inner();
        g.pending.retain(|p| p.circuit != circuit);
        g.live.remove(&circuit);
    }
}
impl Roster for DeviceConsent {
    fn apply(&mut self, event: &DeviceEvent) -> Option<Closing> {
        self.inner().apply(event)
    }
    /// The direct listener's only source of truth: the agreed list, minus what expired. Unknown
    /// list (no READY with devices yet) means nobody.
    fn devices(&self) -> Vec<AttestedDevice> {
        let g = self.inner();
        let now = (g.clock)();
        g.list
            .iter()
            .flat_map(|l| l.values())
            .filter(|e| e.expires_at > now)
            .map(|e| AttestedDevice {
                account_id: g.account,
                device_id: e.device_id,
                client_class: e.client_class.clone(),
                fingerprint: e.fingerprint,
                auth_epoch: e.auth_epoch,
                expires_at: e.expires_at,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_host_store::Limits;
    use lomi_remote_protocol::{rpc::BoundedList, tunnel::DeviceName};
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    const ACCOUNT: Id = [1; 16];
    const T0: u64 = 10_000_000_000;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Rig {
        c: DeviceConsent,
        store: Arc<Mutex<HostStore>>,
        clock: Arc<AtomicU64>,
        inbox: Handle,
        _dir: Dir,
    }
    fn rig(mode: Mode) -> Rig {
        let path = std::env::temp_dir().join(format!("lomi-consent-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let dir = Dir(fs::canonicalize(&path).unwrap());
        let store = Arc::new(Mutex::new(
            HostStore::open(&dir.0.join("host.sqlite3"), Limits::default()).unwrap(),
        ));
        let clock = Arc::new(AtomicU64::new(T0));
        let c = {
            let clock = clock.clone();
            DeviceConsent::with_clock(store.clone(), ACCOUNT, mode, move || {
                clock.load(Ordering::SeqCst)
            })
        };
        let inbox = Handle::new(|| {});
        c.set_handle(inbox.clone());
        Rig {
            c,
            store,
            clock,
            inbox,
            _dir: dir,
        }
    }
    impl Rig {
        fn ready(&mut self, list: Option<Vec<DeviceEntry>>) -> Option<Closing> {
            self.c.apply(&DeviceEvent::Ready {
                host_access_epoch: 2,
                runtime_generation: 3,
                devices: list,
            })
        }
        fn grants(&self) -> Vec<DeviceGrant> {
            self.store.lock().unwrap().list_grants().unwrap()
        }
        fn commands(&self) -> Vec<Command> {
            self.inbox.take()
        }
    }
    fn entry(n: u8) -> DeviceEntry {
        DeviceEntry {
            device_id: [n; 16],
            fingerprint: [n; 32],
            client_class: None,
            auth_epoch: 5,
            expires_at: T0 + 3_600_000,
        }
    }
    fn device(n: u8) -> AttestedDevice {
        AttestedDevice {
            account_id: ACCOUNT,
            device_id: [n; 16],
            client_class: None,
            fingerprint: [n; 32],
            auth_epoch: 5,
            expires_at: T0 + 3_600_000,
        }
    }
    fn hello(epoch: u64) -> Hello {
        Hello {
            device_name: DeviceName::try_from("Phone".to_string()).unwrap(),
            device_kind: DeviceKind::Mobile,
            auth_epoch: epoch,
            host_access_epoch: 2,
            runtime_generation: 3,
            resume: BoundedList(vec![]),
            send_directory: false,
            device_bundle: BoundedList(vec![]),
        }
    }
    fn admit(r: &Rig, n: u8, circuit: u8) -> Admission {
        r.c.admit_circuit([circuit; 16], &device(n), &hello(5), "123456")
    }
    const READ: Admission = Admission::Welcome { level: Level::Read };

    /// A real listener behind a backend that never serves anyone.
    struct Idle;
    impl lomi_host_http::uplink::direct::Backend for Idle {
        fn fresh(&self) -> bool {
            false
        }
        fn devices(&self) -> Vec<AttestedDevice> {
            Vec::new()
        }
        fn with_engine(&self, _: &mut dyn FnMut(&mut lomi_host_http::uplink::tunnels::Engine)) {}
        fn wake(&self) {}
        fn now_ms(&self) -> u64 {
            0
        }
    }
    impl super::super::tunnel_devices::DirectListener for Arc<lomi_host_http::uplink::direct::Direct> {
        fn set_enabled(&self, on: bool) {
            lomi_host_http::uplink::direct::Direct::set_enabled(self, on);
        }
        fn status(&self) -> Option<lomi_host_http::uplink::direct::Status> {
            Some(lomi_host_http::uplink::direct::Direct::status(self))
        }
    }

    #[test]
    fn direct_ipc_sets_persists_and_fails_closed() {
        use super::super::tunnel_devices::direct_reply;
        use lomi_host_http::uplink::direct::{Config, Direct};
        use lomi_remote_protocol::ipc::{LocalCall, LocalDirectState, LocalResult};
        let r = rig(Mode::Auto);
        let listener = Direct::new(
            Arc::new(Idle),
            Config {
                addresses: Some(Vec::new()),
                ..Config::default()
            },
            true,
        );
        let status = |call| match direct_reply(&r.c, call, &listener) {
            Ok(LocalResult::Direct(s)) => s,
            other => panic!("{other:?}"),
        };
        let set = |on| LocalCall::DirectSet(LocalDirectState { enabled: on });
        assert!(
            status(LocalCall::DirectStatus {}).enabled,
            "on by default (D6)"
        );
        let off = status(set(false));
        assert!(!off.enabled && !listener.enabled(), "the listener is told");
        assert!(!r.c.direct_enabled(), "and the store keeps it");
        assert!(!status(LocalCall::DirectStatus {}).enabled);
        assert!(status(set(true)).enabled && listener.enabled());
        // a switch that cannot be read is off, and says so; a change that cannot be stored is refused
        r.store.lock().unwrap().save_direct_enabled(true).unwrap();
        r.store
            .lock()
            .unwrap()
            .damage_direct_enabled_for_test()
            .unwrap();
        assert!(!r.c.direct_enabled(), "damaged setting: closed");
        assert!(!status(LocalCall::DirectStatus {}).enabled);
    }

    #[test]
    fn the_roster_lists_only_devices_the_account_still_vouches_for() {
        let mut r = rig(Mode::Auto);
        assert!(r.c.devices().is_empty(), "no READY yet");
        r.ready(None);
        assert!(r.c.devices().is_empty(), "list unknown");
        r.ready(Some(vec![entry(1), entry(2)]));
        let ids: Vec<u8> = r.c.devices().iter().map(|d| d.device_id[0]).collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(r.c.devices()[0].account_id, ACCOUNT);
        r.c.apply(&DeviceEvent::Revoked {
            device_id: [1; 16],
            fingerprint: Some([1; 32]),
        });
        assert_eq!(r.c.devices().len(), 1, "a revoked device is gone at once");
        r.clock.store(T0 + 3_600_000, Ordering::SeqCst);
        assert!(
            r.c.devices().is_empty(),
            "an expired authorization is not served"
        );
    }

    #[test]
    fn refuses_what_the_account_does_not_vouch_for() {
        let mut r = rig(Mode::Auto);
        assert_eq!(admit(&r, 1, 1), Admission::Refuse, "no READY yet");
        r.ready(Some(vec![entry(1)]));
        let mut d = device(1);
        d.account_id = [9; 16];
        assert_eq!(
            r.c.admit_circuit([1; 16], &d, &hello(5), "1"),
            Admission::Refuse
        );
        let mut d = device(1);
        d.expires_at = T0;
        assert_eq!(
            r.c.admit_circuit([1; 16], &d, &hello(5), "1"),
            Admission::Refuse
        );
        r.ready(None);
        assert_eq!(admit(&r, 2, 1), Admission::Refuse, "list unknown, no grant");
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
    }

    #[test]
    fn stale_epochs_carry_the_current_ones() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        let Admission::Stale { epochs } = r.c.admit_circuit([1; 16], &device(1), &hello(4), "1")
        else {
            panic!()
        };
        assert_eq!(
            (
                epochs.auth_epoch,
                epochs.host_access_epoch,
                epochs.runtime_generation
            ),
            (5, 2, 3)
        );
        let mut h = hello(5);
        h.runtime_generation = 9;
        assert!(matches!(
            r.c.admit_circuit([1; 16], &device(1), &h, "1"),
            Admission::Stale { .. }
        ));
        assert!(r.grants().is_empty(), "a stale device leaves no grant");
    }

    #[test]
    fn new_device_gets_read_a_notice_and_a_refreshed_grant_next_time() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
        let g = &r.grants()[0];
        assert_eq!(
            (g.ceiling, g.control_confirmed_at),
            (Permissions::Control, None)
        );
        assert!(matches!(
            r.c.take_notices()[..],
            [Notice::NewDevice { waiting: false, .. }]
        ));
        let mut d = device(1);
        d.auth_epoch = 6;
        d.expires_at += 1000;
        let h = Hello {
            auth_epoch: 6,
            ..hello(5)
        };
        assert_eq!(r.c.admit_circuit([2; 16], &d, &h, "1"), READ);
        assert_eq!(r.grants()[0].authorization_epoch, 6);
        assert!(r.c.take_notices().is_empty(), "known device: no notice");
    }

    #[test]
    fn read_then_request_control_then_approve_raises_the_level() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
        r.c.take_notices();
        assert_eq!(r.c.request_control([1; 16]), Ok("123456".into()));
        assert_eq!(
            r.c.request_control([1; 16]),
            Ok("123456".into()),
            "same circuit repeats"
        );
        assert!(matches!(
            r.c.take_notices()[..],
            [Notice::ControlRequested { .. }]
        ));
        assert_eq!(r.c.pending().len(), 1);
        // only the typed code approves: not the circuit, not a wrong or empty code
        assert!(!r.c.approve("654321") && !r.c.approve(""));
        assert_eq!(r.c.pending().len(), 1);
        assert!(r.c.approve("123456"));
        assert!(r.c.pending().is_empty());
        assert_eq!(r.grants()[0].control_confirmed_at, Some(T0));
        assert!(matches!(
            r.commands()[..],
            [Command::SetLevel {
                fingerprint: [1, ..],
                level: Level::Control
            }]
        ));
        assert_eq!(
            r.c.request_control([1; 16]),
            Err(ControlError::AlreadyConfirmed)
        );
        // a later tunnel of the device starts at Control
        assert_eq!(
            admit(&r, 1, 2),
            Admission::Welcome {
                level: Level::Control
            }
        );
        assert_eq!(
            r.c.request_control([7; 16]),
            Err(ControlError::UnknownCircuit)
        );
    }

    #[test]
    fn confirm_mode_waits_for_the_owner_and_approval_grants_control() {
        let mut r = rig(Mode::Confirm);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), Admission::Pending);
        assert!(r.grants().is_empty(), "nothing is stored before approval");
        assert_eq!(r.c.pending()[0].code, "123456");
        assert!(r.c.approve("123456"));
        assert_eq!(r.grants()[0].control_confirmed_at, Some(T0));
        assert!(matches!(
            r.commands()[..],
            [Command::Approve {
                circuit: [1, ..],
                level: Level::Control
            }]
        ));
        // deny ends the wait and closes the circuit
        r.ready(Some(vec![entry(1), entry(2)]));
        assert_eq!(admit(&r, 2, 2), Admission::Pending);
        assert!(r.c.deny([2; 16]));
        assert!(matches!(
            r.commands()[..],
            [Command::Deny { circuit: [2, ..] }]
        ));
        assert!(r.c.pending().is_empty());
        assert!(!r.c.approve("123456"));
    }

    #[test]
    fn an_attested_device_missing_from_the_list_is_admitted_until_the_next_ready() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(2)]));
        // attestation arrived before `devices.changed`
        assert_eq!(admit(&r, 1, 1), READ);
        assert_eq!(r.grants().len(), 1);
        assert!(matches!(r.c.take_notices()[..], [Notice::NewDevice { .. }]));
        // a READY without it revokes it again
        let closing = r.ready(Some(vec![entry(2)])).unwrap();
        assert!(closing(&device(1)));
        assert!(r.grants().is_empty());
        // an unknown list still refuses
        r.ready(None);
        assert_eq!(admit(&r, 3, 3), Admission::Refuse);
    }

    #[test]
    fn a_host_local_revoke_sticks_until_approved_with_a_code() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
        assert!(r.c.revoke(&[1; 32]));
        r.commands();
        // Auto mode no longer re-grants silently: the device waits for the owner.
        assert_eq!(admit(&r, 1, 2), Admission::Pending);
        assert!(r.grants().is_empty());
        assert!(!r.c.approve("000000"));
        assert!(r.c.approve("123456"));
        assert!(matches!(r.commands()[..], [Command::Approve { .. }]));
        assert_eq!(r.grants().len(), 1);
        // approved once: the mark is gone and the grant is an ordinary one
        assert_eq!(
            admit(&r, 1, 3),
            Admission::Welcome {
                level: Level::Control
            }
        );
    }

    #[test]
    fn a_key_under_another_device_id_is_a_new_device() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
        let key = [1; 32];
        r.store.lock().unwrap().confirm_control(&key, T0).unwrap();
        assert!(r.grants()[0].control_confirmed_at.is_some());
        // same key and fingerprint, attested as another device id
        let mut other = device(1);
        other.device_id = [9; 16];
        let mut e = entry(1);
        e.device_id = [9; 16];
        r.ready(Some(vec![e]));
        assert_eq!(
            r.c.admit_circuit([2; 16], &other, &hello(5), "123456"),
            READ,
            "no inherited control"
        );
        let g = &r.grants()[0];
        assert_eq!((g.device_id, g.control_confirmed_at), ([9; 16], None));
    }

    #[test]
    fn authority_fresh_keeps_listed_grants_confirmed_once_a_minute() {
        let day = lomi_host_store::SERVER_CONFIRMATION_TTL_MS;
        let long = |n| DeviceEntry {
            expires_at: T0 + 10 * day,
            ..entry(n)
        };
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![long(1)]));
        let attested = AttestedDevice {
            expires_at: T0 + 10 * day,
            ..device(1)
        };
        let admit_late = |r: &Rig, circuit: u8| {
            r.c.admit_circuit([circuit; 16], &attested, &hello(5), "123456")
        };
        assert_eq!(admit_late(&r, 1), READ);
        r.clock.store(T0 + day - 1_000, Ordering::SeqCst);
        r.c.apply(&DeviceEvent::Fresh);
        let confirmed = |r: &Rig| r.grants()[0].server_confirmed_at;
        assert_eq!(confirmed(&r), T0 + day - 1_000);
        // a second one within the minute writes nothing
        r.clock.store(T0 + day + 30_000, Ordering::SeqCst);
        r.c.apply(&DeviceEvent::Fresh);
        assert_eq!(confirmed(&r), T0 + day - 1_000);
        r.clock.store(T0 + day + 70_000, Ordering::SeqCst);
        r.c.apply(&DeviceEvent::Fresh);
        assert_eq!(confirmed(&r), T0 + day + 70_000);
        assert!(r.grants()[0].is_valid(T0 + day + 70_000));
        // a new connection of a listed device long past 24 h is admitted, not refused
        r.clock.store(T0 + 3 * day, Ordering::SeqCst);
        assert!(matches!(admit_late(&r, 2), Admission::Welcome { .. }));
    }

    #[test]
    fn one_device_cannot_use_up_the_account_prompts() {
        let mut r = rig(Mode::Confirm);
        r.ready(Some((1..=3).map(entry).collect()));
        for i in 0..MAX_PROMPTS_PER_DEVICE_HOUR as u8 {
            assert_eq!(admit(&r, 1, 1 + i), Admission::Pending);
            r.c.closed([1 + i; 16]);
        }
        assert_eq!(
            admit(&r, 1, 9),
            Admission::Refuse,
            "the device's own budget"
        );
        assert_eq!(
            admit(&r, 2, 10),
            Admission::Pending,
            "another device still asks"
        );
    }

    #[test]
    fn a_device_gets_at_most_three_prompts_an_hour_so_a_code_cannot_be_guessed_online() {
        // Each handshake draws a fresh code (1 in 10^6), so the prompts a device can create are
        // its guessing budget: far below the 5 per 10 minutes the pairing design allows.
        let mut r = rig(Mode::Confirm);
        r.ready(Some(vec![entry(1)]));
        let mut pending = 0;
        for n in 1..=20u8 {
            r.clock.fetch_add(60_000, Ordering::SeqCst); // one handshake a minute for 20 minutes
            if r.c.admit_circuit([n; 16], &device(1), &hello(5), "123456") == Admission::Pending {
                pending += 1;
            }
        }
        assert_eq!(pending, MAX_PROMPTS_PER_DEVICE_HOUR);
        assert!(
            r.c.pending().len() <= 1,
            "the newest prompt replaced the older ones"
        );
    }

    #[test]
    fn approval_prompts_are_rate_limited() {
        let mut r = rig(Mode::Confirm);
        let list: Vec<_> = (1..=12).map(entry).collect();
        r.ready(Some(list));
        // one outstanding per device: the newer prompt replaces the older one (H3-1)
        assert_eq!(admit(&r, 1, 1), Admission::Pending);
        assert_eq!(admit(&r, 1, 2), Admission::Pending);
        assert_eq!(r.c.pending().len(), 1);
        assert_eq!(r.c.pending()[0].circuit, [2; 16]);
        assert!(
            r.commands()
                .iter()
                .any(|c| matches!(c, Command::Deny { circuit } if *circuit == [1; 16]))
        );
        // three open per account
        assert_eq!(admit(&r, 2, 3), Admission::Pending);
        assert_eq!(admit(&r, 3, 4), Admission::Pending);
        assert_eq!(admit(&r, 4, 5), Admission::Refuse);
        assert!(
            r.c.take_notices()
                .iter()
                .any(|n| matches!(n, Notice::RateLimited { .. }))
        );
        // closing the circuits frees the slots, but the hour allows 10 prompts in all
        for n in 1..=3 {
            r.c.closed([n; 16]);
        }
        r.c.closed([4; 16]);
        for (i, n) in (4..=9).enumerate() {
            assert_eq!(admit(&r, n, 10 + n), Admission::Pending, "prompt {}", 5 + i);
            r.c.closed([10 + n; 16]);
        }
        assert_eq!(
            admit(&r, 11, 30),
            Admission::Refuse,
            "11th prompt within the hour"
        );
        r.clock.fetch_add(HOUR_MS, Ordering::SeqCst);
        let mut d = device(11);
        d.expires_at += HOUR_MS; // the attestation of an hour later
        assert_eq!(
            r.c.admit_circuit([31; 16], &d, &hello(5), "1"),
            Admission::Pending
        );
    }

    #[test]
    fn a_full_store_refuses_and_says_so() {
        let mut r = rig(Mode::Auto);
        let list: Vec<_> = (1..=17).map(entry).collect();
        r.ready(Some(list));
        for n in 1..=16 {
            assert_eq!(admit(&r, n, n), READ);
        }
        r.c.take_notices();
        assert_eq!(admit(&r, 17, 17), Admission::Refuse);
        assert!(matches!(
            r.c.take_notices()[..],
            [Notice::GrantsFull { .. }]
        ));
        assert_eq!(r.grants().len(), 16);
    }

    #[test]
    fn reconciliation_removes_grants_that_vanished_while_the_host_was_off() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1), entry(2)]));
        admit(&r, 1, 1);
        admit(&r, 2, 2);
        // the Host restarts; device 1 was revoked meanwhile
        let mut r2 = rig(Mode::Auto);
        r2.store = r.store.clone();
        r2.c = DeviceConsent::with_clock(r.store.clone(), ACCOUNT, Mode::Auto, {
            let c = r.clock.clone();
            move || c.load(Ordering::SeqCst)
        });
        let closing = r2.ready(Some(vec![entry(2)])).unwrap();
        assert_eq!(
            r2.grants()
                .iter()
                .map(|g| g.device_id[0])
                .collect::<Vec<_>>(),
            [2]
        );
        assert!(closing(&device(1)) && !closing(&device(2)));
        // attested again by the relay: a new device, nothing inherited
        assert_eq!(admit(&r2, 1, 3), READ);
        assert_eq!(admit(&r2, 2, 4), READ);
    }

    #[test]
    fn an_unknown_list_wipes_nothing_and_lets_in_valid_grants_only() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1), entry(2)]));
        admit(&r, 1, 1);
        assert!(r.ready(None).is_none());
        assert_eq!(r.grants().len(), 1);
        assert_eq!(admit(&r, 1, 2), READ, "valid grant");
        assert_eq!(
            admit(&r, 2, 3),
            Admission::Refuse,
            "new device cannot be checked"
        );
        // 24 h without server confirmation: the grant is no longer valid
        r.clock.fetch_add(24 * HOUR_MS + 1, Ordering::SeqCst);
        let mut d = device(1);
        d.expires_at += 24 * HOUR_MS + 1;
        assert_eq!(
            r.c.admit_circuit([4; 16], &d, &hello(5), "1"),
            Admission::Refuse
        );
    }

    #[test]
    fn revocation_events_drop_grants_and_name_the_tunnels_to_close() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1), entry(2), entry(3)]));
        for n in 1..=3 {
            admit(&r, n, n);
        }
        // by fingerprint-less deviceId
        let close =
            r.c.apply(&DeviceEvent::Revoked {
                device_id: [1; 16],
                fingerprint: None,
            })
            .unwrap();
        assert!(close(&device(1)) && !close(&device(2)));
        assert_eq!(r.grants().len(), 2);
        assert_eq!(admit(&r, 1, 9), Admission::Refuse, "also off the list");
        // by fingerprint
        let close =
            r.c.apply(&DeviceEvent::Revoked {
                device_id: [9; 16],
                fingerprint: Some([2; 32]),
            })
            .unwrap();
        assert!(close(&device(2)) && !close(&device(3)));
        // same deviceId, new key: the old grant and its tunnels go
        let mut moved = entry(3);
        moved.fingerprint = [0x33; 32];
        let close = r.c.apply(&DeviceEvent::Changed(moved)).unwrap();
        let mut old = device(3);
        old.fingerprint = [3; 32];
        assert!(close(&old));
        assert!(r.grants().is_empty());
        // host.revoked: everything goes
        admit(&r, 1, 1);
        r.ready(Some(vec![entry(1)]));
        admit(&r, 1, 1);
        let close = r.c.apply(&DeviceEvent::HostRevoked).unwrap();
        assert!(close(&device(5)) && r.grants().is_empty());
        assert_eq!(
            admit(&r, 1, 1),
            Admission::Refuse,
            "epochs forgotten until READY"
        );
    }

    #[test]
    fn devices_changed_refreshes_deadline_and_confirmation() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        admit(&r, 1, 1);
        r.clock.fetch_add(HOUR_MS, Ordering::SeqCst);
        let mut e = entry(1);
        e.auth_epoch = 6;
        e.expires_at += 10 * HOUR_MS;
        r.c.apply(&DeviceEvent::Changed(e.clone()));
        let g = &r.grants()[0];
        assert_eq!(
            (
                g.authorization_epoch,
                g.authorization_expires_at,
                g.server_confirmed_at
            ),
            (6, e.expires_at, T0 + HOUR_MS)
        );
    }

    #[test]
    fn five_wrong_codes_deny_everything_and_lock_approve_for_a_minute() {
        let mut r = rig(Mode::Confirm);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), Admission::Pending);
        for _ in 0..5 {
            assert!(!r.c.approve("000000"));
        }
        assert!(r.c.pending().is_empty(), "pending approvals are denied");
        assert!(matches!(r.commands()[..], [Command::Deny { .. }]));
        assert!(r.c.approve_locked());
        // locked: even the right code is refused, until the minute is over
        r.clock.store(T0 + 1000, Ordering::SeqCst);
        assert_eq!(admit(&r, 1, 2), Admission::Pending);
        assert!(!r.c.approve("123456") && r.c.approve_locked());
        r.clock.store(T0 + LOCKOUT_MS, Ordering::SeqCst);
        assert!(!r.c.approve_locked());
        assert!(r.c.approve("123456"));
    }

    #[test]
    fn wrong_codes_older_than_ten_minutes_do_not_count() {
        let r = rig(Mode::Confirm);
        for _ in 0..4 {
            assert!(!r.c.approve("1"));
        }
        r.clock.store(T0 + WRONG_WINDOW_MS, Ordering::SeqCst);
        assert!(!r.c.approve("1"));
        assert!(!r.c.approve_locked());
    }

    #[test]
    fn a_control_approval_expires_after_120_seconds() {
        let mut r = rig(Mode::Auto);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), READ);
        assert!(r.c.request_control([1; 16]).is_ok());
        r.clock
            .store(T0 + CONTROL_APPROVAL_MS - 1, Ordering::SeqCst);
        assert_eq!(r.c.pending().len(), 1);
        r.clock.store(T0 + CONTROL_APPROVAL_MS, Ordering::SeqCst);
        assert!(!r.c.approve("123456"));
        assert!(r.c.pending().is_empty());
    }

    #[test]
    fn revoking_an_unknown_device_writes_no_tombstone() {
        let r = rig(Mode::Auto);
        assert!(!r.c.revoke(&[9; 32]));
        assert!(!r.store.lock().unwrap().is_tombstoned(&[9; 32]).unwrap());
    }

    #[test]
    fn closed_circuits_leave_no_approvals_behind() {
        let mut r = rig(Mode::Confirm);
        r.ready(Some(vec![entry(1)]));
        assert_eq!(admit(&r, 1, 1), Admission::Pending);
        r.c.closed([1; 16]);
        assert!(r.c.pending().is_empty() && !r.c.approve("123456"));
    }

    /// The real engine and a real Noise handshake against `DeviceConsent`.
    mod engine {
        use super::*;
        use lomi_host_http::uplink::tunnels::{Config, Engine, Out, testing::Echo};
        use lomi_remote_crypto::{
            Identity, Role, Sas, TunnelHandshake, TunnelPath, TunnelPrologue,
        };
        use lomi_remote_protocol::tunnel::HostGreeting;
        use serde_json::{Value, json};

        const HASH: [u8; 32] = [7; 32];
        const HOST_ID: Id = [0xb2; 16];

        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
        fn dashed(id: &Id) -> String {
            let h = hex(id);
            format!(
                "{}-{}-{}-{}-{}",
                &h[..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..]
            )
        }
        struct World {
            r: Rig,
            e: Engine,
            host: lomi_remote_crypto::SignedBundle,
            log: Arc<Mutex<Vec<String>>>,
            id: Identity,
        }
        fn world(mode: Mode) -> World {
            let r = rig(mode);
            let host = Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap();
            let bundle = host.public_bundle();
            let echo = Echo::default();
            let log = echo.log.clone();
            let e = Engine::new(
                Config {
                    identity: host,
                    host_id: HOST_ID,
                    contract_hash: HASH,
                },
                r.c.policy(),
                Box::new(echo),
                r.inbox.clone(),
            )
            .unwrap();
            let id = Identity::generate(ACCOUNT, [1; 16], Role::Device, 1).unwrap();
            World {
                r,
                e,
                host: bundle,
                log,
                id,
            }
        }
        fn entry_of(id: &Identity) -> DeviceEntry {
            let b = &id.public_bundle().bundle;
            DeviceEntry {
                device_id: b.subject_id,
                fingerprint: b.fingerprint().unwrap(),
                client_class: None,
                auth_epoch: 5,
                expires_at: T0 + HOUR_MS,
            }
        }
        impl World {
            /// Relay-side `circuit.open`, then the device's three messages; returns the device
            /// side of the tunnel and what the Host sent after message 3.
            fn connect(&mut self, c: u8) -> (lomi_remote_crypto::Tunnel, Sas, Vec<Out>) {
                let circuit = [c; 16];
                let e = entry_of(&self.id);
                let Value::Object(ev) = json!({
                    "circuitId": hex(&circuit), "nonce": hex(&circuit),
                    "device": {"accountId": dashed(&ACCOUNT), "deviceId": dashed(&e.device_id),
                        "clientClass": "native",
                        "attestation": {"fingerprint": hex(&e.fingerprint), "authEpoch": "5",
                                        "expiresAt": e.expires_at}},
                }) else {
                    unreachable!()
                };
                self.e.on_circuit_open(&ev, 0);
                let host_fp = self.host.bundle.fingerprint().unwrap();
                let p = TunnelPrologue {
                    contract_hash: HASH,
                    path: TunnelPath::Relay,
                    circuit_id: circuit,
                    nonce: circuit,
                    host_id: HOST_ID,
                    host_fingerprint: host_fp,
                    device_fingerprint: e.fingerprint,
                    account_id: ACCOUNT,
                };
                let mut hs = TunnelHandshake::device(&self.id, &p, &self.host, &host_fp).unwrap();
                let send = |w: &mut Self, b: &[u8]| w.e.on_data(&[&circuit[..], b].concat(), 0);
                send(self, &hs.write_message(&[]).unwrap());
                let Some(Out::Data { bytes, .. }) = self.e.take_out().into_iter().next() else {
                    panic!("message 2 expected")
                };
                hs.read_message(&bytes).unwrap();
                let hello: Hello = serde_json::from_value(json!({
                    "deviceName": "T", "deviceKind": "web", "authEpoch": 5, "hostAccessEpoch": 2,
                    "runtimeGeneration": 3, "resume": [], "sendDirectory": false,
                    "deviceBundle": serde_json::to_vec(&self.id.public_bundle()).unwrap(),
                }))
                .unwrap();
                let m3 = hs.write_message(&hello.encode().unwrap()).unwrap();
                let sas = hs.sas().unwrap();
                let noise = hs.into_transport().unwrap();
                send(self, &m3);
                (noise, sas, self.e.take_out())
            }
            fn greeting(noise: &mut lomi_remote_crypto::Tunnel, outs: &[Out]) -> HostGreeting {
                let Some(Out::Data { bytes, .. }) = outs.first() else {
                    panic!("{outs:?}")
                };
                HostGreeting::decode(&noise.decrypt(bytes).unwrap()).unwrap()
            }
            fn revoke(&mut self, n: u8) {
                let id = [n; 16];
                let close = self
                    .r
                    .c
                    .apply(&DeviceEvent::Revoked {
                        device_id: id,
                        fingerprint: None,
                    })
                    .unwrap();
                self.e.close_where("deviceRevoked", close);
            }
        }

        #[test]
        fn confirm_mode_gives_approval_pending_and_no_data_until_approved() {
            let mut w = world(Mode::Confirm);
            w.r.ready(Some(vec![entry_of(&w.id)]));
            let (mut noise, sas, outs) = w.connect(1);
            let HostGreeting::ApprovalPending(p) = World::greeting(&mut noise, &outs) else {
                panic!("approval.pending expected")
            };
            let code = sas.code_from_reveal(&p.reveal).unwrap();
            assert_eq!(outs.len(), 1);
            assert_eq!(
                w.r.c.pending()[0].code,
                code,
                "the Host shows the same code"
            );
            assert!(
                w.log.lock().unwrap().is_empty(),
                "the service heard nothing"
            );
            assert!(w.r.c.approve(&code));
            w.e.drain_commands();
            let outs = w.e.take_out();
            assert_eq!(
                World::greeting(&mut noise, &outs),
                HostGreeting::Welcome(lomi_remote_protocol::tunnel::Welcome { directory: false })
            );
            assert_eq!(*w.log.lock().unwrap(), ["open"]);
        }

        #[test]
        fn revocation_closes_the_live_tunnel_on_the_event_and_refuses_the_next() {
            let mut w = world(Mode::Auto);
            w.r.ready(Some(vec![entry_of(&w.id)]));
            let (mut noise, _, outs) = w.connect(1);
            assert!(matches!(
                World::greeting(&mut noise, &outs),
                HostGreeting::Welcome(_)
            ));
            w.revoke(1);
            assert_eq!(
                w.e.take_out(),
                [Out::Close { circuit: [1; 16] }],
                "no timer involved"
            );
            assert_eq!(w.log.lock().unwrap().last().unwrap(), "close deviceRevoked");
            assert!(w.r.grants().is_empty());
            // it comes back with a new circuit: not on the list any more
            let (_, _, outs) = w.connect(2);
            assert_eq!(outs, [Out::Close { circuit: [2; 16] }]);
        }

        #[test]
        fn revoked_while_the_host_was_off_is_refused_after_start() {
            let mut w = world(Mode::Auto);
            w.r.ready(Some(vec![entry_of(&w.id)]));
            let (mut noise, _, outs) = w.connect(1);
            assert!(matches!(
                World::greeting(&mut noise, &outs),
                HostGreeting::Welcome(_)
            ));
            w.e.link_down(); // the Host stops
            // restart: same store, READY without the device
            let mut w2 = world(Mode::Auto);
            w2.r.c = DeviceConsent::with_clock(w.r.store.clone(), ACCOUNT, Mode::Auto, || T0);
            w2.e = {
                let host = Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap();
                w2.host = host.public_bundle();
                Engine::new(
                    Config {
                        identity: host,
                        host_id: HOST_ID,
                        contract_hash: HASH,
                    },
                    w2.r.c.policy(),
                    Box::new(Echo::default()),
                    w2.r.inbox.clone(),
                )
                .unwrap()
            };
            w2.id = Identity::import_secret_seed_blob(
                &w.id.export_secret_seed_blob().unwrap(),
                &w.id.public_bundle(),
            )
            .unwrap();
            w2.r.ready(Some(vec![]));
            assert!(
                w2.r.grants().is_empty(),
                "the grant is gone before anyone connects"
            );
            // the relay attests it again: admitted as a new device (Read, no inherited grant)
            let (mut noise, _, outs) = w2.connect(1);
            assert!(matches!(
                World::greeting(&mut noise, &outs),
                HostGreeting::Welcome(_)
            ));
        }

        #[test]
        fn the_authorization_deadline_closes_a_live_tunnel() {
            let mut w = world(Mode::Auto);
            w.r.ready(Some(vec![entry_of(&w.id)]));
            let (mut noise, _, outs) = w.connect(1);
            assert!(matches!(
                World::greeting(&mut noise, &outs),
                HostGreeting::Welcome(_)
            ));
            w.e.expire(T0 + HOUR_MS - 1);
            assert!(w.e.take_out().is_empty());
            w.e.expire(T0 + HOUR_MS);
            assert_eq!(w.e.take_out(), [Out::Close { circuit: [1; 16] }]);
            assert_eq!(
                w.log.lock().unwrap().last().unwrap(),
                "close authorizationExpired"
            );
        }
    }
}
