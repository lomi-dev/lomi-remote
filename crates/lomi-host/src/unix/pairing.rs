//! Device pairing on the Host (`docs/specs/pairing.md` §3, §5, §9.3, §10, §11). The Host shares
//! with at most one partner device, through the access record in `lomi-host-store`, which is the
//! source of truth: the server only mirrors it. One [`Pairing`] is
//! - the tunnel engine's `Policy`: only the partner device, attested for the local pair, with
//!   access, gets in;
//! - the uplink's `Roster`: READY (reconcile with `GET /remote/pair`), the device list, and the
//!   `pair.created` / `pair.revoked` / `pair.access_changed` feed events;
//! - the owner's local IPC: `pair.*` and the `host.events` subscription.
//!
//! This Host is the sharer (slot 1): the owner types the code the viewer shows, `pair.redeem`
//! answers the viewer's CPace exchange (§5.4), and the chosen access stays pending until the
//! viewer's key confirmation arrives as `pair.confirmed` and matches (§5.5). The code and the
//! CPace key are never stored here. Reconcile, flush and the dissolve
//! timer run on the pairing worker thread, never on the uplink thread; the worker sleeps until a
//! job arrives or an unconfirmed pair is due.
use lomi_host_http::{
    DataTransport,
    uplink::{
        self,
        tunnels::{
            Admission, AttestedDevice, Closing, Command, DeviceEntry, DeviceEvent, Handle, Level,
            PairEvent, Policy, Roster,
        },
    },
};
use lomi_host_store::{HostStore, PairState};
use lomi_remote_crypto::pairing::{self as crypto, NONE};
use lomi_remote_protocol::{
    AccessPreset, Capability, DecimalU64, ErrorCode, HostAccessCredential, HostId,
    IdentityFingerprintHex, LocalHostEvent, LocalPairAccessSet, LocalPairRedeem, LocalPairTrust,
    LocalWorkspaceOpenRequest, PAIR_CODE_TTL_MS, PairAccess, PairAccessPutParams,
    PairAccessPutResult, PairCodeOpenResult, PairConfirmHex, PairConfirmedEvent, PairDeleteResult,
    PairGetResult, PairHostIdentity, PairId, PairMemberKind, PairMemberRecord, PairPeer,
    PairPointHex, PairRecord, PairRedeemParams, PairRedeemResult, PairSlot, PairStatus, PairView,
    ipc::LocalError,
    tunnel::{Hello, StaleEpoch},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel},
    },
    time::{Duration, Instant},
};

/// Bumped on every change of the local pair record: open tunnels re-read their view at once
/// instead of waiting for the view cache to expire.
pub(super) static REVISION: AtomicU64 = AtomicU64::new(0);
/// Pairs forgotten while the store refused to delete their record: no reader may use them
/// until a later `forget` or reconcile deletes it.
static FORGOTTEN: Mutex<BTreeSet<[u8; 16]>> = Mutex::new(BTreeSet::new());
/// The stored pair record unless it was forgotten (every reader of the record goes through it).
pub(super) fn live(pair: Option<PairState>) -> Option<PairState> {
    let forgotten = FORGOTTEN.lock().unwrap_or_else(PoisonError::into_inner);
    pair.filter(|p| !forgotten.contains(&p.pair_id.to_bytes()))
}
const JOBS: usize = 16;
const SUBSCRIBERS: usize = 8;
const EVENTS: usize = 16;
/// Bounds of the delay before a failed reconcile is retried.
const RETRY_FIRST: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};
const RETRY_MAX: Duration = Duration::from_secs(60);
/// How long `pair.redeem` waits for the viewer's key confirmation (spec §10).
const CONFIRM_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(30)
};

/// A failed call to the pairing API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ApiError {
    /// The server answered with this code; `stored` is `expectedRevision` of a REVISION_CONFLICT.
    Remote {
        code: ErrorCode,
        stored: Option<u64>,
    },
    /// Signed out, offline, or the link carries no fresh credential.
    Unavailable,
}
type ApiResult<T> = Result<T, ApiError>;

/// `/remote/pair/*` with the Host credential (spec §7). A trait so tests play the server.
pub(super) trait PairApi: Send + Sync {
    fn open(&self) -> ApiResult<PairCodeOpenResult>;
    fn redeem(&self, p: &PairRedeemParams) -> ApiResult<PairRedeemResult>;
    fn get(&self) -> ApiResult<PairGetResult>;
    fn access_put(&self, p: &PairAccessPutParams) -> ApiResult<PairAccessPutResult>;
    fn delete(&self) -> ApiResult<PairDeleteResult>;
}

/// The real server: the actor's current credential and pinned Remote API origin, as the uplink
/// last saw them (no fresh credential: `Unavailable`).
pub(super) struct HttpApi;
fn http<T>(
    f: impl FnOnce(&DataTransport, &HostAccessCredential) -> Result<T, lomi_host_http::Error>,
) -> ApiResult<T> {
    let (transport, access) = uplink::pairing_transport().ok_or(ApiError::Unavailable)?;
    f(&transport, &access).map_err(|e| match e {
        lomi_host_http::Error::PairRemote(code) => ApiError::Remote { code, stored: None },
        _ => ApiError::Unavailable,
    })
}
impl PairApi for HttpApi {
    fn open(&self) -> ApiResult<PairCodeOpenResult> {
        http(|t, a| t.pair_open(a))
    }
    fn redeem(&self, p: &PairRedeemParams) -> ApiResult<PairRedeemResult> {
        http(|t, a| t.pair_redeem(p, a))
    }
    fn get(&self) -> ApiResult<PairGetResult> {
        http(|t, a| t.pair_get(a))
    }
    fn access_put(&self, p: &PairAccessPutParams) -> ApiResult<PairAccessPutResult> {
        http(|t, a| t.pair_access_put(p, a))
    }
    fn delete(&self) -> ApiResult<PairDeleteResult> {
        http(|t, a| t.pair_delete(a))
    }
}

pub(super) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
/// Called with the new outgoing access after every change (chat generations above the new level
/// end; `None` ends all of the partner's).
pub(super) type AccessHook = Box<dyn Fn(Option<&PairAccess>) + Send>;

struct Inner {
    store: Arc<Mutex<HostStore>>,
    account: [u8; 16],
    host_id: [u8; 16],
    host_fp: [u8; 32],
    handle: Option<Handle>,
    hook: Option<AccessHook>,
    /// Host access epoch and runtime generation of the current link (READY).
    epochs: Option<(u64, u64)>,
    /// The account's devices (READY, `devices.changed`); `None` while unknown.
    list: Option<BTreeMap<[u8; 32], DeviceEntry>>,
    revoked: BTreeSet<[u8; 32]>,
    revoked_ids: BTreeSet<[u8; 16]>,
    subscribers: Vec<SyncSender<LocalHostEvent>>,
    /// A `pair.redeem` is between the server creating the pair and this Host storing it: a
    /// reconcile must not take that pair for an unverified one.
    redeeming: bool,
    /// `pair.redeem` waits for the viewer's confirmation: `true` granted, `false` the code did
    /// not match (wrong confirmation, or the pair was revoked/dissolved first).
    waiter: Option<SyncSender<bool>>,
    /// `pair.confirmed` / `pair.revoked` that arrived while the redeem had not stored the pair yet.
    early: Vec<PairEvent>,
    /// The server confirmed the pair in this uplink connection (§11.6); the direct path admits
    /// nobody before.
    confirmed: bool,
    /// Bumped on every Ready: a reconcile that began in an earlier connection must not
    /// set `confirmed` in the new one.
    connection: u64,
}

enum Job {
    Reconcile,
    Flush,
    /// Pay the owed `DELETE /remote/pair` now (a wrong confirmation); a failure backs off.
    Delete,
    /// Recompute the worker's wake-up.
    Wake,
}

/// Cheap to clone; every clone is the same pairing state.
#[derive(Clone)]
pub(super) struct Pairing {
    inner: Arc<Mutex<Inner>>,
    api: Arc<dyn PairApi>,
    clock: Clock,
    jobs: SyncSender<Job>,
    worker: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn fingerprint_hex(fp: &[u8; 32]) -> IdentityFingerprintHex {
    IdentityFingerprintHex::try_from(hex(fp)).expect("64 lowercase hex")
}
fn some_fp(fp: [u8; 32]) -> Option<[u8; 32]> {
    (fp != NONE).then_some(fp)
}
/// `Read` unless the access carries anything beyond the `view` preset.
fn level_of(access: &PairAccess) -> Level {
    let view = AccessPreset::View
        .capabilities()
        .expect("view is a named preset");
    if Capability::ALL
        .into_iter()
        .any(|c| access.capabilities().contains(c) && !view.contains(c))
    {
        Level::Control
    } else {
        Level::Read
    }
}
/// The store keeps only this digest of the expected `deviceConfirm`.
fn confirm_digest(confirm: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(confirm).into()
}
fn peer(member: &PairMemberRecord) -> PairPeer {
    PairPeer {
        slot: member.slot,
        kind: member.kind,
        name: member.name.clone(),
        last_seen_at: member.last_seen_at,
    }
}
fn view(state: &PairState) -> PairView {
    PairView {
        pair_id: state.pair_id,
        epoch: DecimalU64(state.epoch),
        me: state.me.clone(),
        partner: state.partner.clone(),
        outgoing: state.outgoing.clone(),
        incoming: state.incoming.clone(),
        partner_device_fingerprint: state
            .partner_device_fingerprint
            .as_ref()
            .map(fingerprint_hex),
        partner_host_fingerprint: state.partner_host_fingerprint.as_ref().map(fingerprint_hex),
        awaiting_confirm: state.pending_access.is_some(),
    }
}

impl Inner {
    fn store(&self) -> MutexGuard<'_, HostStore> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn state(&self) -> Option<PairState> {
        live(self.store().pair_state().ok().flatten())
    }
    /// Deletes the stored record; while the store refuses, the pair stays forgotten in memory.
    fn clear(&self) {
        let Ok(Some(stored)) = self.store().pair_state() else {
            return;
        };
        let id = stored.pair_id.to_bytes();
        let mut forgotten = FORGOTTEN.lock().unwrap_or_else(PoisonError::into_inner);
        if self.store().clear_pair_state().is_ok() {
            forgotten.remove(&id);
        } else {
            forgotten.insert(id);
        }
    }
    fn status(&self) -> PairStatus {
        PairStatus {
            pair: self.state().as_ref().map(view),
            host: HostId::from_bytes(self.host_id)
                .ok()
                .map(|host_id| PairHostIdentity {
                    host_id,
                    fingerprint: fingerprint_hex(&self.host_fp),
                }),
        }
    }
    /// Every change of `PairStatus` ends here: tunnels re-read, subscribers hear `pair.changed`.
    fn changed(&mut self) {
        REVISION.fetch_add(1, Ordering::AcqRel);
        let event = LocalHostEvent::PairChanged(Box::new(self.status()));
        self.subscribers.retain(|s| {
            !matches!(
                s.try_send(event.clone()),
                Err(TrySendError::Disconnected(_))
            )
        });
    }
    /// Open tunnels follow the partner's access at once: closed without access, else re-leveled.
    fn apply(&self, partner: Option<[u8; 32]>, access: Option<&PairAccess>) {
        if let (Some(h), Some(fingerprint)) = (&self.handle, partner) {
            let _ = h.push(match access {
                None => Command::CloseDevice { fingerprint },
                Some(a) => Command::SetLevel {
                    fingerprint,
                    level: level_of(a),
                },
            });
        }
        if let Some(hook) = &self.hook {
            hook(access);
        }
    }
    fn notify(&mut self, granted: bool) {
        if let Some(waiter) = self.waiter.take() {
            let _ = waiter.try_send(granted);
        }
    }
    /// Forgets the pair at once and owes the server its `DELETE /remote/pair` (§10): the owner
    /// sees no pair even while the server cannot be reached.
    fn dissolve(&mut self) {
        if let Some(state) = self.state() {
            let _ = self.store().set_pending_pair_deletion(Some(state.pair_id));
        }
        self.forget();
    }
    /// `pair.confirmed`: `Some(true)` the viewer's confirmation matched and the access is
    /// granted, `Some(false)` it did not (the pair is dissolved), `None` not for a pending pair.
    fn on_confirmed(&mut self, e: &PairConfirmedEvent, now: u64) -> Option<bool> {
        let mut state = self.state().filter(|s| s.pair_id == e.pair_id)?;
        if state.pending_access.is_some() && state.created_at + PAIR_CODE_TTL_MS <= now {
            self.dissolve();
            return Some(false);
        }
        let (pending, expected) = (
            state.pending_access.take()?,
            state.expected_device_confirm.take()?,
        );
        let matches = crypto::hex32(e.device_confirm.expose_wire())
            .is_some_and(|got| crypto::verify_device_confirm(&expected, &confirm_digest(&got)));
        state.outgoing = Some(pending);
        state.version = now.max(state.version + 1);
        state.mirror_pending = true;
        if !matches || self.store().save_pair_state(&state).is_err() {
            self.dissolve();
            return Some(false);
        }
        self.apply(state.partner_device_fingerprint, state.outgoing.as_ref());
        self.changed();
        self.notify(true);
        Some(true)
    }
    /// The pair is gone (revoked, replaced, unpaired): access and pins go with it.
    fn forget(&mut self) -> Option<[u8; 32]> {
        let old = self.state();
        if old.as_ref().is_some_and(|s| s.pending_access.is_some()) {
            self.notify(false);
        }
        self.clear();
        let partner = old.as_ref().and_then(|s| s.partner_device_fingerprint);
        self.apply(partner, None);
        if old.is_some() {
            self.changed();
        }
        partner
    }

    fn admit(&self, d: &AttestedDevice, h: &Hello, now: u64) -> Admission {
        let Some((host_access_epoch, runtime_generation)) = self.epochs else {
            return Admission::Refuse;
        };
        if d.account_id != self.account
            || d.expires_at <= now
            || self.revoked.contains(&d.fingerprint)
            || self.revoked_ids.contains(&d.device_id)
        {
            return Admission::Refuse;
        }
        let Some(state) = self.state() else {
            return Admission::Refuse;
        };
        let Some(access) = &state.outgoing else {
            return Admission::Refuse;
        };
        if state.partner_device_fingerprint != Some(d.fingerprint)
            || d.pair_id != Some(state.pair_id.to_bytes())
        {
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
        Admission::Welcome {
            level: level_of(access),
        }
    }
}

impl Pairing {
    pub(super) fn new(
        store: Arc<Mutex<HostStore>>,
        account: [u8; 16],
        host_id: [u8; 16],
        host_fp: [u8; 32],
        api: Arc<dyn PairApi>,
        clock: Clock,
    ) -> Self {
        let (jobs, rx) = sync_channel(JOBS);
        let pairing = Self {
            inner: Arc::new(Mutex::new(Inner {
                store,
                account,
                host_id,
                host_fp,
                handle: None,
                hook: None,
                epochs: None,
                list: None,
                revoked: BTreeSet::new(),
                revoked_ids: BTreeSet::new(),
                subscribers: Vec::new(),
                redeeming: false,
                waiter: None,
                early: Vec::new(),
                confirmed: false,
                connection: 0,
            })),
            api,
            clock,
            jobs,
            worker: Arc::default(),
        };
        let worker = Worker {
            inner: pairing.inner.clone(),
            api: pairing.api.clone(),
            clock: pairing.clock.clone(),
        };
        // The worker ends when the last `Pairing` clone (the last job sender) is dropped.
        *pairing
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = std::thread::Builder::new()
            .name("lomi-pairing".into())
            .spawn(move || worker.run(rx))
            .ok();
        pairing
    }
    /// Drops this clone and waits up to 2 s for the worker to end (and release the store); the
    /// other clones (uplink roster and policy) must already be gone. A clone still held elsewhere
    /// must not hang shutdown: the worker then ends whenever that clone goes.
    pub(super) fn close(self) {
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(self);
        let Some(worker) = worker else { return };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !worker.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if worker.is_finished() {
            let _ = worker.join();
        }
    }
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn now(&self) -> u64 {
        (self.clock)()
    }
    fn job(&self, job: Job) {
        // A full queue already holds a job that does the same work.
        let _ = self.jobs.try_send(job);
    }
    pub(super) fn set_handle(&self, handle: Handle) {
        self.lock().handle = Some(handle);
    }
    pub(super) fn set_access_hook(&self, hook: AccessHook) {
        self.lock().hook = Some(hook);
    }
    pub(super) fn policy(&self) -> Box<dyn Policy> {
        Box::new(self.clone())
    }
    pub(super) fn roster(&self) -> Box<dyn Roster> {
        Box::new(self.clone())
    }
    /// The local pair record (the tunnel view reads the store directly).
    pub(super) fn state(&self) -> Option<PairState> {
        self.lock().state()
    }

    // ---- local IPC (spec §10) ----

    pub(super) fn status(&self) -> PairStatus {
        self.lock().status()
    }

    /// `pair.redeem` (spec §10): open the viewer's exchange, answer it (CPace, §5.4), redeem,
    /// store the pair with the chosen access pending, then wait for the viewer's confirmation.
    pub(super) fn redeem(&self, p: LocalPairRedeem) -> Result<PairStatus, LocalError> {
        let own_device = match &p.device {
            Some(d) => Some(
                crypto::hex32(d.fingerprint.expose_wire()).ok_or(LocalError::InvalidArgument)?,
            ),
            None => None,
        };
        {
            let mut inner = self.lock();
            if inner.state().is_some() || inner.redeeming {
                return Err(LocalError::Conflict);
            }
            inner.redeeming = true;
            inner.early.clear();
        }
        let result = self.redeem_checked(&p, own_device);
        let mut inner = self.lock();
        inner.redeeming = false;
        inner.waiter = None;
        result
    }

    fn redeem_checked(
        &self,
        p: &LocalPairRedeem,
        own_device: Option<[u8; 32]>,
    ) -> Result<PairStatus, LocalError> {
        let (account, host_fp) = {
            let inner = self.lock();
            (inner.account, inner.host_fp)
        };
        // A deletion still owed goes first (§10).
        if !settle_deletion(&self.inner, &*self.api) {
            return Err(LocalError::Unavailable);
        }
        let open = self.api.open().map_err(api_error)?;
        let bad_server = LocalError::Unavailable;
        let sid = unhex(open.sid.expose_wire()).ok_or(bad_server)?;
        let ya = unhex(open.ya.expose_wire()).ok_or(bad_server)?;
        let device_fp = fp_of(&open.viewer.device_fingerprint)
            .filter(|f| *f != NONE)
            .ok_or(bad_server)?;
        let viewer_host_fp = fp_of(&open.viewer.host_fingerprint).ok_or(bad_server)?;
        if !open.viewer.kind.can_view() {
            return Err(LocalError::InvalidArgument);
        }
        let own = own_device.unwrap_or(NONE);
        let pair_id = open.pair_id;
        let response = crypto::respond(
            &p.code,
            &account,
            &sid,
            &ya,
            &host_fp,
            &own,
            &device_fp,
            &viewer_host_fp,
            &pair_id.to_bytes(),
        )
        .map_err(|_| LocalError::InvalidArgument)?;
        let wire = |e| {
            let _ = e;
            bad_server
        };
        let params = PairRedeemParams {
            sid: open.sid.clone(),
            yb: PairPointHex::try_from(hex(&response.yb)).map_err(wire)?,
            host_confirm: PairConfirmHex::try_from(hex(&response.host_confirm)).map_err(wire)?,
            name: p.name.clone(),
            device_id: p.device.as_ref().map(|d| d.device_id),
        };
        let result = self.api.redeem(&params).map_err(api_error)?;
        let now = self.now();
        // The viewer the server put into the pair must be the one this answer was computed for.
        let viewer = result
            .pair
            .members
            .0
            .iter()
            .find(|m| m.slot == PairSlot::VIEWER)
            .filter(|m| {
                result.pair.you == Some(PairSlot::SHARER)
                    && result.pair.pair_id == pair_id
                    && fp_of(&m.device_fingerprint) == Some(device_fp)
                    && fp_of(&m.host_fingerprint) == Some(viewer_host_fp)
                    && m.kind == open.viewer.kind
                    && m.device_id == open.viewer.device_id
            });
        let Some(viewer) = viewer else {
            self.dissolve_remote(result.pair.pair_id);
            return Err(LocalError::InvalidArgument);
        };
        let state = PairState {
            pair_id,
            account_id: account,
            epoch: result.pair.epoch.0,
            created_at: now,
            me: PairPeer {
                slot: PairSlot::SHARER,
                kind: if own_device.is_some() {
                    PairMemberKind::Desktop
                } else {
                    PairMemberKind::Host
                },
                name: p.name.clone(),
                last_seen_at: None,
            },
            partner: peer(viewer),
            partner_device_id: viewer.device_id,
            partner_device_fingerprint: Some(device_fp),
            partner_host_fingerprint: some_fp(viewer_host_fp),
            own_device_fingerprint: own_device,
            // The partner gets nothing until its key confirmation matched.
            outgoing: None,
            pending_access: Some(p.access.clone()),
            expected_device_confirm: Some(confirm_digest(&response.expected_device_confirm)),
            incoming: None,
            version: now,
            mirror_pending: false,
        };
        let (tx, rx) = sync_channel(1);
        let mut inner = self.lock();
        if inner.store().save_pair_state(&state).is_err() {
            drop(inner);
            self.dissolve_remote(pair_id);
            return Err(LocalError::Unavailable);
        }
        inner.waiter = Some(tx);
        inner.changed();
        // A confirmation or revocation that beat the stored record.
        let mut wrong = false;
        for event in std::mem::take(&mut inner.early) {
            match event {
                PairEvent::Confirmed(e) => {
                    wrong |= inner.on_confirmed(&e, now) == Some(false);
                }
                PairEvent::Revoked(e) if e.pair_id == pair_id => {
                    inner.forget();
                }
                _ => {}
            }
        }
        drop(inner);
        if wrong {
            self.job(Job::Delete);
        }
        self.job(Job::Wake);
        self.job(Job::Flush);
        match rx.recv_timeout(CONFIRM_WAIT) {
            Ok(true) => Ok(self.lock().status()),
            Ok(false) | Err(RecvTimeoutError::Disconnected) => Err(LocalError::InvalidArgument),
            // The outcome arrives as `pair.changed`.
            Err(RecvTimeoutError::Timeout) => Ok(self.lock().status()),
        }
    }

    /// Revokes the pair on the server; when it cannot be reached the deletion stays owed.
    fn dissolve_remote(&self, pair_id: PairId) {
        let _ = self.lock().store().set_pending_pair_deletion(Some(pair_id));
        self.send_deletion();
    }
    fn send_deletion(&self) {
        if !delete_owed(&self.inner, &*self.api) {
            self.job(Job::Reconcile);
        }
    }

    /// `pair.trust` (desktop viewer): the sharer's keys its app verified with `hostProof`.
    pub(super) fn trust(&self, p: LocalPairTrust) -> Result<PairStatus, LocalError> {
        let device = crypto::hex32(p.partner_device_fingerprint.expose_wire())
            .ok_or(LocalError::InvalidArgument)?;
        let host = crypto::hex32(p.partner_host_fingerprint.expose_wire())
            .ok_or(LocalError::InvalidArgument)?;
        let mut inner = self.lock();
        let mut state = inner.state().ok_or(LocalError::Conflict)?;
        if state.pair_id != p.pair_id || state.me.slot != PairSlot::VIEWER {
            return Err(LocalError::InvalidArgument);
        }
        state.partner_device_fingerprint = some_fp(device);
        state.partner_host_fingerprint = some_fp(host);
        inner
            .store()
            .save_pair_state(&state)
            .map_err(|_| LocalError::Unavailable)?;
        inner.changed();
        Ok(inner.status())
    }

    /// `pair.access.set`: the local record changes at once (open tunnels follow), then the mirror.
    pub(super) fn access_set(&self, p: LocalPairAccessSet) -> Result<PairStatus, LocalError> {
        let now = self.now();
        let mut inner = self.lock();
        let mut state = inner.state().ok_or(LocalError::Conflict)?;
        if p.access.is_some() && !state.partner.kind.can_view() {
            return Err(LocalError::InvalidArgument);
        }
        // Access goes only to a key verified with the pairing code and confirmed by the owner.
        if state.partner_device_fingerprint.is_none() || state.pending_access.is_some() {
            return Err(LocalError::Conflict);
        }
        state.outgoing = p.access;
        state.version = now.max(state.version + 1);
        state.mirror_pending = true;
        inner
            .store()
            .save_pair_state(&state)
            .map_err(|_| LocalError::Unavailable)?;
        inner.apply(state.partner_device_fingerprint, state.outgoing.as_ref());
        inner.changed();
        let status = inner.status();
        drop(inner);
        self.job(Job::Flush);
        Ok(status)
    }

    /// `pair.unpair`: forgotten here at once; the server's `DELETE /remote/pair` is retried on
    /// reconnect while it cannot be reached.
    pub(super) fn unpair(&self) -> Result<PairStatus, LocalError> {
        let mut inner = self.lock();
        let owed = inner.state().map(|s| s.pair_id);
        inner.dissolve();
        let status = inner.status();
        drop(inner);
        if owed.is_some() {
            self.send_deletion();
        }
        Ok(status)
    }

    /// `host.events`: the current status, then every `pair.changed` and `workspace.open`.
    pub(super) fn subscribe(&self) -> (PairStatus, Receiver<LocalHostEvent>) {
        let (tx, rx) = sync_channel(EVENTS);
        let mut inner = self.lock();
        if inner.subscribers.len() >= SUBSCRIBERS {
            inner.subscribers.remove(0);
        }
        inner.subscribers.push(tx);
        (inner.status(), rx)
    }

    /// Asks the subscribed desktop app to open a workspace (D6); false when no app listens.
    pub(super) fn request_open(&self, request: LocalWorkspaceOpenRequest) -> bool {
        let mut inner = self.lock();
        let event = LocalHostEvent::WorkspaceOpen(request);
        let mut delivered = false;
        inner
            .subscribers
            .retain(|s| match s.try_send(event.clone()) {
                Ok(()) => {
                    delivered = true;
                    true
                }
                Err(TrySendError::Full(_)) => true,
                Err(TrySendError::Disconnected(_)) => false,
            });
        delivered
    }
    /// The partner's display name, for "<partner> opened <name>".
    pub(super) fn partner_name(&self) -> Option<lomi_remote_protocol::DeviceDisplayName> {
        self.state().map(|s| s.partner.name)
    }
}

impl Policy for Pairing {
    fn admit(&self, device: &AttestedDevice, hello: &Hello, _code: &str) -> Admission {
        let now = self.now();
        self.lock().admit(device, hello, now)
    }
}

impl Roster for Pairing {
    fn apply(&mut self, event: &DeviceEvent) -> Option<Closing> {
        let mut inner = self.lock();
        match event {
            DeviceEvent::Ready {
                host_access_epoch,
                runtime_generation,
                devices,
            } => {
                inner.epochs = Some((*host_access_epoch, *runtime_generation));
                inner.revoked.clear();
                inner.revoked_ids.clear();
                inner.confirmed = false;
                inner.connection += 1;
                drop(inner);
                // §11.6: every (re)connect re-reads the pair and sends a pending mirror.
                self.job(Job::Reconcile);
                let mut inner = self.lock();
                let devices = devices.as_ref()?;
                let keys: Vec<[u8; 32]> = devices.iter().map(|e| e.fingerprint).collect();
                inner.list = Some(devices.iter().map(|e| (e.fingerprint, e.clone())).collect());
                Some(Box::new(move |d| !keys.contains(&d.fingerprint)))
            }
            DeviceEvent::Changed(e) => {
                let (id, key) = (e.device_id, e.fingerprint);
                inner.revoked.remove(&key);
                inner.revoked_ids.remove(&id);
                if let Some(list) = &mut inner.list {
                    list.retain(|_, x| x.device_id != id);
                    list.insert(key, e.clone());
                }
                Some(Box::new(move |d| d.device_id == id && d.fingerprint != key))
            }
            DeviceEvent::Revoked {
                device_id,
                fingerprint,
            } => {
                let (id, key) = (*device_id, *fingerprint);
                inner.revoked_ids.insert(id);
                inner.revoked.extend(key);
                if let Some(list) = &mut inner.list {
                    list.retain(|k, x| x.device_id != id && Some(*k) != key);
                }
                Some(Box::new(move |d| {
                    d.device_id == id || Some(d.fingerprint) == key
                }))
            }
            DeviceEvent::Fresh => None,
            DeviceEvent::HostRevoked => {
                inner.forget();
                (inner.list, inner.epochs) = (None, None);
                inner.confirmed = false;
                inner.connection += 1;
                Some(Box::new(|_| true))
            }
            DeviceEvent::Pair(PairEvent::Created(e)) => {
                // The sharer's pair comes from `pair.redeem`; a viewer desktop's Host learns the
                // members from the server and waits for `pair.trust`. Either way: reconcile.
                let _ = e;
                drop(inner);
                self.job(Job::Reconcile);
                None
            }
            DeviceEvent::Pair(PairEvent::Confirmed(e)) => {
                if inner.redeeming && inner.state().is_none() {
                    inner.early.push(PairEvent::Confirmed(e.clone()));
                    return None;
                }
                let now = self.now();
                let verdict = inner.on_confirmed(e, now);
                drop(inner);
                match verdict {
                    Some(true) => self.job(Job::Flush),
                    // A wrong confirmation: the server's pair is deleted from the worker.
                    Some(false) => self.job(Job::Delete),
                    None => {}
                }
                None
            }
            DeviceEvent::Pair(PairEvent::Revoked(e)) => {
                if inner.redeeming && inner.state().is_none() {
                    inner.early.push(PairEvent::Revoked(e.clone()));
                    return None;
                }
                if inner.state().is_none_or(|s| s.pair_id != e.pair_id) {
                    return None;
                }
                let partner = inner.forget()?;
                Some(Box::new(move |d| d.fingerprint == partner))
            }
            DeviceEvent::Pair(PairEvent::AccessChanged(e)) => {
                let mut state = inner.state().filter(|s| s.pair_id == e.pair_id)?;
                state.epoch = state.epoch.max(e.epoch.0);
                if e.to_slot == state.me.slot {
                    state.incoming = e.access.clone();
                }
                let _ = inner.store().save_pair_state(&state);
                inner.changed();
                None
            }
        }
    }
    /// The direct path has no relay attestation: only the partner from the device list, while
    /// it has access.
    fn devices(&self) -> Vec<AttestedDevice> {
        let inner = self.lock();
        let (Some(state), Some(list)) = (inner.state(), &inner.list) else {
            return Vec::new();
        };
        if !inner.confirmed || state.outgoing.is_none() {
            return Vec::new();
        }
        state
            .partner_device_fingerprint
            .and_then(|fp| list.get(&fp))
            .map(|e| AttestedDevice {
                account_id: inner.account,
                device_id: e.device_id,
                client_class: e.client_class.clone(),
                fingerprint: e.fingerprint,
                auth_epoch: e.auth_epoch,
                expires_at: e.expires_at,
                pair_id: Some(state.pair_id.to_bytes()),
            })
            .into_iter()
            .collect()
    }
}

/// The pairing worker: everything that talks to the server.
struct Worker {
    inner: Arc<Mutex<Inner>>,
    api: Arc<dyn PairApi>,
    clock: Clock,
}

impl Worker {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn run(self, jobs: Receiver<Job>) {
        let mut retry: Option<(Instant, Duration)> = None;
        loop {
            let expires = self
                .lock()
                .state()
                .filter(|s| s.pending_access.is_some())
                .map(|s| s.created_at + PAIR_CODE_TTL_MS)
                .map(|at| Duration::from_millis(at.saturating_sub((self.clock)()).max(1)));
            let retry_in = retry.map(|(at, _)| at.saturating_duration_since(Instant::now()));
            let job = match expires.into_iter().chain(retry_in).min() {
                None => jobs.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(d) => jobs.recv_timeout(d),
            };
            match job {
                Ok(Job::Wake) => {}
                Ok(Job::Reconcile) => {
                    retry = None;
                    self.retry_reconcile(&mut retry);
                }
                Ok(Job::Flush) => self.flush(),
                Ok(Job::Delete) => {
                    if !delete_owed(&self.inner, &*self.api) {
                        retry = Some((Instant::now() + RETRY_FIRST, RETRY_FIRST));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // Every iteration, so a flood of events cannot postpone the dissolve (§5.5).
            if self.expire() && !delete_owed(&self.inner, &*self.api) {
                retry = Some((Instant::now(), RETRY_FIRST));
            }
            if matches!(job, Err(RecvTimeoutError::Timeout))
                && retry.is_some_and(|(at, _)| at <= Instant::now())
            {
                self.retry_reconcile(&mut retry);
            }
        }
    }
    /// A failed reconcile is retried with a doubling, bounded delay until it succeeds.
    fn retry_reconcile(&self, retry: &mut Option<(Instant, Duration)>) {
        if self.reconcile(true) {
            *retry = None;
            return;
        }
        let delay = retry.map_or(RETRY_FIRST, |(_, d)| (d * 2).min(RETRY_MAX));
        *retry = Some((Instant::now() + delay, delay));
    }
    /// An unconfirmed pair dissolves after the code's lifetime (§5.5); `true` when it did.
    fn expire(&self) -> bool {
        let now = (self.clock)();
        let mut inner = self.lock();
        if inner
            .state()
            .is_some_and(|s| s.pending_access.is_some() && s.created_at + PAIR_CODE_TTL_MS <= now)
        {
            inner.dissolve();
            return true;
        }
        false
    }

    /// §11.6: the server is the truth about the pair. No pair or another pair there: forget
    /// ours. A pair this Host created but never verified: dissolve it.
    /// `flush`: also send a pending mirror (not when called from `flush` itself).
    /// Returns `false` when the server could not be asked.
    fn reconcile(&self, flush: bool) -> bool {
        if !settle_deletion(&self.inner, &*self.api) {
            return false;
        }
        let connection = self.lock().connection;
        let Ok(PairGetResult { pair }) = self.api.get() else {
            return false;
        };
        let mut inner = self.lock();
        // A newer Ready queued its own reconcile; this answer may predate it.
        inner.confirmed |= inner.connection == connection;
        if inner.state().is_none() {
            inner.clear(); // a forgotten record the store refused to delete before
        }
        let local = inner.state();
        if local
            .as_ref()
            .is_some_and(|s| pair.as_ref().is_none_or(|p| p.pair_id != s.pair_id))
        {
            inner.forget();
        }
        let Some(record) = pair else { return true };
        let (Some(me), Some(partner)) = (member(&record, true), member(&record, false)) else {
            return true;
        };
        match inner.state() {
            Some(mut state) => {
                let before = state.clone();
                state.epoch = state.epoch.max(record.epoch.0);
                state.partner.name = partner.name.clone();
                state.partner.last_seen_at = partner.last_seen_at;
                state.incoming = record
                    .access
                    .0
                    .iter()
                    .find(|a| a.to_slot == state.me.slot)
                    .map(|a| a.access.clone());
                if state != before {
                    let _ = inner.store().save_pair_state(&state);
                    inner.changed();
                }
                let pending = state.mirror_pending;
                drop(inner);
                if pending && flush {
                    self.flush();
                }
            }
            None if me.slot == PairSlot::SHARER => {
                // Redeemed here but never verified (a `pair.redeem` in flight stores it itself).
                if !inner.redeeming {
                    drop(inner);
                    let _ = self.api.delete();
                }
            }
            None => {
                // Viewer (desktop): no keys are trusted until the app sends `pair.trust`.
                let state = PairState {
                    pair_id: record.pair_id,
                    account_id: inner.account,
                    epoch: record.epoch.0,
                    created_at: record.created_at.0,
                    me: peer(me),
                    partner: peer(partner),
                    partner_device_id: partner.device_id,
                    partner_device_fingerprint: None,
                    partner_host_fingerprint: None,
                    own_device_fingerprint: None,
                    outgoing: None,
                    pending_access: None,
                    expected_device_confirm: None,
                    incoming: record
                        .access
                        .0
                        .iter()
                        .find(|a| a.to_slot == me.slot)
                        .map(|a| a.access.clone()),
                    version: 0,
                    mirror_pending: false,
                };
                if inner.store().save_pair_state(&state).is_ok() {
                    inner.changed();
                }
            }
        }
        true
    }

    /// The mirror outbox (§7.5, §11.6): one PUT of the local record; a newer stored version is
    /// overtaken once. Anything else waits for the next READY.
    fn flush(&self) {
        for _ in 0..2 {
            let Some(state) = self.lock().state().filter(|s| s.mirror_pending) else {
                return;
            };
            let params = PairAccessPutParams {
                to_slot: state.partner.slot,
                access: state.outgoing.clone(),
                version: DecimalU64(state.version),
            };
            match self.api.access_put(&params) {
                Ok(result) => {
                    let mut inner = self.lock();
                    let Some(mut current) = inner.state().filter(|s| s.pair_id == state.pair_id)
                    else {
                        return;
                    };
                    current.epoch = current.epoch.max(result.epoch.0);
                    // A change made during the call is still pending.
                    current.mirror_pending = current.version != state.version;
                    let _ = inner.store().save_pair_state(&current);
                    inner.changed();
                    if !current.mirror_pending {
                        return;
                    }
                }
                Err(ApiError::Remote {
                    code: ErrorCode::RevisionConflict,
                    stored,
                }) => {
                    let now = (self.clock)();
                    let inner = self.lock();
                    let Some(mut current) = inner.state().filter(|s| s.pair_id == state.pair_id)
                    else {
                        return;
                    };
                    current.version = now.max(stored.unwrap_or(current.version) + 1);
                    let _ = inner.store().save_pair_state(&current);
                }
                Err(ApiError::Remote {
                    code: ErrorCode::ScopeDenied,
                    ..
                }) => {
                    // The pair may be gone on the server; a pair that is still there keeps its
                    // pending mirror for the next READY.
                    self.reconcile(false);
                    return;
                }
                Err(_) => return,
            }
        }
    }
}

fn api_error(e: ApiError) -> LocalError {
    match e {
        ApiError::Remote {
            code: ErrorCode::PairExists,
            ..
        } => LocalError::Conflict,
        ApiError::Remote {
            code: ErrorCode::PairCodeInvalid | ErrorCode::PairKindInvalid,
            ..
        } => LocalError::InvalidArgument,
        ApiError::Remote {
            code: ErrorCode::PairCodeCancelled,
            ..
        } => LocalError::Cancelled,
        _ => LocalError::Unavailable,
    }
}
/// A wire fingerprint; absent is [`NONE`], malformed is `None`.
fn fp_of(f: &Option<IdentityFingerprintHex>) -> Option<[u8; 32]> {
    match f {
        None => Some(NONE),
        Some(f) => crypto::hex32(f.expose_wire()),
    }
}
/// Lowercase hex of any even length.
fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Sends the owed `DELETE /remote/pair` and clears the debt; `false` while it is unreachable.
fn delete_owed(inner: &Mutex<Inner>, api: &dyn PairApi) -> bool {
    if api.delete().is_err() {
        return false;
    }
    let inner = inner.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = inner.store().set_pending_pair_deletion(None);
    true
}
/// Pays a deletion left by an unpair, a wrong confirmation or a restart: only while the server
/// still holds that very pair (a newer one is not ours to delete). `false` while unreachable.
fn settle_deletion(inner: &Mutex<Inner>, api: &dyn PairApi) -> bool {
    let owed = {
        let mut inner = inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok(Some(owed)) = inner.store().pending_pair_deletion() else {
            return true;
        };
        // A crash between recording the debt and forgetting the pair.
        if inner.state().is_some_and(|s| s.pair_id == owed) {
            inner.forget();
        }
        owed
    };
    match api.get() {
        Err(_) => false,
        Ok(PairGetResult { pair }) if pair.as_ref().is_some_and(|p| p.pair_id == owed) => {
            delete_owed(inner, api)
        }
        Ok(_) => {
            let inner = inner.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = inner.store().set_pending_pair_deletion(None);
            true
        }
    }
}

/// This Host's member (`you`) or its partner.
fn member(record: &PairRecord, me: bool) -> Option<&PairMemberRecord> {
    let you = record.you?;
    record.members.0.iter().find(|m| (m.slot == you) == me)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_host_store::Limits;
    use lomi_remote_crypto::pairing::ViewerExchange;
    use lomi_remote_protocol::{
        DeviceId, HostId, LocalPairDevice, PairAccessRecord, PairCode, PairCreatedEvent, PairId,
        PairRevokedBy, PairRevokedEvent,
        rpc::BoundedList,
        tunnel::{DeviceKind, DeviceName},
    };
    use std::{fs, path::PathBuf, time::Instant};

    const ACCOUNT: [u8; 16] = [1; 16];
    const HOST_FP: [u8; 32] = [0x11; 32];
    const HOST_ID: [u8; 16] = [0x22; 16];
    const T0: u64 = 10_000_000_000;
    const PAIR: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";

    fn phone_fp() -> [u8; 32] {
        [0x22; 32]
    }

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        /// Answer of `open` (an error when `open_error` is set).
        opened: Mutex<Option<PairCodeOpenResult>>,
        open_error: Mutex<Option<ApiError>>,
        /// The last redeem the Host sent.
        redeem_params: Mutex<Option<PairRedeemParams>>,
        /// Answer of `redeem` (an error when `redeem_error` is set).
        redeemed: Mutex<Option<PairRedeemResult>>,
        redeem_error: Mutex<Option<ApiError>>,
        /// `redeem` takes this long.
        redeem_ms: AtomicU64,
        /// Answer of `get`.
        pair: Mutex<Option<PairRecord>>,
        /// Errors `access_put` answers with, first to last, before succeeding.
        put_errors: Mutex<Vec<ApiError>>,
        /// `delete` fails while this is non-zero.
        delete_fails: AtomicU64,
        /// `get` fails this many more times.
        get_fails: AtomicU64,
    }
    impl Fake {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn count(&self, call: &str) -> usize {
            self.calls().iter().filter(|c| *c == call).count()
        }
        fn log(&self, call: impl Into<String>) {
            self.calls.lock().unwrap().push(call.into());
        }
    }
    impl PairApi for Fake {
        fn open(&self) -> ApiResult<PairCodeOpenResult> {
            self.log("open");
            if let Some(e) = *self.open_error.lock().unwrap() {
                return Err(e);
            }
            Ok(self.opened.lock().unwrap().clone().expect("an open answer"))
        }
        fn redeem(&self, p: &PairRedeemParams) -> ApiResult<PairRedeemResult> {
            self.log("redeem");
            *self.redeem_params.lock().unwrap() = Some(p.clone());
            std::thread::sleep(Duration::from_millis(self.redeem_ms.load(Ordering::SeqCst)));
            if let Some(e) = *self.redeem_error.lock().unwrap() {
                return Err(e);
            }
            Ok(self
                .redeemed
                .lock()
                .unwrap()
                .clone()
                .expect("a redeem answer"))
        }
        fn get(&self) -> ApiResult<PairGetResult> {
            self.log("get");
            if self.get_fails.load(Ordering::SeqCst) > 0 {
                self.get_fails.fetch_sub(1, Ordering::SeqCst);
                return Err(ApiError::Unavailable);
            }
            Ok(PairGetResult {
                pair: self.pair.lock().unwrap().clone(),
            })
        }
        fn access_put(&self, p: &PairAccessPutParams) -> ApiResult<PairAccessPutResult> {
            self.log(format!("put {}", p.version.0));
            if let Some(e) = self.put_errors.lock().unwrap().pop() {
                return Err(e);
            }
            Ok(PairAccessPutResult {
                epoch: DecimalU64(2),
                access: None,
            })
        }
        fn delete(&self) -> ApiResult<PairDeleteResult> {
            self.log("delete");
            if self.delete_fails.load(Ordering::SeqCst) > 0 {
                return Err(ApiError::Unavailable);
            }
            *self.pair.lock().unwrap() = None;
            Ok(PairDeleteResult { revoked: true })
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Rig {
        p: Pairing,
        fake: Arc<Fake>,
        clock: Arc<AtomicU64>,
        inbox: Handle,
        _dir: Dir,
    }
    fn rig() -> Rig {
        let path = std::env::temp_dir().join(format!("lomi-pairing-{}", uuid::Uuid::new_v4()));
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
        let fake = Arc::new(Fake::default());
        let c = clock.clone();
        let p = Pairing::new(
            store,
            ACCOUNT,
            HOST_ID,
            HOST_FP,
            fake.clone(),
            Arc::new(move || c.load(Ordering::SeqCst)),
        );
        let inbox = Handle::new(|| {});
        p.set_handle(inbox.clone());
        Rig {
            p,
            fake,
            clock,
            inbox,
            _dir: dir,
        }
    }
    #[test]
    fn close_ends_the_worker_and_releases_the_store() {
        let r = rig();
        let store = r.p.lock().store.clone();
        let (p, roster) = (r.p.clone(), r.p.roster());
        drop(r.p);
        drop(roster);
        p.close();
        assert_eq!(Arc::strong_count(&store), 1);
    }
    fn name(s: &str) -> lomi_remote_protocol::DeviceDisplayName {
        lomi_remote_protocol::DeviceDisplayName::try_from(s.to_owned()).unwrap()
    }
    fn work() -> PairAccess {
        PairAccess::preset(AccessPreset::Work).unwrap()
    }
    fn pair_id() -> PairId {
        PairId::try_from(PAIR.to_owned()).unwrap()
    }
    fn phone(slot: PairSlot) -> PairMemberRecord {
        PairMemberRecord {
            slot,
            kind: PairMemberKind::Mobile,
            name: name("iPhone"),
            device_id: Some(DeviceId::from_bytes([0x22; 16]).unwrap()),
            host_id: None,
            device_fingerprint: Some(fingerprint_hex(&phone_fp())),
            host_fingerprint: None,
            last_seen_at: None,
        }
    }
    fn wait(what: &str, mut ok: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !ok() {
            assert!(Instant::now() < until, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    const CODE: &str = "K7Q4M2XD";
    fn code() -> PairCode {
        PairCode::try_from(CODE.to_owned()).unwrap()
    }
    fn redeem_params() -> LocalPairRedeem {
        LocalPairRedeem {
            code: code(),
            access: work(),
            name: name("woro-server"),
            device: None,
            operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
        }
    }
    /// The viewer's side of the exchange the Host answers (fixed `sid` and scalar).
    fn viewer() -> ViewerExchange {
        ViewerExchange::start_with(&code(), &ACCOUNT, [7; 16], &[9; 64]).unwrap()
    }
    /// What `POST /remote/pair/codes/open` answers: the phone, or a desktop with a Host key.
    fn open_of(v: &ViewerExchange, viewer_host_fp: Option<[u8; 32]>) -> PairCodeOpenResult {
        serde_json::from_value(serde_json::json!({
            "sid": hex(v.sid()), "ya": hex(v.ya()), "pairId": PAIR, "exchange": 1,
            "viewer": {
                "kind": if viewer_host_fp.is_some() { "desktop" } else { "mobile" },
                "name": "iPhone",
                "deviceId": String::from(DeviceId::from_bytes([0x22; 16]).unwrap()),
                "hostId": viewer_host_fp.map(|_| String::from(HostId::from_bytes([0x33; 16]).unwrap())),
                "deviceFingerprint": hex(&phone_fp()),
                "hostFingerprint": viewer_host_fp.map(|f| hex(&f)),
            }
        }))
        .unwrap()
    }
    /// The server's answer to the redeem: the sharer and the phone viewer, no access yet.
    fn redeem_result() -> PairRedeemResult {
        let mut pair = record(PairSlot::SHARER);
        pair.access = BoundedList(vec![]);
        PairRedeemResult { pair }
    }
    /// `pair.confirmed` with the `deviceConfirm` a viewer computes for the Host's last redeem.
    fn confirmed_event(
        fake: &Fake,
        v: ViewerExchange,
        sharer_device_fp: [u8; 32],
        viewer_host_fp: [u8; 32],
    ) -> PairConfirmedEvent {
        let params = fake
            .redeem_params
            .lock()
            .unwrap()
            .clone()
            .expect("a redeem");
        let device_confirm = v
            .finish(
                &unhex(params.yb.expose_wire()).unwrap(),
                &unhex(params.host_confirm.expose_wire()).unwrap(),
                &HOST_FP,
                &sharer_device_fp,
                &phone_fp(),
                &viewer_host_fp,
                &pair_id().to_bytes(),
            )
            .expect("the Host's confirmation verifies for the viewer");
        PairConfirmedEvent {
            seq: DecimalU64(5),
            pair_id: pair_id(),
            device_confirm: PairConfirmHex::try_from(hex(&device_confirm)).unwrap(),
        }
    }
    fn confirmed(p: &mut Pairing, e: PairConfirmedEvent) {
        Roster::apply(p, &DeviceEvent::Pair(PairEvent::Confirmed(e)));
    }
    impl Rig {
        /// The server holds the phone's open exchange and will answer the redeem.
        fn arm(&self) -> ViewerExchange {
            let v = viewer();
            *self.fake.opened.lock().unwrap() = Some(open_of(&v, None));
            *self.fake.redeemed.lock().unwrap() = Some(redeem_result());
            v
        }
        /// The Host redeems `CODE`; without a confirmation it answers after the wait.
        fn redeem(&self) -> Result<PairStatus, LocalError> {
            self.arm();
            self.p.redeem(redeem_params())
        }
        /// `pair.redeem` on its own thread, once the pair is stored (pending).
        fn redeem_pending(&self) -> std::thread::JoinHandle<Result<PairStatus, LocalError>> {
            let p = self.p.clone();
            let handle = std::thread::spawn(move || p.redeem(redeem_params()));
            wait("pending pair", || {
                self.p.state().is_some_and(|s| s.pending_access.is_some())
            });
            handle
        }
        fn ready(&mut self) {
            Roster::apply(
                &mut self.p,
                &DeviceEvent::Ready {
                    host_access_epoch: 2,
                    runtime_generation: 3,
                    devices: None,
                },
            );
        }
        /// Pairs the phone with `work` access, confirmed by its key confirmation.
        fn paired(&mut self) {
            let v = self.arm();
            let redeem = self.redeem_pending();
            let event = confirmed_event(&self.fake, v, NONE, NONE);
            confirmed(&mut self.p, event);
            redeem.join().unwrap().unwrap();
            wait("mirror", || {
                self.p.state().is_some_and(|s| !s.mirror_pending)
            });
            // The server holds the same pair, so a READY's reconcile keeps it.
            *self.fake.pair.lock().unwrap() = Some(record(PairSlot::SHARER));
        }
    }
    fn attested(fp: [u8; 32], pair: Option<[u8; 16]>) -> AttestedDevice {
        AttestedDevice {
            account_id: ACCOUNT,
            device_id: [0x22; 16],
            client_class: Some("mobile".into()),
            fingerprint: fp,
            auth_epoch: 5,
            expires_at: T0 + 3_600_000,
            pair_id: pair,
        }
    }
    fn hello() -> Hello {
        Hello {
            device_name: DeviceName::try_from("Phone".to_string()).unwrap(),
            device_kind: DeviceKind::Mobile,
            auth_epoch: 5,
            host_access_epoch: 2,
            runtime_generation: 3,
            resume: BoundedList(vec![]),
            send_directory: false,
            device_bundle: BoundedList(vec![]),
        }
    }

    #[test]
    fn a_redeem_waits_for_the_viewers_confirmation_then_grants_and_publishes_the_mirror() {
        let mut r = rig();
        let (status, events) = r.p.subscribe();
        assert!(status.pair.is_none());
        let v = r.arm();
        let redeem = r.redeem_pending();
        assert_eq!(&r.fake.calls()[..2], ["open", "redeem"]);
        let state = r.p.state().unwrap();
        assert_eq!(
            state.outgoing, None,
            "nothing is granted before the confirmation"
        );
        assert_eq!(state.pending_access, Some(work()));
        assert!(state.expected_device_confirm.is_some());
        assert_eq!(state.me.slot, PairSlot::SHARER);
        assert_eq!(state.partner_device_fingerprint, Some(phone_fp()));
        assert!(r.p.status().pair.unwrap().awaiting_confirm);
        assert!(r.inbox.take().is_empty(), "no access applied");
        assert!(!r.fake.calls().iter().any(|c| c.starts_with("put")));
        assert_eq!(
            r.p.redeem(redeem_params()).map(|_| ()),
            Err(LocalError::Conflict),
            "one pair per account"
        );
        assert_eq!(
            r.p.access_set(LocalPairAccessSet {
                access: PairAccess::preset(AccessPreset::Full),
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            }),
            Err(LocalError::Conflict),
            "access cannot skip the confirmation"
        );
        // The viewer verified hostConfirm over the Host's real fingerprints, so the Host put
        // its own into the transcript; its deviceConfirm is the one expected.
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        confirmed(&mut r.p, event);
        let status = redeem.join().unwrap().unwrap();
        assert!(!status.pair.unwrap().awaiting_confirm);
        wait("mirror", || {
            r.fake.calls().iter().any(|c| c.starts_with("put"))
        });
        wait("acknowledged", || {
            r.p.state().is_some_and(|s| !s.mirror_pending)
        });
        let state = r.p.state().unwrap();
        assert_eq!(state.outgoing, Some(work()));
        assert_eq!(
            (state.pending_access, state.expected_device_confirm),
            (None, None)
        );
        assert_eq!(state.me.kind, PairMemberKind::Host);
        assert!(r.inbox.take().iter().any(|c| matches!(
            c,
            Command::SetLevel { fingerprint, level: Level::Control } if *fingerprint == phone_fp()
        )));
        assert!(events.try_iter().any(|e| matches!(
            e,
            LocalHostEvent::PairChanged(s) if s.pair.is_some()
        )));
        assert_eq!(r.fake.count("delete"), 0);
    }

    #[test]
    fn a_desktop_sharer_binds_its_device_key_and_a_desktop_viewer_its_host_key() {
        let mut r = rig();
        let (viewer_host_fp, own) = ([0x33; 32], [0x77; 32]);
        let v = viewer();
        *r.fake.opened.lock().unwrap() = Some(open_of(&v, Some(viewer_host_fp)));
        let mut result = redeem_result();
        let member = &mut result.pair.members.0[1];
        member.kind = PairMemberKind::Desktop;
        member.host_id = Some(HostId::from_bytes([0x33; 16]).unwrap());
        member.host_fingerprint = Some(fingerprint_hex(&viewer_host_fp));
        *r.fake.redeemed.lock().unwrap() = Some(result);
        let p = r.p.clone();
        let device_id = DeviceId::from_bytes([0x44; 16]).unwrap();
        let redeem = std::thread::spawn(move || {
            p.redeem(LocalPairRedeem {
                device: Some(LocalPairDevice {
                    device_id,
                    fingerprint: fingerprint_hex(&own),
                }),
                ..redeem_params()
            })
        });
        wait("pending pair", || r.p.state().is_some());
        // `finish` only succeeds when the Host used its own device key and the viewer's keys
        // from the open exchange in the transcript.
        let event = confirmed_event(&r.fake, v, own, viewer_host_fp);
        confirmed(&mut r.p, event);
        assert!(redeem.join().unwrap().is_ok());
        let state = r.p.state().unwrap();
        assert_eq!(state.me.kind, PairMemberKind::Desktop);
        assert_eq!(state.own_device_fingerprint, Some(own));
        assert_eq!(state.partner_host_fingerprint, Some(viewer_host_fp));
        assert_eq!(state.outgoing, Some(work()));
        assert_eq!(
            r.fake
                .redeem_params
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .device_id,
            Some(device_id)
        );
    }

    #[test]
    fn a_wrong_device_confirm_dissolves_the_pair_and_says_the_code_did_not_match() {
        let mut r = rig();
        let v = r.arm();
        let redeem = r.redeem_pending();
        // The server holds the pair, so the owed deletion really goes out.
        *r.fake.pair.lock().unwrap() = Some(record(PairSlot::SHARER));
        let mut event = confirmed_event(&r.fake, v, NONE, NONE);
        event.device_confirm = PairConfirmHex::try_from(hex(&[0xab; 32])).unwrap();
        confirmed(&mut r.p, event);
        assert_eq!(
            redeem.join().unwrap().map(|_| ()),
            Err(LocalError::InvalidArgument)
        );
        assert!(r.p.state().is_none());
        // (The fake server keeps listing the pair, so a reconcile may delete it a second time.)
        wait("delete", || r.fake.count("delete") >= 1);
        wait("paid", || {
            r.p.lock()
                .store()
                .pending_pair_deletion()
                .unwrap()
                .is_none()
        });
    }

    #[test]
    fn a_pair_revoked_before_the_confirmation_says_the_code_did_not_match() {
        let mut r = rig();
        r.arm();
        let redeem = r.redeem_pending();
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Pair(PairEvent::Revoked(PairRevokedEvent {
                seq: DecimalU64(9),
                pair_id: pair_id(),
                epoch: DecimalU64(2),
                revoked_by: PairRevokedBy::Device,
            })),
        );
        assert_eq!(
            redeem.join().unwrap().map(|_| ()),
            Err(LocalError::InvalidArgument)
        );
        assert!(r.p.state().is_none());
        assert_eq!(r.fake.count("delete"), 0, "the server already revoked it");
    }

    #[test]
    fn a_late_confirmation_after_the_wait_still_grants_via_pair_changed() {
        let mut r = rig();
        let (_, events) = r.p.subscribe();
        let v = r.arm();
        let status = r.p.redeem(redeem_params()).unwrap();
        assert!(
            status.pair.unwrap().awaiting_confirm,
            "answered after the wait"
        );
        assert!(r.p.state().unwrap().pending_access.is_some());
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        confirmed(&mut r.p, event);
        assert_eq!(r.p.state().unwrap().outgoing, Some(work()));
        assert!(events.try_iter().any(|e| matches!(
            e,
            LocalHostEvent::PairChanged(s) if s.pair.as_ref().is_some_and(|p| !p.awaiting_confirm)
        )));
        wait("mirror", || {
            r.fake.calls().iter().any(|c| c.starts_with("put"))
        });
    }

    #[test]
    fn a_confirmation_that_beats_the_stored_record_is_not_lost() {
        let mut r = rig();
        let v = r.arm();
        r.fake.redeem_ms.store(150, Ordering::SeqCst);
        let p = r.p.clone();
        let redeem = std::thread::spawn(move || p.redeem(redeem_params()));
        wait("redeem started", || r.fake.count("redeem") == 1);
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        confirmed(&mut r.p, event);
        let status = redeem.join().unwrap().unwrap();
        assert!(!status.pair.unwrap().awaiting_confirm);
        assert_eq!(r.p.state().unwrap().outgoing, Some(work()));
    }

    #[test]
    fn an_answer_that_differs_from_the_open_exchange_dissolves_the_pair() {
        let r = rig();
        let bad = |f: &dyn Fn(&mut PairRedeemResult)| {
            r.arm();
            let mut result = redeem_result();
            f(&mut result);
            *r.fake.redeemed.lock().unwrap() = Some(result);
            let before = r.fake.count("delete");
            assert_eq!(
                r.p.redeem(redeem_params()).map(|_| ()),
                Err(LocalError::InvalidArgument)
            );
            assert!(r.p.state().is_none());
            assert_eq!(
                r.fake.count("delete"),
                before + 1,
                "the server pair is revoked"
            );
        };
        // A swapped device key, a swapped viewer Host key, the wrong slot, another pair.
        bad(&|r| r.pair.members.0[1].device_fingerprint = Some(fingerprint_hex(&[0x99; 32])));
        bad(&|r| r.pair.members.0[1].host_fingerprint = Some(fingerprint_hex(&[0x98; 32])));
        bad(&|r| r.pair.you = Some(PairSlot::VIEWER));
        // The viewer's kind and device id must match the open result too.
        bad(&|r| r.pair.members.0[1].kind = PairMemberKind::Desktop);
        bad(&|r| r.pair.members.0[1].device_id = None);
        bad(&|r| {
            r.pair.pair_id =
                PairId::try_from("4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c".to_owned()).unwrap()
        });
    }

    #[test]
    fn server_refusals_map_to_local_errors_and_leave_no_pair() {
        let r = rig();
        r.arm();
        let remote = |code| Some(ApiError::Remote { code, stored: None });
        for (error, expected) in [
            (ErrorCode::PairCodeInvalid, LocalError::InvalidArgument),
            (ErrorCode::PairKindInvalid, LocalError::InvalidArgument),
            (ErrorCode::PairCodeCancelled, LocalError::Cancelled),
            (ErrorCode::PairExists, LocalError::Conflict),
            (ErrorCode::ResourceExhausted, LocalError::Unavailable),
        ] {
            *r.fake.open_error.lock().unwrap() = remote(error);
            assert_eq!(
                r.p.redeem(redeem_params()).map(|_| ()),
                Err(expected),
                "open {error:?}"
            );
            *r.fake.open_error.lock().unwrap() = None;
            *r.fake.redeem_error.lock().unwrap() = remote(error);
            assert_eq!(
                r.p.redeem(redeem_params()).map(|_| ()),
                Err(expected),
                "redeem {error:?}"
            );
            *r.fake.redeem_error.lock().unwrap() = None;
        }
        *r.fake.open_error.lock().unwrap() = Some(ApiError::Unavailable);
        assert_eq!(
            r.p.redeem(redeem_params()).map(|_| ()),
            Err(LocalError::Unavailable)
        );
        *r.fake.open_error.lock().unwrap() = None;
        assert!(r.p.state().is_none());
        assert_eq!(r.fake.count("delete"), 0);
        // The failed attempts left nothing in flight: the next one works.
        assert!(r.redeem().is_ok());
    }

    #[test]
    fn a_reconcile_during_a_redeem_does_not_dissolve_the_new_pair() {
        let mut r = rig();
        r.arm();
        r.fake.redeem_ms.store(150, Ordering::SeqCst);
        let p = r.p.clone();
        let worker = std::thread::spawn(move || p.redeem(redeem_params()));
        wait("redeem started", || r.fake.count("redeem") == 1);
        // The server already holds the pair; its `pair.created` and a READY arrive first.
        *r.fake.pair.lock().unwrap() = Some(record(PairSlot::SHARER));
        r.ready();
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Pair(PairEvent::Created(PairCreatedEvent {
                seq: DecimalU64(1),
                pair_id: pair_id(),
                epoch: DecimalU64(1),
                you: PairSlot::SHARER,
                partner: phone(PairSlot::VIEWER),
                sid: None,
                yb: None,
                host_confirm: None,
            })),
        );
        wait("reconciled", || r.fake.count("get") >= 2);
        assert!(worker.join().unwrap().is_ok());
        assert!(r.p.state().is_some());
        assert_eq!(r.fake.count("delete"), 0);
    }

    #[test]
    fn an_unconfirmed_pair_dissolves_after_ten_minutes() {
        let r = rig();
        r.redeem().unwrap();
        r.clock.store(T0 + PAIR_CODE_TTL_MS - 1, Ordering::SeqCst);
        r.p.job(Job::Wake);
        std::thread::sleep(Duration::from_millis(50));
        assert!(r.p.state().is_some() && r.fake.count("delete") == 0);
        r.clock.store(T0 + PAIR_CODE_TTL_MS, Ordering::SeqCst);
        r.p.job(Job::Wake);
        wait("delete", || r.fake.count("delete") == 1);
        wait("forgotten", || r.p.state().is_none());
        assert_eq!(r.p.lock().store().pending_pair_deletion().unwrap(), None);
    }

    #[test]
    fn a_flood_of_events_cannot_postpone_the_dissolve() {
        let r = rig();
        r.redeem().unwrap();
        r.clock.store(T0 + PAIR_CODE_TTL_MS, Ordering::SeqCst);
        for _ in 0..500 {
            r.p.job(Job::Wake);
        }
        wait("delete", || r.fake.count("delete") >= 1);
        wait("forgotten", || r.p.state().is_none());
    }

    #[test]
    fn a_confirmation_after_the_code_lifetime_grants_nothing() {
        let mut r = rig();
        let v = r.arm();
        r.p.redeem(redeem_params()).unwrap();
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        r.clock.store(T0 + PAIR_CODE_TTL_MS, Ordering::SeqCst);
        confirmed(&mut r.p, event);
        assert!(r.p.state().is_none());
        assert!(
            !r.inbox
                .take()
                .iter()
                .any(|c| matches!(c, Command::SetLevel { .. })),
            "no access granted"
        );
        wait("delete", || r.fake.count("delete") >= 1);
    }

    #[test]
    fn only_a_digest_of_the_expected_confirmation_is_stored() {
        let r = rig();
        let v = r.arm();
        r.p.redeem(redeem_params()).unwrap();
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        let raw = crypto::hex32(event.device_confirm.expose_wire()).unwrap();
        let stored = r.p.state().unwrap().expected_device_confirm.unwrap();
        assert_ne!(stored, raw);
        assert_eq!(stored, confirm_digest(&raw));
    }

    #[test]
    fn a_wrong_early_confirmation_also_deletes_the_server_pair() {
        let mut r = rig();
        let v = r.arm();
        r.fake.redeem_ms.store(150, Ordering::SeqCst);
        let p = r.p.clone();
        let redeem = std::thread::spawn(move || p.redeem(redeem_params()));
        wait("redeem started", || r.fake.count("redeem") == 1);
        let mut event = confirmed_event(&r.fake, v, NONE, NONE);
        event.device_confirm = PairConfirmHex::try_from(hex(&[0xab; 32])).unwrap();
        confirmed(&mut r.p, event);
        assert_eq!(
            redeem.join().unwrap().map(|_| ()),
            Err(LocalError::InvalidArgument)
        );
        assert!(r.p.state().is_none());
        wait("delete", || r.fake.count("delete") >= 1);
    }

    #[test]
    fn a_restart_keeps_the_pending_pair_and_the_expected_confirmation() {
        let r = rig();
        let v = r.arm();
        r.p.redeem(redeem_params()).unwrap();
        let before = r.p.state().unwrap();
        // The same store under a new Host process.
        let c = r.clock.clone();
        let mut again = Pairing::new(
            r.p.lock().store.clone(),
            ACCOUNT,
            HOST_ID,
            HOST_FP,
            r.fake.clone(),
            Arc::new(move || c.load(Ordering::SeqCst)),
        );
        assert_eq!(again.state(), Some(before));
        let event = confirmed_event(&r.fake, v, NONE, NONE);
        confirmed(&mut again, event);
        assert_eq!(again.state().unwrap().outgoing, Some(work()));
        // An unconfirmed pair still dissolves after the restart.
        let r2 = rig();
        r2.redeem().unwrap();
        let c = r2.clock.clone();
        let restarted = Pairing::new(
            r2.p.lock().store.clone(),
            ACCOUNT,
            HOST_ID,
            HOST_FP,
            r2.fake.clone(),
            Arc::new(move || c.load(Ordering::SeqCst)),
        );
        r2.clock.store(T0 + PAIR_CODE_TTL_MS, Ordering::SeqCst);
        restarted.job(Job::Wake);
        wait("dissolved", || {
            r2.fake.count("delete") == 1 && r2.p.state().is_none()
        });
    }

    #[test]
    fn only_the_attested_partner_with_access_is_admitted() {
        let mut r = rig();
        let me = attested(phone_fp(), Some(pair_id().to_bytes()));
        r.paired();
        assert_eq!(
            Policy::admit(&r.p, &me, &hello(), ""),
            Admission::Refuse,
            "no READY yet"
        );
        r.ready();
        assert_eq!(
            Policy::admit(&r.p, &me, &hello(), ""),
            Admission::Welcome {
                level: Level::Control
            }
        );
        for other in [
            attested([0x33; 32], Some(pair_id().to_bytes())),
            attested(phone_fp(), Some([9; 16])),
            attested(phone_fp(), None),
        ] {
            assert_eq!(Policy::admit(&r.p, &other, &hello(), ""), Admission::Refuse);
        }
        let stale = Hello {
            auth_epoch: 4,
            ..hello()
        };
        assert!(matches!(
            Policy::admit(&r.p, &me, &stale, ""),
            Admission::Stale { .. }
        ));
        // view: read level; off: refused and the live tunnels close.
        r.p.access_set(LocalPairAccessSet {
            access: PairAccess::preset(AccessPreset::View),
            operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
        })
        .unwrap();
        assert_eq!(
            Policy::admit(&r.p, &me, &hello(), ""),
            Admission::Welcome { level: Level::Read }
        );
        r.inbox.take();
        r.p.access_set(LocalPairAccessSet {
            access: None,
            operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
        })
        .unwrap();
        assert_eq!(Policy::admit(&r.p, &me, &hello(), ""), Admission::Refuse);
        assert!(r.inbox.take().iter().any(|c| matches!(
            c,
            Command::CloseDevice { fingerprint } if *fingerprint == phone_fp()
        )));
    }

    #[test]
    fn an_access_change_is_local_first_and_mirrored_with_a_newer_version() {
        let mut r = rig();
        assert_eq!(
            r.p.access_set(LocalPairAccessSet {
                access: None,
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            }),
            Err(LocalError::Conflict),
            "no pair"
        );
        r.paired();
        let before = r.p.state().unwrap().version;
        // The server already holds a newer version (another install): overtaken once.
        r.fake.put_errors.lock().unwrap().push(ApiError::Remote {
            code: ErrorCode::RevisionConflict,
            stored: None,
        });
        let status =
            r.p.access_set(LocalPairAccessSet {
                access: PairAccess::preset(AccessPreset::Full),
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            })
            .unwrap();
        assert_eq!(
            status.pair.unwrap().outgoing,
            PairAccess::preset(AccessPreset::Full),
            "applies before the server answers"
        );
        wait("mirror", || r.p.state().is_some_and(|s| !s.mirror_pending));
        let puts: Vec<u64> = r
            .fake
            .calls()
            .iter()
            .filter_map(|c| c.strip_prefix("put ")?.parse().ok())
            .collect();
        assert!(puts.len() >= 3, "{puts:?}");
        assert!(
            puts.windows(2).all(|w| w[0] < w[1]),
            "strictly increasing: {puts:?}"
        );
        assert!(r.p.state().unwrap().version > before);
    }

    #[test]
    fn a_refused_mirror_rereads_the_pair_once_and_keeps_it_pending() {
        let mut r = rig();
        r.paired();
        // The server keeps refusing while still listing the pair: no flush/reconcile loop.
        *r.fake.put_errors.lock().unwrap() = (0..50)
            .map(|_| ApiError::Remote {
                code: ErrorCode::ScopeDenied,
                stored: None,
            })
            .collect();
        let gets = || r.fake.calls().iter().filter(|c| *c == "get").count();
        let before = gets();
        r.p.access_set(LocalPairAccessSet {
            access: PairAccess::preset(AccessPreset::Full),
            operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
        })
        .unwrap();
        wait("re-read", || gets() == before + 1);
        // Before the fix each re-read flushed again, which re-read again, until the stack overflowed.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(gets(), before + 1, "{:?}", r.fake.calls());
        assert!(r.p.state().unwrap().mirror_pending);
    }

    #[test]
    fn a_pair_the_store_cannot_delete_stays_forgotten() {
        let id = [0x5a; 16];
        let mut r = rig();
        r.paired();
        FORGOTTEN.lock().unwrap().insert(id);
        let mut state = r.p.state().unwrap();
        state.pair_id = PairId::from_bytes(id).unwrap();
        assert!(live(Some(state.clone())).is_none());
        FORGOTTEN.lock().unwrap().remove(&id);
        assert!(live(Some(state)).is_some());
    }

    #[test]
    fn a_revoked_pair_is_forgotten_and_its_tunnels_close() {
        let mut r = rig();
        r.paired();
        let other = PairRevokedEvent {
            seq: DecimalU64(9),
            pair_id: PairId::try_from("4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c".to_owned()).unwrap(),
            epoch: DecimalU64(4),
            revoked_by: PairRevokedBy::Account,
        };
        assert!(
            Roster::apply(
                &mut r.p,
                &DeviceEvent::Pair(PairEvent::Revoked(other.clone()))
            )
            .is_none()
        );
        assert!(
            r.p.state().is_some(),
            "another pair's revocation is not ours"
        );
        let closing =
            r.p.apply(&DeviceEvent::Pair(PairEvent::Revoked(PairRevokedEvent {
                pair_id: pair_id(),
                ..other
            })))
            .expect("the partner's tunnels close");
        assert!(closing(&attested(phone_fp(), Some(pair_id().to_bytes()))));
        assert!(!closing(&attested([0x33; 32], None)));
        assert!(r.p.state().is_none());
        assert!(r.inbox.take().iter().any(|c| matches!(
            c,
            Command::CloseDevice { fingerprint } if *fingerprint == phone_fp()
        )));
    }

    fn record(you: PairSlot) -> PairRecord {
        let host = PairMemberRecord {
            slot: PairSlot::SHARER,
            kind: PairMemberKind::Desktop,
            name: name("woro-macbook"),
            device_id: Some(DeviceId::from_bytes([0x44; 16]).unwrap()),
            host_id: None,
            device_fingerprint: None,
            host_fingerprint: None,
            last_seen_at: None,
        };
        PairRecord {
            pair_id: pair_id(),
            epoch: DecimalU64(3),
            created_at: DecimalU64(T0),
            you: Some(you),
            members: BoundedList(vec![host, phone(PairSlot::VIEWER)]),
            access: BoundedList(vec![PairAccessRecord {
                from_slot: PairSlot::SHARER,
                to_slot: PairSlot::VIEWER,
                access: work(),
                version: DecimalU64(1),
                updated_at: DecimalU64(T0),
            }]),
        }
    }

    #[test]
    fn reconnecting_reconciles_with_the_server() {
        // Gone on the server while offline: forgotten.
        let mut r = rig();
        r.paired();
        *r.fake.pair.lock().unwrap() = None;
        r.ready();
        wait("forgotten", || r.p.state().is_none());
        // Created here but never verified (redeemed while offline): dissolved.
        *r.fake.pair.lock().unwrap() = Some(record(PairSlot::SHARER));
        r.ready();
        wait("delete", || r.fake.calls().contains(&"delete".to_owned()));
        assert!(r.p.state().is_none());
    }

    #[test]
    fn a_desktop_redeemer_shares_back_only_after_trusting_the_creator_keys() {
        let mut r = rig();
        let mut mine = record(PairSlot::VIEWER);
        mine.members.0[1].kind = PairMemberKind::Desktop;
        *r.fake.pair.lock().unwrap() = Some(mine);
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Pair(PairEvent::Created(PairCreatedEvent {
                seq: DecimalU64(1),
                pair_id: pair_id(),
                epoch: DecimalU64(1),
                you: PairSlot::VIEWER,
                partner: phone(PairSlot::SHARER),
                sid: None,
                yb: None,
                host_confirm: None,
            })),
        );
        wait("redeemer record", || r.p.state().is_some());
        let state = r.p.state().unwrap();
        assert_eq!(state.me.slot, PairSlot::VIEWER);
        assert_eq!(
            state.incoming,
            Some(work()),
            "mirror of the partner's access"
        );
        assert!(
            state.partner_device_fingerprint.is_none(),
            "server keys are not trusted"
        );
        let share = || {
            r.p.access_set(LocalPairAccessSet {
                access: PairAccess::preset(AccessPreset::View),
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            })
        };
        assert_eq!(share(), Err(LocalError::Conflict));
        let trust = |id: PairId| LocalPairTrust {
            pair_id: id,
            partner_device_fingerprint: fingerprint_hex(&[0x44; 32]),
            partner_host_fingerprint: fingerprint_hex(&[0x55; 32]),
            operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
        };
        assert_eq!(
            r.p.trust(trust(
                PairId::try_from("4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c".to_owned()).unwrap()
            )),
            Err(LocalError::InvalidArgument)
        );
        r.p.trust(trust(pair_id())).unwrap();
        assert!(share().is_ok());
    }

    #[test]
    fn unpair_forgets_at_once_and_an_offline_deletion_is_retried_on_reconnect() {
        let mut r = rig();
        r.paired();
        let id = pair_id();
        // Offline: the pair is gone locally at once, the deletion stays owed and survives.
        r.fake.delete_fails.store(1, Ordering::SeqCst);
        let status = r.p.unpair().unwrap();
        assert!(status.pair.is_none());
        assert!(r.p.state().is_none());
        assert_eq!(
            r.p.lock().store().pending_pair_deletion().unwrap(),
            Some(id)
        );
        assert!(
            r.inbox
                .take()
                .iter()
                .any(|c| matches!(c, Command::CloseDevice { .. }))
        );
        // A reconnect must not bring the pair back from the server as a viewer record.
        *r.fake.pair.lock().unwrap() = Some(record(PairSlot::VIEWER));
        r.ready();
        wait("retried", || r.fake.count("delete") >= 2);
        assert!(r.p.state().is_none(), "not resurrected");
        // A new redeem needs the deletion paid first.
        r.arm();
        let opens = r.fake.count("open");
        assert_eq!(
            r.p.redeem(redeem_params()).map(|_| ()),
            Err(LocalError::Unavailable)
        );
        assert_eq!(
            r.fake.count("open"),
            opens,
            "nothing is opened before the debt is paid"
        );
        // Back online: the worker's backoff pays it.
        r.fake.delete_fails.store(0, Ordering::SeqCst);
        wait("deleted", || {
            r.p.lock()
                .store()
                .pending_pair_deletion()
                .unwrap()
                .is_none()
        });
        assert!(r.p.state().is_none());
        assert!(r.redeem().is_ok(), "the slot is free again");
    }

    #[test]
    fn unpair_online_deletes_once_and_owes_nothing() {
        let mut r = rig();
        r.paired();
        assert!(r.p.unpair().unwrap().pair.is_none());
        assert_eq!(r.fake.count("delete"), 1);
        assert_eq!(r.p.lock().store().pending_pair_deletion().unwrap(), None);
    }

    #[test]
    fn a_deletion_owed_for_a_pair_the_server_no_longer_holds_is_dropped() {
        let mut r = rig();
        r.paired();
        r.fake.delete_fails.store(1, Ordering::SeqCst);
        r.p.unpair().unwrap();
        r.fake.delete_fails.store(0, Ordering::SeqCst);
        *r.fake.pair.lock().unwrap() = None;
        r.ready();
        wait("dropped", || {
            r.p.lock()
                .store()
                .pending_pair_deletion()
                .unwrap()
                .is_none()
        });
        assert_eq!(r.fake.count("delete"), 1, "only the failed attempt");
    }

    #[test]
    fn the_direct_path_serves_only_the_partner_from_the_device_list() {
        let mut r = rig();
        r.paired();
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Ready {
                host_access_epoch: 2,
                runtime_generation: 3,
                devices: Some(vec![
                    DeviceEntry {
                        device_id: [0x22; 16],
                        fingerprint: phone_fp(),
                        client_class: None,
                        auth_epoch: 5,
                        expires_at: T0 + 1,
                    },
                    DeviceEntry {
                        device_id: [0x33; 16],
                        fingerprint: [0x33; 32],
                        client_class: None,
                        auth_epoch: 5,
                        expires_at: T0 + 1,
                    },
                ]),
            },
        );
        wait("confirmed", || !Roster::devices(&r.p).is_empty());
        let devices = Roster::devices(&r.p);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].fingerprint, phone_fp());
        assert_eq!(devices[0].pair_id, Some(pair_id().to_bytes()));
    }

    #[test]
    fn the_direct_path_waits_for_the_server_to_confirm_the_pair() {
        let mut r = rig();
        r.paired();
        // Revoked on the server while offline; the first GETs fail.
        r.fake.get_fails.store(2, Ordering::SeqCst);
        *r.fake.pair.lock().unwrap() = None;
        let entry = DeviceEntry {
            device_id: [0x22; 16],
            fingerprint: phone_fp(),
            client_class: None,
            auth_epoch: 5,
            expires_at: T0 + 1,
        };
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Ready {
                host_access_epoch: 2,
                runtime_generation: 3,
                devices: Some(vec![entry]),
            },
        );
        assert!(
            Roster::devices(&r.p).is_empty(),
            "stale access before reconcile"
        );
        // The failed GET is retried (not only on the next READY) and finds the pair gone.
        wait("retried", || r.fake.get_fails.load(Ordering::SeqCst) == 0);
        wait("forgotten", || r.p.state().is_none());
        assert!(Roster::devices(&r.p).is_empty());
    }
}
