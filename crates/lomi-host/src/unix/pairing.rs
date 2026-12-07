//! Device pairing on the Host (`docs/specs/pairing.md` §3, §5, §9.3, §10, §11). The Host shares
//! with at most one partner device, through the access record in `lomi-host-store`, which is the
//! source of truth: the server only mirrors it. One [`Pairing`] is
//! - the tunnel engine's `Policy`: only the partner device, attested for the local pair, with
//!   access, gets in;
//! - the uplink's `Roster`: READY (reconcile with `GET /remote/pair`), the device list, and the
//!   `pair.created` / `pair.revoked` / `pair.access_changed` feed events;
//! - the owner's local IPC: `pair.*` and the `host.events` subscription.
//!
//! The pairing code lives only here, in memory, for 10 minutes, and is wiped when it is redeemed,
//! cancelled, replaced or expired. Network calls run on the pairing worker thread, never on the
//! uplink thread; the worker sleeps until a job arrives or the open code expires.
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
use lomi_remote_crypto::pairing::{self as crypto, NONE, PairKey};
use lomi_remote_protocol::{
    AccessPreset, Capability, DecimalU64, ErrorCode, HostAccessCredential, IdentityFingerprintHex,
    LocalHostEvent, LocalPairAccessSet, LocalPairCode, LocalPairCodeCreate, LocalPairConfirm,
    LocalPairTrust, LocalWorkspaceOpenRequest, PAIR_CODE_TTL_MS, PairAccess, PairAccessPutParams,
    PairAccessPutResult, PairCode, PairCodeCancelResult, PairCodeCreateParams,
    PairCodeCreateResult, PairCreatedEvent, PairDeleteResult, PairGetResult, PairLookupHex,
    PairMemberKind, PairMemberRecord, PairPeer, PairProofHex, PairRecord, PairSlot, PairStatus,
    PairView,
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
    fn code_create(&self, p: &PairCodeCreateParams) -> ApiResult<PairCodeCreateResult>;
    fn code_cancel(&self) -> ApiResult<PairCodeCancelResult>;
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
    fn code_create(&self, p: &PairCodeCreateParams) -> ApiResult<PairCodeCreateResult> {
        http(|t, a| t.pair_code_create(p, a))
    }
    fn code_cancel(&self) -> ApiResult<PairCodeCancelResult> {
        http(|t, a| t.pair_code_cancel(a))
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

struct OpenCode {
    code: PairCode,
    key: PairKey,
    access: PairAccess,
    name: lomi_remote_protocol::DeviceDisplayName,
    expires_at: u64,
    /// The creator desktop's own device key (bound in `hostProof`); `None` on the CLI.
    own_device: Option<[u8; 32]>,
}

struct Inner {
    store: Arc<Mutex<HostStore>>,
    account: [u8; 16],
    host_fp: [u8; 32],
    code: Option<OpenCode>,
    handle: Option<Handle>,
    hook: Option<AccessHook>,
    /// Host access epoch and runtime generation of the current link (READY).
    epochs: Option<(u64, u64)>,
    /// The account's devices (READY, `devices.changed`); `None` while unknown.
    list: Option<BTreeMap<[u8; 32], DeviceEntry>>,
    revoked: BTreeSet<[u8; 32]>,
    revoked_ids: BTreeSet<[u8; 16]>,
    subscribers: Vec<SyncSender<LocalHostEvent>>,
    /// The creator's `pair.created` waiting for the worker: a slot, not a queued job, so a full
    /// job queue cannot lose it.
    created: Option<Box<PairCreatedEvent>>,
    /// The server confirmed the pair in this uplink connection (§11.6); the direct path admits
    /// nobody before.
    confirmed: bool,
    /// Bumped on every Ready: a reconcile that began in an earlier connection must not
    /// set `confirmed` in the new one.
    connection: u64,
}

enum Job {
    /// `Inner::created` holds an event.
    Created,
    Reconcile,
    Flush,
    /// The open code changed: recompute the worker's wake-up.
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
        check: state.check.clone(),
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
    fn status(&self, now: u64) -> PairStatus {
        PairStatus {
            pair: self.state().as_ref().map(view),
            code: self
                .code
                .as_ref()
                .filter(|c| c.expires_at > now)
                .map(|c| LocalPairCode {
                    code: c.code.clone(),
                    expires_at: DecimalU64(c.expires_at),
                    access: c.access.clone(),
                }),
        }
    }
    /// Every change of `PairStatus` ends here: tunnels re-read, subscribers hear `pair.changed`.
    fn changed(&mut self, now: u64) {
        REVISION.fetch_add(1, Ordering::AcqRel);
        let event = LocalHostEvent::PairChanged(Box::new(self.status(now)));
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
    /// The pair is gone (revoked, replaced, unpaired): access, pins and the open code go with it.
    fn forget(&mut self, now: u64) -> Option<[u8; 32]> {
        let old = self.state();
        self.clear();
        self.code = None;
        let partner = old.as_ref().and_then(|s| s.partner_device_fingerprint);
        self.apply(partner, None);
        if old.is_some() {
            self.changed(now);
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
        host_fp: [u8; 32],
        api: Arc<dyn PairApi>,
        clock: Clock,
    ) -> Self {
        let (jobs, rx) = sync_channel(JOBS);
        let pairing = Self {
            inner: Arc::new(Mutex::new(Inner {
                store,
                account,
                host_fp,
                code: None,
                handle: None,
                hook: None,
                epochs: None,
                list: None,
                revoked: BTreeSet::new(),
                revoked_ids: BTreeSet::new(),
                subscribers: Vec::new(),
                created: None,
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
        self.lock().status(self.now())
    }

    /// `pair.code.create`: generate, derive, `POST /remote/pair/codes`, keep the code 10 minutes.
    pub(super) fn code_create(&self, p: LocalPairCodeCreate) -> Result<LocalPairCode, LocalError> {
        let own_device = match &p.device {
            Some(d) => Some(
                crypto::hex32(d.fingerprint.expose_wire()).ok_or(LocalError::InvalidArgument)?,
            ),
            None => None,
        };
        let (account, host_fp) = {
            let inner = self.lock();
            if inner.state().is_some() {
                return Err(LocalError::Conflict);
            }
            (inner.account, inner.host_fp)
        };
        let code = crypto::generate_code().map_err(|_| LocalError::Unavailable)?;
        let key = PairKey::derive(&code, &account);
        let params = PairCodeCreateParams {
            lookup: PairLookupHex::try_from(hex(&key.lookup())).expect("64 lowercase hex"),
            host_proof: PairProofHex::try_from(hex(
                &key.host_proof(&host_fp, &own_device.unwrap_or(NONE))
            ))
            .expect("64 lowercase hex"),
            name: p.name.clone(),
            creator_device_id: p.device.as_ref().map(|d| d.device_id),
        };
        let created = self.api.code_create(&params).map_err(|e| match e {
            ApiError::Remote {
                code: ErrorCode::PairExists,
                ..
            } => LocalError::Conflict,
            _ => LocalError::Unavailable,
        })?;
        let now = self.now();
        // Never longer than the spec's 10 minutes, whatever the server says.
        let expires_at = created.expires_at.0.min(now + PAIR_CODE_TTL_MS);
        let result = LocalPairCode {
            code: code.clone(),
            expires_at: DecimalU64(expires_at),
            access: p.access.clone(),
        };
        let mut inner = self.lock();
        // A new code replaces the open one (the server consumed it already).
        inner.code = Some(OpenCode {
            code,
            key,
            access: p.access,
            name: p.name,
            expires_at,
            own_device,
        });
        inner.changed(now);
        drop(inner);
        self.job(Job::Wake);
        Ok(result)
    }

    /// `pair.code.cancel`: wipe the code here first; the server copy is useless without it.
    pub(super) fn code_cancel(&self) -> PairStatus {
        let had = self.lock().code.take().is_some();
        if had {
            let _ = self.api.code_cancel();
            let now = self.now();
            self.lock().changed(now);
        }
        self.status()
    }

    /// `pair.trust` (desktop redeemer): the creator's keys its app verified with `hostProof`.
    pub(super) fn trust(&self, p: LocalPairTrust) -> Result<PairStatus, LocalError> {
        let device = crypto::hex32(p.partner_device_fingerprint.expose_wire())
            .ok_or(LocalError::InvalidArgument)?;
        let host = crypto::hex32(p.partner_host_fingerprint.expose_wire())
            .ok_or(LocalError::InvalidArgument)?;
        let now = self.now();
        let mut inner = self.lock();
        let mut state = inner.state().ok_or(LocalError::Conflict)?;
        if state.pair_id != p.pair_id || state.me.slot != PairSlot::REDEEMER {
            return Err(LocalError::InvalidArgument);
        }
        state.partner_device_fingerprint = some_fp(device);
        state.partner_host_fingerprint = some_fp(host);
        inner
            .store()
            .save_pair_state(&state)
            .map_err(|_| LocalError::Unavailable)?;
        inner.changed(now);
        Ok(inner.status(now))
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
        inner.changed(now);
        let status = inner.status(now);
        drop(inner);
        self.job(Job::Flush);
        Ok(status)
    }

    /// `pair.confirm`: the owner saw the same check value on both devices; only now the chosen
    /// access is granted (F1: the 40-bit code alone does not authenticate the partner's key).
    pub(super) fn confirm(&self, p: LocalPairConfirm) -> Result<PairStatus, LocalError> {
        let now = self.now();
        let mut inner = self.lock();
        let mut state = inner.state().ok_or(LocalError::Conflict)?;
        if state.pair_id != p.pair_id {
            return Err(LocalError::InvalidArgument);
        }
        state.outgoing = Some(state.pending_access.take().ok_or(LocalError::Conflict)?);
        state.version = now.max(state.version + 1);
        state.mirror_pending = true;
        inner
            .store()
            .save_pair_state(&state)
            .map_err(|_| LocalError::Unavailable)?;
        inner.apply(state.partner_device_fingerprint, state.outgoing.as_ref());
        inner.changed(now);
        let status = inner.status(now);
        drop(inner);
        self.job(Job::Flush);
        Ok(status)
    }

    /// `pair.unpair`: the server holds the pair, so it is revoked there first; nothing changes
    /// here when the server cannot be reached.
    pub(super) fn unpair(&self) -> Result<PairStatus, LocalError> {
        self.api.delete().map_err(|_| LocalError::Unavailable)?;
        let now = self.now();
        let mut inner = self.lock();
        inner.forget(now);
        Ok(inner.status(now))
    }

    /// `host.events`: the current status, then every `pair.changed` and `workspace.open`.
    pub(super) fn subscribe(&self) -> (PairStatus, Receiver<LocalHostEvent>) {
        let (tx, rx) = sync_channel(EVENTS);
        let now = self.now();
        let mut inner = self.lock();
        if inner.subscribers.len() >= SUBSCRIBERS {
            inner.subscribers.remove(0);
        }
        inner.subscribers.push(tx);
        (inner.status(now), rx)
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
        let now = self.now();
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
                inner.forget(now);
                (inner.list, inner.epochs) = (None, None);
                inner.confirmed = false;
                inner.connection += 1;
                Some(Box::new(|_| true))
            }
            DeviceEvent::Pair(PairEvent::Created(e)) => {
                // The creator verifies the proof (network on mismatch); the redeemer's Host
                // learns the members from the server and waits for `pair.trust`.
                let job = if e.you == PairSlot::CREATOR {
                    inner.created = Some(Box::new(e.clone()));
                    Job::Created
                } else {
                    Job::Reconcile
                };
                drop(inner);
                self.job(job);
                None
            }
            DeviceEvent::Pair(PairEvent::Revoked(e)) => {
                if inner.state().is_none_or(|s| s.pair_id != e.pair_id) {
                    return None;
                }
                let partner = inner.forget(now)?;
                Some(Box::new(move |d| d.fingerprint == partner))
            }
            DeviceEvent::Pair(PairEvent::AccessChanged(e)) => {
                let mut state = inner.state().filter(|s| s.pair_id == e.pair_id)?;
                state.epoch = state.epoch.max(e.epoch.0);
                if e.to_slot == state.me.slot {
                    state.incoming = e.access.clone();
                }
                let _ = inner.store().save_pair_state(&state);
                inner.changed(now);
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
            // Taken on every turn: its job may have been dropped by a full queue.
            let created = self.lock().created.take();
            if let Some(e) = created {
                self.created(&e);
            }
            let expires = {
                let inner = self.lock();
                let unconfirmed = inner
                    .state()
                    .filter(|s| s.pending_access.is_some())
                    .map(|s| s.created_at + PAIR_CODE_TTL_MS);
                let deadline = inner.code.as_ref().map(|c| c.expires_at).into_iter();
                deadline
                    .chain(unconfirmed)
                    .min()
                    .map(|at| Duration::from_millis(at.saturating_sub((self.clock)()).max(1)))
            };
            let retry_in = retry.map(|(at, _)| at.saturating_duration_since(Instant::now()));
            let job = match expires.into_iter().chain(retry_in).min() {
                None => jobs.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(d) => jobs.recv_timeout(d),
            };
            match job {
                Ok(Job::Created) | Ok(Job::Wake) => {}
                Ok(Job::Reconcile) => {
                    retry = None;
                    self.retry_reconcile(&mut retry);
                }
                Ok(Job::Flush) => self.flush(),
                Err(RecvTimeoutError::Timeout) => {
                    self.expire();
                    if retry.is_some_and(|(at, _)| at <= Instant::now()) {
                        self.retry_reconcile(&mut retry);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return,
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
    fn expire(&self) {
        let now = (self.clock)();
        let mut inner = self.lock();
        if inner.code.as_ref().is_some_and(|c| c.expires_at <= now) {
            inner.code = None;
            inner.changed(now);
        }
        // An unconfirmed pair dissolves after the code's lifetime (F1).
        if inner
            .state()
            .is_some_and(|s| s.pending_access.is_some() && s.created_at + PAIR_CODE_TTL_MS <= now)
        {
            inner.forget(now);
            drop(inner);
            let _ = self.api.delete();
        }
    }

    /// `pair.created` for this Host's code (§5.5): verify `deviceProof`, store the access, wipe
    /// the code, publish the mirror. A mismatch, or no code to check with, dissolves the pair.
    fn created(&self, e: &PairCreatedEvent) {
        let now = (self.clock)();
        let mut inner = self.lock();
        if inner.state().is_some_and(|s| s.pair_id == e.pair_id) {
            return; // already verified (a replayed event)
        }
        let code = inner.code.take();
        let partner = &e.partner;
        let device_fp = partner
            .device_fingerprint
            .as_ref()
            .and_then(|f| crypto::hex32(f.expose_wire()));
        let redeemer_host_fp = match &partner.host_fingerprint {
            None => Some(NONE),
            Some(f) => crypto::hex32(f.expose_wire()),
        };
        let proof = e
            .device_proof
            .as_ref()
            .and_then(|p| crypto::hex32(p.expose_wire()));
        let verified = match (&code, device_fp, redeemer_host_fp, proof) {
            (Some(c), Some(device_fp), Some(host_fp), Some(proof)) => {
                c.expires_at > now
                    && partner.kind.can_view()
                    && partner.slot == PairSlot::REDEEMER
                    && c.key.verify_device_proof(&device_fp, &host_fp, &proof)
            }
            _ => false,
        };
        let (Some(c), true, Some(device_fp), Some(redeemer_host_fp)) =
            (code, verified, device_fp, redeemer_host_fp)
        else {
            inner.changed(now);
            drop(inner);
            let _ = self.api.delete();
            return;
        };
        let own = c.own_device.unwrap_or(NONE);
        let state = PairState {
            pair_id: e.pair_id,
            account_id: inner.account,
            epoch: e.epoch.0,
            created_at: now,
            me: PairPeer {
                slot: PairSlot::CREATOR,
                kind: if c.own_device.is_some() {
                    PairMemberKind::Desktop
                } else {
                    PairMemberKind::Host
                },
                name: c.name.clone(),
                last_seen_at: None,
            },
            partner: peer(partner),
            partner_device_id: partner.device_id,
            partner_device_fingerprint: Some(device_fp),
            partner_host_fingerprint: some_fp(redeemer_host_fp),
            own_device_fingerprint: c.own_device,
            check: Some(crypto::check(
                &inner.host_fp,
                &own,
                &device_fp,
                &redeemer_host_fp,
            )),
            // F1: the partner gets nothing until the owner confirms the check value.
            outgoing: None,
            pending_access: Some(c.access.clone()),
            incoming: None,
            version: now,
            mirror_pending: false,
        };
        if inner.store().save_pair_state(&state).is_err() {
            inner.changed(now);
            drop(inner);
            let _ = self.api.delete();
            return;
        }
        inner.changed(now);
    }

    /// §11.6: the server is the truth about the pair. No pair or another pair there: forget
    /// ours. A pair this Host created but never verified: dissolve it.
    /// `flush`: also send a pending mirror (not when called from `flush` itself).
    /// Returns `false` when the server could not be asked.
    fn reconcile(&self, flush: bool) -> bool {
        let connection = self.lock().connection;
        let Ok(PairGetResult { pair }) = self.api.get() else {
            return false;
        };
        let now = (self.clock)();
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
            inner.forget(now);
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
                    inner.changed(now);
                }
                let pending = state.mirror_pending;
                drop(inner);
                if pending && flush {
                    self.flush();
                }
            }
            None if me.slot == PairSlot::CREATOR => {
                // Still holding a code: its `pair.created` is on the way.
                if inner.code.is_none() {
                    drop(inner);
                    let _ = self.api.delete();
                }
            }
            None => {
                // Redeemer (desktop): no keys are trusted until the app sends `pair.trust`.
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
                    check: None,
                    outgoing: None,
                    pending_access: None,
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
                    inner.changed(now);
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
                    let now = (self.clock)();
                    let mut inner = self.lock();
                    let Some(mut current) = inner.state().filter(|s| s.pair_id == state.pair_id)
                    else {
                        return;
                    };
                    current.epoch = current.epoch.max(result.epoch.0);
                    // A change made during the call is still pending.
                    current.mirror_pending = current.version != state.version;
                    let _ = inner.store().save_pair_state(&current);
                    inner.changed(now);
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

/// This Host's member (`you`) or its partner.
fn member(record: &PairRecord, me: bool) -> Option<&PairMemberRecord> {
    let you = record.you?;
    record.members.0.iter().find(|m| (m.slot == you) == me)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_host_store::Limits;
    use lomi_remote_protocol::{
        DeviceId, PairAccessRecord, PairId, PairRevokedBy, PairRevokedEvent,
        rpc::BoundedList,
        tunnel::{DeviceKind, DeviceName},
    };
    use std::{fs, path::PathBuf, time::Instant};

    const ACCOUNT: [u8; 16] = [1; 16];
    const HOST_FP: [u8; 32] = [0x11; 32];
    const PHONE_FP: [u8; 32] = [0x22; 32];
    const T0: u64 = 10_000_000_000;
    const PAIR: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        lookup: Mutex<Option<String>>,
        /// Answer of `get`.
        pair: Mutex<Option<PairRecord>>,
        /// Errors `access_put` answers with, first to last, before succeeding.
        put_errors: Mutex<Vec<ApiError>>,
        delete_fails: AtomicU64,
        /// `get` fails this many more times.
        get_fails: AtomicU64,
    }
    impl Fake {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn log(&self, call: impl Into<String>) {
            self.calls.lock().unwrap().push(call.into());
        }
    }
    impl PairApi for Fake {
        fn code_create(&self, p: &PairCodeCreateParams) -> ApiResult<PairCodeCreateResult> {
            self.log("create");
            *self.lookup.lock().unwrap() = Some(p.lookup.expose_wire().to_owned());
            Ok(PairCodeCreateResult {
                expires_at: DecimalU64(T0 + 700_000),
            })
        }
        fn code_cancel(&self) -> ApiResult<PairCodeCancelResult> {
            self.log("cancel");
            Ok(PairCodeCancelResult { cancelled: true })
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
            device_fingerprint: Some(fingerprint_hex(&PHONE_FP)),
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
    impl Rig {
        fn create(&self) -> LocalPairCode {
            self.p
                .code_create(LocalPairCodeCreate {
                    access: work(),
                    name: name("woro-server"),
                    device: None,
                    operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
                })
                .unwrap()
        }
        fn created(&mut self, proof: [u8; 32]) {
            Roster::apply(
                &mut self.p,
                &DeviceEvent::Pair(PairEvent::Created(PairCreatedEvent {
                    seq: DecimalU64(1),
                    pair_id: pair_id(),
                    epoch: DecimalU64(1),
                    you: PairSlot::CREATOR,
                    partner: phone(PairSlot::REDEEMER),
                    device_proof: Some(PairProofHex::try_from(hex(&proof)).unwrap()),
                })),
            );
        }
        fn confirm_params(&self) -> LocalPairConfirm {
            LocalPairConfirm {
                pair_id: pair_id(),
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            }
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
        /// Pairs the phone with `work` access, verified.
        fn paired(&mut self) {
            let code = self.create();
            let proof = PairKey::derive(&code.code, &ACCOUNT).device_proof(&PHONE_FP, &NONE);
            self.created(proof);
            wait("verified pair", || self.p.state().is_some());
            self.p.confirm(self.confirm_params()).unwrap();
            wait("mirror", || {
                self.p.state().is_some_and(|s| !s.mirror_pending)
            });
            // The server holds the same pair, so a READY's reconcile keeps it.
            *self.fake.pair.lock().unwrap() = Some(record(PairSlot::CREATOR));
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
    fn a_verified_redeem_waits_for_the_owner_then_confirm_grants_and_publishes_the_mirror() {
        let mut r = rig();
        let (status, events) = r.p.subscribe();
        assert!(status.pair.is_none() && status.code.is_none());
        let code = r.create();
        assert_eq!(
            code.expires_at.0,
            T0 + PAIR_CODE_TTL_MS,
            "capped at 10 minutes"
        );
        let key = PairKey::derive(&code.code, &ACCOUNT);
        assert_eq!(
            r.fake.lookup.lock().unwrap().as_deref(),
            Some(hex(&key.lookup()).as_str()),
            "only the lookup reaches the server"
        );
        assert!(r.p.status().code.is_some());
        r.created(key.device_proof(&PHONE_FP, &NONE));
        wait("pending pair", || r.p.state().is_some());
        let state = r.p.state().unwrap();
        assert_eq!(
            state.outgoing, None,
            "nothing is granted before the owner confirms"
        );
        assert_eq!(state.pending_access, Some(work()));
        assert!(r.p.status().pair.unwrap().awaiting_confirm);
        assert!(r.inbox.take().is_empty(), "no access applied");
        assert!(!r.fake.calls().iter().any(|c| c.starts_with("put")));
        // A wrong pair id or an access change cannot skip the confirmation.
        let other = LocalPairConfirm {
            pair_id: PairId::try_from("99999999-9999-4999-8999-999999999999".to_owned()).unwrap(),
            ..r.confirm_params()
        };
        assert_eq!(r.p.confirm(other), Err(LocalError::InvalidArgument));
        assert_eq!(
            r.p.access_set(LocalPairAccessSet {
                access: PairAccess::preset(AccessPreset::Full),
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            }),
            Err(LocalError::Conflict)
        );
        assert_eq!(r.p.state().unwrap().outgoing, None);
        let status = r.p.confirm(r.confirm_params()).unwrap();
        assert!(!status.pair.unwrap().awaiting_confirm);
        assert_eq!(
            r.p.confirm(r.confirm_params()),
            Err(LocalError::Conflict),
            "nothing pending any more"
        );
        wait("mirror", || {
            r.fake.calls().iter().any(|c| c.starts_with("put"))
        });
        wait("acknowledged", || {
            r.p.state().is_some_and(|s| !s.mirror_pending)
        });
        let state = r.p.state().unwrap();
        assert_eq!(state.outgoing, Some(work()));
        assert_eq!(state.pending_access, None);
        assert_eq!(state.partner_device_fingerprint, Some(PHONE_FP));
        assert_eq!(state.me.kind, PairMemberKind::Host);
        assert_eq!(
            state.check,
            Some(crypto::check(&HOST_FP, &NONE, &PHONE_FP, &NONE)),
            "the same check the phone computes"
        );
        assert!(r.p.status().code.is_none(), "the code is single use");
        assert!(r.inbox.take().iter().any(|c| matches!(
            c,
            Command::SetLevel { fingerprint, level: Level::Control } if *fingerprint == PHONE_FP
        )));
        let changed: Vec<_> = events.try_iter().collect();
        assert!(changed.iter().any(|e| matches!(
            e,
            LocalHostEvent::PairChanged(s) if s.pair.is_some()
        )));
    }

    #[test]
    fn an_unconfirmed_pair_dissolves_after_ten_minutes() {
        let mut r = rig();
        let code = r.create();
        r.created(PairKey::derive(&code.code, &ACCOUNT).device_proof(&PHONE_FP, &NONE));
        wait("pending pair", || r.p.state().is_some());
        r.clock.store(T0 + PAIR_CODE_TTL_MS - 1, Ordering::SeqCst);
        r.p.job(Job::Wake);
        std::thread::sleep(Duration::from_millis(50));
        assert!(r.p.state().is_some() && !r.fake.calls().contains(&"delete".to_owned()));
        r.clock.store(T0 + PAIR_CODE_TTL_MS, Ordering::SeqCst);
        r.p.job(Job::Wake);
        wait("delete", || r.fake.calls().contains(&"delete".to_owned()));
        wait("forgotten", || r.p.state().is_none());
        assert_eq!(
            r.p.confirm(r.confirm_params()),
            Err(LocalError::Conflict),
            "nothing left to confirm"
        );
    }

    #[test]
    fn a_wrong_proof_or_a_missing_code_dissolves_the_pair() {
        let mut r = rig();
        r.create();
        r.created([0; 32]);
        wait("delete", || r.fake.calls().contains(&"delete".to_owned()));
        assert!(r.p.state().is_none());
        assert!(
            r.p.status().code.is_none(),
            "a failed attempt also uses the code up"
        );
        // No code at all (Host restarted): the same.
        r.created([0; 32]);
        wait("second delete", || {
            r.fake.calls().iter().filter(|c| *c == "delete").count() == 2
        });
        assert!(r.p.state().is_none());
    }

    #[test]
    fn an_expired_code_cannot_be_redeemed() {
        let mut r = rig();
        let code = r.create();
        r.clock.store(T0 + PAIR_CODE_TTL_MS + 1, Ordering::SeqCst);
        r.p.job(Job::Wake);
        wait("expired", || r.p.status().code.is_none());
        r.created(PairKey::derive(&code.code, &ACCOUNT).device_proof(&PHONE_FP, &NONE));
        wait("delete", || r.fake.calls().contains(&"delete".to_owned()));
        assert!(r.p.state().is_none());
    }

    #[test]
    fn only_the_attested_partner_with_access_is_admitted() {
        let mut r = rig();
        let me = attested(PHONE_FP, Some(pair_id().to_bytes()));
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
            attested(PHONE_FP, Some([9; 16])),
            attested(PHONE_FP, None),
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
            Command::CloseDevice { fingerprint } if *fingerprint == PHONE_FP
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
        assert!(closing(&attested(PHONE_FP, Some(pair_id().to_bytes()))));
        assert!(!closing(&attested([0x33; 32], None)));
        assert!(r.p.state().is_none());
        assert!(r.inbox.take().iter().any(|c| matches!(
            c,
            Command::CloseDevice { fingerprint } if *fingerprint == PHONE_FP
        )));
    }

    fn record(you: PairSlot) -> PairRecord {
        let host = PairMemberRecord {
            slot: PairSlot::CREATOR,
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
            members: BoundedList(vec![host, phone(PairSlot::REDEEMER)]),
            access: BoundedList(vec![PairAccessRecord {
                from_slot: PairSlot::CREATOR,
                to_slot: PairSlot::REDEEMER,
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
        *r.fake.pair.lock().unwrap() = Some(record(PairSlot::CREATOR));
        r.ready();
        wait("delete", || r.fake.calls().contains(&"delete".to_owned()));
        assert!(r.p.state().is_none());
    }

    #[test]
    fn a_desktop_redeemer_shares_back_only_after_trusting_the_creator_keys() {
        let mut r = rig();
        let mut mine = record(PairSlot::REDEEMER);
        mine.members.0[1].kind = PairMemberKind::Desktop;
        *r.fake.pair.lock().unwrap() = Some(mine);
        Roster::apply(
            &mut r.p,
            &DeviceEvent::Pair(PairEvent::Created(PairCreatedEvent {
                seq: DecimalU64(1),
                pair_id: pair_id(),
                epoch: DecimalU64(1),
                you: PairSlot::REDEEMER,
                partner: phone(PairSlot::CREATOR),
                device_proof: None,
            })),
        );
        wait("redeemer record", || r.p.state().is_some());
        let state = r.p.state().unwrap();
        assert_eq!(state.me.slot, PairSlot::REDEEMER);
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
    fn unpair_needs_the_server_and_then_forgets() {
        let mut r = rig();
        r.paired();
        r.fake.delete_fails.store(1, Ordering::SeqCst);
        assert_eq!(r.p.unpair().err(), Some(LocalError::Unavailable));
        assert!(r.p.state().is_some(), "nothing changes without the server");
        r.fake.delete_fails.store(0, Ordering::SeqCst);
        assert!(r.p.unpair().unwrap().pair.is_none());
        assert!(r.p.state().is_none());
        assert_eq!(
            r.p.code_create(LocalPairCodeCreate {
                access: work(),
                name: name("x"),
                device: None,
                operator_intent: lomi_remote_protocol::rpc::Confirmed::Confirmed,
            })
            .map(|_| ()),
            Ok(()),
            "the slot is free again"
        );
        r.p.code_cancel();
        assert!(r.fake.calls().contains(&"cancel".to_owned()));
        assert!(r.p.status().code.is_none());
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
                        fingerprint: PHONE_FP,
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
        assert_eq!(devices[0].fingerprint, PHONE_FP);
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
            fingerprint: PHONE_FP,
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
