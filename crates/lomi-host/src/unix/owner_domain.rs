//! Private unintegrated foundation; generic callbacks still require an audited
//! no-provider/no-network contract. Announcement is not durable revocation.
use std::sync::{
    Mutex, MutexGuard, TryLockError,
    atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
};
use std::time::Instant;

const MAX_PENDING: u64 = 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Error {
    Busy,
    Cancelled,
    Deadline,
    Denied,
    Poisoned,
    Exhausted,
    Stale,
    Unfinished,
}
/// Every Denied is built here so a debug build logs the exact site.
#[track_caller]
pub(super) fn denied() -> Error {
    #[cfg(debug_assertions)]
    eprintln!(
        "lomi-host: owner Denied at {}",
        std::panic::Location::caller()
    );
    Error::Denied
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StepError<E> {
    Domain(Error),
    Source(E),
}
/// A definite rejected transaction still invalidates older authority scopes,
/// but is not evidence of an uncertain durable state. Callers must classify
/// only audited Store outcomes; failure to read the resulting view is uncertain.
pub(super) enum StoreFailure<E> {
    Expected(E, StoreView),
    Uncertain(E),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriterClass {
    Remote,
    Shared,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Intent {
    Mutation,
    FenceRemote,
    VerifyRemote,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Local,
    Remote,
}

/// Construct ONCE at operation admission from its original absolute budget and
/// actual cancellation latch. No phase accepts a replacement budget/latch.
/// Cancellation is sticky once observed, even if the external latch is reset.
#[cfg(any(unix, windows))]
#[derive(Clone)]
pub(super) struct OperationIdentity(std::sync::Arc<()>);
#[must_use]
pub(super) struct Operation<'a> {
    #[cfg(any(unix, windows))]
    admission_identity: std::sync::Arc<()>,
    deadline: Instant,
    cancelled: &'a AtomicBool,
    observed_cancel: std::sync::Arc<AtomicBool>,
}
impl<'a> Operation<'a> {
    #[cfg(any(unix, windows))]
    pub(super) fn retained_identity(&self) -> OperationIdentity {
        OperationIdentity(self.admission_identity.clone())
    }
    #[cfg(any(unix, windows))]
    pub(super) fn is_same_admission(&self, identity: &OperationIdentity) -> bool {
        std::sync::Arc::ptr_eq(&self.admission_identity, &identity.0)
    }
    pub(super) fn new(deadline: Instant, cancelled: &'a AtomicBool) -> Self {
        Self {
            #[cfg(any(unix, windows))]
            admission_identity: std::sync::Arc::new(()),
            deadline,
            cancelled,
            observed_cancel: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }
    #[cfg(any(unix, windows))]
    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Admission can only shorten the original budget. Borrowing rules prevent
    /// changing it while a pending writer or snapshot borrows this Operation.
    #[cfg(any(unix, windows))]
    pub(super) fn cap_deadline(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
    }
    /// Actual original cancellation latch; never a fresh copied atomic. Callers
    /// must still use check() for sticky cancellation and the original deadline.
    #[cfg(any(unix, windows))]
    pub(super) fn cancellation_latch(&self) -> &'a AtomicBool {
        self.cancelled
    }
    pub(super) fn sticky_cancellation(&self) -> std::sync::Arc<AtomicBool> {
        self.observed_cancel.clone()
    }
    pub(super) fn check(&self) -> Result<(), Error> {
        if self.cancelled.load(SeqCst) {
            self.observed_cancel.store(true, SeqCst);
        }
        if self.observed_cancel.load(SeqCst) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

/// Owned values only; call under domain/Store BEFORE acquiring any Core guard.
#[derive(Debug, Clone, Copy)]
pub(super) struct StoreView {
    generation: u64,
    verified: Option<u64>,
    locked: bool,
    pending_revoke: bool,
}
impl StoreView {
    pub(super) fn read(
        store: &lomi_host_store::HostStore,
    ) -> Result<Self, lomi_host_store::StoreError> {
        let state = store.authorization_state()?;
        let verified = store.verified_authorization_generation()?;
        Ok(Self {
            generation: state.generation,
            verified,
            locked: state.locked,
            pending_revoke: state.pending_cloud_revoke,
        })
    }
}
#[derive(Clone, Copy)]
struct Ready {
    generation: u64,
    deny_epoch: u64,
}
struct State {
    revision: u64,
    authority_revision: u64,
    frame: u64,
    generation: u64,
    ready: Option<Ready>,
}
pub(super) struct OwnerDomain {
    #[cfg(any(unix, windows))]
    owner_identity: std::sync::Arc<()>,
    state: Mutex<State>,
    pending: std::sync::Arc<AtomicU64>,
    shared_pending: std::sync::Arc<AtomicU64>,
    issued: std::sync::Arc<AtomicU64>,
    generation: std::sync::Arc<AtomicU64>,
    deny_epoch: std::sync::Arc<AtomicU64>,
    deny_floor: std::sync::Arc<AtomicU64>,
    revoked_through: std::sync::Arc<AtomicU64>,
    failed_remote: std::sync::Arc<AtomicBool>,
}

/// An attenuation-only observation. SharedOwner validates the actual running
/// permit between capture and the first check; this value alone grants no
/// authority. Every writer announcement invalidates it, even if that writer
/// finishes before the filesystem reaches its final publication boundary.
pub(super) struct LocalExternalEffectGate<'a> {
    domain: &'a OwnerDomain,
    issued: u64,
    generation: u64,
    deny_epoch: u64,
}
impl LocalExternalEffectGate<'_> {
    pub(super) fn current(&self) -> bool {
        self.domain.pending.load(SeqCst) == 0
            && self.domain.issued.load(SeqCst) == self.issued
            && self.domain.generation.load(SeqCst) == self.generation
            && self.domain.deny_epoch.load(SeqCst) == self.deny_epoch
            && self.domain.pending.load(SeqCst) == 0
            && self.domain.issued.load(SeqCst) == self.issued
    }
}
impl OwnerDomain {
    pub(super) fn observe_local_external_effect(&self) -> LocalExternalEffectGate<'_> {
        LocalExternalEffectGate {
            domain: self,
            issued: self.issued.load(SeqCst),
            generation: self.generation.load(SeqCst),
            deny_epoch: self.deny_epoch.load(SeqCst),
        }
    }
    /// An observer wake-up hint only. It grants no authority or Store access;
    /// callers still read their workspace through the ordinary owner boundary.
    pub(super) fn projection_hint(&self) -> Option<u64> {
        self.state.try_lock().ok().map(|state| state.revision)
    }

    /// Start closed, with no synthetic revoke. Same-generation bootstrap or
    /// restart needs a NEW verification scope/provider proof, never cached Ready.
    pub(super) fn new(durable_generation: u64) -> Self {
        Self {
            #[cfg(any(unix, windows))]
            owner_identity: std::sync::Arc::new(()),
            state: Mutex::new(State {
                revision: 1,
                authority_revision: 1,
                frame: 0,
                generation: durable_generation,
                ready: None,
            }),
            pending: std::sync::Arc::new(AtomicU64::new(0)),
            shared_pending: std::sync::Arc::new(AtomicU64::new(0)),
            issued: std::sync::Arc::new(AtomicU64::new(0)),
            generation: std::sync::Arc::new(AtomicU64::new(durable_generation)),
            deny_epoch: std::sync::Arc::new(AtomicU64::new(0)),
            deny_floor: std::sync::Arc::new(AtomicU64::new(durable_generation)),
            revoked_through: std::sync::Arc::new(AtomicU64::new(durable_generation)),
            failed_remote: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }
    pub(super) fn fail_remote(&self) {
        self.failed_remote.store(true, SeqCst);
    }
    pub(super) fn remote_failed(&self) -> bool {
        self.failed_remote.load(SeqCst)
    }
    /// Restart-equivalent recovery of the global uncertainty fence. It runs
    /// only while no other writer is pending: a fresh ticket stales every
    /// earlier scope, watcher and lock-free gate, and Ready closes with both
    /// revisions advanced under the Domain lock before the fence clears. The
    /// caller must drop all remote ingress and resume Ready from the Store, as
    /// a new process would.
    pub(super) fn try_reset_failed_remote(&self, operation: &Operation<'_>) -> Result<bool, Error> {
        if !self.failed_remote.load(SeqCst) {
            return Ok(false);
        }
        let mut writer =
            self.register_writer(operation, WriterClass::Remote, Intent::VerifyRemote)?;
        let ticket = writer.ticket;
        let result = (|| {
            let mut state = self.lock(operation)?;
            if self.pending.load(SeqCst) != 1
                || self.shared_pending.load(SeqCst) != 0
                || self.issued.load(SeqCst) != ticket
            {
                return Err(Error::Busy);
            }
            state.revision = state.revision.checked_add(1).ok_or(Error::Exhausted)?;
            state.authority_revision = state
                .authority_revision
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            state.ready = None;
            self.failed_remote.store(false, SeqCst);
            Ok(true)
        })();
        // Release without fail(): this ticket made no authority claim.
        writer.release();
        result
    }
    /// Failure-only attenuation. No Operation is admitted or renewed, and no
    /// normal write/read capability or lock is returned. SharedOwner alone
    /// supplies its privately owned Store for this named cleanup operation.
    pub(super) fn try_block_public_configuration(
        &self,
        store: &Mutex<lomi_host_store::HostStore>,
    ) -> Result<(), Error> {
        self.fail_remote();
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        state.ready = None;
        // Domain remains held while Store is tried. Poisoned guards may only
        // clear volatile readiness; neither poison flag is recovered.
        match store.try_lock() {
            Ok(mut store) => {
                store.public_block();
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(Error::Busy),
            Err(TryLockError::Poisoned(poisoned)) => {
                poisoned.into_inner().public_block();
                Err(Error::Poisoned)
            }
        }
    }
    fn increment(&self, value: &AtomicU64, maximum: u64) -> Result<u64, Error> {
        value
            .fetch_update(SeqCst, SeqCst, |old| {
                old.checked_add(1).filter(|new| *new <= maximum)
            })
            .map(|old| old + 1)
            .map_err(|_| {
                self.fail_remote();
                Error::Exhausted
            })
    }
    fn decrement(&self, value: &AtomicU64) {
        if value
            .fetch_update(SeqCst, SeqCst, |old| old.checked_sub(1))
            .is_err()
        {
            self.fail_remote();
        }
    }
    fn generation_denied(&self, generation: u64) -> bool {
        self.deny_epoch.load(SeqCst) != 0
            && (generation < self.deny_floor.load(SeqCst)
                || generation <= self.revoked_through.load(SeqCst))
    }
    /// No mutex acquisition. Each returned token owns exactly its announcement.
    pub(super) fn announce<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        class: WriterClass,
        intent: Intent,
    ) -> Result<PendingWriter<'d, 'o>, Error> {
        operation.check().inspect_err(|_| {
            self.fail_remote();
        })?;
        self.register_writer(operation, class, intent)
    }
    /// The sole Ready worker has no Store/provider effect at admission. An
    /// already cancelled operation must not poison unrelated future attempts.
    pub(super) fn announce_worker_verification<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
    ) -> Result<PendingWriter<'d, 'o>, Error> {
        operation.check()?;
        self.register_writer(operation, WriterClass::Remote, Intent::VerifyRemote)
    }
    fn register_writer<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        class: WriterClass,
        intent: Intent,
    ) -> Result<PendingWriter<'d, 'o>, Error> {
        self.increment(&self.pending, MAX_PENDING)?;
        if class == WriterClass::Shared
            && self.increment(&self.shared_pending, MAX_PENDING).is_err()
        {
            self.decrement(&self.pending);
            return Err(Error::Exhausted);
        }
        let ticket = match self.increment(&self.issued, u64::MAX) {
            Ok(ticket) => ticket,
            Err(error) => {
                if class == WriterClass::Shared {
                    self.decrement(&self.shared_pending);
                }
                self.decrement(&self.pending);
                return Err(error);
            }
        };
        if intent == Intent::FenceRemote {
            self.deny_floor
                .fetch_max(self.generation.load(SeqCst), SeqCst);
            self.revoked_through
                .fetch_max(self.generation.load(SeqCst), SeqCst);
            self.deny_epoch.fetch_max(ticket, SeqCst);
        }
        Ok(PendingWriter {
            domain: self,
            operation,
            class,
            intent,
            ticket,
            active: true,
            committed: false,
            terminal: None,
        })
    }
    fn lock(&self, operation: &Operation<'_>) -> Result<MutexGuard<'_, State>, Error> {
        operation.check()?;
        match self.state.try_lock() {
            Ok(guard) => {
                operation.check()?;
                Ok(guard)
            }
            Err(TryLockError::WouldBlock) => Err(Error::Busy),
            Err(TryLockError::Poisoned(_)) => {
                self.fail_remote();
                Err(Error::Poisoned)
            }
        }
    }
    pub(super) fn try_read<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
    ) -> Result<OwnerGuard<'d, 'o>, Error> {
        let mut state = self.lock(operation)?;
        state.frame = state.frame.checked_add(1).ok_or_else(|| {
            self.fail_remote();
            Error::Exhausted
        })?;
        let frame = state.frame;
        Ok(OwnerGuard {
            domain: self,
            operation,
            state,
            frame,
        })
    }
}

#[must_use]
pub(super) struct PendingWriter<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    class: WriterClass,
    intent: Intent,
    ticket: u64,
    active: bool,
    committed: bool,
    terminal: Option<Error>,
}
impl<'d, 'o> PendingWriter<'d, 'o> {
    fn fail(&mut self, error: Error) -> Error {
        self.committed = false;
        if self.terminal.is_none() {
            self.terminal = Some(error);
        }
        self.domain.fail_remote();
        self.terminal.unwrap_or(error)
    }
    fn check(&mut self) -> Result<(), Error> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        self.operation.check().map_err(|error| self.fail(error))
    }
    /// Checks the SAME admitted Operation without acquiring Domain/Store.
    /// Used at owned file boundaries; cancellation remains sticky in check().
    pub(super) fn check_operation(&mut self) -> Result<(), Error> {
        self.check()
    }
    /// Busy is the sole retriable failure, always with this token's SAME context.
    pub(super) fn try_enter(&mut self) -> Result<WriterGuard<'_, 'd, 'o>, Error> {
        self.check()?;
        let domain = self.domain;
        let state = match domain.lock(self.operation) {
            Ok(state) => state,
            Err(Error::Busy) => return Err(Error::Busy),
            Err(error) => return Err(self.fail(error)),
        };
        Ok(WriterGuard {
            writer: self,
            state,
        })
    }
    /// These operations belong only to the sole worker's preaccept verification.
    /// They never clear the global uncertainty fence or mint normal authority.
    pub(super) fn check_worker_verification_operation(&self) -> Result<(), Error> {
        if self.class != WriterClass::Remote
            || self.intent != Intent::VerifyRemote
            || !self.active
            || self.committed
            || self.terminal.is_some()
        {
            return Err(Error::Stale);
        }
        self.operation.check()
    }
    pub(super) fn try_enter_worker_verification(
        &mut self,
    ) -> Result<WriterGuard<'_, 'd, 'o>, Error> {
        self.check_worker_verification_operation()?;
        let state = self.domain.lock(self.operation)?;
        Ok(WriterGuard {
            writer: self,
            state,
        })
    }
    /// Fixed no-effect abort: clear Ready while holding Domain, then release
    /// only this ticket. Busy keeps the original token for cleanup retry.
    /// Cancelled operations may clean up; no new operation is admitted here.
    pub(super) fn try_abandon_worker_verification(&mut self) -> Result<(), Error> {
        if self.class != WriterClass::Remote
            || self.intent != Intent::VerifyRemote
            || !self.active
            || self.committed
            || self.terminal.is_some()
        {
            return Err(Error::Stale);
        }
        let domain = self.domain;
        let mut state = match domain.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Poisoned(_)) => {
                domain.fail_remote();
                return Err(Error::Poisoned);
            }
        };
        state.ready = None;
        self.release();
        Ok(())
    }
    fn release(&mut self) {
        self.active = false;
        if self.class == WriterClass::Shared {
            self.domain.decrement(&self.domain.shared_pending);
        }
        self.domain.decrement(&self.domain.pending);
    }
    pub(super) fn finish(mut self) -> Result<(), Error> {
        if self.check().is_err() {
            return Err(Error::Unfinished);
        }
        if !self.committed {
            self.fail(Error::Unfinished);
            return Err(Error::Unfinished);
        }
        self.release();
        Ok(())
    }
}
impl Drop for PendingWriter<'_, '_> {
    fn drop(&mut self) {
        if self.active {
            self.fail(Error::Unfinished);
            self.release();
        }
    }
}

pub(super) struct WriterGuard<'w, 'd, 'o> {
    writer: &'w mut PendingWriter<'d, 'o>,
    state: MutexGuard<'d, State>,
}
#[must_use]
pub(super) struct VerificationScope<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    ticket: u64,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
}
impl<'d, 'o> WriterGuard<'_, 'd, 'o> {
    fn begin_phase(&mut self) -> Result<(), Error> {
        self.writer.committed = false;
        self.writer.check()
    }
    /// Concrete authority rejection calls this only while holding Domain then
    /// Store, after its exact Store generation check. No lock is released between
    /// checking and arming. Keep Mutation intent across Busy retries: promoting
    /// the retained token to FenceRemote could revoke a later generation.
    pub(super) fn arm_authority_rejection(&mut self, generation: u64) -> Result<(), Error> {
        self.writer.check()?;
        if self.writer.class != WriterClass::Shared
            || self.writer.intent != Intent::Mutation
            || self.state.generation != generation
        {
            return Err(self.writer.fail(Error::Stale));
        }
        let domain = self.writer.domain;
        domain.deny_floor.fetch_max(generation, SeqCst);
        domain.revoked_through.fetch_max(generation, SeqCst);
        domain.deny_epoch.fetch_max(self.writer.ticket, SeqCst);
        self.state.ready = None;
        Ok(())
    }

    fn advance(&mut self) -> Result<(), Error> {
        let Some(revision) = self.state.revision.checked_add(1) else {
            return Err(self.writer.fail(Error::Exhausted));
        };
        let Some(authority_revision) = self.state.authority_revision.checked_add(1) else {
            return Err(self.writer.fail(Error::Exhausted));
        };
        self.state.revision = revision;
        self.state.authority_revision = authority_revision;
        if self.writer.intent == Intent::FenceRemote {
            // Store fence increments g -> g+1. Revoke the PRE-fence authority;
            // do not ban fresh login at g+1 after its durable revoke ACK.
            self.writer
                .domain
                .revoked_through
                .fetch_max(self.state.generation, SeqCst);
        }
        Ok(())
    }
    fn observe(&mut self, view: StoreView) -> Result<(), Error> {
        if view.generation < self.state.generation {
            return Err(self.writer.fail(Error::Stale));
        }
        self.state.generation = view.generation;
        self.writer.domain.generation.store(view.generation, SeqCst);
        if self.writer.intent == Intent::FenceRemote {
            self.writer
                .domain
                .deny_floor
                .fetch_max(view.generation, SeqCst);
        }
        if self
            .state
            .ready
            .is_some_and(|ready| ready.generation != view.generation)
            || view.locked
            || view.pending_revoke
        {
            self.state.ready = None;
        }
        Ok(())
    }

    pub(super) fn commit_classified<T, E>(
        &mut self,
        write: impl FnOnce() -> Result<(T, StoreView), StoreFailure<E>>,
    ) -> Result<T, StepError<E>> {
        self.begin_phase().map_err(StepError::Domain)?;
        self.advance().map_err(StepError::Domain)?;
        let (value, view) = match write() {
            Ok(applied) => applied,
            Err(StoreFailure::Expected(error, view)) => {
                self.observe(view).map_err(StepError::Domain)?;
                self.writer.check().map_err(StepError::Domain)?;
                self.writer.committed = true;
                return Err(StepError::Source(error));
            }
            Err(StoreFailure::Uncertain(error)) => {
                self.writer.fail(denied());
                return Err(StepError::Source(error));
            }
        };
        self.observe(view).map_err(StepError::Domain)?;
        self.writer.check().map_err(StepError::Domain)?;
        self.writer.committed = true;
        Ok(value)
    }
    fn sole_latest(&self) -> bool {
        self.writer.domain.pending.load(SeqCst) == 1
            && self.writer.domain.issued.load(SeqCst) == self.writer.ticket
    }
    /// Fixed read-only preparation for the actual worker. Expected competing
    /// writer/generation invalidation rejects only this attempt, not the owner.
    pub(super) fn prepare_worker_verification(
        &mut self,
        generation: u64,
        store: &lomi_host_store::HostStore,
    ) -> Result<VerificationScope<'d, 'o>, StepError<lomi_host_store::StoreError>> {
        self.writer
            .check_worker_verification_operation()
            .map_err(StepError::Domain)?;
        if self.writer.domain.failed_remote.load(SeqCst) || !self.sole_latest() {
            return Err(StepError::Domain(Error::Stale));
        }
        let view = StoreView::read(store).map_err(|error| {
            self.writer.fail(denied());
            StepError::Source(error)
        })?;
        self.writer
            .check_worker_verification_operation()
            .map_err(StepError::Domain)?;
        if view.generation != generation
            || generation < self.state.generation
            || view.pending_revoke
            || self.writer.domain.generation_denied(generation)
            || !self.sole_latest()
        {
            return Err(StepError::Domain(Error::Stale));
        }
        Ok(VerificationScope {
            domain: self.writer.domain,
            operation: self.writer.operation,
            ticket: self.writer.ticket,
            authority_revision: self.state.authority_revision,
            generation,
            deny_epoch: self.writer.domain.deny_epoch.load(SeqCst),
        })
    }
    fn check_worker_verification_scope(
        &self,
        scope: &VerificationScope<'d, 'o>,
    ) -> Result<(), Error> {
        self.writer.check_worker_verification_operation()?;
        let domain = self.writer.domain;
        if domain.failed_remote.load(SeqCst)
            || !std::ptr::eq(scope.domain, domain)
            || !std::ptr::eq(scope.operation, self.writer.operation)
            || scope.ticket != self.writer.ticket
            || scope.authority_revision != self.state.authority_revision
            || scope.generation != self.state.generation
            || scope.deny_epoch != domain.deny_epoch.load(SeqCst)
            || domain.generation_denied(scope.generation)
            || !self.sole_latest()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Clock writes are not authority effects. A successful clock checkpoint
    /// followed by cancellation/staleness may be abandoned before provider
    /// acceptance. Every concrete Store/read failure still permanently fences.
    pub(super) fn checkpoint_worker_verification_clock(
        &mut self,
        scope: &VerificationScope<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        now: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        self.check_worker_verification_scope(scope)
            .map_err(StepError::Domain)?;
        self.state.revision = self
            .state
            .revision
            .checked_add(1)
            .ok_or_else(|| StepError::Domain(self.writer.fail(Error::Exhausted)))?;
        self.state.ready = None;
        let outcome = store.observe_authorization_clock(now);
        let outcome = self.record_verification_clock_outcome(outcome);
        let post = StoreView::read(store);
        let observed = match post {
            Ok(view) => self.observe(view).map_err(StepError::Domain),
            Err(error) => {
                self.writer.fail(denied());
                Err(StepError::Source(error))
            }
        };
        let checked = self
            .check_worker_verification_scope(scope)
            .map_err(StepError::Domain);
        match outcome {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                observed?;
                checked?;
                Ok(floor)
            }
        }
    }

    /// Integrating caller must bind the ACTUAL provider response to this scope.
    /// This callback is only a short fresh Store commit, never provider I/O.
    /// Validate the borrowed ORIGINAL provider scope; never refresh its values.
    /// Separate from commit_verified so every existing generic path is byteexact.
    fn check_verification_clock_scope(
        &mut self,
        scope: &VerificationScope<'d, 'o>,
    ) -> Result<(), Error> {
        self.writer.check()?;
        let domain = self.writer.domain;
        if self.writer.class != WriterClass::Remote
            || self.writer.intent != Intent::VerifyRemote
            || domain.failed_remote.load(SeqCst)
            || !std::ptr::eq(scope.domain, domain)
            || !std::ptr::eq(scope.operation, self.writer.operation)
            || scope.ticket != self.writer.ticket
            || scope.authority_revision != self.state.authority_revision
            || scope.generation != self.state.generation
            || scope.deny_epoch != domain.deny_epoch.load(SeqCst)
            || domain.generation_denied(scope.generation)
            || !self.sole_latest()
        {
            return Err(self.writer.fail(Error::Stale));
        }
        Ok(())
    }
    /// Record uncertain failure BEFORE the post-Store read. SQLite Busy here is
    /// terminal: the actual clock method already sealed Store authorization.
    /// Owned results only; this helper cannot execute IO or create a scope.
    fn record_verification_clock_outcome(
        &mut self,
        outcome: Result<u64, lomi_host_store::StoreError>,
    ) -> Result<u64, lomi_host_store::StoreError> {
        if outcome.is_err() {
            self.writer.fail(denied());
        }
        outcome
    }
    fn finish_verification_clock(
        &mut self,
        scope: &VerificationScope<'d, 'o>,
        outcome: Result<u64, lomi_host_store::StoreError>,
        post: Result<StoreView, lomi_host_store::StoreError>,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        // Always attenuate with a readable sealed poststate, even on failure.
        // A secondary read/observe/check failure must not hide the clock error.
        let observed = match post {
            Ok(view) => self.observe(view).map_err(StepError::Domain),
            Err(error) => {
                self.writer.fail(denied());
                Err(StepError::Source(error))
            }
        };
        let checked = self.check_verification_clock_scope(scope);
        match outcome {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                observed?;
                checked.map_err(StepError::Domain)?;
                Ok(floor)
            }
        }
    }
    /// Clock-only checkpoint while the caller holds Domain THEN Store.
    /// No provider/HTTP callback or lock may cross the external IO boundary.
    /// Mutex Busy before entry belongs to future SharedOwner and retains this
    /// same turn. Once called, Store errors terminate it; never replay response.
    /// Success leaves this writer uncommitted and cannot authorize finish/Ready.
    pub(super) fn checkpoint_verification_clock(
        &mut self,
        scope: &VerificationScope<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        projected_time: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        self.begin_phase().map_err(StepError::Domain)?;
        self.check_verification_clock_scope(scope)
            .map_err(StepError::Domain)?;
        let revision = self
            .state
            .revision
            .checked_add(1)
            .ok_or_else(|| StepError::Domain(self.writer.fail(Error::Exhausted)))?;
        self.state.revision = revision;
        self.state.ready = None;
        // Fixed concrete method: no authority-preserving arbitrary callback.
        let outcome = store.observe_authorization_clock(projected_time);
        let outcome = self.record_verification_clock_outcome(outcome);
        // Exactly one post-view read for BOTH concrete method outcomes.
        let post = StoreView::read(store);
        self.finish_verification_clock(scope, outcome, post)
    }

    pub(super) fn commit_verified<T, E>(
        &mut self,
        scope: VerificationScope<'d, 'o>,
        commit: impl FnOnce() -> Result<(T, StoreView), E>,
    ) -> Result<T, StepError<E>> {
        self.begin_phase().map_err(StepError::Domain)?;
        let domain = self.writer.domain;
        if self.writer.intent != Intent::VerifyRemote
            || domain.failed_remote.load(SeqCst)
            || !std::ptr::eq(scope.domain, domain)
            || !std::ptr::eq(scope.operation, self.writer.operation)
            || scope.ticket != self.writer.ticket
            || scope.authority_revision != self.state.authority_revision
            || scope.deny_epoch != domain.deny_epoch.load(SeqCst)
            || domain.generation_denied(scope.generation)
            || !self.sole_latest()
        {
            return Err(StepError::Domain(self.writer.fail(Error::Stale)));
        }
        self.state.ready = None;
        self.advance().map_err(StepError::Domain)?;
        let (value, view) = commit().map_err(|error| {
            self.writer.fail(denied());
            StepError::Source(error)
        })?;
        self.observe(view).map_err(StepError::Domain)?;
        self.writer.check().map_err(StepError::Domain)?;
        if view.generation != scope.generation
            || view.verified != Some(scope.generation)
            || view.locked
            || view.pending_revoke
            || !self.sole_latest()
            || scope.deny_epoch != domain.deny_epoch.load(SeqCst)
            || domain.failed_remote.load(SeqCst)
        {
            return Err(StepError::Domain(self.writer.fail(denied())));
        }
        self.state.ready = Some(Ready {
            generation: scope.generation,
            deny_epoch: scope.deny_epoch,
        });
        self.writer.committed = true;
        Ok(value)
    }
}
impl Drop for WriterGuard<'_, '_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.writer.fail(Error::Poisoned);
        }
    }
}

/// Retained pre-TLS read admission. Dropping this scope has NO authority effect.
/// `issued` rejects an intervening announcement even if it never commits.
#[cfg(any(unix, windows))]
pub(super) struct CloudReadScope<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
    issued: u64,
}
#[cfg(any(unix, windows))]
impl OwnerDomain {
    fn check_cloud_read(&self, state: &State, scope: &CloudReadScope<'_, '_>) -> Result<(), Error> {
        scope.operation.check()?;
        if !std::ptr::eq(scope.domain, self)
            || self.failed_remote.load(SeqCst)
            || self.pending.load(SeqCst) != 0
            || self.issued.load(SeqCst) != scope.issued
            || state.authority_revision != scope.authority_revision
            || state.generation != scope.generation
            || self.deny_epoch.load(SeqCst) != scope.deny_epoch
            || self.generation_denied(scope.generation)
            || !state.ready.is_some_and(|ready| {
                ready.generation == scope.generation && ready.deny_epoch == scope.deny_epoch
            })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn cloud_read_view(
        &self,
        state: &State,
        scope: &CloudReadScope<'_, '_>,
        view: StoreView,
    ) -> Result<(), Error> {
        self.check_cloud_read(state, scope)?;
        if view.generation != scope.generation
            || view.verified != Some(scope.generation)
            || view.locked
            || view.pending_revoke
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(super) fn cloud_uncertain(&self) {
        self.fail_remote();
    }
    /// Fixed synchronous handoff: actual privately owned Store mutex only. No
    /// writer or guard crosses a network/provider stage or escapes this method.
    pub(super) fn try_commit_cloud_get<'d, 'o>(
        &'d self,
        scope: &CloudReadScope<'d, 'o>,
        store: &Mutex<lomi_host_store::HostStore>,
        plan: super::shared_owner::CloudGetPlan<'_>,
    ) -> Result<CloudGetSettlement, StepError<super::shared_owner::CloudGetError>> {
        let state = self.lock(scope.operation).map_err(StepError::Domain)?;
        self.check_cloud_read(&state, scope)
            .map_err(StepError::Domain)?;
        let mut store = match store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Err(StepError::Domain(Error::Busy)),
            Err(TryLockError::Poisoned(_)) => {
                self.fail_remote();
                return Err(StepError::Domain(Error::Poisoned));
            }
        };
        let view = StoreView::read(&store).map_err(|error| {
            self.fail_remote();
            StepError::Source(super::shared_owner::CloudGetError::UncertainStore(error))
        })?;
        self.cloud_read_view(&state, scope, view)
            .map_err(StepError::Domain)?;
        plan.revalidate(&store).map_err(|error| {
            if error.is_uncertain() {
                self.fail_remote();
            }
            StepError::Source(error)
        })?;
        plan.check_current(
            store
                .authorization_state()
                .map_err(|error| {
                    self.fail_remote();
                    StepError::Source(super::shared_owner::CloudGetError::UncertainStore(error))
                })?
                .clock_floor,
        )
        .map_err(StepError::Source)?;
        // This is the only announcement in the GET path. It deliberately does
        // not call generic announce: an original cancellation before effects
        // must release its own ticket without permanently failing remote.
        scope.operation.check().map_err(StepError::Domain)?;
        self.increment(&self.pending, MAX_PENDING)
            .map_err(StepError::Domain)?;
        let ticket = match self.increment(&self.issued, u64::MAX) {
            Ok(ticket) => ticket,
            Err(error) => {
                self.decrement(&self.pending);
                return Err(StepError::Domain(error));
            }
        };
        let mut writer = PendingWriter {
            domain: self,
            operation: scope.operation,
            class: WriterClass::Remote,
            intent: Intent::Mutation,
            ticket,
            active: true,
            committed: false,
            terminal: None,
        };
        let mutation = CloudMutationScope {
            domain: scope.domain,
            operation: scope.operation,
            ticket,
            authority_revision: scope.authority_revision,
            generation: scope.generation,
            deny_epoch: scope.deny_epoch,
        };
        let mut guard = WriterGuard {
            writer: &mut writer,
            state,
        };
        let get_started = plan.request_started();
        let mut effect_started = false;
        let result =
            guard.commit_cloud_reconciliation(mutation, &mut store, plan, &mut effect_started);
        // The successful reconciliation checked the exact single advance while
        // retaining this guard. Carry its settled revision into Claim; the
        // pre-advance read scope is no longer the current authority revision.
        let settled_authority_revision = guard.state.authority_revision;
        drop(guard);
        // No fallible Store work or reacquisition follows the final freshness
        // check. Pre-effect race/cancel rejection releases ONLY this ticket.
        let original_boundary = writer.operation.check();
        if !effect_started {
            // The last successful original check linearizes this nonminting
            // decision. Cancellation arriving afterward is checked by the
            // next worker stage before any request/effect, never by generic
            // writer.finish here. All no-effect outcomes release ONLY this
            // ticket; an already-latched uncertainty is never cleared.
            writer.release();
            return match result {
                Err(error) => Err(error),
                Ok(decision) => {
                    original_boundary.map_err(StepError::Domain)?;
                    let claim =
                        if matches!(&decision, super::shared_owner::CloudGetDecision::Claim(_)) {
                            Some(ClaimContinuation {
                                domain_identity: self.owner_identity.clone(),
                                operation_identity: scope.operation.retained_identity(),
                                authority_revision: settled_authority_revision,
                                generation: scope.generation,
                                deny_epoch: scope.deny_epoch,
                                settled_get_ticket: writer.ticket,
                                get_started,
                            })
                        } else {
                            None
                        };
                    Ok(CloudGetSettlement { decision, claim })
                }
            };
        }
        let finished = writer.finish().map_err(StepError::Domain);
        match result {
            Err(error) => Err(error),
            Ok(decision) => {
                finished?;
                Ok(CloudGetSettlement {
                    decision,
                    claim: None,
                })
            }
        }
    }
}
#[cfg(any(unix, windows))]
impl<'d, 'o> OwnerGuard<'d, 'o> {
    pub(super) fn prepare_cloud_read(
        &self,
        store: &lomi_host_store::HostStore,
    ) -> Result<CloudReadScope<'d, 'o>, StepError<lomi_host_store::StoreError>> {
        let scope = CloudReadScope {
            domain: self.domain,
            operation: self.operation,
            authority_revision: self.state.authority_revision,
            generation: self.state.generation,
            deny_epoch: self.domain.deny_epoch.load(SeqCst),
            issued: self.domain.issued.load(SeqCst),
        };
        let view = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.domain
            .cloud_read_view(&self.state, &scope, view)
            .map_err(StepError::Domain)?;
        Ok(scope)
    }
    /// Fixed nonminting final check, after provider preparation, under the
    /// original Domain then Store locks. No callback, writer or clock write.
    pub(super) fn check_cloud_read_send(
        &self,
        scope: &CloudReadScope<'d, 'o>,
        store: &lomi_host_store::HostStore,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        if !std::ptr::eq(self.operation, scope.operation) {
            return Err(StepError::Domain(Error::Stale));
        }
        self.domain
            .check_cloud_read(&self.state, scope)
            .map_err(StepError::Domain)?;
        let view = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.domain.fail_remote();
                StepError::Source(error)
            })?
            .clock_floor;
        self.domain
            .cloud_read_view(&self.state, scope, view)
            .map_err(StepError::Domain)?;
        Ok(floor)
    }
    pub(super) fn checkpoint_cloud_read_clock(
        &mut self,
        scope: &CloudReadScope<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        now: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        if !std::ptr::eq(scope.operation, self.operation) {
            return Err(StepError::Domain(Error::Stale));
        }
        self.domain
            .check_cloud_read(&self.state, scope)
            .map_err(StepError::Domain)?;
        let before = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.domain
            .cloud_read_view(&self.state, scope, before)
            .map_err(StepError::Domain)?;
        self.state.revision = self.state.revision.checked_add(1).ok_or_else(|| {
            self.domain.fail_remote();
            StepError::Domain(Error::Exhausted)
        })?;
        let outcome = store.observe_authorization_clock(now);
        if outcome.is_err() {
            self.domain.fail_remote();
        }
        let post = StoreView::read(store); // Exactly once after either actual outcome.
        let checked = match post {
            Err(error) => {
                self.domain.fail_remote();
                Err(StepError::Source(error))
            }
            Ok(view) => {
                // Observe even a sealed/error poststate, after attenuation. No
                // observation can mint Ready or clear the remote failure latch.
                if view.generation < self.state.generation {
                    self.domain.fail_remote();
                }
                self.state.generation = view.generation;
                self.domain.generation.store(view.generation, SeqCst);
                if view.locked
                    || view.pending_revoke
                    || self
                        .state
                        .ready
                        .is_some_and(|ready| ready.generation != view.generation)
                {
                    self.state.ready = None;
                }
                self.domain
                    .cloud_read_view(&self.state, scope, view)
                    .map_err(StepError::Domain)
            }
        };
        match outcome {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                checked?;
                Ok(floor)
            }
        }
    }
}
// BEGIN INACTIVE WRITER-BOUND CLOUD GET AUTHORITY
/// Mutation admission bound to the ORIGINAL actual Ready and admitted writer.
/// Distinct from VerificationScope: cannot verify, mint Ready, or renew values.
#[cfg(any(unix, windows))]
pub(super) struct CloudMutationScope<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    ticket: u64,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
}
#[cfg(any(unix, windows))]
impl<'d, 'o> WriterGuard<'_, 'd, 'o> {
    fn check_cloud_scope(
        &mut self,
        scope: &CloudMutationScope<'d, 'o>,
        advanced: bool,
    ) -> Result<(), Error> {
        self.writer.check()?;
        let domain = self.writer.domain;
        let expected_revision = scope
            .authority_revision
            .checked_add(if advanced { 1 } else { 0 })
            .ok_or_else(|| self.writer.fail(Error::Exhausted))?;
        if self.writer.class != WriterClass::Remote
            || self.writer.intent != Intent::Mutation
            || !std::ptr::eq(scope.domain, domain)
            || !std::ptr::eq(scope.operation, self.writer.operation)
            || scope.ticket != self.writer.ticket
            || expected_revision != self.state.authority_revision
            || scope.generation != self.state.generation
            || scope.deny_epoch != domain.deny_epoch.load(SeqCst)
            || domain.failed_remote.load(SeqCst)
            || domain.generation_denied(scope.generation)
            || !self.sole_latest()
            || !self.state.ready.is_some_and(|ready| {
                ready.generation == scope.generation && ready.deny_epoch == scope.deny_epoch
            })
        {
            return Err(self.writer.fail(Error::Stale));
        }
        Ok(())
    }
    fn check_cloud_view(
        &mut self,
        scope: &CloudMutationScope<'d, 'o>,
        advanced: bool,
        view: StoreView,
    ) -> Result<(), Error> {
        self.check_cloud_scope(scope, advanced)?;
        if view.generation != scope.generation
            || view.verified != Some(scope.generation)
            || view.locked
            || view.pending_revoke
        {
            return Err(self.writer.fail(Error::Stale));
        }
        Ok(())
    }

    /// Owned fixed-action results only; not a callback or evidence constructor.
    /// Preserve the action error over read/observe/cancel/expiry/cleanup errors.
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the original scope, exact action, Store result and post-view explicit"
    )]
    fn observe_cloud_get_action<T>(
        &mut self,
        scope: &CloudMutationScope<'d, 'o>,
        plan: &super::shared_owner::CloudGetPlan<'_>,
        floor: u64,
        kind: super::shared_owner::CloudGetStoreAction,
        store: &lomi_host_store::HostStore,
        outcome: Result<T, lomi_host_store::StoreError>,
        post: Result<StoreView, lomi_host_store::StoreError>,
    ) -> Result<T, StepError<super::shared_owner::CloudGetError>> {
        let primary = outcome.as_ref().err().copied();
        let expected = primary.is_some_and(|error| kind.expected(error));
        let mut secondary = self
            .check_cloud_scope(scope, true)
            .map_err(StepError::Domain);
        if let Err(error) = plan.check_fresh(floor) {
            store.seal_authorization();
            self.writer.fail(denied());
            if secondary.is_ok() {
                secondary = Err(StepError::Source(error));
            }
        }
        if primary.is_some() && !expected {
            self.writer.fail(denied());
        }
        let view = match post {
            Ok(view) => view,
            Err(error) => {
                self.writer.fail(denied());
                return Err(StepError::Source(
                    super::shared_owner::CloudGetError::UncertainStore(primary.unwrap_or(error)),
                ));
            }
        };
        // Any secondary invalidity attenuates BEFORE observing the readable view.
        let checked = self
            .check_cloud_view(scope, true, view)
            .map_err(StepError::Domain);
        if secondary.is_ok() {
            secondary = checked;
        }
        let observed = self.observe(view).map_err(StepError::Domain);
        if secondary.is_ok() {
            secondary = observed;
        }
        match outcome {
            Err(error) => {
                if expected && secondary.is_ok() {
                    self.writer.committed = true;
                }
                Err(StepError::Source(if expected {
                    super::shared_owner::CloudGetError::Store(error)
                } else {
                    super::shared_owner::CloudGetError::UncertainStore(error)
                }))
            }
            Ok(value) => {
                secondary?;
                Ok(value)
            }
        }
    }
    fn check_cloud_pre_effect(&self, scope: &CloudMutationScope<'d, 'o>) -> Result<(), Error> {
        self.check_cloud_pre_effect_revision(scope, scope.authority_revision)
    }
    fn check_cloud_pre_effect_advanced(
        &self,
        scope: &CloudMutationScope<'d, 'o>,
    ) -> Result<(), Error> {
        self.check_cloud_pre_effect_revision(
            scope,
            scope
                .authority_revision
                .checked_add(1)
                .ok_or(Error::Exhausted)?,
        )
    }
    fn check_cloud_pre_effect_revision(
        &self,
        scope: &CloudMutationScope<'d, 'o>,
        revision: u64,
    ) -> Result<(), Error> {
        self.writer.operation.check()?;
        let domain = self.writer.domain;
        if !std::ptr::eq(scope.domain, domain)
            || !std::ptr::eq(scope.operation, self.writer.operation)
            || scope.ticket != self.writer.ticket
            || !self.sole_latest()
            || self.state.authority_revision != revision
            || self.state.generation != scope.generation
            || domain.failed_remote.load(SeqCst)
            || domain.deny_epoch.load(SeqCst) != scope.deny_epoch
            || domain.generation_denied(scope.generation)
            || !self.state.ready.is_some_and(|ready| {
                ready.generation == scope.generation && ready.deny_epoch == scope.deny_epoch
            })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Root-authorized fixed cloud-only committer. Consumes the ORIGINAL scope,
    /// revalidates the original pre-TLS tuple atomically under Domain -> Store,
    /// and advances normal authority ONCE. Only named Store calls can run here.
    fn commit_cloud_reconciliation(
        &mut self,
        scope: CloudMutationScope<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        plan: super::shared_owner::CloudGetPlan<'_>,
        effect_started: &mut bool,
    ) -> Result<super::shared_owner::CloudGetDecision, StepError<super::shared_owner::CloudGetError>>
    {
        // Read admission, tuple, clock and freshness were checked before the
        // local ticket was created. Recheck cancellation/announcement races
        // without generic fail() until the first named authoritative effect.
        self.check_cloud_pre_effect(&scope)
            .map_err(StepError::Domain)?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.writer.domain.fail_remote();
                StepError::Source(super::shared_owner::CloudGetError::UncertainStore(error))
            })?
            .clock_floor;
        // No field of scope is changed: advanced=true admits exactly THIS one
        // known normal advance while both locks remain continuously held.
        self.advance().map_err(StepError::Domain)?;
        let snapshot = plan.snapshot();
        let own = snapshot.runtime.as_ref().filter(|runtime| {
            runtime.runtime_id == plan.scope().owner_runtime_id && snapshot.lease_ms.0 > 0
        });
        let mut current = plan.previous().cloned();
        let mut blocked = plan.provider_invalid();
        if blocked {
            eprintln!("lomi-host: cloud runtime blocked: provider rejected runtime observation");
        }
        if !blocked {
            if let Some(old) = plan.previous() {
                if old.scope != *plan.scope() || own != Some(&old.server_runtime) {
                    self.check_cloud_pre_effect_advanced(&scope)
                        .map_err(StepError::Domain)?;
                    *effect_started = true;
                    let outcome = store.invalidate_cloud_runtime(plan.scope(), old, plan.pending());
                    if outcome.as_ref().err().is_some_and(|error| {
                        !super::shared_owner::CloudGetStoreAction::Invalidate.expected(*error)
                    }) {
                        self.writer.fail(denied());
                    }
                    let post = StoreView::read(store);
                    self.observe_cloud_get_action(
                        &scope,
                        &plan,
                        floor,
                        super::shared_owner::CloudGetStoreAction::Invalidate,
                        store,
                        outcome,
                        post,
                    )?;
                    current = None;
                } else if let Some(intent) = plan.pending() {
                    if snapshot.publication_seq == intent.params.publication_seq {
                        self.check_cloud_pre_effect_advanced(&scope)
                            .map_err(StepError::Domain)?;
                        *effect_started = true;
                        let outcome =
                            store.acknowledge_host_publication_from_runtime(intent, snapshot);
                        if outcome.as_ref().err().is_some_and(|error| {
                            !super::shared_owner::CloudGetStoreAction::RecoveredAck.expected(*error)
                        }) {
                            self.writer.fail(denied());
                        }
                        let post = StoreView::read(store);
                        current = Some(self.observe_cloud_get_action(
                            &scope,
                            &plan,
                            floor,
                            super::shared_owner::CloudGetStoreAction::RecoveredAck,
                            store,
                            outcome,
                            post,
                        )?);
                    } else if snapshot.publication_seq != intent.params.expected_publication_seq {
                        eprintln!(
                            "lomi-host: cloud runtime blocked: server publication_seq {} matches neither the pending intent nor its expected value",
                            snapshot.publication_seq.0
                        );
                        blocked = true;
                    }
                } else if snapshot.publication_seq != old.acknowledged_publication_seq {
                    eprintln!(
                        "lomi-host: cloud runtime blocked: server publication_seq {} differs from acknowledged {}",
                        snapshot.publication_seq.0, old.acknowledged_publication_seq.0
                    );
                    blocked = true;
                }
            }
            if !blocked
                && let Some(binding) = own
                && current.is_none()
            {
                if snapshot.publication_seq.0 != 0 {
                    eprintln!(
                        "lomi-host: cloud runtime blocked: unbound runtime has server publication_seq {}",
                        snapshot.publication_seq.0
                    );
                    blocked = true;
                } else {
                    self.check_cloud_pre_effect_advanced(&scope)
                        .map_err(StepError::Domain)?;
                    *effect_started = true;
                    let outcome = store.compare_and_set_cloud_runtime(
                        plan.scope(),
                        None,
                        binding.clone(),
                        snapshot.publication_seq,
                    );
                    if outcome.as_ref().err().is_some_and(|error| {
                        !super::shared_owner::CloudGetStoreAction::Install.expected(*error)
                    }) {
                        self.writer.fail(denied());
                    }
                    let post = StoreView::read(store);
                    current = Some(self.observe_cloud_get_action(
                        &scope,
                        &plan,
                        floor,
                        super::shared_owner::CloudGetStoreAction::Install,
                        store,
                        outcome,
                        post,
                    )?);
                }
            }
        }
        // After ALL blocking Store work, before writer release. No provider IO
        // or Store reacquisition follows this fresh check in the success path.
        if *effect_started {
            self.check_cloud_scope(&scope, true)
                .map_err(StepError::Domain)?;
        } else {
            self.check_cloud_pre_effect_advanced(&scope)
                .map_err(StepError::Domain)?;
        }
        plan.check_fresh(floor).map_err(|error| {
            if *effect_started {
                store.seal_authorization();
                self.writer.fail(denied());
            }
            StepError::Source(error)
        })?;
        self.writer.committed = true;
        Ok(if blocked {
            super::shared_owner::CloudGetDecision::Blocked
        } else if own.is_some() {
            super::shared_owner::CloudGetDecision::Online {
                binding: current,
                lease_until: plan
                    .request_started()
                    .checked_add(std::time::Duration::from_millis(snapshot.lease_ms.0)),
            }
        } else {
            super::shared_owner::CloudGetDecision::Claim(snapshot.runtime_generation)
        })
    }
}
// END INACTIVE WRITER-BOUND CLOUD GET AUTHORITY

// Mechanical owned-result seams only, not actual SQLite fault induction.

// BEGIN INACTIVE FIXED NORMAL PUBLICATION DOMAIN
#[cfg(any(unix, windows))]
pub(super) struct PublicationContinuation<'d, 'o> {
    original: CloudReadScope<'d, 'o>,
    prepared: Option<(u64, lomi_host_store::HostPublicationIntent)>,
    acknowledged: bool,
}
/// Move-only attenuation of the original configured heartbeat read scope.
/// No public constructor and no Ready/epoch recapture on resumption.
#[cfg(any(unix, windows))]
pub(super) struct OwnedHeartbeatPublication {
    domain_identity: std::sync::Arc<()>,
    operation_identity: OperationIdentity,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
    issued: u64,
}
#[cfg(any(unix, windows))]
impl<'d, 'o> OwnerGuard<'d, 'o> {
    pub(super) fn retain_heartbeat_publication(
        &self,
        scope: CloudReadScope<'d, 'o>,
        store: &lomi_host_store::HostStore,
    ) -> Result<(OwnedHeartbeatPublication, u64), StepError<lomi_host_store::StoreError>> {
        let floor = self.check_cloud_read_send(&scope, store)?;
        Ok((
            OwnedHeartbeatPublication {
                domain_identity: self.domain.owner_identity.clone(),
                operation_identity: scope.operation.retained_identity(),
                authority_revision: scope.authority_revision,
                generation: scope.generation,
                deny_epoch: scope.deny_epoch,
                issued: scope.issued,
            },
            floor,
        ))
    }
}
#[cfg(any(unix, windows))]
impl OwnedHeartbeatPublication {
    /// Reborrow the original read scope only, for a heartbeat resumed after its
    /// POST ran on a helper thread. Same identity checks as `reborrow`.
    pub(super) fn reborrow_read_scope<'d, 'o>(
        &self,
        domain: &'d OwnerDomain,
        operation: &'o Operation<'o>,
    ) -> Result<CloudReadScope<'d, 'o>, Error> {
        operation.check()?;
        if !std::sync::Arc::ptr_eq(&self.domain_identity, &domain.owner_identity)
            || !operation.is_same_admission(&self.operation_identity)
        {
            return Err(Error::Stale);
        }
        Ok(CloudReadScope {
            domain,
            operation,
            authority_revision: self.authority_revision,
            generation: self.generation,
            deny_epoch: self.deny_epoch,
            issued: self.issued,
        })
    }
    /// Reborrow original values only. The caller validates the resulting cap
    /// under Domain then Store after provider work and before any effect.
    pub(super) fn reborrow<'d, 'o>(
        &self,
        domain: &'d OwnerDomain,
        operation: &'o Operation<'o>,
    ) -> Result<PublicationContinuation<'d, 'o>, Error> {
        Ok(PublicationContinuation {
            original: self.reborrow_read_scope(domain, operation)?,
            prepared: None,
            acknowledged: false,
        })
    }
}
#[cfg(any(unix, windows))]
#[derive(Clone, Copy)]
enum PublicationAction {
    Prepare,
    Ack,
}
#[cfg(any(unix, windows))]
impl PublicationAction {
    fn expected(self, error: lomi_host_store::StoreError) -> bool {
        match self {
            Self::Prepare => matches!(
                error,
                lomi_host_store::StoreError::Fenced
                    | lomi_host_store::StoreError::RevisionConflict
                    | lomi_host_store::StoreError::ResourceExhausted
            ),
            Self::Ack => matches!(
                error,
                lomi_host_store::StoreError::Fenced | lomi_host_store::StoreError::RevisionConflict
            ),
        }
    }
}
#[cfg(any(unix, windows))]
impl<'d, 'o> OwnerGuard<'d, 'o> {
    /// Nonminting final read checkpoint after provider validation. Caller holds
    /// Domain then actual Store; no callback, new ticket, clock write or scope.
    /// Recheck the ORIGINAL continuation after both blocking Store reads.
    pub(super) fn check_publication_send(
        &self,
        continuation: &PublicationContinuation<'d, 'o>,
        store: &lomi_host_store::HostStore,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        if !std::ptr::eq(self.operation, continuation.original.operation) {
            return Err(StepError::Domain(Error::Stale));
        }
        self.domain
            .check_publication(&self.state, continuation, None, false)
            .map_err(StepError::Domain)?;
        let view = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.domain.fail_remote();
                StepError::Source(error)
            })?
            .clock_floor;
        self.domain
            .publication_view(&self.state, continuation, None, false, view)
            .map_err(StepError::Domain)?;
        Ok(floor)
    }
    pub(super) fn checkpoint_publication_clock(
        &mut self,
        continuation: &PublicationContinuation<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        now: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        if !std::ptr::eq(self.operation, continuation.original.operation) {
            return Err(StepError::Domain(Error::Stale));
        }
        self.domain
            .check_publication(&self.state, continuation, None, false)
            .map_err(StepError::Domain)?;
        let before = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.domain
            .publication_view(&self.state, continuation, None, false, before)
            .map_err(StepError::Domain)?;
        self.state.revision = self.state.revision.checked_add(1).ok_or_else(|| {
            self.domain.fail_remote();
            StepError::Domain(Error::Exhausted)
        })?;
        let outcome = store.observe_authorization_clock(now);
        if outcome.is_err() {
            self.domain.fail_remote();
        }
        let post = StoreView::read(store);
        let checked = match post {
            Err(error) => {
                self.domain.fail_remote();
                Err(StepError::Source(error))
            }
            Ok(view) => {
                if view.generation < self.state.generation {
                    self.domain.fail_remote();
                }
                self.state.generation = view.generation;
                self.domain.generation.store(view.generation, SeqCst);
                if view.locked
                    || view.pending_revoke
                    || self
                        .state
                        .ready
                        .is_some_and(|ready| ready.generation != view.generation)
                {
                    self.state.ready = None;
                }
                self.domain
                    .publication_view(&self.state, continuation, None, false, view)
                    .map_err(StepError::Domain)
            }
        };
        match outcome {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                checked?;
                Ok(floor)
            }
        }
    }
}
#[cfg(any(unix, windows))]
impl<'d, 'o> PublicationContinuation<'d, 'o> {
    pub(super) fn intent(&self) -> Option<&lomi_host_store::HostPublicationIntent> {
        self.prepared.as_ref().map(|(_, intent)| intent)
    }
}
#[cfg(any(unix, windows))]
impl OwnerDomain {
    fn check_publication(
        &self,
        state: &State,
        cap: &PublicationContinuation<'_, '_>,
        ticket: Option<u64>,
        advanced: bool,
    ) -> Result<(), Error> {
        let original = &cap.original;
        original.operation.check()?;
        let known = if cap.prepared.is_some() { 1u64 } else { 0 };
        let revision = original
            .authority_revision
            .checked_add(known)
            .and_then(|n| n.checked_add(if advanced { 1 } else { 0 }))
            .ok_or(Error::Exhausted)?;
        let prior_ticket = cap
            .prepared
            .as_ref()
            .map_or(original.issued, |(ticket, _)| *ticket);
        let issued = match ticket {
            Some(ticket) if prior_ticket.checked_add(1) == Some(ticket) => ticket,
            Some(_) => return Err(Error::Stale),
            None => prior_ticket,
        };
        if !std::ptr::eq(original.domain, self)
            || cap.acknowledged
            || self.failed_remote.load(SeqCst)
            || self.pending.load(SeqCst) != if ticket.is_some() { 1 } else { 0 }
            || self.issued.load(SeqCst) != issued
            || state.authority_revision != revision
            || state.generation != original.generation
            || self.deny_epoch.load(SeqCst) != original.deny_epoch
            || self.generation_denied(original.generation)
            || !state.ready.is_some_and(|ready| {
                ready.generation == original.generation && ready.deny_epoch == original.deny_epoch
            })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn publication_view(
        &self,
        state: &State,
        cap: &PublicationContinuation<'_, '_>,
        ticket: Option<u64>,
        advanced: bool,
        view: StoreView,
    ) -> Result<(), Error> {
        self.check_publication(state, cap, ticket, advanced)?;
        if view.generation != cap.original.generation
            || view.verified != Some(cap.original.generation)
            || view.locked
            || view.pending_revoke
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Fixed PREPARE only; no callback or guard escapes. Mutex Busy is before
    /// the named method and retains the original continuation unchanged.
    pub(super) fn try_prepare_publication<'d, 'o>(
        &'d self,
        cap: &mut PublicationContinuation<'d, 'o>,
        store: &Mutex<lomi_host_store::HostStore>,
        plan: super::shared_owner::PublicationPlan<'_, '_, '_>,
    ) -> Result<
        lomi_host_store::HostPublicationIntent,
        StepError<super::shared_owner::PublicationError>,
    > {
        if cap.prepared.is_some() {
            return Err(StepError::Domain(Error::Stale));
        }
        let state = self
            .lock(cap.original.operation)
            .map_err(StepError::Domain)?;
        self.check_publication(&state, cap, None, false)
            .map_err(StepError::Domain)?;
        let mut store = match store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Err(StepError::Domain(Error::Busy)),
            Err(TryLockError::Poisoned(_)) => {
                self.fail_remote();
                return Err(StepError::Domain(Error::Poisoned));
            }
        };
        let view = StoreView::read(&store).map_err(|error| {
            self.fail_remote();
            StepError::Source(super::shared_owner::PublicationError::UncertainStore(error))
        })?;
        self.publication_view(&state, cap, None, false, view)
            .map_err(StepError::Domain)?;
        plan.check_operation(cap.original.operation)
            .map_err(StepError::Source)?;
        plan.revalidate(&store, None).map_err(|error| {
            if error.uncertain() {
                self.fail_remote();
            }
            StepError::Source(error)
        })?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.fail_remote();
                StepError::Source(super::shared_owner::PublicationError::UncertainStore(error))
            })?
            .clock_floor;
        plan.check_current(floor).map_err(StepError::Source)?;
        cap.original.operation.check().map_err(StepError::Domain)?;
        self.increment(&self.pending, MAX_PENDING)
            .map_err(StepError::Domain)?;
        let ticket = match self.increment(&self.issued, u64::MAX) {
            Ok(ticket) => ticket,
            Err(error) => {
                self.decrement(&self.pending);
                return Err(StepError::Domain(error));
            }
        };
        let mut writer = PendingWriter {
            domain: self,
            operation: cap.original.operation,
            class: WriterClass::Remote,
            intent: Intent::Mutation,
            ticket,
            active: true,
            committed: false,
            terminal: None,
        };
        let mut guard = WriterGuard {
            writer: &mut writer,
            state,
        };
        if let Err(error) = self.check_publication(&guard.state, cap, Some(ticket), false) {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }
        if let Err(error) = guard.advance() {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }
        if let Err(error) = self.check_publication(&guard.state, cap, Some(ticket), true) {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }

        let outcome = store.prepare_host_publication(plan.binding());
        let known_no_effect = outcome
            .as_ref()
            .err()
            .is_some_and(|error| PublicationAction::Prepare.expected(*error));
        if outcome.is_err() && !known_no_effect {
            store.seal_authorization();
            guard.writer.fail(denied());
        }
        let post = StoreView::read(&store); // Exactly once after either action outcome.

        let result = guard.settle_publication(
            cap,
            &plan,
            ticket,
            floor,
            PublicationAction::Prepare,
            &store,
            outcome,
            post,
        );
        let result = guard.finish_publication_local(result, known_no_effect);
        match result {
            Err(error) => Err(error),
            Ok(intent) => {
                cap.prepared = Some((ticket, intent.clone()));
                Ok(intent)
            }
        }
    }
    /// Fixed ACK only, to the exact retained configured PUT request/response.
    pub(super) fn try_ack_publication<'d, 'o>(
        &'d self,
        cap: &mut PublicationContinuation<'d, 'o>,
        store: &Mutex<lomi_host_store::HostStore>,
        plan: super::shared_owner::PublicationPlan<'_, '_, '_>,
        response: &super::shared_owner::ConfiguredPublicationResponse,
    ) -> Result<lomi_host_store::CloudRuntimeState, StepError<super::shared_owner::PublicationError>>
    {
        let intent = cap.intent().ok_or(StepError::Domain(Error::Stale))?.clone();
        let state = self
            .lock(cap.original.operation)
            .map_err(StepError::Domain)?;
        self.check_publication(&state, cap, None, false)
            .map_err(StepError::Domain)?;
        let mut store = match store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Err(StepError::Domain(Error::Busy)),
            Err(TryLockError::Poisoned(_)) => {
                self.fail_remote();
                return Err(StepError::Domain(Error::Poisoned));
            }
        };
        let view = StoreView::read(&store).map_err(|error| {
            self.fail_remote();
            StepError::Source(super::shared_owner::PublicationError::UncertainStore(error))
        })?;
        self.publication_view(&state, cap, None, false, view)
            .map_err(StepError::Domain)?;
        plan.check_operation(cap.original.operation)
            .map_err(StepError::Source)?;
        plan.revalidate(&store, Some(&intent)).map_err(|error| {
            if error.uncertain() {
                self.fail_remote();
            }
            StepError::Source(error)
        })?;
        response.validate(&intent).map_err(StepError::Source)?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.fail_remote();
                StepError::Source(super::shared_owner::PublicationError::UncertainStore(error))
            })?
            .clock_floor;
        plan.check_current(floor).map_err(StepError::Source)?;
        cap.original.operation.check().map_err(StepError::Domain)?;
        self.increment(&self.pending, MAX_PENDING)
            .map_err(StepError::Domain)?;
        let ticket = match self.increment(&self.issued, u64::MAX) {
            Ok(ticket) => ticket,
            Err(error) => {
                self.decrement(&self.pending);
                return Err(StepError::Domain(error));
            }
        };
        let mut writer = PendingWriter {
            domain: self,
            operation: cap.original.operation,
            class: WriterClass::Remote,
            intent: Intent::Mutation,
            ticket,
            active: true,
            committed: false,
            terminal: None,
        };
        let mut guard = WriterGuard {
            writer: &mut writer,
            state,
        };
        if let Err(error) = self.check_publication(&guard.state, cap, Some(ticket), false) {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }
        if let Err(error) = guard.advance() {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }
        if let Err(error) = self.check_publication(&guard.state, cap, Some(ticket), true) {
            guard.writer.release();
            return Err(StepError::Domain(error));
        }

        let outcome = store.acknowledge_host_publication(&intent, response.result());
        let known_no_effect = outcome
            .as_ref()
            .err()
            .is_some_and(|error| PublicationAction::Ack.expected(*error));
        if outcome.is_err() && !known_no_effect {
            store.seal_authorization();
            guard.writer.fail(denied());
        }
        let post = StoreView::read(&store); // Exactly once after either action outcome.

        let result = guard.settle_publication(
            cap,
            &plan,
            ticket,
            floor,
            PublicationAction::Ack,
            &store,
            outcome,
            post,
        );
        let result = guard.finish_publication_local(result, known_no_effect);
        match result {
            Err(error) => Err(error),
            Ok(binding) => {
                cap.acknowledged = true;
                Ok(binding)
            }
        }
    }
}
#[cfg(any(unix, windows))]
impl<'d, 'o> WriterGuard<'_, 'd, 'o> {
    /// Release the local ticket while BOTH actual guards remain held. Known
    /// no-effect rejects never invoke generic check/fail; successful/uncertain
    /// effects preserve the inherited conservative check/committed requirement.
    /// The original named-method error remains primary over finalization.
    fn finish_publication_local<T>(
        &mut self,
        result: Result<T, StepError<super::shared_owner::PublicationError>>,
        known_no_effect: bool,
    ) -> Result<T, StepError<super::shared_owner::PublicationError>> {
        if known_no_effect {
            self.writer.release();
            return result;
        }
        let checked = self.writer.check().and_then(|()| {
            if self.writer.committed {
                Ok(())
            } else {
                Err(self.writer.fail(Error::Unfinished))
            }
        });
        self.writer.release();
        match result {
            Err(error) => Err(error),
            Ok(value) => {
                checked.map_err(StepError::Domain)?;
                Ok(value)
            }
        }
    }
    /// Owned named-action results only. This is not a generic callback/proof API.
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the original continuation, action outcome and exact post-view explicit"
    )]
    fn settle_publication<T>(
        &mut self,
        cap: &PublicationContinuation<'d, 'o>,
        plan: &super::shared_owner::PublicationPlan<'_, '_, '_>,
        ticket: u64,
        floor: u64,
        action: PublicationAction,
        store: &lomi_host_store::HostStore,
        outcome: Result<T, lomi_host_store::StoreError>,
        post: Result<StoreView, lomi_host_store::StoreError>,
    ) -> Result<T, StepError<super::shared_owner::PublicationError>> {
        let primary = outcome.as_ref().err().copied();
        let expected = primary.is_some_and(|error| action.expected(error));
        let mut secondary = self
            .writer
            .domain
            .check_publication(&self.state, cap, Some(ticket), true)
            .map_err(StepError::Domain);
        if let Err(error) = plan.check_fresh(floor) {
            if !expected {
                store.seal_authorization();
                self.writer.fail(denied());
                self.state.ready = None;
            }
            if secondary.is_ok() {
                secondary = Err(StepError::Source(error));
            }
        }
        let view = match post {
            Ok(view) => view,
            Err(error) => {
                self.writer.fail(denied());
                return Err(StepError::Source(
                    super::shared_owner::PublicationError::UncertainStore(primary.unwrap_or(error)),
                ));
            }
        };
        let checked = self
            .writer
            .domain
            .publication_view(&self.state, cap, Some(ticket), true, view)
            .map_err(StepError::Domain);
        if secondary.is_ok() {
            secondary = checked;
        }
        if secondary.is_err() {
            if !expected {
                #[cfg(debug_assertions)]
                eprintln!("lomi-host: publication settle failed: {secondary:?}");
                self.writer.fail(denied());
            } else if view.locked
                || view.pending_revoke
                || view.generation != cap.original.generation
            {
                self.state.ready = None;
            }
        }
        let observed = self.observe(view).map_err(StepError::Domain);
        if secondary.is_ok() {
            secondary = observed;
        }
        match outcome {
            Err(error) => Err(StepError::Source(if expected {
                super::shared_owner::PublicationError::Store(error)
            } else {
                super::shared_owner::PublicationError::UncertainStore(error)
            })),
            Ok(value) => {
                secondary?;
                self.writer.committed = true;
                Ok(value)
            }
        }
    }
}
// END INACTIVE FIXED NORMAL PUBLICATION DOMAIN

#[must_use]
pub(super) struct Snapshot<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    frame: u64,
    revision: u64,
    policy: Policy,
    view: Option<StoreView>,
}
pub(super) struct OwnerGuard<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    state: MutexGuard<'d, State>,
    frame: u64,
}

impl<'d, 'o> OwnerGuard<'d, 'o> {
    /// Validate an owned read under this same frame without inventing a Core.
    /// The caller must release Store/Domain before performing any external I/O.
    pub(super) fn validate(&self, snapshot: Snapshot<'d, 'o>) -> Result<(), Error> {
        self.validate_current(&snapshot)
    }
    /// Nonconsuming check of this exact retained frame/operation. Does not acquire
    /// Domain or Store; safe inside a checked Core callback while this guard lives.
    pub(super) fn validate_current(&self, snapshot: &Snapshot<'_, '_>) -> Result<(), Error> {
        self.check(snapshot)
    }
    pub(super) fn capture_local<E>(
        &self,
        read: impl FnOnce() -> Result<(), E>,
    ) -> Result<Snapshot<'d, 'o>, StepError<E>> {
        self.operation.check().map_err(StepError::Domain)?;
        read().map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.operation.check().map_err(StepError::Domain)?;
        Ok(Snapshot {
            domain: self.domain,
            operation: self.operation,
            frame: self.frame,
            revision: self.state.revision,
            policy: Policy::Local,
            view: None,
        })
    }
    pub(super) fn capture_remote<E>(
        &self,
        read: impl FnOnce() -> Result<StoreView, E>,
    ) -> Result<Snapshot<'d, 'o>, StepError<E>> {
        self.operation.check().map_err(StepError::Domain)?;
        if self.domain.failed_remote.load(SeqCst) {
            return Err(StepError::Domain(denied()));
        }
        let view = read().map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.operation.check().map_err(StepError::Domain)?;
        Ok(Snapshot {
            domain: self.domain,
            operation: self.operation,
            frame: self.frame,
            revision: self.state.revision,
            policy: Policy::Remote,
            view: Some(view),
        })
    }
    fn check(&self, snapshot: &Snapshot<'_, '_>) -> Result<(), Error> {
        self.operation.check()?;
        if !std::ptr::eq(snapshot.domain, self.domain)
            || !std::ptr::eq(snapshot.operation, self.operation)
            || snapshot.frame != self.frame
            || snapshot.revision != self.state.revision
        {
            return Err(Error::Stale);
        }
        if snapshot.policy == Policy::Local {
            // A Shared writer announced during the read: the result may predate
            // it. Transient like any held writer, so Busy (retry), not Denied.
            if self.domain.shared_pending.load(SeqCst) != 0 {
                return Err(Error::Busy);
            }
            return Ok(());
        }
        let view = snapshot.view.ok_or_else(denied)?;
        let ready = self.state.ready.ok_or_else(denied)?;
        let reason = if self.domain.failed_remote.load(SeqCst) {
            Some("failed_remote")
        } else if self.domain.pending.load(SeqCst) != 0 {
            Some("pending writer")
        } else if ready.deny_epoch != self.domain.deny_epoch.load(SeqCst) {
            Some("deny_epoch")
        } else if view.generation != self.state.generation || ready.generation != view.generation {
            Some("generation")
        } else if view.verified != Some(view.generation) {
            Some("not verified")
        } else if view.locked || view.pending_revoke {
            Some("locked or pending revoke")
        } else {
            None
        };
        if let Some(reason) = reason {
            #[cfg(debug_assertions)]
            eprintln!("lomi-host: owner check denied: {reason}");
            let _ = reason;
            return Err(denied());
        }
        Ok(())
    }
}
impl Drop for OwnerGuard<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.domain.fail_remote();
        }
    }
}

#[cfg(any(unix, windows))]
pub(super) struct CloudGetSettlement {
    pub(super) decision: super::shared_owner::CloudGetDecision,
    pub(super) claim: Option<ClaimContinuation>,
}
// Dedicated Cloud Claim authority; never a normal-publication continuation.
// Owned private identities prevent operation/domain pointer ABA without copying
// cancellation state or admitting a replacement deadline.
#[cfg(any(unix, windows))]
pub(super) struct ClaimContinuation {
    domain_identity: std::sync::Arc<()>,
    operation_identity: OperationIdentity,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
    settled_get_ticket: u64,
    get_started: Instant,
}
#[cfg(any(unix, windows))]
impl ClaimContinuation {
    pub(super) fn get_started(&self) -> Instant {
        self.get_started
    }
}
#[cfg(any(unix, windows))]
impl OwnerDomain {
    fn check_claim(
        &self,
        state: &State,
        cap: &ClaimContinuation,
        operation: &Operation<'_>,
    ) -> Result<(), Error> {
        operation.check()?;
        if !std::sync::Arc::ptr_eq(&self.owner_identity, &cap.domain_identity)
            || !operation.is_same_admission(&cap.operation_identity)
            || self.failed_remote.load(SeqCst)
            || self.pending.load(SeqCst) != 0
            || self.issued.load(SeqCst) != cap.settled_get_ticket
            || state.authority_revision != cap.authority_revision
            || state.generation != cap.generation
            || self.deny_epoch.load(SeqCst) != cap.deny_epoch
            || self.generation_denied(cap.generation)
            || !state.ready.is_some_and(|ready| {
                ready.generation == cap.generation && ready.deny_epoch == cap.deny_epoch
            })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
#[cfg(any(unix, windows))]
impl OwnerGuard<'_, '_> {
    pub(super) fn check_claim_send(
        &self,
        cap: &ClaimContinuation,
        store: &lomi_host_store::HostStore,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        self.domain
            .check_claim(&self.state, cap, self.operation)
            .map_err(StepError::Domain)?;
        let view = StoreView::read(store).map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        let floor = store
            .authorization_state()
            .map_err(|error| {
                self.domain.fail_remote();
                StepError::Source(error)
            })?
            .clock_floor;
        self.domain
            .check_claim(&self.state, cap, self.operation)
            .map_err(StepError::Domain)?;
        if view.generation != cap.generation
            || view.verified != Some(cap.generation)
            || view.locked
            || view.pending_revoke
        {
            return Err(StepError::Domain(Error::Stale));
        }
        Ok(floor)
    }
    pub(super) fn checkpoint_claim_clock(
        &mut self,
        cap: &ClaimContinuation,
        store: &mut lomi_host_store::HostStore,
        now: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        self.check_claim_send(cap, store)?;
        self.state.revision = self.state.revision.checked_add(1).ok_or_else(|| {
            self.domain.fail_remote();
            StepError::Domain(Error::Exhausted)
        })?;
        let result = store.observe_authorization_clock(now);
        if result.is_err() {
            self.domain.fail_remote();
        }
        let post = self.check_claim_send(cap, store);
        match result {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                post?;
                Ok(floor)
            }
        }
    }
}

/// Locked/pending-revoke recovery only. This scope cannot verify, restore Ready,
/// install a runtime, acknowledge publication or authorize a Claim/PUT.
#[cfg(any(unix, windows))]
pub(super) struct LogoutRecoveryScope<'d, 'o> {
    domain: &'d OwnerDomain,
    operation: &'o Operation<'o>,
    authority_revision: u64,
    generation: u64,
    deny_epoch: u64,
    issued: u64,
}
#[cfg(any(unix, windows))]
impl OwnerDomain {
    fn check_logout_recovery(
        &self,
        state: &State,
        cap: &LogoutRecoveryScope<'_, '_>,
    ) -> Result<(), Error> {
        cap.operation.check()?;
        if !std::ptr::eq(self, cap.domain)
            || self.pending.load(SeqCst) != 0
            || self.issued.load(SeqCst) != cap.issued
            || state.authority_revision != cap.authority_revision
            || state.generation != cap.generation
            || self.deny_epoch.load(SeqCst) != cap.deny_epoch
            || state.ready.is_some()
        {
            return Err(Error::Stale);
        }
        // failed_remote is deliberately not cleared or treated as Ready.
        Ok(())
    }
}
#[cfg(any(unix, windows))]
impl<'d, 'o> OwnerGuard<'d, 'o> {
    pub(super) fn prepare_logout_recovery(
        &self,
        store: &lomi_host_store::HostStore,
    ) -> Result<LogoutRecoveryScope<'d, 'o>, StepError<lomi_host_store::StoreError>> {
        let cap = LogoutRecoveryScope {
            domain: self.domain,
            operation: self.operation,
            authority_revision: self.state.authority_revision,
            generation: self.state.generation,
            deny_epoch: self.domain.deny_epoch.load(SeqCst),
            issued: self.domain.issued.load(SeqCst),
        };
        self.check_logout_recovery_send(&cap, store)?;
        Ok(cap)
    }
    pub(super) fn check_logout_recovery_send(
        &self,
        cap: &LogoutRecoveryScope<'d, 'o>,
        store: &lomi_host_store::HostStore,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        if !std::ptr::eq(self.operation, cap.operation) {
            return Err(StepError::Domain(Error::Stale));
        }
        self.domain
            .check_logout_recovery(&self.state, cap)
            .map_err(StepError::Domain)?;
        let state = store.authorization_state().map_err(|error| {
            self.domain.fail_remote();
            StepError::Source(error)
        })?;
        self.domain
            .check_logout_recovery(&self.state, cap)
            .map_err(StepError::Domain)?;
        if state.generation != cap.generation || !state.locked || !state.pending_cloud_revoke {
            return Err(StepError::Domain(Error::Stale));
        }
        Ok(state.clock_floor)
    }
    pub(super) fn checkpoint_logout_recovery_clock(
        &mut self,
        cap: &LogoutRecoveryScope<'d, 'o>,
        store: &mut lomi_host_store::HostStore,
        now: u64,
    ) -> Result<u64, StepError<lomi_host_store::StoreError>> {
        self.check_logout_recovery_send(cap, store)?;
        self.state.revision = self.state.revision.checked_add(1).ok_or_else(|| {
            self.domain.fail_remote();
            StepError::Domain(Error::Exhausted)
        })?;
        let result = store.observe_authorization_clock(now);
        if result.is_err() {
            self.domain.fail_remote();
        }
        let post = self.check_logout_recovery_send(cap, store);
        match result {
            Err(error) => Err(StepError::Source(error)),
            Ok(floor) => {
                post?;
                Ok(floor)
            }
        }
    }
}

#[cfg(test)]
mod failed_remote_reset_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[test]
    fn reset_waits_for_pending_writers_then_clears_the_fence() {
        let domain = OwnerDomain::new(1);
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        assert!(!domain.try_reset_failed_remote(&operation).unwrap());

        domain.fail_remote();
        let writer = domain
            .announce(&operation, WriterClass::Shared, Intent::Mutation)
            .unwrap();
        let revision = domain.state.lock().unwrap().authority_revision;
        assert_eq!(domain.try_reset_failed_remote(&operation), Err(Error::Busy));
        assert!(domain.remote_failed());
        drop(writer);

        assert!(domain.try_reset_failed_remote(&operation).unwrap());
        assert!(!domain.remote_failed());
        let state = domain.state.lock().unwrap();
        assert!(state.ready.is_none());
        assert!(state.authority_revision > revision);
        assert_eq!(domain.pending.load(SeqCst), 0);
    }
    #[test]
    fn local_read_racing_a_shared_writer_is_busy_not_denied() {
        // Seen live: the auth worker's status read met a terminal writer
        // announced mid-read; Denied sealed the worker for good.
        let domain = OwnerDomain::new(1);
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        let guard = domain.try_read(&operation).unwrap();
        let snapshot = guard.capture_local(|| Ok::<(), ()>(())).unwrap();
        let writer = domain
            .announce(&operation, WriterClass::Shared, Intent::Mutation)
            .unwrap();
        assert_eq!(guard.validate(snapshot), Err(Error::Busy));
        drop(writer);
    }
}
