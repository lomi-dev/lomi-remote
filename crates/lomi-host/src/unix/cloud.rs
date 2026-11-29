//! Runtime/publication steps run on the same credential owner and operation.
use super::super::shared_owner::{
    CloudClaimAdmission, CloudGetDecision, CloudGetError, ConfiguredCloudAttempt,
    ConfiguredNormalPublication, PublicationError,
};
use super::*;
use lomi_host_http::{DataTransport, RemoteApiOrigin};
use lomi_host_store::{CloudRuntimeScope, CloudRuntimeState};

use lomi_remote_protocol::{HostAccessCredential, http::*};
use sha2::{Digest, Sha256};

pub(super) enum StepOutcome {
    Network,
    Deferred,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct HeartbeatObservation {
    pub(in super::super) scope: CloudRuntimeScope,
    pub(in super::super) runtime: RuntimeBinding,
    pub(in super::super) request_started: Instant,
    pub(in super::super) wall_at_request_start: u64,
    pub(in super::super) lease_ms: u64,
    pub(in super::super) freshness_ms: u64,
}
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
fn next_heartbeat_at(completed_at: Instant) -> Option<Instant> {
    completed_at.checked_add(HEARTBEAT_INTERVAL)
}
/// A block is re-evaluated from a fresh Cloud GET; every retry runs the same
/// checks, so retrying never admits what the checks reject.
const BLOCKED_RETRY: Duration = Duration::from_secs(5);
#[derive(Default)]
enum Action {
    #[default]
    Get,
    Claim(DecimalU64),
    Online,
    Blocked,
}
#[derive(Default)]
pub(super) struct Worker {
    transport: Option<DataTransport>,
    scope: Option<CloudRuntimeScope>,
    action: Action,
    /// When a blocked worker may re-read the runtime (see `BLOCKED_RETRY`).
    blocked_until: Option<Instant>,
    claim: Option<CloudClaimAdmission>,
    awaiting_claim_get: bool,
    unit_pending: bool,
    lease_until: Option<Instant>,
    fresh_until: Option<Instant>,
    heartbeat_at: Option<Instant>,
    publication_turn: bool,
    heartbeat_observation: Option<HeartbeatObservation>,
    heartbeat_deferral_attempt: Option<Instant>,
    logout_epoch_attempt: Option<(u64, [u8; 32])>,
    normal_publication_origin: Option<NormalConfiguredOrigin>,
    normal_worker_identity: std::sync::Arc<()>,
    pending_publication: Option<super::super::shared_owner::OwnedConfiguredHeartbeat>,
    /// Plain heartbeat POST running on a helper thread. Dropping it cancels the
    /// POST and installs nothing.
    inflight: Option<super::super::shared_owner::InFlightConfiguredHeartbeat>,
}
fn cloud_error(error: CloudGetError) -> StepError {
    match error {
        CloudGetError::Provider(error) => error.into(),
        CloudGetError::Http(error) => error.into(),
        CloudGetError::Domain(
            DomainError::Busy | DomainError::Cancelled | DomainError::Deadline | DomainError::Stale,
        )
        | CloudGetError::Stale
        | CloudGetError::Store(
            StoreError::Fenced | StoreError::Busy | StoreError::NativeWriterBusy,
        ) => StepError::Stale,
        CloudGetError::Store(StoreError::Storage) => StepError::StoreFailure,
        // An uncertain cloud read stays fail-closed with an explicit retry.
        _ => lomi_host_auth::Error::Sealed.into(),
    }
}
fn publication_error(error: PublicationError) -> StepError {
    match error {
        PublicationError::Auth(error) => error.into(),
        PublicationError::Http(error) => error.into(),
        PublicationError::Domain(
            DomainError::Busy | DomainError::Cancelled | DomainError::Deadline | DomainError::Stale,
        )
        | PublicationError::Stale
        | PublicationError::Store(StoreError::Busy | StoreError::NativeWriterBusy) => {
            StepError::Stale
        }
        // UncertainStore: the publication may already have reached the cloud and
        // is never repeated automatically, so it keeps the explicit retry.
        _ => lomi_host_auth::Error::Sealed.into(),
    }
}
pub(super) fn guard(runtime: Runtime<'_>, generation: u64) -> Result<(), StepError> {
    runtime.check()?;
    if runtime.gate.load(Ordering::Acquire) {
        return Err(StepError::Stale);
    }
    let state = match runtime.owner.remote_authorization(runtime.operation) {
        Ok(state) => state,
        Err(error) => return Err(error.into()),
    };
    if state.generation != generation || state.locked || state.pending_cloud_revoke {
        return Err(StepError::Stale);
    }
    Ok(())
}
impl Worker {
    /// Leaves `Blocked` for a fresh GET once the backoff elapsed.
    fn leave_blocked_if_due(&mut self, now: Instant) -> bool {
        let due = matches!(self.action, Action::Blocked)
            && self.blocked_until.is_none_or(|until| now >= until);
        if due {
            self.action = Action::Get;
            self.blocked_until = None;
        }
        due
    }
    pub(super) fn is_blocked(&self) -> bool {
        matches!(&self.action, Action::Blocked)
    }
    pub(super) fn has_retained_operation(&self) -> bool {
        self.claim.is_some()
            || self.awaiting_claim_get
            || self.unit_pending
            || self.pending_publication.is_some()
            || self.inflight.is_some()
    }
    pub(super) fn has_inflight_heartbeat(&self) -> bool {
        self.inflight.is_some()
    }
    /// Called only after every class has settled/discarded its original unit.
    /// No heartbeat/GET observation survives into a successor admission.
    pub(super) fn finish_operation(&mut self) {
        self.claim = None;
        self.awaiting_claim_get = false;
        self.unit_pending = false;
        self.pending_publication = None;
        self.inflight = None;
        self.normal_publication_origin = None;
        self.heartbeat_observation = None;
        self.heartbeat_deferral_attempt = None;
        self.lease_until = None;
        self.fresh_until = None;
        self.heartbeat_at = None;
        self.publication_turn = false;
        if !matches!(self.action, Action::Blocked) {
            self.action = Action::Get;
        }
    }
    fn clear_observations(&mut self) {
        self.pending_publication = None;
        self.inflight = None;
        self.normal_publication_origin = None;
        self.heartbeat_observation = None;
        self.heartbeat_deferral_attempt = None;
        self.lease_until = None;
        self.fresh_until = None;
        self.heartbeat_at = None;
        self.publication_turn = false;
    }
    pub(super) fn logout_epoch_step(
        &mut self,
        auth: &mut HostAuth<'_, dyn SecretStorage + '_>,
        _config: &Config,
        runtime: Runtime<'_>,
        generation: u64,
    ) -> Result<bool, StepError> {
        self.finish_operation();
        runtime.check()?;
        if auth.status() != Status::Ready {
            self.logout_epoch_attempt = None;
            return Ok(false);
        }
        let now = runtime
            .base
            .saturating_add(runtime.anchor.elapsed().as_secs());
        if !fresh_access(auth, now) {
            return Ok(false);
        }
        let access = auth.access_credential(now)?;
        let access_identity: [u8; 32] = Sha256::digest(access.expose_wire().as_bytes()).into();
        if self.logout_epoch_attempt.as_ref().is_some_and(
            |(attempt_generation, attempted_identity)| {
                *attempt_generation == generation && attempted_identity == &access_identity
            },
        ) {
            return Ok(false);
        }
        let selection = runtime.owner.auth_selection(runtime.operation)?;
        if selection
            .configuration
            .as_ref()
            .and_then(|c| c.remote_api_origin.as_ref())
            .is_none()
        {
            return Ok(false);
        }
        let mut turn = runtime.owner.begin_logout_epoch(
            runtime.operation,
            auth,
            runtime.public_io,
            runtime.gate,
            runtime.paused,
            runtime.stopping,
            runtime.base,
            runtime.anchor,
            generation,
        );
        let outcome = loop {
            runtime.check()?;
            match turn.try_step() {
                Ok(true) => break Ok(true),
                Ok(false) => {}
                Err(CloudGetError::Domain(DomainError::Busy)) => runtime.busy()?,
                Err(error) => break Err(cloud_error(error)),
            }
        };
        if turn.allows_identity_revoke() {
            self.logout_epoch_attempt = Some((generation, access_identity));
        }
        outcome
    }
    pub(super) fn step(
        &mut self,
        auth: &mut HostAuth<'_, dyn SecretStorage + '_>,
        config: &Config,
        runtime: Runtime<'_>,
        generation: u64,
    ) -> Result<StepOutcome, StepError> {
        guard(runtime, generation)?;

        let Some(snapshot) = runtime
            .owner
            .cloud_worker_snapshot(runtime.operation, generation)?
        else {
            self.finish_operation();
            return Ok(StepOutcome::Deferred);
        };

        if self.scope.as_ref() != Some(&snapshot.scope) {
            self.finish_operation();
            self.scope = Some(snapshot.scope.clone());
            self.action = Action::Get;
            // Uplink (needs a contract hash pin, see uplink.rs): the relay this scope pins.
            if lomi_host_http::uplink::enabled()
                && let Some(endpoint) = runtime
                    .owner
                    .auth_selection(runtime.operation)?
                    .configuration
                    .and_then(|c| c.relay_endpoint)
            {
                lomi_host_http::uplink::set_endpoint(&endpoint);
            }
        }
        if self.transport.is_none() {
            // TLS/client construction is outside Domain/Store. The cached client
            // is diagnostic/owned IO only, never an authority or injected permit.
            let origin = RemoteApiOrigin::new(config, snapshot.scope.remote_api_origin.clone())?;
            self.transport = Some(runtime.public_io.data_transport(origin)?);
        }
        self.leave_blocked_if_due(Instant::now());
        match self.action {
            Action::Blocked => {
                self.clear_observations();
                Ok(StepOutcome::Deferred)
            }
            Action::Get => {
                self.clear_observations();
                let mut attempt = ConfiguredCloudAttempt::from_existing_worker(
                    auth,
                    runtime.public_io,
                    runtime.gate,
                    runtime.paused,
                    runtime.stopping,
                    runtime.base,
                    runtime.anchor,
                );
                let mut turn = attempt
                    .begin_get(runtime.owner, runtime.operation)
                    .map_err(cloud_error)?;
                loop {
                    runtime.check()?;
                    match turn.try_step() {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(CloudGetError::Domain(DomainError::Busy)) => runtime.busy()?,
                        Err(error) => {
                            if matches!(turn.take_decision(), Some(CloudGetDecision::Blocked)) {
                                return Ok(self.block());
                            }
                            return Err(cloud_error(error));
                        }
                    }
                }
                self.awaiting_claim_get = false;
                match turn.take_decision().ok_or(StepError::Stale)? {
                    CloudGetDecision::Blocked => Ok(self.block()),
                    CloudGetDecision::Claim(expected_generation) => {
                        self.claim = turn.take_claim_admission();
                        if self.claim.is_some() {
                            self.action = Action::Claim(expected_generation);
                            self.unit_pending = true;
                        } else {
                            self.action = Action::Get;
                            self.unit_pending = false;
                        }
                        Ok(StepOutcome::Network)
                    }
                    CloudGetDecision::Online {
                        binding,
                        lease_until,
                    } => {
                        if binding
                            .as_ref()
                            .is_none_or(|binding| binding.scope != snapshot.scope)
                        {
                            return Err(StepError::Stale);
                        }
                        self.action = Action::Online;
                        self.lease_until = lease_until;
                        self.unit_pending = true;
                        Ok(StepOutcome::Network)
                    }
                }
            }
            Action::Claim(expected_generation) => {
                self.clear_observations();
                // Pre-arm reconciliation before any possible POST. A response,
                // timeout, cancellation or malformed response can never retry it.
                self.action = Action::Get;
                let mut admission = self.claim.take().ok_or(StepError::Stale)?;
                if admission.expected_generation() != expected_generation {
                    return Err(StepError::Stale);
                }
                let mut turn = admission
                    .begin(
                        runtime.owner,
                        runtime.operation,
                        auth,
                        runtime.public_io,
                        runtime.gate,
                        runtime.paused,
                        runtime.stopping,
                        runtime.base,
                        runtime.anchor,
                    )
                    .map_err(cloud_error)?;
                let result = loop {
                    runtime.check()?;
                    match turn.try_step() {
                        Ok(true) => break Ok(StepOutcome::Network),
                        Ok(false) => {}
                        Err(CloudGetError::Domain(DomainError::Busy)) => runtime.busy()?,
                        Err(error) => break Err(cloud_error(error)),
                    }
                };
                drop(turn);
                self.awaiting_claim_get = admission.was_sent();
                self.unit_pending = self.awaiting_claim_get;
                result
            }
            Action::Online => {
                let now = Instant::now();
                if self.lease_until.is_none_or(|until| now >= until) {
                    self.clear_observations();
                    self.action = Action::Get;
                    self.unit_pending = false;
                    return Ok(StepOutcome::Deferred);
                }
                if snapshot.binding.as_ref().is_none_or(|binding| {
                    self.heartbeat_observation
                        .as_ref()
                        .is_some_and(|heartbeat| {
                            heartbeat.scope != binding.scope
                                || heartbeat.runtime != binding.server_runtime
                        })
                }) {
                    self.clear_observations();
                    self.action = Action::Get;
                    self.unit_pending = false;
                    return Ok(StepOutcome::Deferred);
                }
                let heartbeat_due = self.fresh_until.is_none_or(|until| now >= until)
                    || self.heartbeat_at.is_none_or(|until| now >= until);
                if let Some(flight) = self.inflight.as_mut() {
                    let Some(response) = flight.poll() else {
                        return Ok(StepOutcome::Deferred);
                    };
                    let flight = self.inflight.take().ok_or(StepError::Stale)?;
                    return self.resume_inflight_heartbeat(auth, runtime, flight, response);
                }
                if let Some(receipt) = self.pending_publication.take() {
                    let driver = self.normal_publication_driver().ok_or(StepError::Stale)?;
                    let mut attempt = ConfiguredNormalPublication::from_retained_heartbeat(
                        auth,
                        driver,
                        runtime.operation,
                        runtime.public_io,
                        runtime.gate,
                        runtime.paused,
                        runtime.stopping,
                        receipt,
                    )
                    .map_err(publication_error)?;
                    let outcome = (|| -> Result<(), StepError> {
                        let mut publication =
                            attempt.begin(runtime.owner).map_err(publication_error)?;
                        loop {
                            runtime.check()?;
                            match publication.try_step() {
                                Ok(true) => break,
                                Ok(false) => {}
                                Err(PublicationError::Domain(DomainError::Busy)) => {
                                    runtime.busy()?
                                }
                                Err(error) => return Err(publication_error(error)),
                            }
                        }
                        Ok(())
                    })();
                    drop(attempt);
                    match outcome {
                        Err(StepError::Http(lomi_host_http::Error::InvalidResponse)) => {
                            return Ok(self.block());
                        }
                        Err(
                            error @ StepError::Http(lomi_host_http::Error::DataRemote(
                                lomi_host_http::DataFailure::OutcomeUnknown,
                            )),
                        ) => {
                            // The server may have committed the publication. Do
                            // not retry it from the current observation; reconcile
                            // the committed cursor and state with a fresh GET.
                            self.action = Action::Get;
                            lomi_host_http::uplink::forbid_cached_runtime_read();
                            return Err(error);
                        }
                        Err(error) => return Err(error),
                        Ok(()) => {}
                    }
                    Ok(StepOutcome::Network)
                } else if heartbeat_due || snapshot.needs_publication {
                    let driver = self.normal_publication_driver().ok_or(StepError::Stale)?;

                    let mut attempt = ConfiguredNormalPublication::from_existing_worker(
                        auth,
                        driver,
                        runtime.operation,
                        runtime.public_io,
                        runtime.gate,
                        runtime.paused,
                        runtime.stopping,
                        runtime.base,
                        runtime.anchor,
                    );
                    // Only a heartbeat that precedes no publication leaves the
                    // actor while its POST runs.
                    let asynchronous = !snapshot.needs_publication;
                    let outcome = (|| -> Result<(), StepError> {
                        let mut heartbeat = attempt
                            .begin_configured_heartbeat(runtime.owner, asynchronous)
                            .map_err(publication_error)?;
                        loop {
                            runtime.check()?;
                            match heartbeat.try_step() {
                                Ok(true) => break,
                                Ok(false) => {}
                                Err(PublicationError::Domain(DomainError::Busy)) => {
                                    runtime.busy()?
                                }
                                Err(error) => return Err(publication_error(error)),
                            }
                        }
                        Ok(())
                    })();
                    match outcome {
                        Err(StepError::Http(lomi_host_http::Error::InvalidResponse)) => {
                            drop(attempt);
                            return Ok(self.block());
                        }
                        Err(error) => return Err(error),
                        Ok(()) => {}
                    }
                    if asynchronous {
                        let flight = attempt.take_inflight_heartbeat();
                        drop(attempt);
                        self.inflight = Some(flight.ok_or(StepError::Stale)?);
                        self.unit_pending = true;
                        return Ok(StepOutcome::Network);
                    }
                    let receipt = if snapshot.needs_publication {
                        Some(
                            attempt
                                .retain_configured_heartbeat()
                                .map_err(publication_error)?,
                        )
                    } else {
                        attempt.finish_heartbeat_only().map_err(publication_error)?;
                        drop(attempt);
                        None
                    };
                    self.pending_publication = receipt;
                    self.unit_pending = true;
                    Ok(StepOutcome::Network)
                } else {
                    self.unit_pending = false;
                    Ok(StepOutcome::Deferred)
                }
            }
        }
    }
    /// The actor performs every validation and state effect here; the helper
    /// thread only delivered the HTTP result. A failure or stale result
    /// invalidates the old heartbeat, so the next action is a fresh Cloud GET.
    fn resume_inflight_heartbeat(
        &mut self,
        auth: &mut HostAuth<'_, dyn SecretStorage + '_>,
        runtime: Runtime<'_>,
        flight: super::super::shared_owner::InFlightConfiguredHeartbeat,
        response: Result<lomi_remote_protocol::http::HeartbeatResult, lomi_host_http::Error>,
    ) -> Result<StepOutcome, StepError> {
        let driver = self.normal_publication_driver().ok_or(StepError::Stale)?;
        let outcome = (|| -> Result<(), StepError> {
            let mut attempt = ConfiguredNormalPublication::from_inflight_heartbeat(
                auth,
                driver,
                runtime.operation,
                runtime.public_io,
                runtime.gate,
                runtime.paused,
                runtime.stopping,
                flight,
            )
            .map_err(publication_error)?;
            {
                let mut heartbeat = attempt
                    .resume_configured_heartbeat(runtime.owner, response)
                    .map_err(publication_error)?;
                loop {
                    runtime.check()?;
                    match heartbeat.try_step() {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(PublicationError::Domain(DomainError::Busy)) => runtime.busy()?,
                        Err(error) => return Err(publication_error(error)),
                    }
                }
            }
            attempt.finish_heartbeat_only().map_err(publication_error)
        })();
        match outcome {
            Err(StepError::Http(lomi_host_http::Error::InvalidResponse)) => Ok(self.block()),
            Err(error) => {
                self.invalidate_heartbeat_state();
                Err(error)
            }
            Ok(()) => {
                self.unit_pending = true;
                Ok(StepOutcome::Network)
            }
        }
    }
    fn invalidate_heartbeat_state(&mut self) {
        lomi_host_http::uplink::forbid_cached_runtime_read();
        self.normal_publication_origin = None;
        self.heartbeat_observation = None;
        self.heartbeat_deferral_attempt = None;
        self.action = Action::Get;
    }
    /// Not an HTTP error: a block is a local verdict, not a network outage.
    fn block(&mut self) -> StepOutcome {
        self.action = Action::Blocked;
        self.blocked_until = Instant::now().checked_add(BLOCKED_RETRY);
        self.claim = None;
        self.awaiting_claim_get = false;
        self.unit_pending = false;
        self.clear_observations();
        StepOutcome::Deferred
    }
}

// Normal publication originates in the actual configured heartbeat driver.
// Test HTTP scripts are installed after that real constructor and admission.
#[cfg(any(unix, windows))]
struct NormalConfiguredOrigin {
    trusted: Config,
    provider: usize,
    epoch: DecimalU64,
    deadlines: lomi_host_auth::CredentialDeadlines,
    access: HostAccessCredential,
}
#[cfg(any(unix, windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::unix) enum NormalPublicationOriginError {
    Auth(lomi_host_auth::Error),
    Http(lomi_host_http::Error),
    Stopped(crate::unix::owner_domain::Error),
    Stale,
}
#[cfg(any(unix, windows))]
pub(in crate::unix) struct NormalPublicationDriver<'w> {
    worker: &'w mut Worker,
    prepared: Option<ConfiguredHeartbeatPrepared>,
    original_lease_until: Option<Instant>,
    lease_now_test: Option<Instant>,
}
#[cfg(any(unix, windows))]
struct ConfiguredHeartbeatPrepared {
    trusted: Config,
    provider: usize,
    binding: CloudRuntimeState,
    epoch: DecimalU64,
    deadlines: lomi_host_auth::CredentialDeadlines,
    access: lomi_remote_protocol::HostAccessCredential,
    transport: Option<DataTransport>,
    response: Option<lomi_remote_protocol::http::HeartbeatResult>,
    request_started: Option<Instant>,
    wall_started: Option<u64>,
}
/// Helper-thread request. The thread sees only a copied deadline and this
/// cancel flag; dropping the handle sets the flag so the request stops locally.
pub(super) struct HelperRequest<T> {
    result: std::sync::mpsc::Receiver<Result<T, lomi_host_http::Error>>,
    _cancel: CancelOnDrop,
}
struct CancelOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}
type HeartbeatPost = HelperRequest<lomi_remote_protocol::http::HeartbeatResult>;
impl<T: Send + 'static> HelperRequest<T> {
    pub(super) fn spawn(
        name: &str,
        deadline: Instant,
        request: impl FnOnce(
            Instant,
            &(dyn Fn() -> Result<(), lomi_host_http::BudgetStop> + Sync),
        ) -> Result<T, lomi_host_http::Error>
        + Send
        + 'static,
    ) -> std::io::Result<Self> {
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, result) = std::sync::mpsc::channel();
        let flag = cancel.clone();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let check = || {
                    if flag.load(std::sync::atomic::Ordering::Acquire) {
                        Err(lomi_host_http::BudgetStop::Cancelled)
                    } else if Instant::now() >= deadline {
                        Err(lomi_host_http::BudgetStop::Deadline)
                    } else {
                        Ok(())
                    }
                };
                let _ = sender.send(request(deadline, &check));
            })?;
        Ok(Self {
            result,
            _cancel: CancelOnDrop(cancel),
        })
    }
    pub(super) fn poll(&self) -> Option<Result<T, lomi_host_http::Error>> {
        use std::sync::mpsc::TryRecvError;
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(lomi_host_http::Error::Cancelled)),
        }
    }
}
/// Everything except the POST itself, which the helper thread owns.
pub(in crate::unix) struct InFlightHeartbeatSend {
    post: HeartbeatPost,
    prepared: ConfiguredHeartbeatPrepared,
    original_lease_until: Option<Instant>,
    worker_identity: std::sync::Arc<()>,
}
impl InFlightHeartbeatSend {
    pub(in crate::unix) fn poll(
        &self,
    ) -> Option<Result<lomi_remote_protocol::http::HeartbeatResult, lomi_host_http::Error>> {
        self.post.poll()
    }
}
#[cfg(any(unix, windows))]
pub(in crate::unix) struct NormalPublicationObservation<'w, 'o> {
    worker: &'w mut Worker,
    operation: &'o crate::unix::owner_domain::Operation<'o>,
    binding: CloudRuntimeState,
    heartbeat: HeartbeatObservation,
    pre_heartbeat_lease_until: Option<Instant>,
    armed: bool,
    completed: bool,
    detached: bool,
    local_now_test: Option<Instant>,
}
#[cfg(any(unix, windows))]
impl Worker {
    pub(super) fn normal_publication_driver(&mut self) -> Option<NormalPublicationDriver<'_>> {
        if !matches!(self.action, Action::Online) {
            return None;
        }
        let original_lease_until = self.lease_until;
        Some(NormalPublicationDriver {
            worker: self,
            prepared: None,

            original_lease_until,
            lease_now_test: None,
        })
    }
}
#[cfg(any(unix, windows))]
impl<'w> NormalPublicationDriver<'w> {
    /// Original lease only: provider work, mutex retries and a new response
    /// cannot replace or extend this prerequisite for the actual send.
    fn check_original_heartbeat_lease(&self) -> Result<(), NormalPublicationOriginError> {
        let until = self
            .original_lease_until
            .ok_or(NormalPublicationOriginError::Stale)?;
        let now = self.lease_now_test.unwrap_or_else(Instant::now);
        if self.worker.lease_until != Some(until) || now >= until {
            return Err(NormalPublicationOriginError::Stale);
        }
        Ok(())
    }

    pub(in crate::unix) fn invalidate_heartbeat(&mut self) {
        self.worker.invalidate_heartbeat_state();
    }
    /// Provider work only. The caller next checks the original Domain/Store
    /// scope and full captured tuple, with both locks dropped before send.
    pub(in crate::unix) fn prepare_configured_heartbeat<'p, S: SecretStorage + ?Sized>(
        &mut self,
        auth: &mut HostAuth<'p, S>,
        public_io: &super::super::public_configuration::WorkerPublicIo<'_>,
        binding: &CloudRuntimeState,
        now: u64,
        keep_observation: bool,
    ) -> Result<(), NormalPublicationOriginError> {
        // An asynchronous heartbeat keeps serving the old observation until its
        // own fresh_until while the POST runs; failures invalidate it later.
        if !keep_observation {
            self.invalidate_heartbeat();
        }
        self.check_original_heartbeat_lease()?;
        if self.prepared.is_some() || self.worker.scope.as_ref() != Some(&binding.scope) {
            return Err(NormalPublicationOriginError::Stale);
        }
        let trusted = auth.trusted_configuration().clone();
        let identity = auth
            .public_host_identity(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        let deadlines = auth
            .credential_deadlines()
            .map_err(NormalPublicationOriginError::Auth)?;
        let epoch = auth
            .verified_host_access_epoch()
            .map_err(NormalPublicationOriginError::Auth)?;
        let access = auth
            .access_credential(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        if identity.host_id != binding.scope.host_id
            || identity.access_epoch != binding.server_runtime.host_access_epoch.0
            || epoch != binding.server_runtime.host_access_epoch
            || now >= deadlines.refresh_at
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        let origin = RemoteApiOrigin::new(&trusted, binding.scope.remote_api_origin.clone())
            .map_err(NormalPublicationOriginError::Http)?;
        let transport = public_io
            .data_transport(origin)
            .map_err(NormalPublicationOriginError::Http)?;
        self.prepared = Some(ConfiguredHeartbeatPrepared {
            trusted,
            provider: auth as *const _ as usize,
            binding: binding.clone(),
            epoch,
            deadlines,
            access,
            transport: Some(transport),
            response: None,
            request_started: None,
            wall_started: None,
        });
        Ok(())
    }
    /// Fixed configured TLS only; retained request start is written before IO.
    pub(in crate::unix) fn send_configured_heartbeat(
        &mut self,
        operation: &crate::unix::owner_domain::Operation<'_>,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        self.check_original_heartbeat_lease()?;
        let prepared = self
            .prepared
            .as_mut()
            .ok_or(NormalPublicationOriginError::Stale)?;
        if prepared.request_started.is_some() || now >= prepared.deadlines.refresh_at {
            return Err(NormalPublicationOriginError::Stale);
        }
        operation
            .check()
            .map_err(NormalPublicationOriginError::Stopped)?;
        let check = || {
            operation.check().map_err(|error| match error {
                crate::unix::owner_domain::Error::Deadline => lomi_host_http::BudgetStop::Deadline,
                _ => lomi_host_http::BudgetStop::Cancelled,
            })
        };
        prepared.request_started = Some(Instant::now());
        prepared.wall_started = Some(now);
        prepared.response = Some(
            prepared
                .transport
                .as_ref()
                .ok_or(NormalPublicationOriginError::Stale)?
                .with_budget(operation.deadline(), &check)
                .heartbeat(
                    prepared.binding.scope.host_id,
                    &HeartbeatParams {
                        runtime: prepared.binding.server_runtime.clone(),
                    },
                    &prepared.access,
                )
                .map_err(NormalPublicationOriginError::Http)?,
        );
        Ok(())
    }
    /// Same send as `send_configured_heartbeat`, but the POST runs on a helper
    /// thread. The request start is recorded before the thread exists; all
    /// validation and installation stay on the actor at resume.
    pub(in crate::unix) fn spawn_configured_heartbeat(
        &mut self,
        operation: &crate::unix::owner_domain::Operation<'_>,
        now: u64,
    ) -> Result<InFlightHeartbeatSend, NormalPublicationOriginError> {
        self.check_original_heartbeat_lease()?;
        let mut prepared = self
            .prepared
            .take()
            .ok_or(NormalPublicationOriginError::Stale)?;
        if prepared.request_started.is_some() || now >= prepared.deadlines.refresh_at {
            return Err(NormalPublicationOriginError::Stale);
        }
        operation
            .check()
            .map_err(NormalPublicationOriginError::Stopped)?;
        let transport = prepared
            .transport
            .take()
            .ok_or(NormalPublicationOriginError::Stale)?;
        let host = prepared.binding.scope.host_id;
        let params = HeartbeatParams {
            runtime: prepared.binding.server_runtime.clone(),
        };
        let access = prepared.access.clone();
        let deadline = operation.deadline();
        prepared.request_started = Some(Instant::now());
        prepared.wall_started = Some(now);
        let post = HeartbeatPost::spawn("lomi-heartbeat", deadline, move |deadline, check| {
            transport
                .with_budget(deadline, check)
                .heartbeat(host, &params, &access)
        })
        .map_err(|_| NormalPublicationOriginError::Stale)?;
        Ok(InFlightHeartbeatSend {
            post,
            prepared,
            original_lease_until: self.original_lease_until,
            worker_identity: self.worker.normal_worker_identity.clone(),
        })
    }
    /// Re-establish the original driver state around a delivered response.
    pub(in crate::unix) fn restore_inflight_heartbeat(
        &mut self,
        flight: InFlightHeartbeatSend,
        response: lomi_remote_protocol::http::HeartbeatResult,
    ) -> Result<(), NormalPublicationOriginError> {
        if !std::sync::Arc::ptr_eq(&flight.worker_identity, &self.worker.normal_worker_identity)
            || self.original_lease_until != flight.original_lease_until
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        self.check_original_heartbeat_lease()?;
        let mut prepared = flight.prepared;
        prepared.response = Some(response);
        self.prepared = Some(prepared);
        Ok(())
    }
    pub(in crate::unix) fn validate_configured_heartbeat<'p, S: SecretStorage + ?Sized>(
        &self,
        auth: &HostAuth<'p, S>,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        let prepared = self
            .prepared
            .as_ref()
            .ok_or(NormalPublicationOriginError::Stale)?;
        if prepared.provider != auth as *const _ as usize
            || &prepared.trusted != auth.trusted_configuration()
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        let identity = auth
            .public_host_identity(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        let access = auth
            .access_credential(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        if identity.host_id != prepared.binding.scope.host_id
            || identity.access_epoch != prepared.epoch.0
            || auth
                .verified_host_access_epoch()
                .map_err(NormalPublicationOriginError::Auth)?
                != prepared.epoch
            || auth
                .credential_deadlines()
                .map_err(NormalPublicationOriginError::Auth)?
                != prepared.deadlines
            || access != prepared.access
            || now >= prepared.deadlines.refresh_at
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        Ok(())
    }
    /// Only after the fixed post-response clock and original-scope check.
    pub(in crate::unix) fn install_configured_heartbeat<'o>(
        mut self,
        operation: &'o crate::unix::owner_domain::Operation<'o>,
        now: u64,
    ) -> Result<NormalPublicationObservation<'w, 'o>, NormalPublicationOriginError> {
        operation
            .check()
            .map_err(NormalPublicationOriginError::Stopped)?;
        let prepared = self
            .prepared
            .take()
            .ok_or(NormalPublicationOriginError::Stale)?;
        let response = prepared
            .response
            .ok_or(NormalPublicationOriginError::Stale)?;
        let request_started = prepared
            .request_started
            .ok_or(NormalPublicationOriginError::Stale)?;
        let wall_at_request_start = prepared
            .wall_started
            .ok_or(NormalPublicationOriginError::Stale)?;
        if response.runtime != prepared.binding.server_runtime
            || response.lease_ms.0 == 0
            || response.lease_ms.0 > 30_000
            || response.freshness_ms.0 == 0
            || response.freshness_ms.0 > 5_000
            || response.freshness_ms > response.lease_ms
        {
            return Err(NormalPublicationOriginError::Http(
                lomi_host_http::Error::InvalidResponse,
            ));
        }
        if wall_at_request_start > now
            || now >= prepared.deadlines.refresh_at
            || request_started
                .checked_add(Duration::from_millis(response.freshness_ms.0))
                .is_none_or(|end| Instant::now() >= end)
            || self.worker.scope.as_ref() != Some(&prepared.binding.scope)
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        let heartbeat = HeartbeatObservation {
            scope: prepared.binding.scope.clone(),
            runtime: response.runtime,
            request_started,
            wall_at_request_start,
            lease_ms: response.lease_ms.0,
            freshness_ms: response.freshness_ms.0,
        };
        self.worker.lease_until =
            request_started.checked_add(Duration::from_millis(heartbeat.lease_ms));
        self.worker.fresh_until =
            request_started.checked_add(Duration::from_millis(heartbeat.freshness_ms));
        self.worker.heartbeat_deferral_attempt = None;
        self.worker.heartbeat_observation = Some(heartbeat.clone());
        self.worker.publication_turn = true;
        self.worker.normal_publication_origin = Some(NormalConfiguredOrigin {
            trusted: prepared.trusted,
            provider: prepared.provider,
            epoch: prepared.epoch,
            deadlines: prepared.deadlines,
            access: prepared.access,
        });
        self.worker.action = Action::Online;
        let observation = NormalPublicationObservation {
            worker: self.worker,
            operation,
            binding: prepared.binding,
            heartbeat,
            pre_heartbeat_lease_until: self.original_lease_until,
            armed: false,
            completed: false,
            detached: false,
            local_now_test: None,
        };
        observation.check_local(now)?;
        Ok(observation)
    }
}

#[cfg(any(unix, windows))]
pub(in crate::unix) struct OwnedNormalPublicationObservation {
    worker_identity: std::sync::Arc<()>,
    operation_identity: crate::unix::owner_domain::OperationIdentity,
    binding: CloudRuntimeState,
    heartbeat: HeartbeatObservation,
    pre_heartbeat_lease_until: Option<Instant>,
    local_now_test: Option<Instant>,
}
#[cfg(any(unix, windows))]
impl NormalPublicationObservation<'_, '_> {
    pub(in crate::unix) fn retain_owned(
        mut self,
        now: u64,
    ) -> Result<OwnedNormalPublicationObservation, NormalPublicationOriginError> {
        self.check_local(now)?;
        if self.armed || self.completed {
            return Err(NormalPublicationOriginError::Stale);
        }
        let receipt = OwnedNormalPublicationObservation {
            worker_identity: self.worker.normal_worker_identity.clone(),
            operation_identity: self.operation.retained_identity(),
            binding: self.binding.clone(),
            heartbeat: self.heartbeat.clone(),
            pre_heartbeat_lease_until: self.pre_heartbeat_lease_until,
            local_now_test: self.local_now_test,
        };
        self.detached = true;
        Ok(receipt)
    }
}
#[cfg(any(unix, windows))]
impl<'w> NormalPublicationDriver<'w> {
    pub(in crate::unix) fn resume_owned<'o>(
        self,
        receipt: OwnedNormalPublicationObservation,
        operation: &'o crate::unix::owner_domain::Operation<'o>,
        now: u64,
    ) -> Result<NormalPublicationObservation<'w, 'o>, NormalPublicationOriginError> {
        operation
            .check()
            .map_err(NormalPublicationOriginError::Stopped)?;
        if !std::sync::Arc::ptr_eq(
            &receipt.worker_identity,
            &self.worker.normal_worker_identity,
        ) || !operation.is_same_admission(&receipt.operation_identity)
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        let observation = NormalPublicationObservation {
            worker: self.worker,
            operation,
            binding: receipt.binding,
            heartbeat: receipt.heartbeat,
            pre_heartbeat_lease_until: receipt.pre_heartbeat_lease_until,
            armed: false,
            completed: false,
            detached: false,
            local_now_test: receipt.local_now_test,
        };
        observation.check_local(now)?;
        Ok(observation)
    }
}
#[cfg(any(unix, windows))]
impl NormalPublicationObservation<'_, '_> {
    pub(in crate::unix) fn operation(&self) -> &crate::unix::owner_domain::Operation<'_> {
        self.operation
    }

    pub(in crate::unix) fn check_local(
        &self,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        self.operation
            .check()
            .map_err(NormalPublicationOriginError::Stopped)?;
        let current = self.local_now_test.unwrap_or_else(Instant::now);
        if self.worker.normal_publication_origin.is_none()
            || self.heartbeat.wall_at_request_start > now
            || self.worker.scope.as_ref() != Some(&self.binding.scope)
            || self.worker.heartbeat_observation.as_ref() != Some(&self.heartbeat)
            || self.worker.lease_until
                != self
                    .heartbeat
                    .request_started
                    .checked_add(Duration::from_millis(self.heartbeat.lease_ms))
            || self.worker.fresh_until
                != self
                    .heartbeat
                    .request_started
                    .checked_add(Duration::from_millis(self.heartbeat.freshness_ms))
            || self.worker.lease_until.is_none_or(|until| current >= until)
            || self.worker.fresh_until.is_none_or(|until| current >= until)
            || (!self.armed && !matches!(self.worker.action, Action::Online))
            || (self.armed && !matches!(self.worker.action, Action::Get))
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        Ok(())
    }
    /// Pure attenuation from the SAME accepted heartbeat and original operation.
    /// The copied absolute deadline can cross the Sync transport boundary; the
    /// Worker/observation borrow never enters the watcher. No PUT-start renewal.
    pub(in crate::unix) fn publication_http_deadline(
        &self,
        now: u64,
    ) -> Result<Instant, NormalPublicationOriginError> {
        self.check_local(now)?;
        let fresh = self
            .heartbeat
            .request_started
            .checked_add(Duration::from_millis(self.heartbeat.freshness_ms))
            .ok_or(NormalPublicationOriginError::Stale)?;
        let lease = self
            .heartbeat
            .request_started
            .checked_add(Duration::from_millis(self.heartbeat.lease_ms))
            .ok_or(NormalPublicationOriginError::Stale)?;
        let deadline = self.operation.deadline().min(fresh).min(lease);
        if self.local_now_test.unwrap_or_else(Instant::now) >= deadline {
            return Err(NormalPublicationOriginError::Stale);
        }
        Ok(deadline)
    }

    pub(in crate::unix) fn validate_provider<'p, S: SecretStorage + ?Sized>(
        &self,
        auth: &HostAuth<'p, S>,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        let origin = self
            .worker
            .normal_publication_origin
            .as_ref()
            .ok_or(NormalPublicationOriginError::Stale)?;
        if origin.provider != auth as *const _ as usize
            || &origin.trusted != auth.trusted_configuration()
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        let identity = auth
            .public_host_identity(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        let access = auth
            .access_credential(now)
            .map_err(NormalPublicationOriginError::Auth)?;
        if identity.host_id != self.binding.scope.host_id
            || identity.access_epoch != self.binding.server_runtime.host_access_epoch.0
            || auth
                .verified_host_access_epoch()
                .map_err(NormalPublicationOriginError::Auth)?
                != origin.epoch
            || auth
                .credential_deadlines()
                .map_err(NormalPublicationOriginError::Auth)?
                != origin.deadlines
            || access != origin.access
            || now >= origin.deadlines.refresh_at
        {
            return Err(NormalPublicationOriginError::Stale);
        }
        self.check_local(now)
    }
    pub(in crate::unix) fn arm_get(
        &mut self,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        self.check_local(now)?;
        self.worker.action = Action::Get;
        self.worker.publication_turn = false;
        self.armed = true;
        Ok(())
    }
    /// Flow only. No eligibility or authority escapes this completion.
    pub(in crate::unix) fn complete_ack(
        mut self,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        self.check_local(now)?;
        self.worker.action = Action::Online;
        self.worker.heartbeat_at = next_heartbeat_at(Instant::now());
        self.completed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait_for(post: &HeartbeatPost) -> Result<HeartbeatResult, lomi_host_http::Error> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(result) = post.poll() {
                return result;
            }
            assert!(Instant::now() < until, "heartbeat helper never reported");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn inflight_post_stops_at_its_copied_deadline() {
        let post = HeartbeatPost::spawn(
            "test",
            Instant::now() + Duration::from_millis(20),
            |_, check| {
                loop {
                    if let Err(stop) = check() {
                        assert!(matches!(stop, lomi_host_http::BudgetStop::Deadline));
                        return Err(lomi_host_http::Error::Cancelled);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            },
        )
        .unwrap();
        assert!(matches!(
            wait_for(&post),
            Err(lomi_host_http::Error::Cancelled)
        ));
    }

    #[test]
    fn dropping_an_inflight_post_cancels_it_and_delivers_nothing() {
        let (stopped, observed) = std::sync::mpsc::channel();
        let post = HeartbeatPost::spawn(
            "test",
            Instant::now() + Duration::from_secs(30),
            move |_, check| {
                loop {
                    if let Err(stop) = check() {
                        stopped
                            .send(matches!(stop, lomi_host_http::BudgetStop::Cancelled))
                            .unwrap();
                        return Err(lomi_host_http::Error::Cancelled);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            },
        )
        .unwrap();
        assert!(post.poll().is_none());
        drop(post);
        assert!(observed.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn a_blocked_worker_recovers_only_after_its_backoff() {
        let mut worker = Worker::default();
        worker.action = Action::Blocked;
        worker.finish_operation();
        assert!(worker.is_blocked());
        // Stuck state recovers: no retry before the backoff, a fresh GET after it.
        worker.blocked_until = Some(Instant::now() + BLOCKED_RETRY);
        assert!(!worker.leave_blocked_if_due(Instant::now()));
        assert!(worker.is_blocked());
        assert!(worker.leave_blocked_if_due(Instant::now() + BLOCKED_RETRY));
        assert!(matches!(&worker.action, Action::Get));
    }

    #[test]
    fn heartbeat_cadence_leaves_an_eligibility_turn_after_completion() {
        let origin = Instant::now();

        let slow_request_started = origin;
        let slow_completion = slow_request_started + Duration::from_millis(1_100);
        let fast_next_turn = slow_completion + Duration::from_millis(1);
        assert!(slow_completion >= slow_request_started + Duration::from_secs(1));
        assert!(fast_next_turn < next_heartbeat_at(slow_completion).unwrap());

        let request_started = origin + Duration::from_secs(10);
        let response_completed = request_started + Duration::from_millis(900);
        let after_actor_wait = response_completed + Duration::from_millis(250);
        assert!(after_actor_wait >= request_started + Duration::from_secs(1));
        assert!(after_actor_wait < next_heartbeat_at(response_completed).unwrap());
    }
}
#[cfg(any(unix, windows))]
impl Drop for NormalPublicationObservation<'_, '_> {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        self.worker.normal_publication_origin = None;
        if !self.completed {
            self.worker.action = Action::Get;
            self.worker.heartbeat_observation = None;
            self.worker.heartbeat_deferral_attempt = None;
        }
    }
}
// END INACTIVE NORMAL PUBLICATION WORKER ORIGIN

#[cfg(any(unix, windows))]
impl NormalPublicationObservation<'_, '_> {
    pub(in crate::unix) fn complete_heartbeat_only(
        mut self,
        now: u64,
    ) -> Result<(), NormalPublicationOriginError> {
        self.check_local(now)?;
        self.worker.action = Action::Online;
        self.worker.heartbeat_at = next_heartbeat_at(Instant::now());
        self.completed = true;
        Ok(())
    }
}
