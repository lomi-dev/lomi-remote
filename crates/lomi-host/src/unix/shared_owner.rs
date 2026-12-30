//! Inactive ownership foundation. No production writer or Ready proof is wired.
//!
//! One Arc owns both synchronization domains. Only this module sees Store's
//! mutex; callers receive owned records or an operation-bound pending write.
use super::owner_domain::{
    self as domain, Intent, Operation, OwnerDomain, PendingWriter, StepError, StoreFailure,
    StoreView, WriterClass,
};
use lomi_host_store::{
    Admission, AuthorizationFenceReason, ExternalPermit, Identity, LoginIntent, OperationBinding,
};
use lomi_host_store::{
    AuthorizationState, HostSelfRetirementJournal, HostStore, ProjectRecord, StoreError,
    ValidatedProjectRoot, prepare_project_root,
};
use lomi_remote_protocol::ipc::LocalAuthConfiguration;
use lomi_remote_protocol::ipc::LocalStartMode;
use lomi_remote_protocol::ipc::{
    LocalPublicationState, LocalSharing, LocalWorkspaceConsentAuthorized,
    LocalWorkspacePublication, LocalWorkspaceRename,
};
use lomi_remote_protocol::{
    CapabilitySet, ConsumerAuthorizationId, DecimalU64, Effect, HostSelfRetirementBinding,
    OperationId, OperationReceipt, OperationResult, OperationState, TerminalContext, WorkspaceId,
    rpc::{HostProfile, WorkspaceState},
};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

#[path = "shared_owner/host_metadata.rs"]
pub(super) mod host_metadata;
#[path = "shared_owner/tunnel.rs"]
mod tunnel;
#[path = "shared_owner/workspace_removal.rs"]
mod workspace_removal;
pub(super) use host_metadata::suggested_host_display_name;
pub(super) use tunnel::TunnelView;
pub(super) use workspace_removal::{
    WorkspaceRemovalBeginFailure, WorkspaceRemovalBeginWrite, WorkspaceRemovalCheckpointWrite,
    WorkspaceRemovalCompletion, WorkspaceRemovalFinalizeWrite, WorkspaceRemovalUncertainWrite,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Error {
    Domain(domain::Error),
    Store(StoreError),
    UncertainStore(StoreError),
}
impl From<StepError<StoreError>> for Error {
    fn from(error: StepError<StoreError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => Self::Store(error),
        }
    }
}

/// Owned local data only. These snapshots cannot establish Domain Ready.
#[derive(Debug, Clone, Copy)]
pub(super) struct AuthStatusSnapshot {
    pub(super) authorization: AuthorizationState,
    pub(super) intent: Option<LoginIntent>,
    pub(super) deferred_intent: Option<LoginIntent>,
}
#[derive(Debug, Clone)]
pub(super) struct AuthSelectionSnapshot {
    pub(super) identity: Identity,
    pub(super) configuration: Option<LocalAuthConfiguration>,
    pub(super) verified_generation: Option<u64>,
}
#[derive(Debug, Clone, Copy)]
pub(super) struct AuthHistorySnapshot {
    pub(super) authorization: AuthorizationState,
    pub(super) cloud_may_exist: Option<bool>,
}

/// The auth/cloud worker's remote reads are observations, not requests for
/// authority: a Domain that is not Ready right now (fenced, mid-verify, a
/// writer in flight) is a state the worker itself resolves on its next step.
/// Denied would seal the worker for good, so report it as retryable Busy.
fn worker_observation<T>(result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(Error::Domain(domain::Error::Denied)) => Err(Error::Domain(domain::Error::Busy)),
        other => other,
    }
}

pub(super) struct SharedOwner {
    domain: Arc<OwnerDomain>,
    store: Arc<Mutex<HostStore>>,
}

impl SharedOwner {
    /// Called after exclusive startup, before handing this one Arc to workers.
    /// Durable verified state never initializes volatile Domain Ready.
    pub(super) fn new(mut store: HostStore) -> Result<Arc<Self>, StoreError> {
        let default_host_name =
            host_metadata::suggested_host_display_name(Some(store.identity().host_id));
        store.initialize_host_display_name(default_host_name)?;
        let generation = store.authorization_state()?.generation;
        Ok(Arc::new(Self {
            domain: Arc::new(OwnerDomain::new(generation)),
            store: Arc::new(Mutex::new(store)),
        }))
    }

    #[cfg(test)]
    pub(super) fn seed_test_ready(
        &self,
        operation: &Operation<'_>,
        auth: &lomi_host_auth::HostAuth<'_, dyn lomi_platform::secrets::SecretStorage + '_>,
    ) -> Result<(), Error> {
        if auth.status() != lomi_host_auth::Status::Ready {
            return Err(Error::Domain(domain::denied()));
        }
        let mut writer = self
            .domain
            .announce_worker_verification(operation)
            .map_err(Error::Domain)?;
        {
            let mut guard = writer
                .try_enter_worker_verification()
                .map_err(Error::Domain)?;
            let mut store = self.try_store()?;
            let generation = store
                .authorization_state()
                .map_err(Error::Store)?
                .generation;
            let scope = guard
                .prepare_worker_verification(generation, &store)
                .map_err(Error::from)?;
            guard
                .commit_verified(scope, || {
                    store.enable_authorization(generation)?;
                    Ok::<_, StoreError>(((), StoreView::read(&store)?))
                })
                .map_err(Error::from)?;
        }
        writer.finish().map_err(Error::Domain)
    }

    // These two helpers are private implementation details, never a public
    // callback/guard escape. Every caller enters Domain before trying Store.
    fn try_store(&self) -> Result<MutexGuard<'_, HostStore>, Error> {
        match self.store.try_lock() {
            Ok(store) => Ok(store),
            Err(TryLockError::WouldBlock) => Err(Error::Domain(domain::Error::Busy)),
            Err(TryLockError::Poisoned(_)) => Err(Error::Domain(domain::Error::Poisoned)),
        }
    }

    fn read<T>(
        &self,
        operation: &Operation<'_>,
        read: impl FnOnce(&HostStore) -> Result<T, StoreError>,
    ) -> Result<T, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = match self.try_store() {
            Ok(store) => store,
            Err(Error::Domain(domain::Error::Poisoned)) => {
                // Use the existing fail-closed read path; do not recover a
                // poisoned Store or expose its guard to the caller.
                let _ = guard.capture_local(|| Err::<(), _>(StoreError::Storage));
                return Err(Error::Domain(domain::Error::Poisoned));
            }
            Err(error) => return Err(error),
        };
        let mut result = None;
        let snapshot = guard.capture_local(|| {
            let value = read(&store);
            if let Err(error) = &value
                && !expected_workspace_rejection(*error)
            {
                return Err(*error);
            }
            result = Some(value);
            Ok(())
        })?;
        guard.validate(snapshot).map_err(Error::Domain)?;
        result
            .expect("successful capture runs read")
            .map_err(Error::Store)
    }

    pub(super) fn workspaces(
        &self,
        operation: &Operation<'_>,
    ) -> Result<Vec<ProjectRecord>, Error> {
        self.read(operation, HostStore::list_projects)
    }

    pub(super) fn workspace(
        &self,
        operation: &Operation<'_>,
        id: WorkspaceId,
    ) -> Result<ProjectRecord, Error> {
        self.read(operation, |store| store.workspace(id))
    }

    pub(super) fn shell_profiles(
        &self,
        operation: &Operation<'_>,
        id: WorkspaceId,
    ) -> Result<Vec<HostProfile>, Error> {
        self.read(operation, |store| store.shell_profiles(id))
    }

    /// Local publication diagnosis is a read-only observation. It deliberately
    /// does not capture remote authority or infer acknowledgement from consent.
    pub(super) fn workspace_publication(
        &self,
        operation: &Operation<'_>,
        id: WorkspaceId,
    ) -> Result<LocalWorkspacePublication, Error> {
        self.read(operation, |store| workspace_publication(store, id))
    }

    /// Local status remains available when remote authority has failed closed.
    pub(super) fn authorization_state(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthorizationState, Error> {
        self.read(operation, HostStore::authorization_state)
    }

    #[cfg(test)]
    pub(super) fn configure_auth_for_test(
        &self,
        configuration: &LocalAuthConfiguration,
    ) -> Result<(), Error> {
        self.try_store()?
            .configure_auth(configuration)
            .map_err(Error::Store)
    }

    #[cfg(test)]
    pub(super) fn hold_store_for_test(&self, barrier: Arc<std::sync::Barrier>) {
        let _store = self.store.lock().unwrap();
        barrier.wait();
        barrier.wait();
    }

    /// Identity alone is sufficient for future external provider/keychain
    /// configuration checks. Perform filesystem/provider I/O after this returns.
    pub(super) fn identity(&self, operation: &Operation<'_>) -> Result<Identity, Error> {
        self.read(operation, |store| Ok(store.identity().clone()))
    }

    pub(super) fn auth_status(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthStatusSnapshot, Error> {
        self.read(operation, |store| {
            Ok(AuthStatusSnapshot {
                authorization: store.authorization_state()?,
                intent: store.login_intent()?,
                deferred_intent: store.deferred_login_intent()?,
            })
        })
    }

    pub(super) fn auth_selection(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthSelectionSnapshot, Error> {
        self.read(operation, |store| {
            Ok(AuthSelectionSnapshot {
                identity: store.identity().clone(),
                configuration: store.auth_configuration()?,
                verified_generation: store.verified_authorization_generation()?,
            })
        })
    }

    pub(super) fn auth_history(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthHistorySnapshot, Error> {
        self.read(operation, |store| {
            Ok(AuthHistorySnapshot {
                authorization: store.authorization_state()?,
                cloud_may_exist: store.cloud_authorization_may_exist()?,
            })
        })
    }

    pub(super) fn host_self_retirement_journal(
        &self,
        operation: &Operation<'_>,
        generation: u64,
        configuration: &LocalAuthConfiguration,
    ) -> Result<Option<HostSelfRetirementJournal>, Error> {
        self.read(operation, |store| {
            store.host_self_retirement_journal(generation, configuration)
        })
    }

    pub(super) fn begin_host_self_retirement<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
        configuration: LocalAuthConfiguration,
        binding: HostSelfRetirementBinding,
        operation_id: OperationId,
        now: u64,
    ) -> Result<HostSelfRetirementWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| {
                store.prepare_host_self_retirement(
                    generation,
                    &configuration,
                    binding.clone(),
                    operation_id,
                    now,
                )
            },
            expected_auth_generation,
        )
        .map(HostSelfRetirementWrite)
    }

    /// A fresh Domain gate as well as the current durable authorization view.
    /// No Store row, cached bool or returned DTO can mint Ready through this API.
    pub(super) fn remote_fence_failed(&self) -> bool {
        self.domain.remote_failed()
    }
    pub(super) fn try_reset_failed_remote(&self, operation: &Operation<'_>) -> Result<bool, Error> {
        self.domain
            .try_reset_failed_remote(operation)
            .map_err(Error::Domain)
    }
    pub(super) fn remote_authorization(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthorizationState, Error> {
        worker_observation(self.remote_authorization_checked(operation))
    }

    fn remote_authorization_checked(
        &self,
        operation: &Operation<'_>,
    ) -> Result<AuthorizationState, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = match self.try_store() {
            Ok(store) => store,
            Err(Error::Domain(domain::Error::Poisoned)) => {
                let _ = guard.capture_local(|| Err::<(), _>(StoreError::Storage));
                return Err(Error::Domain(domain::Error::Poisoned));
            }
            Err(error) => return Err(error),
        };
        let mut state = None;
        let snapshot = guard.capture_remote(|| {
            state = Some(store.authorization_state()?);
            StoreView::read(&store)
        })?;
        guard.validate(snapshot).map_err(Error::Domain)?;
        Ok(state.expect("successful capture reads authorization"))
    }

    pub(super) fn begin_share<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        id: WorkspaceId,
        expected_fence: u64,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(operation, WorkspaceChange::Share(id, expected_fence))
    }

    pub(super) fn begin_share_if_authorized<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        authorization: LocalWorkspaceConsentAuthorized,
        expected_fence: u64,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(
            operation,
            WorkspaceChange::ShareAuthorized(authorization, expected_fence),
        )
    }

    pub(super) fn begin_unshare<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        id: WorkspaceId,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(operation, WorkspaceChange::Unshare(id))
    }

    pub(super) fn begin_unshare_if_authorized<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        authorization: LocalWorkspaceConsentAuthorized,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(operation, WorkspaceChange::UnshareAuthorized(authorization))
    }

    pub(super) fn begin_rename_project<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        rename: LocalWorkspaceRename,
    ) -> Result<WorkspaceRenameWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| {
                store.rename_project(rename.workspace_id, &rename.expected_name, &rename.name)
            },
            expected_workspace_rejection,
        )
        .map(WorkspaceRenameWrite)
    }

    pub(super) fn begin_remove_workspace<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        id: WorkspaceId,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(operation, WorkspaceChange::Remove(id))
    }

    fn begin_workspace_write<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        change: WorkspaceChange,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        // Workspace consent is a shared local fact, not a global auth fence.
        // In particular unshare must not strand unrelated login generations.
        let pending = self
            .domain
            .announce(operation, WriterClass::Shared, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(WorkspaceWrite {
            owner: self,
            pending: Some(pending),
            change,
        })
    }
}

#[derive(Clone)]
enum WorkspaceChange {
    Share(WorkspaceId, u64),
    ShareAuthorized(LocalWorkspaceConsentAuthorized, u64),
    Unshare(WorkspaceId),
    UnshareAuthorized(LocalWorkspaceConsentAuthorized),
    Remove(WorkspaceId),
}

/// This classification is limited to the three transactional methods above.
/// Their ordinary conflicts/capacity rejection roll back before commit. It is
/// not a global policy for auth, provider publication, schema or backup errors.
fn expected_workspace_rejection(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy
            | StoreError::Invalid
            | StoreError::NotFound
            | StoreError::RevisionConflict
            | StoreError::IdempotencyConflict
            | StoreError::ResourceExhausted
            | StoreError::NativeWriterBusy
            | StoreError::Fenced
            | StoreError::AlreadyStarted
    )
}

fn workspace_publication(
    store: &HostStore,
    workspace_id: WorkspaceId,
) -> Result<LocalWorkspacePublication, StoreError> {
    let project = store.workspace_publication_record(workspace_id)?;
    let authorization = store.authorization_state()?;
    let identity = store.identity().host_id;
    let mut publication = LocalPublicationState::Unknown;

    let pending_host = store.pending_host_publication()?.is_some();
    let pending_workspace = !store.pending_publications()?.is_empty();
    if pending_host || pending_workspace {
        publication = LocalPublicationState::Pending;
    } else if !authorization.locked
        && !authorization.pending_cloud_revoke
        && store.verified_authorization_generation()? == Some(authorization.generation)
        && let Some(origin) = store
            .auth_configuration()?
            .and_then(|configuration| configuration.remote_api_origin)
    {
        let scope =
            match store.cloud_runtime_scope(authorization.generation, origin.as_str().to_owned()) {
                Ok(scope) => Some(scope),
                Err(StoreError::Busy | StoreError::Fenced | StoreError::Invalid) => None,
                Err(error) => return Err(error),
            };
        if let Some(scope) = scope {
            let state = match store.cloud_runtime_reconciliation_state(&scope) {
                Ok(state) => state,
                Err(StoreError::Busy | StoreError::Fenced | StoreError::RevisionConflict) => None,
                Err(error) => return Err(error),
            };
            if let Some(state) = state.filter(|state| state.scope == scope) {
                let acknowledged = match store.acknowledged_host_publication(&state) {
                    Ok(acknowledged) => acknowledged,
                    Err(StoreError::Busy | StoreError::Fenced | StoreError::RevisionConflict) => {
                        None
                    }
                    Err(error) => return Err(error),
                };
                if let Some(acknowledged) = acknowledged.filter(|ack| ack.state == state) {
                    let current = match current_publication_workspaces(store) {
                        Ok(current) => current,
                        Err(
                            StoreError::Busy
                            | StoreError::Fenced
                            | StoreError::NativeWriterBusy
                            | StoreError::RevisionConflict,
                        ) => None,
                        Err(error) => return Err(error),
                    };
                    if current.is_some_and(|current| current == acknowledged.workspaces) {
                        publication = LocalPublicationState::Acknowledged;
                    }
                }
            }
        }
    }

    Ok(LocalWorkspacePublication {
        host_id: identity,
        workspace_id,
        auth_generation: DecimalU64(authorization.generation),
        consent: if project.consent {
            LocalSharing::Enabled
        } else {
            LocalSharing::Disabled
        },
        publication,
    })
}

/// Build the current exact whole-host membership without invoking a provider.
/// An inconsistent projection is not evidence of acknowledgement.
fn current_publication_workspaces(
    store: &HostStore,
) -> Result<Option<lomi_remote_protocol::http::PublicationWorkspaces>, StoreError> {
    use lomi_remote_protocol::http::{
        PublicationTerminals, PublicationWorkspaces, PublishedTerminal, PublishedWorkspace,
    };
    use lomi_remote_protocol::rpc::{PaneState, TerminalLayout};

    // Every shared workspace carries the pairing access (spec §6); none without access.
    let capabilities = super::pairing::live(store.pair_state()?)
        .and_then(|pair| pair.outgoing)
        .map(|access| access.capabilities().clone());
    let mut workspaces = Vec::new();
    for project in store
        .list_projects()?
        .into_iter()
        .filter(|project| project.consent)
    {
        let descriptors = store.terminal_descriptors(project.state.context.workspace_id)?;
        let running_descriptors = descriptors
            .iter()
            .filter(|descriptor| descriptor.status == lomi_host_store::TerminalStatus::Running)
            .count();
        let mut layouts = project
            .state
            .tabs
            .0
            .iter()
            .map(|tab| &tab.layout)
            .collect::<Vec<_>>();
        let mut terminals = Vec::new();
        while let Some(layout) = layouts.pop() {
            match layout {
                TerminalLayout::Split { first, second, .. } => {
                    layouts.push(first);
                    layouts.push(second);
                }
                TerminalLayout::Pane { pane } if pane.state == PaneState::Running => {
                    let Some(session) = pane.session.as_ref() else {
                        return Ok(None);
                    };
                    if session.workspace != project.state.context
                        || session.pane_id != pane.pane_id
                        || descriptors
                            .iter()
                            .filter(|descriptor| {
                                descriptor.pane_id == pane.pane_id
                                    && descriptor.status == lomi_host_store::TerminalStatus::Running
                            })
                            .count()
                            != 1
                    {
                        return Ok(None);
                    }
                    terminals.push(PublishedTerminal {
                        pane_id: pane.pane_id,
                        session_id: session.session_id,
                        session_epoch: session.session_epoch,
                    });
                }
                TerminalLayout::Pane { .. } => {}
            }
        }
        if terminals.len() != running_descriptors {
            return Ok(None);
        }
        terminals.sort_by_key(|terminal| terminal.pane_id);
        let terminals = match PublicationTerminals::try_from(terminals) {
            Ok(terminals) => terminals,
            Err(_) => return Ok(None),
        };
        workspaces.push(PublishedWorkspace {
            workspace_id: project.state.context.workspace_id,
            workspace_epoch: project.state.context.workspace_epoch,
            terminals,
            capabilities: capabilities.clone(),
        });
    }
    Ok(PublicationWorkspaces::try_from(workspaces).ok())
}

#[must_use]
pub(super) struct WorkspaceWrite<'d, 'o> {
    owner: &'d SharedOwner,
    pending: Option<PendingWriter<'d, 'o>>,
    change: WorkspaceChange,
}

impl WorkspaceWrite<'_, '_> {
    /// Busy retains the SAME announcement, Operation and absolute deadline.
    /// All other results consume the turn. No replacement context is accepted.
    pub(super) fn try_commit(&mut self) -> Result<u64, Error> {
        let result = self.try_phase();
        if matches!(
            result,
            Err(Error::Domain(domain::Error::Busy)) | Err(Error::Store(StoreError::Busy))
        ) {
            return result;
        }
        if let Some(pending) = self.pending.take() {
            match result {
                Ok(value) => {
                    pending.finish().map_err(Error::Domain)?;
                    return Ok(value);
                }
                Err(_) => {
                    // Expected source rejection is a completed turn. An
                    // uncertain error already made finish fail closed. Preserve
                    // the original source error rather than hide it with Drop.
                    let _ = pending.finish();
                }
            }
        }
        result
    }

    fn try_phase(&mut self) -> Result<u64, Error> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let change = self.change.clone();
        guard
            .commit_classified(|| {
                let result = match change {
                    WorkspaceChange::Share(id, fence) => store.share(id, fence),
                    WorkspaceChange::ShareAuthorized(authorization, fence) => {
                        store.share_if_authorized(&authorization, fence)
                    }
                    WorkspaceChange::Unshare(id) => store.unshare(id),
                    WorkspaceChange::UnshareAuthorized(authorization) => {
                        store.unshare_if_authorized(&authorization)
                    }
                    WorkspaceChange::Remove(id) => store.remove_project(id),
                };
                if let Err(error) = result
                    && !expected_workspace_rejection(error)
                {
                    return Err(StoreFailure::Uncertain(Error::UncertainStore(error)));
                }
                // Read this view even after a definite rejected transaction. Failure
                // to establish the post-state is uncertain and closes remote access.
                let view = StoreView::read(&store)
                    .map_err(|error| StoreFailure::Uncertain(Error::UncertainStore(error)))?;
                match result {
                    Ok(value) => Ok((value, view)),
                    Err(error) if expected_workspace_rejection(error) => {
                        Err(StoreFailure::Expected(Error::Store(error), view))
                    }
                    Err(error) => Err(StoreFailure::Uncertain(Error::UncertainStore(error))),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => error,
            })
    }
}

// Only named constructors below can put a Store action in this private turn.
// No caller-supplied closure, Store reference or guard crosses the API boundary.
type StoreAction<'d, T> = Box<dyn FnMut(&mut HostStore) -> Result<T, StoreError> + 'd>;

struct StoreTurn<'d, 'o, T> {
    owner: &'d SharedOwner,
    pending: Option<PendingWriter<'d, 'o>>,
    action: StoreAction<'d, T>,
    expected: fn(StoreError) -> bool,
}
impl<T> StoreTurn<'_, '_, T> {
    fn try_commit(&mut self) -> Result<T, Error> {
        let result = self.try_phase();
        if matches!(
            result,
            Err(Error::Domain(domain::Error::Busy)) | Err(Error::Store(StoreError::Busy))
        ) {
            return result;
        }
        match (self.pending.take(), result) {
            (Some(pending), Ok(value)) => {
                pending.finish().map_err(Error::Domain)?;
                Ok(value)
            }
            (Some(pending), Err(error)) => {
                let _ = pending.finish();
                Err(error)
            }
            (None, result) => result,
        }
    }
    fn try_phase(&mut self) -> Result<T, Error> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let action = &mut self.action;
        let expected = self.expected;
        guard
            .commit_classified(|| {
                let result = action(&mut store);
                if let Err(error) = &result
                    && !expected(*error)
                {
                    return Err(StoreFailure::Uncertain(Error::UncertainStore(*error)));
                }
                let view = StoreView::read(&store)
                    .map_err(|error| StoreFailure::Uncertain(Error::UncertainStore(error)))?;
                match result {
                    Ok(value) => Ok((value, view)),
                    Err(error) => Err(StoreFailure::Expected(Error::Store(error), view)),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => error,
            })
    }
}

// A named wrapper exposes only try_commit; the generic Store turn stays private.
macro_rules! named_turn {
    ($name:ident, $result:ty) => {
        #[must_use]
        pub(super) struct $name<'d, 'o>(StoreTurn<'d, 'o, $result>);
        impl $name<'_, '_> {
            pub(super) fn try_commit(&mut self) -> Result<$result, Error> {
                self.0.try_commit()
            }
        }
    };
}
named_turn!(LoginBeginWrite, LoginIntent);
named_turn!(AuthorizationClockWrite, u64);
named_turn!(CloudPossibleWrite, ());
named_turn!(AuthorizationSuspendWrite, AuthorizationState);
named_turn!(LocalLogoutWrite, AuthorizationState);
named_turn!(CloudRevokeAckWrite, AuthorizationState);
named_turn!(LocalLogoutAckWrite, AuthorizationState);
named_turn!(AuthorizationSealWrite, ());
named_turn!(CleanShutdownWrite, ());
named_turn!(HostSelfRetirementWrite, HostSelfRetirementJournal);
named_turn!(AddProjectWrite, ProjectRecord);
named_turn!(WorkspaceRenameWrite, ProjectRecord);
named_turn!(ShellProfileWrite, ());
named_turn!(SetupStartModeWrite, ());
named_turn!(HostNameWrite, lomi_remote_protocol::ipc::LocalHostName);
named_turn!(ExternalAdmissionWrite, Admission);
/// Retains the actual accepted -> running result before fallible postchecks.
/// A saved permit after error is reconciliation data, never permission to run
/// an OS effect under the failed original Operation.
#[must_use]
pub(super) struct ExternalStartWrite<'d, 'o> {
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    binding: &'d OperationBinding,
    pending: Option<PendingWriter<'d, 'o>>,
    started: Option<ExternalPermit>,
    terminal: Option<Error>,
}

impl ExternalStartWrite<'_, '_> {
    pub(super) fn try_commit(&mut self) -> Result<ExternalPermit, Error> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        let result = self.try_phase();
        if self.started.is_none()
            && let Err(
                error @ (Error::Domain(domain::Error::Busy) | Error::Store(StoreError::Busy)),
            ) = result
        {
            return Err(error);
        }
        if let Err(error) = result {
            // A post-success Busy cannot replay the start or masquerade as a
            // phase still waiting to execute. Keep its actual permit for take.
            let error = if self.started.is_some()
                && matches!(
                    error,
                    Error::Domain(domain::Error::Busy) | Error::Store(StoreError::Busy)
                ) {
                Error::UncertainStore(StoreError::Busy)
            } else {
                error
            };
            self.terminal = Some(error);
            if self.started.is_none()
                && let Some(pending) = self.pending.take()
            {
                let _ = pending.finish();
            }
            return Err(error);
        }
        if let Some(pending) = self.pending.take()
            && let Err(error) = pending.finish()
        {
            let error = Error::Domain(error);
            self.terminal = Some(error);
            return Err(error);
        }
        self.started
            .take()
            .ok_or(Error::Domain(domain::Error::Stale))
    }
    /// Error-only, move-once handoff to a slot reserved BEFORE admission/start.
    /// This does not check/renew authority and must not authorize an OS effect.
    pub(super) fn take_started_permit(&mut self) -> Option<ExternalPermit> {
        self.terminal?;
        let permit = self.started.take()?;
        if let Some(pending) = self.pending.take() {
            let _ = pending.finish();
        }
        Some(permit)
    }
    fn try_phase(&mut self) -> Result<(), Error> {
        if self.started.is_some() {
            return Err(Error::Domain(domain::Error::Stale));
        }
        self.operation.check().map_err(Error::Domain)?;
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let started = &mut self.started;
        let binding = self.binding;
        guard
            .commit_classified(|| {
                let result = store.start_external(binding);
                // Move the real permit into the retained turn BEFORE any operation,
                // view, Domain observation, or finish check can fail.
                let result = match result {
                    Ok(permit) => {
                        *started = Some(permit);
                        Ok(())
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = &result
                    && !expected_start(*error)
                {
                    return Err(StoreFailure::Uncertain(Error::UncertainStore(*error)));
                }
                let view = StoreView::read(&store)
                    .map_err(|error| StoreFailure::Uncertain(Error::UncertainStore(error)))?;
                match result {
                    Ok(()) => Ok(((), view)),
                    Err(error) => Err(StoreFailure::Expected(Error::Store(error), view)),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => error,
            })
    }
}

named_turn!(ExternalCompletionWrite, OperationReceipt);
named_turn!(RemoteNamespacePreparationWrite, ());
named_turn!(CancellationWrite, Option<OperationReceipt>);
named_turn!(TerminalTransitionWrite, bool);

/// Generation-conditional fence. Only this named turn can arm a rejection
/// after checking Store under the same uninterrupted Domain -> Store locks.
#[must_use]
pub(super) struct AuthorityRejectionWrite<'d, 'o> {
    owner: &'d SharedOwner,
    pending: Option<PendingWriter<'d, 'o>>,
    expected_generation: u64,
}
impl AuthorityRejectionWrite<'_, '_> {
    pub(super) fn try_commit(&mut self) -> Result<AuthorizationState, Error> {
        let result = self.try_phase();
        if matches!(
            result,
            Err(Error::Domain(domain::Error::Busy)) | Err(Error::Store(StoreError::Busy))
        ) {
            return result;
        }
        match (self.pending.take(), result) {
            (Some(pending), Ok(value)) => {
                pending.finish().map_err(Error::Domain)?;
                Ok(value)
            }
            (Some(pending), Err(error)) => {
                let _ = pending.finish();
                Err(error)
            }
            (None, result) => result,
        }
    }

    fn try_phase(&mut self) -> Result<AuthorizationState, Error> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let checked = match store.authorization_state() {
            Ok(state) if state.generation == self.expected_generation => {
                guard
                    .arm_authority_rejection(self.expected_generation)
                    .map_err(Error::Domain)?;
                Ok(())
            }
            Ok(_) => Err(StoreError::Fenced),
            Err(error) => Err(error),
        };
        guard
            .commit_classified(|| {
                let result = checked.and_then(|()| {
                    store.fence_authorization(AuthorizationFenceReason::AuthorityRejected)
                });
                if let Err(error) = result
                    && !expected_authority_rejection(error)
                {
                    return Err(StoreFailure::Uncertain(Error::UncertainStore(error)));
                }
                // Busy may have sealed Store; capture/observe its actual locked
                // post-state before preserving the source error and pending token.
                let view = StoreView::read(&store)
                    .map_err(|error| StoreFailure::Uncertain(Error::UncertainStore(error)))?;
                match result {
                    Ok(value) => Ok((value, view)),
                    Err(error) => Err(StoreFailure::Expected(Error::Store(error), view)),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => error,
            })
    }
}

/// Credential-specific generation/configuration fence. The exact selected
/// configuration and captured generation are checked under Domain -> Store
/// before the rejection is armed, then the Store records its deferred intent
/// marker in the same classified write.
#[must_use]
pub(super) struct CredentialRejectionWrite<'d, 'o> {
    owner: &'d SharedOwner,
    pending: Option<PendingWriter<'d, 'o>>,
    expected_generation: u64,
    expected_configuration: LocalAuthConfiguration,
}
impl CredentialRejectionWrite<'_, '_> {
    pub(super) fn try_commit(&mut self) -> Result<AuthorizationState, Error> {
        let result = self.try_phase();
        if matches!(
            result,
            Err(Error::Domain(domain::Error::Busy)) | Err(Error::Store(StoreError::Busy))
        ) {
            return result;
        }
        match (self.pending.take(), result) {
            (Some(pending), Ok(value)) => {
                pending.finish().map_err(Error::Domain)?;
                Ok(value)
            }
            (Some(pending), Err(error)) => {
                let _ = pending.finish();
                Err(error)
            }
            (None, result) => result,
        }
    }

    fn try_phase(&mut self) -> Result<AuthorizationState, Error> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let checked = match store.authorization_state() {
            Ok(state) if state.generation == self.expected_generation => {
                match store.auth_configuration() {
                    Ok(Some(configuration)) if configuration == self.expected_configuration => {
                        guard
                            .arm_authority_rejection(self.expected_generation)
                            .map_err(Error::Domain)?;
                        Ok(())
                    }
                    Ok(_) => Err(StoreError::Fenced),
                    Err(error) => Err(error),
                }
            }
            Ok(_) => Err(StoreError::Fenced),
            Err(error) => Err(error),
        };
        guard
            .commit_classified(|| {
                let result = checked.and_then(|()| {
                    store.fence_rejected_credentials(
                        self.expected_generation,
                        &self.expected_configuration,
                    )
                });
                if let Err(error) = result
                    && !expected_authority_rejection(error)
                {
                    return Err(StoreFailure::Uncertain(Error::UncertainStore(error)));
                }
                let view = StoreView::read(&store)
                    .map_err(|error| StoreFailure::Uncertain(Error::UncertainStore(error)))?;
                match result {
                    Ok(value) => Ok((value, view)),
                    Err(error) => Err(StoreFailure::Expected(Error::Store(error), view)),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => error,
            })
    }
}

// These lists describe definite transaction rollbacks for each concrete method.
// Unexpected Invalid/capacity errors from terminal-transition/cancel internals
// are not generalized into harmless rejections.
// Only known pre-commit project capacity/validation failures are definite.
fn expected_add_project(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy
            | StoreError::Invalid
            | StoreError::IdempotencyConflict
            | StoreError::ResourceExhausted
    )
}
fn expected_admission(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy
            | StoreError::Invalid
            | StoreError::NotFound
            | StoreError::RevisionConflict
            | StoreError::IdempotencyConflict
            | StoreError::ResourceExhausted
    )
}
fn expected_start(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy
            | StoreError::NotFound
            | StoreError::AlreadyStarted
            | StoreError::Fenced
            | StoreError::NativeWriterBusy
            | StoreError::RevisionConflict
            | StoreError::IdempotencyConflict
    )
}
fn expected_completion(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy
            | StoreError::Invalid
            | StoreError::NotFound
            | StoreError::AlreadyStarted
            | StoreError::ResourceExhausted
            | StoreError::IdempotencyConflict
    )
}
fn expected_cancellation(error: StoreError) -> bool {
    matches!(error, StoreError::Busy | StoreError::Fenced)
}
fn expected_terminal_transition(error: StoreError) -> bool {
    error == StoreError::Busy
}

fn expected_login_begin(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Busy | StoreError::Invalid | StoreError::Fenced
    )
}
fn expected_auth_generation(error: StoreError) -> bool {
    matches!(error, StoreError::Busy | StoreError::Fenced)
}
fn expected_auth_fence(error: StoreError) -> bool {
    matches!(error, StoreError::Busy | StoreError::ResourceExhausted)
}
fn expected_authority_rejection(error: StoreError) -> bool {
    expected_auth_fence(error) || error == StoreError::Fenced
}
fn expected_auth_clock(error: StoreError) -> bool {
    error == StoreError::Busy
}
fn expected_seal(_error: StoreError) -> bool {
    false
}
fn never_expected_store_error(_error: StoreError) -> bool {
    false
}

impl SharedOwner {
    fn begin_store_turn<'d, 'o, T>(
        &'d self,
        operation: &'o Operation<'o>,
        action: impl FnMut(&mut HostStore) -> Result<T, StoreError> + 'd,
        expected: fn(StoreError) -> bool,
    ) -> Result<StoreTurn<'d, 'o, T>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Shared,
            Intent::Mutation,
            action,
            expected,
        )
    }

    // Private classes/intents are selected only by named constructors, never by
    // a caller-supplied callback or returned Store/Domain guard.
    fn begin_classified_store_turn<'d, 'o, T>(
        &'d self,
        operation: &'o Operation<'o>,
        class: WriterClass,
        intent: Intent,
        action: impl FnMut(&mut HostStore) -> Result<T, StoreError> + 'd,
        expected: fn(StoreError) -> bool,
    ) -> Result<StoreTurn<'d, 'o, T>, Error> {
        let pending = self
            .domain
            .announce(operation, class, intent)
            .map_err(Error::Domain)?;
        Ok(StoreTurn {
            owner: self,
            pending: Some(pending),
            action: Box::new(action),
            expected,
        })
    }

    // All adapters below are NON-READY primitives. Acknowledgements require a
    // future worker to join the exact pending generation with actual provider
    // results; these APIs do not verify a remote acknowledgement's authority.
    pub(super) fn begin_login<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        operation_id: OperationId,
        expected_configuration: LocalAuthConfiguration,
        expected_generation: u64,
    ) -> Result<LoginBeginWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| {
                if store.authorization_state()?.generation != expected_generation
                    || store.auth_configuration()?.as_ref() != Some(&expected_configuration)
                {
                    return Err(StoreError::Fenced);
                }
                store.begin_login(operation_id)
            },
            expected_login_begin,
        )
        .map(LoginBeginWrite)
    }

    /// This standalone clock turn cannot follow a provider response inside a
    /// future verification flow: it would stale that verification scope. Such
    /// a concrete verify turn must persist the post-response clock with its
    /// original scope. No verification/Ready transition is implemented here.
    pub(super) fn begin_observe_authorization_clock<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        now: u64,
    ) -> Result<AuthorizationClockWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| store.observe_authorization_clock(now),
            expected_auth_clock,
        )
        .map(AuthorizationClockWrite)
    }

    pub(super) fn begin_mark_cloud_authorization_possible<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
    ) -> Result<CloudPossibleWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| store.mark_cloud_authorization_possible(generation),
            expected_auth_generation,
        )
        .map(CloudPossibleWrite)
    }

    pub(super) fn begin_suspend_authorization<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
    ) -> Result<AuthorizationSuspendWrite<'d, 'o>, Error> {
        // Suspension permits a fresh same-generation scope; it is not a fence.
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| store.suspend_authorization(generation),
            expected_auth_generation,
        )
        .map(AuthorizationSuspendWrite)
    }

    pub(super) fn begin_settle_revoked_authorization<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
    ) -> Result<AuthorizationSuspendWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| store.settle_revoked_authorization(generation),
            expected_auth_generation,
        )
        .map(AuthorizationSuspendWrite)
    }

    pub(super) fn begin_local_logout<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
    ) -> Result<LocalLogoutWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Shared,
            Intent::FenceRemote,
            |store| store.fence_authorization(AuthorizationFenceReason::LocalLogout),
            expected_auth_fence,
        )
        .map(LocalLogoutWrite)
    }

    pub(super) fn begin_authority_rejection<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        expected_generation: u64,
    ) -> Result<AuthorityRejectionWrite<'d, 'o>, Error> {
        // A delayed rejection must not fence the currently active generation.
        // Shared pending blocks new remote effects before the exact locked check.
        let pending = self
            .domain
            .announce(operation, WriterClass::Shared, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(AuthorityRejectionWrite {
            owner: self,
            pending: Some(pending),
            expected_generation,
        })
    }

    pub(super) fn begin_credential_rejection<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        expected_generation: u64,
        expected_configuration: LocalAuthConfiguration,
    ) -> Result<CredentialRejectionWrite<'d, 'o>, Error> {
        let pending = self
            .domain
            .announce(operation, WriterClass::Shared, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(CredentialRejectionWrite {
            owner: self,
            pending: Some(pending),
            expected_generation,
            expected_configuration,
        })
    }

    pub(super) fn begin_acknowledge_authorization_revoke<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
    ) -> Result<CloudRevokeAckWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| store.acknowledge_authorization_revoke(generation),
            expected_auth_generation,
        )
        .map(CloudRevokeAckWrite)
    }

    pub(super) fn begin_acknowledge_local_authorization_logout<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        generation: u64,
        expected_configuration: Option<LocalAuthConfiguration>,
    ) -> Result<LocalLogoutAckWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            move |store| {
                store.acknowledge_local_authorization_logout(
                    generation,
                    expected_configuration.as_ref(),
                )
            },
            expected_auth_generation,
        )
        .map(LocalLogoutAckWrite)
    }

    pub(super) fn begin_seal_authorization<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
    ) -> Result<AuthorizationSealWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Remote,
            Intent::Mutation,
            |store| {
                store.seal_authorization();
                Ok(())
            },
            expected_seal,
        )
        .map(AuthorizationSealWrite)
    }

    pub(super) fn begin_record_clean_shutdown<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
    ) -> Result<CleanShutdownWrite<'d, 'o>, Error> {
        self.begin_classified_store_turn(
            operation,
            WriterClass::Shared,
            Intent::Mutation,
            HostStore::record_clean_shutdown,
            expected_terminal_transition,
        )
        .map(CleanShutdownWrite)
    }

    pub(super) fn begin_save_local_start_mode<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        mode: LocalStartMode,
    ) -> Result<SetupStartModeWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.save_local_start_mode(mode),
            never_expected_store_error,
        )
        .map(SetupStartModeWrite)
    }

    /// Prepare the root with neither Domain nor Store held, then announce the
    /// SQL-only turn. Busy retries retain this turn's original Operation/token.
    pub(super) fn begin_add_project<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        root: &std::path::Path,
        name: lomi_remote_protocol::rpc::DisplayText,
    ) -> Result<AddProjectWrite<'d, 'o>, Error> {
        operation.check().map_err(Error::Domain)?;
        let prepared = prepare_project_root(root);
        self.begin_prepared_project(operation, prepared, name)
    }

    fn begin_prepared_project<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        prepared: Result<ValidatedProjectRoot, StoreError>,
        name: lomi_remote_protocol::rpc::DisplayText,
    ) -> Result<AddProjectWrite<'d, 'o>, Error> {
        // Check even on preparation failure: blocking filesystem work does not
        // create a replacement deadline or mask observed cancellation/expiry.
        operation.check().map_err(Error::Domain)?;
        let prepared = prepared.map_err(Error::Store)?;
        self.begin_store_turn(
            operation,
            move |store| store.insert_prepared_project(&prepared, name.clone()),
            expected_add_project,
        )
        .map(AddProjectWrite)
    }

    pub(super) fn begin_import_workspace<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        root: &std::path::Path,
        name: lomi_remote_protocol::rpc::DisplayText,
        workspace_id: WorkspaceId,
    ) -> Result<AddProjectWrite<'d, 'o>, Error> {
        operation.check().map_err(Error::Domain)?;
        let prepared = prepare_project_root(root);
        operation.check().map_err(Error::Domain)?;
        let prepared = prepared.map_err(Error::Store)?;
        self.begin_store_turn(
            operation,
            move |store| store.import_prepared_workspace(&prepared, name.clone(), workspace_id),
            expected_add_project,
        )
        .map(AddProjectWrite)
    }

    pub(super) fn begin_register_shell_profile<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        profile: lomi_remote_protocol::ipc::LocalShellProfileRegister,
    ) -> Result<ShellProfileWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.register_shell_profile(profile.clone()),
            expected_admission,
        )
        .map(ShellProfileWrite)
    }

    /// Native bookkeeping uses Store serialization directly. It must not issue
    /// a Domain authority ticket when registration/check/denial is metadata-only;
    /// the durable SQLite writer barrier arbitrates native-vs-remote effects.
    fn native_store<T>(
        &self,
        operation: &Operation<'_>,
        action: impl FnOnce(&mut HostStore) -> Result<T, StoreError>,
    ) -> Result<T, Error> {
        operation.check().map_err(Error::Domain)?;
        let mut store = self.try_store()?;
        operation.check().map_err(Error::Domain)?;
        action(&mut store).map_err(Error::Store)
    }

    pub(super) fn native_intent(
        &self,
        operation: &Operation<'_>,
        request: lomi_remote_protocol::ipc::NativeIntentRequest,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<lomi_remote_protocol::ipc::NativeIntentId, Error> {
        self.native_store(operation, |store| {
            store.register_native_intent(&request, connection)
        })
    }

    pub(super) fn native_acknowledge(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<(), Error> {
        self.native_store(operation, |store| {
            store.acknowledge_native_intent(intent_id)
        })
    }

    pub(super) fn native_bind_preflight(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
        store_root: &str,
        parent_operation_id: &str,
    ) -> Result<Option<lomi_remote_protocol::ipc::NativeLease>, Error> {
        self.native_store(operation, |store| {
            store.native_bind_preflight(intent_id, connection, store_root, parent_operation_id)
        })
    }

    pub(super) fn reject_unbound_native_intent(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<(), Error> {
        self.native_store(operation, |store| {
            store.reject_unbound_native_intent(intent_id, connection)
        })
    }

    pub(super) fn native_bind_registered(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
        store_root: &str,
        parent_operation_id: &str,
        binding_json: &str,
        runtime_descriptor_json: &str,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.bind_registered_native_intent(
                intent_id,
                connection,
                store_root,
                parent_operation_id,
                binding_json,
                runtime_descriptor_json,
            )
        })
    }

    pub(super) fn native_quarantine_for_verification(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<
        (
            lomi_remote_protocol::ipc::NativeLease,
            Option<lomi_host_store::NativeEvidenceBinding>,
        ),
        Error,
    > {
        self.native_store(operation, |store| {
            store.quarantine_native_intent_for_verification(intent_id)
        })
    }

    pub(super) fn native_finish_verified(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        binding_sha256: &str,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.finish_native_intent_if_binding_matches(intent_id, binding_sha256)
        })
    }

    pub(super) fn native_acquire(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.acquire_native_intent(intent_id, connection)
        })
    }

    pub(super) fn native_check(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.check_native_intent(intent_id, connection)
        })
    }

    pub(super) fn native_renew(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.renew_native_intent(intent_id, connection)
        })
    }

    pub(super) fn native_request_finish(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| {
            store.request_finish_native_intent(intent_id)
        })
    }

    pub(super) fn native_reconcile(
        &self,
        operation: &Operation<'_>,
        intent_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_remote_protocol::ipc::NativeLease, Error> {
        self.native_store(operation, |store| store.reconcile_native_intent(intent_id))
    }

    pub(super) fn native_connection_lost(
        &self,
        operation: &Operation<'_>,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<(), Error> {
        self.native_store(operation, |store| {
            store.quarantine_native_connection(connection)
        })
    }

    pub(super) fn native_editor_stage(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        byte_length: u64,
        content_sha256: &str,
    ) -> Result<lomi_host_store::NativeEditorStageRegistration, Error> {
        self.native_store(operation, |store| {
            store.register_native_editor_stage(operation_id, byte_length, content_sha256)
        })
    }

    pub(super) fn native_editor_expire_stages(
        &self,
    ) -> Result<Vec<lomi_remote_protocol::ipc::NativeIntentId>, Error> {
        let mut store = self.try_store()?;
        store.expire_native_editor_stages().map_err(Error::Store)
    }

    pub(super) fn native_editor_ack_stage_cleanup(
        &self,
        operation_ids: &[lomi_remote_protocol::ipc::NativeIntentId],
    ) -> Result<(), Error> {
        let mut store = self.try_store()?;
        store
            .acknowledge_native_editor_stage_cleanup(operation_ids)
            .map_err(Error::Store)
    }

    pub(super) fn native_editor_begin(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        byte_length: u64,
        content_sha256: &str,
        request_hash: &str,
        connection: lomi_remote_protocol::ipc::IpcNonce,
        workspace_guard: Option<&lomi_host_store::WorkspaceEffectGuard>,
    ) -> Result<lomi_host_store::NativeEditorBegin, Error> {
        self.native_store(operation, |store| match workspace_guard {
            Some(guard) => store.begin_native_editor_job_for_workspace(
                guard,
                operation_id,
                byte_length,
                content_sha256,
                request_hash,
                connection,
            ),
            None => store.begin_native_editor_job(
                operation_id,
                byte_length,
                content_sha256,
                request_hash,
                connection,
            ),
        })
    }

    pub(super) fn native_editor_retry(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        byte_length: u64,
        content_sha256: &str,
        request_hash: &str,
    ) -> Result<Option<lomi_host_store::NativeEditorJobRecord>, Error> {
        self.native_store(operation, |store| {
            store.native_editor_job_retry(operation_id, byte_length, content_sha256, request_hash)
        })
    }

    pub(super) fn native_editor_status(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_host_store::NativeEditorJobRecord, Error> {
        self.native_store(operation, |store| store.native_editor_job(operation_id))
    }

    pub(super) fn native_editor_disposition_read(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_remote_protocol::ipc::NativeEditorDisposition, Error> {
        self.read(operation, |store| {
            store.native_editor_disposition_read(operation_id)
        })
    }

    pub(super) fn workspace_bindings_read(
        &self,
        operation: &Operation<'_>,
        import_ids: &[WorkspaceId],
    ) -> Result<lomi_remote_protocol::ipc::WorkspaceBindingsSnapshot, Error> {
        self.read(operation, |store| store.workspace_bindings_read(import_ids))
    }

    pub(super) fn native_editor_acknowledge(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<(), Error> {
        self.native_store(operation, |store| {
            store.acknowledge_native_editor_job(operation_id)
        })
    }

    /// Completion has already joined the actual no-exec worker. It uses only
    /// the Store mutex and remains retryable on a contended Store without
    /// issuing a Domain authority mutation or holding any lock across I/O.
    pub(super) fn native_editor_complete(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        state: lomi_host_store::NativeEditorJobState,
        proof: lomi_host_store::NativeEditorCompletionProof,
        result_json: Option<String>,
    ) -> Result<(), Error> {
        let mut store = self.try_store()?;
        store
            .complete_native_editor_job(operation_id, state, proof, result_json)
            .map_err(Error::Store)
    }

    pub(super) fn native_namespace_plan(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        effect: lomi_host_store::DesktopNamespaceEffect,
    ) -> Result<lomi_host_store::DesktopNamespacePlan, Error> {
        self.native_store(operation, |store| {
            store.plan_desktop_namespace(operation_id, effect)
        })
    }

    pub(super) fn remote_namespace_guarded_workspaces(
        &self,
        operation: &Operation<'_>,
        effect: &lomi_host_store::DesktopNamespaceEffect,
    ) -> Result<Vec<WorkspaceId>, Error> {
        self.read(operation, |store| {
            store.desktop_namespace_guarded_workspaces(effect)
        })
    }

    pub(super) fn remote_namespace_plan(
        &self,
        operation: &Operation<'_>,
        permit: &ExternalPermit,
        effect: lomi_host_store::DesktopNamespaceEffect,
    ) -> Result<lomi_host_store::RemoteDesktopNamespacePlan, Error> {
        self.read(operation, |store| {
            store.plan_desktop_namespace_remote(permit, effect)
        })
    }

    pub(super) fn begin_remote_namespace_prepare<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        permit: &'d ExternalPermit,
        plan: &'d lomi_host_store::RemoteDesktopNamespacePlan,
        proof: &'d lomi_host_store::DesktopNamespacePhysicalProof,
    ) -> Result<RemoteNamespacePreparationWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| {
                store
                    .prepare_desktop_namespace_remote(permit, plan, proof)
                    .map(|_| ())
            },
            expected_completion,
        )
        .map(RemoteNamespacePreparationWrite)
    }

    pub(super) fn begin_remote_namespace_complete<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        permit: &'d ExternalPermit,
        state: OperationState,
        effect: Effect,
        result: Option<OperationResult>,
        evidence: &'d lomi_host_store::DesktopNamespaceAppliedProof,
    ) -> Result<ExternalCompletionWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| {
                match store.complete_remote_namespace(
                    permit,
                    state,
                    effect,
                    result.clone(),
                    evidence,
                ) {
                    // Preparation may have failed before its transaction existed.
                    // Generic completion itself refuses any prepared namespace row.
                    Err(StoreError::NotFound)
                        if state == OperationState::Failed && effect == Effect::None =>
                    {
                        store.complete_external(permit, state, effect, result.clone(), None)
                    }
                    result => result,
                }
            },
            expected_completion,
        )
        .map(ExternalCompletionWrite)
    }

    pub(super) fn native_namespace_prepare(
        &self,
        operation: &Operation<'_>,
        plan: &lomi_host_store::DesktopNamespacePlan,
        physical: &lomi_host_store::DesktopNamespacePhysicalProof,
    ) -> Result<lomi_host_store::DesktopNamespaceIntentRecord, Error> {
        self.native_store(operation, |store| {
            store.prepare_desktop_namespace(plan, physical)
        })
    }

    /// Called only after joining the same no-exec worker that minted the
    /// evidence. Like ordinary completion, Store contention is retryable after
    /// the request expires; no filesystem effect is repeated on this path.
    pub(super) fn native_namespace_complete(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        state: lomi_host_store::NativeEditorJobState,
        proof: lomi_host_store::NativeEditorCompletionProof,
        result_json: Option<String>,
        evidence: &lomi_host_store::DesktopNamespaceAppliedProof,
    ) -> Result<(), Error> {
        let mut store = self.try_store()?;
        store
            .complete_native_editor_namespace(operation_id, state, proof, result_json, evidence)
            .map_err(Error::Store)
    }

    pub(super) fn native_namespace_intent(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<Option<lomi_host_store::DesktopNamespaceIntentRecord>, Error> {
        match self.try_store()?.desktop_namespace_intent(operation_id) {
            Ok(record) => Ok(Some(record)),
            Err(StoreError::NotFound) => Ok(None),
            Err(error) => Err(Error::Store(error)),
        }
    }

    pub(super) fn native_namespace_quarantine_joined(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<(), Error> {
        self.try_store()?
            .quarantine_native_editor_namespace_after_join(
                operation_id,
                lomi_host_store::NativeEditorCompletionProof::Joined,
            )
            .map_err(Error::Store)
    }

    pub(super) fn native_namespace_recovery_records(
        &self,
    ) -> Result<Vec<lomi_host_store::DesktopNamespaceIntentRecord>, Error> {
        self.try_store()?
            .desktop_namespace_intents_requiring_recovery()
            .map_err(Error::Store)
    }

    pub(super) fn native_namespace_recover(
        &self,
        evidence: &lomi_host_store::DesktopNamespaceRecoveryEvidence,
    ) -> Result<(), Error> {
        self.try_store()?
            .recover_desktop_namespace_intent(evidence)
            .map_err(Error::Store)
    }

    pub(super) fn remote_namespace_recovery_records(
        &self,
    ) -> Result<Vec<lomi_host_store::RemoteDesktopNamespaceIntentRecord>, Error> {
        self.try_store()?
            .remote_desktop_namespace_intents_requiring_recovery()
            .map_err(Error::Store)
    }

    pub(super) fn remote_namespace_recover(
        &self,
        evidence: &lomi_host_store::RemoteDesktopNamespaceRecoveryEvidence,
    ) -> Result<(), Error> {
        self.try_store()?
            .recover_remote_desktop_namespace_intent(evidence)
            .map_err(Error::Store)
    }

    pub(super) fn native_git_begin(
        &self,
        operation: &Operation<'_>,
        workspace_guard: &lomi_host_store::WorkspaceEffectGuard,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        request_hash: &str,
        connection: lomi_remote_protocol::ipc::IpcNonce,
    ) -> Result<lomi_host_store::NativeGitBegin, Error> {
        self.native_store(operation, |store| {
            store.begin_native_git_job_for_workspace(
                workspace_guard,
                operation_id,
                request_hash,
                connection,
            )
        })
    }

    pub(super) fn native_git_retry(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        request_hash: &str,
    ) -> Result<Option<lomi_host_store::NativeGitJobRecord>, Error> {
        self.native_store(operation, |store| {
            store.native_git_job_retry(operation_id, request_hash)
        })
    }

    pub(super) fn native_git_prepared(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        request_hash: &str,
        plan_hash: &str,
        preview_json: &str,
    ) -> Result<lomi_host_store::NativeGitJobRecord, Error> {
        self.native_store(operation, |store| {
            store.record_native_git_prepared(
                operation_id,
                request_hash,
                plan_hash,
                Some(preview_json),
            )
        })
    }

    pub(super) fn native_git_bind_custody(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        request_hash: &str,
        plan_hash: &str,
        custody_binding_json: &str,
    ) -> Result<String, Error> {
        self.native_store(operation, |store| {
            store.bind_native_git_custody(
                operation_id,
                request_hash,
                plan_hash,
                custody_binding_json,
            )
        })
    }

    pub(super) fn native_git_begin_execution(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
        request_hash: &str,
        plan_hash: &str,
        custody_binding_sha256: &str,
    ) -> Result<lomi_host_store::NativeGitExecution, Error> {
        self.native_store(operation, |store| {
            store.begin_native_git_execution(
                operation_id,
                request_hash,
                plan_hash,
                custody_binding_sha256,
            )
        })
    }

    pub(super) fn native_git_status(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_host_store::NativeGitJobRecord, Error> {
        self.native_store(operation, |store| store.native_git_job(operation_id))
    }

    pub(super) fn native_git_status_recovery(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_host_store::NativeGitJobRecord, Error> {
        let mut store = self.try_store()?;
        store.native_git_job(operation_id).map_err(Error::Store)
    }

    pub(super) fn native_git_acknowledge(
        &self,
        operation: &Operation<'_>,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<(), Error> {
        self.native_store(operation, |store| {
            store.acknowledge_native_git_job(operation_id)
        })
    }

    pub(super) fn native_git_fail_not_started(
        &self,
        proof: lomi_host_store::NativeGitNotStartedProof,
        result_json: Option<String>,
    ) -> Result<(), Error> {
        let mut store = self.try_store()?;
        store
            .fail_native_git_not_started(proof, result_json)
            .map_err(Error::Store)
    }

    pub(super) fn native_git_mark_outcome_unknown(
        &self,
        operation_id: lomi_remote_protocol::ipc::NativeIntentId,
    ) -> Result<lomi_host_store::NativeGitJobRecord, Error> {
        let mut store = self.try_store()?;
        store
            .mark_native_git_outcome_unknown(operation_id)
            .map_err(Error::Store)
    }

    pub(super) fn native_git_complete(
        &self,
        proof: lomi_host_store::NativeGitCustodyCompletion,
        state: lomi_host_store::NativeGitJobState,
        result_json: Option<String>,
    ) -> Result<(), Error> {
        let mut store = self.try_store()?;
        store
            .complete_native_git_job(proof, state, result_json)
            .map_err(Error::Store)
    }

    /// Startup recovery query. Returned rows have no terminal completion proof;
    /// callers must verify any custody provider without holding Store locks.
    pub(super) fn native_git_jobs_requiring_custody(
        &self,
    ) -> Result<Vec<lomi_host_store::NativeGitJobRecord>, Error> {
        let mut store = self.try_store()?;
        store
            .native_git_jobs_requiring_custody()
            .map_err(Error::Store)
    }

    pub(super) fn begin_admit_external<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        binding: &'d OperationBinding,
        expected_revision: DecimalU64,
    ) -> Result<ExternalAdmissionWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.admit_external(binding, expected_revision),
            expected_admission,
        )
        .map(ExternalAdmissionWrite)
    }
    pub(super) fn begin_start_external<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        binding: &'d OperationBinding,
    ) -> Result<ExternalStartWrite<'d, 'o>, Error> {
        let pending = self
            .domain
            .announce(operation, WriterClass::Shared, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ExternalStartWrite {
            owner: self,
            operation,
            binding,
            pending: Some(pending),
            started: None,
            terminal: None,
        })
    }
    /// Only persist the observed effect/result. Never run or stop a PTY here.
    /// Callers must use the original operation, and reconcile separately if it
    /// has expired; this API cannot silently grant a fresh completion budget.
    pub(super) fn begin_complete_external<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        permit: &'d ExternalPermit,
        state: OperationState,
        effect: Effect,
        result: Option<OperationResult>,
        projection: Option<WorkspaceState>,
    ) -> Result<ExternalCompletionWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| {
                store.complete_external(permit, state, effect, result.clone(), projection.clone())
            },
            expected_completion,
        )
        .map(ExternalCompletionWrite)
    }
    pub(super) fn begin_cancel_operation<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        actor: ConsumerAuthorizationId,
        workspace: WorkspaceId,
        id: OperationId,
        current: &'d CapabilitySet,
    ) -> Result<CancellationWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.cancel_operation(actor, workspace, id, current),
            expected_cancellation,
        )
        .map(CancellationWrite)
    }
    pub(super) fn lookup_operation(
        &self,
        operation: &Operation<'_>,
        actor: ConsumerAuthorizationId,
        workspace: WorkspaceId,
        id: OperationId,
        current: &CapabilitySet,
    ) -> Result<Option<OperationReceipt>, Error> {
        self.read(operation, |store| {
            store.lookup_operation(actor, workspace, id, current)
        })
    }
    pub(super) fn check_external_fence(
        &self,
        operation: &Operation<'_>,
        permit: &ExternalPermit,
    ) -> Result<(), Error> {
        self.read(operation, |store| store.check_external_fence(permit))
    }
    pub(super) fn external_effect_gate<'a>(
        &'a self,
        operation: &Operation<'_>,
        permit: &ExternalPermit,
    ) -> Result<domain::LocalExternalEffectGate<'a>, Error> {
        let gate = self.domain.observe_local_external_effect();
        self.check_external_fence(operation, permit)?;
        if !gate.current() {
            return Err(Error::Domain(domain::Error::Busy));
        }
        Ok(gate)
    }
    pub(super) fn begin_terminal_exit<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        terminal: &'d TerminalContext,
    ) -> Result<TerminalTransitionWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.record_terminal_exit(terminal),
            expected_terminal_transition,
        )
        .map(TerminalTransitionWrite)
    }
    /// The terminal service must first reserve retirement and drop its Core/map
    /// locks. This short Store turn may run in its persistence callback only.
    pub(super) fn begin_terminal_retired<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        terminal: &'d TerminalContext,
    ) -> Result<TerminalTransitionWrite<'d, 'o>, Error> {
        self.begin_store_turn(
            operation,
            move |store| store.record_terminal_retired(terminal),
            expected_terminal_transition,
        )
        .map(TerminalTransitionWrite)
    }
}

// Public configuration is a multi-phase local writer. This turn owns one
// announcement for the original Operation; every method releases Domain/Store
// before returning an owned record to the file-only coordinator.
use super::public_configuration::{self as public, PublicAuthFence};
use lomi_host_store::{PublicDocument, PublicPreparation};

impl SharedOwner {
    pub(super) fn local_start_mode(
        &self,
        operation: &Operation<'_>,
    ) -> Result<LocalStartMode, Error> {
        self.read(operation, HostStore::local_start_mode)
    }

    pub(super) fn begin_public_configuration<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        authentication: lomi_remote_protocol::ipc::LocalAuthConfiguration,
    ) -> Result<public::OwnerConfiguration<'d, 'o>, Error> {
        let pending = self
            .domain
            .announce(operation, WriterClass::Shared, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(public::OwnerConfiguration::new(
            PublicConfigurationWrite {
                owner: self,
                pending: Some(pending),
            },
            authentication,
        ))
    }
}

// Internal backend, never a compatibility mutex/guard or public callback API.
// The public coordinator exposes only its fixed configure operation.
pub(super) struct PublicConfigurationWrite<'d, 'o> {
    owner: &'d SharedOwner,
    pending: Option<PendingWriter<'d, 'o>>,
}
#[derive(Clone, Copy)]
enum PublicMethod {
    Snapshot,
    Current,
    Prepare,
    Finish,
}
impl PublicMethod {
    fn definite(self, error: &public::Error) -> bool {
        match error {
            public::Error::Conflict => true,
            public::Error::Store(StoreError::Busy) => true,
            public::Error::Store(StoreError::Fenced) => matches!(
                self,
                Self::Snapshot | Self::Current | Self::Prepare | Self::Finish
            ),
            // Only public_prepare's binding/transition rejection is a definite
            // conflict. An unexpected Invalid/Storage is never retried.
            public::Error::Store(StoreError::IdempotencyConflict) => matches!(self, Self::Prepare),
            _ => false,
        }
    }
}
impl PublicConfigurationWrite<'_, '_> {
    pub(super) fn check_operation(&mut self) -> Result<(), public::Error> {
        self.pending
            .as_mut()
            .ok_or(public::Error::Owner(Error::Domain(domain::Error::Stale)))?
            .check_operation()
            .map_err(|error| public::Error::Owner(Error::Domain(error)))
    }
    // Private helper used exclusively by the concrete methods below.
    fn phase<T>(
        &mut self,
        method: PublicMethod,
        action: impl FnOnce(&mut HostStore) -> Result<T, public::Error>,
    ) -> Result<T, public::Error> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(public::Error::Owner(Error::Domain(domain::Error::Stale)))?;
        let mut guard = pending
            .try_enter()
            .map_err(|e| public::Error::Owner(Error::Domain(e)))?;
        let mut store = self.owner.try_store().map_err(public::Error::Owner)?;
        guard
            .commit_classified(|| {
                let result = action(&mut store);
                if let Err(error) = &result
                    && !method.definite(error)
                {
                    store.public_block();
                    return Err(StoreFailure::Uncertain(match error {
                        public::Error::Store(e) => public::Error::Owner(Error::UncertainStore(*e)),
                        public::Error::Owner(Error::UncertainStore(e)) => {
                            public::Error::Owner(Error::UncertainStore(*e))
                        }
                        _ => public::Error::Storage,
                    }));
                }
                // A post-state read failure is uncertain even if the transaction
                // initially reported Busy or a definite binding conflict.
                let view = StoreView::read(&store).map_err(|e| {
                    store.public_block();
                    StoreFailure::Uncertain(public::Error::Owner(Error::UncertainStore(e)))
                })?;
                match result {
                    Ok(value) => Ok((value, view)),
                    Err(public::Error::Store(StoreError::Busy)) => Err(StoreFailure::Expected(
                        public::Error::Owner(Error::Store(StoreError::Busy)),
                        view,
                    )),
                    Err(error) => Err(StoreFailure::Expected(error, view)),
                }
            })
            .map_err(|error| match error {
                StepError::Domain(error) => public::Error::Owner(Error::Domain(error)),
                StepError::Source(error) => error,
            })
    }
    pub(super) fn snapshot(&mut self) -> Result<(PublicDocument, PublicAuthFence), public::Error> {
        self.phase(PublicMethod::Snapshot, |store| {
            Ok((store.public_current()?, PublicAuthFence::read(store)?))
        })
    }
    pub(super) fn current(
        &mut self,
        current: &PublicDocument,
        scope: PublicAuthFence,
    ) -> Result<(), public::Error> {
        self.phase(PublicMethod::Current, |store| {
            if PublicAuthFence::read(store)? != scope || store.public_current()? != *current {
                store.public_block();
                return Err(public::Error::Conflict);
            }
            Ok(())
        })
    }
    pub(super) fn prepare(
        &mut self,
        current: &PublicDocument,
        scope: PublicAuthFence,
        desired: &PublicDocument,
    ) -> Result<(PublicPreparation, PublicAuthFence), public::Error> {
        self.phase(PublicMethod::Prepare, |store| {
            if PublicAuthFence::read(store)? != scope || store.public_current()? != *current {
                store.public_block();
                return Err(public::Error::Conflict);
            }
            let intent = match store.public_prepare(Some(current), desired) {
                Ok(intent) => intent,
                Err(StoreError::Busy) => {
                    // Busy may originate at commit, after readiness was cleared.
                    // Retry only if the exact old ready state is still provable.
                    if store.public_current().ok().as_ref() == Some(current)
                        && PublicAuthFence::read(store).ok() == Some(scope)
                    {
                        return Err(public::Error::Store(StoreError::Busy));
                    }
                    return Err(public::Error::Owner(Error::UncertainStore(
                        StoreError::Busy,
                    )));
                }
                Err(error) => return Err(public::Error::Store(error)),
            };
            // If this post-commit read fails (even Busy), do not retry prepare.
            // Preserve the durable intent for explicit exclusive recovery.
            let scope = PublicAuthFence::read(store).map_err(|e| match e {
                public::Error::Store(e) => public::Error::Owner(Error::UncertainStore(e)),
                _ => public::Error::Storage,
            })?;
            Ok((intent, scope))
        })
    }
    pub(super) fn finish(
        &mut self,
        intent: &PublicPreparation,
        scope: PublicAuthFence,
        published: &PublicDocument,
    ) -> Result<(), public::Error> {
        self.phase(PublicMethod::Finish, |store| {
            let state = store
                .public_configuration_state()?
                .ok_or(public::Error::Conflict)?;
            if PublicAuthFence::read(store)? != scope
                || state.current.as_ref() != intent.expected.as_ref()
                || state.prepared.as_ref() != Some(intent)
            {
                store.public_block();
                return Err(public::Error::Conflict);
            }
            match store.public_finish(intent.operation_id, published) {
                Ok(()) => Ok(()),
                Err(StoreError::Busy) => {
                    // public_finish clears volatile readiness before its tx.
                    // Only an exact durable old intent and auth fence establish
                    // that this Busy did not commit; otherwise recovery is explicit.
                    match (
                        store.public_configuration_state(),
                        PublicAuthFence::read(store),
                    ) {
                        (Ok(Some(state)), Ok(actual))
                            if actual == scope
                                && state.current.as_ref() == intent.expected.as_ref()
                                && state.prepared.as_ref() == Some(intent) =>
                        {
                            Err(public::Error::Store(StoreError::Busy))
                        }
                        _ => Err(public::Error::Owner(Error::UncertainStore(
                            StoreError::Busy,
                        ))),
                    }
                }
                Err(error) => Err(public::Error::Store(error)),
            }
        })
    }
    pub(super) fn block(&mut self) {
        // Failure-only cleanup must still attenuate after the original request
        // expired/cancelled. This never prepares, publishes, finishes or retries.
        let _ = self
            .owner
            .domain
            .try_block_public_configuration(&self.owner.store);
    }

    pub(super) fn complete(&mut self) -> Result<(), Error> {
        self.pending
            .take()
            .ok_or(Error::Domain(domain::Error::Stale))?
            .finish()
            .map_err(Error::Domain)
    }
    pub(super) fn abandon(&mut self) {
        // Drop fail-closes Domain even if the nonblocking Store cleanup was Busy.
        self.pending.take();
    }
}

// BEGIN PASSIVE CLOUD OWNER PRIMITIVES (inactive; compose this block only)

use lomi_host_store::{
    CloudRuntimeScope, CloudRuntimeState, HostAcknowledgedPublication, HostPublicationIntent,
};
use lomi_remote_protocol::HostId;

// Invalid is deliberately absent: input shape and internal validation failures
// share that error in Store. No sound caller-only Invalid classification exists.
// Separate from the unchanged generic StoreTurn: cloud methods always read the
// actual post-error view, even for unexpected failures which might have sealed
// authorization while validating the transaction guard.

// END PASSIVE CLOUD OWNER PRIMITIVES

// BEGIN ORIGINAL OPERATION CONFIGURED HTTP BINDING
// A borrowed view only: no replacement Operation, deadline, latch or authority.
// HTTP's scoped watcher invokes only this SAME sticky Operation::check().
struct OriginalOperationHttpBudget<'o, 'c> {
    operation: &'o Operation<'c>,
}
impl OriginalOperationHttpBudget<'_, '_> {
    fn deadline(&self) -> std::time::Instant {
        self.operation.deadline()
    }
    fn check(&self) -> Result<(), lomi_host_http::BudgetStop> {
        self.operation.check().map_err(|error| match error {
            domain::Error::Deadline => lomi_host_http::BudgetStop::Deadline,
            domain::Error::Cancelled => lomi_host_http::BudgetStop::Cancelled,
            // Operation::check currently returns only these two errors. A future
            // additional terminal outcome must never reopen HTTP admission.
            _ => lomi_host_http::BudgetStop::Cancelled,
        })
    }
}
fn configured_worker_ready_send(
    transport: &lomi_host_http::Transport,
    request: &WorkerReadyRequest,
    operation: &Operation<'_>,
) -> Result<WorkerReadyResponse, lomi_host_http::Error> {
    let budget = OriginalOperationHttpBudget { operation };
    let check = || budget.check();
    let transport = transport.with_budget(budget.deadline(), &check);
    match request {
        WorkerReadyRequest::Register(access, request) => transport
            .register(request, access)
            .map(WorkerReadyResponse::Register),
        WorkerReadyRequest::Rotate(request) => {
            transport.refresh(request).map(WorkerReadyResponse::Rotate)
        }
    }
}
fn configured_cloud_get_send(
    transport: &lomi_host_http::DataTransport,
    request: &CloudGetRequest,
    operation: &Operation<'_>,
) -> Result<lomi_remote_protocol::HostRuntimeGetResult, lomi_host_http::Error> {
    let budget = OriginalOperationHttpBudget { operation };
    let check = || budget.check();
    transport
        .with_budget(budget.deadline(), &check)
        // Only the worker-unit rotation read may be answered by the uplink; the
        // actor grants that per rotation (`uplink::allow_cached_runtime_read`).
        .runtime_get_cached(request.host, &request.access)
}
// END ORIGINAL OPERATION CONFIGURED HTTP BINDING

// BEGIN INACTIVE SOLE-WORKER READY HANDOFF
// No production worker invokes this factory/turn. Future activation replaces
// its existing Transport construction and retains its already-held PublicSetup
// read guard; it NEVER opens/reloads/replaces a provider or HostAuth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkerReadyError {
    Domain(domain::Error),
    Store(StoreError),
    Provider(lomi_host_auth::Error),
    Http(lomi_host_http::Error),
    ExpiredBeforeAccept,
    Stale,
}
impl From<Error> for WorkerReadyError {
    fn from(error: Error) -> Self {
        match error {
            Error::Domain(error) => Self::Domain(error),
            Error::Store(error) | Error::UncertainStore(error) => Self::Store(error),
        }
    }
}
impl From<StepError<StoreError>> for WorkerReadyError {
    fn from(error: StepError<StoreError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => Self::Store(error),
        }
    }
}
impl From<StoreError> for WorkerReadyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerReadyPhase {
    Prepare,
    Send,
    Clock,
    Accept,
    Publish,
    Published,
    Terminal,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerReadyCompletion {
    Login(LoginIntent),
    Resume(u64),
}
struct WorkerReadyCapture {
    identity: Identity,
    selected: LocalAuthConfiguration,
    public_state: lomi_host_store::PublicConfigurationState,
    public: PublicDocument,
    public_ready: bool,
    authorization: AuthorizationState,
    verified: Option<u64>,
    completion: WorkerReadyCompletion,
}
pub(super) enum WorkerReadyRequest {
    Register(
        lomi_remote_protocol::HostAccessCredential,
        lomi_remote_protocol::HostRegisterParams,
    ),
    Rotate(lomi_remote_protocol::HostAuthorizationRefreshParams),
}
pub(super) enum WorkerReadyResponse {
    Register(lomi_remote_protocol::HostRegisterResult),
    Rotate(lomi_remote_protocol::HostAuthorizationResult),
}
enum WorkerReadyHttp {
    Configured(lomi_host_http::Transport),
    #[cfg(test)]
    Fake(WorkerReadyFakeHttp),
}
#[cfg(test)]
pub(super) type ReadyHttpHook = Arc<
    dyn Fn(&WorkerReadyRequest) -> Result<WorkerReadyResponse, lomi_host_http::Error> + Send + Sync,
>;
#[cfg(test)]
thread_local! {
    static READY_HTTP: std::cell::RefCell<Option<ReadyHttpHook>> = const { std::cell::RefCell::new(None) };
}
/// Installs the fake for the calling thread (the auth worker thread); see `auth::LoopHooks`.
#[cfg(test)]
pub(super) fn install_ready_http_for_test(hook: ReadyHttpHook) {
    READY_HTTP.with(|slot| *slot.borrow_mut() = Some(hook));
}
#[cfg(test)]
type WorkerReadyFakeHttp =
    Box<dyn FnMut(&WorkerReadyRequest) -> Result<WorkerReadyResponse, lomi_host_http::Error>>;
pub(super) struct ConfiguredWorkerAttempt<
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
    trusted: lomi_host_auth::Config,
    http: WorkerReadyHttp,

    // Borrow the PublicSetup-local capability for the entire attempt and turn.
    // Its private constructor binds the exact setup to the actual read lease.
    _public_io: &'i super::public_configuration::WorkerPublicIo<'i>,
    setup: &'i super::public_configuration::PublicSetup,
    gate: &'i std::sync::atomic::AtomicBool,
    paused: &'i std::sync::atomic::AtomicBool,
    base: u64,
    anchor: std::time::Instant,
}
impl<'w, 'p, 'i, S: lomi_platform::secrets::SecretStorage + ?Sized>
    ConfiguredWorkerAttempt<'w, 'p, 'i, S>
{
    /// Outside Domain/Store, under the sole worker's existing IO exclusion.
    /// No independently supplied Config/Transport, and no provider construction.
    pub(super) fn from_existing_worker(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        public_io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<Self, WorkerReadyError> {
        let setup = public_io.setup();
        if paused.load(std::sync::atomic::Ordering::Acquire)
            || setup.pending.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(WorkerReadyError::Stale);
        }
        let trusted = auth.trusted_configuration().clone();
        #[cfg(test)]
        if let Some(hook) = READY_HTTP.with(|slot| slot.borrow().clone()) {
            return Ok(Self {
                auth,
                trusted,
                http: WorkerReadyHttp::Fake(Box::new(move |request| hook(request))),
                _public_io: public_io,
                setup,
                gate,
                paused,
                base,
                anchor,
            });
        }
        let transport = lomi_host_http::Transport::new(&trusted).map_err(WorkerReadyError::Http)?;
        if paused.load(std::sync::atomic::Ordering::Acquire)
            || setup.pending.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(WorkerReadyError::Stale);
        }
        Ok(Self {
            auth,
            trusted,
            http: WorkerReadyHttp::Configured(transport),

            _public_io: public_io,
            setup,
            gate,
            paused,
            base,
            anchor,
        })
    }
    #[cfg(test)]
    fn for_test(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        public_io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
        http: WorkerReadyFakeHttp,
    ) -> Self {
        let setup = public_io.setup();
        Self {
            trusted: auth.trusted_configuration().clone(),
            auth,
            http: WorkerReadyHttp::Fake(http),
            _public_io: public_io,
            setup,
            gate,
            paused,
            base,
            anchor,
        }
    }
    fn projected_time(&self) -> Result<u64, WorkerReadyError> {
        self.base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(WorkerReadyError::Domain(domain::Error::Exhausted))
    }
    /// Original Operation is admitted once externally, never reconstructed here.
    pub(super) fn begin_ready<'t, 'd, 'o>(
        &'t mut self,
        owner: &'d SharedOwner,
        operation: &'o Operation<'o>,
    ) -> Result<SoleWorkerReadyTurn<'t, 'd, 'o, 'w, 'p, 'i, S>, WorkerReadyError> {
        self.gate.store(true, std::sync::atomic::Ordering::Release);
        let writer = owner
            .domain
            .announce_worker_verification(operation)
            .map_err(WorkerReadyError::Domain)?;
        Ok(SoleWorkerReadyTurn {
            attempt: self,
            owner,
            operation,
            writer: Some(writer),
            scope: None,
            capture: None,
            request: None,
            response: None,
            deadlines: None,
            phase: WorkerReadyPhase::Prepare,
            terminal: None,
            clock_floor: None,
            provider_accept_started: false,
            cancel_noticed: false,
        })
    }
}
/// Linear private state: response and provider acceptance survive mutex Busy.
/// No Store/Domain guard, callback proof, bool proof, or Ready capability escapes.
pub(super) struct SoleWorkerReadyTurn<
    't,
    'd,
    'o,
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    attempt: &'t mut ConfiguredWorkerAttempt<'w, 'p, 'i, S>,
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    writer: Option<PendingWriter<'d, 'o>>,
    scope: Option<super::owner_domain::VerificationScope<'d, 'o>>,
    capture: Option<WorkerReadyCapture>,
    request: Option<WorkerReadyRequest>,
    response: Option<WorkerReadyResponse>,
    deadlines: Option<lomi_host_auth::CredentialDeadlines>,
    phase: WorkerReadyPhase,
    terminal: Option<WorkerReadyError>,
    clock_floor: Option<u64>,
    provider_accept_started: bool,
    cancel_noticed: bool,
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    SoleWorkerReadyTurn<'_, '_, '_, '_, '_, '_, S>
{
    /// Attenuation only. The actual wrapper uses this when its runtime aborts,
    /// then drives this SAME turn through typed cleanup instead of dropping it.
    /// No operation/deadline/scope/provider/response is admitted or renewed.
    pub(super) fn notice_cancel(&mut self) {
        self.cancel_noticed = true;
        self.attempt
            .gate
            .store(true, std::sync::atomic::Ordering::Release);
    }
    /// Read-only cleanup diagnostic, never an admission or retry capability.
    /// Ordinary mutex Busy has no terminal error and therefore returns None.
    pub(super) fn pending_abort_error(&self) -> Option<WorkerReadyError> {
        if self.writer.is_some() && !self.provider_accept_started {
            self.terminal
        } else {
            None
        }
    }
    fn check_boundary(&mut self) -> Result<(), WorkerReadyError> {
        if self.cancel_noticed {
            return Err(WorkerReadyError::Domain(domain::Error::Cancelled));
        }
        let writer = self.writer.as_mut().ok_or(WorkerReadyError::Stale)?;
        if self.provider_accept_started {
            writer.check_operation()
        } else {
            writer.check_worker_verification_operation()
        }
        .map_err(WorkerReadyError::Domain)?;
        if self
            .attempt
            .paused
            .load(std::sync::atomic::Ordering::Acquire)
            || self
                .attempt
                .setup
                .pending
                .load(std::sync::atomic::Ordering::Acquire)
            || !self.attempt.gate.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(WorkerReadyError::Stale);
        }
        Ok(())
    }
    /// Return true only to report completion, never as a proof constructor.
    /// Exactly one stage runs per call. Domain mutex/Store mutex Busy retain the
    /// SAME stage, response, scope, original ticket and Operation. SQL Busy is
    /// Store(Busy), hence terminal; it never takes this retry branch.
    pub(super) fn try_step(&mut self) -> Result<bool, WorkerReadyError> {
        if let Some(error) = self.terminal {
            return self.finish_terminal(error);
        }
        if self.phase == WorkerReadyPhase::Published {
            return Err(WorkerReadyError::Stale);
        }
        let result = self.check_boundary().and_then(|()| self.step());
        match result {
            Err(WorkerReadyError::Domain(domain::Error::Busy)) => {
                Err(WorkerReadyError::Domain(domain::Error::Busy))
            }
            Err(error) => {
                self.attempt
                    .gate
                    .store(true, std::sync::atomic::Ordering::Release);
                self.terminal = Some(error);
                self.phase = WorkerReadyPhase::Terminal;
                self.finish_terminal(error)
            }
            Ok(complete) => Ok(complete),
        }
    }
    fn finish_terminal(&mut self, mut error: WorkerReadyError) -> Result<bool, WorkerReadyError> {
        let retryable = !self.provider_accept_started
            && matches!(
                error,
                WorkerReadyError::Stale
                    | WorkerReadyError::Domain(
                        domain::Error::Stale | domain::Error::Cancelled | domain::Error::Deadline
                    )
                    | WorkerReadyError::Http(
                        lomi_host_http::Error::Network
                            | lomi_host_http::Error::Timeout
                            | lomi_host_http::Error::Cancelled
                            | lomi_host_http::Error::ResolverUnavailable
                            | lomi_host_http::Error::GatewayUnavailable
                            | lomi_host_http::Error::Remote(
                                lomi_host_http::HostFailure::ServiceUnavailable
                            )
                    )
                    | WorkerReadyError::Provider(lomi_host_auth::Error::Expired)
            );
        if retryable && let Some(writer) = self.writer.as_mut() {
            match writer.try_abandon_worker_verification() {
                Err(domain::Error::Busy) => {
                    return Err(WorkerReadyError::Domain(domain::Error::Busy));
                }
                Ok(()) if error == WorkerReadyError::Provider(lomi_host_auth::Error::Expired) => {
                    // Recovery requires completed cleanup, never a pending abort.
                    error = WorkerReadyError::ExpiredBeforeAccept;
                    self.terminal = Some(error);
                }
                _ => {}
            }
        }
        // No reset of failed_remote: unrelated uncertainty is never recoverable.
        // Any unaccepted provider/Store error or accepted response retains the
        // original conservative Drop fence. Only a successful abort disarms it.
        drop(self.writer.take());
        self.scope = None;
        self.response = None;
        Err(error)
    }
    fn step(&mut self) -> Result<bool, WorkerReadyError> {
        match self.phase {
            WorkerReadyPhase::Prepare => self.prepare(),
            WorkerReadyPhase::Send => self.send_once(),
            WorkerReadyPhase::Clock => self.checkpoint_clock(),
            WorkerReadyPhase::Accept => self.accept_once(),
            WorkerReadyPhase::Publish => self.publish(),
            WorkerReadyPhase::Published | WorkerReadyPhase::Terminal => {
                Err(WorkerReadyError::Stale)
            }
        }
    }
    /// Pure reads/validation only: auth::configuration contains keychain FS
    /// checks and MUST NOT be called here while Domain/Store are held.
    fn capture(
        store: &HostStore,
        trusted: &lomi_host_auth::Config,
    ) -> Result<WorkerReadyCapture, WorkerReadyError> {
        let identity = store.identity().clone();
        let selected = store.auth_configuration()?.ok_or(WorkerReadyError::Stale)?;
        selected.validate().map_err(|_| WorkerReadyError::Stale)?;
        let actual = lomi_host_auth::Config::new(
            identity.host_id,
            identity.profile_id,
            selected.origin.as_str().to_owned(),
            selected
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| WorkerReadyError::Stale)?,
        )
        .map_err(WorkerReadyError::Provider)?;
        if &actual != trusted {
            return Err(WorkerReadyError::Stale);
        }
        if let Some(origin) = &selected.remote_api_origin {
            lomi_host_http::RemoteApiOrigin::new(&actual, origin.as_str().to_owned())
                .map_err(WorkerReadyError::Http)?;
        }
        let public_ready = store.public_configuration_ready()?;
        let public_state = store
            .public_configuration_state()?
            .ok_or(WorkerReadyError::Stale)?;
        let public = store.public_current()?;
        if !public_ready
            || public_state.prepared.is_some()
            || public_state.current.as_ref() != Some(&public)
            || public.configuration()?.authentication.as_ref() != Some(&selected)
        {
            return Err(WorkerReadyError::Stale);
        }
        let authorization = store.authorization_state()?;
        let verified = store.verified_authorization_generation()?;
        if authorization.pending_cloud_revoke {
            return Err(WorkerReadyError::Stale);
        }
        let completion = match store.login_intent()? {
            Some(intent) if intent.generation == authorization.generation => {
                WorkerReadyCompletion::Login(intent)
            }
            None if verified == Some(authorization.generation) => {
                WorkerReadyCompletion::Resume(authorization.generation)
            }
            _ => return Err(WorkerReadyError::Stale),
        };
        Ok(WorkerReadyCapture {
            identity,
            selected,
            public_state,
            public,
            public_ready,
            authorization,
            verified,
            completion,
        })
    }
    fn same_capture(a: &WorkerReadyCapture, b: &WorkerReadyCapture) -> bool {
        a.identity == b.identity
            && a.selected == b.selected
            && a.public_state == b.public_state
            && a.public == b.public
            && a.public_ready == b.public_ready
            && a.authorization.generation == b.authorization.generation
            && a.authorization.locked == b.authorization.locked
            && a.authorization.pending_cloud_revoke == b.authorization.pending_cloud_revoke
            && a.verified == b.verified
            && a.completion == b.completion
        // clock_floor is intentionally monotonic, not frozen across checkpoints.
    }
    fn prepare(&mut self) -> Result<bool, WorkerReadyError> {
        let now = self.attempt.projected_time()?;
        let capture;
        {
            let mut guard = self
                .writer
                .as_mut()
                .ok_or(WorkerReadyError::Stale)?
                .try_enter_worker_verification()
                .map_err(WorkerReadyError::Domain)?;
            let store = self.owner.try_store().map_err(WorkerReadyError::from)?;
            capture = Self::capture(&store, &self.attempt.trusted)?;
            if now < capture.authorization.clock_floor {
                return Err(WorkerReadyError::Provider(
                    lomi_host_auth::Error::ClockRollback,
                ));
            }
            // The ONLY scope capture in this handoff, before provider/HTTP IO.
            self.scope = Some(
                guard
                    .prepare_worker_verification(capture.authorization.generation, &store)
                    .map_err(WorkerReadyError::from)?,
            );
        }
        self.check_boundary()?;
        let request = match self.attempt.auth.status() {
            lomi_host_auth::Status::Unconfirmed
                if matches!(capture.completion, WorkerReadyCompletion::Login(_)) =>
            {
                let (access, request) = self
                    .attempt
                    .auth
                    .registration_request(now)
                    .map_err(WorkerReadyError::Provider)?;
                WorkerReadyRequest::Register(access, request)
            }
            lomi_host_auth::Status::Ready => {
                // Cached Ready is never accepted as proof. Persist a fresh
                // rotation intent outside both locks and send its exact request.
                self.attempt
                    .auth
                    .prepare_rotation(now)
                    .map_err(WorkerReadyError::Provider)?;
                WorkerReadyRequest::Rotate(
                    self.attempt
                        .auth
                        .rotation_request(now)
                        .map_err(WorkerReadyError::Provider)?,
                )
            }
            lomi_host_auth::Status::Rotating => WorkerReadyRequest::Rotate(
                self.attempt
                    .auth
                    .rotation_request(now)
                    .map_err(WorkerReadyError::Provider)?,
            ),
            _ => return Err(WorkerReadyError::Stale),
        };
        self.check_boundary()?;
        self.capture = Some(capture);
        self.request = Some(request);
        self.phase = WorkerReadyPhase::Send;
        Ok(false)
    }
    fn send_once(&mut self) -> Result<bool, WorkerReadyError> {
        self.check_boundary()?;
        let request = self.request.as_ref().ok_or(WorkerReadyError::Stale)?;
        let response = match &mut self.attempt.http {
            WorkerReadyHttp::Configured(transport) => {
                configured_worker_ready_send(transport, request, self.operation)
                    .map_err(WorkerReadyError::Http)
            }
            #[cfg(test)]
            WorkerReadyHttp::Fake(send) => send(request).map_err(WorkerReadyError::Http),
        }?;
        // Never resend after this point, even if the next mutex acquisition Busy.
        self.response = Some(response);
        self.phase = WorkerReadyPhase::Clock;
        self.check_boundary()?;
        Ok(false)
    }
    fn checkpoint_clock(&mut self) -> Result<bool, WorkerReadyError> {
        let now = self.attempt.projected_time()?;
        let mut guard = self
            .writer
            .as_mut()
            .ok_or(WorkerReadyError::Stale)?
            .try_enter_worker_verification()
            .map_err(WorkerReadyError::Domain)?;
        let mut store = self.owner.try_store().map_err(WorkerReadyError::from)?;
        let actual = Self::capture(&store, &self.attempt.trusted)?;
        if !Self::same_capture(
            self.capture.as_ref().ok_or(WorkerReadyError::Stale)?,
            &actual,
        ) {
            return Err(WorkerReadyError::Stale);
        }
        let floor = guard
            .checkpoint_worker_verification_clock(
                self.scope.as_ref().ok_or(WorkerReadyError::Stale)?,
                &mut store,
                now,
            )
            .map_err(WorkerReadyError::from)?;
        self.clock_floor = Some(floor);
        self.phase = WorkerReadyPhase::Accept;
        Ok(false)
    }
    fn accept_once(&mut self) -> Result<bool, WorkerReadyError> {
        self.check_boundary()?;
        // Accept is a distinct scheduler boundary. Refresh the durable clock
        // using the SAME original scope before taking the retained response.
        // Mutex Busy here retains Accept/response/provider state exactly.
        let floor = {
            let now = self.attempt.projected_time()?;
            let mut guard = self
                .writer
                .as_mut()
                .ok_or(WorkerReadyError::Stale)?
                .try_enter_worker_verification()
                .map_err(WorkerReadyError::Domain)?;
            let mut store = self.owner.try_store().map_err(WorkerReadyError::from)?;
            let actual = Self::capture(&store, &self.attempt.trusted)?;
            if !Self::same_capture(
                self.capture.as_ref().ok_or(WorkerReadyError::Stale)?,
                &actual,
            ) {
                return Err(WorkerReadyError::Stale);
            }
            guard
                .checkpoint_worker_verification_clock(
                    self.scope.as_ref().ok_or(WorkerReadyError::Stale)?,
                    &mut store,
                    now,
                )
                .map_err(WorkerReadyError::from)?
        };
        self.clock_floor = Some(floor);
        self.check_boundary()?;
        // Store work itself may block. Sample again after releasing BOTH locks,
        // immediately before validating/mutating the same borrowed provider.
        let floor = self.attempt.projected_time()?.max(floor);
        let response = self.response.take().ok_or(WorkerReadyError::Stale)?;
        // Same exclusively borrowed HostAuth/provider, with neither mutex held.
        // Preserve this provider error before boundary/cleanup errors can occur.
        match response {
            WorkerReadyResponse::Register(response) => {
                // confirm_registration itself has no now parameter. Recheck
                // freshness AND exact original request at the persisted floor.
                let (access, request) = self.attempt.auth.registration_request(floor)
                    .map_err(WorkerReadyError::Provider)?;
                if !matches!(self.request.as_ref(), Some(WorkerReadyRequest::Register(original_access, original_request))
                    if original_access == &access && original_request == &request) { return Err(WorkerReadyError::Stale); }
                self.provider_accept_started = true;
                self.attempt.auth.confirm_registration(response)
            }
            WorkerReadyResponse::Rotate(response) => {
                let request = self.attempt.auth.rotation_request(floor).map_err(WorkerReadyError::Provider)?;
                if !matches!(self.request.as_ref(), Some(WorkerReadyRequest::Rotate(original))
                    if original == &request) { return Err(WorkerReadyError::Stale); }
                self.provider_accept_started = true;
                self.attempt.auth.accept_rotation(response, floor).inspect(|()| {
                    // P2.15: hand the new access token to the uplink (token.update on the
                    // live link; a no-op while the uplink is off).
                    if let (Ok(access), Ok(identity)) = (
                        self.attempt.auth.access_credential(floor),
                        self.attempt.auth.public_host_identity(floor),
                    ) {
                        lomi_host_http::uplink::offer_token(identity.host_id, &access);
                    }
                })
            }
        }.map_err(WorkerReadyError::Provider)?;
        self.check_boundary()?;
        if self.attempt.auth.status() != lomi_host_auth::Status::Ready {
            return Err(WorkerReadyError::Stale);
        }
        self.deadlines = Some(
            self.attempt
                .auth
                .credential_deadlines()
                .map_err(WorkerReadyError::Provider)?,
        );
        self.phase = WorkerReadyPhase::Publish;
        Ok(false)
    }
    fn publish(&mut self) -> Result<bool, WorkerReadyError> {
        let now = self.attempt.projected_time()?;
        let capture = self.capture.as_ref().ok_or(WorkerReadyError::Stale)?;
        let deadlines = self.deadlines.ok_or(WorkerReadyError::Stale)?;
        {
            let mut guard = self
                .writer
                .as_mut()
                .ok_or(WorkerReadyError::Stale)?
                .try_enter()
                .map_err(WorkerReadyError::Domain)?;
            let mut store = self.owner.try_store().map_err(WorkerReadyError::from)?;
            let actual = Self::capture(&store, &self.attempt.trusted)?;
            if !Self::same_capture(capture, &actual) {
                return Err(WorkerReadyError::Stale);
            }
            // Final trusted clock remains clock-only on the SAME original scope.
            let floor = guard
                .checkpoint_verification_clock(
                    self.scope.as_ref().ok_or(WorkerReadyError::Stale)?,
                    &mut store,
                    now,
                )
                .map_err(WorkerReadyError::from)?;
            if floor >= deadlines.access_expires_at {
                return Err(WorkerReadyError::Provider(lomi_host_auth::Error::Expired));
            }
            self.operation.check().map_err(WorkerReadyError::Domain)?;
            if self
                .attempt
                .paused
                .load(std::sync::atomic::Ordering::Acquire)
                || self
                    .attempt
                    .setup
                    .pending
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                return Err(WorkerReadyError::Stale);
            }
            let scope = self.scope.take().ok_or(WorkerReadyError::Stale)?;
            guard
                .commit_verified(scope, || {
                    match capture.completion {
                        WorkerReadyCompletion::Login(intent) => store.complete_login(intent)?,
                        WorkerReadyCompletion::Resume(generation) => {
                            store.enable_authorization(generation)?
                        }
                    };
                    Ok::<_, StoreError>(((), StoreView::read(&store)?))
                })
                .map_err(WorkerReadyError::from)?;
            // complete/enable and its final post-view can block across expiry.
            // Check after ALL that work, while the original writer is retained.
            // No successful-path Store reacquisition/blocking work follows this.
            let completed_at = self.attempt.projected_time()?.max(floor);
            if completed_at >= deadlines.access_expires_at {
                // Infallible volatile Store attenuation; writer-drop below also
                // denies Domain remotely. Preserve Expired, never open the gate.
                store.seal_authorization();
                return Err(WorkerReadyError::Provider(lomi_host_auth::Error::Expired));
            }
        }
        self.check_boundary()?;
        self.writer
            .take()
            .ok_or(WorkerReadyError::Stale)?
            .finish()
            .map_err(WorkerReadyError::Domain)?;
        // Volatile gate opens only after successful final Domain Ready AND finish.
        self.attempt
            .gate
            .store(false, std::sync::atomic::Ordering::Release);
        self.phase = WorkerReadyPhase::Published;
        Ok(true)
    }
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized> Drop
    for SoleWorkerReadyTurn<'_, '_, '_, '_, '_, '_, S>
{
    fn drop(&mut self) {
        if self.phase != WorkerReadyPhase::Published {
            self.attempt
                .gate
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}
// END INACTIVE SOLE-WORKER READY HANDOFF

// BEGIN INACTIVE COHERENT CLOUD GET (direct PUT/ACK deliberately excluded)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CloudGetError {
    Domain(domain::Error),
    Store(StoreError),
    UncertainStore(StoreError),
    Provider(lomi_host_auth::Error),
    Http(lomi_host_http::Error),
    Stale,
}
impl CloudGetError {
    pub(super) fn is_uncertain(self) -> bool {
        matches!(
            self,
            Self::UncertainStore(_)
                | Self::Domain(domain::Error::Poisoned)
                | Self::Provider(
                    lomi_host_auth::Error::Storage(_)
                        | lomi_host_auth::Error::Sealed
                        | lomi_host_auth::Error::ClockRollback
                )
        )
    }
}
impl From<Error> for CloudGetError {
    fn from(error: Error) -> Self {
        match error {
            Error::Domain(error) => Self::Domain(error),
            Error::Store(error) => Self::Store(error),
            Error::UncertainStore(error) => Self::UncertainStore(error),
        }
    }
}
impl From<StepError<StoreError>> for CloudGetError {
    fn from(error: StepError<StoreError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => Self::UncertainStore(error),
        }
    }
}
impl From<StepError<CloudGetError>> for CloudGetError {
    fn from(error: StepError<CloudGetError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => error,
        }
    }
}
impl From<StoreError> for CloudGetError {
    fn from(error: StoreError) -> Self {
        Self::UncertainStore(error)
    }
}
#[derive(Clone, Copy)]
pub(super) enum CloudGetStoreAction {
    Invalidate,
    RecoveredAck,
    Install,
}
impl CloudGetStoreAction {
    /// INDIVIDUAL audited classifications, not a global Store-error whitelist.
    /// Busy loses call-site provenance (including COMMIT): conservatively uncertain.
    pub(super) fn expected(self, error: StoreError) -> bool {
        match self {
            Self::Invalidate => matches!(error, StoreError::Fenced | StoreError::RevisionConflict),
            Self::RecoveredAck => {
                matches!(error, StoreError::Fenced | StoreError::RevisionConflict)
            }
            Self::Install => matches!(error, StoreError::Fenced | StoreError::RevisionConflict),
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
struct CloudGetTuple {
    trusted: lomi_host_auth::Config,
    identity: Identity,
    configuration: LocalAuthConfiguration,
    public_state: lomi_host_store::PublicConfigurationState,
    public_document: PublicDocument,
    public_ready: bool,
    generation: u64,
    verified: Option<u64>,
    scope: CloudRuntimeScope,
    previous: Option<CloudRuntimeState>,
    pending: Option<HostPublicationIntent>,
    epoch: DecimalU64,
    deadlines: lomi_host_auth::CredentialDeadlines,
}
impl CloudGetTuple {
    fn read(
        store: &HostStore,
        trusted: &lomi_host_auth::Config,
        epoch: DecimalU64,
        deadlines: lomi_host_auth::CredentialDeadlines,
    ) -> Result<Self, CloudGetError> {
        let identity = store.identity().clone();
        let configuration = store.auth_configuration()?.ok_or(CloudGetError::Stale)?;
        configuration.validate().map_err(|_| CloudGetError::Stale)?;
        let derived = lomi_host_auth::Config::new(
            identity.host_id,
            identity.profile_id,
            configuration.origin.as_str().to_owned(),
            configuration
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| CloudGetError::Stale)?,
        )
        .map_err(CloudGetError::Provider)?;
        if &derived != trusted {
            return Err(CloudGetError::Stale);
        }
        let pin = configuration
            .remote_api_origin
            .as_ref()
            .ok_or(CloudGetError::Stale)?
            .as_str()
            .to_owned();
        lomi_host_http::RemoteApiOrigin::new(trusted, pin.clone()).map_err(CloudGetError::Http)?;
        let public_state = store
            .public_configuration_state()?
            .ok_or(CloudGetError::Stale)?;
        let public_document = store.public_current()?;
        let public_ready = store.public_configuration_ready()?;
        if !public_ready
            || public_state.prepared.is_some()
            || public_state.current.as_ref() != Some(&public_document)
            || public_document.configuration()?.authentication.as_ref() != Some(&configuration)
        {
            return Err(CloudGetError::Stale);
        }
        let authorization = store.authorization_state()?;
        let verified = store.verified_authorization_generation()?;
        if authorization.locked
            || authorization.pending_cloud_revoke
            || verified != Some(authorization.generation)
        {
            return Err(CloudGetError::Stale);
        }
        let scope = store.cloud_runtime_scope(authorization.generation, pin)?;
        Ok(Self {
            trusted: trusted.clone(),
            identity,
            configuration,
            public_state,
            public_document,
            public_ready,
            generation: authorization.generation,
            verified,
            previous: store.cloud_runtime_reconciliation_state(&scope)?,
            pending: store.pending_host_publication()?,
            scope,
            epoch,
            deadlines,
        })
    }
    fn revalidate(&self, store: &HostStore) -> Result<(), CloudGetError> {
        let current = Self::read(store, &self.trusted, self.epoch, self.deadlines)?;
        if current != *self {
            return Err(CloudGetError::Stale);
        }
        Ok(())
    }
}
/// Private flow-control result only; never peer/heartbeat eligibility or a permit.
pub(super) enum CloudGetDecision {
    Blocked,
    Claim(DecimalU64),
    Online {
        binding: Option<CloudRuntimeState>,
        lease_until: Option<std::time::Instant>,
    },
}
struct CloudGetLatches<'a> {
    gate: &'a std::sync::atomic::AtomicBool,
    paused: &'a std::sync::atomic::AtomicBool,
    stopping: &'a std::sync::atomic::AtomicBool,
    pending: &'a std::sync::atomic::AtomicBool,
}
/// Opaque fixed plan. Fields/constructor remain PRIVATE to this module; no
/// public response/boolean/callback proof constructor. Only the retained actual
/// configured GET and same HostAuth acceptance path below can assemble it.
pub(super) struct CloudGetPlan<'a> {
    latches: CloudGetLatches<'a>,
    tuple: CloudGetTuple,
    snapshot: lomi_remote_protocol::HostRuntimeGetResult,
    provider_invalid: bool,
    started: std::time::Instant,
    base: u64,
    anchor: std::time::Instant,
}
impl CloudGetPlan<'_> {
    pub(super) fn revalidate(&self, store: &HostStore) -> Result<(), CloudGetError> {
        self.check_latches()?;
        self.tuple.revalidate(store)
    }
    pub(super) fn projected_time(&self) -> Result<u64, CloudGetError> {
        self.base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(CloudGetError::Domain(domain::Error::Exhausted))
    }
    fn check_latches(&self) -> Result<(), CloudGetError> {
        if self.latches.gate.load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .paused
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .stopping
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .pending
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(CloudGetError::Stale);
        }
        Ok(())
    }
    pub(super) fn check_current(&self, floor: u64) -> Result<(), CloudGetError> {
        self.check_latches()?;
        let now = self.projected_time()?.max(floor);
        if now >= self.tuple.deadlines.access_expires_at {
            return Err(CloudGetError::Provider(lomi_host_auth::Error::Expired));
        }
        Ok(())
    }
    pub(super) fn check_fresh(&self, floor: u64) -> Result<(), CloudGetError> {
        self.check_current(floor)?;
        Ok(())
    }
    pub(super) fn scope(&self) -> &CloudRuntimeScope {
        &self.tuple.scope
    }
    pub(super) fn previous(&self) -> Option<&CloudRuntimeState> {
        self.tuple.previous.as_ref()
    }
    pub(super) fn pending(&self) -> Option<&HostPublicationIntent> {
        self.tuple.pending.as_ref()
    }
    pub(super) fn snapshot(&self) -> &lomi_remote_protocol::HostRuntimeGetResult {
        &self.snapshot
    }
    pub(super) fn provider_invalid(&self) -> bool {
        self.provider_invalid
    }
    pub(super) fn request_started(&self) -> std::time::Instant {
        self.started
    }
}
enum CloudGetHttp {
    Configured(lomi_host_http::DataTransport),
}
pub(super) struct ConfiguredCloudAttempt<
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
    trusted: lomi_host_auth::Config,
    // Interface-only dependency on the separately authored WorkerPublicIo lease.
    // Future composition supplies that exact source; no lease duplication here.
    io: &'i super::public_configuration::WorkerPublicIo<'i>,
    gate: &'i std::sync::atomic::AtomicBool,
    paused: &'i std::sync::atomic::AtomicBool,
    stopping: &'i std::sync::atomic::AtomicBool,
    base: u64,
    anchor: std::time::Instant,
    http: Option<CloudGetHttp>,
    started_once: bool,
}
impl<'w, 'p, 'i, S: lomi_platform::secrets::SecretStorage + ?Sized>
    ConfiguredCloudAttempt<'w, 'p, 'i, S>
{
    pub(super) fn from_existing_worker(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
    ) -> Self {
        let trusted = auth.trusted_configuration().clone();
        Self {
            auth,
            trusted,
            io,
            gate,
            paused,
            stopping,
            base,
            anchor,
            http: None,
            started_once: false,
        }
    }
    fn projected_time(&self) -> Result<u64, CloudGetError> {
        self.base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(CloudGetError::Domain(domain::Error::Exhausted))
    }
    pub(super) fn begin_get<'t, 'd, 'o>(
        &'t mut self,
        owner: &'d SharedOwner,
        operation: &'o Operation<'o>,
    ) -> Result<CoherentCloudGet<'t, 'd, 'o, 'w, 'p, 'i, S>, CloudGetError> {
        if self.started_once {
            return Err(CloudGetError::Stale);
        }
        operation.check().map_err(CloudGetError::Domain)?;
        self.started_once = true;
        Ok(CoherentCloudGet {
            attempt: self,
            owner,
            operation,
            scope: None,
            tuple: None,
            request: None,
            response: None,
            started: None,
            floor: None,
            provider_invalid: false,
            phase: CloudGetPhase::Prepare,
            decision: None,
            claim: None,
            terminal: None,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CloudGetPhase {
    Prepare,
    Send,
    Clock,
    Accept,
    Reconcile,
    Complete,
    Terminal,
}
struct CloudGetRequest {
    host: HostId,
    access: lomi_remote_protocol::HostAccessCredential,
    epoch: DecimalU64,
}
pub(super) struct CoherentCloudGet<
    't,
    'd,
    'o,
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    attempt: &'t mut ConfiguredCloudAttempt<'w, 'p, 'i, S>,
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    scope: Option<super::owner_domain::CloudReadScope<'d, 'o>>,
    tuple: Option<CloudGetTuple>,
    request: Option<CloudGetRequest>,
    response: Option<Result<lomi_remote_protocol::HostRuntimeGetResult, lomi_host_http::Error>>,
    started: Option<std::time::Instant>,
    floor: Option<u64>,
    provider_invalid: bool,
    phase: CloudGetPhase,
    decision: Option<CloudGetDecision>,
    claim: Option<CloudClaimAdmission>,
    terminal: Option<CloudGetError>,
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    CoherentCloudGet<'_, '_, '_, '_, '_, '_, S>
{
    pub(super) fn take_decision(&mut self) -> Option<CloudGetDecision> {
        self.decision.take()
    }
    pub(super) fn take_claim_admission(&mut self) -> Option<CloudClaimAdmission> {
        self.claim.take()
    }
    fn boundary(&mut self) -> Result<(), CloudGetError> {
        self.operation.check().map_err(CloudGetError::Domain)?;
        if self.attempt.gate.load(std::sync::atomic::Ordering::Acquire)
            || self
                .attempt
                .paused
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .attempt
                .stopping
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .attempt
                .io
                .setup()
                .pending
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(CloudGetError::Stale);
        }
        Ok(())
    }
    /// Progress only: no lease/Ready/eligibility proof escapes this API.
    pub(super) fn try_step(&mut self) -> Result<bool, CloudGetError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.phase == CloudGetPhase::Complete {
            return Err(CloudGetError::Stale);
        }
        let result = self.boundary().and_then(|()| match self.phase {
            CloudGetPhase::Prepare => self.prepare(),
            CloudGetPhase::Send => self.send_once(),
            CloudGetPhase::Clock => {
                self.clock()?;
                self.phase = CloudGetPhase::Accept;
                Ok(false)
            }
            CloudGetPhase::Accept => self.accept_once(),
            CloudGetPhase::Reconcile => self.reconcile(),
            CloudGetPhase::Complete | CloudGetPhase::Terminal => Err(CloudGetError::Stale),
        });
        if matches!(result, Err(CloudGetError::Domain(domain::Error::Busy))) {
            return result;
        }
        if let Err(error) = result {
            // Read scope disposal is nonminting and has no writer Drop effect.
            // Actual SQL/provider uncertainty is explicit; ordinary network,
            // cancellation or deadline failure leaves independent work possible.
            if error.is_uncertain() {
                self.owner.domain.cloud_uncertain();
            }
            self.terminal = Some(error);
            self.phase = CloudGetPhase::Terminal;
        }
        result
    }
    fn prepare(&mut self) -> Result<bool, CloudGetError> {
        let now = self.attempt.projected_time()?;
        if self.attempt.auth.status() != lomi_host_auth::Status::Ready {
            return Err(CloudGetError::Stale);
        }
        let epoch = self
            .attempt
            .auth
            .verified_host_access_epoch()
            .map_err(CloudGetError::Provider)?;
        let deadlines = self
            .attempt
            .auth
            .credential_deadlines()
            .map_err(CloudGetError::Provider)?;
        if now >= deadlines.refresh_at {
            return Err(CloudGetError::Provider(lomi_host_auth::Error::Expired));
        }
        let access = self
            .attempt
            .auth
            .access_credential(now)
            .map_err(CloudGetError::Provider)?;
        let tuple;
        {
            let mut guard = self
                .owner
                .domain
                .try_read(self.operation)
                .map_err(CloudGetError::Domain)?;
            let mut store = self.owner.try_store().map_err(CloudGetError::from)?;
            tuple = CloudGetTuple::read(&store, &self.attempt.trusted, epoch, deadlines)?;
            let scope = guard
                .prepare_cloud_read(&store)
                .map_err(CloudGetError::from)?;
            self.floor = Some(
                guard
                    .checkpoint_cloud_read_clock(&scope, &mut store, now)
                    .map_err(CloudGetError::from)?,
            );
            self.scope = Some(scope);
        }
        self.boundary()?;
        // Transport construction may access TLS configuration: outside locks,
        // under the existing sole worker's exact typed PublicSetup IO lease.
        if self.attempt.http.is_none() {
            let origin = lomi_host_http::RemoteApiOrigin::new(
                &self.attempt.trusted,
                tuple.scope.remote_api_origin.clone(),
            )
            .map_err(CloudGetError::Http)?;
            self.attempt.http = Some(CloudGetHttp::Configured(
                self.attempt
                    .io
                    .data_transport(origin)
                    .map_err(CloudGetError::Http)?,
            ));
        }
        self.boundary()?;
        self.request = Some(CloudGetRequest {
            host: tuple.scope.host_id,
            access,
            epoch,
        });
        self.tuple = Some(tuple);
        self.phase = CloudGetPhase::Send;
        Ok(false)
    }
    fn clock(&mut self) -> Result<(), CloudGetError> {
        let now = self.attempt.projected_time()?;
        let mut guard = self
            .owner
            .domain
            .try_read(self.operation)
            .map_err(CloudGetError::Domain)?;
        let mut store = self.owner.try_store().map_err(CloudGetError::from)?;
        self.tuple
            .as_ref()
            .ok_or(CloudGetError::Stale)?
            .revalidate(&store)?;
        self.floor = Some(
            guard
                .checkpoint_cloud_read_clock(
                    self.scope.as_ref().ok_or(CloudGetError::Stale)?,
                    &mut store,
                    now,
                )
                .map_err(CloudGetError::from)?,
        );
        Ok(())
    }
    fn send_once(&mut self) -> Result<bool, CloudGetError> {
        self.clock()?;
        self.boundary()?;
        let now = self
            .attempt
            .projected_time()?
            .max(self.floor.ok_or(CloudGetError::Stale)?);
        let request = self.request.as_ref().ok_or(CloudGetError::Stale)?;
        if self
            .attempt
            .auth
            .verified_host_access_epoch()
            .map_err(CloudGetError::Provider)?
            != request.epoch
            || self
                .attempt
                .auth
                .access_credential(now)
                .map_err(CloudGetError::Provider)?
                != request.access
            || now
                >= self
                    .tuple
                    .as_ref()
                    .ok_or(CloudGetError::Stale)?
                    .deadlines
                    .refresh_at
        {
            return Err(CloudGetError::Stale);
        }
        self.started = Some(std::time::Instant::now());
        self.response = Some(
            match self.attempt.http.as_mut().ok_or(CloudGetError::Stale)? {
                CloudGetHttp::Configured(transport) => {
                    configured_cloud_get_send(transport, request, self.operation)
                }
            },
        );
        self.phase = CloudGetPhase::Clock;
        if let Some(Err(error)) = self.response.as_ref() {
            return Err(CloudGetError::Http(*error));
        }
        self.boundary()?;
        Ok(false)
    }
    fn accept_once(&mut self) -> Result<bool, CloudGetError> {
        self.clock()?;
        self.boundary()?;
        let now = self
            .attempt
            .projected_time()?
            .max(self.floor.ok_or(CloudGetError::Stale)?);
        let request = self.request.as_ref().ok_or(CloudGetError::Stale)?;
        if self
            .attempt
            .auth
            .verified_host_access_epoch()
            .map_err(CloudGetError::Provider)?
            != request.epoch
        {
            return Err(CloudGetError::Stale);
        }
        self.attempt
            .auth
            .access_credential(now)
            .map_err(CloudGetError::Provider)?;
        let snapshot = self
            .response
            .as_ref()
            .ok_or(CloudGetError::Stale)?
            .as_ref()
            .map_err(|error| CloudGetError::Http(*error))?;
        // No Domain/Store guard at this provider boundary. Non-InvalidResponse
        // MUST return BEFORE any post-provider clock, domain or tuple check.
        match self
            .attempt
            .auth
            .accept_runtime_observation(request.epoch, snapshot.clone(), now)
        {
            Err(error) if error != lomi_host_auth::Error::InvalidResponse => {
                return Err(CloudGetError::Provider(error));
            }
            Err(_) => self.provider_invalid = true,
            Ok(()) => self.provider_invalid = false,
        }
        self.phase = CloudGetPhase::Reconcile;
        Ok(false)
    }
    fn reconcile(&mut self) -> Result<bool, CloudGetError> {
        self.clock()?;
        self.boundary()?;
        let now = self
            .attempt
            .projected_time()?
            .max(self.floor.ok_or(CloudGetError::Stale)?);
        let snapshot = self
            .response
            .as_ref()
            .ok_or(CloudGetError::Stale)?
            .as_ref()
            .map_err(|error| CloudGetError::Http(*error))?
            .clone();
        if !self.provider_invalid {
            self.attempt
                .auth
                .access_credential(now)
                .map_err(CloudGetError::Provider)?;
            if self
                .attempt
                .auth
                .verified_host_access_epoch()
                .map_err(CloudGetError::Provider)?
                != snapshot.host_access_epoch
            {
                return Err(CloudGetError::Stale);
            }
        }
        self.boundary()?;
        let plan = CloudGetPlan {
            latches: CloudGetLatches {
                gate: self.attempt.gate,
                paused: self.attempt.paused,
                stopping: self.attempt.stopping,
                pending: &self.attempt.io.setup().pending,
            },
            tuple: self.tuple.as_ref().ok_or(CloudGetError::Stale)?.clone(),
            snapshot: snapshot.clone(),
            provider_invalid: self.provider_invalid,
            started: self.started.ok_or(CloudGetError::Stale)?,
            base: self.attempt.base,
            anchor: self.attempt.anchor,
        };
        let settlement = self
            .owner
            .domain
            .try_commit_cloud_get(
                self.scope.as_ref().ok_or(CloudGetError::Stale)?,
                &self.owner.store,
                plan,
            )
            .map_err(CloudGetError::from)?;
        self.claim = settlement.claim.map(|continuation| CloudClaimAdmission {
            continuation,
            tuple: self.tuple.as_ref().expect("captured GET tuple").clone(),
            expected_generation: snapshot.runtime_generation,
            accepted_epoch: snapshot.host_access_epoch,
            producer: ClaimProducer {
                provider: self.attempt.auth as *const _ as usize,
                io: self.attempt.io as *const _ as usize,
                gate: self.attempt.gate as *const _ as usize,
                paused: self.attempt.paused as *const _ as usize,
                stopping: self.attempt.stopping as *const _ as usize,
            },
            consumed: false,
        });
        let decision = settlement.decision;
        self.scope = None;
        let blocked = matches!(decision, CloudGetDecision::Blocked);
        self.decision = Some(decision);
        self.phase = CloudGetPhase::Complete;
        if blocked {
            return Err(CloudGetError::Http(lomi_host_http::Error::InvalidResponse));
        }
        Ok(true)
    }
}
// END INACTIVE COHERENT CLOUD GET

// BEGIN INACTIVE NORMAL CONFIGURED PUBLICATION
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PublicationError {
    Domain(domain::Error),
    Store(StoreError),
    UncertainStore(StoreError),
    Auth(lomi_host_auth::Error),
    Http(lomi_host_http::Error),
    Stale,
}
impl PublicationError {
    pub(super) fn uncertain(self) -> bool {
        matches!(
            self,
            Self::UncertainStore(_)
                | Self::Domain(domain::Error::Poisoned)
                | Self::Auth(
                    lomi_host_auth::Error::Storage(_)
                        | lomi_host_auth::Error::Sealed
                        | lomi_host_auth::Error::ClockRollback
                )
        )
    }
}
impl From<Error> for PublicationError {
    fn from(error: Error) -> Self {
        match error {
            Error::Domain(error) => Self::Domain(error),
            Error::Store(error) | Error::UncertainStore(error) => Self::UncertainStore(error),
        }
    }
}
impl From<StepError<StoreError>> for PublicationError {
    fn from(error: StepError<StoreError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => Self::UncertainStore(error),
        }
    }
}
impl From<StepError<PublicationError>> for PublicationError {
    fn from(error: StepError<PublicationError>) -> Self {
        match error {
            StepError::Domain(error) => Self::Domain(error),
            StepError::Source(error) => error,
        }
    }
}
impl From<StoreError> for PublicationError {
    fn from(error: StoreError) -> Self {
        Self::UncertainStore(error)
    }
}
impl From<super::auth::NormalPublicationOriginError> for PublicationError {
    fn from(error: super::auth::NormalPublicationOriginError) -> Self {
        match error {
            super::auth::NormalPublicationOriginError::Auth(error) => Self::Auth(error),
            super::auth::NormalPublicationOriginError::Http(error) => Self::Http(error),
            super::auth::NormalPublicationOriginError::Stopped(error) => Self::Domain(error),
            super::auth::NormalPublicationOriginError::Stale => Self::Stale,
        }
    }
}
fn publication_get_error(error: CloudGetError) -> PublicationError {
    match error {
        CloudGetError::Domain(error) => PublicationError::Domain(error),
        CloudGetError::Store(error) => PublicationError::Store(error),
        CloudGetError::UncertainStore(error) => PublicationError::UncertainStore(error),
        CloudGetError::Provider(error) => PublicationError::Auth(error),
        CloudGetError::Http(error) => PublicationError::Http(error),
        CloudGetError::Stale => PublicationError::Stale,
    }
}
#[derive(Clone)]
struct PublicationTuple {
    cloud: CloudGetTuple,
    binding: CloudRuntimeState,
    acknowledged: Option<HostAcknowledgedPublication>,
    outbox: Vec<lomi_host_store::Publication>,
}
impl PublicationTuple {
    fn read(
        store: &HostStore,
        trusted: &lomi_host_auth::Config,
        epoch: DecimalU64,
        deadlines: lomi_host_auth::CredentialDeadlines,
    ) -> Result<Self, PublicationError> {
        let cloud =
            CloudGetTuple::read(store, trusted, epoch, deadlines).map_err(publication_get_error)?;
        let binding = store
            .cloud_runtime_state(&cloud.scope)?
            .ok_or(PublicationError::Stale)?;
        if cloud.previous.as_ref() != Some(&binding)
            || binding.server_runtime.host_access_epoch != epoch
        {
            return Err(PublicationError::Stale);
        }
        Ok(Self {
            acknowledged: store.acknowledged_host_publication(&binding)?,
            outbox: store.pending_publications()?,
            cloud,
            binding,
        })
    }
    fn revalidate(
        &self,
        store: &HostStore,
        prepared: Option<&HostPublicationIntent>,
    ) -> Result<(), PublicationError> {
        let current = Self::read(
            store,
            &self.cloud.trusted,
            self.cloud.epoch,
            self.cloud.deadlines,
        )?;
        let mut expected_cloud = self.cloud.clone();
        if let Some(intent) = prepared {
            expected_cloud.pending = Some(intent.clone());
        }
        if current.cloud != expected_cloud
            || current.binding != self.binding
            || current.acknowledged != self.acknowledged
        {
            return Err(PublicationError::Stale);
        }
        if prepared.is_none() {
            if current.outbox != self.outbox {
                return Err(PublicationError::Stale);
            }
        } else {
            // Outbox is frozen request data, not renewed authority. Superseding
            // rows may remain; ACK only clears the exact original intent tokens.
            for old in &self.outbox {
                let now = current
                    .outbox
                    .iter()
                    .find(|row| row.workspace_id == old.workspace_id)
                    .ok_or(PublicationError::Stale)?;
                if now != old
                    && (now.fence < old.fence
                        || now.domain_revision.0 < old.domain_revision.0
                        || (now.fence == old.fence && now.domain_revision == old.domain_revision))
                {
                    return Err(PublicationError::Stale);
                }
            }
        }
        Ok(())
    }
}
/// Opaque fixed plan; only the retained actual-worker/configured-turn code here
/// constructs it. No caller response/boolean/callback authority constructor.
pub(super) struct PublicationPlan<'a, 'w, 'o> {
    tuple: PublicationTuple,
    observation: &'a super::auth::NormalPublicationObservation<'w, 'o>,
    latches: CloudGetLatches<'a>,
    base: u64,
    anchor: std::time::Instant,
}
impl PublicationPlan<'_, '_, '_> {
    pub(super) fn binding(&self) -> &CloudRuntimeState {
        &self.tuple.binding
    }
    pub(super) fn revalidate(
        &self,
        store: &HostStore,
        prepared: Option<&HostPublicationIntent>,
    ) -> Result<(), PublicationError> {
        self.check_latches()?;
        self.tuple.revalidate(store, prepared)
    }
    fn check_latches(&self) -> Result<(), PublicationError> {
        if self.latches.gate.load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .paused
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .stopping
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .latches
                .pending
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(PublicationError::Stale);
        }
        Ok(())
    }
    pub(super) fn check_current(&self, floor: u64) -> Result<(), PublicationError> {
        self.check_latches()?;
        let projected = self
            .base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(PublicationError::Domain(domain::Error::Exhausted))?;
        let now = projected.max(floor);
        if now >= self.tuple.cloud.deadlines.access_expires_at {
            return Err(PublicationError::Auth(lomi_host_auth::Error::Expired));
        }
        self.observation
            .check_local(now)
            .map_err(PublicationError::from)?;
        Ok(())
    }
    pub(super) fn check_operation(
        &self,
        operation: &Operation<'_>,
    ) -> Result<(), PublicationError> {
        if !std::ptr::eq(operation, self.observation.operation()) {
            return Err(PublicationError::Stale);
        }
        Ok(())
    }
    pub(super) fn check_fresh(&self, floor: u64) -> Result<(), PublicationError> {
        self.check_current(floor)?;
        Ok(())
    }
}
/// Contains only the exact retained intent and actual configured PUT response.
/// Fields and constructor remain private to this module.
pub(super) struct ConfiguredPublicationResponse {
    intent: HostPublicationIntent,
    response: lomi_remote_protocol::http::PublicationResult,
    _request_started: std::time::Instant,
}
impl ConfiguredPublicationResponse {
    pub(super) fn validate(&self, intent: &HostPublicationIntent) -> Result<(), PublicationError> {
        if &self.intent != intent
            || self.response.runtime != intent.params.runtime
            || self.response.publication_seq != intent.params.publication_seq
        {
            return Err(PublicationError::Http(
                lomi_host_http::Error::InvalidResponse,
            ));
        }
        Ok(())
    }
    pub(super) fn result(&self) -> &lomi_remote_protocol::http::PublicationResult {
        &self.response
    }
}
/// Only a retained actual observation can select this transport attenuation.
/// The watcher owns no Worker/provider/scope; it checks just the SAME original
/// Operation and a copied absolute deadline. Fields/constructor stay private.
struct PublicationHttpBudget<'o, 'c> {
    operation: &'o Operation<'c>,
    deadline: std::time::Instant,
}
impl<'o, 'c> PublicationHttpBudget<'o, 'c> {
    fn from_observation(
        observation: &super::auth::NormalPublicationObservation<'_, '_>,
        operation: &'o Operation<'c>,
        now: u64,
    ) -> Result<Self, PublicationError> {
        if !std::ptr::eq(observation.operation(), operation) {
            return Err(PublicationError::Stale);
        }
        let deadline = observation
            .publication_http_deadline(now)
            .map_err(PublicationError::from)?;
        Ok(Self {
            operation,
            deadline,
        })
    }
    fn check_at(&self, now: std::time::Instant) -> Result<(), lomi_host_http::BudgetStop> {
        OriginalOperationHttpBudget {
            operation: self.operation,
        }
        .check()?;
        if now >= self.deadline {
            return Err(lomi_host_http::BudgetStop::Deadline);
        }
        Ok(())
    }
    fn check(&self) -> Result<(), lomi_host_http::BudgetStop> {
        self.check_at(std::time::Instant::now())
    }
}
fn configured_publication_send(
    transport: &lomi_host_http::DataTransport,
    intent: &HostPublicationIntent,
    access: &lomi_remote_protocol::HostAccessCredential,
    operation: &Operation<'_>,
    observation: &super::auth::NormalPublicationObservation<'_, '_>,
    now: u64,
) -> Result<lomi_remote_protocol::http::PublicationResult, PublicationError> {
    let budget = PublicationHttpBudget::from_observation(observation, operation, now)?;
    let check = || budget.check();
    transport
        .with_budget(budget.deadline, &check)
        .publication(intent.scope.host_id, &intent.params, access)
        .map_err(PublicationError::Http)
}
enum PublicationHttp {
    Configured(lomi_host_http::DataTransport),
}
/// Only successful actual configured heartbeat installation and original
/// Domain settlement construct this receipt. It owns no guard or provider.
/// The scheduler retains the same provider and PublicIo lease externally.
pub(super) struct OwnedConfiguredHeartbeat {
    admission: RetainedHeartbeatAdmission,
    observation: super::auth::OwnedNormalPublicationObservation,
}
/// A plain heartbeat whose POST runs on a helper thread. Owns no guard or
/// provider; the actor resumes it with `from_inflight_heartbeat`.
pub(super) struct InFlightConfiguredHeartbeat {
    send: super::auth::cloud::InFlightHeartbeatSend,
    admission: RetainedHeartbeatAdmission,
}
impl InFlightConfiguredHeartbeat {
    pub(super) fn poll(
        &self,
    ) -> Option<Result<lomi_remote_protocol::http::HeartbeatResult, lomi_host_http::Error>> {
        self.send.poll()
    }
}
struct RetainedHeartbeatAdmission {
    domain: domain::OwnedHeartbeatPublication,
    tuple: PublicationTuple,
    access: lomi_remote_protocol::HostAccessCredential,
    io_identity: super::public_configuration::WorkerPublicIoIdentity,
    base: u64,
    anchor: std::time::Instant,
    floor: u64,
}
pub(super) struct ConfiguredNormalPublication<
    'w,
    'p,
    'o,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
    driver: Option<super::auth::NormalPublicationDriver<'w>>,
    retained: Option<RetainedHeartbeatAdmission>,
    observation: Option<super::auth::NormalPublicationObservation<'w, 'o>>,
    operation: &'o Operation<'o>,
    io: &'i super::public_configuration::WorkerPublicIo<'i>,
    gate: &'i std::sync::atomic::AtomicBool,
    paused: &'i std::sync::atomic::AtomicBool,
    stopping: &'i std::sync::atomic::AtomicBool,
    base: u64,
    anchor: std::time::Instant,
    started: bool,
    heartbeat_started: bool,
    http: Option<PublicationHttp>,
    inflight: Option<InFlightConfiguredHeartbeat>,
}
impl<'w, 'p, 'o, 'i, S: lomi_platform::secrets::SecretStorage + ?Sized>
    ConfiguredNormalPublication<'w, 'p, 'o, 'i, S>
{
    #[expect(
        clippy::too_many_arguments,
        reason = "Keep the original worker, operation, IO lease and latches explicit"
    )]
    pub(super) fn from_existing_worker(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        driver: super::auth::NormalPublicationDriver<'w>,
        operation: &'o Operation<'o>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
    ) -> Self {
        Self {
            auth,
            driver: Some(driver),
            retained: None,
            observation: None,
            operation,
            io,
            gate,
            paused,
            stopping,
            base,
            anchor,
            started: false,
            heartbeat_started: false,
            http: None,
            inflight: None,
        }
    }
    pub(super) fn retain_configured_heartbeat(
        mut self,
    ) -> Result<OwnedConfiguredHeartbeat, PublicationError> {
        self.boundary()?;
        let admission = self.retained.take().ok_or(PublicationError::Stale)?;
        let observation = self
            .observation
            .take()
            .ok_or(PublicationError::Stale)?
            .retain_owned(self.now()?)
            .map_err(PublicationError::from)?;
        Ok(OwnedConfiguredHeartbeat {
            admission,
            observation,
        })
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the original provider, Worker, operation, IO lease, latches and owned receipt explicit"
    )]
    pub(super) fn from_retained_heartbeat(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        driver: super::auth::NormalPublicationDriver<'w>,
        operation: &'o Operation<'o>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        receipt: OwnedConfiguredHeartbeat,
    ) -> Result<Self, PublicationError> {
        if !io.is_same_lease(&receipt.admission.io_identity) {
            return Err(PublicationError::Stale);
        }
        let OwnedConfiguredHeartbeat {
            admission,
            observation,
        } = receipt;
        let base = admission.base;
        let anchor = admission.anchor;
        let now = base
            .checked_add(anchor.elapsed().as_secs())
            .ok_or(PublicationError::Stale)?
            .max(admission.floor);
        let observation = driver
            .resume_owned(observation, operation, now)
            .map_err(PublicationError::from)?;
        observation
            .validate_provider(auth, now)
            .map_err(PublicationError::from)?;
        let attempt = Self {
            auth,
            driver: None,
            retained: Some(admission),
            observation: Some(observation),
            operation,
            io,
            gate,
            paused,
            stopping,
            base,
            anchor,
            started: false,
            heartbeat_started: true,
            http: None,
            inflight: None,
        };
        attempt.boundary()?;
        Ok(attempt)
    }
    pub(super) fn take_inflight_heartbeat(&mut self) -> Option<InFlightConfiguredHeartbeat> {
        self.inflight.take()
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the original provider, Worker, operation, IO lease, latches and in-flight receipt explicit"
    )]
    pub(super) fn from_inflight_heartbeat(
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        driver: super::auth::NormalPublicationDriver<'w>,
        operation: &'o Operation<'o>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        flight: InFlightConfiguredHeartbeat,
    ) -> Result<Self, PublicationError> {
        if !io.is_same_lease(&flight.admission.io_identity) {
            return Err(PublicationError::Stale);
        }
        let attempt = Self {
            auth,
            driver: Some(driver),
            retained: None,
            observation: None,
            operation,
            io,
            gate,
            paused,
            stopping,
            base: flight.admission.base,
            anchor: flight.admission.anchor,
            started: false,
            heartbeat_started: true,
            http: None,
            inflight: Some(flight),
        };
        attempt.boundary()?;
        Ok(attempt)
    }
    /// Continue at ValidateProvider with the delivered response. Worker identity,
    /// original lease and the Domain admission are re-checked here; PostClock
    /// and Install are the unchanged synchronous phases.
    pub(super) fn resume_configured_heartbeat<'t, 'd>(
        &'t mut self,
        owner: &'d SharedOwner,
        response: Result<lomi_remote_protocol::http::HeartbeatResult, lomi_host_http::Error>,
    ) -> Result<ConfiguredHeartbeatTurn<'t, 'd, 'w, 'p, 'o, 'i, S>, PublicationError> {
        self.boundary()?;
        let InFlightConfiguredHeartbeat { send, admission } =
            self.inflight.take().ok_or(PublicationError::Stale)?;
        let response = response.map_err(PublicationError::Http)?;
        let scope = admission
            .domain
            .reborrow_read_scope(&owner.domain, self.operation)
            .map_err(PublicationError::Domain)?;
        self.driver
            .as_mut()
            .ok_or(PublicationError::Stale)?
            .restore_inflight_heartbeat(send, response)
            .map_err(PublicationError::from)?;
        Ok(ConfiguredHeartbeatTurn {
            attempt: self,
            owner,
            scope: Some(scope),
            tuple: Some(admission.tuple),
            captured_access: Some(admission.access),
            floor: admission.floor,
            phase: ConfiguredHeartbeatPhase::ValidateProvider,
            terminal: None,
            asynchronous: false,
        })
    }

    pub(super) fn begin_configured_heartbeat<'t, 'd>(
        &'t mut self,
        owner: &'d SharedOwner,
        asynchronous: bool,
    ) -> Result<ConfiguredHeartbeatTurn<'t, 'd, 'w, 'p, 'o, 'i, S>, PublicationError> {
        let driver = self.driver.as_mut().ok_or(PublicationError::Stale)?;
        if !asynchronous {
            driver.invalidate_heartbeat();
        }
        let ready = self.boundary().and_then(|()| {
            if self.started || self.heartbeat_started || self.observation.is_some() {
                Err(PublicationError::Stale)
            } else {
                Ok(())
            }
        });
        if let Err(error) = ready {
            // As in the synchronous path, a heartbeat that cannot start
            // forces a fresh Cloud GET.
            if let Some(driver) = self.driver.as_mut() {
                driver.invalidate_heartbeat();
            }
            return Err(error);
        }
        self.heartbeat_started = true;
        Ok(ConfiguredHeartbeatTurn {
            attempt: self,
            owner,
            scope: None,
            tuple: None,
            captured_access: None,
            floor: 0,
            phase: ConfiguredHeartbeatPhase::Capture,
            terminal: None,
            asynchronous,
        })
    }
    fn now(&self) -> Result<u64, PublicationError> {
        self.base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(PublicationError::Domain(domain::Error::Exhausted))
    }
    fn boundary(&self) -> Result<(), PublicationError> {
        self.operation.check().map_err(PublicationError::Domain)?;
        if self.gate.load(std::sync::atomic::Ordering::Acquire)
            || self.paused.load(std::sync::atomic::Ordering::Acquire)
            || self.stopping.load(std::sync::atomic::Ordering::Acquire)
            || self
                .io
                .setup()
                .pending
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(PublicationError::Stale);
        }
        Ok(())
    }
    pub(super) fn begin<'t, 'd>(
        &'t mut self,
        owner: &'d SharedOwner,
    ) -> Result<NormalPublicationTurn<'t, 'd, 'w, 'p, 'o, 'i, S>, PublicationError> {
        if self.started {
            return Err(PublicationError::Stale);
        }
        self.boundary()?;
        let now = self.now()?;
        self.observation
            .as_mut()
            .ok_or(PublicationError::Stale)?
            .arm_get(now)
            .map_err(PublicationError::from)?;
        self.started = true;
        Ok(NormalPublicationTurn {
            attempt: self,
            owner,
            continuation: None,
            tuple: None,
            access: None,
            intent: None,
            response: None,
            floor: 0,
            phase: NormalPublicationPhase::Capture,
            terminal: None,
        })
    }
}
/// Fixed read-only configured heartbeat, retaining the exclusive provider and
/// actual Worker borrow in `attempt` across every Busy retry. No authority
/// DTO, injected DataApi, new writer, VerificationScope or Ready is produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfiguredHeartbeatPhase {
    Capture,
    PrepareProvider,
    FinalSendAdmission,
    SendOnce,
    ValidateProvider,
    PostClock,
    InstallObservation,
    Complete,
    /// POST handed to a helper thread; the receipt lives in the attempt.
    InFlight,
    Terminal,
}
pub(super) struct ConfiguredHeartbeatTurn<
    't,
    'd,
    'w,
    'p,
    'o,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    attempt: &'t mut ConfiguredNormalPublication<'w, 'p, 'o, 'i, S>,
    owner: &'d SharedOwner,
    scope: Option<domain::CloudReadScope<'d, 'o>>,
    tuple: Option<PublicationTuple>,
    captured_access: Option<lomi_remote_protocol::HostAccessCredential>,
    floor: u64,
    phase: ConfiguredHeartbeatPhase,
    terminal: Option<PublicationError>,
    asynchronous: bool,
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    ConfiguredHeartbeatTurn<'_, '_, '_, '_, '_, '_, S>
{
    pub(super) fn try_step(&mut self) -> Result<bool, PublicationError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.phase == ConfiguredHeartbeatPhase::Complete {
            return Err(PublicationError::Stale);
        }
        let result = match self.phase {
            ConfiguredHeartbeatPhase::Capture => self.capture(),
            ConfiguredHeartbeatPhase::PrepareProvider => self.prepare_provider(),
            ConfiguredHeartbeatPhase::FinalSendAdmission => self.final_send_admission(),
            ConfiguredHeartbeatPhase::ValidateProvider => self.validate_provider(),
            ConfiguredHeartbeatPhase::PostClock => self.post_clock(),
            ConfiguredHeartbeatPhase::InstallObservation => self.install(),
            _ => Err(PublicationError::Stale),
        };
        if matches!(result, Err(PublicationError::Domain(domain::Error::Busy))) {
            return result;
        }
        if let Err(error) = result {
            if error.uncertain() {
                self.owner.domain.cloud_uncertain();
            }
            if let Some(driver) = self.attempt.driver.as_mut() {
                driver.invalidate_heartbeat();
            }
            self.attempt.observation.take();
            self.terminal = Some(error);
            self.phase = ConfiguredHeartbeatPhase::Terminal;
        }
        result
    }
    fn current(&self) -> Result<u64, PublicationError> {
        self.attempt.boundary()?;
        let now = self.attempt.now()?.max(self.floor);
        if let Some(tuple) = &self.tuple {
            if now >= tuple.cloud.deadlines.access_expires_at {
                return Err(PublicationError::Auth(lomi_host_auth::Error::Expired));
            }
            if now >= tuple.cloud.deadlines.refresh_at {
                return Err(PublicationError::Stale);
            }
        }
        Ok(now)
    }
    fn capture(&mut self) -> Result<bool, PublicationError> {
        let now = self.current()?;
        // All provider calls precede acquisition of either mutex.
        let trusted = self.attempt.auth.trusted_configuration().clone();
        let epoch = self
            .attempt
            .auth
            .verified_host_access_epoch()
            .map_err(PublicationError::Auth)?;
        let deadlines = self
            .attempt
            .auth
            .credential_deadlines()
            .map_err(PublicationError::Auth)?;
        let access = self
            .attempt
            .auth
            .access_credential(now)
            .map_err(PublicationError::Auth)?;
        {
            let mut guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let mut store = self.owner.try_store().map_err(PublicationError::from)?;
            let tuple = PublicationTuple::read(&store, &trusted, epoch, deadlines)?;
            let scope = guard
                .prepare_cloud_read(&store)
                .map_err(PublicationError::from)?;
            self.floor = guard
                .checkpoint_cloud_read_clock(&scope, &mut store, now)
                .map_err(PublicationError::from)?;
            self.tuple = Some(tuple);
            self.scope = Some(scope);
            self.captured_access = Some(access);
        }
        self.phase = ConfiguredHeartbeatPhase::PrepareProvider;
        Ok(false)
    }
    fn prepare_provider(&mut self) -> Result<bool, PublicationError> {
        let now = self.current()?;
        let tuple = self.tuple.as_ref().ok_or(PublicationError::Stale)?;
        self.captured_provider(now)?;
        self.attempt
            .driver
            .as_mut()
            .ok_or(PublicationError::Stale)?
            .prepare_configured_heartbeat(
                self.attempt.auth,
                self.attempt.io,
                &tuple.binding,
                now,
                self.asynchronous,
            )
            .map_err(PublicationError::from)?;
        self.phase = ConfiguredHeartbeatPhase::FinalSendAdmission;
        Ok(false)
    }
    fn check_original(&mut self) -> Result<(), PublicationError> {
        {
            let guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let store = self.owner.try_store().map_err(PublicationError::from)?;
            self.tuple
                .as_ref()
                .ok_or(PublicationError::Stale)?
                .revalidate(&store, None)?;
            self.floor = self.floor.max(
                guard
                    .check_cloud_read_send(
                        self.scope.as_ref().ok_or(PublicationError::Stale)?,
                        &store,
                    )
                    .map_err(PublicationError::from)?,
            );
        }
        self.current()?;
        Ok(())
    }
    fn final_send_admission(&mut self) -> Result<bool, PublicationError> {
        // A previous Busy retains provider material, original scope and phase.
        // The final mutex pair drops before pure checks and SAME-operation TLS.
        self.check_original()?;
        if self.asynchronous {
            return self.spawn_send();
        }
        self.phase = ConfiguredHeartbeatPhase::SendOnce;
        let now = self.current()?;
        self.attempt
            .driver
            .as_mut()
            .ok_or(PublicationError::Stale)?
            .send_configured_heartbeat(self.attempt.operation, now)
            .map_err(PublicationError::from)?;
        // No fallible work or yield between retaining response and next phase.
        self.phase = ConfiguredHeartbeatPhase::ValidateProvider;
        Ok(false)
    }
    fn spawn_send(&mut self) -> Result<bool, PublicationError> {
        // Retain the owned scope while both locks are held, before any send;
        // nothing fallible follows the spawn except storing the receipt.
        let (domain, floor) = {
            let guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let store = self.owner.try_store().map_err(PublicationError::from)?;
            guard
                .retain_heartbeat_publication(
                    self.scope.take().ok_or(PublicationError::Stale)?,
                    &store,
                )
                .map_err(PublicationError::from)?
        };
        self.floor = self.floor.max(floor);
        self.phase = ConfiguredHeartbeatPhase::SendOnce;
        let now = self.current()?;
        let send = self
            .attempt
            .driver
            .as_mut()
            .ok_or(PublicationError::Stale)?
            .spawn_configured_heartbeat(self.attempt.operation, now)
            .map_err(PublicationError::from)?;
        self.attempt.inflight = Some(InFlightConfiguredHeartbeat {
            send,
            admission: RetainedHeartbeatAdmission {
                domain,
                tuple: self.tuple.take().ok_or(PublicationError::Stale)?,
                access: self.captured_access.take().ok_or(PublicationError::Stale)?,
                io_identity: self.attempt.io.retained_identity(),
                base: self.attempt.base,
                anchor: self.attempt.anchor,
                floor: self.floor,
            },
        });
        self.phase = ConfiguredHeartbeatPhase::InFlight;
        Ok(true)
    }
    fn captured_provider(&self, now: u64) -> Result<(), PublicationError> {
        let cloud = &self.tuple.as_ref().ok_or(PublicationError::Stale)?.cloud;
        if &cloud.trusted != self.attempt.auth.trusted_configuration()
            || self
                .attempt
                .auth
                .verified_host_access_epoch()
                .map_err(PublicationError::Auth)?
                != cloud.epoch
            || self
                .attempt
                .auth
                .credential_deadlines()
                .map_err(PublicationError::Auth)?
                != cloud.deadlines
            || Some(
                self.attempt
                    .auth
                    .access_credential(now)
                    .map_err(PublicationError::Auth)?,
            ) != self.captured_access
        {
            return Err(PublicationError::Stale);
        }
        Ok(())
    }
    fn provider(&self) -> Result<(), PublicationError> {
        // Provider failure is primary before cancellation/fence/clock checks.
        let now = self.attempt.now()?.max(self.floor);
        self.attempt
            .driver
            .as_ref()
            .ok_or(PublicationError::Stale)?
            .validate_configured_heartbeat(self.attempt.auth, now)
            .map_err(PublicationError::from)?;
        self.captured_provider(now)
    }
    fn validate_provider(&mut self) -> Result<bool, PublicationError> {
        self.provider()?;
        self.phase = ConfiguredHeartbeatPhase::PostClock;
        Ok(false)
    }
    fn post_clock(&mut self) -> Result<bool, PublicationError> {
        self.provider()?;
        let now = self.current()?;
        {
            let mut guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let mut store = self.owner.try_store().map_err(PublicationError::from)?;
            self.tuple
                .as_ref()
                .ok_or(PublicationError::Stale)?
                .revalidate(&store, None)?;
            self.floor = self.floor.max(
                guard
                    .checkpoint_cloud_read_clock(
                        self.scope.as_ref().ok_or(PublicationError::Stale)?,
                        &mut store,
                        now,
                    )
                    .map_err(PublicationError::from)?,
            );
        }
        self.phase = ConfiguredHeartbeatPhase::InstallObservation;
        Ok(false)
    }
    fn install(&mut self) -> Result<bool, PublicationError> {
        self.provider()?;
        self.check_original()?;
        let (domain, floor) = {
            let guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let store = self.owner.try_store().map_err(PublicationError::from)?;
            self.tuple
                .as_ref()
                .ok_or(PublicationError::Stale)?
                .revalidate(&store, None)?;
            guard
                .retain_heartbeat_publication(
                    self.scope.take().ok_or(PublicationError::Stale)?,
                    &store,
                )
                .map_err(PublicationError::from)?
        };
        self.floor = self.floor.max(floor);
        let now = self.current()?;
        let driver = self.attempt.driver.take().ok_or(PublicationError::Stale)?;
        self.attempt.observation = Some(
            driver
                .install_configured_heartbeat(self.attempt.operation, now)
                .map_err(PublicationError::from)?,
        );
        self.attempt.retained = Some(RetainedHeartbeatAdmission {
            domain,
            tuple: self.tuple.take().ok_or(PublicationError::Stale)?,
            access: self.captured_access.take().ok_or(PublicationError::Stale)?,
            io_identity: self.attempt.io.retained_identity(),
            base: self.attempt.base,
            anchor: self.attempt.anchor,
            floor: self.floor,
        });
        self.phase = ConfiguredHeartbeatPhase::Complete;
        Ok(true)
    }
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized> Drop
    for ConfiguredHeartbeatTurn<'_, '_, '_, '_, '_, '_, S>
{
    fn drop(&mut self) {
        // An in-flight heartbeat must keep the old observation: it is served
        // only until its own fresh_until and is invalidated at resume.
        if !matches!(
            self.phase,
            ConfiguredHeartbeatPhase::Complete | ConfiguredHeartbeatPhase::InFlight
        ) {
            if let Some(driver) = self.attempt.driver.as_mut() {
                driver.invalidate_heartbeat();
            }
            self.attempt.observation.take();
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum NormalPublicationPhase {
    Capture,
    Prepare,
    Send,
    AfterPut,
    Ack,
    Complete,
    Terminal,
}
pub(super) struct NormalPublicationTurn<
    't,
    'd,
    'w,
    'p,
    'o,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    attempt: &'t mut ConfiguredNormalPublication<'w, 'p, 'o, 'i, S>,
    owner: &'d SharedOwner,
    continuation: Option<super::owner_domain::PublicationContinuation<'d, 'o>>,
    tuple: Option<PublicationTuple>,
    access: Option<lomi_remote_protocol::HostAccessCredential>,
    intent: Option<HostPublicationIntent>,
    response: Option<ConfiguredPublicationResponse>,
    floor: u64,
    phase: NormalPublicationPhase,
    terminal: Option<PublicationError>,
}
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    NormalPublicationTurn<'_, '_, '_, '_, '_, '_, S>
{
    pub(super) fn try_step(&mut self) -> Result<bool, PublicationError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.phase == NormalPublicationPhase::Complete {
            return Err(PublicationError::Stale);
        }
        // Post-response provider failure precedes subsequent local/budget errors.
        let admission = if matches!(
            self.phase,
            NormalPublicationPhase::AfterPut | NormalPublicationPhase::Ack
        ) {
            Ok(())
        } else {
            self.attempt.boundary()
        };
        let result = admission.and_then(|()| match self.phase {
            NormalPublicationPhase::Capture => self.capture(),
            NormalPublicationPhase::Prepare => self.prepare(),
            NormalPublicationPhase::Send => self.send_once(),
            NormalPublicationPhase::AfterPut => self.after_put(),
            NormalPublicationPhase::Ack => self.ack(),
            _ => Err(PublicationError::Stale),
        });
        if matches!(result, Err(PublicationError::Domain(domain::Error::Busy))) {
            return result;
        }
        if let Err(error) = result {
            if error.uncertain() {
                self.owner.domain.cloud_uncertain();
            }
            self.attempt.observation.take(); // Drop irrevocably leaves Worker.Get.
            self.terminal = Some(error);
            self.phase = NormalPublicationPhase::Terminal;
        }
        result
    }
    fn capture(&mut self) -> Result<bool, PublicationError> {
        let now = self.attempt.now()?;
        self.attempt
            .observation
            .as_ref()
            .ok_or(PublicationError::Stale)?
            .validate_provider(self.attempt.auth, now)
            .map_err(PublicationError::from)?;
        let retained = self
            .attempt
            .retained
            .as_ref()
            .ok_or(PublicationError::Stale)?;
        // Provider checks use the original tuple and access, never a new epoch.
        if self.attempt.auth.trusted_configuration() != &retained.tuple.cloud.trusted
            || self
                .attempt
                .auth
                .verified_host_access_epoch()
                .map_err(PublicationError::Auth)?
                != retained.tuple.cloud.epoch
            || self
                .attempt
                .auth
                .credential_deadlines()
                .map_err(PublicationError::Auth)?
                != retained.tuple.cloud.deadlines
            || self
                .attempt
                .auth
                .access_credential(now)
                .map_err(PublicationError::Auth)?
                != retained.access
        {
            return Err(PublicationError::Stale);
        }
        let continuation = retained
            .domain
            .reborrow(&self.owner.domain, self.attempt.operation)
            .map_err(PublicationError::Domain)?;
        {
            let guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let store = self.owner.try_store().map_err(PublicationError::from)?;
            retained.tuple.revalidate(&store, None)?;
            self.floor = retained.floor.max(
                guard
                    .check_publication_send(&continuation, &store)
                    .map_err(PublicationError::from)?,
            );
        }
        self.attempt.boundary()?;
        if self.attempt.http.is_none() {
            let origin = lomi_host_http::RemoteApiOrigin::new(
                &retained.tuple.cloud.trusted,
                retained.tuple.cloud.scope.remote_api_origin.clone(),
            )
            .map_err(PublicationError::Http)?;
            self.attempt.http = Some(PublicationHttp::Configured(
                self.attempt
                    .io
                    .data_transport(origin)
                    .map_err(PublicationError::Http)?,
            ));
        }
        self.tuple = Some(retained.tuple.clone());
        self.access = Some(retained.access.clone());
        self.continuation = Some(continuation);
        self.phase = NormalPublicationPhase::Prepare;
        Ok(false)
    }
    fn clock(&mut self) -> Result<(), PublicationError> {
        let now = self.attempt.now()?;
        let mut guard = self
            .owner
            .domain
            .try_read(self.attempt.operation)
            .map_err(PublicationError::Domain)?;
        let mut store = self.owner.try_store().map_err(|error| match error {
            Error::Domain(error) => PublicationError::Domain(error),
            Error::Store(error) | Error::UncertainStore(error) => {
                PublicationError::UncertainStore(error)
            }
        })?;
        self.tuple
            .as_ref()
            .ok_or(PublicationError::Stale)?
            .revalidate(&store, self.intent.as_ref())?;
        self.floor = guard
            .checkpoint_publication_clock(
                self.continuation.as_ref().ok_or(PublicationError::Stale)?,
                &mut store,
                now,
            )
            .map_err(PublicationError::from)?;
        Ok(())
    }
    fn provider(&self) -> Result<(), PublicationError> {
        let now = self.attempt.now()?.max(self.floor);
        self.attempt
            .observation
            .as_ref()
            .ok_or(PublicationError::Stale)?
            .validate_provider(self.attempt.auth, now)
            .map_err(PublicationError::from)?;
        if self
            .attempt
            .auth
            .access_credential(now)
            .map_err(PublicationError::Auth)?
            != *self.access.as_ref().ok_or(PublicationError::Stale)?
        {
            return Err(PublicationError::Stale);
        }
        self.attempt.boundary()
    }
    fn prepare(&mut self) -> Result<bool, PublicationError> {
        self.clock()?;
        self.provider()?;
        let plan = PublicationPlan {
            tuple: self.tuple.as_ref().ok_or(PublicationError::Stale)?.clone(),
            observation: self
                .attempt
                .observation
                .as_ref()
                .ok_or(PublicationError::Stale)?,
            latches: CloudGetLatches {
                gate: self.attempt.gate,
                paused: self.attempt.paused,
                stopping: self.attempt.stopping,
                pending: &self.attempt.io.setup().pending,
            },
            base: self.attempt.base,
            anchor: self.attempt.anchor,
        };
        let intent = self
            .owner
            .domain
            .try_prepare_publication(
                self.continuation.as_mut().ok_or(PublicationError::Stale)?,
                &self.owner.store,
                plan,
            )
            .map_err(PublicationError::from)?;
        self.intent = Some(intent);
        self.phase = NormalPublicationPhase::Send;
        Ok(false)
    }
    /// Full original authority and exact tuple admission AFTER the last provider
    /// call. Both guards drop before pure freshness and the actual PUT. There is
    /// no provider/HTTP/FS/Core call in or after this checkpoint before transport.
    fn final_send_admission(&mut self) -> Result<(), PublicationError> {
        {
            let guard = self
                .owner
                .domain
                .try_read(self.attempt.operation)
                .map_err(PublicationError::Domain)?;
            let store = self.owner.try_store().map_err(|error| match error {
                Error::Domain(error) => PublicationError::Domain(error),
                Error::Store(error) | Error::UncertainStore(error) => {
                    PublicationError::UncertainStore(error)
                }
            })?;
            self.tuple
                .as_ref()
                .ok_or(PublicationError::Stale)?
                .revalidate(&store, self.intent.as_ref())?;
            self.floor = self.floor.max(
                guard
                    .check_publication_send(
                        self.continuation.as_ref().ok_or(PublicationError::Stale)?,
                        &store,
                    )
                    .map_err(PublicationError::from)?,
            );
        }
        // Pure only, after the last blocking Store work. This checks the same
        // sticky operation, current projected trusted time/access deadline,
        // original heartbeat anchors and latches without refreshing authority.
        let plan = PublicationPlan {
            tuple: self.tuple.as_ref().ok_or(PublicationError::Stale)?.clone(),
            observation: self
                .attempt
                .observation
                .as_ref()
                .ok_or(PublicationError::Stale)?,
            latches: CloudGetLatches {
                gate: self.attempt.gate,
                paused: self.attempt.paused,
                stopping: self.attempt.stopping,
                pending: &self.attempt.io.setup().pending,
            },
            base: self.attempt.base,
            anchor: self.attempt.anchor,
        };
        plan.check_current(self.floor)
    }
    fn send_once(&mut self) -> Result<bool, PublicationError> {
        self.clock()?;
        self.provider()?;

        self.final_send_admission()?;
        let intent = self.intent.as_ref().ok_or(PublicationError::Stale)?;
        let access = self.access.as_ref().ok_or(PublicationError::Stale)?;
        let observation = self
            .attempt
            .observation
            .as_ref()
            .ok_or(PublicationError::Stale)?;
        let now = self.attempt.now()?.max(self.floor);
        let request_started = std::time::Instant::now();
        let response = match self.attempt.http.as_mut().ok_or(PublicationError::Stale)? {
            PublicationHttp::Configured(transport) => configured_publication_send(
                transport,
                intent,
                access,
                self.attempt.operation,
                observation,
                now,
            ),
        }?;
        self.response = Some(ConfiguredPublicationResponse {
            intent: intent.clone(),
            response,
            _request_started: request_started,
        });
        self.phase = NormalPublicationPhase::AfterPut;
        Ok(false)
    }
    fn after_put(&mut self) -> Result<bool, PublicationError> {
        // Preserve a provider failure before post-response clock/local failures.
        self.provider()?;
        self.clock()?;
        self.provider()?;
        self.response
            .as_ref()
            .ok_or(PublicationError::Stale)?
            .validate(self.intent.as_ref().ok_or(PublicationError::Stale)?)?;
        self.phase = NormalPublicationPhase::Ack;
        Ok(false)
    }
    fn ack(&mut self) -> Result<bool, PublicationError> {
        self.provider()?;
        self.clock()?;
        self.provider()?;
        let plan = PublicationPlan {
            tuple: self.tuple.as_ref().ok_or(PublicationError::Stale)?.clone(),
            observation: self
                .attempt
                .observation
                .as_ref()
                .ok_or(PublicationError::Stale)?,
            latches: CloudGetLatches {
                gate: self.attempt.gate,
                paused: self.attempt.paused,
                stopping: self.attempt.stopping,
                pending: &self.attempt.io.setup().pending,
            },
            base: self.attempt.base,
            anchor: self.attempt.anchor,
        };
        self.owner
            .domain
            .try_ack_publication(
                self.continuation.as_mut().ok_or(PublicationError::Stale)?,
                &self.owner.store,
                plan,
                self.response.as_ref().ok_or(PublicationError::Stale)?,
            )
            .map_err(PublicationError::from)?;
        self.attempt
            .observation
            .take()
            .ok_or(PublicationError::Stale)?
            .complete_ack(self.attempt.now()?.max(self.floor))
            .map_err(PublicationError::from)?;
        self.phase = NormalPublicationPhase::Complete;
        Ok(true)
    }
}
// END INACTIVE NORMAL CONFIGURED PUBLICATION

// Fixed Cloud action snapshots. Returned records are observations, not permits.
#[cfg(any(unix, windows))]
pub(super) struct CloudWorkerSnapshot {
    pub(super) scope: CloudRuntimeScope,
    pub(super) binding: Option<CloudRuntimeState>,
    pub(super) needs_publication: bool,
}

#[cfg(any(unix, windows))]
impl SharedOwner {
    pub(super) fn cloud_worker_snapshot(
        &self,
        operation: &Operation<'_>,
        generation: u64,
    ) -> Result<Option<CloudWorkerSnapshot>, Error> {
        worker_observation(self.cloud_worker_snapshot_checked(operation, generation))
    }

    fn cloud_worker_snapshot_checked(
        &self,
        operation: &Operation<'_>,
        generation: u64,
    ) -> Result<Option<CloudWorkerSnapshot>, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = self.try_store()?;
        let mut result = None;
        let snapshot = guard.capture_remote(|| {
            let authorization = store.authorization_state()?;
            if authorization.generation != generation {
                return Err(StoreError::Fenced);
            }
            result = Some(
                match store
                    .auth_configuration()?
                    .and_then(|c| c.remote_api_origin)
                {
                    None => None,
                    Some(pin) => {
                        let scope =
                            store.cloud_runtime_scope(generation, pin.as_str().to_owned())?;
                        let binding = store
                            .cloud_runtime_reconciliation_state(&scope)?
                            .filter(|binding| binding.scope == scope);
                        let acknowledged = binding
                            .as_ref()
                            .map(|binding| store.acknowledged_host_publication(binding))
                            .transpose()?
                            .flatten();
                        let needs_publication = binding
                            .as_ref()
                            .is_none_or(|binding| binding.acknowledged_publication_seq.0 == 0)
                            || acknowledged.is_none()
                            || store.pending_host_publication()?.is_some()
                            || !store.pending_publications()?.is_empty();
                        Some(CloudWorkerSnapshot {
                            scope,
                            binding,
                            needs_publication,
                        })
                    }
                },
            );
            StoreView::read(&store)
        })?;
        guard.validate(snapshot).map_err(Error::Domain)?;
        Ok(result.expect("successful capture produces owned snapshot"))
    }
}

#[cfg(any(unix, windows))]
struct ClaimProducer {
    provider: usize,
    io: usize,
    gate: usize,
    paused: usize,
    stopping: usize,
}
/// Constructed ONLY from the retained actual configured GET's accepted response
/// and the Domain's original no-effect settlement. No public constructor.
#[cfg(any(unix, windows))]
pub(super) struct CloudClaimAdmission {
    continuation: domain::ClaimContinuation,
    tuple: CloudGetTuple,
    expected_generation: DecimalU64,
    accepted_epoch: DecimalU64,
    producer: ClaimProducer,
    consumed: bool,
}
#[cfg(any(unix, windows))]
struct CloudActionClock<'i> {
    io: &'i super::public_configuration::WorkerPublicIo<'i>,
    gate: &'i std::sync::atomic::AtomicBool,
    paused: &'i std::sync::atomic::AtomicBool,
    stopping: &'i std::sync::atomic::AtomicBool,
    base: u64,
    anchor: std::time::Instant,
}
#[cfg(any(unix, windows))]
impl CloudActionClock<'_> {
    fn check(&self, operation: &Operation<'_>, recovery: bool) -> Result<(), CloudGetError> {
        use std::sync::atomic::Ordering::Acquire;
        operation.check().map_err(CloudGetError::Domain)?;
        if self.stopping.load(Acquire)
            || self.paused.load(Acquire)
            || self.io.setup().pending.load(Acquire)
            || self.gate.load(Acquire) != recovery
        {
            return Err(CloudGetError::Stale);
        }
        Ok(())
    }
    fn now(&self) -> Result<u64, CloudGetError> {
        self.base
            .checked_add(self.anchor.elapsed().as_secs())
            .ok_or(CloudGetError::Domain(domain::Error::Exhausted))
    }
}
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CloudClaimPhase {
    Prepare,
    Send,
    Clock,
    Complete,
    Terminal,
}
#[cfg(any(unix, windows))]
pub(super) struct CoherentCloudClaim<
    't,
    'd,
    'o,
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    admission: &'t mut CloudClaimAdmission,
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
    clock: CloudActionClock<'i>,
    request: Option<lomi_remote_protocol::http::RuntimeClaimParams>,
    access: Option<lomi_remote_protocol::HostAccessCredential>,
    http: Option<lomi_host_http::DataTransport>,
    response: Option<Result<lomi_remote_protocol::http::RuntimeClaimResult, lomi_host_http::Error>>,
    phase: CloudClaimPhase,
    terminal: Option<CloudGetError>,
}
#[cfg(any(unix, windows))]
impl CloudClaimAdmission {
    pub(super) fn expected_generation(&self) -> DecimalU64 {
        self.expected_generation
    }
    pub(super) fn was_sent(&self) -> bool {
        self.consumed
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "retain original operation, actual provider and exact IO/latch identities"
    )]
    pub(super) fn begin<
        't,
        'd,
        'o,
        'w,
        'p,
        'i,
        S: lomi_platform::secrets::SecretStorage + ?Sized,
    >(
        &'t mut self,
        owner: &'d SharedOwner,
        operation: &'o Operation<'o>,
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<CoherentCloudClaim<'t, 'd, 'o, 'w, 'p, 'i, S>, CloudGetError> {
        if self.continuation.get_started() > std::time::Instant::now() {
            return Err(CloudGetError::Stale);
        }
        if self.consumed
            || self.producer.provider != auth as *const _ as usize
            || self.producer.io != io as *const _ as usize
            || self.producer.gate != gate as *const _ as usize
            || self.producer.paused != paused as *const _ as usize
            || self.producer.stopping != stopping as *const _ as usize
        {
            return Err(CloudGetError::Stale);
        }
        Ok(CoherentCloudClaim {
            admission: self,
            owner,
            operation,
            auth,
            clock: CloudActionClock {
                io,
                gate,
                paused,
                stopping,
                base,
                anchor,
            },
            request: None,
            access: None,
            http: None,
            response: None,
            phase: CloudClaimPhase::Prepare,
            terminal: None,
        })
    }
}
#[cfg(any(unix, windows))]
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    CoherentCloudClaim<'_, '_, '_, '_, '_, '_, S>
{
    fn checkpoint(&mut self) -> Result<u64, CloudGetError> {
        self.clock.check(self.operation, false)?;
        let now = self.clock.now()?;
        let mut guard = self
            .owner
            .domain
            .try_read(self.operation)
            .map_err(CloudGetError::Domain)?;
        let mut store = self.owner.try_store().map_err(CloudGetError::from)?;
        self.admission.tuple.revalidate(&store)?;
        guard
            .checkpoint_claim_clock(&self.admission.continuation, &mut store, now)
            .map_err(CloudGetError::from)
    }
    fn provider(
        &self,
        now: u64,
    ) -> Result<lomi_remote_protocol::HostAccessCredential, CloudGetError> {
        if self.auth.status() != lomi_host_auth::Status::Ready
            || self.auth.trusted_configuration() != &self.admission.tuple.trusted
            || self
                .auth
                .credential_deadlines()
                .map_err(CloudGetError::Provider)?
                != self.admission.tuple.deadlines
            || self
                .auth
                .verified_host_access_epoch()
                .map_err(CloudGetError::Provider)?
                != self.admission.accepted_epoch
            || now >= self.admission.tuple.deadlines.refresh_at
        {
            return Err(CloudGetError::Stale);
        }
        self.auth
            .access_credential(now)
            .map_err(CloudGetError::Provider)
    }
    pub(super) fn try_step(&mut self) -> Result<bool, CloudGetError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.phase == CloudClaimPhase::Complete {
            return Err(CloudGetError::Stale);
        }
        let result = self
            .clock
            .check(self.operation, false)
            .and_then(|()| match self.phase {
                CloudClaimPhase::Prepare => {
                    let floor = self.checkpoint()?;
                    self.access = Some(self.provider(self.clock.now()?.max(floor))?);
                    self.request = Some(lomi_remote_protocol::http::RuntimeClaimParams {
                        runtime_id: self.admission.tuple.scope.owner_runtime_id,
                        expected_generation: self.admission.expected_generation,
                    });
                    let origin = lomi_host_http::RemoteApiOrigin::new(
                        &self.admission.tuple.trusted,
                        self.admission.tuple.scope.remote_api_origin.clone(),
                    )
                    .map_err(CloudGetError::Http)?;
                    self.http = Some(
                        self.clock
                            .io
                            .data_transport(origin)
                            .map_err(CloudGetError::Http)?,
                    );
                    self.phase = CloudClaimPhase::Send;
                    Ok(false)
                }
                CloudClaimPhase::Send => {
                    let floor = self.checkpoint()?;
                    // Actual same provider work completes BEFORE the last fixed
                    // Domain/Store tuple check. No callback or lock spans HTTP.
                    let access = self.provider(self.clock.now()?.max(floor))?;
                    if self.access.as_ref() != Some(&access) {
                        return Err(CloudGetError::Stale);
                    }
                    {
                        let guard = self
                            .owner
                            .domain
                            .try_read(self.operation)
                            .map_err(CloudGetError::Domain)?;
                        let store = self.owner.try_store().map_err(CloudGetError::from)?;
                        self.admission.tuple.revalidate(&store)?;
                        guard
                            .check_claim_send(&self.admission.continuation, &store)
                            .map_err(CloudGetError::from)?;
                    }
                    // Last pure original-operation/latch/time check, after all
                    // provider/Store work, immediately before the actual send.
                    if self.clock.now()? >= self.admission.tuple.deadlines.refresh_at {
                        return Err(CloudGetError::Stale);
                    }
                    self.clock.check(self.operation, false)?;
                    self.admission.consumed = true;
                    let request = self.request.as_ref().ok_or(CloudGetError::Stale)?;
                    let host = self.admission.tuple.scope.host_id;
                    let response = configured_cloud_claim_send(
                        self.http.as_ref().ok_or(CloudGetError::Stale)?,
                        host,
                        request,
                        &access,
                        self.operation,
                    );
                    self.response = Some(response);
                    self.phase = CloudClaimPhase::Clock;
                    Ok(false)
                }
                CloudClaimPhase::Clock => {
                    let floor = self.checkpoint()?;
                    let access = self.provider(self.clock.now()?.max(floor))?;
                    if self.access.as_ref() != Some(&access) {
                        return Err(CloudGetError::Stale);
                    }
                    self.clock.check(self.operation, false)?;
                    // Even a valid Claim response grants NOTHING. The caller's
                    // pre-armed Get action reconciles success AND unknown outcomes.
                    self.response
                        .as_ref()
                        .ok_or(CloudGetError::Stale)?
                        .as_ref()
                        .map_err(|error| CloudGetError::Http(*error))?;
                    self.phase = CloudClaimPhase::Complete;
                    Ok(true)
                }
                CloudClaimPhase::Complete | CloudClaimPhase::Terminal => Err(CloudGetError::Stale),
            });
        if matches!(result, Err(CloudGetError::Domain(domain::Error::Busy))) {
            return result;
        }
        if let Err(error) = result {
            if error.is_uncertain() {
                self.owner.domain.cloud_uncertain();
            }
            self.terminal = Some(error);
            self.phase = CloudClaimPhase::Terminal;
        }
        result
    }
}
#[cfg(any(unix, windows))]
fn configured_cloud_claim_send(
    transport: &lomi_host_http::DataTransport,
    host: HostId,
    request: &lomi_remote_protocol::http::RuntimeClaimParams,
    access: &lomi_remote_protocol::HostAccessCredential,
    operation: &Operation<'_>,
) -> Result<lomi_remote_protocol::http::RuntimeClaimResult, lomi_host_http::Error> {
    let budget = OriginalOperationHttpBudget { operation };
    let check = || budget.check();
    transport
        .with_budget(budget.deadline(), &check)
        .runtime_claim(host, request, access)
}

#[cfg(any(unix, windows))]
#[derive(Clone, PartialEq, Eq)]
struct LogoutEpochTuple {
    trusted: lomi_host_auth::Config,
    identity: Identity,
    runtime: lomi_remote_protocol::RuntimeId,
    configuration: LocalAuthConfiguration,
    public_state: lomi_host_store::PublicConfigurationState,
    public_document: PublicDocument,
    generation: u64,
    verified: Option<u64>,
    cloud_may_exist: Option<bool>,
    pending: Option<HostPublicationIntent>,
    epoch: DecimalU64,
    deadlines: lomi_host_auth::CredentialDeadlines,
}
#[cfg(any(unix, windows))]
impl LogoutEpochTuple {
    fn read(
        store: &HostStore,
        trusted: &lomi_host_auth::Config,
        epoch: DecimalU64,
        deadlines: lomi_host_auth::CredentialDeadlines,
    ) -> Result<Self, CloudGetError> {
        let identity = store.identity().clone();
        let configuration = store.auth_configuration()?.ok_or(CloudGetError::Stale)?;
        configuration.validate().map_err(|_| CloudGetError::Stale)?;
        let derived = lomi_host_auth::Config::new(
            identity.host_id,
            identity.profile_id,
            configuration.origin.as_str().to_owned(),
            configuration
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| CloudGetError::Stale)?,
        )
        .map_err(CloudGetError::Provider)?;
        if &derived != trusted {
            return Err(CloudGetError::Stale);
        }
        let public_state = store
            .public_configuration_state()?
            .ok_or(CloudGetError::Stale)?;
        let public_document = store.public_current()?;
        if !store.public_configuration_ready()?
            || public_state.prepared.is_some()
            || public_state.current.as_ref() != Some(&public_document)
            || public_document.configuration()?.authentication.as_ref() != Some(&configuration)
        {
            return Err(CloudGetError::Stale);
        }
        let state = store.authorization_state()?;
        if !state.locked || !state.pending_cloud_revoke {
            return Err(CloudGetError::Stale);
        }
        Ok(Self {
            trusted: trusted.clone(),
            identity,
            runtime: store.runtime_id(),
            configuration,
            public_state,
            public_document,
            generation: state.generation,
            verified: store.verified_authorization_generation()?,
            cloud_may_exist: store.cloud_authorization_may_exist()?,
            pending: store.pending_host_publication()?,
            epoch,
            deadlines,
        })
    }
    fn revalidate(&self, store: &HostStore) -> Result<(), CloudGetError> {
        if Self::read(store, &self.trusted, self.epoch, self.deadlines)? != *self {
            return Err(CloudGetError::Stale);
        }
        Ok(())
    }
}
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogoutEpochPhase {
    Prepare,
    Send,
    Clock,
    Accept,
    Final,
    Complete,
    Terminal,
}
#[cfg(any(unix, windows))]
pub(super) struct CoherentLogoutEpoch<
    'd,
    'o,
    'w,
    'p,
    'i,
    S: lomi_platform::secrets::SecretStorage + ?Sized,
> {
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
    clock: CloudActionClock<'i>,
    generation: u64,
    scope: Option<domain::LogoutRecoveryScope<'d, 'o>>,
    tuple: Option<LogoutEpochTuple>,
    access: Option<lomi_remote_protocol::HostAccessCredential>,
    http: Option<lomi_host_http::DataTransport>,
    response: Option<Result<lomi_remote_protocol::HostRuntimeGetResult, lomi_host_http::Error>>,
    provider_invalid: bool,
    accepted_epoch: Option<DecimalU64>,
    phase: LogoutEpochPhase,
    terminal: Option<CloudGetError>,
    allow_identity_revoke: bool,
}
#[cfg(any(unix, windows))]
impl SharedOwner {
    #[expect(
        clippy::too_many_arguments,
        reason = "recovery binds the original operation, actual provider, IO exclusion and closed gate"
    )]
    pub(super) fn begin_logout_epoch<
        'd,
        'o,
        'w,
        'p,
        'i,
        S: lomi_platform::secrets::SecretStorage + ?Sized,
    >(
        &'d self,
        operation: &'o Operation<'o>,
        auth: &'w mut lomi_host_auth::HostAuth<'p, S>,
        io: &'i super::public_configuration::WorkerPublicIo<'i>,
        gate: &'i std::sync::atomic::AtomicBool,
        paused: &'i std::sync::atomic::AtomicBool,
        stopping: &'i std::sync::atomic::AtomicBool,
        base: u64,
        anchor: std::time::Instant,
        generation: u64,
    ) -> CoherentLogoutEpoch<'d, 'o, 'w, 'p, 'i, S> {
        CoherentLogoutEpoch {
            owner: self,
            operation,
            auth,
            clock: CloudActionClock {
                io,
                gate,
                paused,
                stopping,
                base,
                anchor,
            },
            generation,
            scope: None,
            tuple: None,
            access: None,
            http: None,
            response: None,
            provider_invalid: false,
            accepted_epoch: None,
            phase: LogoutEpochPhase::Prepare,
            terminal: None,
            allow_identity_revoke: false,
        }
    }
}
#[cfg(any(unix, windows))]
impl<S: lomi_platform::secrets::SecretStorage + ?Sized> CoherentLogoutEpoch<'_, '_, '_, '_, '_, S> {
    pub(super) fn allows_identity_revoke(&self) -> bool {
        self.allow_identity_revoke
    }
    fn checkpoint(&mut self) -> Result<u64, CloudGetError> {
        self.clock.check(self.operation, true)?;
        let now = self.clock.now()?;
        let mut guard = self
            .owner
            .domain
            .try_read(self.operation)
            .map_err(CloudGetError::Domain)?;
        let mut store = self.owner.try_store().map_err(CloudGetError::from)?;
        self.tuple
            .as_ref()
            .ok_or(CloudGetError::Stale)?
            .revalidate(&store)?;
        guard
            .checkpoint_logout_recovery_clock(
                self.scope.as_ref().ok_or(CloudGetError::Stale)?,
                &mut store,
                now,
            )
            .map_err(CloudGetError::from)
    }
    fn provider(
        &self,
        now: u64,
        epoch: DecimalU64,
    ) -> Result<lomi_remote_protocol::HostAccessCredential, CloudGetError> {
        let tuple = self.tuple.as_ref().ok_or(CloudGetError::Stale)?;
        if self.auth.status() != lomi_host_auth::Status::Ready
            || self.auth.trusted_configuration() != &tuple.trusted
            || self
                .auth
                .credential_deadlines()
                .map_err(CloudGetError::Provider)?
                != tuple.deadlines
            || self
                .auth
                .verified_host_access_epoch()
                .map_err(CloudGetError::Provider)?
                != epoch
        {
            return Err(CloudGetError::Stale);
        }
        self.auth
            .access_credential(now)
            .map_err(CloudGetError::Provider)
    }
    pub(super) fn try_step(&mut self) -> Result<bool, CloudGetError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.phase == LogoutEpochPhase::Complete {
            return Err(CloudGetError::Stale);
        }
        let result = self
            .clock
            .check(self.operation, true)
            .and_then(|()| match self.phase {
                LogoutEpochPhase::Prepare => {
                    if self.auth.status() != lomi_host_auth::Status::Ready {
                        return Err(CloudGetError::Stale);
                    }
                    let trusted = self.auth.trusted_configuration().clone();
                    let epoch = self
                        .auth
                        .verified_host_access_epoch()
                        .map_err(CloudGetError::Provider)?;
                    let deadlines = self
                        .auth
                        .credential_deadlines()
                        .map_err(CloudGetError::Provider)?;
                    self.access = Some(
                        self.auth
                            .access_credential(self.clock.now()?)
                            .map_err(CloudGetError::Provider)?,
                    );
                    let tuple;
                    {
                        let mut guard = self
                            .owner
                            .domain
                            .try_read(self.operation)
                            .map_err(CloudGetError::Domain)?;
                        let mut store = self.owner.try_store().map_err(CloudGetError::from)?;
                        tuple = LogoutEpochTuple::read(&store, &trusted, epoch, deadlines)?;
                        if tuple.generation != self.generation {
                            return Err(CloudGetError::Stale);
                        }
                        let scope = guard
                            .prepare_logout_recovery(&store)
                            .map_err(CloudGetError::from)?;
                        guard
                            .checkpoint_logout_recovery_clock(&scope, &mut store, self.clock.now()?)
                            .map_err(CloudGetError::from)?;
                        self.scope = Some(scope);
                    }
                    let pin = tuple
                        .configuration
                        .remote_api_origin
                        .as_ref()
                        .ok_or(CloudGetError::Stale)?
                        .as_str()
                        .to_owned();
                    let origin = lomi_host_http::RemoteApiOrigin::new(&trusted, pin)
                        .map_err(CloudGetError::Http)?;
                    self.http = Some(
                        self.clock
                            .io
                            .data_transport(origin)
                            .map_err(CloudGetError::Http)?,
                    );
                    self.tuple = Some(tuple);
                    self.phase = LogoutEpochPhase::Send;
                    Ok(false)
                }
                LogoutEpochPhase::Send => {
                    let floor = self.checkpoint()?;
                    let epoch = self.tuple.as_ref().ok_or(CloudGetError::Stale)?.epoch;
                    let access = self.provider(self.clock.now()?.max(floor), epoch)?;
                    if self.access.as_ref() != Some(&access) {
                        return Err(CloudGetError::Stale);
                    }
                    {
                        let guard = self
                            .owner
                            .domain
                            .try_read(self.operation)
                            .map_err(CloudGetError::Domain)?;
                        let store = self.owner.try_store().map_err(CloudGetError::from)?;
                        self.tuple
                            .as_ref()
                            .ok_or(CloudGetError::Stale)?
                            .revalidate(&store)?;
                        guard
                            .check_logout_recovery_send(
                                self.scope.as_ref().ok_or(CloudGetError::Stale)?,
                                &store,
                            )
                            .map_err(CloudGetError::from)?;
                    }
                    let tuple = self.tuple.as_ref().ok_or(CloudGetError::Stale)?;
                    if self.clock.now()? >= tuple.deadlines.access_expires_at {
                        return Err(CloudGetError::Provider(lomi_host_auth::Error::Expired));
                    }
                    self.clock.check(self.operation, true)?;
                    let response = configured_logout_epoch_send(
                        self.http.as_ref().ok_or(CloudGetError::Stale)?,
                        tuple.identity.host_id,
                        &access,
                        self.operation,
                    );
                    self.response = Some(response);
                    self.phase = LogoutEpochPhase::Clock;
                    Ok(false)
                }
                LogoutEpochPhase::Clock => {
                    let floor = self.checkpoint()?;
                    let epoch = self.tuple.as_ref().ok_or(CloudGetError::Stale)?.epoch;
                    self.provider(self.clock.now()?.max(floor), epoch)?;
                    self.clock.check(self.operation, true)?;
                    if let Some(Err(error)) = self.response.as_ref() {
                        self.allow_identity_revoke = true;
                        return Err(CloudGetError::Http(*error));
                    }
                    self.phase = LogoutEpochPhase::Accept;
                    Ok(false)
                }
                LogoutEpochPhase::Accept => {
                    let floor = self.checkpoint()?;
                    let epoch = self.tuple.as_ref().ok_or(CloudGetError::Stale)?.epoch;
                    self.provider(self.clock.now()?.max(floor), epoch)?;
                    self.clock.check(self.operation, true)?;
                    let snapshot = self
                        .response
                        .as_ref()
                        .ok_or(CloudGetError::Stale)?
                        .as_ref()
                        .map_err(|error| CloudGetError::Http(*error))?
                        .clone();
                    self.accepted_epoch = Some(snapshot.host_access_epoch);
                    // Provider uncertainty precedes ANY post-provider clock/fence
                    // error. A successful epoch commit cannot restore remote Ready.
                    match self.auth.accept_runtime_observation(
                        epoch,
                        snapshot,
                        self.clock.now()?.max(floor),
                    ) {
                        Err(error) if error != lomi_host_auth::Error::InvalidResponse => {
                            return Err(CloudGetError::Provider(error));
                        }
                        Err(_) => self.provider_invalid = true,
                        Ok(()) => self.provider_invalid = false,
                    }
                    self.phase = LogoutEpochPhase::Final;
                    Ok(false)
                }
                LogoutEpochPhase::Final => {
                    let floor = self.checkpoint()?;
                    if !self.provider_invalid {
                        self.provider(
                            self.clock.now()?.max(floor),
                            self.accepted_epoch.ok_or(CloudGetError::Stale)?,
                        )?;
                    }
                    self.clock.check(self.operation, true)?;
                    self.allow_identity_revoke = true;
                    if self.provider_invalid {
                        return Err(CloudGetError::Http(lomi_host_http::Error::InvalidResponse));
                    }
                    self.phase = LogoutEpochPhase::Complete;
                    Ok(true)
                }
                LogoutEpochPhase::Complete | LogoutEpochPhase::Terminal => {
                    Err(CloudGetError::Stale)
                }
            });
        if matches!(result, Err(CloudGetError::Domain(domain::Error::Busy))) {
            return result;
        }
        if let Err(error) = result {
            if error.is_uncertain() {
                self.owner.domain.cloud_uncertain();
            }
            self.terminal = Some(error);
            self.phase = LogoutEpochPhase::Terminal;
        }
        result
    }
}
#[cfg(any(unix, windows))]
fn configured_logout_epoch_send(
    transport: &lomi_host_http::DataTransport,
    host: HostId,
    access: &lomi_remote_protocol::HostAccessCredential,
    operation: &Operation<'_>,
) -> Result<lomi_remote_protocol::HostRuntimeGetResult, lomi_host_http::Error> {
    let budget = OriginalOperationHttpBudget { operation };
    let check = || budget.check();
    transport
        .with_budget(budget.deadline(), &check)
        .runtime_get(host, access)
}

#[cfg(any(unix, windows))]
impl<S: lomi_platform::secrets::SecretStorage + ?Sized>
    ConfiguredNormalPublication<'_, '_, '_, '_, S>
{
    pub(super) fn finish_heartbeat_only(&mut self) -> Result<(), PublicationError> {
        self.boundary()?;
        let now = self.now()?;
        let observation = self.observation.take().ok_or(PublicationError::Stale)?;
        observation
            .validate_provider(self.auth, now)
            .map_err(PublicationError::from)?;
        self.boundary()?;
        observation
            .complete_heartbeat_only(now)
            .map_err(PublicationError::from)
    }
}

// Integrate into unix/shared_owner.rs only as part of Root's whole-graph switch.
// Both use the existing LOCAL read path (including remote FailClosed/no Ready).
impl SharedOwner {
    pub(super) fn local_status(
        &self,
        operation: &Operation<'_>,
    ) -> Result<lomi_remote_protocol::ipc::LocalStatus, Error> {
        self.read(operation, |store| {
            use lomi_remote_protocol::ipc::{LocalSharing, LocalStatus};
            Ok(LocalStatus {
                host_name: store.host_display_name()?.ok_or(StoreError::Storage)?,
                host_id: store.identity().host_id,
                runtime_id: store.runtime_id(),
                sharing: if store.list_projects()?.iter().any(|project| project.consent) {
                    LocalSharing::Enabled
                } else {
                    LocalSharing::Disabled
                },
            })
        })
    }

    pub(super) fn default_shell(
        &self,
        operation: &Operation<'_>,
    ) -> Result<Option<lomi_host_store::DefaultShellProfile>, Error> {
        self.read(operation, HostStore::default_shell)
    }

    pub(super) fn projection_hint(&self) -> Option<u64> {
        self.domain.projection_hint()
    }

    pub(super) fn maintenance_status(
        &self,
        operation: &Operation<'_>,
    ) -> Result<lomi_remote_protocol::ipc::LocalMaintenanceStatus, Error> {
        self.read(operation, HostStore::maintenance_status)
    }

    pub(super) fn shell_profile(
        &self,
        operation: &Operation<'_>,
        workspace_id: WorkspaceId,
        profile_id: &lomi_remote_protocol::rpc::HostProfileId,
    ) -> Result<Option<lomi_remote_protocol::ipc::LocalShellProfileRegister>, Error> {
        self.read(operation, |store| {
            store.shell_profile(workspace_id, profile_id)
        })
    }

    pub(super) fn shell_profile_with_cwd_override(
        &self,
        operation: &Operation<'_>,
        workspace_id: WorkspaceId,
        profile_id: &lomi_remote_protocol::rpc::HostProfileId,
    ) -> Result<
        Option<(
            lomi_remote_protocol::ipc::LocalShellProfileRegister,
            Option<std::path::PathBuf>,
        )>,
        Error,
    > {
        self.read(operation, |store| {
            store.shell_profile_with_cwd_override(workspace_id, profile_id)
        })
    }
}

// Outcome shapes shared with the local IPC file and terminal effects.
/// Final durable outcome to persist for the retained permit.
#[derive(Clone)]
pub(super) struct RemoteEffectOutcome {
    pub(super) state: OperationState,
    pub(super) effect: lomi_remote_protocol::Effect,
    pub(super) result: Option<OperationResult>,
    pub(super) projection: Option<WorkspaceState>,
}
/// Host-resolved file mutation: the exact request plus the pinned root inputs.
#[derive(Clone)]
pub(super) struct RemoteFilePlan {
    pub(super) call: lomi_remote_protocol::rpc::RpcCall,
    pub(super) workspace_id: lomi_remote_protocol::WorkspaceId,
    pub(super) epoch: lomi_remote_protocol::WorkspaceEpoch,
    pub(super) root: std::path::PathBuf,
}

#[cfg(test)]
mod worker_ready_retry_tests {
    use super::*;
    use lomi_host_auth::{Config, HostAuth};
    use lomi_host_store::{HostStore, Limits, PublicDocument};
    use lomi_platform::secrets::{
        ProviderKind, ProviderStatus, SecretBundle, SecretStorage, StorageState,
    };
    use lomi_remote_crypto::{
        HostEnrollmentChallengeContext, prepare_host_enrollment_challenge,
        verify_host_key_initiation,
    };
    use lomi_remote_protocol::{
        DecimalU64, EnrollmentId, EnrollmentInitiateResult, HostAuthorizationId,
        HostAuthorizationResult, HostEnrollmentTokenContext, HostId, HostRegisterResult,
        LocalIpcVersion,
        ipc::{LocalAuthConfiguration, LocalAuthProvider, LocalFileAcknowledgement},
    };
    use std::{
        fs,
        path::PathBuf,
        sync::{Arc, Mutex, atomic::AtomicBool},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    struct MemoryStorage(Arc<Mutex<Option<Vec<u8>>>>);
    impl SecretStorage for MemoryStorage {
        fn status(&self) -> ProviderStatus {
            ProviderStatus {
                kind: Some(ProviderKind::ProtectedFile),
                state: StorageState::Available,
            }
        }
        fn load(&self) -> Result<Option<SecretBundle>, lomi_platform::secrets::Error> {
            self.0
                .lock()
                .unwrap()
                .clone()
                .map(SecretBundle::new)
                .transpose()
        }
        fn replace(&mut self, bundle: &SecretBundle) -> Result<(), lomi_platform::secrets::Error> {
            *self.0.lock().unwrap() = Some(bundle.expose().to_vec());
            Ok(())
        }
    }

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            #[cfg(target_os = "macos")]
            let temp_root = PathBuf::from("/private/tmp");
            #[cfg(not(target_os = "macos"))]
            let temp_root = std::env::temp_dir().canonicalize().unwrap();
            let path = temp_root.join(format!(
                "lomi-worker-ready-retry-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            // Windows needs the private ACL that the profile lock creates.
            #[cfg(windows)]
            drop(lomi_platform::windows::OwnerLock::acquire(&path).unwrap());
            #[cfg(not(windows))]
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wall_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn ready_auth<'a>(
        storage: &'a mut MemoryStorage,
        config: Config,
        host_id: HostId,
        now: u64,
    ) -> HostAuth<'a, dyn SecretStorage + 'a> {
        let mut auth =
            HostAuth::open(storage as &mut dyn SecretStorage, config.clone(), now).unwrap();
        auth.initialize().unwrap();
        let initiation = auth.init_request().unwrap();
        let committed = verify_host_key_initiation(&initiation).unwrap();
        let pin = committed.descriptor.commitment().unwrap();
        auth.accept_initiation(
            EnrollmentInitiateResult {
                enrollment_id: EnrollmentId::from_bytes([3; 16]).unwrap(),
                device_code: "synthetic_device".to_owned().try_into().unwrap(),
                user_code: "SYNTHETIC-CODE".to_owned().try_into().unwrap(),
                expires_in_seconds: DecimalU64(600),
                poll_interval_seconds: DecimalU64(5),
            },
            now,
        )
        .unwrap();
        let challenge = prepare_host_enrollment_challenge(
            &committed,
            &pin,
            [4; 16],
            &HostEnrollmentChallengeContext {
                enrollment_id: [3; 16],
                bootstrap_session_id: [5; 16],
                operation_id: [6; 16],
                nonce: [7; 32],
                audience: config.exchange_audience(),
                expires_at: DecimalU64(now + 500),
            },
        )
        .unwrap();
        let challenge = challenge
            .canonical()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        auth.accept_tls_approval(
            config.origin(),
            HostEnrollmentTokenContext {
                account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                challenge: challenge.try_into().unwrap(),
            },
            "synthetic_bootstrap".to_owned().try_into().unwrap(),
            now,
        )
        .unwrap();
        auth.prepare_exchange(now).unwrap();
        let exchange = auth.exchange_request(now).unwrap();
        auth.accept_exchange(
            HostAuthorizationResult {
                account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                host_id,
                host_authorization_id: HostAuthorizationId::from_bytes([8; 16]).unwrap(),
                access: "synthetic_access".to_owned().try_into().unwrap(),
                refresh: "synthetic_refresh".to_owned().try_into().unwrap(),
                rotation_id: exchange.operation_id,
                expires_in_seconds: DecimalU64(300),
            },
            now,
        )
        .unwrap();
        auth.confirm_registration(HostRegisterResult {
            host_id,
            host_access_epoch: DecimalU64(12),
        })
        .unwrap();
        auth
    }

    /// A storage whose next `fail_loads` loads fail like an unreadable local store.
    struct FlakyStorage(Arc<Mutex<Option<Vec<u8>>>>, bool);
    impl SecretStorage for FlakyStorage {
        fn status(&self) -> ProviderStatus {
            MemoryStorage(self.0.clone()).status()
        }
        fn load(&self) -> Result<Option<SecretBundle>, lomi_platform::secrets::Error> {
            if self.1 {
                return Err(lomi_platform::secrets::Error::Io);
            }
            MemoryStorage(self.0.clone()).load()
        }
        fn replace(&mut self, bundle: &SecretBundle) -> Result<(), lomi_platform::secrets::Error> {
            MemoryStorage(self.0.clone()).replace(bundle)
        }
    }

    /// A Host signed in with a Ready auth, before its auth worker starts.
    fn ready_loop_host() -> (
        TestDirectory,
        Arc<super::super::platform::OwnerEndpoint>,
        Arc<SharedOwner>,
        Arc<Mutex<Option<Vec<u8>>>>,
        lomi_remote_protocol::HostId,
    ) {
        let directory = TestDirectory::new();
        let now = wall_now();
        let mut store =
            HostStore::open(&directory.0.join("host.sqlite3"), Limits::default()).unwrap();
        let identity = store.identity().clone();
        let config = Config::new(
            identity.host_id,
            identity.profile_id,
            "https://identity.example".into(),
            "host".to_owned().try_into().unwrap(),
        )
        .unwrap();
        let local = LocalAuthConfiguration {
            version: 1,
            origin: "https://identity.example".to_owned().try_into().unwrap(),
            remote_api_origin: None,
            relay_endpoint: None,
            client_id: "host".to_owned().try_into().unwrap(),
            provider: if cfg!(windows) {
                LocalAuthProvider::WindowsDpapi
            } else {
                LocalAuthProvider::ProtectedFile
            },
            keychain_path: None,
            protected_file_acknowledgement: (!cfg!(windows))
                .then_some(LocalFileAcknowledgement::OsPermissionsOnly),
        };
        store.configure_auth(&local).unwrap();
        let public = PublicDocument::encode(&lomi_platform::public_config::Configuration {
            version: 1,
            revision: 1,
            authentication: Some(local.clone()),
        })
        .unwrap();
        let intent = store.public_prepare(None, &public).unwrap();
        store.public_finish(intent.operation_id, &public).unwrap();
        let owner = SharedOwner::new(store).unwrap();
        let data = Arc::new(Mutex::new(None));
        {
            let mut storage = MemoryStorage(data.clone());
            let auth = ready_auth(&mut storage, config, identity.host_id, now);
            let cancelled = AtomicBool::new(false);
            let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
            owner.seed_test_ready(&operation, &auth).unwrap();
        }
        let profile = directory.0.join("profile");
        #[cfg(not(windows))]
        fs::create_dir(&profile).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let endpoint = Arc::new(
            super::super::platform::OwnerEndpoint::bind(
                super::super::platform::OwnerLock::acquire(&profile).unwrap(),
                super::super::platform::LocalDiscovery {
                    version: LocalIpcVersion::CURRENT,
                    profile_id: identity.profile_id,
                    host_id: identity.host_id,
                    runtime_id: owner.try_store().unwrap().runtime_id(),
                    build_id: "auth-loop-tests".to_owned(),
                },
            )
            .unwrap(),
        );
        (directory, endpoint, owner, data, identity.host_id)
    }

    /// Runs the real auth worker loop with a Ready auth, injects one `StoreFailure` after the gate
    /// opened and returns the loop's event log once the gate is open again. The first
    /// `failing_reopens` re-opens of the provider fail like an unreadable store.
    fn recovery_loop_events(failing_reopens: usize) -> Vec<String> {
        use super::super::auth::start_with_hooks;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_directory, endpoint, owner, data, host_id) = ready_loop_host();
        let opens = Arc::new(AtomicUsize::new(0));
        let rotations = Arc::new(AtomicUsize::new(0));
        let (provider_opens, provider_data) = (opens.clone(), data.clone());
        let rotation_count = rotations.clone();
        let hooks = Arc::new(super::super::auth::LoopHooks {
            provider: Box::new(move || {
                // Open 0 is the first start; the next `failing_reopens` opens cannot read.
                let n = provider_opens.fetch_add(1, Ordering::SeqCst);
                let failing = n >= 1 && n <= failing_reopens;
                Ok(Box::new(FlakyStorage(provider_data.clone(), failing)))
            }),
            ready_http: Arc::new(move |request| {
                let WorkerReadyRequest::Rotate(request) = request else {
                    panic!("ready authorization must rotate");
                };
                // Each rotation needs fresh tokens: reusing the current ones is an invalid response.
                let n = rotation_count.fetch_add(1, Ordering::SeqCst);
                Ok(WorkerReadyResponse::Rotate(HostAuthorizationResult {
                    account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                    host_id,
                    host_authorization_id: request.host_authorization_id,
                    access: format!("rotated_access_{n}").try_into().unwrap(),
                    refresh: format!("rotated_refresh_{n}").try_into().unwrap(),
                    rotation_id: request.rotation_id,
                    expires_in_seconds: DecimalU64(300),
                }))
            }),
            fail_once: AtomicBool::new(true),
            events: Mutex::new(Vec::new()),
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let (handle, worker) =
            start_with_hooks(endpoint, owner.clone(), stopping.clone(), hooks.clone());
        let deadline = Instant::now() + Duration::from_secs(30);
        // Recovered = the failure happened, every planned re-open ran, and the gate is open again.
        let recovered = || {
            let events = hooks.events.lock().unwrap();
            events.iter().any(|e| e.starts_with("failed"))
                && events.iter().filter(|e| e.starts_with("open")).count() >= 2 + failing_reopens
                && rotations.load(Ordering::SeqCst) >= 2
                && !handle.gate_closed()
        };
        while !recovered() {
            assert!(
                Instant::now() < deadline,
                "no recovery: {:?}",
                hooks.events.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        stopping.store(true, Ordering::Release);
        worker.join().unwrap();
        drop(handle);
        let events = hooks.events.lock().unwrap().clone();
        drop(owner);
        events
    }

    #[test]
    fn auth_loop_reopens_and_reopens_the_gate_after_an_injected_store_failure() {
        let events = recovery_loop_events(0);
        // The gate is closed while opening, closes on the failure, and stays closed through the
        // backoff until the next open reaches Ready.
        assert_eq!(
            events[..4],
            [
                "open gate_closed=true",
                "inject_store_failure gate_closed=false",
                "failed gate_closed=true",
                "open gate_closed=true",
            ],
            "{events:?}"
        );
    }

    #[test]
    fn auth_loop_chains_another_backoff_when_the_reopen_fails_once() {
        let events = recovery_loop_events(1);
        assert_eq!(
            events[..5],
            [
                "open gate_closed=true",
                "inject_store_failure gate_closed=false",
                "failed gate_closed=true",
                "open gate_closed=true",
                "open gate_closed=true",
            ],
            "{events:?}"
        );
    }

    /// Update from Host 0.4.2: its key format is gone, so the Host must ask for a new sign-in
    /// (Locked) and start it with a new key, instead of staying Unavailable for good.
    #[test]
    fn auth_loop_turns_a_key_of_a_retired_format_into_a_new_sign_in() {
        use super::super::auth::start_with_hooks;
        use lomi_remote_protocol::ipc::{LocalAuthPhase, LocalCall, LocalLoginStart, LocalResult};
        use std::sync::atomic::Ordering;
        let (_directory, endpoint, owner, data, _) = ready_loop_host();
        let stored = |data: &Mutex<Option<Vec<u8>>>| -> serde_json::Value {
            serde_json::from_slice(data.lock().unwrap().as_ref().unwrap()).unwrap()
        };
        let mut old = stored(&data);
        old["seed"][0] = 1.into();
        *data.lock().unwrap() = Some(serde_json::to_vec(&old).unwrap());
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        // A real sign-in records this before its first exchange.
        let generation = owner
            .auth_history(&operation)
            .unwrap()
            .authorization
            .generation;
        owner
            .begin_mark_cloud_authorization_possible(&operation, generation)
            .unwrap()
            .try_commit()
            .unwrap();

        let provider_data = data.clone();
        let hooks = Arc::new(super::super::auth::LoopHooks {
            provider: Box::new(move || Ok(Box::new(MemoryStorage(provider_data.clone())))),
            ready_http: Arc::new(|_| panic!("the old credentials must not be used")),
            fail_once: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let (handle, worker) = start_with_hooks(endpoint, owner.clone(), stopping.clone(), hooks);
        let wait = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "never reached: {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        wait("Locked", &|| {
            matches!(handle.dispatch(&operation, LocalCall::LoginStatus {}),
                Ok(LocalResult::LoginStatus(status)) if status.phase == LocalAuthPhase::Locked)
        });
        assert!(handle.gate_closed());
        assert_eq!(
            owner.auth_history(&operation).unwrap().cloud_may_exist,
            Some(false)
        );
        handle
            .dispatch(
                &operation,
                LocalCall::LoginStart(LocalLoginStart {
                    operation_id: OperationId::from_bytes([77; 16]).unwrap(),
                }),
            )
            .unwrap();
        wait("a new enrollment", &|| {
            stored(&data)["lifecycle"]["state"] == "PendingInit"
        });
        assert_eq!(stored(&data)["seed"][0], 2);
        stopping.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    fn drive<S: SecretStorage + ?Sized>(
        turn: &mut SoleWorkerReadyTurn<'_, '_, '_, '_, '_, '_, S>,
    ) -> Result<(), WorkerReadyError> {
        for _ in 0..8 {
            if turn.try_step()? {
                return Ok(());
            }
        }
        panic!("worker-ready turn exceeded its named stages");
    }

    #[test]
    fn gateway_failure_aborts_writer_and_fresh_owner_attempt_reuses_exact_rotation() {
        let directory = TestDirectory::new();
        let now = wall_now();
        let mut store =
            HostStore::open(&directory.0.join("host.sqlite3"), Limits::default()).unwrap();
        let identity = store.identity().clone();
        let config = Config::new(
            identity.host_id,
            identity.profile_id,
            "https://identity.example".into(),
            "host".to_owned().try_into().unwrap(),
        )
        .unwrap();
        let local = LocalAuthConfiguration {
            version: 1,
            origin: "https://identity.example".to_owned().try_into().unwrap(),
            remote_api_origin: Some("https://remote.example".to_owned().try_into().unwrap()),
            relay_endpoint: None,
            client_id: "host".to_owned().try_into().unwrap(),
            provider: if cfg!(windows) {
                LocalAuthProvider::WindowsDpapi
            } else {
                LocalAuthProvider::ProtectedFile
            },
            keychain_path: None,
            protected_file_acknowledgement: (!cfg!(windows))
                .then_some(LocalFileAcknowledgement::OsPermissionsOnly),
        };
        store.configure_auth(&local).unwrap();
        let public = PublicDocument::encode(&lomi_platform::public_config::Configuration {
            version: 1,
            revision: 1,
            authentication: Some(local.clone()),
        })
        .unwrap();
        let public_intent = store.public_prepare(None, &public).unwrap();
        store
            .public_finish(public_intent.operation_id, &public)
            .unwrap();
        let owner = SharedOwner::new(store).unwrap();
        let mut storage = MemoryStorage(Arc::new(Mutex::new(None)));
        let observed_storage = storage.0.clone();
        let mut auth = ready_auth(&mut storage, config, identity.host_id, now);

        let cancelled = AtomicBool::new(false);
        let seed_operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        owner.seed_test_ready(&seed_operation, &auth).unwrap();

        let profile = directory.0.join("profile");
        #[cfg(not(windows))]
        fs::create_dir(&profile).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let discovery = super::super::platform::LocalDiscovery {
            version: LocalIpcVersion::CURRENT,
            profile_id: identity.profile_id,
            host_id: identity.host_id,
            runtime_id: owner.try_store().unwrap().runtime_id(),
            build_id: "worker-ready-tests".to_owned(),
        };
        let endpoint = Arc::new(
            super::super::platform::OwnerEndpoint::bind(
                super::super::platform::OwnerLock::acquire(&profile).unwrap(),
                discovery.clone(),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "endpoint setup failed: {error:?}, profile={}, socket_bytes={}",
                    profile.display(),
                    profile
                        .join("host.sock")
                        .as_os_str()
                        .as_encoded_bytes()
                        .len()
                )
            }),
        );
        let setup = super::super::public_configuration::PublicSetup::new(endpoint);
        let paused = AtomicBool::new(false);
        let public_io = setup.enter_owned(&paused).unwrap().unwrap();
        let gate = AtomicBool::new(false);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let first_requests = requests.clone();
        let first_attempts = attempts.clone();
        let first_http: WorkerReadyFakeHttp = Box::new(move |request| {
            let WorkerReadyRequest::Rotate(request) = request else {
                panic!("ready authorization must rotate");
            };
            first_requests.lock().unwrap().push(request.clone());
            match first_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => return Err(lomi_host_http::Error::GatewayUnavailable),
                1 => {
                    return Err(lomi_host_http::Error::Remote(
                        lomi_host_http::HostFailure::ServiceUnavailable,
                    ));
                }
                _ => {}
            }
            Ok(WorkerReadyResponse::Rotate(HostAuthorizationResult {
                account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                host_id: identity.host_id,
                host_authorization_id: request.host_authorization_id,
                access: "rotated_access".to_owned().try_into().unwrap(),
                refresh: "rotated_refresh".to_owned().try_into().unwrap(),
                rotation_id: request.rotation_id,
                expires_in_seconds: DecimalU64(300),
            }))
        });

        let first_operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        let mut first_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now,
            Instant::now(),
            first_http,
        );
        let mut first_turn = first_attempt.begin_ready(&owner, &first_operation).unwrap();
        assert_eq!(first_turn.try_step(), Ok(false));
        let original_request = first_turn.attempt.auth.rotation_request(now).unwrap();
        let original_deadlines = first_turn.attempt.auth.credential_deadlines().unwrap();
        assert_eq!(
            first_turn.try_step(),
            Err(WorkerReadyError::Http(
                lomi_host_http::Error::GatewayUnavailable
            ))
        );
        drop(first_turn);
        drop(first_attempt);

        assert!(gate.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);
        assert_eq!(auth.rotation_request(now).unwrap(), original_request);
        assert_eq!(auth.credential_deadlines().unwrap(), original_deadlines);
        {
            let store = owner.try_store().unwrap();
            assert_eq!(store.verified_authorization_generation().unwrap(), Some(0));
            assert_eq!(store.authorization_state().unwrap().generation, 0);
            assert_eq!(store.login_intent().unwrap(), None);
            assert!(store.public_configuration_ready().unwrap());
        }

        let second_cancelled = AtomicBool::new(false);
        let second_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &second_cancelled);
        let second_requests = requests.clone();
        let second_attempts = attempts.clone();
        let second_http: WorkerReadyFakeHttp = Box::new(move |request| {
            let WorkerReadyRequest::Rotate(request) = request else {
                panic!("ready authorization must retry the same rotation");
            };
            second_requests.lock().unwrap().push(request.clone());
            assert_eq!(
                second_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                1
            );
            Err(lomi_host_http::Error::Remote(
                lomi_host_http::HostFailure::ServiceUnavailable,
            ))
        });
        let mut second_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now,
            Instant::now(),
            second_http,
        );
        let mut second_turn = second_attempt
            .begin_ready(&owner, &second_operation)
            .unwrap();
        assert_eq!(second_turn.try_step(), Ok(false));
        assert_eq!(
            second_turn.try_step(),
            Err(WorkerReadyError::Http(lomi_host_http::Error::Remote(
                lomi_host_http::HostFailure::ServiceUnavailable,
            )))
        );
        drop(second_turn);
        drop(second_attempt);
        assert!(gate.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);
        assert_eq!(auth.rotation_request(now).unwrap(), original_request);
        assert_eq!(auth.credential_deadlines().unwrap(), original_deadlines);
        {
            let store = owner.try_store().unwrap();
            assert_eq!(store.verified_authorization_generation().unwrap(), Some(0));
            assert_eq!(store.authorization_state().unwrap().generation, 0);
            assert_eq!(store.login_intent().unwrap(), None);
            assert!(store.public_configuration_ready().unwrap());
        }

        let third_cancelled = AtomicBool::new(false);
        let third_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &third_cancelled);
        let third_requests = requests.clone();
        let third_attempts = attempts.clone();
        let third_http: WorkerReadyFakeHttp = Box::new(move |request| {
            let WorkerReadyRequest::Rotate(request) = request else {
                panic!("ready authorization must retry the same rotation");
            };
            third_requests.lock().unwrap().push(request.clone());
            assert_eq!(
                third_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                2
            );
            Ok(WorkerReadyResponse::Rotate(HostAuthorizationResult {
                account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                host_id: identity.host_id,
                host_authorization_id: request.host_authorization_id,
                access: "rotated_access".to_owned().try_into().unwrap(),
                refresh: "rotated_refresh".to_owned().try_into().unwrap(),
                rotation_id: request.rotation_id,
                expires_in_seconds: DecimalU64(300),
            }))
        });
        let mut third_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now,
            Instant::now(),
            third_http,
        );
        let mut third_turn = third_attempt.begin_ready(&owner, &third_operation).unwrap();
        drive(&mut third_turn).unwrap();
        drop(third_turn);
        drop(third_attempt);

        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], original_request);
        assert_eq!(sent[1], original_request);
        assert_eq!(sent[2], original_request);
        assert_eq!(auth.status(), lomi_host_auth::Status::Ready);
        assert!(!gate.load(std::sync::atomic::Ordering::Acquire));
        let store = owner.try_store().unwrap();
        assert_eq!(store.verified_authorization_generation().unwrap(), Some(0));
        assert_eq!(store.authorization_state().unwrap().generation, 0);
        assert_eq!(store.login_intent().unwrap(), None);
        assert!(store.public_configuration_ready().unwrap());
        drop(store);
        drop(sent);

        // An expired, already durable rotation must stop before HTTP. Its
        // writer is safely abandoned, so explicit LoginStart can use the same
        // Domain immediately while the original rotation remains unchanged.
        auth.prepare_rotation(now).unwrap();
        let expired_request = auth.rotation_request(now).unwrap();
        let expired_deadlines = auth.credential_deadlines().unwrap();
        let provider_bundle_before_expiry = observed_storage.lock().unwrap().clone();
        let trusted = auth.trusted_configuration().clone();
        let expired_cancelled = AtomicBool::new(false);
        let expired_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &expired_cancelled);
        let expired_http: WorkerReadyFakeHttp =
            Box::new(|_| panic!("an expired rotation must not reach HTTP"));
        let mut expired_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now + 300,
            Instant::now(),
            expired_http,
        );
        let mut expired_turn = expired_attempt
            .begin_ready(&owner, &expired_operation)
            .unwrap();
        assert_eq!(
            expired_turn.try_step(),
            Err(WorkerReadyError::ExpiredBeforeAccept)
        );
        drop(expired_turn);
        drop(expired_attempt);
        assert!(gate.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);
        assert_eq!(auth.credential_deadlines().unwrap(), expired_deadlines);
        {
            let store = owner.try_store().unwrap();
            assert_eq!(store.verified_authorization_generation().unwrap(), Some(0));
            assert_eq!(store.login_intent().unwrap(), None);
            assert!(store.public_configuration_ready().unwrap());
        }
        drop(auth);
        assert_eq!(
            *observed_storage.lock().unwrap(),
            provider_bundle_before_expiry
        );
        let mut auth =
            HostAuth::open(&mut storage as &mut dyn SecretStorage, trusted.clone(), now).unwrap();
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);
        assert_eq!(auth.rotation_request(now).unwrap(), expired_request);
        assert_eq!(auth.credential_deadlines().unwrap(), expired_deadlines);

        let retry_expired_cancelled = AtomicBool::new(false);
        let retry_expired_operation = Operation::new(
            Instant::now() + Duration::from_secs(30),
            &retry_expired_cancelled,
        );
        let retry_expired_http: WorkerReadyFakeHttp =
            Box::new(|_| panic!("a cleanly expired retry must not reach HTTP"));
        let mut retry_expired_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now + 300,
            Instant::now(),
            retry_expired_http,
        );
        let mut retry_expired_turn = retry_expired_attempt
            .begin_ready(&owner, &retry_expired_operation)
            .unwrap();
        assert_eq!(
            retry_expired_turn.try_step(),
            Err(WorkerReadyError::ExpiredBeforeAccept)
        );
        drop(retry_expired_turn);
        drop(retry_expired_attempt);
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);
        assert_eq!(auth.credential_deadlines().unwrap(), expired_deadlines);
        assert_eq!(
            *observed_storage.lock().unwrap(),
            provider_bundle_before_expiry
        );
        drop(auth);
        let mut auth =
            HostAuth::open(&mut storage as &mut dyn SecretStorage, trusted, now).unwrap();
        assert_eq!(auth.rotation_request(now).unwrap(), expired_request);
        let login_cancelled = AtomicBool::new(false);
        let login_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &login_cancelled);
        let mut login = owner
            .begin_login(
                &login_operation,
                OperationId::from_bytes([31; 16]).unwrap(),
                local.clone(),
                0,
            )
            .unwrap();
        assert_eq!(login.try_commit().unwrap().generation, 0);
        assert_eq!(
            owner
                .try_store()
                .unwrap()
                .login_intent()
                .unwrap()
                .unwrap()
                .generation,
            0
        );

        // A real authorization rejection is not a safe preaccept abort. It
        // keeps the worker fenced and prevents the next owner operation from
        // reaching HTTP.
        let auth_cancelled = AtomicBool::new(false);
        let auth_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &auth_cancelled);
        let auth_requests = requests.clone();
        let auth_attempts = attempts.clone();
        let auth_http: WorkerReadyFakeHttp = Box::new(move |request| {
            let WorkerReadyRequest::Rotate(request) = request else {
                panic!("ready authorization must rotate");
            };
            auth_requests.lock().unwrap().push(request.clone());
            assert_eq!(
                auth_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                3
            );
            Err(lomi_host_http::Error::Remote(
                lomi_host_http::HostFailure::AuthRequired,
            ))
        });
        let mut auth_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now,
            Instant::now(),
            auth_http,
        );
        let mut auth_turn = auth_attempt.begin_ready(&owner, &auth_operation).unwrap();
        assert_eq!(auth_turn.try_step(), Ok(false));
        assert_eq!(
            auth_turn.try_step(),
            Err(WorkerReadyError::Http(lomi_host_http::Error::Remote(
                lomi_host_http::HostFailure::AuthRequired,
            )))
        );
        drop(auth_turn);
        drop(auth_attempt);
        assert!(gate.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(auth.status(), lomi_host_auth::Status::Rotating);

        let blocked_cancelled = AtomicBool::new(false);
        let blocked_operation =
            Operation::new(Instant::now() + Duration::from_secs(30), &blocked_cancelled);
        let blocked_http: WorkerReadyFakeHttp =
            Box::new(|_| panic!("a failed remote owner must not reach HTTP again"));
        let mut blocked_attempt = ConfiguredWorkerAttempt::for_test(
            &mut auth,
            &public_io,
            &gate,
            &paused,
            now,
            Instant::now(),
            blocked_http,
        );
        let mut blocked_turn = blocked_attempt
            .begin_ready(&owner, &blocked_operation)
            .unwrap();
        assert_eq!(
            blocked_turn.try_step(),
            Err(WorkerReadyError::Domain(domain::Error::Stale))
        );
        drop(blocked_turn);
        assert_eq!(requests.lock().unwrap().len(), 4);
    }

    #[test]
    fn postaccept_expiry_retains_remote_fence() {
        for preaccept_busy in [false, true] {
            let directory = TestDirectory::new();
            let now = wall_now();
            let mut store =
                HostStore::open(&directory.0.join("host.sqlite3"), Limits::default()).unwrap();
            let identity = store.identity().clone();
            let config = Config::new(
                identity.host_id,
                identity.profile_id,
                "https://identity.example".into(),
                "host".to_owned().try_into().unwrap(),
            )
            .unwrap();
            let local = LocalAuthConfiguration {
                version: 1,
                origin: "https://identity.example".to_owned().try_into().unwrap(),
                remote_api_origin: Some("https://remote.example".to_owned().try_into().unwrap()),
                relay_endpoint: None,
                client_id: "host".to_owned().try_into().unwrap(),
                provider: if cfg!(windows) {
                    LocalAuthProvider::WindowsDpapi
                } else {
                    LocalAuthProvider::ProtectedFile
                },
                keychain_path: None,
                protected_file_acknowledgement: (!cfg!(windows))
                    .then_some(LocalFileAcknowledgement::OsPermissionsOnly),
            };
            store.configure_auth(&local).unwrap();
            let public = PublicDocument::encode(&lomi_platform::public_config::Configuration {
                version: 1,
                revision: 1,
                authentication: Some(local),
            })
            .unwrap();
            let public_intent = store.public_prepare(None, &public).unwrap();
            store
                .public_finish(public_intent.operation_id, &public)
                .unwrap();
            let owner = SharedOwner::new(store).unwrap();
            let mut storage = MemoryStorage(Arc::new(Mutex::new(None)));
            let mut auth = ready_auth(&mut storage, config, identity.host_id, now);
            let cancelled = AtomicBool::new(false);
            let seed_operation =
                Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
            owner.seed_test_ready(&seed_operation, &auth).unwrap();

            let profile = directory.0.join("profile");
            #[cfg(not(windows))]
            fs::create_dir(&profile).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let endpoint = Arc::new(
                super::super::platform::OwnerEndpoint::bind(
                    super::super::platform::OwnerLock::acquire(&profile).unwrap(),
                    super::super::platform::LocalDiscovery {
                        version: LocalIpcVersion::CURRENT,
                        profile_id: identity.profile_id,
                        host_id: identity.host_id,
                        runtime_id: owner.try_store().unwrap().runtime_id(),
                        build_id: "worker-ready-tests".to_owned(),
                    },
                )
                .unwrap(),
            );
            let setup = super::super::public_configuration::PublicSetup::new(endpoint);
            let paused = AtomicBool::new(false);
            let public_io = setup.enter_owned(&paused).unwrap().unwrap();
            let gate = AtomicBool::new(false);
            let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let accepted_http = accepted.clone();
            let http: WorkerReadyFakeHttp = Box::new(move |request| {
                let WorkerReadyRequest::Rotate(request) = request else {
                    panic!("ready authorization must rotate");
                };
                accepted_http.store(true, std::sync::atomic::Ordering::Release);
                Ok(WorkerReadyResponse::Rotate(HostAuthorizationResult {
                    account_id: lomi_remote_protocol::AccountId::from_bytes([4; 16]).unwrap(),
                    host_id: identity.host_id,
                    host_authorization_id: request.host_authorization_id,
                    access: "rotated_access".to_owned().try_into().unwrap(),
                    refresh: "rotated_refresh".to_owned().try_into().unwrap(),
                    rotation_id: request.rotation_id,
                    expires_in_seconds: DecimalU64(300),
                }))
            });
            let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
            let mut attempt = ConfiguredWorkerAttempt::for_test(
                &mut auth,
                &public_io,
                &gate,
                &paused,
                now,
                Instant::now(),
                http,
            );
            let mut turn = attempt.begin_ready(&owner, &operation).unwrap();
            if preaccept_busy {
                let read_cancelled = AtomicBool::new(false);
                let read_operation =
                    Operation::new(Instant::now() + Duration::from_secs(30), &read_cancelled);
                let read_guard = owner.domain.try_read(&read_operation).unwrap();
                turn.terminal = Some(WorkerReadyError::Provider(lomi_host_auth::Error::Expired));
                assert_eq!(
                    turn.try_step(),
                    Err(WorkerReadyError::Domain(domain::Error::Busy))
                );
                assert_eq!(
                    turn.pending_abort_error(),
                    Some(WorkerReadyError::Provider(lomi_host_auth::Error::Expired))
                );
                drop(read_guard);
            } else {
                assert_eq!(turn.try_step(), Ok(false)); // prepare rotation
                assert_eq!(turn.try_step(), Ok(false)); // send accepted response
                assert!(accepted.load(std::sync::atomic::Ordering::Acquire));
                assert_eq!(turn.try_step(), Ok(false)); // durable clock checkpoint
                assert_eq!(turn.try_step(), Ok(false)); // provider accepts rotation
                assert!(turn.provider_accept_started);
                assert_eq!(turn.attempt.auth.status(), lomi_host_auth::Status::Ready);

                // Advance only the test clock between provider acceptance and Store
                // publication. This makes the original 300s expiry boundary exact.
                turn.attempt.base = now + 300;
                assert_eq!(
                    turn.try_step(),
                    Err(WorkerReadyError::Provider(lomi_host_auth::Error::Expired))
                );
            }
            drop(turn);
            drop(attempt);
            assert!(gate.load(std::sync::atomic::Ordering::Acquire));

            let retry_cancelled = AtomicBool::new(false);
            let retry_operation =
                Operation::new(Instant::now() + Duration::from_secs(30), &retry_cancelled);
            let no_http: WorkerReadyFakeHttp =
                Box::new(|_| panic!("postaccept expiry must retain the remote fence"));
            let mut retry = ConfiguredWorkerAttempt::for_test(
                &mut auth,
                &public_io,
                &gate,
                &paused,
                now + 300,
                Instant::now(),
                no_http,
            );
            let mut retry_turn = retry.begin_ready(&owner, &retry_operation).unwrap();
            assert_eq!(
                retry_turn.try_step(),
                Err(WorkerReadyError::Domain(domain::Error::Stale))
            );
            assert!(gate.load(std::sync::atomic::Ordering::Acquire));
        }
    }

    #[test]
    fn worker_remote_reads_retry_instead_of_denying_a_not_ready_domain() {
        // Seen live: the auth worker's cloud read met a terminal writer (or a
        // fence) and Denied sealed it. Not Ready is the worker's own business.
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile");
        #[cfg(not(windows))]
        fs::create_dir(&profile).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock = super::super::platform::OwnerLock::acquire(&profile).unwrap();
        let database = lock.prepare_database().unwrap();
        let store = HostStore::open(&database, Limits::default()).unwrap();
        let owner = SharedOwner::new(store).unwrap();
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        assert!(matches!(
            owner.remote_authorization(&operation),
            Err(Error::Domain(domain::Error::Busy))
        ));
        assert!(matches!(
            owner.cloud_worker_snapshot(&operation, 0),
            Err(Error::Domain(domain::Error::Busy))
        ));
    }

    #[test]
    fn owned_fresh_public_configuration_prepares_and_finishes() {
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile");
        #[cfg(not(windows))]
        fs::create_dir(&profile).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock = super::super::platform::OwnerLock::acquire(&profile).unwrap();
        let database = lock.prepare_database().unwrap();
        let mut store = HostStore::open(&database, Limits::default()).unwrap();
        super::super::public_configuration::startup(&mut store, lock.profile()).unwrap();
        let owner = SharedOwner::new(store).unwrap();
        let identity = owner.try_store().unwrap().identity().clone();
        let endpoint = Arc::new(
            super::super::platform::OwnerEndpoint::bind(
                lock,
                super::super::platform::LocalDiscovery {
                    version: LocalIpcVersion::CURRENT,
                    profile_id: identity.profile_id,
                    host_id: identity.host_id,
                    runtime_id: owner.try_store().unwrap().runtime_id(),
                    build_id: "public-configuration-tests".to_owned(),
                },
            )
            .unwrap(),
        );
        let setup = super::super::public_configuration::PublicSetup::new(endpoint);
        let authentication = LocalAuthConfiguration {
            version: 1,
            origin: "https://identity.example".to_owned().try_into().unwrap(),
            remote_api_origin: Some("https://remote.example".to_owned().try_into().unwrap()),
            relay_endpoint: None,
            client_id: "host".to_owned().try_into().unwrap(),
            provider: if cfg!(windows) {
                LocalAuthProvider::WindowsDpapi
            } else {
                LocalAuthProvider::ProtectedFile
            },
            keychain_path: None,
            protected_file_acknowledgement: (!cfg!(windows))
                .then_some(LocalFileAcknowledgement::OsPermissionsOnly),
        };
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        let mut turn = owner
            .begin_public_configuration(&operation, authentication.clone())
            .unwrap();

        setup.configure_owned(&mut turn).unwrap();

        let store = owner.try_store().unwrap();
        assert!(store.public_configuration_ready().unwrap());
        let state = store.public_configuration_state().unwrap().unwrap();
        assert!(state.prepared.is_none());
        assert_eq!(
            state
                .current
                .unwrap()
                .configuration()
                .unwrap()
                .authentication,
            Some(authentication.clone())
        );
        assert_eq!(store.auth_configuration().unwrap(), Some(authentication));
        assert_eq!(store.verified_authorization_generation().unwrap(), None);
        assert_eq!(store.login_intent().unwrap(), None);
        assert_eq!(store.deferred_login_intent().unwrap(), None);
    }
}
