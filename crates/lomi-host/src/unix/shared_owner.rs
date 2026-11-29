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
    Capability, CapabilitySet, ConsumerAuthorizationId, DecimalU64, Effect,
    HostSelfRetirementBinding, OperationId, OperationReceipt, OperationResult, OperationState,
    TerminalContext, WorkspaceContext, WorkspaceId,
    rpc::{HostProfile, WorkspaceState},
};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

#[path = "shared_owner/git.rs"]
mod git;
#[path = "shared_owner/host_metadata.rs"]
pub(super) mod host_metadata;
#[path = "shared_owner/operations.rs"]
mod operations;
#[path = "shared_owner/tunnel.rs"]
mod tunnel;
#[path = "shared_owner/workspace_removal.rs"]
mod workspace_removal;
pub(super) use git::{
    GitReceiptDisclosure, RemoteGitMutationBegin, RemoteGitMutationPreflight, RemoteGitReceipt,
    RemoteGitReceiptIoWatch, RemoteGitReceiptTurn, RemoteGitStartedReceipt,
    RemoteGitStartedReceiptIoWatch, RemoteGitStartedReceiptTurn, StartedGitContinuation,
};
pub(super) use host_metadata::suggested_host_display_name;
pub(super) use operations::{
    RemoteOperationAuthorization, RemoteOperationCancelProgress, RemoteOperationDisclosure,
};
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
            return Err(Error::Domain(domain::Error::Denied));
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

    /// Read local auth state while the exact Started Git writer owns the
    /// Shared pending barrier. This is observation only: the token is checked
    /// both before and after Store IO and never validates remote eligibility.
    pub(super) fn auth_status_started_git(
        &self,
        operation: &Operation<'_>,
        continuation: &StartedGitContinuation,
    ) -> Result<AuthStatusSnapshot, Error> {
        operation.check().map_err(Error::Domain)?;
        if !continuation.belongs_to(&self.domain) || !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let store = self.try_store()?;
        let snapshot = AuthStatusSnapshot {
            authorization: store.authorization_state().map_err(Error::Store)?,
            intent: store.login_intent().map_err(Error::Store)?,
            deferred_intent: store.deferred_login_intent().map_err(Error::Store)?,
        };
        operation.check().map_err(Error::Domain)?;
        if !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(snapshot)
    }

    pub(super) fn auth_selection_started_git(
        &self,
        operation: &Operation<'_>,
        continuation: &StartedGitContinuation,
    ) -> Result<AuthSelectionSnapshot, Error> {
        operation.check().map_err(Error::Domain)?;
        if !continuation.belongs_to(&self.domain) || !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let store = self.try_store()?;
        let snapshot = AuthSelectionSnapshot {
            identity: store.identity().clone(),
            configuration: store.auth_configuration().map_err(Error::Store)?,
            verified_generation: store
                .verified_authorization_generation()
                .map_err(Error::Store)?,
        };
        operation.check().map_err(Error::Domain)?;
        if !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(snapshot)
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

    pub(super) fn begin_chat_level<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        id: WorkspaceId,
        level: lomi_remote_protocol::ipc::ChatLevel,
    ) -> Result<WorkspaceWrite<'d, 'o>, Error> {
        self.begin_workspace_write(operation, WorkspaceChange::ChatLevel(id, level))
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
    ChatLevel(WorkspaceId, lomi_remote_protocol::ipc::ChatLevel),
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
            capabilities: project.chat_level.ceiling(),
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
                    WorkspaceChange::ChatLevel(id, level) => store.set_chat_level(id, level),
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
fn classify_cloud_outcome<T>(
    result: Result<T, StoreError>,
    postview: Result<StoreView, StoreError>,
    expected: fn(StoreError) -> bool,
) -> Result<(T, StoreView), StoreFailure<Error>> {
    let view = match postview {
        Ok(view) => view,
        Err(view_error) => {
            // The post-view failure is terminal, including Busy. If the action
            // also failed, preserve its ORIGINAL error instead of masking it.
            // No second view read or publication retry is attempted.
            return Err(StoreFailure::Uncertain(Error::UncertainStore(
                result.err().unwrap_or(view_error),
            )));
        }
    };
    match result {
        Ok(value) => Ok((value, view)),
        Err(error) if expected(error) => Err(StoreFailure::Expected(Error::Store(error), view)),
        Err(error) => Err(StoreFailure::UncertainObserved(
            Error::UncertainStore(error),
            view,
        )),
    }
}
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

// BEGIN PASSIVE_PEER_CHANNEL_LOCAL_EVIDENCE_V1
// Inactive LOCAL observations only: no Ready, eligibility, sign/send, ACK or
// retirement permit. Never reuse a GET CloudMutationScope for these records.
// Future concrete original-operation turns must bind configuration, runtime,
// ACK/outbox, HostAuth and heartbeat, then revalidate after signing/provider I/O.
// This block does not close the peer/channel coherence authority gap.
use lomi_host_store::{
    AcknowledgedChannelAdmission, AcknowledgedWorkspaceGrant, ChannelAdmissionIntent,
    PairingDecisionIntent, TerminalDescriptor,
};

#[derive(Debug, Clone)]
pub(super) struct LocalPeerWorkspaceEvidence {
    pub(super) workspace: ProjectRecord,
    pub(super) descriptors: Vec<TerminalDescriptor>,
}

// END PASSIVE_PEER_CHANNEL_LOCAL_EVIDENCE_V1

// Fixed Cloud action snapshots. Returned records are observations, not permits.
#[cfg(any(unix, windows))]
pub(super) struct CloudWorkerSnapshot {
    pub(super) scope: CloudRuntimeScope,
    pub(super) binding: Option<CloudRuntimeState>,
    pub(super) acknowledged: Option<lomi_host_store::HostAcknowledgedPublication>,
    pub(super) needs_publication: bool,
}

/// Negative-only observation used to decide whether existing remote transports
/// must close. `Clear` never grants peer eligibility; every request still uses
/// the ordinary captured Cloud snapshot and Domain gates.
#[cfg(any(unix, windows))]
pub(super) enum CloudPublicationFenceObservation {
    Clear,
    CloseIngress,
    PauseIngress(lomi_host_store::CloudRuntimeScope),
    Defer,
}

fn cloud_publication_fence_outcome(
    scope: &lomi_host_store::CloudRuntimeScope,
    binding: &lomi_host_store::CloudRuntimeState,
    acknowledged: Option<&lomi_host_store::HostAcknowledgedPublication>,
    local_publication_debt: bool,
    workspace_revocation_pending: bool,
) -> CloudPublicationFenceObservation {
    if binding.acknowledged_publication_seq.0 == 0
        || acknowledged.is_none_or(|publication| &publication.state != binding)
        || workspace_revocation_pending
    {
        CloudPublicationFenceObservation::CloseIngress
    } else if local_publication_debt {
        CloudPublicationFenceObservation::PauseIngress(scope.clone())
    } else {
        CloudPublicationFenceObservation::Clear
    }
}

#[cfg(any(unix, windows))]
impl SharedOwner {
    pub(super) fn cloud_worker_snapshot(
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
                            acknowledged,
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

    /// Observe only durable facts that can require closing ingress. This path
    /// intentionally takes no Domain read guard: an active Shared writer must
    /// not make the authorization worker seal itself while advancing that
    /// writer's final receipt. A clear result is not a permit and cannot mint,
    /// renew, or cache Cloud eligibility.
    pub(super) fn cloud_publication_fence_observation(
        &self,
        operation: &Operation<'_>,
        generation: u64,
        expected_scope: Option<&lomi_host_store::CloudRuntimeScope>,
    ) -> Result<CloudPublicationFenceObservation, Error> {
        operation.check().map_err(Error::Domain)?;
        let store = match self.try_store() {
            Ok(store) => store,
            Err(Error::Domain(domain::Error::Busy)) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(error) => return Err(error),
        };

        let authorization = match store.authorization_state() {
            Ok(authorization) => authorization,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        if authorization.generation != generation
            || authorization.locked
            || authorization.pending_cloud_revoke
        {
            operation.check().map_err(Error::Domain)?;
            return Ok(CloudPublicationFenceObservation::CloseIngress);
        }

        let configuration = match store.auth_configuration() {
            Ok(configuration) => configuration,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let Some(remote_api_origin) = configuration.and_then(|c| c.remote_api_origin) else {
            operation.check().map_err(Error::Domain)?;
            return Ok(CloudPublicationFenceObservation::CloseIngress);
        };
        let scope =
            match store.cloud_runtime_scope(generation, remote_api_origin.as_str().to_owned()) {
                Ok(scope) => scope,
                Err(StoreError::Busy) => {
                    operation.check().map_err(Error::Domain)?;
                    return Ok(CloudPublicationFenceObservation::Defer);
                }
                Err(StoreError::Fenced | StoreError::RevisionConflict) => {
                    operation.check().map_err(Error::Domain)?;
                    return Ok(CloudPublicationFenceObservation::CloseIngress);
                }
                Err(error) => return Err(Error::UncertainStore(error)),
            };
        if expected_scope.is_some_and(|expected| expected != &scope) {
            operation.check().map_err(Error::Domain)?;
            return Ok(CloudPublicationFenceObservation::CloseIngress);
        }
        let binding = match store.cloud_runtime_reconciliation_state(&scope) {
            Ok(Some(binding)) if binding.scope == scope => binding,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Ok(_) | Err(StoreError::Fenced | StoreError::RevisionConflict) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::CloseIngress);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let acknowledged = match store.acknowledged_host_publication(&binding) {
            Ok(acknowledged) => acknowledged,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(StoreError::Fenced | StoreError::RevisionConflict) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::CloseIngress);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let pending_host_publication = match store.pending_host_publication() {
            Ok(pending) => pending,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let pending_publications = match store.pending_publications() {
            Ok(pending) => pending,
            Err(StoreError::Busy) => {
                operation.check().map_err(Error::Domain)?;
                return Ok(CloudPublicationFenceObservation::Defer);
            }
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let acknowledged_workspace_epoch_changed = if let Some(acknowledged) = &acknowledged {
            let projects = match store.list_projects() {
                Ok(projects) => projects,
                Err(StoreError::Busy) => {
                    operation.check().map_err(Error::Domain)?;
                    return Ok(CloudPublicationFenceObservation::Defer);
                }
                Err(error) => return Err(Error::UncertainStore(error)),
            };
            acknowledged.workspaces.as_slice().iter().any(|published| {
                !projects.iter().any(|project| {
                    project.consent
                        && project.state.context.workspace_id == published.workspace_id
                        && project.state.context.workspace_epoch == published.workspace_epoch
                })
            })
        } else {
            false
        };
        let local_publication_debt =
            pending_host_publication.is_some() || !pending_publications.is_empty();
        let workspace_revocation_pending = pending_publications
            .iter()
            .any(|publication| !publication.enabled)
            || acknowledged_workspace_epoch_changed
            || pending_host_publication.as_ref().is_some_and(|intent| {
                intent
                    .workspace_publications
                    .iter()
                    .any(|publication| !publication.enabled)
            });
        operation.check().map_err(Error::Domain)?;
        Ok(cloud_publication_fence_outcome(
            &scope,
            &binding,
            acknowledged.as_ref(),
            local_publication_debt,
            workspace_revocation_pending,
        ))
    }

    /// Same negative-only publication observation, bound to the exact active
    /// Git lease. It cannot turn a clear result into Cloud or peer authority.
    pub(super) fn cloud_publication_fence_observation_started_git(
        &self,
        operation: &Operation<'_>,
        continuation: &StartedGitContinuation,
        generation: u64,
        expected_scope: Option<&lomi_host_store::CloudRuntimeScope>,
    ) -> Result<CloudPublicationFenceObservation, Error> {
        if !continuation.belongs_to(&self.domain) || !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let observation =
            self.cloud_publication_fence_observation(operation, generation, expected_scope)?;
        if !continuation.is_current(operation) {
            return Ok(CloudPublicationFenceObservation::CloseIngress);
        }
        Ok(match observation {
            CloudPublicationFenceObservation::PauseIngress(_) => {
                CloudPublicationFenceObservation::CloseIngress
            }
            other => other,
        })
    }

    /// Recheck only the locally acknowledged source grant for an already
    /// Started Git operation. This is a negative observation during the
    /// retained writer barrier; it cannot admit another peer effect.
    pub(super) fn started_git_pairing_source_current(
        &self,
        operation: &Operation<'_>,
        continuation: &StartedGitContinuation,
    ) -> Result<Option<bool>, Error> {
        if !continuation.belongs_to(&self.domain) || !continuation.is_current(operation) {
            return Ok(Some(false));
        }
        let store = match self.try_store() {
            Ok(store) => store,
            Err(Error::Domain(domain::Error::Busy)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let rows = match PeerJournalRows::read_binding(
            &store,
            continuation.runtime(),
            continuation.context_workspace(),
        ) {
            Ok(rows) => rows,
            Err(StoreError::Busy) => return Ok(None),
            Err(error) => return Err(Error::UncertainStore(error)),
        };
        let current = rows.binding.as_ref() == Some(continuation.runtime())
            && rows.publication.as_ref() == Some(continuation.acknowledged())
            && approved_pairing_read_local(continuation.source(), &rows).is_ok();
        operation.check().map_err(Error::Domain)?;
        Ok(Some(current && continuation.is_current(operation)))
    }

    pub(super) fn started_git_pairing_source_for_target(
        &self,
        operation: &Operation<'_>,
        continuation: &StartedGitContinuation,
        target: &super::auth::peer::StartedGitPairingTarget,
    ) -> Result<lomi_host_store::AcknowledgedWorkspaceGrant, Error> {
        if !continuation.belongs_to(&self.domain)
            || !continuation.is_current(operation)
            || target.scope != continuation.runtime().scope
            || target.context.grant.consumer_id != target.consumer_window_id
            || target.context.grant.consumer_authorization_id
                != target.authority.consumer_authorization_id
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let workspace = WorkspaceId::from_bytes(target.context.grant.workspace_id)
            .map_err(|_| Error::Domain(domain::Error::Stale))?;
        let store = self.try_store()?;
        let rows = PeerJournalRows::read_binding(&store, continuation.runtime(), workspace)
            .map_err(Error::Store)?;
        if rows.binding.as_ref() != Some(continuation.runtime())
            || rows.publication.as_ref() != Some(continuation.acknowledged())
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let mut matches = rows.pairing_acknowledged.iter().filter(|source| {
            let preparation = &source.intent.preparation;
            let original_grant = match &preparation.params {
                lomi_remote_protocol::http::PairingDecisionParams::Approve { grant, .. } => grant,
                _ => return false,
            };
            preparation.scope.runtime_scope == target.scope
                && preparation.scope.runtime == continuation.runtime().server_runtime
                && preparation.scope.workspace_id == workspace
                && preparation.window_identity_id.to_bytes() == target.consumer_window_id
                && preparation.proposal.identities.consumer == target.consumer_identity
                && preparation.grant_id.to_bytes() == target.context.grant.grant_id
                && lomi_remote_crypto::SignedGrantV3::from_wire(original_grant)
                    .is_ok_and(|grant| grant == target.signed_grant)
                && matches!(
                    &source.response,
                    lomi_remote_protocol::http::PairingResult::Approved {
                        pairing_id, grant, identities, ..
                    } if *pairing_id == preparation.pairing_id
                        && grant == original_grant
                        && identities == &preparation.proposal.identities
                )
        });
        let source = matches.next().ok_or(Error::Domain(domain::Error::Stale))?;
        if matches.next().is_some() {
            return Err(Error::Domain(domain::Error::Stale));
        }
        approved_pairing_read_local(source, &rows)
            .map_err(|_| Error::Domain(domain::Error::Stale))?;
        operation.check().map_err(Error::Domain)?;
        if !continuation.is_current(operation) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(source.clone())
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

// Concrete typed Peer/Channel journal turns. Effect continuation lives in the
// adjacent dedicated effect fragment; journal observations alone never send.
// All provider/policy/signature work is outside these Domain -> Store turns.

#[derive(Clone)]
struct PeerJournalRows {
    authorization: AuthorizationState,
    verified: Option<u64>,
    configuration: Option<LocalAuthConfiguration>,
    binding: Option<CloudRuntimeState>,
    publication: Option<HostAcknowledgedPublication>,
    host_pending: Option<HostPublicationIntent>,
    outbox: Vec<lomi_host_store::Publication>,
    local: Option<ProjectRecord>,
    terminals: Vec<(
        lomi_remote_protocol::PaneId,
        lomi_host_store::TerminalStatus,
    )>,
    // Full signed proposals/grants/contexts, tokens, epochs and replay tuples.
    pairing_pending: Vec<PairingDecisionIntent>,
    pairing_acknowledged: Vec<AcknowledgedWorkspaceGrant>,
    channel_pending: Vec<ChannelAdmissionIntent>,
    channel_acknowledged: Vec<AcknowledgedChannelAdmission>,
}
impl PeerJournalRows {
    fn read(
        store: &HostStore,
        eligibility: &super::auth::cloud::PeerEligibility,
        workspace: WorkspaceId,
    ) -> Result<Self, StoreError> {
        Self::read_binding(store, &eligibility.binding, workspace)
    }
    fn read_binding(
        store: &HostStore,
        binding: &CloudRuntimeState,
        workspace: WorkspaceId,
    ) -> Result<Self, StoreError> {
        let scope = &binding.scope;
        let state = store.authorization_state()?;
        if state.generation != scope.authorization_generation
            || state.locked
            || state.pending_cloud_revoke
            || store.verified_authorization_generation()? != Some(scope.authorization_generation)
            || store.cloud_runtime_scope(
                scope.authorization_generation,
                scope.remote_api_origin.clone(),
            )? != *scope
        {
            return Err(StoreError::Fenced);
        }
        let terminals = store
            .terminal_descriptors(workspace)?
            .into_iter()
            .map(|d| (d.pane_id, d.status))
            .collect();
        let (pairing_pending, pairing_acknowledged) = store.pairing_decision_records()?;
        let (channel_pending, channel_acknowledged) = store.channel_admission_records()?;
        Ok(Self {
            authorization: store.authorization_state()?,
            verified: store.verified_authorization_generation()?,
            configuration: store.auth_configuration()?,
            binding: store.cloud_runtime_state(&binding.scope)?,
            publication: store.acknowledged_host_publication(binding)?,
            host_pending: store.pending_host_publication()?,
            outbox: store.pending_publications()?,
            local: match store.workspace(workspace) {
                Ok(local) => Some(local),
                Err(StoreError::NotFound) => None,
                Err(error) => return Err(error),
            },
            terminals,
            pairing_pending,
            pairing_acknowledged,
            channel_pending,
            channel_acknowledged,
        })
    }
    fn current(&self, other: &Self) -> bool {
        self.authorization == other.authorization
            && self.verified == other.verified
            && self.configuration == other.configuration
            && self.binding == other.binding
            && self.publication == other.publication
            && self.host_pending == other.host_pending
            && self.outbox == other.outbox
            && match (&self.local, &other.local) {
                (Some(left), Some(right)) => {
                    left.local_root == right.local_root
                        && left.state == right.state
                        && left.consent == right.consent
                        && left.fence == right.fence
                }
                (None, None) => true,
                _ => false,
            }
            && self.terminals == other.terminals
            && self.pairing_pending == other.pairing_pending
            && self.pairing_acknowledged == other.pairing_acknowledged
            && self.channel_pending == other.channel_pending
            && self.channel_acknowledged == other.channel_acknowledged
    }
}
/// No Clone or authority constructor. Every mutation consumes one exact capture
/// and carries its original owner/Operation into the retained pending writer.
pub(super) struct PeerJournalCapture<'d, 'o> {
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    eligibility: &'d super::auth::cloud::PeerEligibility,
    provider: &'d super::auth::peer::ProviderCapture,
    observation: Option<&'d super::auth::peer::Observation>,
    workspace: WorkspaceId,
    rows: PeerJournalRows,
    continuation: Arc<domain::PeerContinuation>,
    base: u64,
    anchor: std::time::Instant,
}
impl SharedOwner {
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the original operation, eligibility, provider, IO lease, latches and clock anchors explicit"
    )]
    pub(super) fn capture_peer_journal<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        eligibility: &'d super::auth::cloud::PeerEligibility,
        provider: &'d super::auth::peer::ProviderCapture,
        observation: Option<&'d super::auth::peer::Observation>,
        workspace: WorkspaceId,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<PeerJournalCapture<'d, 'o>, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = self.try_store()?;
        let continuation = match observation {
            Some(observation) => observation.continuation.clone(),
            None => guard
                .prepare_peer_continuation(&store)
                .map_err(peer_store_step)?,
        };
        guard
            .check_peer_effect(&continuation, &store)
            .map_err(peer_store_step)?;
        let mut rows = None;
        let snapshot = guard
            .capture_remote(|| {
                rows = Some(PeerJournalRows::read(&store, eligibility, workspace)?);
                StoreView::read(&store)
            })
            .map_err(|e| match e {
                StepError::Domain(e) => Error::Domain(e),
                StepError::Source(e) => Error::UncertainStore(e),
            })?;
        guard.validate(snapshot).map_err(Error::Domain)?;
        let capture = PeerJournalCapture {
            owner: self,
            operation,
            eligibility,
            provider,
            observation,
            workspace,
            rows: rows.expect("capture ran"),
            continuation,
            base,
            anchor,
        };
        capture.check_current()?;
        if capture.rows.binding.as_ref() != Some(&eligibility.binding)
            || capture.rows.publication.as_ref() != Some(&eligibility.publication)
            || capture.rows.host_pending.is_some()
            || !capture.rows.outbox.is_empty()
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(capture)
    }
}
impl PeerJournalCapture<'_, '_> {
    fn matches_scope(&self, scope: &lomi_host_store::CloudPairingScope) -> bool {
        scope.runtime_scope == self.eligibility.binding.scope
            && scope.runtime == self.eligibility.binding.server_runtime
            && scope.workspace_id == self.workspace
            && self.rows.local.as_ref().is_some_and(|local| {
                scope.workspace_epoch == local.state.context.workspace_epoch
                    && scope.workspace_fence == local.fence
            })
    }
    fn check_current(&self) -> Result<(), Error> {
        self.operation.check().map_err(Error::Domain)?;
        let now = self.base.saturating_add(self.anchor.elapsed().as_secs());
        if !self.provider.valid_for_owner(now, self.eligibility) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        if self
            .observation
            .is_some_and(|o| !o.current(self.eligibility))
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(())
    }
}
enum PeerJournalAction {
    PairingPrepare(lomi_host_store::PairingDecisionPreparation),
    PairingSend(PairingDecisionIntent),
    PairingRetire(PairingDecisionIntent),
    PairingAckRetire(AcknowledgedWorkspaceGrant),
    ChannelPrepare(lomi_host_store::ChannelAdmissionPreparation),
    ChannelSend(ChannelAdmissionIntent),
    ChannelRetire(ChannelAdmissionIntent),
    ChannelAckRetire(AcknowledgedChannelAdmission),
    PairingAck(
        PairingDecisionIntent,
        lomi_remote_protocol::http::PairingResult,
    ),
    ChannelAck(
        ChannelAdmissionIntent,
        lomi_remote_protocol::http::ChannelResult,
    ),
}
enum PeerJournalResult {
    Pairing(PairingDecisionIntent),
    Channel(ChannelAdmissionIntent),
    Unit,
}
impl PeerJournalAction {
    fn apply(&self, store: &mut HostStore, now: u64) -> Result<PeerJournalResult, StoreError> {
        match self {
            Self::PairingPrepare(request) => store
                .prepare_pairing_decision(request.clone(), now)
                .map(PeerJournalResult::Pairing),
            Self::ChannelPrepare(request) => store
                .prepare_channel_admission(request.clone(), now)
                .map(PeerJournalResult::Channel),
            Self::PairingSend(intent) => store
                .pairing_decision_for_send(intent, now)
                .map(|_| PeerJournalResult::Unit),
            Self::ChannelSend(intent) => store
                .channel_admission_for_send(intent, now)
                .map(|_| PeerJournalResult::Unit),
            Self::PairingRetire(intent) => store
                .retire_pairing_decision(intent)
                .map(|_| PeerJournalResult::Unit),
            Self::ChannelRetire(intent) => store
                .retire_channel_admission(intent)
                .map(|_| PeerJournalResult::Unit),
            Self::PairingAckRetire(ack) => store
                .retire_acknowledged_workspace_grant(ack)
                .map(|_| PeerJournalResult::Unit),
            Self::ChannelAckRetire(ack) => store
                .retire_acknowledged_channel_admission(ack)
                .map(|_| PeerJournalResult::Unit),
            Self::PairingAck(intent, response) => store
                .acknowledge_pairing_decision(intent, response, now)
                .map(|_| PeerJournalResult::Unit),
            Self::ChannelAck(intent, response) => store
                .acknowledge_channel_admission(intent, response, now)
                .map(|_| PeerJournalResult::Unit),
        }
    }
}
struct PeerJournalTurn<'d, 'o> {
    capture: PeerJournalCapture<'d, 'o>,
    pending: Option<PendingWriter<'d, 'o>>,
    action: PeerJournalAction,
}
impl PeerJournalTurn<'_, '_> {
    fn try_commit(&mut self) -> Result<PeerJournalResult, Error> {
        let result = self.try_phase();
        if matches!(result, Err(Error::UncertainStore(_))) {
            self.capture.owner.domain.cloud_uncertain();
        }
        // Busy is only retryable before a classified mutation outcome; the same
        // action, capture, PendingWriter and absolute Operation remain retained.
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
                Err(error) => {
                    let _ = pending.finish();
                    return Err(error);
                }
            }
        }
        result
    }
    fn try_phase(&mut self) -> Result<PeerJournalResult, Error> {
        self.capture.check_current()?;
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let mut guard = pending.try_enter().map_err(Error::Domain)?;
        let mut store = self.capture.owner.try_store()?;
        guard
            .check_peer_journal(&self.capture.continuation)
            .map_err(Error::Domain)?;
        let current =
            PeerJournalRows::read(&store, self.capture.eligibility, self.capture.workspace)
                .map_err(Error::UncertainStore)?;
        if !self.capture.rows.current(&current) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let capture = &self.capture;
        let action = &mut self.action;
        let result = guard
            .commit_classified(|| {
                // Clock persistence belongs to this classified transaction too.
                let result = (|| {
                    let now = store.observe_authorization_clock(
                        capture
                            .base
                            .saturating_add(capture.anchor.elapsed().as_secs()),
                    )?;
                    if !capture.provider.valid_for_owner(now, capture.eligibility) {
                        return Err(StoreError::Fenced);
                    }
                    capture.check_current().map_err(|_| StoreError::Fenced)?;
                    action.apply(&mut store, now)
                })();
                classify_cloud_outcome(result, StoreView::read(&store), peer_journal_expected)
            })
            .map_err(|e| match e {
                StepError::Domain(e) => Error::Domain(e),
                StepError::Source(e) => e,
            });
        if !matches!(
            result,
            Err(Error::UncertainStore(_)) | Err(Error::Domain(_))
        ) {
            guard
                .settle_peer_journal(&self.capture.continuation)
                .map_err(Error::Domain)?;
        }
        result
    }
}
fn peer_journal_expected(error: StoreError) -> bool {
    matches!(
        error,
        StoreError::Fenced
            | StoreError::RevisionConflict
            | StoreError::IdempotencyConflict
            | StoreError::ResourceExhausted
            | StoreError::NotFound
    )
}
macro_rules! peer_journal_turn {
    ($name:ident, $result:ty, $variant:ident) => {
        #[must_use]
        pub(super) struct $name<'d, 'o>(PeerJournalTurn<'d, 'o>);
        impl $name<'_, '_> {
            pub(super) fn try_commit(&mut self) -> Result<$result, Error> {
                match self.0.try_commit()? {
                    PeerJournalResult::$variant(value) => Ok(value),
                    _ => unreachable!("sealed journal action/result"),
                }
            }
        }
    };
    ($name:ident) => {
        #[must_use]
        pub(super) struct $name<'d, 'o>(PeerJournalTurn<'d, 'o>);
        impl $name<'_, '_> {
            pub(super) fn try_commit(&mut self) -> Result<(), Error> {
                match self.0.try_commit()? {
                    PeerJournalResult::Unit => Ok(()),
                    _ => unreachable!("sealed journal action/result"),
                }
            }
        }
    };
}
peer_journal_turn!(PairingPrepareWrite, PairingDecisionIntent, Pairing);
peer_journal_turn!(ChannelPrepareWrite, ChannelAdmissionIntent, Channel);
peer_journal_turn!(PairingSendCheckWrite);
peer_journal_turn!(PairingRetireWrite);
peer_journal_turn!(PairingAckRetireWrite);
peer_journal_turn!(PairingAckWrite);
peer_journal_turn!(ChannelSendCheckWrite);
peer_journal_turn!(ChannelRetireWrite);
peer_journal_turn!(ChannelAckRetireWrite);
peer_journal_turn!(ChannelAckWrite);
impl<'d, 'o> PeerJournalCapture<'d, 'o> {
    pub(super) fn begin_prepare_pairing_decision(
        self,
        request: lomi_host_store::PairingDecisionPreparation,
    ) -> Result<PairingPrepareWrite<'d, 'o>, Error> {
        if !self.matches_scope(&request.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(PairingPrepareWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::PairingPrepare(request),
        }))
    }
    pub(super) fn begin_check_pairing_decision_send(
        self,
        intent: PairingDecisionIntent,
    ) -> Result<PairingSendCheckWrite<'d, 'o>, Error> {
        if !self.matches_scope(&intent.preparation.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(PairingSendCheckWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::PairingSend(intent),
        }))
    }
    pub(super) fn begin_retire_pairing_decision(
        self,
        intent: PairingDecisionIntent,
    ) -> Result<PairingRetireWrite<'d, 'o>, Error> {
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(PairingRetireWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::PairingRetire(intent),
        }))
    }
    pub(super) fn begin_retire_acknowledged_workspace_grant(
        self,
        ack: AcknowledgedWorkspaceGrant,
    ) -> Result<PairingAckRetireWrite<'d, 'o>, Error> {
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(PairingAckRetireWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::PairingAckRetire(ack),
        }))
    }
    pub(super) fn begin_prepare_channel_admission(
        self,
        request: lomi_host_store::ChannelAdmissionPreparation,
    ) -> Result<ChannelPrepareWrite<'d, 'o>, Error> {
        if !self.matches_scope(&request.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ChannelPrepareWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::ChannelPrepare(request),
        }))
    }
    pub(super) fn begin_check_channel_admission_send(
        self,
        intent: ChannelAdmissionIntent,
    ) -> Result<ChannelSendCheckWrite<'d, 'o>, Error> {
        if !self.matches_scope(&intent.preparation.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ChannelSendCheckWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::ChannelSend(intent),
        }))
    }
    pub(super) fn begin_retire_channel_admission(
        self,
        intent: ChannelAdmissionIntent,
    ) -> Result<ChannelRetireWrite<'d, 'o>, Error> {
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ChannelRetireWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::ChannelRetire(intent),
        }))
    }
    pub(super) fn begin_retire_acknowledged_channel_admission(
        self,
        ack: AcknowledgedChannelAdmission,
    ) -> Result<ChannelAckRetireWrite<'d, 'o>, Error> {
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ChannelAckRetireWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::ChannelAckRetire(ack),
        }))
    }
    pub(super) fn begin_acknowledge_pairing(
        self,
        intent: PairingDecisionIntent,
        response: lomi_remote_protocol::http::PairingResult,
    ) -> Result<PairingAckWrite<'d, 'o>, Error> {
        if !self.matches_scope(&intent.preparation.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(PairingAckWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::PairingAck(intent, response),
        }))
    }
    pub(super) fn begin_acknowledge_channel(
        self,
        intent: ChannelAdmissionIntent,
        response: lomi_remote_protocol::http::ChannelResult,
    ) -> Result<ChannelAckWrite<'d, 'o>, Error> {
        if !self.matches_scope(&intent.preparation.scope) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let pending = self
            .owner
            .domain
            .announce(self.operation, WriterClass::Remote, Intent::Mutation)
            .map_err(Error::Domain)?;
        Ok(ChannelAckWrite(PeerJournalTurn {
            capture: self,
            pending: Some(pending),
            action: PeerJournalAction::ChannelAck(intent, response),
        }))
    }
}

fn peer_store_step(error: domain::StepError<StoreError>) -> Error {
    match error {
        domain::StepError::Domain(error) => Error::Domain(error),
        domain::StepError::Source(error) => Error::UncertainStore(error),
    }
}
#[derive(Clone, PartialEq)]
struct PeerRemoteRows {
    configuration: Option<LocalAuthConfiguration>,
    binding: Option<CloudRuntimeState>,
    publication: Option<HostAcknowledgedPublication>,
    host_pending: Option<HostPublicationIntent>,
    outbox: Vec<lomi_host_store::Publication>,
    pairings: Vec<PairingDecisionIntent>,
    grants: Vec<AcknowledgedWorkspaceGrant>,
    channels: Vec<ChannelAdmissionIntent>,
    admissions: Vec<AcknowledgedChannelAdmission>,
}
struct PeerEligibilityRows {
    configuration: Option<LocalAuthConfiguration>,
    binding: Option<lomi_host_store::CloudRuntimeState>,
    publication: Option<lomi_host_store::HostAcknowledgedPublication>,
    host_pending: Option<lomi_host_store::HostPublicationIntent>,
    outbox: Vec<lomi_host_store::Publication>,
}
impl PeerEligibilityRows {
    fn read(store: &HostStore) -> Result<Self, StoreError> {
        let configuration = store.auth_configuration()?;
        let authorization = store.authorization_state()?;
        let origin = configuration
            .as_ref()
            .and_then(|config| config.remote_api_origin.as_ref())
            .ok_or(StoreError::Fenced)?
            .as_str()
            .to_owned();
        let scope = store.cloud_runtime_scope(authorization.generation, origin)?;
        let binding = store.cloud_runtime_state(&scope)?;
        let publication = match &binding {
            Some(binding) => store.acknowledged_host_publication(binding)?,
            None => None,
        };
        Ok(Self {
            configuration,
            binding,
            publication,
            host_pending: store.pending_host_publication()?,
            outbox: store.pending_publications()?,
        })
    }

    fn eligible(&self, eligibility: &super::auth::cloud::PeerEligibility) -> Result<(), Error> {
        peer_eligibility_current(
            self.binding.as_ref(),
            self.publication.as_ref(),
            self.host_pending.is_some(),
            !self.outbox.is_empty(),
            &eligibility.binding,
            &eligibility.publication,
            &eligibility.heartbeat,
            std::time::Instant::now(),
        )
    }
}
fn peer_eligibility_current(
    binding: Option<&lomi_host_store::CloudRuntimeState>,
    publication: Option<&lomi_host_store::HostAcknowledgedPublication>,
    host_pending: bool,
    has_outbox: bool,
    eligibility_binding: &lomi_host_store::CloudRuntimeState,
    eligibility_publication: &lomi_host_store::HostAcknowledgedPublication,
    heartbeat: &super::auth::cloud::HeartbeatObservation,
    now: std::time::Instant,
) -> Result<(), Error> {
    if binding != Some(eligibility_binding)
        || publication != Some(eligibility_publication)
        || host_pending
        || has_outbox
        || heartbeat.scope != eligibility_binding.scope
        || heartbeat.runtime != eligibility_binding.server_runtime
        || now
            >= heartbeat.request_started + std::time::Duration::from_millis(heartbeat.freshness_ms)
        || now >= heartbeat.request_started + std::time::Duration::from_millis(heartbeat.lease_ms)
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    Ok(())
}
fn peer_time_at(now: u64, clock_floor: u64) -> Result<u64, StoreError> {
    if now < clock_floor {
        Err(StoreError::Fenced)
    } else {
        Ok(now)
    }
}
impl PeerRemoteRows {
    fn read(store: &HostStore) -> Result<Self, StoreError> {
        let current = PeerEligibilityRows::read(store)?;
        let (pairings, grants) = store.pairing_decision_records()?;
        let (channels, admissions) = store.channel_admission_records()?;
        Ok(Self {
            configuration: current.configuration,
            binding: current.binding,
            publication: current.publication,
            host_pending: current.host_pending,
            outbox: current.outbox,
            pairings,
            grants,
            channels,
            admissions,
        })
    }
    fn eligible(&self, eligibility: &super::auth::cloud::PeerEligibility) -> Result<(), Error> {
        peer_eligibility_current(
            self.binding.as_ref(),
            self.publication.as_ref(),
            self.host_pending.is_some(),
            !self.outbox.is_empty(),
            &eligibility.binding,
            &eligibility.publication,
            &eligibility.heartbeat,
            std::time::Instant::now(),
        )
    }
}
impl SharedOwner {
    fn read_peer<T>(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
        read: impl FnOnce(&HostStore, PeerRemoteRows) -> Result<T, StoreError>,
    ) -> Result<T, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = self.try_store()?;
        let cap = guard
            .prepare_peer_continuation(&store)
            .map_err(peer_store_step)?;
        let rows = PeerRemoteRows::read(&store).map_err(|error| {
            self.domain.cloud_uncertain();
            Error::UncertainStore(error)
        })?;
        rows.eligible(eligibility)?;
        let result = read(&store, rows).map_err(|error| match error {
            StoreError::NotFound | StoreError::Fenced => Error::Store(error),
            _ => {
                self.domain.cloud_uncertain();
                Error::UncertainStore(error)
            }
        })?;
        guard
            .check_peer_effect(&cap, &store)
            .map_err(peer_store_step)?;
        Ok(result)
    }
    fn read_peer_eligibility<T>(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
        read: impl FnOnce(&HostStore, &PeerEligibilityRows) -> Result<T, StoreError>,
    ) -> Result<T, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = self.try_store()?;
        let cap = guard
            .prepare_peer_continuation(&store)
            .map_err(peer_store_step)?;
        let rows = PeerEligibilityRows::read(&store).map_err(|error| {
            self.domain.cloud_uncertain();
            Error::UncertainStore(error)
        })?;
        rows.eligible(eligibility)?;
        let result = read(&store, &rows).map_err(|error| match error {
            StoreError::NotFound | StoreError::Fenced => Error::Store(error),
            _ => {
                self.domain.cloud_uncertain();
                Error::UncertainStore(error)
            }
        })?;
        guard
            .check_peer_effect(&cap, &store)
            .map_err(peer_store_step)?;
        Ok(result)
    }
    pub(super) fn peer_original_boundary(
        &self,
        operation: &Operation<'_>,
        continuation: &domain::PeerContinuation,
    ) -> Result<(), Error> {
        continuation
            .check_effect_boundary(&self.domain, operation)
            .map_err(Error::Domain)
    }
    pub(super) fn peer_time(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<u64, Error> {
        self.read_peer_eligibility(operation, eligibility, |store, _| {
            let now = base.saturating_add(anchor.elapsed().as_secs());
            peer_time_at(now, store.authorization_state()?.clock_floor)
        })
    }
    pub(super) fn validate_peer_eligibility(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<(), Error> {
        self.read_peer_eligibility(operation, eligibility, |_, _| Ok(()))
    }
    pub(super) fn peer_pending_pairings(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<Vec<PairingDecisionIntent>, Error> {
        self.read_peer(operation, eligibility, |_, rows| Ok(rows.pairings))
    }
    pub(super) fn peer_workspace_grants(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<Vec<AcknowledgedWorkspaceGrant>, Error> {
        self.read_peer(operation, eligibility, |_, rows| Ok(rows.grants))
    }
    pub(super) fn peer_pending_channels(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<Vec<ChannelAdmissionIntent>, Error> {
        self.read_peer(operation, eligibility, |_, rows| Ok(rows.channels))
    }
    pub(super) fn peer_channel_acks(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<Vec<AcknowledgedChannelAdmission>, Error> {
        self.read_peer(operation, eligibility, |_, rows| Ok(rows.admissions))
    }
    pub(super) fn peer_workspace(
        &self,
        operation: &Operation<'_>,
        eligibility: &super::auth::cloud::PeerEligibility,
        id: WorkspaceId,
    ) -> Result<LocalPeerWorkspaceEvidence, Error> {
        self.read_peer(operation, eligibility, |store, _| {
            Ok(LocalPeerWorkspaceEvidence {
                workspace: store.workspace(id)?,
                descriptors: store.terminal_descriptors(id)?,
            })
        })
    }
}
// Full exact request payload retained; no transport callback or raw Store escape.
pub(super) enum PeerEffect {
    PairingPending(lomi_remote_protocol::HostId),
    PairingGet(lomi_remote_protocol::PairingId),
    /// Exact acknowledged record selects only a fresh current pairing GET.
    ApprovedPairingGet(Box<AcknowledgedWorkspaceGrant>),
    PairingSend(PairingDecisionIntent),
    ChannelPending(lomi_remote_protocol::HostId),
    ChannelGet(lomi_remote_protocol::ChannelId),
    ChannelSend(ChannelAdmissionIntent),
    ChannelTicket(Box<super::auth::channel::ChannelTicketBinding>),
}
impl PeerEffect {
    fn check_time(&self, rows: &PeerRemoteRows, now: u64) -> Result<(), Error> {
        let current = match self {
            Self::PairingSend(intent) => now < intent.preparation.original_expires_at,
            Self::ApprovedPairingGet(source) => now < source.intent.preparation.original_expires_at,
            Self::ChannelTicket(binding) => {
                std::time::Instant::now() < binding.deadline()
                    && now < binding.acknowledgement().intent.preparation.expires_at
                    && now < binding.source().intent.preparation.original_expires_at
            }
            Self::ChannelSend(intent) => {
                now < intent.preparation.expires_at
                    && rows.grants.iter().any(|grant| {
                        grant.intent.token == intent.preparation.source_grant_token
                            && now < grant.intent.preparation.original_expires_at
                    })
            }
            _ => true,
        };
        if !current {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(())
    }
    fn workspace(&self) -> Option<WorkspaceId> {
        match self {
            Self::PairingSend(intent) => Some(intent.preparation.scope.workspace_id),
            Self::ApprovedPairingGet(source) => Some(source.intent.preparation.scope.workspace_id),
            Self::ChannelSend(intent) => Some(intent.preparation.scope.workspace_id),
            Self::ChannelTicket(binding) => Some(binding.scope().workspace_id),
            _ => None,
        }
    }
    fn validate(
        &self,
        rows: &PeerRemoteRows,
        eligibility: &super::auth::cloud::PeerEligibility,
    ) -> Result<(), Error> {
        let valid = match self {
            Self::PairingPending(host) | Self::ChannelPending(host) => *host == eligibility.identity.host_id,
            Self::PairingGet(id) => rows.pairings.iter().any(|intent| intent.preparation.pairing_id == *id),
            Self::ApprovedPairingGet(source) => rows.grants.contains(source.as_ref())
                && source.intent.preparation.scope.runtime_scope == eligibility.binding.scope
                && source.intent.preparation.scope.runtime == eligibility.binding.server_runtime
                && matches!(&source.response, lomi_remote_protocol::http::PairingResult::Approved { pairing_id, grant, identities, .. }
                    if *pairing_id == source.intent.preparation.pairing_id
                        && identities == &source.intent.preparation.proposal.identities
                        && matches!(&source.intent.preparation.params, lomi_remote_protocol::http::PairingDecisionParams::Approve { grant: original, .. } if grant == original)),
            Self::ChannelGet(id) => rows.channels.iter().any(|intent| intent.preparation.channel_id == *id),
            Self::ChannelTicket(binding) => rows.admissions.contains(binding.acknowledgement())
                && rows.grants.contains(binding.source())
                && &binding.acknowledgement().intent.preparation.scope == binding.scope()
                && &binding.source().intent.preparation.scope == binding.scope()
                && binding.acknowledgement().intent.preparation.source_grant_token == binding.source().intent.token
                && binding.acknowledgement().intent.preparation.source_grant_id == binding.source().intent.preparation.grant_id
                && binding.scope().runtime_scope == eligibility.binding.scope
                && binding.scope().runtime == eligibility.binding.server_runtime,

            Self::PairingSend(intent) => rows.pairings.contains(intent)
                && intent.preparation.scope.runtime_scope == eligibility.binding.scope
                && intent.preparation.scope.runtime == eligibility.binding.server_runtime,
            Self::ChannelSend(intent) => rows.channels.contains(intent)
                && intent.preparation.scope.runtime_scope == eligibility.binding.scope
                && intent.preparation.scope.runtime == eligibility.binding.server_runtime
                && rows.grants.iter().any(|grant| grant.intent.token == intent.preparation.source_grant_token
                    && grant.intent.preparation.grant_id == intent.preparation.source_grant_id
                    && matches!(&grant.response, lomi_remote_protocol::http::PairingResult::Approved { grant, identities, .. }
                        if grant == &intent.preparation.inputs.grant && identities == &intent.preparation.inputs.identities)),
        };
        if !valid {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(())
    }
}
pub(super) struct PeerEffectContinuation<'d, 'o, 'e> {
    owner: &'d SharedOwner,
    operation: &'o Operation<'o>,
    continuation: Arc<domain::PeerContinuation>,
    eligibility: &'e super::auth::cloud::PeerEligibility,
    observation: Option<&'e super::auth::peer::Observation>,
    action: PeerEffect,
    rows: PeerRemoteRows,
    local: Option<PeerJournalRows>,
    base: u64,
    anchor: std::time::Instant,
}
impl SharedOwner {
    pub(super) fn capture_channel_ticket<'d, 'o, 'e>(
        &'d self,
        operation: &'o Operation<'o>,
        eligibility: &'e super::auth::cloud::PeerEligibility,
        handoff: &'e super::auth::channel::AdmittedChannelHandoff,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<PeerEffectContinuation<'d, 'o, 'e>, Error> {
        let binding = handoff
            .ticket_binding(operation, eligibility)
            .ok_or(Error::Domain(domain::Error::Stale))?;
        self.capture_peer_effect(
            operation,
            eligibility,
            PeerEffect::ChannelTicket(Box::new(binding)),
            Some(handoff.observation()),
            base,
            anchor,
        )
    }
    pub(super) fn capture_peer_effect<'d, 'o, 'e>(
        &'d self,
        operation: &'o Operation<'o>,
        eligibility: &'e super::auth::cloud::PeerEligibility,
        action: PeerEffect,
        observation: Option<&'e super::auth::peer::Observation>,
        base: u64,
        anchor: std::time::Instant,
    ) -> Result<PeerEffectContinuation<'d, 'o, 'e>, Error> {
        let guard = self.domain.try_read(operation).map_err(Error::Domain)?;
        let store = self.try_store()?;
        let continuation = match observation {
            Some(observation) => observation.continuation.clone(),
            None => guard
                .prepare_peer_continuation(&store)
                .map_err(peer_store_step)?,
        };
        guard
            .check_peer_effect(&continuation, &store)
            .map_err(peer_store_step)?;
        let rows = PeerRemoteRows::read(&store).map_err(|error| {
            self.domain.cloud_uncertain();
            Error::UncertainStore(error)
        })?;
        rows.eligible(eligibility)?;
        action.validate(&rows, eligibility)?;
        let local = action
            .workspace()
            .map(|workspace| PeerJournalRows::read(&store, eligibility, workspace))
            .transpose()
            .map_err(|error| {
                self.domain.cloud_uncertain();
                Error::UncertainStore(error)
            })?;
        if let PeerEffect::ApprovedPairingGet(source) = &action {
            approved_pairing_read_local(
                source,
                local.as_ref().ok_or(Error::Domain(domain::Error::Stale))?,
            )?;
        }
        if let PeerEffect::ChannelTicket(binding) = &action {
            self.channel_ticket_local(
                binding,
                local.as_ref().ok_or(Error::Domain(domain::Error::Stale))?,
                &store,
            )?;
        }
        Ok(PeerEffectContinuation {
            owner: self,
            operation,
            continuation,
            eligibility,
            observation,
            action,
            rows,
            local,
            base,
            anchor,
        })
    }
}
impl PeerEffectContinuation<'_, '_, '_> {
    pub(super) fn continuation(&self) -> Arc<domain::PeerContinuation> {
        self.continuation.clone()
    }

    pub(super) fn check_boundary(
        &self,
        provider: &super::auth::peer::ProviderCapture,
    ) -> Result<(), Error> {
        self.continuation
            .check_effect_boundary(&self.owner.domain, self.operation)
            .map_err(Error::Domain)?;
        self.rows.eligible(self.eligibility)?;
        self.action.check_time(
            &self.rows,
            self.base.saturating_add(self.anchor.elapsed().as_secs()),
        )?;
        if !provider.valid_for_owner(
            self.base.saturating_add(self.anchor.elapsed().as_secs()),
            self.eligibility,
        ) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        if self
            .observation
            .is_some_and(|observation| !observation.current(self.eligibility))
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(())
    }
    pub(super) fn try_validate(
        &mut self,
        provider: &super::auth::peer::ProviderCapture,
    ) -> Result<(), Error> {
        self.check_boundary(provider)?;
        let mut guard = self
            .owner
            .domain
            .try_read(self.operation)
            .map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let floor = guard
            .check_peer_effect(&self.continuation, &store)
            .map_err(peer_store_step)?;
        let rows = PeerRemoteRows::read(&store).map_err(|error| {
            self.owner.domain.cloud_uncertain();
            Error::UncertainStore(error)
        })?;
        if rows != self.rows {
            return Err(Error::Domain(domain::Error::Stale));
        }
        self.action.validate(&rows, self.eligibility)?;
        if let Some(local) = &self.local {
            let current = PeerJournalRows::read(
                &store,
                self.eligibility,
                self.action.workspace().expect("captured workspace"),
            )
            .map_err(|error| {
                self.owner.domain.cloud_uncertain();
                Error::UncertainStore(error)
            })?;
            if !local.current(&current) {
                return Err(Error::Domain(domain::Error::Stale));
            }
            if let PeerEffect::ChannelTicket(binding) = &self.action {
                self.owner.channel_ticket_local(binding, &current, &store)?;
            }
            if let PeerEffect::ApprovedPairingGet(source) = &self.action {
                approved_pairing_read_local(source, &current)?;
            }
        }
        if !provider.valid_for_owner(
            floor.max(self.base.saturating_add(self.anchor.elapsed().as_secs())),
            self.eligibility,
        ) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let checkpoint_floor = guard
            .checkpoint_peer_clock(
                &self.continuation,
                &mut store,
                self.base.saturating_add(self.anchor.elapsed().as_secs()),
            )
            .map_err(peer_store_step)?;
        // Account only for this successful checkpoint while the same guards
        // still exclude writers. Never refresh other authorization/local rows
        // or adopt any unrelated Store change as a new effect baseline.
        if let Some(local) = &mut self.local {
            local.authorization.clock_floor = checkpoint_floor;
        }
        self.check_boundary(provider)
    }
}

// Retained terminal owner capture. Acquire the workspace actor
// BEFORE this Domain turn. Drop the turn before network/output backpressure.
// No public snapshot, caller booleans, ACK grant or generic callback mints it.
pub(super) struct RemoteTerminalTurn<'d, 'o, 'e, 'w, 'p, 's> {
    guard: domain::OwnerGuard<'d, 'o>,
    snapshot: domain::Snapshot<'d, 'o>,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
    peer: &'e super::auth::peer::VerifiedCurrentPeer,
    rows: PeerJournalRows,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    target: TerminalContext,
    raw_target: TerminalContext,
    clock_floor: u64,
}
/// Established terminal read/continuation checked against one current pairing
/// GET while a single Started Git writer owns the global mutation barrier.
/// This is a read-only owner frame; it cannot admit another writer or channel.
pub(super) struct StartedGitTerminalTurn<'d, 'o, 'a, 'p, 'l> {
    guard: Option<domain::StartedGitOwnerGuard<'d, 'o>>,
    operation: &'o Operation<'o>,
    active: &'a StartedGitContinuation,
    peer: &'p super::auth::peer::StartedGitPeerObservation,
    latches: domain::StartedGitTerminalLatches<'l>,
    control: domain::RemoteGitWriterControl,
    authority_revision: u64,
    request_deadline: Option<std::time::Instant>,
    io_snapshot_valid: bool,
    view: StoreView,
    rows: PeerJournalRows,
    heartbeat: super::auth::cloud::HeartbeatObservation,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    target: TerminalContext,
    clock_floor: u64,
}
/// Terminal Core watch returned after the owner turn releases its
/// Domain guard. Keeping the captured turn alive preserves exact peer, writer,
/// operation and descriptor identity without holding model locks over PTY IO.
pub(super) struct StartedGitTerminalIoWatch<'t, 'd, 'o, 'a, 'p, 'l> {
    turn: &'t StartedGitTerminalTurn<'d, 'o, 'a, 'p, 'l>,
}
/// Channel-level Started Git proof used only to authenticate bounded framing
/// before an RPC target can be decoded. It grants no method or terminal rights.
pub(super) struct StartedGitTerminalChannelTurn<'d, 'o, 'a, 'p, 'l> {
    owner: &'d SharedOwner,
    guard: Option<domain::StartedGitOwnerGuard<'d, 'o>>,
    operation: &'o Operation<'o>,
    active: &'a StartedGitContinuation,
    peer: &'p super::auth::peer::StartedGitPeerObservation,
    latches: domain::StartedGitTerminalLatches<'l>,
    control: domain::RemoteGitWriterControl,
    authority_revision: u64,
    io_snapshot_valid: bool,
    view: StoreView,
    rows: PeerJournalRows,
    heartbeat: super::auth::cloud::HeartbeatObservation,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    clock_floor: u64,
    request_deadline: Option<std::time::Instant>,
}
pub(super) struct StartedGitTerminalChannelIoWatch<'t, 'd, 'o, 'a, 'p, 'l> {
    turn: &'t StartedGitTerminalChannelTurn<'d, 'o, 'a, 'p, 'l>,
}
/// Local IPC counterpart to the cloud-authenticated Started Git turn. It uses
/// the exact active writer core only as a read-only serialization token; local
/// terminal access does not inherit Cloud grants or pairings.
pub(super) struct StartedGitLocalTerminalTurn<'d, 'o> {
    guard: domain::StartedGitOwnerGuard<'d, 'o>,
    operation: &'o Operation<'o>,
    control: domain::RemoteGitWriterControl,
    authority_revision: u64,
    project: ProjectRecord,
    descriptors: Vec<lomi_host_store::TerminalDescriptor>,
    target: TerminalContext,
}
/// Lock-free fence for the narrow local PTY input/resize calls made during a
/// Started Git writer. The captured owner turn is consumed before this watch is
/// returned, so no Store or Domain guard crosses terminal Core/syscall work.
pub(super) struct StartedGitLocalTerminalIoWatch<'o> {
    operation: &'o Operation<'o>,
    control: domain::RemoteGitWriterControl,
    authority_revision: u64,
    project: ProjectRecord,
    descriptors: Vec<lomi_host_store::TerminalDescriptor>,
    target: TerminalContext,
}
impl SharedOwner {
    /// Capture a fresh owner snapshot for established-channel framing while a
    /// Started Git writer owns the mutation barrier. This authorizes no RPC;
    /// a decoded request must immediately pass the target-specific terminal
    /// turn before it can be queued or executed.
    pub(super) fn try_started_git_terminal_channel_turn<'d, 'o, 'a, 'p, 'l>(
        &'d self,
        operation: &'o Operation<'o>,
        active: &'a StartedGitContinuation,
        peer: &'p super::auth::peer::StartedGitPeerObservation,
        latches: domain::StartedGitTerminalLatches<'l>,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<StartedGitTerminalChannelTurn<'d, 'o, 'a, 'p, 'l>, Error> {
        if !active.belongs_to(&self.domain)
            || !active.is_current(operation)
            || !peer.current_for(active, operation, peer.target().connection)
            || !connection.matches_started_git_peer(active, operation, peer)
            || !latches.current()
        {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        let grant = &peer.target().signed_grant.grant;
        match (
            peer.target().context.purpose,
            peer.target().context.terminal.as_ref(),
        ) {
            (lomi_remote_crypto::ChannelPurposeV3::Workspace, None)
                if peer.target().authority.terminal_membership.is_none() => {}
            (lomi_remote_crypto::ChannelPurposeV3::Terminal, Some(target))
                if peer.target().authority.terminal_membership.as_ref() == Some(target) => {}
            _ => return Err(Error::Domain(domain::Error::Stale)),
        }

        let control = active.owner_control();
        let guard = self
            .domain
            .try_started_git_read(operation, &control)
            .map_err(Error::Domain)?;
        let authority_revision = control.authority_revision();
        let store = self.try_store()?;
        let workspace = WorkspaceId::from_bytes(grant.workspace_id)
            .map_err(|_| Error::Domain(domain::Error::Stale))?;
        let (captured, view) = guard
            .capture(|| {
                let rows = PeerJournalRows::read_binding(&store, active.runtime(), workspace)?;
                let login = store.login_intent()?;
                let identity = store.identity().clone();
                let public_ready = store.public_configuration_ready()?;
                let public = if public_ready {
                    Some(store.public_current()?)
                } else {
                    None
                };
                let public_state = store.public_configuration_state()?;
                let selected = rows.configuration.as_ref();
                let public_matches = selected.is_some_and(|selected| {
                    public.as_ref().is_some_and(|public| {
                        public.configuration().is_ok_and(|configuration| {
                            configuration.authentication.as_ref() == Some(selected)
                        })
                    }) && public_state.as_ref().is_some_and(|state| {
                        state.prepared.is_none()
                            && public
                                .as_ref()
                                .is_some_and(|public| state.current.as_ref() == Some(public))
                    })
                });
                let trusted_matches = selected.is_some_and(|selected| {
                    let Ok(client_id) = selected.client_id.as_str().to_owned().try_into() else {
                        return false;
                    };
                    lomi_host_auth::Config::new(
                        identity.host_id,
                        identity.profile_id,
                        selected.origin.as_str().to_owned(),
                        client_id,
                    )
                    .is_ok()
                        && identity.host_id == active.identity().host_id
                        && selected == active.credential_configuration()
                });
                let configuration_matches = trusted_matches
                    && public_matches
                    && selected.is_some_and(|selected| {
                        selected
                            .remote_api_origin
                            .as_ref()
                            .is_some_and(|origin| origin.as_str() == active.origin().as_str())
                    });
                let view = StoreView::read(&store)?;
                Ok((
                    (rows, identity, login.is_none(), configuration_matches),
                    view,
                ))
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => Error::UncertainStore(error),
            })?;
        let (rows, identity, no_login, configuration_matches) = captured;
        if identity != *active.store_identity()
            || identity.host_id != active.identity().host_id
            || rows.authorization.generation != active.runtime().scope.authorization_generation
            || rows.binding.as_ref() != Some(active.runtime())
            || rows.publication.as_ref() != Some(active.acknowledged())
            || rows.host_pending.is_some()
            || !rows.outbox.is_empty()
            || !rows.pairing_acknowledged.contains(peer.source())
            || !no_login
            || !configuration_matches
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let heartbeat = active
            .heartbeat()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        if heartbeat.scope != active.runtime().scope
            || heartbeat.runtime != active.runtime().server_runtime
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let workspace_context = WorkspaceContext {
            workspace_id: workspace,
            workspace_epoch: lomi_remote_protocol::WorkspaceEpoch::from_bytes(
                grant.workspace_epoch,
            )
            .map_err(|_| Error::Domain(domain::Error::Stale))?,
            runtime_id: active.runtime().server_runtime.runtime_id,
            runtime_generation: active.runtime().server_runtime.runtime_generation,
            host_access_epoch: active.runtime().server_runtime.host_access_epoch,
            grant_revision: DecimalU64(grant.grant_revision),
        };
        let (remote_workspace, local, running) = derive_remote_view_from_grant(
            &rows,
            active.runtime(),
            grant,
            peer.source(),
            workspace,
            &workspace_context,
        )?;
        if remote_workspace != workspace_context {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let now = active
            .trusted_now()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let clock_floor = rows.authorization.clock_floor;
        if now.wall.as_secs() < clock_floor
            || now.monotonic >= peer.fresh_until()
            || !latches.current()
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        guard.validate_view(view).map_err(Error::Domain)?;
        drop(store);
        let turn = StartedGitTerminalChannelTurn {
            owner: self,
            guard: Some(guard),
            operation,
            active,
            peer,
            latches,
            control,
            authority_revision,
            io_snapshot_valid: true,
            view,
            rows,
            heartbeat,
            local,
            running,
            clock_floor,
            request_deadline: None,
        };
        if !turn.current() {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(turn)
    }

    /// Caller must already own workspace actor serialization. Domain is retained
    /// across terminal retirement/Core waits; Store is explicitly dropped here.
    pub(super) fn try_remote_terminal_turn<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        target: &TerminalContext,
    ) -> Result<RemoteTerminalTurn<'d, 'o, 'e, 'w, 'p, 's>, Error> {
        if !std::ptr::eq(self, worker.owner()) || !peer.current(worker) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let guard = self
            .domain
            .try_read(worker.operation())
            .map_err(Error::Domain)?;
        let store = self.try_store()?;
        let floor = guard
            .check_peer_effect(peer.continuation(), &store)
            .map_err(peer_store_step)?;
        let workspace = target.workspace.workspace_id;
        let mut rows = None;
        let mut login = None;
        let snapshot = guard
            .capture_remote(|| {
                rows = Some(PeerJournalRows::read(
                    &store,
                    worker.eligibility(),
                    workspace,
                )?);
                login = store.login_intent()?;
                StoreView::read(&store)
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => Error::UncertainStore(error),
            })?;
        let rows = rows.expect("named capture ran");
        let eligibility = worker.eligibility();
        let selected = rows
            .configuration
            .as_ref()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let trusted = lomi_host_auth::Config::new(
            store.identity().host_id,
            store.identity().profile_id,
            selected.origin.as_str().to_owned(),
            selected
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| Error::Domain(domain::Error::Stale))?,
        )
        .map_err(|_| Error::Domain(domain::Error::Stale))?;
        let public = store.public_current().map_err(Error::UncertainStore)?;
        let public_state = store
            .public_configuration_state()
            .map_err(Error::UncertainStore)?;
        if &trusted != worker.trusted()
            || selected
                .remote_api_origin
                .as_ref()
                .map(|origin| origin.as_str())
                != Some(worker.origin().as_str())
            || !store
                .public_configuration_ready()
                .map_err(Error::UncertainStore)?
            || public
                .configuration()
                .map_err(Error::UncertainStore)?
                .authentication
                .as_ref()
                != Some(selected)
            || !public_state.as_ref().is_some_and(|state| {
                state.prepared.is_none() && state.current.as_ref() == Some(&public)
            })
            || login.is_some()
            || rows.binding.as_ref() != Some(&eligibility.binding)
            || rows.publication.as_ref() != Some(&eligibility.publication)
            || rows.host_pending.is_some()
            || !rows.outbox.is_empty()
            || !rows.pairing_acknowledged.contains(peer.source())
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let project = rows
            .local
            .as_ref()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let source = &peer.source().intent.preparation;
        let grant = peer.grant();
        if !project.consent
            || project.fence != source.scope.workspace_fence
            || project.state.context.workspace_id != source.scope.workspace_id
            || project.state.context.workspace_epoch != source.scope.workspace_epoch
            || project.state.context.runtime_id != eligibility.binding.scope.owner_runtime_id
            || project.state.context.runtime_generation.0
                != eligibility.binding.scope.owner_generation
            || grant.workspace_id != workspace.to_bytes()
            || grant.workspace_epoch != project.state.context.workspace_epoch.to_bytes()
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        project
            .state
            .validate()
            .map_err(|_| Error::Domain(domain::Error::Stale))?;
        let mut layouts: Vec<_> = project.state.tabs.0.iter().map(|tab| &tab.layout).collect();
        // Store contexts carry OWNER runtime/gen, while remote requests carry
        // the verified server tuple. Derive only that tuple after the raw join.
        if grant.runtime_id != eligibility.binding.server_runtime.runtime_id.to_bytes()
            || grant.runtime_generation != eligibility.binding.server_runtime.runtime_generation.0
            || grant.access_epoch != eligibility.binding.server_runtime.host_access_epoch.0
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let remote_workspace = lomi_remote_protocol::WorkspaceContext {
            workspace_id: project.state.context.workspace_id,
            workspace_epoch: project.state.context.workspace_epoch,
            runtime_id: eligibility.binding.server_runtime.runtime_id,
            runtime_generation: eligibility.binding.server_runtime.runtime_generation,
            host_access_epoch: eligibility.binding.server_runtime.host_access_epoch,
            grant_revision: DecimalU64(grant.grant_revision),
        };
        let mut raw_target = None;
        let mut running = Vec::new();
        let mut published = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while let Some(layout) = layouts.pop() {
            match layout {
                lomi_remote_protocol::rpc::TerminalLayout::Split { first, second, .. } => {
                    layouts.push(first);
                    layouts.push(second);
                }
                lomi_remote_protocol::rpc::TerminalLayout::Pane { pane }
                    if pane.state == lomi_remote_protocol::rpc::PaneState::Running =>
                {
                    let terminal = pane
                        .session
                        .as_ref()
                        .ok_or(Error::Domain(domain::Error::Stale))?;
                    if terminal.workspace != project.state.context
                        || terminal.pane_id != pane.pane_id
                        || !seen.insert(pane.pane_id)
                        || rows
                            .terminals
                            .iter()
                            .filter(|(id, status)| {
                                *id == pane.pane_id
                                    && *status == lomi_host_store::TerminalStatus::Running
                            })
                            .count()
                            != 1
                    {
                        return Err(Error::Domain(domain::Error::Stale));
                    }
                    published.push(lomi_remote_protocol::http::PublishedTerminal {
                        pane_id: terminal.pane_id,
                        session_id: terminal.session_id,
                        session_epoch: terminal.session_epoch,
                    });
                    let mut remote = terminal.clone();
                    remote.workspace = remote_workspace.clone();
                    if &remote == target {
                        raw_target = Some(terminal.clone());
                    }
                    running.push(remote);
                }
                lomi_remote_protocol::rpc::TerminalLayout::Pane { .. } => (),
            }
        }
        if !running.contains(target)
            || rows.terminals.iter().any(|(id, status)| {
                *status == lomi_host_store::TerminalStatus::Running && !seen.contains(id)
            })
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let local = lomi_host_auth::peer_policy::LocalWorkspace {
            workspace_id: workspace,
            workspace_epoch: project.state.context.workspace_epoch,
            fence: project.fence,
            consent: project.consent,
            running_terminals: published
                .try_into()
                .map_err(|_| Error::Domain(domain::Error::Stale))?,
            capability_ceiling: project.chat_level.ceiling(),
        };
        guard.validate_current(&snapshot).map_err(Error::Domain)?;
        drop(store); // Intentional: no Store/provider/Domain acquisition under Core.
        let turn = RemoteTerminalTurn {
            guard,
            snapshot,
            worker,
            peer,
            rows,
            local,
            running,
            target: target.clone(),
            raw_target: raw_target.ok_or(Error::Domain(domain::Error::Stale))?,
            clock_floor: floor,
        };
        if !turn.terminal_current() {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(turn)
    }

    /// Caller already owns the workspace actor and has performed a fresh GET
    /// for this exact established channel. Store and owner observations are
    /// captured under the retained Started writer, then Store is dropped before
    /// any terminal Core or transport work.
    pub(super) fn try_started_git_terminal_turn<'d, 'o, 'a, 'p, 'l>(
        &'d self,
        operation: &'o Operation<'o>,
        active: &'a StartedGitContinuation,
        peer: &'p super::auth::peer::StartedGitPeerObservation,
        latches: domain::StartedGitTerminalLatches<'l>,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        target: &TerminalContext,
    ) -> Result<StartedGitTerminalTurn<'d, 'o, 'a, 'p, 'l>, Error> {
        if !active.belongs_to(&self.domain)
            || !active.is_current(operation)
            || !peer.current_for(active, operation, peer.target().connection)
            || !connection.matches_started_git_peer(active, operation, peer)
            || !latches.current()
        {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }

        let target_context = peer.target().context.clone();
        let target_channel_matches =
            match (target_context.purpose, target_context.terminal.as_ref()) {
                (lomi_remote_crypto::ChannelPurposeV3::Workspace, None) => {
                    peer.target().authority.terminal_membership.is_none()
                }
                (lomi_remote_crypto::ChannelPurposeV3::Terminal, Some(channel_target)) => {
                    let profile = match &target.profile {
                        lomi_remote_protocol::TerminalProfile::ExperimentalRustGridV1 => {
                            "lomi-rust-grid-v1-experimental"
                        }
                    };
                    channel_target.pane_id == target.pane_id.to_bytes()
                        && channel_target.session_id == target.session_id.to_bytes()
                        && channel_target.session_epoch == target.session_epoch.to_bytes()
                        && channel_target.terminal_profile == profile
                        && peer.target().authority.terminal_membership.as_ref()
                            == Some(channel_target)
                }
                _ => false,
            };
        if !target_channel_matches {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }

        let control = active.owner_control();
        let guard = self
            .domain
            .try_started_git_read(operation, &control)
            .map_err(Error::Domain)?;
        let authority_revision = control.authority_revision();
        let store = self.try_store()?;
        let workspace = target.workspace.workspace_id;
        let (captured, view) = guard
            .capture(|| {
                let rows = PeerJournalRows::read_binding(&store, active.runtime(), workspace)?;
                let login = store.login_intent()?;
                let identity = store.identity().clone();
                let public_ready = store.public_configuration_ready()?;
                let public = if public_ready {
                    Some(store.public_current()?)
                } else {
                    None
                };
                let public_state = store.public_configuration_state()?;
                let selected = rows.configuration.as_ref();
                let public_matches = selected.is_some_and(|selected| {
                    public.as_ref().is_some_and(|public| {
                        public.configuration().is_ok_and(|configuration| {
                            configuration.authentication.as_ref() == Some(selected)
                        })
                    }) && public_state.as_ref().is_some_and(|state| {
                        state.prepared.is_none()
                            && public
                                .as_ref()
                                .is_some_and(|public| state.current.as_ref() == Some(public))
                    })
                });
                let trusted_matches = selected.is_some_and(|selected| {
                    let Ok(client_id) = selected.client_id.as_str().to_owned().try_into() else {
                        return false;
                    };
                    lomi_host_auth::Config::new(
                        identity.host_id,
                        identity.profile_id,
                        selected.origin.as_str().to_owned(),
                        client_id,
                    )
                    .is_ok()
                        && identity.host_id == active.identity().host_id
                        && selected == active.credential_configuration()
                });
                let configuration_matches = trusted_matches
                    && public_matches
                    && selected.is_some_and(|selected| {
                        selected
                            .remote_api_origin
                            .as_ref()
                            .is_some_and(|origin| origin.as_str() == active.origin().as_str())
                    });
                let view = StoreView::read(&store)?;
                Ok((
                    (rows, identity, login.is_none(), configuration_matches),
                    view,
                ))
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => Error::UncertainStore(error),
            })?;
        let (rows, identity, no_login, configuration_matches) = captured;
        if identity != *active.store_identity()
            || identity.host_id != active.identity().host_id
            || rows.authorization.generation != active.runtime().scope.authorization_generation
            || rows.binding.as_ref() != Some(active.runtime())
            || rows.publication.as_ref() != Some(active.acknowledged())
            || rows.host_pending.is_some()
            || !rows.outbox.is_empty()
            || !rows.pairing_acknowledged.contains(peer.source())
            || !no_login
            || !configuration_matches
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let heartbeat = active
            .heartbeat()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        if heartbeat.scope != active.runtime().scope
            || heartbeat.runtime != active.runtime().server_runtime
            || identity != *active.store_identity()
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let (remote_workspace, local, running) = derive_remote_view_from_grant(
            &rows,
            active.runtime(),
            &peer.target().signed_grant.grant,
            peer.source(),
            workspace,
            &target.workspace,
        )?;
        if remote_workspace != target.workspace || !running.contains(target) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let now = active
            .trusted_now()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let clock_floor = rows.authorization.clock_floor;
        if now.wall.as_secs() < clock_floor
            || now.monotonic >= peer.fresh_until()
            || !latches.current()
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        guard.validate_view(view).map_err(Error::Domain)?;
        drop(store);
        let turn = StartedGitTerminalTurn {
            guard: Some(guard),
            operation,
            active,
            peer,
            latches,
            control,
            authority_revision,
            request_deadline: None,
            io_snapshot_valid: true,
            view,
            rows,
            heartbeat,
            local,
            running,
            target: target.clone(),
            clock_floor,
        };
        if !turn.terminal_current() {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(turn)
    }

    /// Capture one exact locally owned running terminal while a Started Git
    /// writer holds the mutation barrier. The request operation is independent
    /// and retains its own original local IPC deadline/cancellation latch.
    pub(super) fn try_started_git_local_terminal_turn<'d, 'o>(
        &'d self,
        operation: &'o Operation<'o>,
        active: &StartedGitContinuation,
        target: &TerminalContext,
    ) -> Result<StartedGitLocalTerminalTurn<'d, 'o>, Error> {
        if !active.belongs_to(&self.domain) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let control = active.owner_control();
        let guard = self
            .domain
            .try_started_git_local_read(operation, &control)
            .map_err(Error::Domain)?;
        let authority_revision = control.authority_revision();
        let store = self.try_store()?;
        let (identity, project, descriptors) = guard
            .capture_local(|| {
                Ok::<_, StoreError>((
                    store.identity().clone(),
                    store.workspace(target.workspace.workspace_id)?,
                    store.terminal_descriptors(target.workspace.workspace_id)?,
                ))
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => Error::UncertainStore(error),
            })?;
        if identity != *active.store_identity()
            || project.state.context != target.workspace
            || project.state.validate().is_err()
            || !project_contains_terminal(&project, target)
            || descriptors
                .iter()
                .filter(|descriptor| {
                    descriptor.pane_id == target.pane_id
                        && descriptor.status == lomi_host_store::TerminalStatus::Running
                })
                .count()
                != 1
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        drop(store);
        let turn = StartedGitLocalTerminalTurn {
            guard,
            operation,
            control,
            authority_revision,
            project,
            descriptors,
            target: target.clone(),
        };
        if !turn.terminal_current() {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(turn)
    }
}
impl RemoteTerminalTurn<'_, '_, '_, '_, '_, '_> {
    /// Nonblocking final Core predicate: only held Domain checks, already-owned
    /// typed facts, actual atomics and the original trusted clock/Operation.
    pub(super) fn terminal_current(&self) -> bool {
        self.guard.validate_current(&self.snapshot).is_ok()
            && self.raw_target.pane_id == self.target.pane_id
            && self.raw_target.session_id == self.target.session_id
            && self.raw_target.session_epoch == self.target.session_epoch
            && self.raw_target.profile == self.target.profile
            && self.peer.current(self.worker)
            && self
                .worker
                .now()
                .is_some_and(|now| now.wall.as_secs() >= self.clock_floor)
    }
    fn now(&self) -> super::auth::remote_connection::TrustedNow {
        self.worker
            .now()
            .filter(|_| self.terminal_current())
            .unwrap_or(super::auth::remote_connection::TrustedNow {
                wall: std::time::Duration::ZERO,
                monotonic: std::time::Instant::now(),
            })
    }
    fn facts(&self) -> super::auth::remote_connection::OwnerFacts<'_> {
        let eligibility = self.worker.eligibility();
        let deadlines = self.worker.provider().captured_deadlines();
        super::auth::remote_connection::OwnerFacts {
            protected_host: &eligibility.identity,
            origin: self.worker.origin(),
            scope: &eligibility.binding.scope,
            runtime: &eligibility.binding.server_runtime,
            heartbeat: &eligibility.heartbeat,
            acknowledged: &eligibility.publication,
            local: &self.local,
            running: &self.running,
            // Derived from actual borrowed Ready HostAuth and named Store capture.
            auth_ready: true,
            access_expires_at: deadlines.access_expires_at,
            refresh_at: deadlines.refresh_at,
            authorization_locked: self.rows.authorization.locked,
            pending_login: false,
            // Logout is generation/lock/revoke plus actual worker/setup latches;
            // there is no invented durable pending_logout cell.
            pending_logout: false,
            pending_revoke: self.rows.authorization.pending_cloud_revoke,
            pending_publication: self.rows.host_pending.is_some() || !self.rows.outbox.is_empty(),
            peer_revoked: false,
            gate_denied: self.worker.gate_denied(),
            paused: self.worker.paused(),
            stopping: self.worker.stopping(),
            cancelled: self.worker.operation().cancellation_latch(),
        }
    }
    pub(super) fn check_terminal_stream(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.terminal_stream(&self.target, &self.facts(), &mut || self.now())
    }
    pub(super) fn refresh_peer(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.refresh_peer(self.peer.read(), &self.facts(), &mut || self.now())
    }
    pub(super) fn seal_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        bytes: &[u8],
    ) -> Result<Vec<u8>, super::auth::remote_connection::GateError> {
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.seal_frame(bytes, &self.facts(), &mut || self.now())
    }
    pub(super) fn check_terminal_request(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        use lomi_remote_protocol::rpc::RpcCall;
        let target = match &original.call {
            RpcCall::TerminalAttach(params) | RpcCall::TerminalSnapshot(params) => &params.terminal,
            RpcCall::TerminalAck(params) => &params.terminal,
            RpcCall::TerminalClaim(params) => &params.terminal,
            RpcCall::TerminalRenew(params) | RpcCall::TerminalRelease(params) => &params.terminal,
            RpcCall::TerminalInput(params) => &params.terminal,
            RpcCall::TerminalResize(params) => &params.terminal,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if target != &self.target {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.cached_response(original, &self.facts(), &mut || self.now())
    }
    pub(super) fn terminal_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<lomi_remote_protocol::rpc::RpcRequest, super::auth::remote_connection::GateError>
    {
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        let original =
            connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
                self.now()
            })?;
        self.check_terminal_request(connection, &original)?;
        Ok(original)
    }
}

impl StartedGitTerminalTurn<'_, '_, '_, '_, '_> {
    fn current(&self) -> bool {
        self.latches.current()
            && self.owner_current()
            && self.active.is_current(self.operation)
            && self
                .peer
                .current_for(self.active, self.operation, self.peer.target().connection)
            && self
                .active
                .trusted_now()
                .is_some_and(|now| now.wall.as_secs() >= self.clock_floor)
            && self.running.contains(&self.target)
            && self
                .request_deadline
                .is_none_or(|deadline| std::time::Instant::now() < deadline)
    }

    fn owner_current(&self) -> bool {
        match &self.guard {
            Some(guard) => guard.validate_view(self.view).is_ok(),
            None => self.control.current_at_revision(self.authority_revision),
        }
    }

    /// Drop the retained Domain read guard before terminal PTY input/resize.
    /// The returned watch keeps the exact captured owner/peer/descriptor tuple
    /// and checks the real writer-control atomics plus original operation.
    pub(super) fn into_io_watch(&mut self) -> StartedGitTerminalIoWatch<'_, '_, '_, '_, '_, '_> {
        if let Some(guard) = self.guard.take() {
            let valid = guard.validate_view(self.view).is_ok();
            drop(guard);
            if !valid {
                self.io_snapshot_valid = false;
            }
        }
        StartedGitTerminalIoWatch { turn: self }
    }

    fn now(&self) -> super::auth::remote_connection::TrustedNow {
        self.active
            .trusted_now()
            .filter(|_| self.current())
            .unwrap_or(super::auth::remote_connection::TrustedNow {
                wall: std::time::Duration::ZERO,
                monotonic: std::time::Instant::now(),
            })
    }

    fn facts(&self) -> super::auth::remote_connection::OwnerFacts<'_> {
        let deadlines = self.active.credential_deadlines();
        super::auth::remote_connection::OwnerFacts {
            protected_host: self.active.identity(),
            origin: self.active.origin(),
            scope: &self.active.runtime().scope,
            runtime: &self.active.runtime().server_runtime,
            heartbeat: &self.heartbeat,
            acknowledged: self.active.acknowledged(),
            local: &self.local,
            running: &self.running,
            auth_ready: true,
            access_expires_at: deadlines.access_expires_at,
            refresh_at: deadlines.refresh_at,
            authorization_locked: self.rows.authorization.locked,
            pending_login: false,
            pending_logout: false,
            pending_revoke: self.rows.authorization.pending_cloud_revoke,
            pending_publication: self.rows.host_pending.is_some() || !self.rows.outbox.is_empty(),
            peer_revoked: false,
            gate_denied: self.latches.gate_denied(),
            paused: self.latches.paused(),
            stopping: self.latches.stopping(),
            cancelled: self.operation.cancellation_latch(),
        }
    }

    pub(super) fn terminal_current(&self) -> bool {
        self.current()
    }

    pub(super) fn before_queue(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        request_deadline: std::time::Instant,
    ) -> Result<
        super::auth::remote_connection::QueuedRequest,
        super::auth::remote_connection::GateError,
    > {
        use lomi_remote_protocol::rpc::RpcCall;
        let requested = match &request.call {
            RpcCall::TerminalAttach(params) | RpcCall::TerminalSnapshot(params) => &params.terminal,
            RpcCall::TerminalAck(params) => &params.terminal,
            RpcCall::TerminalClaim(params) => &params.terminal,
            RpcCall::TerminalRenew(params) | RpcCall::TerminalRelease(params) => &params.terminal,
            RpcCall::TerminalInput(params) => &params.terminal,
            RpcCall::TerminalResize(params) => &params.terminal,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if requested != &self.target {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.before_queue_started_git_terminal(
            request,
            request_deadline,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn check_terminal_stream(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.terminal_stream_started_git(
            &self.target,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn check_terminal_request(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        use lomi_remote_protocol::rpc::RpcCall;
        let requested = match &original.call {
            RpcCall::TerminalAttach(params) | RpcCall::TerminalSnapshot(params) => &params.terminal,
            RpcCall::TerminalAck(params) => &params.terminal,
            RpcCall::TerminalClaim(params) => &params.terminal,
            RpcCall::TerminalRenew(params) | RpcCall::TerminalRelease(params) => &params.terminal,
            RpcCall::TerminalInput(params) => &params.terminal,
            RpcCall::TerminalResize(params) => &params.terminal,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if requested != &self.target {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.cached_response_started_git_terminal(
            original,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn terminal_after_wait(
        &mut self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<lomi_remote_protocol::rpc::RpcRequest, super::auth::remote_connection::GateError>
    {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        let original = connection.after_wait_started_git_terminal(
            queued,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )?;
        self.request_deadline = Some(queued.deadline());
        self.check_terminal_request(connection, &original)?;
        Ok(original)
    }
}

impl StartedGitTerminalIoWatch<'_, '_, '_, '_, '_, '_> {
    pub(super) fn terminal_current(&self) -> bool {
        self.turn.guard.is_none() && self.turn.io_snapshot_valid && self.turn.current()
    }

    pub(super) fn check_terminal_request(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if !self.terminal_current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        self.turn.check_terminal_request(connection, original)
    }
}

impl StartedGitTerminalChannelTurn<'_, '_, '_, '_, '_> {
    fn current(&self) -> bool {
        self.request_deadline
            .map_or(true, |deadline| std::time::Instant::now() < deadline)
            && self.latches.current()
            && match &self.guard {
                Some(guard) => guard.validate_view(self.view).is_ok(),
                None => self.control.current_at_revision(self.authority_revision),
            }
            && self.active.is_current(self.operation)
            && self
                .peer
                .current_for(self.active, self.operation, self.peer.target().connection)
            && self
                .active
                .trusted_now()
                .is_some_and(|now| now.wall.as_secs() >= self.clock_floor)
    }

    fn facts(&self) -> super::auth::remote_connection::OwnerFacts<'_> {
        let deadlines = self.active.credential_deadlines();
        super::auth::remote_connection::OwnerFacts {
            protected_host: self.active.identity(),
            origin: self.active.origin(),
            scope: &self.active.runtime().scope,
            runtime: &self.active.runtime().server_runtime,
            heartbeat: &self.heartbeat,
            acknowledged: self.active.acknowledged(),
            local: &self.local,
            running: &self.running,
            auth_ready: true,
            access_expires_at: deadlines.access_expires_at,
            refresh_at: deadlines.refresh_at,
            authorization_locked: self.rows.authorization.locked,
            pending_login: false,
            pending_logout: false,
            pending_revoke: self.rows.authorization.pending_cloud_revoke,
            pending_publication: self.rows.host_pending.is_some() || !self.rows.outbox.is_empty(),
            peer_revoked: false,
            gate_denied: self.latches.gate_denied(),
            paused: self.latches.paused(),
            stopping: self.latches.stopping(),
            cancelled: self.operation.cancellation_latch(),
        }
    }

    fn now(&self) -> super::auth::remote_connection::TrustedNow {
        self.active
            .trusted_now()
            .filter(|_| self.current())
            .unwrap_or(super::auth::remote_connection::TrustedNow {
                wall: std::time::Duration::ZERO,
                monotonic: std::time::Instant::now(),
            })
    }

    pub(super) fn cached_response(
        &mut self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        request_deadline: std::time::Instant,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.request_deadline = Some(request_deadline);
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.cached_response_started_git_terminal(
            request,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn cached_operation_response(
        &mut self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        request_deadline: std::time::Instant,
        authorization: Option<&super::remote_operations::RemoteOperationAuthorization>,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.request_deadline = Some(request_deadline);
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.cached_operation_response_started_git_terminal(
            request,
            self.operation,
            authorization,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn cached_git_receipt_response(
        &mut self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        request_deadline: std::time::Instant,
        disclosure: &GitReceiptDisclosure,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.request_deadline = Some(request_deadline);
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.cached_git_receipt_response_started_git_terminal(
            request,
            self.operation,
            disclosure,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    /// Read or cancel only the exact Git operation protected by this live
    /// Started writer. Cancellation records durable intent; it never releases
    /// the writer or claims that the executor has stopped.
    pub(super) fn operation_control(
        &mut self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        actor: ConsumerAuthorizationId,
        request_deadline: std::time::Instant,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<(OperationReceipt, bool)>, Error> {
        use lomi_remote_protocol::rpc::RpcCall;

        self.request_deadline = Some(request_deadline);
        let (context, operation_id, cancel) = match &request.call {
            RpcCall::OperationStatus(params) => (&params.context, params.operation_id, false),
            RpcCall::OperationCancel(params) => (&params.context, params.operation_id, true),
            _ => return Err(Error::Domain(domain::Error::Stale)),
        };
        let grant = &self.peer.target().signed_grant.grant;
        let workspace_context = WorkspaceContext {
            workspace_id: WorkspaceId::from_bytes(grant.workspace_id)
                .map_err(|_| Error::Domain(domain::Error::Stale))?,
            workspace_epoch: lomi_remote_protocol::WorkspaceEpoch::from_bytes(
                grant.workspace_epoch,
            )
            .map_err(|_| Error::Domain(domain::Error::Stale))?,
            runtime_id: self.active.runtime().scope.owner_runtime_id,
            runtime_generation: DecimalU64(self.active.runtime().scope.owner_generation),
            host_access_epoch: self.active.runtime().server_runtime.host_access_epoch,
            grant_revision: DecimalU64(grant.grant_revision),
        };
        let workspace = workspace_context.workspace_id;
        if std::time::Instant::now() >= request_deadline
            || cancelled.load(std::sync::atomic::Ordering::Acquire)
            || self.peer.target().context.purpose != lomi_remote_crypto::ChannelPurposeV3::Workspace
            || context != &workspace_context
            || self.local.workspace_id != workspace_context.workspace_id
            || self.local.workspace_epoch != workspace_context.workspace_epoch
            || operation_id != self.active.operation_id()
            || workspace != self.active.context_workspace()
            || !self.current()
            || !connection.matches_started_git_peer(self.active, self.operation, self.peer)
        {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        let Some(guard) = self.guard.as_ref() else {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        };
        guard.validate_view(self.view).map_err(Error::Domain)?;
        let mut store = self.owner.try_store()?;
        let before = PeerJournalRows::read_binding(&store, self.active.runtime(), workspace)
            .map_err(Error::UncertainStore)?;
        if !before.current(&self.rows) {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        let capabilities = &self.peer.target().signed_grant.grant.capabilities;
        let receipt = if cancel {
            store
                .cancel_operation(actor, workspace, operation_id, capabilities)
                .map_err(Error::Store)?
        } else {
            store
                .lookup_operation(actor, workspace, operation_id, capabilities)
                .map_err(Error::UncertainStore)?
        };
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        let rights = receipt.stored_rights();
        let active_rights = self.active.stored_rights();
        if receipt.operation_id() != self.active.operation_id()
            || rights.operation_id() != active_rights.operation_id()
            || rights.actor() != active_rights.actor()
            || rights.workspace() != active_rights.workspace()
            || rights.original_method() != active_rights.original_method()
            || rights.actual_rights() != active_rights.actual_rights()
            || rights.repository_execution() != active_rights.repository_execution()
            || receipt
                .authorize_disclosure(capabilities, actor, workspace)
                .is_err()
        {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        let after = PeerJournalRows::read_binding(&store, self.active.runtime(), workspace)
            .map_err(Error::UncertainStore)?;
        if !after.current(&before)
            || cancelled.load(std::sync::atomic::Ordering::Acquire)
            || !self.current()
            || guard.validate_view(self.view).is_err()
            || !connection.matches_started_git_peer(self.active, self.operation, self.peer)
        {
            connection.dispose();
            return Err(Error::Domain(domain::Error::Stale));
        }
        let signal_executor =
            cancel && receipt.state() == OperationState::Running && receipt.cancel_requested();
        Ok(Some((receipt, signal_executor)))
    }

    pub(super) fn into_io_watch(
        &mut self,
    ) -> StartedGitTerminalChannelIoWatch<'_, '_, '_, '_, '_, '_> {
        if let Some(guard) = self.guard.take() {
            self.io_snapshot_valid = guard.validate_view(self.view).is_ok();
            drop(guard);
        }
        StartedGitTerminalChannelIoWatch { turn: self }
    }

    pub(super) fn open_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        frame: &[u8],
    ) -> Result<impl AsRef<[u8]> + use<>, super::auth::remote_connection::GateError> {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.open_frame_started_git_terminal(
            frame,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }

    pub(super) fn seal_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        frame: &[u8],
    ) -> Result<Vec<u8>, super::auth::remote_connection::GateError> {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        connection.seal_frame_started_git_terminal(
            frame,
            self.operation,
            &self.facts(),
            &mut || self.now(),
            self.active,
            self.peer,
        )
    }
}

impl StartedGitTerminalChannelIoWatch<'_, '_, '_, '_, '_, '_> {
    pub(super) fn current(&self) -> bool {
        self.turn.guard.is_none() && self.turn.io_snapshot_valid && self.turn.current()
    }

    pub(super) fn open_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        frame: &[u8],
    ) -> Result<impl AsRef<[u8]> + use<>, super::auth::remote_connection::GateError> {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        self.turn.open_frame(connection, frame)
    }

    pub(super) fn seal_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        frame: &[u8],
    ) -> Result<Vec<u8>, super::auth::remote_connection::GateError> {
        if !self.current() {
            connection.dispose();
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        self.turn.seal_frame(connection, frame)
    }
}

impl<'d, 'o> StartedGitLocalTerminalTurn<'d, 'o> {
    pub(super) fn into_io_watch(self) -> StartedGitLocalTerminalIoWatch<'o> {
        let Self {
            guard,
            operation,
            control,
            authority_revision,
            project,
            descriptors,
            target,
        } = self;
        drop(guard);
        StartedGitLocalTerminalIoWatch {
            operation,
            control,
            authority_revision,
            project,
            descriptors,
            target,
        }
    }

    pub(super) fn terminal_current(&self) -> bool {
        self.guard.validate_current().is_ok()
            && self.project.state.context == self.target.workspace
            && project_contains_terminal(&self.project, &self.target)
            && self
                .descriptors
                .iter()
                .filter(|descriptor| {
                    descriptor.pane_id == self.target.pane_id
                        && descriptor.status == lomi_host_store::TerminalStatus::Running
                })
                .count()
                == 1
    }
}

impl StartedGitLocalTerminalIoWatch<'_> {
    pub(super) fn terminal_current(&self) -> bool {
        self.operation.check().is_ok()
            && self.control.current_at_revision(self.authority_revision)
            && self.project.state.context == self.target.workspace
            && project_contains_terminal(&self.project, &self.target)
            && self
                .descriptors
                .iter()
                .filter(|descriptor| {
                    descriptor.pane_id == self.target.pane_id
                        && descriptor.status == lomi_host_store::TerminalStatus::Running
                })
                .count()
                == 1
    }
}

fn project_contains_terminal(project: &ProjectRecord, target: &TerminalContext) -> bool {
    fn in_layout(
        layout: &lomi_remote_protocol::rpc::TerminalLayout,
        target: &TerminalContext,
    ) -> bool {
        use lomi_remote_protocol::rpc::{PaneState, TerminalLayout};
        match layout {
            TerminalLayout::Pane { pane } => {
                pane.pane_id == target.pane_id
                    && pane.state == PaneState::Running
                    && pane.session.as_ref() == Some(target)
            }
            TerminalLayout::Split { first, second, .. } => {
                in_layout(first, target) || in_layout(second, target)
            }
        }
    }
    project.state.context == target.workspace
        && project
            .state
            .tabs
            .0
            .iter()
            .any(|tab| in_layout(&tab.layout, target))
}

fn approved_pairing_read_local(
    source: &AcknowledgedWorkspaceGrant,
    rows: &PeerJournalRows,
) -> Result<(), Error> {
    let scope = &source.intent.preparation.scope;
    let local = rows
        .local
        .as_ref()
        .ok_or(Error::Domain(domain::Error::Stale))?;
    if !local.consent
        || local.fence != scope.workspace_fence
        || local.state.context.workspace_id != scope.workspace_id
        || local.state.context.workspace_epoch != scope.workspace_epoch
        || local.state.context.runtime_id != scope.runtime_scope.owner_runtime_id
        || local.state.context.runtime_generation.0 != scope.runtime_scope.owner_generation
        || !rows.binding.as_ref().is_some_and(|binding| {
            binding.scope == scope.runtime_scope && binding.server_runtime == scope.runtime
        })
        || rows.host_pending.is_some()
        || !rows.outbox.is_empty()
        || !rows.pairing_acknowledged.contains(source)
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    Ok(())
}

// Production ticket authorization: exact current local facts, including an
// empty workspace.
impl SharedOwner {
    fn channel_ticket_local(
        &self,
        binding: &super::auth::channel::ChannelTicketBinding,
        rows: &PeerJournalRows,
        store: &HostStore,
    ) -> Result<(), Error> {
        let stale = || Error::Domain(domain::Error::Stale);
        let uncertain = |error| {
            self.domain.cloud_uncertain();
            Error::UncertainStore(error)
        };
        let scope = binding.scope();
        let local = rows.local.as_ref().ok_or_else(stale)?;
        let selected = rows.configuration.as_ref().ok_or_else(stale)?;
        let trusted = lomi_host_auth::Config::new(
            store.identity().host_id,
            store.identity().profile_id,
            selected.origin.as_str().to_owned(),
            selected
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| stale())?,
        )
        .map_err(|_| stale())?;
        let public = store.public_current().map_err(uncertain)?;
        let public_state = store.public_configuration_state().map_err(uncertain)?;
        if &trusted != binding.trusted()
            || selected
                .remote_api_origin
                .as_ref()
                .map(|origin| origin.as_str())
                != Some(scope.runtime_scope.remote_api_origin.as_str())
            || !store.public_configuration_ready().map_err(uncertain)?
            || public
                .configuration()
                .map_err(uncertain)?
                .authentication
                .as_ref()
                != Some(selected)
            || !public_state.as_ref().is_some_and(|state| {
                state.prepared.is_none() && state.current.as_ref() == Some(&public)
            })
            || store.login_intent().map_err(uncertain)?.is_some()
            || !local.consent
            || local.fence != scope.workspace_fence
            || local.state.context.workspace_id != scope.workspace_id
            || local.state.context.workspace_epoch != scope.workspace_epoch
            || local.state.context.runtime_id != scope.runtime_scope.owner_runtime_id
            || local.state.context.runtime_generation.0 != scope.runtime_scope.owner_generation
            || !rows.binding.as_ref().is_some_and(|current| {
                current.scope == scope.runtime_scope && current.server_runtime == scope.runtime
            })
            || rows.host_pending.is_some()
            || !rows.outbox.is_empty()
            || !rows.pairing_acknowledged.contains(binding.source())
            || !rows
                .channel_acknowledged
                .contains(binding.acknowledgement())
        {
            return Err(stale());
        }
        if let lomi_remote_protocol::http::ChannelTarget::Terminal {
            pane_id,
            session_id,
            session_epoch,
            ..
        } = &binding.acknowledgement().intent.preparation.target
        {
            let membership = binding
                .acknowledgement()
                .intent
                .preparation
                .inputs
                .authority
                .terminal_membership
                .as_ref()
                .ok_or_else(stale)?;
            if !rows.terminals.iter().any(|(pane, status)| {
                pane == pane_id && *status == lomi_host_store::TerminalStatus::Running
            }) {
                return Err(stale());
            }
            let mut layouts: Vec<_> = local.state.tabs.0.iter().map(|tab| &tab.layout).collect();
            let mut found = false;
            while let Some(layout) = layouts.pop() {
                match layout {
                    lomi_remote_protocol::rpc::TerminalLayout::Split { first, second, .. } => {
                        layouts.push(first);
                        layouts.push(second);
                    }
                    lomi_remote_protocol::rpc::TerminalLayout::Pane { pane } => {
                        found |= pane.pane_id == *pane_id
                            && pane.state == lomi_remote_protocol::rpc::PaneState::Running
                            && pane.session.as_ref().is_some_and(|session| {
                                session.session_id == *session_id
                                    && session.session_epoch == *session_epoch
                                    && session.workspace == local.state.context
                                    && session.profile == membership.terminal_profile
                            });
                    }
                }
            }
            if !found {
                return Err(stale());
            }
        }
        Ok(())
    }
}

// Workspace ingress facade. Only this named owner capture constructs production
// facts. The turn holds Domain and its snapshot; Store is dropped before crypto
// or workspace projection can leave this boundary. Drop before network waits.
/// Host-resolved Explorer root of one workspace (never client supplied).
pub(super) struct FilesTarget {
    pub(super) workspace_id: lomi_remote_protocol::WorkspaceId,
    pub(super) epoch: lomi_remote_protocol::WorkspaceEpoch,
    pub(super) root: std::path::PathBuf,
}
pub(super) struct RemoteWorkspaceTurn<'d, 'o, 'e, 'w, 'p, 's> {
    guard: domain::OwnerGuard<'d, 'o>,
    snapshot: domain::Snapshot<'d, 'o>,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
    peer: &'e super::auth::peer::VerifiedCurrentPeer,
    rows: PeerJournalRows,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    workspace: lomi_remote_protocol::WorkspaceContext,
    state: WorkspaceState,
    profiles: Vec<HostProfile>,
    relay_endpoint: Option<lomi_remote_protocol::ipc::LocalRelayEndpoint>,
    clock_floor: u64,
}
impl SharedOwner {
    /// Domain -> Store captures one coherent read-only workspace snapshot.
    /// No terminal actor is needed; Store is explicitly dropped here.
    pub(super) fn try_remote_workspace_turn<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        context: &lomi_remote_protocol::WorkspaceContext,
    ) -> Result<RemoteWorkspaceTurn<'d, 'o, 'e, 'w, 'p, 's>, Error> {
        if !std::ptr::eq(self, worker.owner()) || !peer.current(worker) {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let guard = self
            .domain
            .try_read(worker.operation())
            .map_err(Error::Domain)?;
        let store = self.try_store()?;
        let floor = guard
            .check_peer_effect(peer.continuation(), &store)
            .map_err(peer_store_step)?;
        let workspace = context.workspace_id;
        let mut rows = None;
        let mut login = None;
        let mut profiles = None;
        let snapshot = guard
            .capture_remote(|| {
                rows = Some(PeerJournalRows::read(
                    &store,
                    worker.eligibility(),
                    workspace,
                )?);
                login = store.login_intent()?;
                profiles = Some(store.shell_profiles(workspace)?);
                StoreView::read(&store)
            })
            .map_err(|error| match error {
                StepError::Domain(error) => Error::Domain(error),
                StepError::Source(error) => Error::UncertainStore(error),
            })?;
        let rows = rows.expect("named capture ran");
        let profiles = profiles.expect("named capture ran");
        let eligibility = worker.eligibility();
        let selected = rows
            .configuration
            .as_ref()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let trusted = lomi_host_auth::Config::new(
            store.identity().host_id,
            store.identity().profile_id,
            selected.origin.as_str().to_owned(),
            selected
                .client_id
                .as_str()
                .to_owned()
                .try_into()
                .map_err(|_| Error::Domain(domain::Error::Stale))?,
        )
        .map_err(|_| Error::Domain(domain::Error::Stale))?;
        let public = store.public_current().map_err(Error::UncertainStore)?;
        let public_state = store
            .public_configuration_state()
            .map_err(Error::UncertainStore)?;
        if &trusted != worker.trusted()
            || selected
                .remote_api_origin
                .as_ref()
                .map(|origin| origin.as_str())
                != Some(worker.origin().as_str())
            || !store
                .public_configuration_ready()
                .map_err(Error::UncertainStore)?
            || public
                .configuration()
                .map_err(Error::UncertainStore)?
                .authentication
                .as_ref()
                != Some(selected)
            || !public_state.as_ref().is_some_and(|state| {
                state.prepared.is_none() && state.current.as_ref() == Some(&public)
            })
            || login.is_some()
            || rows.binding.as_ref() != Some(&eligibility.binding)
            || rows.publication.as_ref() != Some(&eligibility.publication)
            || rows.host_pending.is_some()
            || !rows.outbox.is_empty()
            || !rows.pairing_acknowledged.contains(peer.source())
        {
            return Err(Error::Domain(domain::Error::Stale));
        }
        let (remote_workspace, local, running) =
            derive_remote_view(&rows, eligibility, peer, workspace, context)?;
        let project = rows
            .local
            .as_ref()
            .ok_or(Error::Domain(domain::Error::Stale))?;
        let state = project_remote_workspace(&project.state, &remote_workspace)?;
        let relay_endpoint = selected.relay_endpoint.clone();
        guard.validate_current(&snapshot).map_err(Error::Domain)?;
        drop(store); // Intentional: no Store/provider/Domain acquisition under Core.
        let turn = RemoteWorkspaceTurn {
            guard,
            snapshot,
            worker,
            peer,
            rows,
            local,
            running,
            workspace: remote_workspace,
            state,
            profiles,
            relay_endpoint,
            clock_floor: floor,
        };
        if !turn.current() {
            return Err(Error::Domain(domain::Error::Stale));
        }
        Ok(turn)
    }
}
/// Single derivation of the workspace-facing view from one coherent set of
/// journal rows. Used before a request and again after an effect completes, so
/// both sides apply identical ready/grant/terminal consistency checks.
fn derive_remote_view(
    rows: &PeerJournalRows,
    eligibility: &super::auth::cloud::PeerEligibility,
    peer: &super::auth::peer::VerifiedCurrentPeer,
    workspace: WorkspaceId,
    context: &lomi_remote_protocol::WorkspaceContext,
) -> Result<
    (
        lomi_remote_protocol::WorkspaceContext,
        lomi_host_auth::peer_policy::LocalWorkspace,
        Vec<TerminalContext>,
    ),
    Error,
> {
    derive_remote_view_from_grant(
        rows,
        &eligibility.binding,
        peer.grant(),
        peer.source(),
        workspace,
        context,
    )
}

fn derive_remote_view_from_grant(
    rows: &PeerJournalRows,
    binding: &CloudRuntimeState,
    grant: &lomi_remote_crypto::GrantV3,
    source: &AcknowledgedWorkspaceGrant,
    workspace: WorkspaceId,
    context: &lomi_remote_protocol::WorkspaceContext,
) -> Result<
    (
        lomi_remote_protocol::WorkspaceContext,
        lomi_host_auth::peer_policy::LocalWorkspace,
        Vec<TerminalContext>,
    ),
    Error,
> {
    let project = rows
        .local
        .as_ref()
        .ok_or(Error::Domain(domain::Error::Stale))?;
    let source = &source.intent.preparation;
    if !project.consent
        || project.fence != source.scope.workspace_fence
        || project.state.context.workspace_id != source.scope.workspace_id
        || project.state.context.workspace_epoch != source.scope.workspace_epoch
        || project.state.context.runtime_id != binding.scope.owner_runtime_id
        || project.state.context.runtime_generation.0 != binding.scope.owner_generation
        || grant.workspace_id != workspace.to_bytes()
        || grant.workspace_epoch != project.state.context.workspace_epoch.to_bytes()
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    let mut layouts: Vec<_> = project.state.tabs.0.iter().map(|tab| &tab.layout).collect();
    // Store contexts carry OWNER runtime/gen, while remote requests carry
    // the verified server tuple. Derive only that tuple after the raw join.
    if grant.runtime_id != binding.server_runtime.runtime_id.to_bytes()
        || grant.runtime_generation != binding.server_runtime.runtime_generation.0
        || grant.access_epoch != binding.server_runtime.host_access_epoch.0
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    let remote_workspace = lomi_remote_protocol::WorkspaceContext {
        workspace_id: project.state.context.workspace_id,
        workspace_epoch: project.state.context.workspace_epoch,
        runtime_id: binding.server_runtime.runtime_id,
        runtime_generation: binding.server_runtime.runtime_generation,
        host_access_epoch: binding.server_runtime.host_access_epoch,
        grant_revision: DecimalU64(grant.grant_revision),
    };
    let mut running = Vec::new();
    let mut published = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(layout) = layouts.pop() {
        match layout {
            lomi_remote_protocol::rpc::TerminalLayout::Split { first, second, .. } => {
                layouts.push(first);
                layouts.push(second);
            }
            lomi_remote_protocol::rpc::TerminalLayout::Pane { pane }
                if pane.state == lomi_remote_protocol::rpc::PaneState::Running =>
            {
                let terminal = pane
                    .session
                    .as_ref()
                    .ok_or(Error::Domain(domain::Error::Stale))?;
                if terminal.workspace != project.state.context
                    || terminal.pane_id != pane.pane_id
                    || !seen.insert(pane.pane_id)
                    || rows
                        .terminals
                        .iter()
                        .filter(|(id, status)| {
                            *id == pane.pane_id
                                && *status == lomi_host_store::TerminalStatus::Running
                        })
                        .count()
                        != 1
                {
                    return Err(Error::Domain(domain::Error::Stale));
                }
                published.push(lomi_remote_protocol::http::PublishedTerminal {
                    pane_id: terminal.pane_id,
                    session_id: terminal.session_id,
                    session_epoch: terminal.session_epoch,
                });
                let mut remote = terminal.clone();
                remote.workspace = remote_workspace.clone();
                running.push(remote);
            }
            lomi_remote_protocol::rpc::TerminalLayout::Pane { .. } => (),
        }
    }
    if &remote_workspace != context
        || rows.terminals.iter().any(|(id, status)| {
            *status == lomi_host_store::TerminalStatus::Running && !seen.contains(id)
        })
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    let local = lomi_host_auth::peer_policy::LocalWorkspace {
        workspace_id: workspace,
        workspace_epoch: project.state.context.workspace_epoch,
        fence: project.fence,
        consent: project.consent,
        running_terminals: published
            .try_into()
            .map_err(|_| Error::Domain(domain::Error::Stale))?,
        capability_ceiling: project.chat_level.ceiling(),
    };
    Ok((remote_workspace, local, running))
}
impl RemoteWorkspaceTurn<'_, '_, '_, '_, '_, '_> {
    fn current(&self) -> bool {
        self.guard.validate_current(&self.snapshot).is_ok()
            && self.peer.current(self.worker)
            && self
                .worker
                .now()
                .is_some_and(|now| now.wall.as_secs() >= self.clock_floor)
    }
    fn check(&self) -> Result<(), super::auth::remote_connection::GateError> {
        if self.current() {
            Ok(())
        } else {
            Err(super::auth::remote_connection::GateError::Disposed)
        }
    }
    fn check_connection(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if let Err(error) = self.check() {
            connection.dispose();
            return Err(error);
        }
        Ok(())
    }
    fn now(&self) -> super::auth::remote_connection::TrustedNow {
        self.worker.now().filter(|_| self.current()).unwrap_or(
            super::auth::remote_connection::TrustedNow {
                wall: std::time::Duration::ZERO,
                monotonic: std::time::Instant::now(),
            },
        )
    }
    fn facts(&self) -> super::auth::remote_connection::OwnerFacts<'_> {
        let eligibility = self.worker.eligibility();
        let deadlines = self.worker.provider().captured_deadlines();
        super::auth::remote_connection::OwnerFacts {
            protected_host: &eligibility.identity,
            origin: self.worker.origin(),
            scope: &eligibility.binding.scope,
            runtime: &eligibility.binding.server_runtime,
            heartbeat: &eligibility.heartbeat,
            acknowledged: &eligibility.publication,
            local: &self.local,
            running: &self.running,
            // Derived from actual borrowed Ready HostAuth and named Store capture.
            auth_ready: true,
            access_expires_at: deadlines.access_expires_at,
            refresh_at: deadlines.refresh_at,
            authorization_locked: self.rows.authorization.locked,
            pending_login: false,
            // Logout is generation/lock/revoke plus actual worker/setup latches;
            // there is no invented durable pending_logout cell.
            pending_logout: false,
            pending_revoke: self.rows.authorization.pending_cloud_revoke,
            pending_publication: self.rows.host_pending.is_some() || !self.rows.outbox.is_empty(),
            peer_revoked: false,
            gate_denied: self.worker.gate_denied(),
            paused: self.worker.paused(),
            stopping: self.worker.stopping(),
            cancelled: self.worker.operation().cancellation_latch(),
        }
    }

    pub(super) fn relay_endpoint(
        &self,
    ) -> Result<
        lomi_remote_protocol::ipc::LocalRelayEndpoint,
        super::auth::remote_connection::GateError,
    > {
        self.check()?;
        self.relay_endpoint
            .clone()
            .ok_or(super::auth::remote_connection::GateError::Denied)
    }
    pub(super) fn begin_connection(
        &self,
        canonical: &[u8],
        signed: &lomi_remote_crypto::SignedGrantV3,
        admission: &lomi_remote_crypto::SignedChannelAdmissionV3,
    ) -> Result<
        super::auth::remote_connection::PendingRemoteConnection,
        super::auth::remote_connection::GateError,
    > {
        self.check()?;
        super::auth::remote_connection::PendingRemoteConnection::begin(
            self.worker.auth(),
            super::auth::remote_connection::AdmissionInputs {
                canonical_context: canonical,
                signed_grant: signed,
                admission,
                peer: self.peer.read(),
            },
            &self.facts(),
            &mut || self.now(),
        )
    }
    pub(super) fn handshake_read(
        &self,
        pending: &mut super::auth::remote_connection::PendingRemoteConnection,
        bytes: &[u8],
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if let Err(error) = self.check() {
            pending.dispose();
            return Err(error);
        }
        pending.read(bytes, &self.facts(), &mut || self.now())
    }
    pub(super) fn handshake_write(
        &self,
        pending: &mut super::auth::remote_connection::PendingRemoteConnection,
    ) -> Result<Vec<u8>, super::auth::remote_connection::GateError> {
        if let Err(error) = self.check() {
            pending.dispose();
            return Err(error);
        }
        pending.write(&self.facts(), &mut || self.now())
    }
    pub(super) fn refresh_pending_peer(
        &self,
        pending: &mut super::auth::remote_connection::PendingRemoteConnection,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        if let Err(error) = self.check() {
            pending.dispose();
            return Err(error);
        }
        pending.refresh_peer(self.peer.read(), &self.facts(), &mut || self.now())
    }
    pub(super) fn finish_connection(
        &self,
        mut pending: super::auth::remote_connection::PendingRemoteConnection,
    ) -> Result<
        super::auth::remote_connection::RemoteConnectionState,
        super::auth::remote_connection::GateError,
    > {
        if let Err(error) = self.check() {
            pending.dispose();
            return Err(error);
        }
        pending.finish(&self.facts(), &mut || self.now())
    }
    pub(super) fn refresh_peer(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection.refresh_peer(self.peer.read(), &self.facts(), &mut || self.now())
    }
    pub(super) fn open_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        bytes: &[u8],
    ) -> Result<impl AsRef<[u8]> + use<>, super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection.open_frame(bytes, &self.facts(), &mut || self.now())
    }
    pub(super) fn seal_frame(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        bytes: &[u8],
    ) -> Result<Vec<u8>, super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection.seal_frame(bytes, &self.facts(), &mut || self.now())
    }
    pub(super) fn before_queue(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
    ) -> Result<
        super::auth::remote_connection::QueuedRequest,
        super::auth::remote_connection::GateError,
    > {
        self.check_connection(connection)?;
        connection.before_queue(request, self.worker.operation(), &self.facts(), &mut || {
            self.now()
        })
    }

    pub(super) fn workspace_get_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<WorkspaceState, super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        let request =
            connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
                self.now()
            })?;
        if !matches!(&request.call, lomi_remote_protocol::rpc::RpcCall::WorkspaceGet(params) if params.context == self.workspace)
        {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        self.check_connection(connection)?;
        Ok(self.state.clone())
    }
    pub(super) fn workspace_subscribe_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<WorkspaceState, super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        let request =
            connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
                self.now()
            })?;
        if !matches!(
            &request.call,
            lomi_remote_protocol::rpc::RpcCall::WorkspaceSubscribe(params)
                if params.context == self.workspace
        ) {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        self.check_connection(connection)?;
        Ok(self.state.clone())
    }
    /// Return only the current peer's projected workspace state for an active
    /// stream frame. The revision hint is never authorization or data itself.
    pub(super) fn workspace_stream_state(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
    ) -> Result<WorkspaceState, super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        Ok(self.state.clone())
    }
    pub(super) fn workspace_capabilities_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<
        lomi_remote_protocol::rpc::WorkspaceCapabilitiesResult,
        super::auth::remote_connection::GateError,
    > {
        self.check_connection(connection)?;
        let granted = connection.workspace_capabilities_after_wait(
            queued,
            self.worker.operation(),
            &self.workspace,
            &self.facts(),
            &mut || self.now(),
        )?;
        // Advertise only implemented services, intersected with this grant.
        // Git mutations use the journaled, revocation-gated execution path.
        const IMPLEMENTED: [Capability; 13] = [
            Capability::WorkspaceRead,
            Capability::TerminalObserve,
            Capability::TerminalControl,
            Capability::TerminalManage,
            Capability::FilesRead,
            Capability::FilesWrite,
            Capability::GitRead,
            Capability::GitWrite,
            Capability::GitNetwork,
            Capability::ChatRead,
            Capability::ChatSend,
            Capability::ChatPermissionsEdit,
            Capability::ChatPermissionsFull,
        ];
        let capabilities = CapabilitySet::try_from(
            IMPLEMENTED
                .into_iter()
                .filter(|capability| granted.contains(*capability))
                .collect::<Vec<_>>(),
        )
        .map_err(|_| super::auth::remote_connection::GateError::Disposed)?;
        let profiles = if capabilities.contains(Capability::TerminalManage) {
            self.profiles.clone()
        } else {
            Vec::new()
        };
        self.check_connection(connection)?;
        Ok(lomi_remote_protocol::rpc::WorkspaceCapabilitiesResult {
            capabilities,
            profiles: lomi_remote_protocol::rpc::BoundedList(profiles),
        })
    }
    pub(super) fn finish_unsupported_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
            self.now()
        })?;
        self.check_connection(connection)
    }
    /// Consumes the queued read-only Explorer request after the same live gates
    /// as `workspace.get` and returns the host-resolved root (never client
    /// input). Every owner turn is dropped by the caller before any file IO.
    pub(super) fn files_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<
        (lomi_remote_protocol::rpc::RpcRequest, FilesTarget),
        super::auth::remote_connection::GateError,
    > {
        use lomi_remote_protocol::rpc::RpcCall;
        self.check_connection(connection)?;
        let request =
            connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
                self.now()
            })?;
        let context = match &request.call {
            RpcCall::FilesList(p) => &p.context,
            RpcCall::FilesStat(p) => &p.context,
            RpcCall::FilesRead(p) => &p.context,
            RpcCall::FilesSearchNames(p) => &p.context,
            RpcCall::FilesWatch(p) => &p.context,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if context != &self.workspace {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        let local = self
            .rows
            .local
            .as_ref()
            .ok_or(super::auth::remote_connection::GateError::Denied)?;
        let target = FilesTarget {
            workspace_id: local.state.context.workspace_id,
            epoch: local.state.context.workspace_epoch,
            root: local.local_root.clone(),
        };
        self.check_connection(connection)?;
        Ok((request, target))
    }
    /// Consumes a queued chat request after the same live gates as Explorer and
    /// returns the Host-resolved scope (workspace, root, level) with the grant
    /// identity. The owner turn is dropped by the caller before any chat work.
    pub(super) fn chat_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<
        (
            lomi_remote_protocol::rpc::RpcRequest,
            super::remote_chat::Grant,
            super::remote_chat::Scope,
        ),
        super::auth::remote_connection::GateError,
    > {
        self.check_connection(connection)?;
        let (request, grant) = connection.chat_after_wait(
            queued,
            self.worker.operation(),
            &self.facts(),
            &mut || self.now(),
        )?;
        let local = self
            .rows
            .local
            .as_ref()
            .ok_or(super::auth::remote_connection::GateError::Denied)?;
        let scope = super::remote_chat::Scope {
            workspace: local.state.context.workspace_id,
            root: local.local_root.clone(),
            level: local.chat_level,
            fence: local.fence,
        };
        self.check_connection(connection)?;
        Ok((request, grant, scope))
    }
    /// Consume a Git read using the same current owner/peer gates as Explorer.
    /// The host-selected root leaves this turn only as an internal target;
    /// background computation cannot retain an owner or authorization guard.
    pub(super) fn git_read_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<FilesTarget, super::auth::remote_connection::GateError> {
        use lomi_remote_protocol::rpc::RpcCall;
        self.check_connection(connection)?;
        let request =
            connection.after_wait(queued, self.worker.operation(), &self.facts(), &mut || {
                self.now()
            })?;
        let context = match &request.call {
            RpcCall::GitRepositories(p) => &p.context,
            RpcCall::GitStatus(p) => &p.context,
            RpcCall::GitDiff(p) => &p.context,
            RpcCall::GitLog(p) => &p.context,
            RpcCall::GitShow(p) => &p.context,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if context != &self.workspace {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        let local = self
            .rows
            .local
            .as_ref()
            .ok_or(super::auth::remote_connection::GateError::Denied)?;
        let target = FilesTarget {
            workspace_id: local.state.context.workspace_id,
            epoch: local.state.context.workspace_epoch,
            root: local.local_root.clone(),
        };
        self.check_connection(connection)?;
        Ok(target)
    }
    /// Non-consuming Git mutation admission check used only while the bounded
    /// private snapshot job runs. The exact queued ticket is consumed later,
    /// under a fresh owner turn, immediately before the durable journal start.
    pub(super) fn git_mutation_peek_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<FilesTarget, super::auth::remote_connection::GateError> {
        use lomi_remote_protocol::rpc::RpcCall;
        self.check_connection(connection)?;
        let request = connection.peek_after_wait(
            queued,
            self.worker.operation(),
            &self.facts(),
            &mut || self.now(),
        )?;
        let context = match &request.call {
            RpcCall::GitStage(p) => &p.mutation.context,
            RpcCall::GitUnstage(p) => &p.mutation.context,
            RpcCall::GitCommit(p) => &p.mutation.context,
            RpcCall::GitFetch(p) | RpcCall::GitPush(p) => &p.mutation.context,
            RpcCall::GitPull(p) => &p.mutation.context,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if context != &self.workspace {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        let local = self
            .rows
            .local
            .as_ref()
            .ok_or(super::auth::remote_connection::GateError::Denied)?;
        let target = FilesTarget {
            workspace_id: local.state.context.workspace_id,
            epoch: local.state.context.workspace_epoch,
            root: local.local_root.clone(),
        };
        self.check_connection(connection)?;
        Ok(target)
    }
    /// Consume the same queued Git mutation ticket after private preparation.
    /// The caller follows this with durable admission/start while the exact
    /// current owner/evidence turn is still held.
    pub(super) fn git_mutation_after_wait(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<
        (
            lomi_remote_protocol::rpc::RpcRequest,
            FilesTarget,
            std::time::Instant,
            std::time::Instant,
        ),
        super::auth::remote_connection::GateError,
    > {
        use lomi_remote_protocol::rpc::RpcCall;
        self.check_connection(connection)?;
        let (request, hard_expiry, heartbeat_expiry) = connection.before_remote_git_mutation(
            queued,
            self.worker.operation(),
            &self.facts(),
            &mut || self.now(),
        )?;
        let context = match &request.call {
            RpcCall::GitStage(p) => &p.mutation.context,
            RpcCall::GitUnstage(p) => &p.mutation.context,
            RpcCall::GitCommit(p) => &p.mutation.context,
            RpcCall::GitFetch(p) | RpcCall::GitPush(p) => &p.mutation.context,
            RpcCall::GitPull(p) => &p.mutation.context,
            _ => return Err(super::auth::remote_connection::GateError::Denied),
        };
        if context != &self.workspace {
            return Err(super::auth::remote_connection::GateError::Denied);
        }
        let local = self
            .rows
            .local
            .as_ref()
            .ok_or(super::auth::remote_connection::GateError::Denied)?;
        let target = FilesTarget {
            workspace_id: local.state.context.workspace_id,
            epoch: local.state.context.workspace_epoch,
            root: local.local_root.clone(),
        };
        self.check_connection(connection)?;
        Ok((request, target, hard_expiry, heartbeat_expiry))
    }
    pub(super) fn check_response(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection.cached_response(request, &self.facts(), &mut || self.now())
    }

    pub(super) fn cached_git_receipt_response(
        &self,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        request: &lomi_remote_protocol::rpc::RpcRequest,
        disclosure: &GitReceiptDisclosure,
    ) -> Result<(), super::auth::remote_connection::GateError> {
        self.check_connection(connection)?;
        connection
            .cached_git_receipt_response(request, disclosure, &self.facts(), &mut || self.now())
    }
}

// Project only the public protocol DTO. ProjectRecord (and local_root) never
// enters the response. Rebind every session, including non-running sessions.
fn project_remote_workspace(
    state: &WorkspaceState,
    context: &lomi_remote_protocol::WorkspaceContext,
) -> Result<WorkspaceState, Error> {
    state
        .validate()
        .map_err(|_| Error::Domain(domain::Error::Stale))?;
    if state.context.workspace_id != context.workspace_id
        || state.context.workspace_epoch != context.workspace_epoch
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    let mut projected = state.clone();
    projected.context = context.clone();
    let mut layouts: Vec<_> = projected
        .tabs
        .0
        .iter_mut()
        .map(|tab| &mut tab.layout)
        .collect();
    while let Some(layout) = layouts.pop() {
        match layout {
            lomi_remote_protocol::rpc::TerminalLayout::Split { first, second, .. } => {
                layouts.push(first);
                layouts.push(second);
            }
            lomi_remote_protocol::rpc::TerminalLayout::Pane { pane } => {
                if let Some(session) = &mut pane.session {
                    session.workspace = context.clone();
                }
            }
        }
    }
    projected
        .validate()
        .map_err(|_| Error::Domain(domain::Error::Stale))?;
    Ok(projected)
}

// Closed Rename/Move mutation and receipt boundary. No generic outbox/peer exception.
#[derive(Clone, Copy, Debug)]
pub(super) enum RemoteRenameError {
    Owner(Error),
    Gate(super::auth::remote_connection::GateError),
    Closed,
}
impl From<Error> for RemoteRenameError {
    fn from(value: Error) -> Self {
        Self::Owner(value)
    }
}
impl From<super::auth::remote_connection::GateError> for RemoteRenameError {
    fn from(value: super::auth::remote_connection::GateError) -> Self {
        Self::Gate(value)
    }
}
pub(super) enum RemoteRenameBegin<'d, 'o, 'e, 'w, 'p, 's> {
    Duplicate(OperationReceipt),
    /// Refused before any announcement, journal write or effect.
    Rejected(lomi_remote_protocol::RemoteError),
    Write(Box<RemoteTerminalRenameWrite<'d, 'o, 'e, 'w, 'p, 's>>),
}
pub(super) struct RemoteTerminalRenameWrite<'d, 'o, 'e, 'w, 'p, 's> {
    owner: &'d SharedOwner,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
    pending: Option<domain::RemoteRenameWrite<'d, 'o>>,
    before: PeerJournalRows,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    request: lomi_remote_protocol::rpc::RpcRequest,
    binding: OperationBinding,
    connection: uuid::Uuid,
    closed: bool,
    /// Set only when the Store refused with a known no-effect error.
    rejection: Option<lomi_remote_protocol::RemoteError>,
}
pub(super) struct RemoteRenameReceipt<'d, 'o, 'e, 'w, 'p, 's> {
    owner: &'d SharedOwner,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
    watcher: domain::RemoteRenameReceiptWatcher<'d, 'o>,
    post: PeerJournalRows,
    local: lomi_host_auth::peer_policy::LocalWorkspace,
    running: Vec<TerminalContext>,
    request: lomi_remote_protocol::rpc::RpcRequest,
    receipt: OperationReceipt,
    connection: uuid::Uuid,
    /// File operations only: a durable known-no-effect receipt is answered with
    /// this error through the same sealed delivery (the journal write that
    /// recorded it invalidated the ordinary response proof).
    refusal: Option<lomi_remote_protocol::RemoteError>,
}
pub(super) struct RemoteRenameReceiptTurn<'d, 'o, 'r, 'e, 'w, 'p, 's> {
    guard: domain::OwnerGuard<'d, 'o>,
    snapshot: domain::Snapshot<'d, 'o>,
    receipt: &'r RemoteRenameReceipt<'d, 'o, 'e, 'w, 'p, 's>,
    floor: u64,
}
pub(super) struct RemoteRenameIoWatch<'d, 'o, 'e, 'w, 'p, 's> {
    atoms: RemoteRenameIoAtoms<'d, 'o>,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
}
pub(super) struct RemoteRenameIoAtoms<'d, 'o> {
    watcher: domain::RemoteRenameReceiptWatcher<'d, 'o>,
    gate: &'o std::sync::atomic::AtomicBool,
    paused: &'o std::sync::atomic::AtomicBool,
    stopping: &'o std::sync::atomic::AtomicBool,
    public_pending: &'o std::sync::atomic::AtomicBool,
}
fn rename_rights_match(
    a: &lomi_remote_protocol::StoredOperationRights,
    b: &lomi_remote_protocol::StoredOperationRights,
) -> bool {
    a.operation_id() == b.operation_id()
        && a.actor() == b.actor()
        && a.workspace() == b.workspace()
        && a.original_method() == b.original_method()
        && a.actual_rights() == b.actual_rights()
        && a.repository_execution() == b.repository_execution()
}
fn rename_public_current(store: &HostStore, rows: &PeerJournalRows) -> Result<(), Error> {
    let public = store.public_current().map_err(Error::UncertainStore)?;
    let state = store
        .public_configuration_state()
        .map_err(Error::UncertainStore)?;
    if !store
        .public_configuration_ready()
        .map_err(Error::UncertainStore)?
        || public
            .configuration()
            .map_err(Error::UncertainStore)?
            .authentication
            .as_ref()
            != rows.configuration.as_ref()
        || !state
            .as_ref()
            .is_some_and(|s| s.prepared.is_none() && s.current.as_ref() == Some(&public))
        || store
            .login_intent()
            .map_err(Error::UncertainStore)?
            .is_some()
    {
        return Err(Error::Domain(domain::Error::Stale));
    }
    Ok(())
}
impl SharedOwner {
    /// Caller holds workspace actor. Reads/duplicate disclosure happen before
    /// actual Shared registration; no reader is retained beneath the writer.
    pub(super) fn begin_remote_terminal_rename<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<RemoteRenameBegin<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        if !matches!(
            original.call,
            lomi_remote_protocol::rpc::RpcCall::TerminalRename(_)
        ) {
            return Err(RemoteRenameError::Closed);
        }
        self.begin_remote_terminal_edit(worker, peer, connection, original, queued)
    }
    /// Caller holds workspace actor. Reads/duplicate disclosure happen before
    /// actual Shared registration; no reader is retained beneath the writer.
    pub(super) fn begin_remote_terminal_move<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<RemoteRenameBegin<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        if !matches!(
            original.call,
            lomi_remote_protocol::rpc::RpcCall::TerminalMove(_)
        ) {
            return Err(RemoteRenameError::Closed);
        }
        self.begin_remote_terminal_edit(worker, peer, connection, original, queued)
    }
    /// Caller holds workspace actor. Reads/duplicate disclosure happen before
    /// actual Shared registration; no reader is retained beneath the writer.
    fn begin_remote_terminal_edit<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<RemoteRenameBegin<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        use super::remote_terminal_rename::RemoteTerminalEdit;
        let edit = RemoteTerminalEdit::from_call(&original.call)?;
        let mutation = edit.mutation();
        let turn = self.try_remote_workspace_turn(worker, peer, &mutation.context)?;
        turn.check()?;
        let (request, expiry) = connection.before_remote_rename(
            queued,
            worker.operation(),
            &turn.facts(),
            &mut || turn.now(),
        )?;
        if &request != original {
            return Err(RemoteRenameError::Closed);
        }
        let rights = match edit.method().rights() {
            lomi_remote_protocol::MethodRights::Static(value) => value
                .to_vec()
                .try_into()
                .map_err(|_| RemoteRenameError::Closed)?,
            _ => return Err(RemoteRenameError::Closed),
        };
        let binding = OperationBinding {
            rights: lomi_remote_protocol::StoredOperationRights::new(
                mutation.operation_id,
                connection.consumer_actor(),
                mutation.context.workspace_id,
                edit.method(),
                rights,
                false,
            )
            .map_err(|_| RemoteRenameError::Closed)?,
            parameter_hash: lomi_host_store::parameter_hash(&request.call)
                .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?,
        };
        let store = self.try_store()?;
        turn.guard
            .validate_current(&turn.snapshot)
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let exact = store
            .lookup(&binding, &peer.grant().capabilities)
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        let existing = store
            .lookup_operation(
                binding.rights.actor(),
                binding.rights.workspace(),
                binding.rights.operation_id(),
                &peer.grant().capabilities,
            )
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        // Preserve generic lookup privacy: absence alone never proves no conflict.
        if let Some(receipt) = exact {
            turn.check()?;
            return Ok(RemoteRenameBegin::Duplicate(receipt));
        }
        if existing.is_some() {
            return Err(RemoteRenameError::Owner(Error::Store(
                StoreError::IdempotencyConflict,
            )));
        }
        // Duplicate lookup precedes all layout membership/CAS checks. Move's
        // complete membership and pure layout validation run at Store commit.
        if let RemoteTerminalEdit::Rename(params) = &edit
            && !turn
                .state
                .tabs
                .0
                .iter()
                .any(|tab| tab.tab_id == params.tab_id)
        {
            // Nothing is announced, journaled or executed; authority must still
            // be current before this error oracle is answered.
            drop(store);
            turn.check()?;
            return Ok(RemoteRenameBegin::Rejected(super::rpc::stored_rejection(
                StoreError::NotFound,
            )?));
        }
        drop(store);
        turn.check()?;
        let pending = turn
            .guard
            .begin_remote_rename(turn.snapshot, peer.continuation(), expiry.deadline())
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        Ok(RemoteRenameBegin::Write(Box::new(
            RemoteTerminalRenameWrite {
                owner: self,
                worker,
                pending: Some(pending),
                before: turn.rows,
                local: turn.local,
                running: turn.running,
                request,
                binding,
                connection: connection.connection_identity(),
                closed: false,
                rejection: None,
            },
        )))
    }
}
impl<'d, 'o, 'e, 'w, 'p, 's> RemoteTerminalRenameWrite<'d, 'o, 'e, 'w, 'p, 's> {
    pub(super) fn try_commit(
        &mut self,
    ) -> Result<RemoteRenameReceipt<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        if self.closed {
            return Err(RemoteRenameError::Closed);
        }
        let result = self.try_phase();
        let busy = matches!(
            result,
            Err(RemoteRenameError::Owner(Error::Domain(domain::Error::Busy)))
                | Err(RemoteRenameError::Owner(Error::Store(StoreError::Busy)))
        );
        if busy
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.phase() == domain::RemoteRenamePhase::StoreNotCalled)
        {
            return Err(match result {
                Err(error) => error,
                Ok(_) => unreachable!(),
            });
        }
        let result = if busy {
            Err(RemoteRenameError::Owner(Error::UncertainStore(
                StoreError::Busy,
            )))
        } else {
            result
        };
        if matches!(
            result,
            Err(RemoteRenameError::Owner(Error::UncertainStore(_)))
        ) {
            self.owner.domain.cloud_uncertain();
        }
        self.closed = true;
        match result {
            Ok((admission, post)) => {
                let pending = self.pending.take().ok_or(RemoteRenameError::Closed)?;
                let stamp = pending
                    .finish()
                    .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
                Ok(RemoteRenameReceipt {
                    owner: self.owner,
                    worker: self.worker,
                    watcher: stamp.into_io_watcher(),
                    post,
                    local: self.local.clone(),
                    running: self.running.clone(),
                    request: self.request.clone(),
                    receipt: admission.receipt,
                    connection: self.connection,
                    refusal: None,
                })
            }
            Err(error) => {
                if let Some(pending) = self.pending.take()
                    && matches!(
                        pending.phase(),
                        domain::RemoteRenamePhase::StoreNotCalled
                            | domain::RemoteRenamePhase::KnownNoEffect
                    )
                {
                    // A stale CAS, missing target or invalid layout is a known
                    // no-effect Store refusal: nothing was journaled or run.
                    if pending.phase() == domain::RemoteRenamePhase::KnownNoEffect
                        && let RemoteRenameError::Owner(Error::Store(refused)) = &error
                    {
                        self.rejection = self.refusal_for(refused);
                    }
                    let _ = pending.abandon();
                }
                // Committed/Uncertain Drop fences and preserves durable receipt.
                Err(error)
            }
        }
    }
    /// Ordinary-response form of a known no-effect Store refusal, or None when
    /// the failure must keep the closed withhold-and-dispose behavior.
    fn refusal_for(&self, error: &StoreError) -> Option<lomi_remote_protocol::RemoteError> {
        let stale = match (error, &self.request.call) {
            (
                StoreError::RevisionConflict,
                lomi_remote_protocol::rpc::RpcCall::TerminalRename(p),
            ) => Some(p.mutation.expected_revision),
            (StoreError::RevisionConflict, lomi_remote_protocol::rpc::RpcCall::TerminalMove(p)) => {
                Some(p.mutation.expected_revision)
            }
            _ => None,
        };
        let refusal = match stale {
            Some(expected) => super::rpc::revision_conflict(
                expected,
                self.before.local.as_ref()?.state.domain_revision,
            ),
            None => super::rpc::stored(*error),
        };
        super::rpc::pre_effect_rejection(refusal)
    }
    /// Known no-effect refusal recorded by the failed `try_commit`, if any.
    pub(super) fn take_rejection(&mut self) -> Option<lomi_remote_protocol::RemoteError> {
        self.rejection.take()
    }
    fn try_phase(&mut self) -> Result<(Admission, PeerJournalRows), RemoteRenameError> {
        let pending = self.pending.as_mut().ok_or(RemoteRenameError::Closed)?;
        let mut guard = pending
            .try_enter()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let mut store = self.owner.try_store()?;
        guard
            .check_current()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let current = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?;
        if !self.before.current(&current) || !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &current)?;
        guard
            .check_current()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        if !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        use super::remote_terminal_rename::RemoteTerminalEdit;
        let edit = RemoteTerminalEdit::from_call(&self.request.call)?;
        let move_events = if matches!(&edit, RemoteTerminalEdit::Move(_)) {
            Some(
                store
                    .events_after(0)
                    .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?,
            )
        } else {
            None
        };
        let admission = match &edit {
            RemoteTerminalEdit::Rename(_) => {
                guard.commit(&mut store, &self.binding, &self.request.call)
            }
            RemoteTerminalEdit::Move(_) => {
                guard.commit_move(&mut store, &self.binding, &self.request.call)
            }
            // Effect operations never take the single-transaction commit.
            RemoteTerminalEdit::Create(_)
            | RemoteTerminalEdit::Split(_)
            | RemoteTerminalEdit::Close(_)
            | RemoteTerminalEdit::Restart(_) => return Err(RemoteRenameError::Closed),
        }
        .map_err(|error| match error {
            StepError::Domain(error) => RemoteRenameError::Owner(Error::Domain(error)),
            StepError::Source(error) => RemoteRenameError::Owner(Error::Store(error)),
        })?;
        let post = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| {
            self.owner.domain.cloud_uncertain();
            RemoteRenameError::Owner(Error::UncertainStore(e))
        })?;
        let mut expected = self.before.clone();
        let local = expected.local.as_mut().ok_or(RemoteRenameError::Closed)?;
        local.state = edit.expected_state(&local.state)?;
        if !admission.newly_admitted
            || admission.receipt.state() != OperationState::Succeeded
            || admission.receipt.effect() != Effect::Committed
            || !rename_rights_match(&admission.receipt.stored_rights(), &self.binding.rights)
            || post.outbox.len() != 1
            || !self.before.outbox.is_empty()
            || !post.outbox.iter().all(|p| {
                p.workspace_id == self.binding.rights.workspace()
                    && p.fence == local.fence
                    && p.enabled == local.consent
                    && p.domain_revision == local.state.domain_revision
                    && !p.token.is_empty()
            })
        {
            self.owner.domain.cloud_uncertain();
            return Err(RemoteRenameError::Closed);
        }
        if let Some(before_events) = move_events {
            let expected_receipt = OperationReceipt::new(
                &self.binding.rights,
                self.binding.parameter_hash.clone(),
                OperationState::Succeeded,
                false,
                Effect::Committed,
                Some(lomi_remote_protocol::OperationResult::Domain {
                    domain_revision: local.state.domain_revision,
                }),
            )
            .map_err(|_| RemoteRenameError::Closed)?;
            let after_events = store.events_after(0).map_err(|e| {
                self.owner.domain.cloud_uncertain();
                RemoteRenameError::Owner(Error::UncertainStore(e))
            })?;
            let exact_receipt = store
                .lookup(&self.binding, self.binding.rights.actual_rights())
                .map_err(|e| {
                    self.owner.domain.cloud_uncertain();
                    RemoteRenameError::Owner(Error::UncertainStore(e))
                })?;
            let prefix_exact =
                before_events
                    .events
                    .iter()
                    .zip(&after_events.events)
                    .all(|(a, b)| {
                        a.sequence == b.sequence
                            && a.workspace_id == b.workspace_id
                            && a.operation_id == b.operation_id
                            && a.domain_revision == b.domain_revision
                    });
            let new_event = after_events.events.last();
            if admission.receipt != expected_receipt
                || exact_receipt.as_ref() != Some(&expected_receipt)
                || before_events.low_watermark != after_events.low_watermark
                || after_events.events.len() != before_events.events.len() + 1
                || !prefix_exact
                || !new_event.is_some_and(|event| {
                    event.sequence
                        > before_events
                            .events
                            .last()
                            .map_or(before_events.low_watermark, |e| e.sequence)
                        && event.workspace_id == self.binding.rights.workspace()
                        && event.operation_id == Some(self.binding.rights.operation_id())
                        && event.domain_revision == local.state.domain_revision
                })
            {
                self.owner.domain.cloud_uncertain();
                return Err(RemoteRenameError::Closed);
            }
        }
        expected.outbox = post.outbox.clone();
        if !expected.current(&post) || !self.worker.current() {
            self.owner.domain.cloud_uncertain();
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &post)?;
        Ok((admission, post))
    }
}
impl<'d, 'o, 'e, 'w, 'p, 's> RemoteRenameReceipt<'d, 'o, 'e, 'w, 'p, 's> {
    pub(super) fn response(&self) -> lomi_remote_protocol::rpc::RpcResponse {
        if let Some(error) = &self.refusal {
            return lomi_remote_protocol::rpc::RpcResponse::Error {
                v: self.request.v,
                request_id: self.request.request_id.clone(),
                operation_id: Some(self.receipt.operation_id()),
                error: error.clone(),
            };
        }
        lomi_remote_protocol::rpc::RpcResponse::Result {
            v: self.request.v,
            request_id: self.request.request_id.clone(),
            result: match &self.request.call {
                lomi_remote_protocol::rpc::RpcCall::TerminalRename(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalRename(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::TerminalMove(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalMove(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::TerminalCreate(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalCreate(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::TerminalSplit(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalSplit(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::TerminalClose(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalClose(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::TerminalRestart(_) => {
                    lomi_remote_protocol::rpc::RpcResult::TerminalRestart(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::FilesCreate(_) => {
                    lomi_remote_protocol::rpc::RpcResult::FilesCreate(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::FilesMkdir(_) => {
                    lomi_remote_protocol::rpc::RpcResult::FilesMkdir(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::FilesRename(_) => {
                    lomi_remote_protocol::rpc::RpcResult::FilesRename(self.receipt.clone())
                }
                lomi_remote_protocol::rpc::RpcCall::FilesRemove(_) => {
                    lomi_remote_protocol::rpc::RpcResult::FilesRemove(self.receipt.clone())
                }
                _ => unreachable!("receipt constructed only by the closed edit boundary"),
            },
        }
    }
    pub(super) fn capture<'r>(
        &'r self,
    ) -> Result<RemoteRenameReceiptTurn<'d, 'o, 'r, 'e, 'w, 'p, 's>, RemoteRenameError> {
        let (method, operation_id) = match &self.request.call {
            lomi_remote_protocol::rpc::RpcCall::FilesCreate(p)
            | lomi_remote_protocol::rpc::RpcCall::FilesMkdir(p) => {
                (self.request.call.method(), p.mutation.operation_id)
            }
            lomi_remote_protocol::rpc::RpcCall::FilesRename(p) => {
                (self.request.call.method(), p.mutation.operation_id)
            }
            lomi_remote_protocol::rpc::RpcCall::FilesRemove(p) => {
                (self.request.call.method(), p.mutation.operation_id)
            }
            call => {
                let edit = super::remote_terminal_rename::RemoteTerminalEdit::from_call(call)?;
                (edit.method(), edit.mutation().operation_id)
            }
        };
        if self.receipt.stored_rights().original_method() != method
            || self.receipt.stored_rights().operation_id() != operation_id
        {
            return Err(RemoteRenameError::Closed);
        }
        let guard = self
            .owner
            .domain
            .try_read(self.worker.operation())
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let store = self.owner.try_store()?;
        let floor = self
            .watcher
            .validate(&guard, &store)
            .map_err(peer_store_step)?;
        let current =
            PeerJournalRows::read(&store, self.worker.eligibility(), self.local.workspace_id)
                .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?;
        if !self.post.current(&current) || !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &current)?;
        let snapshot = guard
            .capture_remote(|| StoreView::read(&store))
            .map_err(|e| RemoteRenameError::Owner(Error::from(e)))?;
        guard
            .validate_current(&snapshot)
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        drop(store);
        Ok(RemoteRenameReceiptTurn {
            guard,
            snapshot,
            receipt: self,
            floor,
        })
    }
    pub(super) fn into_io_watch(self) -> RemoteRenameIoWatch<'d, 'o, 'e, 'w, 'p, 's> {
        RemoteRenameIoWatch {
            atoms: RemoteRenameIoAtoms {
                watcher: self.watcher,
                gate: self.worker.gate_denied(),
                paused: self.worker.paused(),
                stopping: self.worker.stopping(),
                public_pending: self.worker.public_setup_pending(),
            },
            worker: self.worker,
        }
    }
}
impl RemoteRenameIoWatch<'_, '_, '_, '_, '_, '_> {
    /// Actual socket boundary. No Domain/Store/provider IO is permitted here.
    pub(super) fn check(&self) -> Result<(), super::auth::remote_connection::GateError> {
        if self.atoms.check().is_err() || !self.worker.current() || self.atoms.check().is_err() {
            return Err(super::auth::remote_connection::GateError::Disposed);
        }
        Ok(())
    }
    pub(super) fn atoms(&self) -> &RemoteRenameIoAtoms<'_, '_> {
        &self.atoms
    }
}
impl RemoteRenameIoAtoms<'_, '_> {
    pub(super) fn deadline(&self) -> std::time::Instant {
        self.watcher.deadline()
    }
    pub(super) fn check(&self) -> Result<(), lomi_host_http::BudgetStop> {
        use std::sync::atomic::Ordering::Acquire;
        let map = |error| {
            if matches!(error, domain::Error::Deadline) {
                lomi_host_http::BudgetStop::Deadline
            } else {
                lomi_host_http::BudgetStop::Cancelled
            }
        };
        self.watcher.check().map_err(map)?;
        if self.gate.load(Acquire)
            || self.paused.load(Acquire)
            || self.stopping.load(Acquire)
            || self.public_pending.load(Acquire)
        {
            return Err(lomi_host_http::BudgetStop::Cancelled);
        }
        self.watcher.check().map_err(map)
    }
}
impl RemoteRenameReceiptTurn<'_, '_, '_, '_, '_, '_, '_> {
    pub(super) fn current_for(&self, connection: uuid::Uuid) -> bool {
        self.receipt.connection == connection
            && self.guard.validate_current(&self.snapshot).is_ok()
            && self.receipt.watcher.check().is_ok()
            && self.receipt.worker.current()
            && self
                .receipt
                .worker
                .now()
                .is_some_and(|n| n.wall.as_secs() >= self.floor)
    }
    pub(super) fn matches(&self, receipt: &RemoteRenameReceipt<'_, '_, '_, '_, '_, '_>) -> bool {
        std::ptr::eq(
            self.receipt as *const _ as *const (),
            receipt as *const _ as *const (),
        )
    }
    pub(super) fn sample(&self) -> super::auth::remote_connection::TrustedNow {
        self.receipt
            .worker
            .now()
            .filter(|_| self.current_for(self.receipt.connection))
            .unwrap_or(super::auth::remote_connection::TrustedNow {
                wall: std::time::Duration::ZERO,
                monotonic: std::time::Instant::now(),
            })
    }
    pub(super) fn facts(&self) -> super::auth::remote_connection::OwnerFacts<'_> {
        let r = self.receipt;
        let e = r.worker.eligibility();
        let d = r.worker.provider().captured_deadlines();
        super::auth::remote_connection::OwnerFacts {
            protected_host: &e.identity,
            origin: r.worker.origin(),
            scope: &e.binding.scope,
            runtime: &e.binding.server_runtime,
            heartbeat: &e.heartbeat,
            acknowledged: &e.publication,
            local: &r.local,
            running: &r.running,
            auth_ready: true,
            access_expires_at: d.access_expires_at,
            refresh_at: d.refresh_at,
            authorization_locked: r.post.authorization.locked,
            pending_login: false,
            pending_logout: false,
            pending_revoke: r.post.authorization.pending_cloud_revoke,
            pending_publication: r.post.host_pending.is_some() || !r.post.outbox.is_empty(),
            peer_revoked: false,
            gate_denied: r.worker.gate_denied(),
            paused: r.worker.paused(),
            stopping: r.worker.stopping(),
            cancelled: r.worker.operation().cancellation_latch(),
        }
    }
}

impl Drop for RemoteTerminalRenameWrite<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take()
            && matches!(
                pending.phase(),
                domain::RemoteRenamePhase::StoreNotCalled
                    | domain::RemoteRenamePhase::KnownNoEffect
            )
        {
            let _ = pending.abandon();
        }
        // Actual Committed/Uncertain unfinished ownership retains existing
        // conservative fail-closed Drop behavior; never invent completion.
    }
}

// Closed OS-effect lifecycle boundary (terminal.create/split/close/restart).
// One retained Shared announcement spans start -> physical effect -> completion.
// Between the two Store turns Domain/Store are released and the effect is gated
// only by the lock-free `effect_current` predicate. No local dispatch, no generic
// outbox/peer exception, and no automatic replay of an uncertain effect.

/// Everything the effect needs, computed from verified rows BEFORE the writer is
/// registered. Request fields never reach a shell path, argv, cwd or env.
pub(super) struct RemoteLifecyclePlan {
    pub(super) before: WorkspaceState,
    pub(super) plan: super::rpc::Plan,
    pub(super) profile: Option<lomi_terminal::SpawnProfile>,
}
/// Final durable outcome to persist for the retained permit.
#[derive(Clone)]
pub(super) struct RemoteEffectOutcome {
    pub(super) state: OperationState,
    pub(super) effect: lomi_remote_protocol::Effect,
    pub(super) result: Option<OperationResult>,
    pub(super) projection: Option<WorkspaceState>,
}
pub(super) enum RemoteEffectBegin<'d, 'o, 'e, 'w, 'p, 's> {
    Duplicate(OperationReceipt),
    /// Planning failed before anything was journaled or executed. Every turn is
    /// already dropped; the caller answers with an ordinary error response.
    Rejected(lomi_remote_protocol::RemoteError),
    Write(Box<RemoteTerminalEffectWrite<'d, 'o, 'e, 'w, 'p, 's>>),
}
pub(super) enum RemoteEffectCompletion<'d, 'o, 'e, 'w, 'p, 's> {
    /// Succeeded/Committed: eligible for the sealed own-publication delivery.
    Delivered(Box<RemoteRenameReceipt<'d, 'o, 'e, 'w, 'p, 's>>),
    /// Durable final receipt that is not a committed success. Nothing is sent
    /// on this connection; a reconnect retrieves it by exact duplicate lookup.
    Settled,
}
/// Host-resolved file mutation: the exact request plus the pinned root inputs.
#[derive(Clone)]
pub(super) struct RemoteFilePlan {
    pub(super) call: lomi_remote_protocol::rpc::RpcCall,
    pub(super) workspace_id: lomi_remote_protocol::WorkspaceId,
    pub(super) epoch: lomi_remote_protocol::WorkspaceEpoch,
    pub(super) root: std::path::PathBuf,
}
pub(super) struct RemoteTerminalEffectWrite<'d, 'o, 'e, 'w, 'p, 's> {
    owner: &'d SharedOwner,
    worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
    peer: &'e super::auth::peer::VerifiedCurrentPeer,
    pending: Option<domain::RemoteRenameWrite<'d, 'o>>,
    before: PeerJournalRows,
    request: lomi_remote_protocol::rpc::RpcRequest,
    binding: OperationBinding,
    connection: uuid::Uuid,
    workspace: lomi_remote_protocol::WorkspaceContext,
    /// `None` for file operations (their preconditions are file revisions).
    expected_revision: Option<lomi_remote_protocol::DecimalU64>,
    plan: RemoteLifecyclePlan,
    file: Option<RemoteFilePlan>,
    namespace: Option<lomi_host_store::RemoteDesktopNamespacePlan>,
    namespace_projects: Vec<ProjectRecord>,
    refusal: Option<lomi_remote_protocol::RemoteError>,
    permit: Option<ExternalPermit>,
    started: bool,
    closed: bool,
}

impl SharedOwner {
    /// Caller holds the workspace actor. Reads and duplicate disclosure happen
    /// before actual Shared registration; no reader is retained beneath the writer.
    pub(super) fn begin_remote_terminal_lifecycle<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<RemoteEffectBegin<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        use super::remote_terminal_rename::RemoteTerminalEdit;
        let edit = RemoteTerminalEdit::from_call(&original.call)?;
        if !edit.is_effect() {
            return Err(RemoteRenameError::Closed);
        }
        let mutation = edit.mutation();
        let turn = self.try_remote_workspace_turn(worker, peer, &mutation.context)?;
        turn.check()?;
        let (request, expiry) = connection.before_remote_rename(
            queued,
            worker.operation(),
            &turn.facts(),
            &mut || turn.now(),
        )?;
        if &request != original {
            return Err(RemoteRenameError::Closed);
        }
        let rights = match edit.method().rights() {
            lomi_remote_protocol::MethodRights::Static(value) => value
                .to_vec()
                .try_into()
                .map_err(|_| RemoteRenameError::Closed)?,
            _ => return Err(RemoteRenameError::Closed),
        };
        let binding = OperationBinding {
            rights: lomi_remote_protocol::StoredOperationRights::new(
                mutation.operation_id,
                connection.consumer_actor(),
                mutation.context.workspace_id,
                edit.method(),
                rights,
                false,
            )
            .map_err(|_| RemoteRenameError::Closed)?,
            parameter_hash: lomi_host_store::parameter_hash(&request.call)
                .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?,
        };
        let store = self.try_store()?;
        turn.guard
            .validate_current(&turn.snapshot)
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let exact = store
            .lookup(&binding, &peer.grant().capabilities)
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        let existing = store
            .lookup_operation(
                binding.rights.actor(),
                binding.rights.workspace(),
                binding.rights.operation_id(),
                &peer.grant().capabilities,
            )
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        // Preserve generic lookup privacy: absence alone never proves no conflict.
        if let Some(receipt) = exact {
            turn.check()?;
            return Ok(RemoteEffectBegin::Duplicate(receipt));
        }
        if existing.is_some() {
            return Err(RemoteRenameError::Owner(Error::Store(
                StoreError::IdempotencyConflict,
            )));
        }
        // Plan against the verified LOCAL record only after duplicate lookup. A
        // plan error is a closed withhold: nothing was journaled or executed.
        let project = turn.rows.local.as_ref().ok_or(RemoteRenameError::Closed)?;
        let before = project.state.clone();
        let plan = match super::rpc::plan_remote(&request.call, project, &turn.workspace) {
            Ok(plan) => plan,
            Err(error) => {
                let Some(rejection) = super::rpc::pre_effect_rejection(error) else {
                    return Err(RemoteRenameError::Closed);
                };
                // Authority must still be current before an error oracle is
                // answered; nothing is announced, journaled or executed.
                drop(store);
                turn.check()?;
                return Ok(RemoteEffectBegin::Rejected(rejection));
            }
        };
        enum SpawnProfileSource {
            Default(lomi_host_store::DefaultShellProfile),
            Registered(
                lomi_remote_protocol::ipc::LocalShellProfileRegister,
                Option<std::path::PathBuf>,
            ),
        }
        let profile_source = if let Some((_, profile_id)) = &plan.spawn {
            if profile_id.as_str() == "default" {
                Some(SpawnProfileSource::Default(
                    store
                        .default_shell()
                        .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?
                        .ok_or(RemoteRenameError::Closed)?,
                ))
            } else {
                let (configured, cwd_override) = store
                    .shell_profile_with_cwd_override(project.state.context.workspace_id, profile_id)
                    .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?
                    .ok_or(RemoteRenameError::Closed)?;
                Some(SpawnProfileSource::Registered(configured, cwd_override))
            }
        } else {
            None
        };
        drop(store);
        let profile = profile_source
            .map(|source| match source {
                SpawnProfileSource::Default(shell) => super::rpc::spawn_profile(&shell, project),
                SpawnProfileSource::Registered(configured, Some(cwd_override)) => {
                    super::rpc::configured_spawn_profile_with_cwd_override(
                        &configured,
                        project,
                        &cwd_override,
                    )
                }
                SpawnProfileSource::Registered(configured, None) => {
                    super::rpc::configured_spawn_profile(&configured, project)
                }
            })
            .transpose()
            .map_err(|_| RemoteRenameError::Closed)?;
        turn.check()?;
        let pending = turn
            .guard
            .begin_remote_rename(turn.snapshot, peer.continuation(), expiry.deadline())
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        Ok(RemoteEffectBegin::Write(Box::new(
            RemoteTerminalEffectWrite {
                owner: self,
                worker,
                peer,
                pending: Some(pending),
                before: turn.rows,
                request,
                binding,
                connection: connection.connection_identity(),
                workspace: turn.workspace,
                expected_revision: Some(mutation.expected_revision),
                file: None,
                namespace: None,
                namespace_projects: Vec::new(),
                refusal: None,
                plan: RemoteLifecyclePlan {
                    before,
                    plan,
                    profile,
                },
                permit: None,
                started: false,
                closed: false,
            },
        )))
    }
}

impl SharedOwner {
    /// File create/mkdir/rename/remove. Same closed boundary as terminal
    /// lifecycle: duplicate lookup first, one retained Shared announcement,
    /// atomic admit+start. Preconditions are file revisions checked by the
    /// engine at the effect, never the workspace domain revision.
    pub(super) fn begin_remote_file_mutation<'d, 'o, 'e, 'w, 'p, 's>(
        &'d self,
        worker: &'e super::auth::RemoteWorkerEvidence<'w, 'p, 's, 'o>,
        peer: &'e super::auth::peer::VerifiedCurrentPeer,
        connection: &mut super::auth::remote_connection::RemoteConnectionState,
        original: &lomi_remote_protocol::rpc::RpcRequest,
        queued: &super::auth::remote_connection::QueuedRequest,
    ) -> Result<RemoteEffectBegin<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        use lomi_remote_protocol::rpc::RpcCall;
        let (operation_id, context) = match &original.call {
            RpcCall::FilesCreate(p) | RpcCall::FilesMkdir(p) => {
                (p.mutation.operation_id, &p.mutation.context)
            }
            RpcCall::FilesRename(p) => (p.mutation.operation_id, &p.mutation.context),
            RpcCall::FilesRemove(p) => (p.mutation.operation_id, &p.mutation.context),
            _ => return Err(RemoteRenameError::Closed),
        };
        let method = original.call.method();
        let turn = self.try_remote_workspace_turn(worker, peer, context)?;
        turn.check()?;
        let (request, expiry) = connection.before_remote_rename(
            queued,
            worker.operation(),
            &turn.facts(),
            &mut || turn.now(),
        )?;
        if &request != original {
            return Err(RemoteRenameError::Closed);
        }
        let rights = match method.rights() {
            lomi_remote_protocol::MethodRights::Static(value) => value
                .to_vec()
                .try_into()
                .map_err(|_| RemoteRenameError::Closed)?,
            _ => return Err(RemoteRenameError::Closed),
        };
        let binding = OperationBinding {
            rights: lomi_remote_protocol::StoredOperationRights::new(
                operation_id,
                connection.consumer_actor(),
                context.workspace_id,
                method,
                rights,
                false,
            )
            .map_err(|_| RemoteRenameError::Closed)?,
            parameter_hash: lomi_host_store::parameter_hash(&request.call)
                .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?,
        };
        let store = self.try_store()?;
        turn.guard
            .validate_current(&turn.snapshot)
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let exact = store
            .lookup(&binding, &peer.grant().capabilities)
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        let existing = store
            .lookup_operation(
                binding.rights.actor(),
                binding.rights.workspace(),
                binding.rights.operation_id(),
                &peer.grant().capabilities,
            )
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        if let Some(receipt) = exact {
            turn.check()?;
            return Ok(RemoteEffectBegin::Duplicate(receipt));
        }
        if existing.is_some() {
            return Err(RemoteRenameError::Owner(Error::Store(
                StoreError::IdempotencyConflict,
            )));
        }
        let project = turn.rows.local.as_ref().ok_or(RemoteRenameError::Closed)?;
        let before = project.state.clone();
        let file = RemoteFilePlan {
            call: request.call.clone(),
            workspace_id: project.state.context.workspace_id,
            epoch: project.state.context.workspace_epoch,
            root: project.local_root.clone(),
        };
        drop(store);
        turn.check()?;
        let pending = turn
            .guard
            .begin_remote_rename(turn.snapshot, peer.continuation(), expiry.deadline())
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        Ok(RemoteEffectBegin::Write(Box::new(
            RemoteTerminalEffectWrite {
                owner: self,
                worker,
                peer,
                pending: Some(pending),
                before: turn.rows,
                request,
                binding,
                connection: connection.connection_identity(),
                workspace: turn.workspace,
                expected_revision: None,
                file: Some(file),
                namespace: None,
                namespace_projects: Vec::new(),
                refusal: None,
                plan: RemoteLifecyclePlan {
                    plan: super::rpc::Plan {
                        state: before.clone(),
                        stop: None,
                        spawn: None,
                        result: lomi_remote_protocol::OperationResult::Domain {
                            domain_revision: before.domain_revision,
                        },
                    },
                    before,
                    profile: None,
                },
                permit: None,
                started: false,
                closed: false,
            },
        )))
    }
}

impl<'d, 'o, 'e, 'w, 'p, 's> RemoteTerminalEffectWrite<'d, 'o, 'e, 'w, 'p, 's> {
    pub(super) fn plan(&self) -> &RemoteLifecyclePlan {
        &self.plan
    }
    pub(super) fn file_plan(&self) -> Option<&RemoteFilePlan> {
        self.file.as_ref()
    }
    pub(super) fn file_namespace_plan(
        &mut self,
        effect: lomi_host_store::DesktopNamespaceEffect,
    ) -> Result<
        (
            lomi_host_store::RemoteDesktopNamespacePlan,
            Vec<(WorkspaceId, std::path::PathBuf)>,
        ),
        RemoteRenameError,
    > {
        let pending = self.pending.as_mut().ok_or(RemoteRenameError::Closed)?;
        let guard = pending
            .try_enter()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let store = self.owner.try_store()?;
        let plan = guard
            .effect_namespace_plan(
                &store,
                self.permit.as_ref().ok_or(RemoteRenameError::Closed)?,
                effect,
            )
            .map_err(|e| RemoteRenameError::Owner(e.into()))?;
        let projects = store
            .list_projects()
            .map_err(|e| RemoteRenameError::Owner(Error::Store(e)))?;
        let roots = plan
            .guarded_workspace_ids()
            .iter()
            .map(|id| {
                projects
                    .iter()
                    .find(|project| project.state.context.workspace_id == *id)
                    .map(|project| (*id, project.local_root.clone()))
                    .ok_or(RemoteRenameError::Closed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        self.namespace_projects = projects
            .into_iter()
            .filter(|project| {
                plan.workspaces()
                    .iter()
                    .any(|workspace| workspace.workspace_id == project.state.context.workspace_id)
            })
            .collect();
        Ok((plan, roots))
    }
    pub(super) fn prepare_file_namespace(
        &mut self,
        plan: &lomi_host_store::RemoteDesktopNamespacePlan,
        proof: &lomi_host_store::DesktopNamespacePhysicalProof,
    ) -> Result<(), RemoteRenameError> {
        // Retain the exact plan even if the preparation's ACK is lost. Recovery
        // can only persist a physically proven result; it cannot repeat effects.
        self.namespace = Some(plan.clone());
        let pending = self.pending.as_mut().ok_or(RemoteRenameError::Closed)?;
        let mut guard = pending
            .try_enter()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let mut store = self.owner.try_store()?;
        let current = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?;
        if !self.before.current(&current) || !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        guard
            .prepare_effect_namespace(
                &mut store,
                self.permit.as_ref().ok_or(RemoteRenameError::Closed)?,
                plan,
                proof,
            )
            .map_err(|e| RemoteRenameError::Owner(e.into()))
    }
    /// File operations: the host-mapped refusal to deliver with a Failed/None
    /// receipt. Never set for terminal operations.
    pub(super) fn set_refusal(&mut self, error: lomi_remote_protocol::RemoteError) {
        self.refusal = Some(error);
    }
    pub(super) fn binding(&self) -> &OperationBinding {
        &self.binding
    }
    /// Move-once handoff of the real permit, for persistence-only reconciliation
    /// after a failed start/completion. It never authorizes an OS effect.
    pub(super) fn take_permit(&mut self) -> Option<ExternalPermit> {
        self.permit.take()
    }
    /// Lock-free. True only while the sole announcement still owns the Started
    /// operation and the remote worker/channel remain current.
    pub(super) fn effect_current(&self) -> bool {
        self.started
            && !self.closed
            && self.worker.current()
            && self.pending.as_ref().is_some_and(|p| p.effect_current())
            && self.worker.current()
    }
    fn is_busy(result: &Result<(), RemoteRenameError>) -> bool {
        matches!(
            result,
            Err(RemoteRenameError::Owner(Error::Domain(domain::Error::Busy)))
                | Err(RemoteRenameError::Owner(Error::Store(StoreError::Busy)))
        )
    }
    /// Admit + start in one Store transaction. Busy before the Store call is
    /// retryable (same announcement); every other failure closes this write.
    pub(super) fn try_start(&mut self) -> Result<(), RemoteRenameError> {
        if self.closed || self.started {
            return Err(RemoteRenameError::Closed);
        }
        let result = self.start_phase();
        let busy = Self::is_busy(&result);
        if busy
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.phase() == domain::RemoteRenamePhase::StoreNotCalled)
        {
            return result;
        }
        let result = if busy {
            Err(RemoteRenameError::Owner(Error::UncertainStore(
                StoreError::Busy,
            )))
        } else {
            result
        };
        if matches!(
            result,
            Err(RemoteRenameError::Owner(Error::UncertainStore(_)))
        ) {
            self.owner.domain.cloud_uncertain();
        }
        match result {
            Ok(()) => {
                self.started = true;
                Ok(())
            }
            Err(error) => {
                self.closed = true;
                if let Some(pending) = self.pending.take()
                    && matches!(
                        pending.phase(),
                        domain::RemoteRenamePhase::StoreNotCalled
                            | domain::RemoteRenamePhase::KnownNoEffect
                    )
                {
                    let _ = pending.abandon();
                }
                Err(error)
            }
        }
    }
    fn start_phase(&mut self) -> Result<(), RemoteRenameError> {
        let pending = self.pending.as_mut().ok_or(RemoteRenameError::Closed)?;
        let mut guard = pending
            .try_enter()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let mut store = self.owner.try_store()?;
        guard
            .check_current()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let current = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?;
        if !self.before.current(&current) || !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &current)?;
        guard
            .check_current()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        if !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        let admission = guard
            .start_effect(
                &mut store,
                &self.binding,
                self.expected_revision,
                &mut self.permit,
            )
            .map_err(|error| match error {
                StepError::Domain(error) => RemoteRenameError::Owner(Error::Domain(error)),
                StepError::Source(error) => RemoteRenameError::Owner(Error::Store(error)),
            })?;
        let post = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| {
            self.owner.domain.cloud_uncertain();
            RemoteRenameError::Owner(Error::UncertainStore(e))
        })?;
        // Start only journals Running + events: every observed row is unchanged.
        if !admission.newly_admitted
            || admission.receipt.state() != OperationState::Running
            || admission.receipt.effect() != lomi_remote_protocol::Effect::None
            || !rename_rights_match(&admission.receipt.stored_rights(), &self.binding.rights)
            || !self.before.current(&post)
            || !self.worker.current()
        {
            self.owner.domain.cloud_uncertain();
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &post)?;
        Ok(())
    }

    /// Persist the observed outcome for the retained permit and settle the
    /// announcement. Busy before the Store call is retryable.
    pub(super) fn try_complete(
        &mut self,
        outcome: &RemoteEffectOutcome,
        namespace_evidence: Option<&lomi_host_store::DesktopNamespaceAppliedProof>,
    ) -> Result<RemoteEffectCompletion<'d, 'o, 'e, 'w, 'p, 's>, RemoteRenameError> {
        if self.closed || !self.started {
            return Err(RemoteRenameError::Closed);
        }
        let result = self.complete_phase(outcome, namespace_evidence);
        let busy = matches!(
            result,
            Err(RemoteRenameError::Owner(Error::Domain(domain::Error::Busy)))
                | Err(RemoteRenameError::Owner(Error::Store(StoreError::Busy)))
        );
        if busy
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.phase() == domain::RemoteRenamePhase::Started)
        {
            return Err(match result {
                Err(error) => error,
                Ok(_) => unreachable!(),
            });
        }
        let result = if busy {
            Err(RemoteRenameError::Owner(Error::UncertainStore(
                StoreError::Busy,
            )))
        } else {
            result
        };
        if matches!(
            result,
            Err(RemoteRenameError::Owner(Error::UncertainStore(_)))
        ) {
            self.owner.domain.cloud_uncertain();
        }
        self.closed = true;
        match result {
            Ok((receipt, post)) => {
                let pending = self.pending.take().ok_or(RemoteRenameError::Closed)?;
                let stamp = pending
                    .finish()
                    .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
                let refusal = if outcome.state == OperationState::Failed
                    && outcome.effect == lomi_remote_protocol::Effect::None
                {
                    self.refusal.take()
                } else {
                    None
                };
                let delivered = refusal.is_some()
                    || (outcome.state == OperationState::Succeeded
                        && outcome.effect == lomi_remote_protocol::Effect::Committed);
                if !delivered || post.outbox != self.before.outbox && self.namespace.is_some() {
                    return Ok(RemoteEffectCompletion::Settled);
                }
                // Same derivation as a fresh request, now from POST rows: this
                // re-proves grant/ready/terminal consistency of the new world.
                let (_, local, running) = derive_remote_view(
                    &post,
                    self.worker.eligibility(),
                    self.peer,
                    self.binding.rights.workspace(),
                    &self.workspace,
                )
                .map_err(RemoteRenameError::Owner)?;
                Ok(RemoteEffectCompletion::Delivered(Box::new(
                    RemoteRenameReceipt {
                        owner: self.owner,
                        worker: self.worker,
                        watcher: stamp.into_io_watcher(),
                        post,
                        local,
                        running,
                        request: self.request.clone(),
                        receipt,
                        connection: self.connection,
                        refusal,
                    },
                )))
            }
            // Started/Uncertain unfinished ownership keeps the conservative
            // fail-closed Drop; the permit stays with the caller for recovery.
            Err(error) => Err(error),
        }
    }
    fn complete_phase(
        &mut self,
        outcome: &RemoteEffectOutcome,
        namespace_evidence: Option<&lomi_host_store::DesktopNamespaceAppliedProof>,
    ) -> Result<(OperationReceipt, PeerJournalRows), RemoteRenameError> {
        let permit = self.permit.as_ref().ok_or(RemoteRenameError::Closed)?;
        let pending = self.pending.as_mut().ok_or(RemoteRenameError::Closed)?;
        let mut guard = pending
            .try_enter()
            .map_err(|e| RemoteRenameError::Owner(Error::Domain(e)))?;
        let mut store = self.owner.try_store()?;
        let current = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| RemoteRenameError::Owner(Error::UncertainStore(e)))?;
        if !self.before.current(&current) || !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &current)?;
        if !self.worker.current() {
            return Err(RemoteRenameError::Closed);
        }
        let receipt = match (&self.namespace, namespace_evidence) {
            (Some(_), Some(evidence)) => guard.complete_namespace_effect(
                &mut store,
                permit,
                outcome.state,
                outcome.effect,
                outcome.result.clone(),
                evidence,
            ),
            (Some(_), None) | (None, Some(_)) => return Err(RemoteRenameError::Closed),
            (None, None) => guard.complete_effect(
                &mut store,
                permit,
                outcome.state,
                outcome.effect,
                outcome.result.clone(),
                outcome.projection.clone(),
            ),
        }
        .map_err(|error| match error {
            StepError::Domain(error) => RemoteRenameError::Owner(Error::Domain(error)),
            StepError::Source(error) => RemoteRenameError::Owner(Error::Store(error)),
        })?;
        let post = PeerJournalRows::read(
            &store,
            self.worker.eligibility(),
            self.binding.rights.workspace(),
        )
        .map_err(|e| {
            self.owner.domain.cloud_uncertain();
            RemoteRenameError::Owner(Error::UncertainStore(e))
        })?;
        let mut expected = self.before.clone();
        let local = expected.local.as_mut().ok_or(RemoteRenameError::Closed)?;
        let delivered = outcome.state == OperationState::Succeeded
            && outcome.effect == lomi_remote_protocol::Effect::Committed;
        let post_local = post.local.as_ref().ok_or(RemoteRenameError::Closed)?;
        if self.file.is_some() {
            // FileRoot refuses mutation of its own root. Namespace effects may
            // retire registered child roots, but never alter the origin's
            // private layout, terminal descriptors, or sharing policy.
            if post.terminals != self.before.terminals || post_local.state != local.state {
                self.owner.domain.cloud_uncertain();
                return Err(RemoteRenameError::Closed);
            }
            let retired = self.namespace.as_ref().filter(|plan| {
                matches!(
                    plan.effect(),
                    lomi_host_store::DesktopNamespaceEffect::Remove { .. }
                ) && namespace_evidence.is_some_and(|evidence| {
                    evidence.observed() == lomi_host_store::DesktopNamespaceObservedEffect::Applied
                })
            });
            if let Some(plan) = retired {
                if !self.before.outbox.is_empty()
                    || post.outbox.len() != plan.workspaces().len()
                    || self.namespace_projects.len() != plan.workspaces().len()
                    || !post.outbox.iter().all(|publication| {
                        self.namespace_projects.iter().any(|project| {
                            publication.workspace_id == project.state.context.workspace_id
                                && project.fence.checked_add(1) == Some(publication.fence)
                                && publication.domain_revision == project.state.domain_revision
                                && !publication.enabled
                                && !publication.token.is_empty()
                        })
                    })
                {
                    self.owner.domain.cloud_uncertain();
                    return Err(RemoteRenameError::Closed);
                }
            } else if post.outbox != self.before.outbox {
                self.owner.domain.cloud_uncertain();
                return Err(RemoteRenameError::Closed);
            }
        } else if delivered {
            local.state = self.plan.plan.state.clone();
            // Running descriptors must be exactly the Running panes of the plan.
            let mut running: Vec<_> = self
                .plan
                .plan
                .state
                .tabs
                .0
                .iter()
                .flat_map(|tab| collect_running_panes(&tab.layout))
                .collect();
            let mut described: Vec<_> = post
                .terminals
                .iter()
                .filter(|(_, status)| *status == lomi_host_store::TerminalStatus::Running)
                .map(|(pane, _)| *pane)
                .collect();
            running.sort_by_key(|pane| pane.to_bytes());
            described.sort_by_key(|pane| pane.to_bytes());
            if running != described
                || post.outbox.len() != 1
                || !self.before.outbox.is_empty()
                || !post.outbox.iter().all(|p| {
                    p.workspace_id == self.binding.rights.workspace()
                        && p.fence == post_local.fence
                        && p.enabled == post_local.consent
                        && p.domain_revision == self.plan.plan.state.domain_revision
                        && !p.token.is_empty()
                })
            {
                self.owner.domain.cloud_uncertain();
                return Err(RemoteRenameError::Closed);
            }
        } else {
            // A final non-success never claims a committed effect and may only
            // change the exact stopped projection already validated by the Store.
            local.state = post_local.state.clone();
        }
        if receipt.state() != outcome.state
            || receipt.effect() != outcome.effect
            || !rename_rights_match(&receipt.stored_rights(), &self.binding.rights)
        {
            self.owner.domain.cloud_uncertain();
            return Err(RemoteRenameError::Closed);
        }
        expected.terminals = post.terminals.clone();
        expected.outbox = post.outbox.clone();
        if !expected.current(&post) || !self.worker.current() {
            self.owner.domain.cloud_uncertain();
            return Err(RemoteRenameError::Closed);
        }
        rename_public_current(&store, &post)?;
        Ok((receipt, post))
    }
}
impl Drop for RemoteTerminalEffectWrite<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        // Never invent completion. Only a write that has not reached Store may
        // be abandoned; Started/Uncertain keep the fail-closed announcement Drop.
        if let Some(pending) = self.pending.take()
            && matches!(
                pending.phase(),
                domain::RemoteRenamePhase::StoreNotCalled
                    | domain::RemoteRenamePhase::KnownNoEffect
            )
        {
            let _ = pending.abandon();
        }
    }
}
fn collect_running_panes(
    layout: &lomi_remote_protocol::rpc::TerminalLayout,
) -> Vec<lomi_remote_protocol::PaneId> {
    match layout {
        lomi_remote_protocol::rpc::TerminalLayout::Pane { pane } => {
            if pane.state == lomi_remote_protocol::rpc::PaneState::Running {
                vec![pane.pane_id]
            } else {
                Vec::new()
            }
        }
        lomi_remote_protocol::rpc::TerminalLayout::Split { first, second, .. } => {
            let mut panes = collect_running_panes(first);
            panes.extend(collect_running_panes(second));
            panes
        }
    }
}

#[cfg(test)]
mod peer_eligibility_tests {
    use super::*;
    use lomi_host_store::{CloudRuntimeScope, CloudRuntimeState, HostAcknowledgedPublication};
    use lomi_remote_protocol::http::{PublicationWorkspaces, RuntimeBinding};
    use lomi_remote_protocol::{DecimalU64, HostId, RuntimeId};

    fn current_peer() -> (
        CloudRuntimeState,
        HostAcknowledgedPublication,
        super::super::auth::cloud::HeartbeatObservation,
        std::time::Instant,
    ) {
        let runtime = RuntimeBinding {
            runtime_id: RuntimeId::from_bytes([2; 16]).unwrap(),
            runtime_generation: DecimalU64(4),
            host_access_epoch: DecimalU64(5),
        };
        let scope = CloudRuntimeScope {
            authorization_generation: 3,
            remote_api_origin: "https://remote.example".to_owned(),
            host_id: HostId::from_bytes([1; 16]).unwrap(),
            owner_runtime_id: RuntimeId::from_bytes([6; 16]).unwrap(),
            owner_generation: 7,
        };
        let binding = CloudRuntimeState {
            scope: scope.clone(),
            server_runtime: runtime.clone(),
            acknowledged_publication_seq: DecimalU64(8),
        };
        let publication = HostAcknowledgedPublication {
            state: binding.clone(),
            workspaces: PublicationWorkspaces::try_from(Vec::new()).unwrap(),
        };
        let now = std::time::Instant::now();
        let heartbeat = super::super::auth::cloud::HeartbeatObservation {
            scope,
            runtime,
            request_started: now,
            wall_at_request_start: 10,
            lease_ms: 2_000,
            freshness_ms: 1_000,
        };
        (binding, publication, heartbeat, now)
    }

    fn current_rows_are_eligible(
        binding: &CloudRuntimeState,
        publication: &HostAcknowledgedPublication,
        heartbeat: &super::super::auth::cloud::HeartbeatObservation,
        now: std::time::Instant,
    ) -> Result<(), Error> {
        peer_eligibility_current(
            Some(binding),
            Some(publication),
            false,
            false,
            binding,
            publication,
            heartbeat,
            now,
        )
    }

    #[test]
    fn peer_eligibility_requires_exact_current_authority_and_clear_journals() {
        let (binding, publication, heartbeat, now) = current_peer();
        assert_eq!(
            current_rows_are_eligible(&binding, &publication, &heartbeat, now),
            Ok(())
        );

        let mut changed_binding = binding.clone();
        changed_binding.acknowledged_publication_seq = DecimalU64(9);
        assert_eq!(
            peer_eligibility_current(
                Some(&changed_binding),
                Some(&publication),
                false,
                false,
                &binding,
                &publication,
                &heartbeat,
                now,
            ),
            Err(Error::Domain(domain::Error::Stale))
        );

        let mut changed_publication = publication.clone();
        changed_publication.state.acknowledged_publication_seq = DecimalU64(9);
        assert_eq!(
            peer_eligibility_current(
                Some(&binding),
                Some(&changed_publication),
                false,
                false,
                &binding,
                &publication,
                &heartbeat,
                now,
            ),
            Err(Error::Domain(domain::Error::Stale))
        );

        for (host_pending, has_outbox) in [(true, false), (false, true)] {
            assert_eq!(
                peer_eligibility_current(
                    Some(&binding),
                    Some(&publication),
                    host_pending,
                    has_outbox,
                    &binding,
                    &publication,
                    &heartbeat,
                    now,
                ),
                Err(Error::Domain(domain::Error::Stale))
            );
        }
    }

    #[test]
    fn peer_eligibility_rejects_heartbeat_scope_runtime_and_expiry_boundaries() {
        let (binding, publication, heartbeat, now) = current_peer();

        let mut wrong_scope = heartbeat.clone();
        wrong_scope.scope.authorization_generation += 1;
        assert_eq!(
            current_rows_are_eligible(&binding, &publication, &wrong_scope, now),
            Err(Error::Domain(domain::Error::Stale))
        );

        let mut wrong_runtime = heartbeat.clone();
        wrong_runtime.runtime.host_access_epoch = DecimalU64(6);
        assert_eq!(
            current_rows_are_eligible(&binding, &publication, &wrong_runtime, now),
            Err(Error::Domain(domain::Error::Stale))
        );

        let freshness_expiry = heartbeat.request_started + std::time::Duration::from_millis(1_000);
        assert_eq!(
            current_rows_are_eligible(&binding, &publication, &heartbeat, freshness_expiry),
            Err(Error::Domain(domain::Error::Stale))
        );

        let lease_expiry = heartbeat.request_started + std::time::Duration::from_millis(2_000);
        assert_eq!(
            current_rows_are_eligible(&binding, &publication, &heartbeat, lease_expiry),
            Err(Error::Domain(domain::Error::Stale))
        );
    }

    #[test]
    fn peer_time_respects_the_authorization_clock_floor() {
        assert_eq!(peer_time_at(10, 10), Ok(10));
        assert_eq!(peer_time_at(9, 10), Err(StoreError::Fenced));
    }
}

#[cfg(test)]
mod cloud_publication_fence_tests {
    use super::*;
    use lomi_host_store::{
        AuthorizationFenceReason, CloudRuntimeScope, CloudRuntimeState,
        HostAcknowledgedPublication, HostStore, Limits,
    };
    use lomi_remote_protocol::{
        DecimalU64, HostId, RuntimeId,
        http::{PublicationResult, PublicationWorkspaces, RuntimeBinding},
        ipc::{
            LocalAuthConfiguration, LocalAuthOrigin, LocalAuthProvider, LocalFileAcknowledgement,
        },
    };
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::AtomicBool,
        time::{Duration, Instant},
    };

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "lomi-publication-fence-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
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

    #[derive(Clone, Copy)]
    enum Debt {
        Clear,
        HostPublication,
        EnabledWorkspaceOutbox,
        Unshare,
        FrozenUnshareAfterReshare,
        UnshareReshareWithoutCapturedIntent,
        Revoke,
    }

    fn fixture(
        debt: Debt,
    ) -> (
        TestDirectory,
        std::sync::Arc<SharedOwner>,
        CloudRuntimeScope,
    ) {
        let directory = TestDirectory::new();
        let mut store =
            HostStore::open(&directory.0.join("host.sqlite3"), Limits::default()).unwrap();
        let remote_origin: LocalAuthOrigin =
            "https://remote.example".to_owned().try_into().unwrap();
        let configuration = LocalAuthConfiguration {
            version: 1,
            origin: "https://identity.example".to_owned().try_into().unwrap(),
            remote_api_origin: Some(remote_origin.clone()),
            relay_endpoint: None,
            client_id: "host".to_owned().try_into().unwrap(),
            provider: LocalAuthProvider::ProtectedFile,
            keychain_path: None,
            protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
        };
        store.configure_auth(&configuration).unwrap();
        store.enable_authorization(0).unwrap();

        let workspace_root = directory.0.join("workspace");
        fs::create_dir(&workspace_root).unwrap();
        let project = store
            .add_project(
                &workspace_root,
                "publication test".to_owned().try_into().unwrap(),
            )
            .unwrap();
        store
            .share(project.state.context.workspace_id, project.fence)
            .unwrap();
        let project = store.workspace(project.state.context.workspace_id).unwrap();
        let scope = store
            .cloud_runtime_scope(0, remote_origin.as_str().to_owned())
            .unwrap();
        let runtime = RuntimeBinding {
            runtime_id: store.runtime_id(),
            runtime_generation: project.state.context.runtime_generation,
            host_access_epoch: DecimalU64(12),
        };
        let binding = store
            .compare_and_set_cloud_runtime(&scope, None, runtime.clone(), DecimalU64(0))
            .unwrap();
        let intent = store.prepare_host_publication(&binding).unwrap();
        let binding = store
            .acknowledge_host_publication(
                &intent,
                &PublicationResult {
                    runtime,
                    publication_seq: intent.params.publication_seq,
                },
            )
            .unwrap();

        match debt {
            Debt::Clear => {}
            Debt::HostPublication => {
                store.prepare_host_publication(&binding).unwrap();
            }
            Debt::EnabledWorkspaceOutbox => {
                let second_root = directory.0.join("workspace-two");
                fs::create_dir(&second_root).unwrap();
                let second = store
                    .add_project(
                        &second_root,
                        "second workspace".to_owned().try_into().unwrap(),
                    )
                    .unwrap();
                store
                    .share(second.state.context.workspace_id, second.fence)
                    .unwrap();
            }
            Debt::Unshare => {
                store.unshare(project.state.context.workspace_id).unwrap();
            }
            Debt::FrozenUnshareAfterReshare => {
                store.unshare(project.state.context.workspace_id).unwrap();
                store.prepare_host_publication(&binding).unwrap();
                let project = store.workspace(project.state.context.workspace_id).unwrap();
                store
                    .share(project.state.context.workspace_id, project.fence)
                    .unwrap();
            }
            Debt::UnshareReshareWithoutCapturedIntent => {
                store.unshare(project.state.context.workspace_id).unwrap();
                let project = store.workspace(project.state.context.workspace_id).unwrap();
                store
                    .share(project.state.context.workspace_id, project.fence)
                    .unwrap();
            }
            Debt::Revoke => {
                store
                    .fence_authorization(AuthorizationFenceReason::LocalLogout)
                    .unwrap();
            }
        }

        (directory, SharedOwner::new(store).unwrap(), scope)
    }

    fn observe(
        owner: &SharedOwner,
        generation: u64,
        scope: Option<&CloudRuntimeScope>,
    ) -> CloudPublicationFenceObservation {
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + Duration::from_secs(30), &cancelled);
        owner
            .cloud_publication_fence_observation(&operation, generation, scope)
            .unwrap()
    }

    fn current_publication() -> (
        CloudRuntimeScope,
        CloudRuntimeState,
        HostAcknowledgedPublication,
    ) {
        let scope = CloudRuntimeScope {
            authorization_generation: 3,
            remote_api_origin: "https://remote.example".to_owned(),
            host_id: HostId::from_bytes([1; 16]).unwrap(),
            owner_runtime_id: RuntimeId::from_bytes([6; 16]).unwrap(),
            owner_generation: 7,
        };
        let binding = CloudRuntimeState {
            scope: scope.clone(),
            server_runtime: lomi_remote_protocol::http::RuntimeBinding {
                runtime_id: RuntimeId::from_bytes([2; 16]).unwrap(),
                runtime_generation: DecimalU64(4),
                host_access_epoch: DecimalU64(5),
            },
            acknowledged_publication_seq: DecimalU64(8),
        };
        let acknowledged = HostAcknowledgedPublication {
            state: binding.clone(),
            workspaces: PublicationWorkspaces::try_from(Vec::new()).unwrap(),
        };
        (scope, binding, acknowledged)
    }

    #[test]
    fn only_exact_acknowledged_runtime_state_can_pause_for_local_debt() {
        let (scope, binding, acknowledged) = current_publication();
        assert!(matches!(
            cloud_publication_fence_outcome(&scope, &binding, Some(&acknowledged), false, false),
            CloudPublicationFenceObservation::Clear
        ));
        assert!(matches!(
            cloud_publication_fence_outcome(&scope, &binding, Some(&acknowledged), true, false),
            CloudPublicationFenceObservation::PauseIngress(actual) if actual == scope
        ));
        assert!(matches!(
            cloud_publication_fence_outcome(&scope, &binding, None, true, false),
            CloudPublicationFenceObservation::CloseIngress
        ));

        let mut mismatched_ack = acknowledged.clone();
        mismatched_ack.state.acknowledged_publication_seq = DecimalU64(9);
        assert!(matches!(
            cloud_publication_fence_outcome(&scope, &binding, Some(&mismatched_ack), true, false),
            CloudPublicationFenceObservation::CloseIngress
        ));

        let mut zero_sequence = binding.clone();
        zero_sequence.acknowledged_publication_seq = DecimalU64(0);
        assert!(matches!(
            cloud_publication_fence_outcome(
                &scope,
                &zero_sequence,
                Some(&acknowledged),
                true,
                false
            ),
            CloudPublicationFenceObservation::CloseIngress
        ));
        assert!(matches!(
            cloud_publication_fence_outcome(&scope, &binding, Some(&acknowledged), true, true),
            CloudPublicationFenceObservation::CloseIngress
        ));
    }

    #[test]
    fn shared_owner_observation_separates_publication_debt_from_revocation() {
        for (debt, expected) in [
            (Debt::Clear, 0),
            (Debt::HostPublication, 1),
            (Debt::EnabledWorkspaceOutbox, 1),
            (Debt::Unshare, 2),
            (Debt::FrozenUnshareAfterReshare, 2),
            (Debt::UnshareReshareWithoutCapturedIntent, 2),
            (Debt::Revoke, 2),
        ] {
            let (_directory, owner, scope) = fixture(debt);
            let observation = observe(&owner, 0, Some(&scope));
            match expected {
                0 => assert!(matches!(
                    observation,
                    CloudPublicationFenceObservation::Clear
                )),
                1 => assert!(matches!(
                    observation,
                    CloudPublicationFenceObservation::PauseIngress(actual) if actual == scope
                )),
                _ => assert!(matches!(
                    observation,
                    CloudPublicationFenceObservation::CloseIngress
                )),
            }
        }

        let (_directory, owner, scope) = fixture(Debt::Clear);
        let mut wrong_scope = scope.clone();
        wrong_scope.owner_generation += 1;
        assert!(matches!(
            observe(&owner, 0, Some(&wrong_scope)),
            CloudPublicationFenceObservation::CloseIngress
        ));
    }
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

    /// Runs the real auth worker loop with a Ready auth, injects one `StoreFailure` after the gate
    /// opened and returns the loop's event log once the gate is open again. The first
    /// `failing_reopens` re-opens of the provider fail like an unreadable store.
    fn recovery_loop_events(failing_reopens: usize) -> Vec<String> {
        use super::super::auth::start_with_hooks;
        use std::sync::atomic::{AtomicUsize, Ordering};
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
            provider: LocalAuthProvider::ProtectedFile,
            keychain_path: None,
            protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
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
        fs::create_dir(&profile).unwrap();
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
        let opens = Arc::new(AtomicUsize::new(0));
        let rotations = Arc::new(AtomicUsize::new(0));
        let (provider_opens, provider_data) = (opens.clone(), data.clone());
        let host_id = identity.host_id;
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
            provider: LocalAuthProvider::ProtectedFile,
            keychain_path: None,
            protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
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
                provider: LocalAuthProvider::ProtectedFile,
                keychain_path: None,
                protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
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
    fn owned_fresh_public_configuration_prepares_and_finishes() {
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile");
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
            provider: LocalAuthProvider::ProtectedFile,
            keychain_path: None,
            protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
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
