//! D6 variant B (`docs/specs/pairing.md` §9.2): the Host's recent workspaces and the partner's
//! `workspace.recent` / `workspace.open`. Entries come only from the owner's local opens
//! (`localWorkspaceAdd`, `workspace.import`); root paths never leave the Host, the partner names
//! an entry by its `recentId`. Pairing access is the consent, so no `operator_intent` is needed.
use super::{
    Coordinator, owner_domain::Operation, remote_terminal::fault, rpc::owner_call,
    shared_owner::Error as OwnerError,
};
use lomi_host_store::{ProjectRecord, RecentEntry};
use lomi_remote_protocol::{
    DecimalU64, DeviceDisplayName, ErrorCode, LocalWorkspaceOpenRequest, RecentWorkspaceId,
    RemoteError, WorkspaceId, WorkspaceOpenResult, WorkspaceRecentResult,
    ipc::{LocalProjectName, LocalRootPath},
    rpc::{BoundedList, DisplayText, RpcCall, RpcResult},
};
use std::{
    path::Path,
    sync::{PoisonError, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OPEN_DEADLINE: Duration = Duration::from_secs(10);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
/// The shared project at `root`, if any.
fn open_at<'a>(projects: &'a [ProjectRecord], root: &Path) -> Option<&'a ProjectRecord> {
    projects.iter().find(|p| p.consent && p.local_root == root)
}

impl Coordinator {
    /// An owner-local open: newest first, at most 20 (the store trims).
    pub(super) fn record_recent(&self, root: &Path, name: &str) {
        let _ = self
            .owner
            .store_handle()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record_recent(root, name, now_ms());
    }

    /// The CLI Host's `workspace add`: an added workspace is shared at once, and recent.
    pub(super) fn add_shared_workspace(
        &self,
        operation: &Operation<'_>,
        root: &Path,
        name: DisplayText,
    ) -> Result<ProjectRecord, OwnerError> {
        let mut turn = owner_call(operation, || {
            self.owner.begin_add_project(operation, root, name.clone())
        })?;
        let project = owner_call(operation, || turn.try_commit())?;
        let project = self.share(operation, project)?;
        self.record_recent(&project.local_root, project.state.name.as_str());
        Ok(project)
    }
    pub(super) fn share(
        &self,
        operation: &Operation<'_>,
        project: ProjectRecord,
    ) -> Result<ProjectRecord, OwnerError> {
        if project.consent {
            return Ok(project);
        }
        let id = project.state.context.workspace_id;
        let mut turn = owner_call(operation, || {
            self.owner.begin_share(operation, id, project.fence)
        })?;
        owner_call(operation, || turn.try_commit())?;
        owner_call(operation, || self.owner.workspace(operation, id))
    }

    fn recent(&self) -> Result<(Vec<RecentEntry>, Vec<ProjectRecord>), RemoteError> {
        let store = self.owner.store_handle();
        let store = store.lock().unwrap_or_else(PoisonError::into_inner);
        let recent = store
            .list_recent()
            .map_err(|_| fault(ErrorCode::ServiceUnavailable))?;
        let projects = store
            .list_projects()
            .map_err(|_| fault(ErrorCode::ServiceUnavailable))?;
        Ok((recent, projects))
    }

    /// `workspace.recent` and `workspace.open`, already authorized (`workspace.open`).
    pub(super) fn recent_call(
        &self,
        call: &RpcCall,
        by: DeviceDisplayName,
    ) -> Result<RpcResult, RemoteError> {
        let (recent, projects) = self.recent()?;
        match call {
            RpcCall::WorkspaceRecent(_) => Ok(RpcResult::WorkspaceRecent(WorkspaceRecentResult {
                entries: BoundedList(
                    recent
                        .iter()
                        .filter_map(|e| {
                            Some(lomi_remote_protocol::RecentWorkspace {
                                recent_id: RecentWorkspaceId::from_bytes(e.recent_id).ok()?,
                                name: DisplayText::try_from(e.name.clone()).ok()?,
                                last_opened_at: DecimalU64(e.last_opened_at),
                                workspace_id: open_at(&projects, &e.root_path)
                                    .map(|p| p.state.context.workspace_id),
                            })
                        })
                        .collect(),
                ),
            })),
            RpcCall::WorkspaceOpen(p) => {
                let id = p.recent_id.to_bytes();
                let entry = recent
                    .into_iter()
                    .find(|e| e.recent_id == id)
                    .ok_or_else(|| fault(ErrorCode::ResourceNotFound))?;
                let workspace_id = self.open_recent(&entry, &projects, p.recent_id, by)?;
                Ok(RpcResult::WorkspaceOpen(WorkspaceOpenResult {
                    recent_id: p.recent_id,
                    workspace_id,
                }))
            }
            _ => Err(fault(ErrorCode::InvalidArgument)),
        }
    }

    fn open_recent(
        &self,
        entry: &RecentEntry,
        projects: &[ProjectRecord],
        recent_id: RecentWorkspaceId,
        by: DeviceDisplayName,
    ) -> Result<Option<WorkspaceId>, RemoteError> {
        if !entry.root_path.is_dir() {
            let _ = self
                .owner
                .store_handle()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove_recent(&entry.recent_id);
            return Err(fault(ErrorCode::ResourceNotFound));
        }
        if let Some(open) = open_at(projects, &entry.root_path) {
            return Ok(Some(open.state.context.workspace_id));
        }
        if self.embedded {
            // The desktop opens it like a local workspace and auto-share publishes it; the
            // partner sees it on the `directory` stream.
            let request = LocalWorkspaceOpenRequest {
                recent_id,
                name: LocalProjectName::try_from(entry.name.clone())
                    .map_err(|_| fault(ErrorCode::ResourceNotFound))?,
                root_path: LocalRootPath::try_from(entry.root_path.to_string_lossy().into_owned())
                    .map_err(|_| fault(ErrorCode::ResourceNotFound))?,
                by,
            };
            let asked = self
                .pairing()
                .is_some_and(|pairing| pairing.request_open(request));
            return if asked {
                Ok(None)
            } else {
                Err(fault(ErrorCode::ServiceUnavailable))
            };
        }
        let cancelled = AtomicBool::new(false);
        let operation = Operation::new(Instant::now() + OPEN_DEADLINE, &cancelled);
        let unavailable = |_| fault(ErrorCode::ServiceUnavailable);
        let project = match projects.iter().find(|p| p.local_root == entry.root_path) {
            Some(existing) => {
                // As a local `share`: one owner write per workspace, never mid-removal.
                let id = existing.state.context.workspace_id;
                let lock = self
                    .workspace_lock(id)
                    .map_err(|_| fault(ErrorCode::ServiceUnavailable))?;
                let _guard = super::rpc::actor_lock(&lock, &operation)?;
                super::rpc::ensure_workspace_settled(self, id)?;
                self.share(&operation, existing.clone())
                    .map_err(unavailable)?
            }
            None => {
                let name = DisplayText::try_from(entry.name.clone())
                    .map_err(|_| fault(ErrorCode::ResourceNotFound))?;
                self.add_shared_workspace(&operation, &entry.root_path, name)
                    .map_err(unavailable)?
            }
        };
        Ok(Some(project.state.context.workspace_id))
    }
}
