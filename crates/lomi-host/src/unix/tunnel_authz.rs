//! One authorization check for every tunnel request and stream (`docs/specs/pairing.md` §9.3).
//! Order: the pairing access exists for this device, the circuit is attested for the local pair,
//! the workspace is shared (Host-level methods have none), the method's capabilities are within
//! the access. Unknown and unshared workspaces are indistinguishable.
use lomi_host_store::{PairState, ProjectRecord};
use lomi_remote_protocol::{
    AccessPreset, Capability, CapabilitySet, ChatPermissions, ErrorCode, Method, MethodRights,
    PairAccess, RpcCall, WorkspaceId, ipc::ChatLevel, tunnel::OpenParams,
};
use std::collections::BTreeSet;

/// What a device may do: the pairing access (when it is the partner, attested for the pair) and
/// the shared workspaces.
pub(super) struct DeviceAccess {
    access: Option<PairAccess>,
    sharing: BTreeSet<WorkspaceId>,
}

impl DeviceAccess {
    pub(super) fn new(access: Option<PairAccess>, sharing: BTreeSet<WorkspaceId>) -> Self {
        Self { access, sharing }
    }
    /// The local pair's access, only for its partner device on a circuit the relay attested for
    /// that pair (`pair_id`); shared projects only.
    pub(super) fn from_view(
        pair: Option<&PairState>,
        fingerprint: &[u8; 32],
        pair_id: Option<[u8; 16]>,
        projects: &[ProjectRecord],
    ) -> Self {
        let access = pair
            .filter(|p| {
                p.partner_device_fingerprint.as_ref() == Some(fingerprint)
                    && pair_id == Some(p.pair_id.to_bytes())
            })
            .and_then(|p| p.outgoing.clone());
        let sharing = projects
            .iter()
            .filter(|p| p.consent)
            .map(|p| p.state.context.workspace_id)
            .collect();
        Self::new(access, sharing)
    }
    pub(super) fn access(&self) -> Option<&PairAccess> {
        self.access.as_ref()
    }
    /// The Host chat level follows the access (spec §6): view → off, work → send, full → full.
    pub(super) fn chat_level(&self) -> ChatLevel {
        self.access
            .as_ref()
            .map_or(ChatLevel::Off, PairAccess::chat_level)
    }
    /// Only a `full` viewer sees secret and hidden files (`.git`, `.env*`, keys); every other
    /// access, and none at all, does not. Evaluated per call, so a downgrade applies at once.
    pub(super) fn hides_secrets(&self) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.kind() != AccessPreset::Full)
    }
    /// What this device may do in `workspace`.
    pub(super) fn capabilities(&self, workspace: &WorkspaceId) -> Option<CapabilitySet> {
        self.sharing
            .contains(workspace)
            .then(|| self.access.as_ref().map(|a| a.capabilities().clone()))
            .flatten()
    }
}

pub(super) struct Target<'a> {
    /// `None`: device-scoped (directory, transfer) or Host-level (`workspace.recent/open`).
    workspace: Option<&'a WorkspaceId>,
    method: Option<Method>,
    chat_mode: Option<ChatPermissions>,
    repository_execution: bool,
}

impl<'a> Target<'a> {
    /// `workspace` is the request envelope's workspace. A call that carries its own
    /// workspace context for another workspace is denied as unshared. Chat calls carry none.
    pub(super) fn rpc(workspace: &'a WorkspaceId, call: &RpcCall) -> Result<Self, Denied> {
        if call_workspace(call).is_some_and(|w| w != workspace) {
            return Err(Denied::WorkspaceUnshared);
        }
        Ok(Self {
            workspace: Some(workspace),
            method: Some(call.method()),
            chat_mode: match call {
                RpcCall::ChatThreadCreate(p) => Some(p.permissions),
                _ => None,
            },
            repository_execution: false,
        })
    }
    /// A Host-level call (spec §9.2): no workspace, only the access counts.
    pub(super) fn host(method: Method) -> Self {
        Self {
            workspace: None,
            method: Some(method),
            chat_mode: None,
            repository_execution: false,
        }
    }
    /// A control message inside an open stream, e.g. `terminal.input`.
    pub(super) fn message(workspace: &'a WorkspaceId, method: Method) -> Self {
        Self {
            workspace: Some(workspace),
            method: Some(method),
            chat_mode: None,
            repository_execution: false,
        }
    }
    pub(super) fn open(params: &'a OpenParams) -> Self {
        let (workspace, method) = match params {
            OpenParams::Terminal(p) => (&p.workspace_id, Method::TerminalAttach),
            OpenParams::Chat(p) => (&p.workspace_id, Method::ChatSubscribe),
            OpenParams::FilesWatch(p) => (&p.workspace_id, Method::FilesWatch),
            // The directory lists only what the device may see; a transfer follows an
            // already authorized request.
            OpenParams::Directory | OpenParams::Transfer(_) => {
                return Self {
                    workspace: None,
                    method: None,
                    chat_mode: None,
                    repository_execution: false,
                };
            }
        };
        Self::message(workspace, method)
    }
    /// The caller knows what the operation will execute (hooks). No catalog method runs hooks
    /// yet (the embedded Git engine has none); one that does must use this.
    #[allow(dead_code)]
    pub(super) fn with_repository_execution(mut self) -> Self {
        self.repository_execution = true;
        self
    }
    pub(super) fn with_chat_mode(mut self, mode: ChatPermissions) -> Self {
        self.chat_mode = Some(mode);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Granted;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Denied {
    /// No pairing access for this device on this circuit (not the partner, access off, pair
    /// revoked or the circuit attested for another pair).
    Revoked,
    WorkspaceUnshared,
    Scope,
    /// Running repository hooks needs `git.execute`.
    RepositoryExecution,
}

impl Denied {
    pub(super) fn code(self) -> ErrorCode {
        match self {
            Self::Revoked => ErrorCode::AuthRequired,
            Self::WorkspaceUnshared => ErrorCode::WorkspaceUnshared,
            Self::RepositoryExecution => ErrorCode::RepositoryExecutionRequired,
            Self::Scope => ErrorCode::ScopeDenied,
        }
    }
}

pub(super) fn authorize(device: &DeviceAccess, target: &Target<'_>) -> Result<Granted, Denied> {
    let access = device.access.as_ref().ok_or(Denied::Revoked)?;
    let Some(method) = target.method else {
        return Ok(Granted);
    };
    if let Some(workspace) = target.workspace
        && !device.sharing.contains(workspace)
    {
        return Err(Denied::WorkspaceUnshared);
    }
    let caps = access.capabilities();
    // A stored operation carries the rights it was admitted with and the owner checks them (and
    // that the same device made it) when it looks the operation up; here the workspace counts.
    let rights: &[Capability] = match method.rights() {
        MethodRights::Static(rights) => rights,
        MethodRights::StoredOperationRights => &[Capability::WorkspaceRead],
    };
    if rights.iter().any(|c| !caps.contains(*c)) {
        return Err(Denied::Scope);
    }
    if let Some(mode) = target.chat_mode
        && !caps.contains(match mode {
            ChatPermissions::ReadOnly => Capability::ChatSend,
            ChatPermissions::Edit => Capability::ChatPermissionsEdit,
            ChatPermissions::Full => Capability::ChatPermissionsFull,
        })
    {
        return Err(Denied::Scope);
    }
    if target.repository_execution && !caps.contains(Capability::GitExecute) {
        return Err(Denied::RepositoryExecution);
    }
    Ok(Granted)
}

/// Workspace embedded in the call; `None` for chat calls.
pub(super) fn call_workspace(call: &RpcCall) -> Option<&WorkspaceId> {
    use RpcCall::*;
    Some(match call {
        // Host-level calls (pairing.md, D6): no workspace of their own.
        WorkspaceRecent(_) | WorkspaceOpen(_) => return None,
        WorkspaceGet(p) | WorkspaceCapabilities(p) | WorkspaceLogo(p) | GitRepositories(p) => {
            &p.context.workspace_id
        }
        WorkspaceSubscribe(p) => &p.context.workspace_id,
        FilesList(p) => &p.context.workspace_id,
        FilesStat(p) => &p.context.workspace_id,
        FilesRead(p) => &p.context.workspace_id,
        FilesSearchNames(p) => &p.context.workspace_id,
        FilesWatch(p) => &p.context.workspace_id,
        GitStatus(p) => &p.context.workspace_id,
        GitDiff(p) => &p.context.workspace_id,
        GitLog(p) => &p.context.workspace_id,
        GitShow(p) => &p.context.workspace_id,
        GitStage(p) => &p.mutation.context.workspace_id,
        GitUnstage(p) => &p.mutation.context.workspace_id,
        GitCommit(p) => &p.mutation.context.workspace_id,
        GitFetch(p) | GitPush(p) => &p.mutation.context.workspace_id,
        GitPull(p) => &p.mutation.context.workspace_id,
        FilesCreate(p) | FilesMkdir(p) => &p.mutation.context.workspace_id,
        FilesRename(p) => &p.mutation.context.workspace_id,
        FilesRemove(p) => &p.mutation.context.workspace_id,
        TerminalCreate(p) => &p.mutation.context.workspace_id,
        TerminalSplit(p) => &p.mutation.context.workspace_id,
        TerminalRename(p) => &p.mutation.context.workspace_id,
        TerminalMove(p) => &p.mutation.context.workspace_id,
        TerminalClose(p) => &p.mutation.context.workspace_id,
        TerminalRestart(p) => &p.mutation.context.workspace_id,
        TerminalAttach(p) | TerminalSnapshot(p) => &p.terminal.workspace.workspace_id,
        TerminalAck(p) => &p.terminal.workspace.workspace_id,
        TerminalClaim(p) => &p.terminal.workspace.workspace_id,
        TerminalRenew(p) | TerminalRelease(p) => &p.terminal.workspace.workspace_id,
        TerminalInput(p) => &p.terminal.workspace.workspace_id,
        TerminalResize(p) => &p.terminal.workspace.workspace_id,
        CliUsage(p) => &p.context.workspace_id,
        OperationStatus(p) => &p.context.workspace_id,
        OperationCancel(p) => &p.context.workspace_id,
        ChatProviders(_)
        | ChatThreadsList(_)
        | ChatThreadGet(_)
        | ChatSubscribe(_)
        | ChatThreadCreate(_)
        | ChatThreadUpdate(_)
        | ChatThreadSetPermissions(_)
        | ChatThreadDelete(_)
        | ChatSend(_)
        | ChatStop(_)
        | ChatAttachmentBegin(_)
        | ChatTurnDiff(_)
        | ChatTurnUndo(_)
        | ChatThreadRewind(_)
        | ChatThreadCommands(_)
        | ChatThreadFiles(_)
        | ChatSteer(_)
        | ChatAnswer(_)
        | ChatRespond(_)
        | ChatTabsList(_)
        | ChatTabOpen(_)
        | ChatTabBind(_)
        | ChatTabClose(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_remote_protocol::{
        AccessPreset, ChatThreadId, DecimalU64, DeviceDisplayName, PairId, PairMemberKind,
        PairPeer, PairSlot, PaneId, SessionEpoch,
        rpc::{EncodedPathId, TerminalDimension},
        tunnel::{ChatOpen, FilesWatchOpen, StreamKind, TerminalOpen, TransferOpen},
    };

    const A: &str = "11111111-1111-4111-8111-111111111111";
    const B: &str = "22222222-2222-4222-8222-222222222222";
    const PRESETS: [AccessPreset; 3] = [AccessPreset::View, AccessPreset::Work, AccessPreset::Full];
    fn ws(id: &str) -> WorkspaceId {
        WorkspaceId::try_from(id.to_string()).unwrap()
    }
    fn device(preset: Option<AccessPreset>) -> DeviceAccess {
        DeviceAccess::new(
            preset.map(|p| PairAccess::preset(p).unwrap()),
            BTreeSet::from([ws(A)]),
        )
    }
    fn rights(m: Method) -> &'static [Capability] {
        match m.rights() {
            MethodRights::Static(r) => r,
            MethodRights::StoredOperationRights => &[Capability::WorkspaceRead],
        }
    }
    fn host_level(m: Method) -> bool {
        matches!(m, Method::WorkspaceRecent | Method::WorkspaceOpen)
    }
    fn target(a: &WorkspaceId, m: Method) -> Target<'_> {
        if host_level(m) {
            Target::host(m)
        } else {
            Target::message(a, m)
        }
    }

    /// Secrets are hidden from every access but `full`, including a custom set that holds all
    /// the capabilities of `full`, and from a device without access.
    #[test]
    fn only_full_sees_secret_files() {
        for preset in PRESETS {
            assert_eq!(
                device(Some(preset)).hides_secrets(),
                preset != AccessPreset::Full,
                "{preset:?}"
            );
        }
        assert!(device(None).hides_secrets());
        let all = AccessPreset::Full.capabilities().unwrap();
        let custom = DeviceAccess::new(
            Some(PairAccess::custom(all).unwrap()),
            BTreeSet::from([ws(A)]),
        );
        assert!(custom.hides_secrets());
    }

    /// Every preset against every catalog method: allowed exactly when the manifest's
    /// `requires` is within the preset, refused without access.
    #[test]
    fn preset_by_method_matrix() {
        let a = ws(A);
        for preset in PRESETS {
            let caps = preset.capabilities().unwrap();
            for m in Method::ALL.iter().copied() {
                let expected = if rights(m).iter().all(|c| caps.contains(*c)) {
                    Ok(Granted)
                } else {
                    Err(Denied::Scope)
                };
                assert_eq!(
                    authorize(&device(Some(preset)), &target(&a, m)),
                    expected,
                    "{preset:?} {m:?}"
                );
            }
        }
        for m in Method::ALL.iter().copied() {
            assert_eq!(
                authorize(&device(None), &target(&a, m)),
                Err(Denied::Revoked),
                "{m:?}"
            );
        }
    }

    /// The table in spec §6, spot-checked per method group so the matrix above is not only
    /// checked against itself.
    #[test]
    fn method_groups_follow_the_preset_table() {
        let a = ws(A);
        let allowed = |p, m| authorize(&device(Some(p)), &target(&a, m)).is_ok();
        let reads = [
            Method::WorkspaceGet,
            Method::TerminalAttach,
            Method::FilesRead,
            Method::GitStatus,
            Method::ChatThreadsList,
            Method::OperationStatus,
        ];
        let work = [
            Method::TerminalInput,
            Method::TerminalCreate,
            Method::FilesCreate,
            Method::GitCommit,
            Method::ChatSend,
            Method::WorkspaceRecent,
            Method::WorkspaceOpen,
        ];
        let full = [Method::GitPush, Method::GitFetch, Method::GitPull];
        for m in reads {
            assert!(PRESETS.iter().all(|p| allowed(*p, m)), "{m:?}");
        }
        for m in work {
            assert!(!allowed(AccessPreset::View, m), "{m:?}");
            assert!(
                allowed(AccessPreset::Work, m) && allowed(AccessPreset::Full, m),
                "{m:?}"
            );
        }
        for m in full {
            assert!(
                !allowed(AccessPreset::Work, m) && allowed(AccessPreset::Full, m),
                "{m:?}"
            );
        }
    }

    #[test]
    fn unshared_workspaces_are_refused_and_host_level_calls_need_none() {
        let b = ws(B);
        let d = device(Some(AccessPreset::Full));
        for m in Method::ALL.iter().copied().filter(|m| !host_level(*m)) {
            assert_eq!(
                authorize(&d, &Target::message(&b, m)),
                Err(Denied::WorkspaceUnshared),
                "{m:?}"
            );
        }
        let none = DeviceAccess::new(PairAccess::preset(AccessPreset::Work), BTreeSet::new());
        assert_eq!(
            authorize(&none, &Target::host(Method::WorkspaceRecent)),
            Ok(Granted)
        );
        assert!(none.capabilities(&ws(A)).is_none());
    }

    #[test]
    fn chat_modes_and_hooks_follow_the_preset() {
        let a = ws(A);
        let create = |mode| Target::message(&a, Method::ChatThreadCreate).with_chat_mode(mode);
        let git = || Target::message(&a, Method::GitPull).with_repository_execution();
        let work = device(Some(AccessPreset::Work));
        assert_eq!(
            authorize(&work, &create(ChatPermissions::ReadOnly)),
            Ok(Granted)
        );
        for mode in [ChatPermissions::Edit, ChatPermissions::Full] {
            assert_eq!(authorize(&work, &create(mode)), Err(Denied::Scope));
        }
        let full = device(Some(AccessPreset::Full));
        assert_eq!(
            authorize(&full, &create(ChatPermissions::Full)),
            Ok(Granted)
        );
        assert_eq!(authorize(&full, &git()), Ok(Granted));
        let mut no_exec: Vec<Capability> = AccessPreset::Full.capabilities().unwrap().into();
        no_exec.retain(|c| *c != Capability::GitExecute);
        let custom = DeviceAccess::new(
            Some(PairAccess::custom(CapabilitySet::try_from(no_exec).unwrap()).unwrap()),
            BTreeSet::from([ws(A)]),
        );
        assert_eq!(authorize(&custom, &git()), Err(Denied::RepositoryExecution));
    }

    #[test]
    fn access_needs_the_partner_key_and_the_attested_pair() {
        let pair_id = PairId::try_from(A.to_string()).unwrap();
        let name = DeviceDisplayName::try_from("x".to_string()).unwrap();
        let peer = |slot| PairPeer {
            slot,
            kind: PairMemberKind::Mobile,
            name: name.clone(),
            last_seen_at: None::<DecimalU64>,
        };
        let state = PairState {
            pair_id,
            account_id: [1; 16],
            epoch: 1,
            created_at: 0,
            me: peer(PairSlot::SHARER),
            partner: peer(PairSlot::VIEWER),
            partner_device_id: None,
            partner_device_fingerprint: Some([7; 32]),
            partner_host_fingerprint: None,
            own_device_fingerprint: None,
            expected_device_confirm: None,
            outgoing: PairAccess::preset(AccessPreset::Work),
            pending_access: None,
            incoming: None,
            version: 1,
            mirror_pending: false,
        };
        let id = Some(pair_id.to_bytes());
        assert!(
            DeviceAccess::from_view(Some(&state), &[7; 32], id, &[])
                .access()
                .is_some()
        );
        assert!(
            DeviceAccess::from_view(Some(&state), &[8; 32], id, &[])
                .access()
                .is_none(),
            "other device"
        );
        assert!(
            DeviceAccess::from_view(Some(&state), &[7; 32], Some([9; 16]), &[])
                .access()
                .is_none(),
            "other pair"
        );
        assert!(
            DeviceAccess::from_view(Some(&state), &[7; 32], None, &[])
                .access()
                .is_none(),
            "unattested"
        );
        assert!(
            DeviceAccess::from_view(None, &[7; 32], id, &[])
                .access()
                .is_none(),
            "no pair"
        );
        let off = PairState {
            outgoing: None,
            pending_access: None,
            ..state
        };
        assert!(
            DeviceAccess::from_view(Some(&off), &[7; 32], id, &[])
                .access()
                .is_none(),
            "access off"
        );
    }

    #[test]
    fn stream_matrix() {
        let opens = vec![
            OpenParams::Directory,
            OpenParams::Terminal(TerminalOpen {
                workspace_id: ws(A),
                pane_id: PaneId::try_from(A.to_string()).unwrap(),
                session_epoch: SessionEpoch::try_from(A.to_string()).unwrap(),
                cols: TerminalDimension::try_from(80).unwrap(),
                rows: TerminalDimension::try_from(24).unwrap(),
                after_seq: None,
            }),
            OpenParams::Chat(ChatOpen {
                workspace_id: ws(A),
                thread_id: ChatThreadId::try_from("a".repeat(32)).unwrap(),
                after: None,
            }),
            OpenParams::FilesWatch(FilesWatchOpen {
                workspace_id: ws(A),
                path: EncodedPathId::try_from("abc_-1".to_string()).unwrap(),
            }),
            OpenParams::Transfer(TransferOpen {
                request_id: lomi_remote_protocol::RequestId::try_from(A.to_string()).unwrap(),
            }),
        ];
        let kinds: Vec<_> = opens.iter().map(OpenParams::kind).collect();
        for k in [
            StreamKind::Directory,
            StreamKind::Terminal,
            StreamKind::Chat,
            StreamKind::FilesWatch,
            StreamKind::Transfer,
        ] {
            assert!(kinds.contains(&k), "{k:?}");
        }
        for open in &opens {
            let t = Target::open(open);
            // Opening observes only, so `view` is enough; without access nothing opens.
            for preset in PRESETS {
                assert_eq!(
                    authorize(&device(Some(preset)), &t),
                    Ok(Granted),
                    "{:?}",
                    open.kind()
                );
            }
            assert_eq!(authorize(&device(None), &t), Err(Denied::Revoked));
        }
    }

    #[test]
    fn error_codes() {
        assert_eq!(Denied::Revoked.code(), ErrorCode::AuthRequired);
        assert_eq!(
            Denied::WorkspaceUnshared.code(),
            ErrorCode::WorkspaceUnshared
        );
        assert_eq!(Denied::Scope.code(), ErrorCode::ScopeDenied);
        assert_eq!(
            Denied::RepositoryExecution.code(),
            ErrorCode::RepositoryExecutionRequired
        );
    }
}
