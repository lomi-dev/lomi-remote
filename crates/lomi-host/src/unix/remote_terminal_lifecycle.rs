//! The pinned FileRoot mutation and its outcome shapes, shared by local IPC and the device tunnel.
use super::{
    Coordinator,
    shared_owner::{RemoteEffectOutcome, RemoteFilePlan},
};
use lomi_remote_protocol::{Effect, OperationState};

/// Execute one pinned FileRoot mutation through the same revision and identity
/// checks for local IPC and remote workspace requests. The caller supplies the
/// last-moment owner/cancellation fence; this function performs no journaling.
pub(super) fn perform_file_plan(
    coordinator: &Coordinator,
    plan: &RemoteFilePlan,
    expected_source: Option<&lomi_files::desktop::DesktopSourcePrecondition>,
    mut effect_current: impl FnMut(lomi_files::LocalNativeFileCheckPhase) -> bool,
) -> (RemoteEffectOutcome, Option<lomi_files::Error>) {
    use lomi_files::{EntryRef, Error as E};
    use lomi_remote_protocol::{EntryId, FileRevision, OperationResult, rpc::RpcCall};
    let fail = |error: E| {
        let (state, effect) = match error {
            E::Io(kind) if kind != std::io::ErrorKind::PermissionDenied => {
                (OperationState::OutcomeUnknown, Effect::Unknown)
            }
            _ => (OperationState::Failed, Effect::None),
        };
        (
            RemoteEffectOutcome {
                state,
                effect,
                result: None,
                projection: None,
            },
            Some(error),
        )
    };
    let files = match coordinator
        .files
        .get_engine(plan.workspace_id, plan.epoch, &plan.root)
    {
        Ok(files) => files,
        Err(error) => return fail(error),
    };
    // Lock-free fence immediately before the syscall: a competing writer,
    // revoke, unshare, cancellation or deadline stops it. No engine error is
    // blamed on the client for a fence.
    if !effect_current(lomi_files::LocalNativeFileCheckPhase::Progress) {
        return (no_effect_failure(), None);
    }
    let entry = |id: &EntryId| EntryRef::from_bytes(id.to_bytes());
    let mut gate_denied = false;
    let mut check = |phase| {
        if !effect_current(phase) {
            gate_denied = true;
            false
        } else {
            true
        }
    };
    let outcome = match &plan.call {
        RpcCall::FilesCreate(p) => files.create_file_guarded(
            entry(&p.parent_entry_id),
            p.parent_revision.as_str(),
            p.name.as_str().as_bytes(),
            &mut check,
        ),
        RpcCall::FilesMkdir(p) => files.mkdir_guarded(
            entry(&p.parent_entry_id),
            p.parent_revision.as_str(),
            p.name.as_str().as_bytes(),
            &mut check,
        ),
        RpcCall::FilesRename(p) => files.rename_guarded(
            entry(&p.entry_id),
            p.file_revision.as_str(),
            entry(&p.source_parent_id),
            p.source_parent_revision.as_str(),
            entry(&p.target_parent_id),
            p.target_parent_revision.as_str(),
            p.name.as_str().as_bytes(),
            expected_source,
            &mut check,
        ),
        RpcCall::FilesRemove(p) => files
            .remove_guarded(
                entry(&p.entry_id),
                p.file_revision.as_str(),
                entry(&p.parent_entry_id),
                p.parent_revision.as_str(),
                expected_source,
                &mut check,
            )
            .map(|()| lomi_files::Meta {
                entry: entry(&p.entry_id),
                name: Vec::new(),
                kind: lomi_files::Kind::Other,
                size: 0,
                revision: p.file_revision.as_str().to_owned(),
                nlink: 0,
            }),
        _ => return fail(E::Invalid),
    };
    match outcome {
        Ok(meta) => {
            let result = EntryId::from_bytes(meta.entry.to_bytes())
                .ok()
                .zip(FileRevision::try_from(meta.revision).ok())
                .map(|(entry_id, file_revision)| OperationResult::File {
                    entry_id,
                    file_revision,
                });
            // The syscall happened; a result we cannot encode is uncertain
            // bookkeeping, never a replay.
            let Some(result) = result else {
                return fail(E::Io(std::io::ErrorKind::Other));
            };
            (
                RemoteEffectOutcome {
                    state: OperationState::Succeeded,
                    effect: Effect::Committed,
                    result: Some(result),
                    projection: None,
                },
                None,
            )
        }
        Err(_) if gate_denied => (no_effect_failure(), None),
        Err(error) => fail(error),
    }
}

pub(super) fn no_effect_failure() -> RemoteEffectOutcome {
    RemoteEffectOutcome {
        state: OperationState::Failed,
        effect: Effect::None,
        result: None,
        projection: None,
    }
}
