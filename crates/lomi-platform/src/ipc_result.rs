//! Shared response bindings for additive owner-local methods. Unix sockets and
//! Windows pipes use this same admission logic after authenticating their peer.
use lomi_remote_protocol::{
    HostId, RuntimeId,
    ipc::{self, LocalCall, LocalResult},
};
use std::collections::BTreeSet;

pub(crate) fn matches(
    call: &LocalCall,
    result: &LocalResult,
    host_id: HostId,
    runtime_id: RuntimeId,
) -> Option<bool> {
    use LocalCall as C;
    use LocalResult as R;
    Some(match call {
        C::DoctorReport {} => matches!(result, R::DoctorReport(_)),
        C::OperatorSnapshot {} => matches!(result, R::OperatorSnapshot(snapshot)
            if snapshot.status.host_id == host_id && snapshot.status.runtime_id == runtime_id),
        C::DiagnosticLogs(read) => match result {
            R::DiagnosticLogs(page) => {
                let mut cursor = read.after_sequence.map(|cursor| cursor.0).unwrap_or(0);
                if read.limit == 0
                    || read.limit > 128
                    || page.entries.0.len() > usize::from(read.limit)
                {
                    return Some(false);
                }
                for entry in &page.entries.0 {
                    if entry.sequence.0 <= cursor {
                        return Some(false);
                    }
                    cursor = entry.sequence.0;
                }
                page.next_cursor.0 == cursor && (page.available || page.entries.0.is_empty())
            }
            _ => false,
        },
        C::WorkspaceDetails(read) => matches!(result, R::WorkspaceDetails(details)
            if details.workspace.workspace_id == read.workspace_id
                && std::path::Path::new(details.root_path.as_str()).is_absolute()),
        C::WorkspaceRemovalStatus(read) => matches!(result, R::WorkspaceRemovalStatus(status)
            if status.workspace_id == read.workspace_id && status.validate().is_ok()),
        C::WorkspaceRemove(target) => match result {
            R::Removed(id) => target.workspace_id == *id,
            R::WorkspaceRemovalStatus(status) => {
                status.workspace_id == target.workspace_id
                    && status.validate().is_ok()
                    && matches!(
                        status.phase,
                        ipc::LocalWorkspaceRemovalPhase::Stopping
                            | ipc::LocalWorkspaceRemovalPhase::Uncertain
                    )
            }
            _ => false,
        },
        C::WorkspacePublication(read) => matches!(result, R::WorkspacePublication(publication)
            if publication.host_id == host_id && publication.workspace_id == read.workspace_id),
        C::WorkspaceRename(rename) => matches!(result, R::Workspace(workspace)
            if workspace.workspace_id == rename.workspace_id && workspace.name == rename.name),
        C::WorkspaceLogoSet(set) => matches!(result, R::Workspace(workspace)
            if workspace.workspace_id == set.target.workspace_id),
        C::WorkspaceBindingsRead(read) => match result {
            R::WorkspaceBindings(snapshot) => {
                let requested: BTreeSet<_> = read.import_ids.0.iter().copied().collect();
                let mut returned = BTreeSet::new();
                snapshot.host_id == host_id
                    && snapshot.runtime_id == runtime_id
                    && requested.len() == read.import_ids.0.len()
                    && snapshot.bindings.0.len() == requested.len()
                    && snapshot.bindings.0.iter().all(|binding| {
                        let id = match binding {
                            ipc::WorkspaceBinding::Missing { import_id }
                            | ipc::WorkspaceBinding::Active { import_id, .. }
                            | ipc::WorkspaceBinding::Pending { import_id, .. }
                            | ipc::WorkspaceBinding::Retired { import_id, .. } => *import_id,
                        };
                        requested.contains(&id) && returned.insert(id)
                    })
            }
            _ => false,
        },
        C::ShareAuthorized(consent) | C::UnshareAuthorized(consent) => {
            let sharing = if matches!(call, C::ShareAuthorized(_)) {
                ipc::LocalSharing::Enabled
            } else {
                ipc::LocalSharing::Disabled
            };
            matches!(result, R::Workspace(workspace)
                if consent.expected_host_id == host_id
                    && consent.expected_context.runtime_id == runtime_id
                    && consent.expected_context.workspace_id == consent.workspace_id
                    && workspace.workspace_id == consent.workspace_id
                    && workspace.sharing == sharing)
        }
        C::NativeEditorDispositionRead(read) => {
            matches!(result, R::NativeEditorDisposition(disposition)
            if disposition.operation_id == read.intent_id)
        }
        C::ChatThreads(p) => matches!(result, R::ChatThreads(threads)
            if threads.0.iter().all(|t| t.workspace_id == p.workspace_id)),
        C::ChatStop(p) => matches!(result, R::ChatThread(t) if p.thread_id == t.thread_id),
        C::ChatDelete(_) => matches!(result, R::ChatDeleted {}),
        C::ChatAudit(_) => matches!(result, R::ChatAudit(_)),
        C::DirectStatus {} => matches!(result, R::Direct(_)),
        C::DirectSet(p) => matches!(result, R::Direct(s) if p.enabled == s.enabled),
        C::PairStatus {} | C::HostEvents {} => {
            matches!(result, R::PairStatus(_))
        }
        C::PairTrust(trust) => matches!(result, R::PairStatus(status)
            if status.pair.as_ref().is_some_and(|p| p.pair_id == trust.pair_id)),
        C::PairAccessSet(set) => matches!(result, R::PairStatus(status)
            if status.pair.as_ref().is_some_and(|p| p.outgoing == set.access)),
        C::PairConfirm(c) => matches!(result, R::PairStatus(status)
            if status.pair.as_ref().is_some_and(|p| p.pair_id == c.pair_id && !p.awaiting_confirm)),
        C::Unpair(_) => matches!(result, R::PairStatus(status) if status.pair.is_none()),
        // The redeemed pair waits for the owner's confirmation and already carries its check.
        C::PairRedeem(_) => matches!(result, R::PairStatus(status)
            if status.pair.as_ref().is_some_and(|p| p.awaiting_confirm && p.check.is_some())),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both clients take these answers from here (a Unix-only match once failed every call on
    /// Windows as an invalid frame).
    #[test]
    fn pairing_and_direct_answers_are_matched_for_both_platforms() {
        use lomi_remote_protocol::{AccessPreset, PairAccess, PairStatus, rpc::Confirmed};
        let host = HostId::try_from("c25f73d4-4a06-478a-aef0-85586eaae01f".to_owned()).unwrap();
        let runtime =
            RuntimeId::try_from("664f9f98-8a5c-4ae5-80c1-82c6a5b3d45e".to_owned()).unwrap();
        let status = LocalResult::PairStatus(Box::new(PairStatus {
            pair: None,
            host: None,
        }));
        for call in [
            LocalCall::PairStatus {},
            LocalCall::HostEvents {},
            LocalCall::Unpair(ipc::LocalOperatorIntent {
                operator_intent: Confirmed::Confirmed,
            }),
        ] {
            assert_eq!(matches(&call, &status, host, runtime), Some(true));
        }
        let set = LocalCall::PairAccessSet(lomi_remote_protocol::LocalPairAccessSet {
            access: None,
            operator_intent: Confirmed::Confirmed,
        });
        assert_eq!(
            matches(&set, &status, host, runtime),
            Some(false),
            "an access change answered without a pair"
        );
        assert_eq!(
            matches(&LocalCall::DirectStatus {}, &status, host, runtime),
            Some(false)
        );
        let work = PairAccess::preset(AccessPreset::Work).unwrap();
        let redeem = LocalCall::PairRedeem(lomi_remote_protocol::LocalPairRedeem {
            code: "ABCDEFGH".to_owned().try_into().unwrap(),
            access: work,
            name: "woro-server".to_owned().try_into().unwrap(),
            device: None,
            operator_intent: Confirmed::Confirmed,
        });
        assert_eq!(
            matches(&redeem, &status, host, runtime),
            Some(false),
            "a redeem answered without a pair"
        );
        let pending: PairStatus = serde_json::from_str(
            r#"{"pair": {"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1",
            "me": {"slot": 1, "kind": "host", "name": "woro-server", "lastSeenAt": null},
            "partner": {"slot": 2, "kind": "mobile", "name": "iPhone", "lastSeenAt": null},
            "outgoing": null, "incoming": null, "partnerDeviceFingerprint": null,
            "partnerHostFingerprint": null, "check": "QS0TWNFM", "awaitingConfirm": true}}"#,
        )
        .unwrap();
        let pending = LocalResult::PairStatus(Box::new(pending));
        assert_eq!(matches(&redeem, &pending, host, runtime), Some(true));
    }
}
