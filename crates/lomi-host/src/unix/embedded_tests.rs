//! The Host embedded in a desktop process serves over the desktop's live sessions.
use super::*;
use lomi_platform::unix::LocalClient;
use lomi_remote_protocol::{ipc::*, rpc::*, *};
use lomi_terminal::SpawnProfile;

#[test]
fn an_embedded_host_serves_ipc_and_leaves_the_desktop_sessions_running() {
    // Short: the IPC socket path inside the profile must fit sockaddr_un.
    let dir = std::path::PathBuf::from("/tmp").join(&uuid::Uuid::new_v4().to_string()[..8]);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = std::fs::canonicalize(dir).unwrap();
    let profile = dir.join("host");
    // Host profiles are private (0700), like the desktop's app-data folder.
    std::fs::create_dir(&profile).unwrap();
    std::fs::set_permissions(
        &profile,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let terminals = Arc::new(TerminalService::attended());
    let chat = lomi_chat::engine::Engine::restricted(
        dir.join("chat"),
        lomi_chat::engine::Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(|_| None),
        },
    );
    // A terminal the desktop opened before sharing.
    let (id, epoch) = (
        TerminalSessionId::from_bytes([3; 16]).unwrap(),
        SessionEpoch::from_bytes([4; 16]).unwrap(),
    );
    terminals
        .spawn(
            id,
            epoch,
            &SpawnProfile {
                executable: "/bin/sh".into(),
                args: vec![],
                cwd: dir.clone(),
                environment: vec![("PATH".into(), "/usr/bin:/bin".into())],
                shell_integration: None,
                rows: 24,
                cols: 80,
                history: 0,
            },
        )
        .unwrap();

    let host = start_embedded(EmbeddedConfig {
        profile: profile.clone(),
        terminals: terminals.clone(),
        chat: chat.clone(),
    })
    .unwrap();
    let mut client = LocalClient::connect(&profile).unwrap();
    client.request(LocalCall::Status {}).unwrap();
    let workspace = match client
        .request(LocalCall::WorkspaceAdd(LocalWorkspaceAdd {
            name: LocalProjectName::try_from("shared".to_owned()).unwrap(),
            root_path: LocalRootPath::try_from(dir.to_str().unwrap().to_owned()).unwrap(),
            operator_intent: Confirmed::Confirmed,
        }))
        .unwrap()
        .result
    {
        Ok(LocalResult::Workspace(w)) => w.workspace_id,
        other => panic!("{other:?}"),
    };
    // The desktop's running terminal is recorded, not respawned; a dead one is refused.
    assert!(create(&mut client, &host, workspace, Some((id, epoch))).is_ok());
    let dead = TerminalSessionId::from_bytes([5; 16]).unwrap();
    assert!(create(&mut client, &host, workspace, Some((dead, epoch))).is_err());
    // A new terminal from a remote device is spawned in the app's service.
    assert_eq!(create(&mut client, &host, workspace, None), Ok(()));
    let state = inspect(&mut client, workspace);
    let sessions: Vec<_> = state
        .tabs
        .0
        .iter()
        .filter_map(|tab| match &tab.layout {
            TerminalLayout::Pane { pane } => pane.session.clone(),
            _ => None,
        })
        .collect();
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        (sessions[0].session_id, sessions[0].session_epoch),
        (id, epoch)
    );
    drop(client);
    host.shutdown().unwrap();

    // The Host released its profile and the desktop's sessions are untouched.
    assert!(terminals.child_pid(id).unwrap().is_some());
    assert!(chat.with(|_| Ok(())).is_ok());
    let again = start_embedded(EmbeddedConfig {
        profile,
        terminals: terminals.clone(),
        chat,
    })
    .unwrap();
    drop(again);
    terminals.stop(id).unwrap();
    terminals.stop(sessions[1].session_id).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

fn inspect(client: &mut LocalClient, workspace: WorkspaceId) -> WorkspaceState {
    match client
        .request(LocalCall::WorkspaceInspect(LocalWorkspaceRead {
            workspace_id: workspace,
        }))
        .unwrap()
        .result
    {
        Ok(LocalResult::WorkspaceState(state)) => *state,
        other => panic!("{other:?}"),
    }
}

/// `terminal.create` over owner IPC, adopting `session` when given.
fn create(
    client: &mut LocalClient,
    host: &EmbeddedHost,
    workspace: WorkspaceId,
    session: Option<(TerminalSessionId, SessionEpoch)>,
) -> Result<(), String> {
    let state = inspect(client, workspace);
    let operation_id = OperationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()).unwrap();
    if let Some((id, epoch)) = session {
        host.adopt(operation_id, id, epoch);
    }
    let call = RpcCall::TerminalCreate(TerminalCreateParams {
        mutation: MutationContext {
            operation_id,
            context: state.context.clone(),
            expected_revision: state.domain_revision,
        },
        tab_name: DisplayText::try_from("Terminal".to_owned()).unwrap(),
        profile_id: HostProfileId::try_from("default".to_owned()).unwrap(),
    });
    let response = client
        .request(LocalCall::Rpc(Box::new(RpcRequest {
            v: ApplicationMajor,
            r#type: RequestKind::Request,
            request_id: uuid::Uuid::new_v4()
                .simple()
                .to_string()
                .try_into()
                .unwrap(),
            timeout_ms: TimeoutMs::new(10000).unwrap(),
            call,
        })))
        .map_err(|e| format!("{e:?}"))?;
    match response.result {
        Ok(LocalResult::Rpc(rpc)) => match *rpc {
            RpcResponse::Result { result, .. } => match result.receipt() {
                Some(r) if r.state() == OperationState::Succeeded => Ok(()),
                other => Err(format!("{other:?}")),
            },
            RpcResponse::Error { error, .. } => Err(format!("{error:?}")),
        },
        other => Err(format!("{other:?}")),
    }
}
