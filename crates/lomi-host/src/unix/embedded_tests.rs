//! The Host embedded in a desktop process serves over the desktop's live sessions.
use super::*;
use lomi_platform::unix::LocalClient;
use lomi_remote_protocol::{SessionEpoch, TerminalSessionId};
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
    client.request(LocalCall::Workspaces {}).unwrap();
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
    let _ = std::fs::remove_dir_all(&dir);
}
