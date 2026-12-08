//! `directory.decodeMessage`: the Host's postcard directory stream message as JSON.

use lomi_remote_core::bridge;
use lomi_remote_protocol::{
    WorkspaceId,
    tunnel::{DirectoryChange, DirectoryMessage, DirectoryUpdate},
};
use serde_json::{Value, json};

const WS: &str = "11111111-1111-4111-8111-111111111111";

fn decode(payload: &[u8]) -> (u8, Value) {
    let out = bridge::call(0, "directory.decodeMessage", b"{}", payload);
    (out[0], serde_json::from_slice(&out[1..]).unwrap())
}

#[test]
fn decodes_a_change_and_refuses_garbage() {
    let message = DirectoryMessage::Change(DirectoryUpdate {
        seq: 3,
        change: DirectoryChange::Removed(WorkspaceId::try_from(WS.to_string()).unwrap()),
    });
    let (status, value) = decode(&message.encode().unwrap());
    assert_eq!(status, 0);
    assert_eq!(
        value,
        json!({"change": {"seq": 3, "change": {"removed": WS}}})
    );
    let (status, error) = decode(&[0xff, 0xff, 0xff]);
    assert_eq!(status, 1);
    assert_eq!(error["code"], "malformed");
}

#[test]
fn a_workspace_carries_the_context_for_rpc_calls() {
    let context = json!({"runtimeId": WS, "runtimeGeneration": "2", "hostAccessEpoch": "3",
        "grantRevision": "4"});
    let workspace = json!({"id": WS, "epoch": WS, "context": context, "name": "app",
        "capabilities": lomi_remote_protocol::CapabilitySet::control_with_workspace_tools(),
        "tabs": [], "terminals": [], "chats": []});
    let message = DirectoryMessage::Change(DirectoryUpdate {
        seq: 1,
        change: DirectoryChange::Workspace(serde_json::from_value(workspace).unwrap()),
    });
    let (status, value) = decode(&message.encode().unwrap());
    assert_eq!(status, 0);
    assert_eq!(value["change"]["change"]["workspace"]["context"], context);
}

#[test]
fn a_workspace_carries_its_chat_sessions() {
    let context = json!({"runtimeId": WS, "runtimeGeneration": "2", "hostAccessEpoch": "3",
        "grantRevision": "4"});
    let chats = json!([{"threadId": "0123456789abcdef0123456789abcdef", "title": "plan",
        "provider": "claude", "model": "m", "mode": "edit", "state": "Generating",
        "lastActivityAt": 1795000000000u64}]);
    let workspace = json!({"id": WS, "epoch": WS, "context": context, "name": "app",
        "capabilities": lomi_remote_protocol::CapabilitySet::control_with_workspace_tools(),
        "tabs": [], "terminals": [], "chats": chats});
    let message = DirectoryMessage::Change(DirectoryUpdate {
        seq: 1,
        change: DirectoryChange::Workspace(serde_json::from_value(workspace).unwrap()),
    });
    let (status, value) = decode(&message.encode().unwrap());
    assert_eq!(status, 0);
    assert_eq!(value["change"]["change"]["workspace"]["chats"], chats);
}

#[test]
fn a_workspace_carries_its_logo() {
    let context = json!({"runtimeId": WS, "runtimeGeneration": "2", "hostAccessEpoch": "3",
        "grantRevision": "4"});
    let sha = "ab".repeat(32);
    for logo in [
        json!({"image": {"sha256": sha, "mime": "image/png", "size": 12}}),
        json!({"github": {"owner": "acme"}}),
    ] {
        let workspace = json!({"id": WS, "epoch": WS, "context": context, "name": "app",
            "capabilities": lomi_remote_protocol::CapabilitySet::control_with_workspace_tools(),
            "tabs": [], "terminals": [], "chats": [], "logo": logo});
        let message = DirectoryMessage::Change(DirectoryUpdate {
            seq: 1,
            change: DirectoryChange::Workspace(serde_json::from_value(workspace).unwrap()),
        });
        let (status, value) = decode(&message.encode().unwrap());
        assert_eq!(status, 0);
        assert_eq!(value["change"]["change"]["workspace"]["logo"], logo);
    }
}
