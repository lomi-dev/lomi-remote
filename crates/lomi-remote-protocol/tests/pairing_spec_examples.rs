//! Every `json <Type>` block in docs/specs/pairing.md must decode into that Rust type and
//! re-encode to the same JSON, so the spec examples cannot drift from the contract.
use lomi_remote_protocol::ipc::{LocalRequest, LocalStreamEvent};
use lomi_remote_protocol::tunnel::RpcEnvelope;
use lomi_remote_protocol::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeSet;

fn same<T: DeserializeOwned + Serialize>(name: &str, json: &str) {
    let value: Value =
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{name}: bad JSON: {e}"));
    let typed: T = serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        value,
        "{name}: not canonical"
    );
}

#[test]
fn spec_examples_decode() {
    let spec = include_str!("../../../docs/specs/pairing.md");
    let mut seen = BTreeSet::new();
    let mut lines = spec.lines();
    while let Some(line) = lines.next() {
        let Some(name) = line.strip_prefix("```json ") else {
            continue;
        };
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
        let json = body.join("\n");
        match name {
            "PairAccess" => same::<PairAccess>(name, &json),
            "RemoteError" => same::<RemoteError>(name, &json),
            "PairCodeCreateParams" => same::<PairCodeCreateParams>(name, &json),
            "PairCodeCreateResult" => same::<PairCodeCreateResult>(name, &json),
            "PairCodeExchangeParams" => same::<PairCodeExchangeParams>(name, &json),
            "PairCodeExchangeResult" => same::<PairCodeExchangeResult>(name, &json),
            "PairCodeOpenResult" => same::<PairCodeOpenResult>(name, &json),
            "PairConfirmParams" => same::<PairConfirmParams>(name, &json),
            "PairConfirmResult" => same::<PairConfirmResult>(name, &json),
            "PairConfirmedEvent" => same::<PairConfirmedEvent>(name, &json),
            "PairCodeCancelResult" => same::<PairCodeCancelResult>(name, &json),
            "PairRedeemParams" => same::<PairRedeemParams>(name, &json),
            "PairRedeemResult" => same::<PairRedeemResult>(name, &json),
            "PairGetResult" => same::<PairGetResult>(name, &json),
            "PairAccessPutParams" => same::<PairAccessPutParams>(name, &json),
            "PairAccessPutResult" => same::<PairAccessPutResult>(name, &json),
            "PairDeleteResult" => same::<PairDeleteResult>(name, &json),
            "DeviceRenameParams" => same::<DeviceRenameParams>(name, &json),
            "DeviceRenameResult" => same::<DeviceRenameResult>(name, &json),
            "SessionPairHost" => same::<SessionPairHost>(name, &json),
            "SessionPairSummary" => same::<SessionPairSummary>(name, &json),
            "PairCreatedEvent" => same::<PairCreatedEvent>(name, &json),
            "PairRevokedEvent" => same::<PairRevokedEvent>(name, &json),
            "PairAccessChangedEvent" => same::<PairAccessChangedEvent>(name, &json),
            "AccessChanged" => same::<AccessChanged>(name, &json),
            "RpcEnvelope" => {
                RpcEnvelope::decode(json.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            "WorkspaceRecentResult" => same::<WorkspaceRecentResult>(name, &json),
            "WorkspaceOpenParams" => same::<WorkspaceOpenParams>(name, &json),
            "WorkspaceOpenResult" => same::<WorkspaceOpenResult>(name, &json),
            "LocalRequest" => same::<LocalRequest>(name, &json),
            "LocalPairRedeem" => same::<LocalPairRedeem>(name, &json),
            "LocalPairTrust" => same::<LocalPairTrust>(name, &json),
            "LocalPairAccessSet" => same::<LocalPairAccessSet>(name, &json),
            "PairStatus" => same::<PairStatus>(name, &json),
            "LocalStreamEvent" => same::<LocalStreamEvent>(name, &json),
            "LocalHostEvent" => same::<LocalHostEvent>(name, &json),
            other => panic!("no decoder for spec example type {other}"),
        };
        seen.insert(name);
    }
    // Each endpoint, event and IPC call of the contract has at least one example.
    for required in [
        "PairCodeCreateParams",
        "PairCodeCreateResult",
        "PairCodeExchangeParams",
        "PairCodeExchangeResult",
        "PairCodeOpenResult",
        "PairConfirmParams",
        "PairConfirmResult",
        "PairConfirmedEvent",
        "PairCodeCancelResult",
        "PairRedeemParams",
        "PairRedeemResult",
        "PairGetResult",
        "PairAccessPutParams",
        "PairAccessPutResult",
        "PairDeleteResult",
        "DeviceRenameParams",
        "DeviceRenameResult",
        "SessionPairHost",
        "SessionPairSummary",
        "PairCreatedEvent",
        "PairRevokedEvent",
        "PairAccessChangedEvent",
        "AccessChanged",
        "RpcEnvelope",
        "WorkspaceRecentResult",
        "WorkspaceOpenParams",
        "WorkspaceOpenResult",
        "LocalRequest",
        "LocalPairRedeem",
        "LocalPairTrust",
        "LocalPairAccessSet",
        "PairStatus",
        "LocalStreamEvent",
        "LocalHostEvent",
    ] {
        assert!(
            seen.contains(required),
            "pairing.md lacks a `json {required}` example"
        );
    }
}
