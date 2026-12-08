//! On-device directory on fixtures: merge, sealing, tamper, AD binding, versions, logout. No network.

use lomi_remote_core::directory::{Directory, Effect, Error, Key, NONCE_LEN};
use lomi_remote_core::json;
use lomi_remote_core::session::{SessionOutcome, parse_session_response};
use lomi_remote_core::tunnel::unhex;
use serde_json::Value;

const ACC: &str = "acc-1";
const DEV: &str = "dev-1";
const EP1: &str = "11111111-1111-4111-8111-111111111111";
const EP2: &str = "22222222-2222-4222-8222-222222222222";
const N: [u8; NONCE_LEN] = [7; NONCE_LEN];
const PAIR: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";
const FP1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const FP2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// A directory that trusts the pair whose Host key is `FP1` (its id is learned from the first
/// server entry that carries that key).
fn paired() -> Directory {
    let mut d = Directory::new(ACC, DEV);
    d.trust_pair(PAIR, 1, unhex::<32>(FP1), None).unwrap();
    d
}

fn key(id: u32, b: u8) -> Key {
    Key::new(id, [b; 32])
}

fn host(id: &str, epoch: u64, generation: u64, online: bool, ws: &[&str]) -> String {
    let ws: Vec<String> = ws
        .iter()
        .map(|w| format!(r#"{{"workspaceId":"{w}","workspaceEpoch":"{EP1}"}}"#))
        .collect();
    format!(
        r#"{{"hostId":"{id}","hostFingerprint":"{FP1}","online":{online},"accessEpoch":"{epoch}","runtimeGeneration":"{generation}","workspaces":[{}]}}"#,
        ws.join(",")
    )
}

fn pair_json(id: &str) -> String {
    format!(
        r#""pair":{{"pairId":"{id}","epoch":"1","you":2,"partner":{{"slot":1,"kind":"host","name":"woro-server","lastSeenAt":null}}}},"#
    )
}

fn session(
    account: &str,
    device: &str,
    hosts: &[String],
) -> lomi_remote_core::session::SessionResponse {
    session_with(account, device, &pair_json(PAIR), hosts)
}

fn session_with(
    account: &str,
    device: &str,
    pair: &str,
    hosts: &[String],
) -> lomi_remote_core::session::SessionResponse {
    let dev = match device {
        "revoked" => r#"{"state":"revoked"}"#.to_owned(),
        d => format!(r#"{{"state":"registered","deviceId":"{d}"}}"#),
    };
    let body = format!(
        r#"{{"account":{{"id":"{account}"}},"sessionExpiresAt":1795000000000,"relay":{{"token":"t","expiresAt":1795000000000}},{pair}"hosts":[{}],"device":{dev}}}"#,
        hosts.join(",")
    );
    match parse_session_response(200, body.as_bytes()).unwrap() {
        SessionOutcome::Full(r) => *r,
        SessionOutcome::Degraded { .. } => panic!("degraded"),
    }
}

fn event(data: &str) -> lomi_remote_core::json::Object {
    match json::parse(data).unwrap() {
        Value::Object(o) => o,
        _ => panic!(),
    }
}

fn loaded() -> Directory {
    let mut d = paired();
    let r = session(ACC, DEV, &[host("h1", 1, 1, false, &["a", "b"])]);
    assert_eq!(d.apply_session(&r), Ok(Effect::Changed));
    d
}

#[test]
fn session_merge_is_authoritative_and_monotonic() {
    let mut d = loaded();
    assert_eq!(d.hosts().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["h1"]);
    // Same data again: nothing to store.
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[host("h1", 1, 1, false, &["a", "b"])])),
        Ok(Effect::Unchanged)
    );
    // Newer generation wins; a stale entry (older generation) is ignored; another Host is not listed.
    let r = session(
        ACC,
        DEV,
        &[host("h1", 1, 5, true, &["a"]), host("h3", 1, 1, true, &[])],
    );
    assert_eq!(d.apply_session(&r), Ok(Effect::Changed));
    assert!(d.host("h3").is_none());
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[host("h1", 1, 4, false, &[])])),
        Ok(Effect::Unchanged)
    );
    assert!(d.host("h1").unwrap().online);
    assert_eq!(d.host("h1").unwrap().runtime_generation, 5);
    // The server dropping the Host removes it.
    d.apply_session(&session(ACC, DEV, &[])).unwrap();
    assert!(d.host("h1").is_none());
    // Newer epoch with lower generation wins (generation restarts per epoch).
    d.apply_session(&session(ACC, DEV, &[host("h1", 4, 1, false, &["x"])]))
        .unwrap();
    assert_eq!(d.host("h1").unwrap().access_epoch, 4);
}

#[test]
fn session_for_other_account_or_device_is_refused_and_changes_nothing() {
    let mut d = loaded();
    let before = d.clone();
    assert_eq!(
        d.apply_session(&session("acc-2", DEV, &[])),
        Err(Error::Mismatch)
    );
    assert_eq!(
        d.apply_session(&session(ACC, "dev-2", &[])),
        Err(Error::Mismatch)
    );
    assert_eq!(d, before);
}

#[test]
fn events_presence_inventory_revoke() {
    let mut d = loaded();
    let p = |h: &str, e: u64, g: u64, on: bool| {
        event(&format!(
            r#"{{"hostId":"{h}","online":{on},"accessEpoch":"{e}","runtimeGeneration":"{g}"}}"#
        ))
    };
    assert_eq!(
        d.apply_event("presence", &p("h1", 1, 2, true)),
        Ok(Effect::Changed)
    );
    assert!(d.host("h1").unwrap().online);
    // Out of order (older generation) and unknown Host: ignored.
    assert_eq!(
        d.apply_event("presence", &p("h1", 1, 1, false)),
        Ok(Effect::Unchanged)
    );
    assert_eq!(
        d.apply_event("presence", &p("zz", 1, 1, true)),
        Ok(Effect::Unchanged)
    );
    assert_eq!(
        d.apply_event("presence", &event(r#"{"hostId":"h1"}"#)),
        Err(Error::Malformed)
    );
    // Inventory snapshot adds a Host and a workspace.
    let inv = event(&format!(
        r#"{{"hosts":[{},{}]}}"#,
        host("h1", 1, 2, true, &["a", "b", "c"]),
        host("h4", 1, 1, true, &[])
    ));
    assert_eq!(
        d.apply_event("inventory.changed", &inv),
        Ok(Effect::Changed)
    );
    assert_eq!(d.host("h1").unwrap().workspaces.len(), 3);
    // Only the pair partner is listed.
    assert!(d.host("h2").is_none() && d.host("h4").is_none());
    // Host revoked at epoch 1: removed, and an old snapshot cannot bring it back.
    assert_eq!(
        d.apply_event(
            "host.revoked",
            &event(r#"{"hostId":"h1","accessEpoch":"1"}"#)
        ),
        Ok(Effect::Changed)
    );
    assert!(d.host("h1").is_none());
    d.apply_session(&session(ACC, DEV, &[host("h1", 1, 9, true, &[])]))
        .unwrap();
    assert!(d.host("h1").is_none());
    d.apply_session(&session(ACC, DEV, &[host("h1", 2, 1, true, &[])]))
        .unwrap();
    assert!(d.host("h1").is_some());
    assert_eq!(
        d.apply_event("terminal.output", &event("{}")),
        Ok(Effect::Unchanged)
    );
}

#[test]
fn seal_open_roundtrip_is_deterministic() {
    let d = loaded();
    let k = key(1, 9);
    let blob = d.seal(&k, N).unwrap();
    assert_eq!(blob, d.seal(&k, N).unwrap());
    assert_eq!(Directory::open(&blob, ACC, DEV, &[k], 0), Ok(d.clone()));
    // Revocation tombstones survive a round trip.
    let mut d = d;
    d.apply_event(
        "host.revoked",
        &event(r#"{"hostId":"h1","accessEpoch":"3"}"#),
    )
    .unwrap();
    let k = key(1, 9);
    let again = Directory::open(&d.seal(&k, N).unwrap(), ACC, DEV, &[k], 0).unwrap();
    assert_eq!(again, d);
}

#[test]
fn tamper_and_wrong_binding_are_rejected() {
    let d = loaded();
    let k = key(1, 9);
    let blob = d.seal(&k, N).unwrap();
    let open = |b: &[u8], a: &str, dv: &str, keys: &[Key]| Directory::open(b, a, dv, keys, 0);
    for i in 0..blob.len() {
        let mut t = blob.clone();
        t[i] ^= 1;
        assert!(open(&t, ACC, DEV, &[key(1, 9)]).is_err(), "byte {i}");
    }
    assert_eq!(
        open(&blob[..blob.len() - 1], ACC, DEV, &[key(1, 9)]),
        Err(Error::Auth)
    );
    assert_eq!(
        open(&blob[..10], ACC, DEV, &[key(1, 9)]),
        Err(Error::BadFormat)
    );
    assert_eq!(open(&blob, "acc-2", DEV, &[key(1, 9)]), Err(Error::Auth));
    assert_eq!(open(&blob, ACC, "dev-2", &[key(1, 9)]), Err(Error::Auth));
    assert_eq!(open(&blob, ACC, DEV, &[key(1, 8)]), Err(Error::Auth));
    assert_eq!(open(&blob, ACC, DEV, &[key(2, 9)]), Err(Error::NoKey));
    // Length-prefixed AD: moving a byte between account and device does not collide.
    let b2 = Directory::new("ab", "c").seal(&k, N).unwrap();
    assert_eq!(open(&b2, "a", "bc", &[key(1, 9)]), Err(Error::Auth));
}

#[test]
fn version_mismatch_is_reported_before_decrypting() {
    let k = key(1, 9);
    let mut blob = loaded().seal(&k, N).unwrap();
    blob[4] = 9;
    assert_eq!(
        Directory::open(&blob, ACC, DEV, &[k], 0),
        Err(Error::Version(9))
    );
}

#[test]
fn key_rotation_reads_old_then_reseals_with_new() {
    let d = loaded();
    let blob = d.seal(&key(1, 9), N).unwrap();
    let keys = [key(2, 5), key(1, 9)];
    let opened = Directory::open(&blob, ACC, DEV, &keys, 0).unwrap();
    let blob2 = opened.seal(&keys[0], [8; NONCE_LEN]).unwrap();
    // Old key retired: the new blob opens with the new key only, the old blob is refused.
    assert_eq!(Directory::open(&blob2, ACC, DEV, &[key(2, 5)], 2), Ok(d));
    assert_eq!(
        Directory::open(&blob, ACC, DEV, &[key(1, 9)], 2),
        Err(Error::Stale)
    );
}

#[test]
fn after_logout_the_directory_is_unreadable() {
    let mut d = loaded();
    let blob = d.seal(&key(1, 9), N).unwrap();
    assert!(Directory::open(&blob, ACC, DEV, &[key(1, 9)], 0).is_ok());

    d.wipe();
    assert!(d.is_wiped() && d.hosts().next().is_none());
    assert_eq!(d.seal(&key(1, 9), N), Err(Error::Wiped));
    assert_eq!(d.apply_session(&session(ACC, DEV, &[])), Err(Error::Wiped));
    // Platform destroyed the key: no key, then even a surviving copy of the old key is refused.
    assert_eq!(Directory::open(&blob, ACC, DEV, &[], 2), Err(Error::Stale));
    assert_eq!(Directory::open(&blob, ACC, DEV, &[], 0), Err(Error::NoKey));
    assert_eq!(
        Directory::open(&blob, ACC, DEV, &[key(1, 9)], 2),
        Err(Error::Stale)
    );
}

#[test]
fn revoke_events_and_revoked_device_wipe() {
    let mut d = loaded();
    assert_eq!(d.apply_event("revoked", &event("{}")), Ok(Effect::Revoked));
    assert!(d.is_wiped());
    let mut d = loaded();
    assert_eq!(
        d.apply_session(&session(ACC, "revoked", &[])),
        Ok(Effect::Revoked)
    );
    assert!(d.is_wiped() && d.hosts().next().is_none());
}

#[test]
fn names_survive_snapshots_and_offline_hosts_keep_workspaces() {
    let mut d = loaded();
    assert!(
        d.set_host_name("h1", "Mac")
            && !d.set_host_name("h1", "Mac")
            && !d.set_host_name("zz", "x")
    );
    assert!(d.set_workspace_name("h1", "a", "lomi") && !d.set_workspace_name("h1", "nope", "x"));
    // A nameless snapshot (what the server sends) keeps names; h1 goes offline with no workspaces listed.
    let r = session(ACC, DEV, &[host("h1", 1, 2, false, &[])]);
    assert_eq!(d.apply_session(&r), Ok(Effect::Changed));
    let h1 = d.host("h1").unwrap();
    assert_eq!(h1.name.as_deref(), Some("Mac"));
    assert!(!h1.online && h1.workspaces.len() == 2);
    assert_eq!(h1.workspaces[0].name.as_deref(), Some("lomi"));
    // Back online with workspace "a" gone and "c" new: the online list is authoritative.
    d.apply_session(&session(ACC, DEV, &[host("h1", 1, 3, true, &["b", "c"])]))
        .unwrap();
    let ids: Vec<_> = d
        .host("h1")
        .unwrap()
        .workspaces
        .iter()
        .map(|w| w.id.as_str())
        .collect();
    assert_eq!(ids, ["b", "c"]);
    // Names and epochs round-trip through the sealed blob.
    let k = key(1, 9);
    let back = Directory::open(&d.seal(&k, N).unwrap(), ACC, DEV, &[key(1, 9)], 0).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.host("h1").unwrap().name.as_deref(), Some("Mac"));
}

#[test]
fn workspace_epoch_is_identity_not_order() {
    let ws = |epoch: &str| {
        format!(
            r#"{{"hostId":"h1","hostFingerprint":"{FP1}","online":true,"accessEpoch":"1","runtimeGeneration":"1","workspaces":[{{"workspaceId":"w","workspaceEpoch":"{epoch}"}}]}}"#
        )
    };
    let mut d = paired();
    d.apply_session(&session(ACC, DEV, &[ws(EP1)])).unwrap();
    d.set_workspace_name("h1", "w", "keep");
    // Same epoch: name kept, nothing to store.
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[ws(EP1)])),
        Ok(Effect::Unchanged)
    );
    assert_eq!(
        d.host("h1").unwrap().workspaces[0].name.as_deref(),
        Some("keep")
    );
    // Another epoch (either direction): the workspace was replaced, its cached name is dropped.
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[ws(EP2)])),
        Ok(Effect::Changed)
    );
    let w = &d.host("h1").unwrap().workspaces[0];
    assert_eq!((w.epoch.as_str(), w.name.as_deref()), (EP2, None));
    d.apply_session(&session(ACC, DEV, &[ws(EP1)])).unwrap();
    assert_eq!(d.host("h1").unwrap().workspaces[0].epoch, EP1);
}

const VECTORS: &str = include_str!("../test-vectors/relay-frames.json");

/// (event name, data) of a vendored relay vector: type byte 0x03 then the JSON object.
fn vector_event(name: &str) -> (String, lomi_remote_core::json::Object) {
    let d: Value = serde_json::from_str(VECTORS).unwrap();
    let v = d["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    let hex = v["hex"].as_str().unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes[0], 0x03);
    let Value::Object(o) = json::parse(std::str::from_utf8(&bytes[1..]).unwrap()).unwrap() else {
        panic!()
    };
    (
        o["name"].as_str().unwrap().to_owned(),
        o["data"].as_object().unwrap().clone(),
    )
}

const H1: &str = "11111111-1111-4111-8111-111111111111";
const H2: &str = "22222222-2222-4222-8222-222222222222";

#[test]
fn server_link_events_from_vectors() {
    let mut d = paired();
    let apply = |d: &mut Directory, n: &str| {
        let (name, data) = vector_event(n);
        d.apply_event(&name, &data)
    };
    // The vectors carry no key, so the partner id (H1) is learned from a session first.
    d.apply_session(&session(ACC, DEV, &[host(H1, 3, 7, true, &[])]))
        .unwrap();
    // Full snapshot with `seq`: H1 online with a workspace; H2 (offline, not the partner) is not listed.
    assert_eq!(
        apply(&mut d, "event-inventory-changed"),
        Ok(Effect::Changed)
    );
    assert_eq!(d.host(H1).unwrap().workspaces[0].epoch, EP1);
    assert!(d.host(H2).is_none());
    assert_eq!(
        apply(&mut d, "event-inventory-changed"),
        Ok(Effect::Unchanged)
    );
    // presence {H1 offline, epoch 3, generation 7} equals the snapshot's stamp: availability only.
    assert_eq!(apply(&mut d, "event-presence"), Ok(Effect::Changed));
    assert!(!d.host(H1).unwrap().online);
    assert_eq!(d.host(H1).unwrap().workspaces.len(), 1);
    // host.revoked {seq, hostId, accessEpoch 3}: removed; the same epoch cannot come back.
    assert_eq!(
        apply(&mut d, "event-host-revoked-device"),
        Ok(Effect::Changed)
    );
    assert!(d.host(H1).is_none());
    assert_eq!(
        apply(&mut d, "event-inventory-changed"),
        Ok(Effect::Unchanged)
    );
    assert!(d.host(H1).is_none() && d.host(H2).is_none());
    // device.revoked is for Hosts: no effect here. authority.fresh too.
    assert_eq!(apply(&mut d, "event-device-revoked"), Ok(Effect::Unchanged));
    assert_eq!(
        apply(&mut d, "event-authority-fresh"),
        Ok(Effect::Unchanged)
    );
    // revoked {seq}: wipe.
    assert_eq!(apply(&mut d, "event-revoked"), Ok(Effect::Revoked));
    assert!(d.is_wiped());
}

#[test]
fn ready_state_is_availability_only() {
    let mut d = paired();
    d.apply_session(&session(ACC, DEV, &[host("h1", 3, 7, true, &["a"])]))
        .unwrap();
    d.set_host_name("h1", "Mac");
    let state = |hosts: &str| event(&format!(r#"{{"hosts":[{hosts}]}}"#));
    let e = |id: &str, on: bool, ep: u32, g: u32| {
        format!(
            r#"{{"hostId":"{id}","online":{on},"accessEpoch":"{ep}","runtimeGeneration":"{g}"}}"#
        )
    };
    // h1 went offline; h3 is new but not the partner: not listed.
    let s = state(&format!("{},{}", e("h1", false, 3, 8), e("h3", true, 1, 1)));
    assert_eq!(d.apply_ready_state(&s), Ok(Effect::Changed));
    let h1 = d.host("h1").unwrap();
    assert!(!h1.online && h1.workspaces.len() == 1 && h1.name.as_deref() == Some("Mac"));
    assert!(d.host("h3").is_none());
    assert_eq!(d.apply_ready_state(&s), Ok(Effect::Unchanged));
    // A stale READY (older generation) does not move h1 back; malformed leaves the directory alone.
    let before = d.clone();
    assert_eq!(
        d.apply_ready_state(&state(&e("h1", true, 3, 2))),
        Ok(Effect::Unchanged)
    );
    assert!(!d.host("h1").unwrap().online);
    let mut d2 = before.clone();
    assert_eq!(
        d2.apply_ready_state(&event(r#"{"hosts":[{"hostId":"h1"}]}"#)),
        Err(Error::Malformed)
    );
    assert_eq!(d2, before);
    // h1 no longer published: removed.
    assert_eq!(d.apply_ready_state(&state("")), Ok(Effect::Changed));
    assert!(d.host("h1").is_none());
}

#[test]
fn v1_blob_is_refused_by_version() {
    let k = key(1, 9);
    let mut blob = loaded().seal(&k, N).unwrap();
    assert_eq!(blob[4], 2);
    blob[4] = 1;
    assert_eq!(
        Directory::open(&blob, ACC, DEV, &[k], 0),
        Err(Error::Version(1))
    );
}

// ---- Host key (pairing: the server never sets or replaces it) ----

fn fp_host(id: &str, fp: &str) -> String {
    host(id, 1, 1, true, &[]).replace(FP1, fp)
}

/// An entry without `hostFingerprint`.
fn bare_host(id: &str) -> String {
    host(id, 1, 1, true, &[]).replace(&format!(r#""hostFingerprint":"{FP1}","#), "")
}

fn inventory(hosts: &[String]) -> lomi_remote_core::json::Object {
    event(&format!(r#"{{"hosts":[{}]}}"#, hosts.join(",")))
}

fn pin(d: &Directory, id: &str) -> (Option<String>, bool) {
    let (fp, m) = d.host_pin(id);
    (fp.map(|f| lomi_remote_core::tunnel::hex(&f)), m)
}

#[test]
fn trusted_key_is_quiet_and_a_different_server_value_is_pending_never_adopted() {
    let mut d = paired();
    // No Host entry yet: the id is unknown, nothing to report.
    assert_eq!(pin(&d, "h1"), (None, false));
    // An entry without a key does not teach the id.
    d.apply_session(&session(ACC, DEV, &[bare_host("h1")]))
        .unwrap();
    assert!(d.hosts().next().is_none());
    // The entry with the trusted key does.
    d.apply_event("inventory.changed", &inventory(&[fp_host("h1", FP1)]))
        .unwrap();
    assert_eq!(pin(&d, "h1"), (Some(FP1.into()), false));
    // Equal again: nothing to store.
    assert_eq!(
        d.apply_event("inventory.changed", &inventory(&[fp_host("h1", FP1)])),
        Ok(Effect::Unchanged)
    );
    // A report without the field does not touch the key.
    assert_eq!(
        d.apply_event("inventory.changed", &inventory(&[bare_host("h1")])),
        Ok(Effect::Unchanged)
    );
    // Different: not adopted, flagged, `changed` emitted once.
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)])),
        Ok(Effect::Changed)
    );
    assert_eq!(pin(&d, "h1"), (Some(FP1.into()), true));
    assert_eq!(d.pending_fingerprint("h1"), unhex::<32>(FP2));
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)])),
        Ok(Effect::Unchanged)
    );
    // The Host dropping out of a snapshot and coming back with another key stays pending.
    d.apply_session(&session(ACC, DEV, &[])).unwrap();
    d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap();
    assert_eq!(pin(&d, "h1"), (Some(FP1.into()), true));
    // Reporting the trusted value again clears the mismatch.
    assert_eq!(
        d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP1)])),
        Ok(Effect::Changed)
    );
    assert_eq!(pin(&d, "h1"), (Some(FP1.into()), false));
}

#[test]
fn without_a_pair_or_when_the_server_ends_it_no_host_is_listed() {
    // No pair: the server's Host entries are not adopted.
    let mut d = Directory::new(ACC, DEV);
    d.apply_session(&session(ACC, DEV, &[host("h1", 1, 1, true, &[])]))
        .unwrap();
    assert!(d.hosts().next().is_none() && d.pair().is_none());
    assert_eq!(pin(&d, "h1"), (None, false));
    // A pair without a verified key lists nothing either.
    let mut d = Directory::new(ACC, DEV);
    d.trust_pair(PAIR, 1, None, None).unwrap();
    d.apply_session(&session(ACC, DEV, &[host("h1", 1, 1, true, &[])]))
        .unwrap();
    assert!(d.hosts().next().is_none());
    // The server reporting no pair, or another one, ends ours.
    for pair in [
        String::new(),
        pair_json("6c1f7d2b-9a3e-4d4c-8b8f-2e3d4c5b6a71"),
    ] {
        let mut d = loaded();
        assert!(d.hosts().next().is_some());
        let r = session_with(ACC, DEV, &pair, &[host("h1", 1, 1, true, &[])]);
        assert_eq!(d.apply_session(&r), Ok(Effect::PairRevoked));
        assert!(d.hosts().next().is_none() && d.pair().is_none());
    }
    // `pair.revoked` for our pair ends it; for another it is ignored.
    let mut d = loaded();
    assert_eq!(
        d.apply_event(
            "pair.revoked",
            &event(r#"{"pairId":"6c1f7d2b-9a3e-4d4c-8b8f-2e3d4c5b6a71"}"#)
        ),
        Ok(Effect::Unchanged)
    );
    assert_eq!(
        d.apply_event("pair.revoked", &event(&format!(r#"{{"pairId":"{PAIR}"}}"#))),
        Ok(Effect::PairRevoked)
    );
    assert!(d.hosts().next().is_none() && d.pair().is_none());
}

#[test]
fn the_pair_and_a_pending_key_are_sealed_and_blobs_without_a_pair_open_unpaired() {
    let old = Directory::new(ACC, DEV).seal(&key(1, 9), N).unwrap(); // no pair: the old plaintext shape
    let mut d = loaded();
    d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap();
    let blob = d.seal(&key(1, 9), N).unwrap();
    let back = Directory::open(&blob, ACC, DEV, &[key(1, 9)], 0).unwrap();
    assert_eq!(back, d);
    assert_eq!(pin(&back, "h1"), (Some(FP1.into()), true));
    assert_eq!(back.pair().unwrap().pair_id, PAIR);
    let mut back = Directory::open(&old, ACC, DEV, &[key(1, 9)], 0).unwrap();
    assert!(back.pair().is_none());
    assert_eq!(pin(&back, "h1"), (None, false));
    // The server's value is not pinned by the next session.
    back.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap();
    assert_eq!(pin(&back, "h1"), (None, false));
    assert!(back.hosts().next().is_none());
}

#[test]
fn host_bundle_counts_as_its_fingerprint_and_must_agree_with_hostfingerprint() {
    use lomi_remote_crypto::{Identity, Role};
    let id = Identity::generate([1; 16], [2; 16], Role::Host, 1).unwrap();
    let b = id.public_bundle();
    let fp = lomi_remote_core::tunnel::hex(&b.bundle.fingerprint().unwrap());
    let with = |extra: String| bare_host("h1").replacen('{', &format!("{{{extra},"), 1);
    let bundle = format!(r#""hostBundle":{}"#, serde_json::to_string(&b).unwrap());
    let mut d = Directory::new(ACC, DEV);
    d.trust_pair(PAIR, 1, unhex::<32>(&fp), None).unwrap();
    d.apply_session(&session(ACC, DEV, &[with(bundle.clone())]))
        .unwrap();
    assert_eq!(pin(&d, "h1"), (Some(fp.clone()), false));
    let both = with(format!(r#""hostFingerprint":"{FP1}",{bundle}"#));
    let body = format!(
        r#"{{"account":{{"id":"{ACC}"}},"sessionExpiresAt":1795000000000,"relay":{{"token":"t","expiresAt":1795000000000}},"hosts":[{both}],"device":{{"state":"registered","deviceId":"{DEV}"}}}}"#
    );
    assert!(parse_session_response(200, body.as_bytes()).is_err());
}

fn host_directory(epoch: &str, chats: Value, terminals: Value, change: bool) -> Vec<u8> {
    use lomi_remote_protocol::tunnel::{DirectoryChange, DirectoryMessage, DirectoryUpdate};
    let ctx = serde_json::json!({"runtimeId": EP1, "runtimeGeneration": "1",
        "hostAccessEpoch": "1", "grantRevision": "1"});
    let ws: lomi_remote_protocol::tunnel::DirectoryWorkspace = serde_json::from_value(
        serde_json::json!({"id": EP2, "epoch": epoch, "context": ctx, "name": "app",
            "capabilities": lomi_remote_protocol::CapabilitySet::control_with_workspace_tools(),
            "tabs": [], "terminals": terminals, "chats": chats,
            "logo": {"github": {"owner": "acme"}}}),
    )
    .unwrap();
    let m = if change {
        DirectoryMessage::Change(DirectoryUpdate {
            seq: 1,
            change: DirectoryChange::Workspace(ws),
        })
    } else {
        DirectoryMessage::Snapshot(lomi_remote_protocol::tunnel::DirectorySnapshot {
            seq: 0,
            host: serde_json::from_value(
                serde_json::json!({"name": "h", "platform": "p", "version": "v"}),
            )
            .unwrap(),
            workspaces: vec![ws],
        })
    };
    m.encode().unwrap()
}

#[test]
fn host_chat_sessions_are_cached_sealed_and_follow_the_workspace_epoch() {
    let chat = serde_json::json!([{"threadId": "0123456789abcdef0123456789abcdef", "title": "plan", "provider": "claude",
        "model": "m", "mode": "read-only", "state": "Generating", "lastActivityAt": 1795000000000u64}]);
    let term = serde_json::json!([{"paneId": EP1, "tabId": EP2, "title": "sh", "state": "running",
        "sessionEpoch": EP1, "lastActivityAt": 1795000000000u64}]);
    let ws = format!(r#"{{"workspaceId":"{EP2}","workspaceEpoch":"{EP1}"}}"#);
    let body = format!(
        r#"{{"hostId":"h1","hostFingerprint":"{FP1}","online":true,"accessEpoch":"1","runtimeGeneration":"1","workspaces":[{ws}]}}"#
    );
    let mut d = paired();
    d.apply_session(&session(ACC, DEV, std::slice::from_ref(&body)))
        .unwrap();
    assert_eq!(
        d.apply_host_directory(
            "h1",
            &host_directory(EP1, chat.clone(), term.clone(), false)
        ),
        Ok(true)
    );
    assert_eq!(
        d.apply_host_directory("h1", &host_directory(EP1, chat.clone(), term.clone(), true)),
        Ok(false)
    );
    // another epoch is not this workspace: ignored until the server snapshot brings it
    assert_eq!(
        d.apply_host_directory(
            "h1",
            &host_directory(EP2, serde_json::json!([]), serde_json::json!([]), true)
        ),
        Ok(false)
    );
    // a server snapshot with the same epoch keeps the chats
    d.apply_session(&session(ACC, DEV, &[body])).unwrap();
    let h = d.hosts().next().unwrap();
    assert_eq!(h.workspaces[0].chats.len(), 1);
    assert_eq!(h.workspaces[0].chats[0].title.as_str(), "plan");
    assert_eq!(h.workspaces[0].terminals[0].title.as_str(), "sh");
    assert!(h.workspaces[0].logo.is_some());
    // sealed and reopened, the list renders from memory
    let k = key(1, 9);
    let again = Directory::open(&d.seal(&k, N).unwrap(), ACC, DEV, &[k], 0).unwrap();
    assert_eq!(again, d);
    // the Host dropping the chats clears them
    assert_eq!(
        d.apply_host_directory(
            "h1",
            &host_directory(EP1, serde_json::json!([]), term, true)
        ),
        Ok(true)
    );
    assert!(d.hosts().next().unwrap().workspaces[0].chats.is_empty());
    // terminals are cleared the same way
    assert_eq!(
        d.apply_host_directory(
            "h1",
            &host_directory(EP1, serde_json::json!([]), serde_json::json!([]), true)
        ),
        Ok(true)
    );
    assert!(d.hosts().next().unwrap().workspaces[0].terminals.is_empty());
    assert_eq!(d.apply_host_directory("h1", &[0xff]), Err(Error::Malformed));
}

// Regression for audit H3-2 (inverts poc/H3-2): a wipe keeps the pair (and so the Host key), so
// the next session cannot adopt whatever the server reports; a different value stays pending.
#[test]
fn the_pair_survives_a_wipe_and_a_new_server_key_stays_pending() {
    let mut d = loaded();
    d.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap(); // pending in the old directory, dropped by the wipe
    d.wipe();
    assert!(d.hosts().next().is_none());
    // the next login: a new directory that takes the retained pair
    let mut next = Directory::new(ACC, DEV).with_pair(d.retained_pair().cloned());
    next.apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap();
    assert_eq!(pin(&next, "h1"), (Some(FP1.into()), true), "not adopted");
    assert_eq!(next.pending_fingerprint("h1"), unhex(FP2));
    // without the retained pair the server's Host is not listed at all
    let mut fresh = Directory::new(ACC, DEV);
    fresh
        .apply_session(&session(ACC, DEV, &[fp_host("h1", FP2)]))
        .unwrap();
    assert!(fresh.hosts().next().is_none());
    assert_eq!(pin(&fresh, "h1"), (None, false));
}
