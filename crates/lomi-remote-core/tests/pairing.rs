//! Pairing in the client core, the viewer side (`docs/specs/pairing.md` §5, §9.1, §11): the code
//! and its CPace exchange held for 10 minutes, `pair.created` key confirmation, typos and the
//! 3-exchange limit, pinning, the partner-only Host filter, `access.changed`, `pair.revoked`, the
//! `pair.*` bridge operations, the crypto against `contracts/pairing-vectors.json`, and the shared `pairing` scenario in
//! `test-vectors/core-scenarios.json` (`LOMI_WRITE_PAIRING_SCENARIO=1` regenerates it).
use lomi_remote_core::bridge;
use lomi_remote_core::directory::{
    Directory, Effect, Error, Key, PairCodeOffer, PairCreatedOutcome as Outcome,
};
use lomi_remote_core::session::{SessionOutcome, parse_session_response};
use lomi_remote_crypto::pairing::{self, HostResponse, PairCode, parse_code};
use lomi_remote_crypto::{Identity, Role, SignedBundle};
use lomi_remote_protocol::tunnel::DirectoryMessage;
use lomi_remote_protocol::{AccessChanged, AccessPreset, PAIR_CODE_TTL_MS, PairAccess};
use serde_json::{Value, json};
use std::path::PathBuf;

const ACCOUNT: &str = "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7";
const DEVICE: &str = "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f";
const HOST: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
const STRANGER: &str = "b2b2b2b2-b2b2-4b2b-8b2b-b2b2b2b2b2b2";
const PAIR: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";
const WS: &str = "11111111-1111-4111-8111-111111111111";
const EPOCH: &str = "22222222-2222-4222-8222-222222222222";
const NOW: u64 = 1_765_031_300_000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn uuid(s: &str) -> [u8; 16] {
    lomi_remote_core::tunnel::unhex(&s.replace('-', "")).unwrap()
}
fn fp(label: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(label.as_bytes()).into()
}

/// A deterministic Host identity (composite signatures are deterministic, so the bundle is too).
fn host_bundle(account: &str, host: &str, seed: u8) -> SignedBundle {
    let mut blob = vec![2u8];
    blob.extend((0..96u8).map(|i| i.wrapping_mul(seed) | 1));
    Identity::from_seed_blob(&blob, uuid(account), uuid(host), Role::Host, 1)
        .unwrap()
        .public_bundle()
}

/// The sharer (a desktop with a Host) and this viewer's keys, as the server reports them.
struct Created {
    bundle: SignedBundle,
    sharer_device: Option<[u8; 32]>,
    device: [u8; 32],
    viewer_host: Option<[u8; 32]>,
}

impl Created {
    fn desktop_to_desktop() -> Self {
        Created {
            bundle: host_bundle(ACCOUNT, HOST, 3),
            sharer_device: Some(fp("sharer-device")),
            device: fp("device"),
            viewer_host: Some(fp("viewer-host")),
        }
    }
    fn host_fp(&self) -> [u8; 32] {
        self.bundle.bundle.fingerprint().unwrap()
    }
    /// This viewer shows a code and starts exchange 1.
    fn open(&self, d: &mut Directory) -> PairCodeOffer {
        d.pair_code_new(
            &self.device,
            &self.viewer_host.unwrap_or(pairing::NONE),
            NOW,
        )
        .unwrap()
    }
    /// What the sharer's Host computes from the code its owner typed and the open exchange.
    fn answer(&self, code: &PairCode, sid: &[u8; 16], ya: &[u8; 32]) -> HostResponse {
        pairing::respond(
            code,
            &uuid(ACCOUNT),
            sid,
            ya,
            &self.host_fp(),
            &self.sharer_device.unwrap_or(pairing::NONE),
            &self.device,
            &self.viewer_host.unwrap_or(pairing::NONE),
            &uuid(PAIR),
        )
        .unwrap()
    }
    /// The `pair.created` device-feed event, as the server builds it.
    fn event(&self, sid: &[u8; 16], r: &HostResponse) -> Value {
        json!({
            "seq": "9120", "pairId": PAIR, "epoch": "1", "you": 2,
            "partner": {"slot": 1, "kind": "desktop", "name": "woro-macbook",
                "deviceId": "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c", "hostId": HOST,
                "deviceFingerprint": self.sharer_device.map(|f| hex(&f)),
                "hostFingerprint": hex(&self.host_fp()), "lastSeenAt": null},
            "sid": hex(sid), "yb": hex(&r.yb), "hostConfirm": hex(&r.host_confirm),
        })
    }
    /// The event for the offered exchange answered with `code`.
    fn event_for(&self, o: &PairCodeOffer, code: &PairCode) -> (Value, HostResponse) {
        let r = self.answer(code, &o.sid, &o.ya);
        (self.event(&o.sid, &r), r)
    }
    /// An event of some other exchange (random `sid`), answered for real.
    fn other_exchange(&self) -> Value {
        let x = pairing::ViewerExchange::start(&other_code(), &uuid(ACCOUNT)).unwrap();
        self.event(x.sid(), &self.answer(&other_code(), x.sid(), x.ya()))
    }
    fn apply(&self, d: &mut Directory, event: &Value, now: u64) -> Result<Outcome, Error> {
        d.apply_pair_created(event.as_object().unwrap(), now)
    }
}

fn session(pair: Value, hosts: Value) -> SessionOutcome {
    let body = json!({
        "account": {"id": ACCOUNT}, "sessionExpiresAt": 1767623300000u64,
        "relay": {"token": "t", "expiresAt": 1765035500000u64},
        "pair": pair, "hosts": hosts,
        "device": {"state": "registered", "deviceId": DEVICE},
    });
    parse_session_response(200, &serde_json::to_vec(&body).unwrap()).unwrap()
}
fn apply(d: &mut Directory, pair: Value, hosts: Value) -> Result<Effect, Error> {
    match session(pair, hosts) {
        SessionOutcome::Full(r) => d.apply_session(&r),
        SessionOutcome::Degraded { .. } => unreachable!(),
    }
}
fn summary() -> Value {
    json!({"pairId": PAIR, "epoch": "2", "you": 2,
        "partner": {"slot": 1, "kind": "desktop", "name": "woro-macbook", "lastSeenAt": null}})
}
fn host_entry(id: &str, fingerprint: [u8; 32], preset: &str) -> Value {
    let access = PairAccess::preset(serde_json::from_value(json!(preset)).unwrap()).unwrap();
    let mut h = json!({"hostId": id, "online": true, "accessEpoch": "4", "runtimeGeneration": "7",
        "workspaces": [{"workspaceId": WS, "workspaceEpoch": EPOCH}],
        "hostFingerprint": hex(&fingerprint), "name": "woro-macbook", "kind": "desktop"});
    let wire = serde_json::to_value(&access).unwrap();
    h["preset"] = wire["preset"].clone();
    h["capabilities"] = wire["capabilities"].clone();
    h
}
fn paired() -> (Directory, Created) {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o = r.open(&mut d);
    let (event, host) = r.event_for(&o, &o.code);
    match r.apply(&mut d, &event, NOW + 1000) {
        Ok(Outcome::Paired(c)) => assert_eq!(c.device_confirm, host.expected_device_confirm),
        other => panic!("{other:?}"),
    }
    (d, r)
}
fn other_code() -> PairCode {
    parse_code("K7Q4M2XE").unwrap()
}

#[test]
fn a_code_is_held_with_its_exchange_and_wiped() {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    assert!(d.pair_code(NOW).is_none() && !d.has_pair_code());
    let offer = d
        .pair_code_new(&r.device, &r.viewer_host.unwrap(), NOW)
        .unwrap();
    assert_eq!(offer.expires_at, NOW + PAIR_CODE_TTL_MS);
    assert_ne!(offer.ya, [0; 32]);
    assert_eq!(
        d.pair_code(NOW + PAIR_CODE_TTL_MS - 1)
            .map(|(c, at, n)| (c.clone(), at, n)),
        Some((offer.code.clone(), offer.expires_at, 1))
    );
    // A new code replaces it.
    let second = d.pair_code_new(&r.device, &pairing::NONE, NOW).unwrap();
    assert_ne!(second.code, offer.code);
    assert_ne!(second.sid, offer.sid);
    assert_eq!(d.pair_code(NOW).unwrap().0, &second.code);
    // Expiry wipes it, cancel reports whether there was one.
    assert!(d.pair_code(NOW + PAIR_CODE_TTL_MS).is_none());
    assert!(!d.pair_code_cancel());
    d.pair_code_new(&r.device, &pairing::NONE, NOW).unwrap();
    assert!(d.pair_code_cancel() && !d.has_pair_code());
    // Wiping the directory drops it; it never reaches the sealed blob.
    d.pair_code_new(&r.device, &pairing::NONE, NOW).unwrap();
    let held = d.pair_code(NOW).unwrap().0.as_str().to_owned();
    let blob = d.seal(&Key::new(1, [9; 32]), [4; 24]).unwrap();
    assert!(!String::from_utf8_lossy(&blob).contains(&held));
    d.wipe();
    assert!(!d.has_pair_code());
    assert_eq!(
        d.pair_code_new(&r.device, &pairing::NONE, NOW).err(),
        Some(Error::Wiped)
    );
}

#[test]
fn created_pins_the_sharer_host_and_lists_only_it() {
    let (mut d, r) = paired();
    assert!(!d.has_pair_code(), "the code is single use");
    assert_eq!(d.host_pin(HOST), (Some(r.host_fp()), false));
    let p = d.pair().unwrap();
    assert_eq!(
        (p.pair_id.as_str(), p.epoch, p.host_id.as_deref()),
        (PAIR, 1, Some(HOST))
    );
    // A replay of the same event changes nothing and needs no code.
    let replay = r.other_exchange();
    assert!(matches!(
        r.apply(&mut d, &replay, NOW + 2000),
        Ok(Outcome::Ignored)
    ));
    // The server lists a stranger Host too: never shown, never pinned.
    let hosts = json!([
        host_entry(HOST, r.host_fp(), "work"),
        host_entry(STRANGER, fp("x"), "full")
    ]);
    assert_eq!(apply(&mut d, summary(), hosts), Ok(Effect::Changed));
    let ids: Vec<_> = d.hosts().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, [HOST]);
    assert_eq!(d.host_pin(STRANGER), (None, false));
    assert_eq!(
        d.host(HOST).unwrap().access,
        PairAccess::preset(AccessPreset::Work)
    );
    assert_eq!(d.pair().unwrap().epoch, 2);
    assert_eq!(
        d.pair().unwrap().partner_name.as_deref(),
        Some("woro-macbook")
    );
}

#[test]
fn created_refuses_an_event_that_cannot_be_accepted() {
    let r = Created::desktop_to_desktop();
    // Each case edits the good event (built from the held code) or the clock.
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>, u64)> = vec![
        (
            "good, but expired",
            Box::new(|_| {}),
            NOW + PAIR_CODE_TTL_MS,
        ),
        (
            "no Host key",
            Box::new(|e| e["partner"]["hostFingerprint"] = Value::Null),
            NOW + 1,
        ),
        ("not the viewer", Box::new(|e| e["you"] = json!(1)), NOW + 1),
        (
            "partner in the viewer slot",
            Box::new(|e| e["partner"]["slot"] = json!(2)),
            NOW + 1,
        ),
        (
            "partner cannot share",
            Box::new(|e| e["partner"]["kind"] = json!("mobile")),
            NOW + 1,
        ),
        (
            "no yb",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("yb");
            }),
            NOW + 1,
        ),
        (
            "no hostConfirm",
            Box::new(|e| e["hostConfirm"] = Value::Null),
            NOW + 1,
        ),
        (
            "unknown field",
            Box::new(|e| e["surprise"] = json!(1)),
            NOW + 1,
        ),
        (
            "short confirm",
            Box::new(|e| {
                let p = e["hostConfirm"].as_str().unwrap()[..62].to_owned();
                e["hostConfirm"] = json!(p);
            }),
            NOW + 1,
        ),
    ];
    for (name, edit, now) in cases {
        let mut d = Directory::new(ACCOUNT, DEVICE);
        let o = r.open(&mut d);
        let mut event = r.event_for(&o, &o.code).0;
        edit(&mut event);
        assert!(
            matches!(r.apply(&mut d, &event, now), Err(Error::ProofMismatch)),
            "{name}"
        );
        assert!(d.pair().is_none(), "{name}");
        assert_eq!(d.host_pin(HOST), (None, false), "{name}");
        assert!(!d.has_pair_code(), "{name}: the code is wiped");
    }
    // No held code at all (reload, other tab): refused too.
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let event = r.other_exchange();
    assert!(matches!(
        r.apply(&mut d, &event, NOW),
        Err(Error::ProofMismatch)
    ));
    assert!(d.pair().is_none());
}

#[test]
fn a_wrong_confirmation_is_a_typo_not_a_pair() {
    let r = Created::desktop_to_desktop();
    // Each case breaks one thing the transcript covers; none may pair or wipe the first exchange.
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "flipped hostConfirm",
            Box::new(|e| {
                let mut c = pairing::hex32(e["hostConfirm"].as_str().unwrap()).unwrap();
                c[0] ^= 1;
                e["hostConfirm"] = json!(hex(&c));
            }),
        ),
        (
            "flipped yb",
            Box::new(|e| {
                let mut c = pairing::hex32(e["yb"].as_str().unwrap()).unwrap();
                c[0] ^= 1;
                e["yb"] = json!(hex(&c));
            }),
        ),
        ("identity yb", Box::new(|e| e["yb"] = json!(hex(&[0; 32])))),
        (
            "sharer host key record differs",
            Box::new(|e| e["partner"]["hostFingerprint"] = json!(hex(&fp("other")))),
        ),
        (
            "sharer device key record differs",
            Box::new(|e| e["partner"]["deviceFingerprint"] = json!(hex(&fp("other")))),
        ),
        (
            "sharer device key dropped",
            Box::new(|e| e["partner"]["deviceFingerprint"] = Value::Null),
        ),
        ("other pairId", Box::new(|e| e["pairId"] = json!(STRANGER))),
    ];
    for (name, edit) in cases {
        let mut d = Directory::new(ACCOUNT, DEVICE);
        let o = r.open(&mut d);
        let mut event = r.event_for(&o, &o.code).0;
        edit(&mut event);
        assert!(
            matches!(r.apply(&mut d, &event, NOW + 1), Ok(Outcome::Retry(_))),
            "{name}"
        );
        assert!(d.pair().is_none(), "{name}");
        assert_eq!(d.host_pin(HOST), (None, false), "{name}");
        assert!(d.has_pair_code(), "{name}: the code stays for the retry");
    }
}

#[test]
fn a_typo_retries_with_a_fresh_exchange_for_the_same_code() {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o1 = r.open(&mut d);
    // The sharer typed another code; the viewer keeps its own on screen.
    let (wrong, _) = r.event_for(&o1, &other_code());
    let Ok(Outcome::Retry(retry)) = r.apply(&mut d, &wrong, NOW + 1) else {
        panic!("expected a retry");
    };
    assert_eq!(retry.exchange, 2);
    assert_ne!(retry.sid, o1.sid);
    assert_ne!(retry.ya, o1.ya);
    let (code, at, n) = d.pair_code(NOW + 2).unwrap();
    assert_eq!((code, at, n), (&o1.code, o1.expires_at, 2));
    assert!(d.pair().is_none() && d.host_pin(HOST) == (None, false));
    // A late event of exchange 1 is stale now.
    let (late, _) = r.event_for(&o1, &o1.code);
    assert!(matches!(
        r.apply(&mut d, &late, NOW + 3),
        Ok(Outcome::Ignored)
    ));
    assert_eq!(d.pair_code(NOW + 3).unwrap().2, 2);
    // The right code on exchange 2 pairs and answers with the confirmation the Host expects.
    let host = r.answer(&o1.code, &retry.sid, &retry.ya);
    let event = r.event(&retry.sid, &host);
    let Ok(Outcome::Paired(c)) = r.apply(&mut d, &event, NOW + 4) else {
        panic!("expected a pair");
    };
    assert_eq!(c.device_confirm, host.expected_device_confirm);
    assert_eq!(c.host_fingerprint, r.host_fp());
    assert_eq!(c.partner_device_fingerprint, r.sharer_device.unwrap());
    assert!(!d.has_pair_code());
    assert_eq!(d.host_pin(HOST), (Some(r.host_fp()), false));
}

#[test]
fn the_third_wrong_exchange_uses_the_code_up() {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o = r.open(&mut d);
    let (mut sid, mut ya) = (o.sid, o.ya);
    for want in [2, 3] {
        let host = r.answer(&other_code(), &sid, &ya);
        let Ok(Outcome::Retry(retry)) = r.apply(&mut d, &r.event(&sid, &host), NOW + 1) else {
            panic!("expected a retry");
        };
        assert_eq!(retry.exchange, want);
        (sid, ya) = (retry.sid, retry.ya);
    }
    let host = r.answer(&other_code(), &sid, &ya);
    let event = r.event(&sid, &host);
    assert!(matches!(
        r.apply(&mut d, &event, NOW + 1),
        Ok(Outcome::Exhausted)
    ));
    assert!(!d.has_pair_code() && d.pair().is_none());
    // The wiped code cannot be used again: a later event asks to disconnect.
    assert!(matches!(
        r.apply(&mut d, &event, NOW + 2),
        Err(Error::ProofMismatch)
    ));
}

#[test]
fn a_stale_pair_created_never_touches_the_adopted_pair() {
    let (mut d, r) = paired();
    let mut stale = r.other_exchange();
    stale["pairId"] = json!("4f5a6b7c-8d9e-4fa0-9b1c-2d3e4f5a6b7c");
    assert!(matches!(
        r.apply(&mut d, &stale, NOW + 2000),
        Ok(Outcome::Ignored)
    ));
    assert!(d.pair().is_some());
}

#[test]
fn an_event_for_another_sid_is_ignored() {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o = r.open(&mut d);
    let stale = r.event(&[9; 16], &r.answer(&o.code, &[9; 16], &o.ya));
    assert!(matches!(
        r.apply(&mut d, &stale, NOW + 1),
        Ok(Outcome::Ignored)
    ));
    let mut no_sid = r.event_for(&o, &o.code).0;
    no_sid["sid"] = Value::Null;
    assert!(matches!(
        r.apply(&mut d, &no_sid, NOW + 1),
        Ok(Outcome::Ignored)
    ));
    assert_eq!(d.pair_code(NOW + 1).map(|c| c.2), Some(1));
    // The good one still pairs.
    let good = r.event_for(&o, &o.code).0;
    assert!(matches!(
        r.apply(&mut d, &good, NOW + 2),
        Ok(Outcome::Paired(_))
    ));
}

#[test]
fn desktop_to_desktop_keys_are_all_in_the_transcript() {
    // The Host answered for a viewer without a Host identity: the viewer's own keys differ.
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o = d.pair_code_new(&r.device, &pairing::NONE, NOW).unwrap();
    let (event, _) = r.event_for(&o, &o.code);
    assert!(matches!(
        r.apply(&mut d, &event, NOW + 1),
        Ok(Outcome::Retry(_))
    ));
    // CLI sharer to a phone: both optional keys absent on both sides.
    let cli = Created {
        sharer_device: None,
        viewer_host: None,
        ..Created::desktop_to_desktop()
    };
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let o = cli.open(&mut d);
    let (event, host) = cli.event_for(&o, &o.code);
    let Ok(Outcome::Paired(c)) = cli.apply(&mut d, &event, NOW + 1) else {
        panic!("expected a pair");
    };
    assert_eq!(c.partner_device_fingerprint, pairing::NONE);
    assert_eq!(c.device_confirm, host.expected_device_confirm);
}

#[test]
fn a_server_key_change_is_flagged_and_never_adopted() {
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "view")]),
    )
    .unwrap();
    let swapped = fp("server key");
    assert_eq!(
        apply(
            &mut d,
            summary(),
            json!([host_entry(HOST, swapped, "view")])
        ),
        Ok(Effect::Changed)
    );
    assert_eq!(d.host_pin(HOST), (Some(r.host_fp()), true));
    assert_eq!(d.pending_fingerprint(HOST), Some(swapped));
    // The verified value again clears the flag; nothing ever replaced the pin.
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "view")]),
    )
    .unwrap();
    assert_eq!(d.host_pin(HOST), (Some(r.host_fp()), false));
}

#[test]
fn no_pair_lists_no_host_and_a_server_without_our_pair_ends_it() {
    let mut d = Directory::new(ACCOUNT, DEVICE);
    assert_eq!(
        apply(
            &mut d,
            Value::Null,
            json!([host_entry(HOST, fp("k"), "work")])
        ),
        Ok(Effect::Unchanged)
    );
    assert_eq!(d.hosts().count(), 0);
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "work")]),
    )
    .unwrap();
    let mut other = summary();
    other["pairId"] = json!(STRANGER);
    assert_eq!(
        apply(
            &mut d,
            other,
            json!([host_entry(HOST, r.host_fp(), "work")])
        ),
        Ok(Effect::PairRevoked)
    );
    assert!(d.pair().is_none());
    assert_eq!((d.hosts().count(), d.host_pin(HOST)), (0, (None, false)));
}

#[test]
fn pair_revoked_drops_partner_pin_and_paths() {
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "work")]),
    )
    .unwrap();
    assert!(d.remember_path(HOST, "net", lomi_remote_core::direct::Path::Direct));
    let event =
        |id: &str| json!({"seq": "9180", "pairId": id, "epoch": "4", "revokedBy": "account"});
    let obj = |v: Value| v.as_object().unwrap().clone();
    assert_eq!(
        d.apply_event("pair.revoked", &obj(event(STRANGER))),
        Ok(Effect::Unchanged)
    );
    assert_eq!(d.hosts().count(), 1);
    assert_eq!(
        d.apply_event("pair.revoked", &obj(event(PAIR))),
        Ok(Effect::PairRevoked)
    );
    assert!(d.pair().is_none());
    assert_eq!(d.hosts().count(), 0);
    assert_eq!(d.host_pin(HOST), (None, false));
    assert_eq!(d.path_memory(HOST, "net"), None);
    assert_eq!(
        d.apply_event("pair.revoked", &obj(event(PAIR))),
        Ok(Effect::Unchanged)
    );
}

#[test]
fn access_changed_updates_capabilities_in_place() {
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "work")]),
    )
    .unwrap();
    let view = PairAccess::preset(AccessPreset::View).unwrap();
    let msg = DirectoryMessage::AccessChanged(AccessChanged {
        seq: 12,
        access: view.clone(),
    })
    .encode()
    .unwrap();
    assert_eq!(d.apply_host_directory(HOST, &msg), Ok(true));
    assert_eq!(d.host(HOST).unwrap().access.as_ref(), Some(&view));
    assert_eq!(d.apply_host_directory(HOST, &msg), Ok(false));
    // Workspaces, pin and pair are untouched: the channel stays.
    assert_eq!(d.host(HOST).unwrap().workspaces.len(), 1);
    assert_eq!(d.host_pin(HOST), (Some(r.host_fp()), false));
    // A server snapshot without access fields keeps the Host's value.
    let mut bare = host_entry(HOST, r.host_fp(), "work");
    bare.as_object_mut()
        .unwrap()
        .retain(|k, _| k != "preset" && k != "capabilities");
    apply(&mut d, summary(), json!([bare])).unwrap();
    assert_eq!(d.host(HOST).unwrap().access.as_ref(), Some(&view));
}

#[test]
fn trusted_pair_learns_the_host_from_the_verified_key() {
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let key = fp("partner host");
    assert_eq!(d.trust_pair(PAIR, 2, Some(key)), Ok(Effect::Changed));
    assert_eq!(
        d.trust_pair(PAIR, 2, None),
        Ok(Effect::Unchanged),
        "None keeps the key"
    );
    let hosts = json!([
        host_entry(STRANGER, fp("x"), "full"),
        host_entry(HOST, key, "view")
    ]);
    assert_eq!(apply(&mut d, summary(), hosts), Ok(Effect::Changed));
    assert_eq!(d.pair().unwrap().host_id.as_deref(), Some(HOST));
    assert_eq!(d.host_pin(HOST), (Some(key), false));
    assert_eq!(d.hosts().map(|h| h.id.as_str()).collect::<Vec<_>>(), [HOST]);
}

#[test]
fn pair_and_access_survive_seal_open_and_wipe() {
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "full")]),
    )
    .unwrap();
    let key = || Key::new(1, [9; 32]);
    let blob = d.seal(&key(), [4; 24]).unwrap();
    let e = Directory::open(&blob, ACCOUNT, DEVICE, &[key()], 0).unwrap();
    assert_eq!(e, d);
    d.wipe();
    let kept = d.retained_pair().cloned();
    let f = Directory::new(ACCOUNT, DEVICE).with_pair(kept);
    assert_eq!(f.host_pin(HOST), (Some(r.host_fp()), false));
    assert_eq!(f.pair(), e.pair());
}

fn unhexv(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn vfp(v: &Value) -> [u8; 32] {
    v.as_str()
        .map_or(pairing::NONE, |s| pairing::hex32(s).unwrap())
}

/// `lomi-remote-crypto::pairing` against every case (the vendored crypto crate has no `contracts/`).
#[test]
fn crypto_reproduces_every_vector() {
    let v = vectors();
    assert_eq!(
        v["alphabet"],
        std::str::from_utf8(pairing::PAIR_CODE_ALPHABET).unwrap()
    );
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for c in cases {
        let bytes: [u8; 5] = unhexv(c["codeBytes"].as_str().unwrap()).try_into().unwrap();
        let code = pairing::code_from_bytes(&bytes);
        assert_eq!(code.as_str(), c["code"]);
        assert_eq!(code.display(), c["display"]);
        let account: [u8; 16] = unhexv(&c["accountId"].as_str().unwrap().replace('-', ""))
            .try_into()
            .unwrap();
        let pair_id: [u8; 16] = unhexv(&c["pairId"].as_str().unwrap().replace('-', ""))
            .try_into()
            .unwrap();
        let sid: [u8; 16] = unhexv(c["sid"].as_str().unwrap()).try_into().unwrap();
        let scalar: [u8; 64] = unhexv(c["viewerScalar"].as_str().unwrap())
            .try_into()
            .unwrap();
        let start = || pairing::ViewerExchange::start_with(&code, &account, sid, &scalar).unwrap();
        assert_eq!(hex(start().ya()), c["ya"]);
        let yb = unhexv(c["yb"].as_str().unwrap());
        let host_confirm = unhexv(c["hostConfirm"].as_str().unwrap());
        let finish = |hc: &[u8]| {
            start().finish(
                &yb,
                hc,
                &vfp(&c["hostFingerprint"]),
                &vfp(&c["sharerDeviceFingerprint"]),
                &vfp(&c["deviceFingerprint"]),
                &vfp(&c["viewerHostFingerprint"]),
                &pair_id,
            )
        };
        assert_eq!(hex(&finish(&host_confirm).unwrap()), c["deviceConfirm"]);
        let mut bad = host_confirm.clone();
        bad[31] ^= 1;
        assert!(finish(&bad).is_err());
        assert!(finish(&host_confirm[..31]).is_err());
    }
    for p in v["parse"].as_array().unwrap() {
        let got = parse_code(p["input"].as_str().unwrap());
        assert_eq!(
            got.as_ref().map(|c| c.as_str()),
            p["code"].as_str(),
            "{}",
            p["input"]
        );
    }
}

#[test]
fn a_bogus_entry_with_the_partner_key_cannot_hide_the_host_for_good() {
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let key = fp("partner host");
    d.trust_pair(PAIR, 2, Some(key)).unwrap();
    apply(
        &mut d,
        summary(),
        json!([host_entry(STRANGER, key, "full")]),
    )
    .unwrap();
    assert_eq!(d.pair().unwrap().host_id.as_deref(), Some(STRANGER));
    // The real entry shows up and the bogus one is gone: the id is learned again.
    apply(&mut d, summary(), json!([host_entry(HOST, key, "view")])).unwrap();
    assert_eq!(d.pair().unwrap().host_id.as_deref(), Some(HOST));
    assert_eq!(d.hosts().map(|h| h.id.as_str()).collect::<Vec<_>>(), [HOST]);
}

#[test]
fn a_blob_from_before_pairing_opens_with_no_host() {
    let (mut d, r) = paired();
    apply(
        &mut d,
        summary(),
        json!([host_entry(HOST, r.host_fp(), "work")]),
    )
    .unwrap();
    // Same Hosts, no pair: as a pre-pairing directory would have been sealed.
    let key = || Key::new(1, [9; 32]);
    let mut old = Directory::open(
        &d.seal(&key(), [4; 24]).unwrap(),
        ACCOUNT,
        DEVICE,
        &[key()],
        0,
    )
    .unwrap();
    assert_eq!(old.hosts().count(), 1);
    old.apply_event("pair.revoked", json!({"pairId": PAIR}).as_object().unwrap())
        .unwrap();
    let blob = old.seal(&key(), [5; 24]).unwrap();
    assert_eq!(
        Directory::open(&blob, ACCOUNT, DEVICE, &[key()], 0)
            .unwrap()
            .hosts()
            .count(),
        0
    );
}

// ---- bridge ----

fn call(h: u32, op: &str, args: Value, payload: &[u8]) -> Result<Value, Value> {
    let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), payload);
    let v = serde_json::from_slice(&out[1..]).unwrap();
    if out[0] == 0 { Ok(v) } else { Err(v) }
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../contracts/pairing-vectors.json")).unwrap()
}

#[test]
fn bridge_parse_code_reproduces_the_vectors() {
    let v = vectors();
    for p in v["parse"].as_array().unwrap() {
        let got = call(0, "pair.parseCode", json!({"input": p["input"]}), &[]);
        match p["code"].as_str() {
            Some(code) => assert_eq!(got.unwrap()["code"], code),
            None => assert_eq!(got.unwrap_err(), json!({"code": "invalidCode"})),
        }
    }
    for c in v["cases"].as_array().unwrap() {
        let out = call(0, "pair.parseCode", json!({"input": c["display"]}), &[]).unwrap();
        assert_eq!((&out["code"], &out["display"]), (&c["code"], &c["display"]));
    }
}

#[test]
fn bridge_typo_flow_returns_the_calls_to_make() {
    let r = Created::desktop_to_desktop();
    let d = call(
        0,
        "directory.new",
        json!({"accountId": ACCOUNT, "deviceId": DEVICE}),
        &[],
    )
    .unwrap()["handle"]
        .as_u64()
        .unwrap() as u32;
    let new = call(
        d,
        "directory.pairCodeNew",
        json!({"deviceFingerprint": hex(&r.device), "viewerHostFingerprint": hex(&r.viewer_host.unwrap()),
            "name": "iPhone", "hostId": null, "nowMs": NOW}),
        &[],
    )
    .unwrap();
    let code = parse_code(new["code"].as_str().unwrap()).unwrap();
    assert_eq!(new["display"], code.display());
    assert_eq!(new["expiresAt"], (NOW + PAIR_CODE_TTL_MS).to_string());
    let req = &new["request"];
    assert_eq!(
        (req["name"].as_str(), req["hostId"].is_null()),
        (Some("iPhone"), true)
    );
    let arr = |v: &Value| -> Vec<u8> { unhexv(v.as_str().unwrap()) };
    let (sid, ya): ([u8; 16], [u8; 32]) = (
        arr(&req["sid"]).try_into().unwrap(),
        arr(&req["ya"]).try_into().unwrap(),
    );
    let apply = |event: &Value| {
        call(
            d,
            "directory.applyPairCreated",
            json!({"data": event, "nowMs": NOW + 1}),
            &[],
        )
    };
    let st = |at| call(d, "directory.pairCodeState", json!({"nowMs": at}), &[]).unwrap();
    assert_eq!(st(NOW)["exchange"], 1);
    // A stale sid does nothing.
    let stale = r.event(&[1; 16], &r.answer(&code, &[1; 16], &ya));
    assert_eq!(apply(&stale).unwrap(), json!({"outcome": "ignored"}));
    // Exchange 1 typed wrong: PUT body for exchange 2, the code stays.
    let wrong = r.event(&sid, &r.answer(&other_code(), &sid, &ya));
    let retry = apply(&wrong).unwrap();
    assert_eq!(
        (
            &retry["outcome"],
            &retry["exchange"],
            &retry["code"],
            &retry["display"]
        ),
        (
            &json!("retry"),
            &json!(2),
            &json!(code.as_str()),
            &json!(code.display())
        )
    );
    assert_eq!(retry["message"], "The code did not match");
    assert_eq!(st(NOW)["exchange"], 2);
    let (sid2, ya2): ([u8; 16], [u8; 32]) = (
        arr(&retry["retry"]["sid"]).try_into().unwrap(),
        arr(&retry["retry"]["ya"]).try_into().unwrap(),
    );
    assert_ne!(sid2, sid);
    // Exchange 2 right: confirm body and the pair.
    let host = r.answer(&code, &sid2, &ya2);
    let paired = apply(&r.event(&sid2, &host)).unwrap();
    assert_eq!(paired["outcome"], "paired");
    assert_eq!(
        paired["confirm"],
        json!({"pairId": PAIR, "deviceConfirm": hex(&host.expected_device_confirm)})
    );
    assert_eq!(paired["hostId"], HOST);
    assert_eq!(paired["hostFingerprint"], hex(&r.host_fp()));
    assert_eq!(
        paired["partnerDeviceFingerprint"],
        hex(&r.sharer_device.unwrap())
    );
    assert!(paired.get("check").is_none());
    assert_eq!(st(NOW), json!({"open": false}));
    // A second code on a fresh directory: three typos exhaust it.
    bridge::free(d);
    let d = call(
        0,
        "directory.new",
        json!({"accountId": ACCOUNT, "deviceId": DEVICE}),
        &[],
    )
    .unwrap()["handle"]
        .as_u64()
        .unwrap() as u32;
    let apply = |event: &Value| {
        call(
            d,
            "directory.applyPairCreated",
            json!({"data": event, "nowMs": NOW + 1}),
            &[],
        )
    };
    let st = |at| call(d, "directory.pairCodeState", json!({"nowMs": at}), &[]).unwrap();
    let new = call(
        d,
        "directory.pairCodeNew",
        json!({"deviceFingerprint": hex(&r.device), "name": "iPhone", "nowMs": NOW}),
        &[],
    )
    .unwrap();
    assert_eq!(new["request"]["hostId"], Value::Null);
    let (mut sid, mut ya): ([u8; 16], [u8; 32]) = (
        arr(&new["request"]["sid"]).try_into().unwrap(),
        arr(&new["request"]["ya"]).try_into().unwrap(),
    );
    for _ in 0..2 {
        let out = apply(&r.event(&sid, &r.answer(&other_code(), &sid, &ya))).unwrap();
        assert_eq!(out["outcome"], "retry");
        sid = arr(&out["retry"]["sid"]).try_into().unwrap();
        ya = arr(&out["retry"]["ya"]).try_into().unwrap();
    }
    assert_eq!(
        apply(&r.event(&sid, &r.answer(&other_code(), &sid, &ya))).unwrap(),
        json!({"outcome": "failed", "reason": "exhausted",
            "message": "The code did not match. Generate a new code."})
    );
    assert_eq!(st(NOW), json!({"open": false}));
    assert_eq!(
        call(d, "directory.pairCodeCancel", json!({}), &[]).unwrap(),
        json!({"cancelled": false})
    );
    bridge::free(d);
}

/// The `pairing` scenario of `core-scenarios.json`: every compilation (Rust, WASM, mobile)
/// parses codes, refuses a pair without a held code, lists only the partner, applies `access.changed` and
/// `pair.revoked` with identical bytes.
fn scenario() -> Value {
    let v = vectors();
    let mut steps = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        steps.push(
            json!({"op": "pair.parseCode", "args": {"input": c["display"]},
            "expect": {"json": {"code": c["code"], "display": c["display"]}}}),
        );
    }
    for p in v["parse"].as_array().unwrap() {
        let expect = match p["code"].as_str() {
            Some(code) => {
                json!({"json": {"code": code, "display": format!("{}-{}", &code[..4], &code[4..])}})
            }
            None => json!({"error": {"code": "invalidCode"}}),
        };
        steps
            .push(json!({"op": "pair.parseCode", "args": {"input": p["input"]}, "expect": expect}));
    }
    let r = Created::desktop_to_desktop();
    let body = |b: &Value| format!("utf8:{}", serde_json::to_string(b).unwrap());
    steps.push(json!({"op": "directory.new", "as": "d", "args": {"accountId": ACCOUNT, "deviceId": DEVICE}}));
    // No code is held: `pair.created` is refused (the random code itself is not scriptable, the
    // verified path is covered by the Rust tests above).
    steps.push(
        json!({"op": "directory.pairCodeState", "on": "d", "args": {"nowMs": NOW},
        "expect": {"json": {"open": false}}}),
    );
    steps.push(
        json!({"op": "directory.pairCodeCancel", "on": "d", "expect": {"json": {"cancelled": false}}}),
    );
    // Fixed bytes: the scenario must be reproducible (the real ones use random scalars).
    let mut event = r.other_exchange();
    event["sid"] = json!(hex(&[7; 16]));
    event["yb"] = json!(hex(&[2; 32]));
    event["hostConfirm"] = json!(hex(&[3; 32]));
    steps.push(json!({"op": "directory.applyPairCreated", "on": "d",
        "args": {"data": event, "nowMs": NOW},
        "expect": {"error": {"code": "proofMismatch"}}}));
    // The desktop's own Host verified the pair: the key is pinned through `pair.trust`.
    steps.push(
        json!({"op": "directory.trustPair", "on": "d", "args": {"pairId": PAIR, "epoch": "1",
        "hostFingerprint": hex(&r.host_fp())}, "expect": {"json": {"effect": "changed"}}}),
    );
    steps.push(
        json!({"op": "directory.hostPin", "on": "d", "args": {"hostId": HOST},
        "expect": {"json": {"fingerprint": null, "mismatch": false}}}),
    );
    let session = json!({"account": {"id": ACCOUNT}, "sessionExpiresAt": 1767623300000u64,
        "relay": {"token": "t", "expiresAt": 1765035500000u64}, "pair": summary(),
        "hosts": [host_entry(HOST, r.host_fp(), "work"), host_entry(STRANGER, fp("x"), "full")],
        "device": {"state": "registered", "deviceId": DEVICE}});
    steps.push(
        json!({"op": "directory.applySession", "on": "d", "payload": body(&session),
        "expect": {"json": {"effect": "changed"}}}),
    );
    steps.push(
        json!({"op": "directory.hostPin", "on": "d", "args": {"hostId": HOST},
        "expect": {"json": {"fingerprint": hex(&r.host_fp()), "mismatch": false}}}),
    );
    let access = |p| serde_json::to_value(PairAccess::preset(p).unwrap()).unwrap();
    let pair_view = json!({"pairId": PAIR, "epoch": "2", "partnerName": "woro-macbook",
        "partnerKind": "desktop", "hostId": HOST,
        "hostFingerprint": lomi_remote_core::tunnel::fingerprint_display(&r.host_fp())});
    let snapshot = |a: Value| {
        json!({"wiped": false, "pair": pair_view, "hosts": [{
        "id": HOST, "name": "woro-macbook", "online": true, "pinMismatch": false,
        "pinFingerprint": lomi_remote_core::tunnel::fingerprint_display(&r.host_fp()),
        "pendingFingerprint": null, "accessEpoch": "4", "runtimeGeneration": "7",
        "workspaces": [{"id": WS, "name": null, "epoch": EPOCH, "chats": [], "terminals": []}],
        "access": a}]})
    };
    steps.push(json!({"op": "directory.snapshot", "on": "d", "expect": {"json": snapshot(access(AccessPreset::Work))}}));
    let msg = DirectoryMessage::AccessChanged(AccessChanged {
        seq: 12,
        access: PairAccess::preset(AccessPreset::View).unwrap(),
    })
    .encode()
    .unwrap();
    steps.push(
        json!({"op": "directory.applyHostDirectory", "on": "d", "args": {"hostId": HOST},
        "payload": format!("hex:{}", hex(&msg)), "expect": {"json": {"changed": true}}}),
    );
    steps.push(json!({"op": "directory.snapshot", "on": "d", "expect": {"json": snapshot(access(AccessPreset::View))}}));
    steps.push(
        json!({"op": "directory.applyEvent", "on": "d", "args": {"name": "pair.revoked",
        "data": {"seq": "9180", "pairId": PAIR, "epoch": "4", "revokedBy": "account"}},
        "expect": {"json": {"effect": "pairRevoked"}}}),
    );
    steps.push(json!({"op": "directory.snapshot", "on": "d", "expect": {"json": {"wiped": false, "pair": null, "hosts": []}}}));
    steps.push(
        json!({"op": "directory.hostPin", "on": "d", "args": {"hostId": HOST},
        "expect": {"json": {"fingerprint": null, "mismatch": false}}}),
    );
    json!({"name": "pairing", "steps": steps})
}

#[test]
fn shared_pairing_scenario_is_current_and_passes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("test-vectors/core-scenarios.json");
    let mut file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let want = scenario();
    let list = file["scenarios"].as_array_mut().unwrap();
    let at = list.iter().position(|s| s["name"] == "pairing");
    if std::env::var_os("LOMI_WRITE_PAIRING_SCENARIO").is_some() {
        match at {
            Some(i) => list[i] = want.clone(),
            None => list.push(want.clone()),
        }
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&file).unwrap()),
        )
        .unwrap();
    } else {
        assert_eq!(
            at.map(|i| &list[i]),
            Some(&want),
            "regenerate: LOMI_WRITE_PAIRING_SCENARIO=1"
        );
    }
    // Run it here too (the shared runner runs it on every target).
    let mut handles = std::collections::HashMap::new();
    for step in want["steps"].as_array().unwrap() {
        let h = step.get("on").map_or(0, |n| handles[n.as_str().unwrap()]);
        let payload = match step["payload"].as_str() {
            None => Vec::new(),
            Some(p) if p.starts_with("utf8:") => p.as_bytes()[5..].to_vec(),
            Some(p) => (0..p.len() - 4)
                .step_by(2)
                .map(|i| u8::from_str_radix(&p[4 + i..6 + i], 16).unwrap())
                .collect(),
        };
        let got = call(
            h,
            step["op"].as_str().unwrap(),
            step.get("args").cloned().unwrap_or(json!({})),
            &payload,
        );
        if let Some(name) = step.get("as") {
            handles.insert(
                name.as_str().unwrap().to_owned(),
                got.clone().unwrap()["handle"].as_u64().unwrap() as u32,
            );
        }
        match (&step["expect"]["json"], &step["expect"]["error"]) {
            (Value::Null, Value::Null) => {}
            (Value::Null, e) => assert_eq!(&got.unwrap_err(), e, "{step}"),
            (j, _) => assert_eq!(&got.unwrap(), j, "{step}"),
        }
    }
    handles.values().for_each(|h| bridge::free(*h));
}
