//! Pairing in the client core, the viewer side (`docs/specs/pairing.md` §5.5, §9.1, §11): the code
//! held for 10 minutes, `pair.created` verification and pinning, the partner-only Host filter,
//! `access.changed`, `pair.revoked`, the `pair.*` bridge operations against
//! `contracts/pairing-vectors.json`, and the shared `pairing` scenario in
//! `test-vectors/core-scenarios.json` (`LOMI_WRITE_PAIRING_SCENARIO=1` regenerates it).
use lomi_remote_core::bridge;
use lomi_remote_core::directory::{Directory, Effect, Error, Key};
use lomi_remote_core::session::{SessionOutcome, parse_session_response};
use lomi_remote_crypto::pairing::{self, PairCode, PairKey, parse_code};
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
const CODE: &str = "K7Q4M2XD";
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
    /// This viewer shows a code.
    fn open(&self, d: &mut Directory) -> PairCode {
        d.pair_code_new(
            &self.device,
            &self.viewer_host.unwrap_or(pairing::NONE),
            NOW,
        )
        .unwrap()
        .code
    }
    fn proof(&self, code: &PairCode) -> [u8; 32] {
        PairKey::derive(code, &uuid(ACCOUNT)).host_proof(
            &self.host_fp(),
            &self.sharer_device.unwrap_or(pairing::NONE),
        )
    }
    /// The `pair.created` device-feed event, as the server builds it.
    fn event(&self, proof: [u8; 32]) -> Value {
        json!({
            "seq": "9120", "pairId": PAIR, "epoch": "1", "you": 2,
            "partner": {"slot": 1, "kind": "desktop", "name": "woro-macbook",
                "deviceId": "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c", "hostId": HOST,
                "deviceFingerprint": self.sharer_device.map(|f| hex(&f)),
                "hostFingerprint": hex(&self.host_fp()), "lastSeenAt": null},
            "hostProof": hex(&proof),
        })
    }
    fn apply(&self, d: &mut Directory, event: &Value, now: u64) -> Result<String, Error> {
        d.apply_pair_created(event.as_object().unwrap(), now)
            .map(|c| c.check.as_str().to_owned())
    }
    fn check(&self) -> String {
        pairing::check(
            &self.host_fp(),
            &self.sharer_device.unwrap_or(pairing::NONE),
            &self.device,
            &self.viewer_host.unwrap_or(pairing::NONE),
        )
        .as_str()
        .to_owned()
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
    let code = r.open(&mut d);
    assert_eq!(
        r.apply(&mut d, &r.event(r.proof(&code)), NOW + 1000),
        Ok(r.check())
    );
    (d, r)
}

#[test]
fn a_code_is_derived_held_and_wiped() {
    let r = Created::desktop_to_desktop();
    let mut d = Directory::new(ACCOUNT, DEVICE);
    assert!(d.pair_code(NOW).is_none() && !d.has_pair_code());
    let offer = d
        .pair_code_new(&r.device, &r.viewer_host.unwrap(), NOW)
        .unwrap();
    let key = PairKey::derive(&offer.code, &uuid(ACCOUNT));
    assert_eq!(offer.lookup, key.lookup());
    assert_eq!(
        offer.device_proof,
        key.device_proof(&r.device, &r.viewer_host.unwrap())
    );
    assert_eq!(offer.expires_at, NOW + PAIR_CODE_TTL_MS);
    assert_eq!(
        d.pair_code(NOW + PAIR_CODE_TTL_MS - 1)
            .map(|(c, at)| (c.clone(), at)),
        Some((offer.code.clone(), offer.expires_at))
    );
    // A new code replaces it.
    let second = d.pair_code_new(&r.device, &pairing::NONE, NOW).unwrap();
    assert_ne!(second.code, offer.code);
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
    assert_eq!(p.check.as_deref(), Some(r.check().as_str()));
    // A replay of the same event changes nothing and needs no code.
    let again = d
        .apply_pair_created(r.event([0; 32]).as_object().unwrap(), NOW + 2000)
        .unwrap();
    assert_eq!(again.check.as_str(), r.check());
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
fn created_refuses_anything_the_code_does_not_vouch_for() {
    let r = Created::desktop_to_desktop();
    // Each case edits the good event (built from the held code) or the clock.
    let cases: Vec<(&str, Box<dyn Fn(&mut Value, &PairCode)>, u64)> = vec![
        (
            "good, but expired",
            Box::new(|_, _| {}),
            NOW + PAIR_CODE_TTL_MS,
        ),
        (
            "other code",
            Box::new(|e, _| {
                let other = parse_code("K7Q4M2XE").unwrap();
                e["hostProof"] = json!(hex(&Created::desktop_to_desktop().proof(&other)));
            }),
            NOW + 1,
        ),
        (
            "flipped proof",
            Box::new(|e, c| {
                let mut p = Created::desktop_to_desktop().proof(c);
                p[0] ^= 1;
                e["hostProof"] = json!(hex(&p));
            }),
            NOW + 1,
        ),
        (
            "sharer host key record differs",
            Box::new(|e, _| e["partner"]["hostFingerprint"] = json!(hex(&fp("other")))),
            NOW + 1,
        ),
        (
            "sharer device key record differs",
            Box::new(|e, _| e["partner"]["deviceFingerprint"] = json!(hex(&fp("other")))),
            NOW + 1,
        ),
        (
            "sharer device key dropped",
            Box::new(|e, _| e["partner"]["deviceFingerprint"] = Value::Null),
            NOW + 1,
        ),
        (
            "no Host key",
            Box::new(|e, _| e["partner"]["hostFingerprint"] = Value::Null),
            NOW + 1,
        ),
        (
            "not the viewer",
            Box::new(|e, _| e["you"] = json!(1)),
            NOW + 1,
        ),
        (
            "partner in the viewer slot",
            Box::new(|e, _| e["partner"]["slot"] = json!(2)),
            NOW + 1,
        ),
        (
            "partner cannot share",
            Box::new(|e, _| e["partner"]["kind"] = json!("mobile")),
            NOW + 1,
        ),
        (
            "no proof",
            Box::new(|e, _| {
                e.as_object_mut().unwrap().remove("hostProof");
            }),
            NOW + 1,
        ),
        (
            "unknown field",
            Box::new(|e, _| e["surprise"] = json!(1)),
            NOW + 1,
        ),
        (
            "short proof",
            Box::new(|e, _| {
                let p = e["hostProof"].as_str().unwrap()[..62].to_owned();
                e["hostProof"] = json!(p);
            }),
            NOW + 1,
        ),
    ];
    for (name, edit, now) in cases {
        let mut d = Directory::new(ACCOUNT, DEVICE);
        let code = r.open(&mut d);
        let mut event = r.event(r.proof(&code));
        edit(&mut event, &code);
        assert_eq!(
            r.apply(&mut d, &event, now),
            Err(Error::ProofMismatch),
            "{name}"
        );
        assert!(d.pair().is_none(), "{name}");
        assert_eq!(d.host_pin(HOST), (None, false), "{name}");
        assert!(
            !d.has_pair_code(),
            "{name}: a failed attempt uses the code up"
        );
    }
    // No held code at all (reload, other tab): refused too.
    let mut d = Directory::new(ACCOUNT, DEVICE);
    let code = parse_code(CODE).unwrap();
    assert_eq!(
        r.apply(&mut d, &r.event(r.proof(&code)), NOW),
        Err(Error::ProofMismatch)
    );
    assert!(d.pair().is_none());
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
    assert_eq!(
        d.trust_pair(PAIR, 2, Some(key), Some("QS0TWNFM")),
        Ok(Effect::Changed)
    );
    assert_eq!(
        d.trust_pair(PAIR, 2, None, None),
        Ok(Effect::Unchanged),
        "None keeps the key"
    );
    assert_eq!(
        d.trust_pair(PAIR, 2, Some(key), Some("bad")),
        Err(Error::Malformed)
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
    let v: Value =
        serde_json::from_str(include_str!("../../../contracts/pairing-vectors.json")).unwrap();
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
        let k = PairKey::derive(&code, &account);
        assert_eq!(hex(&k.lookup()), c["lookup"]);
        let (h, cd, d, rh) = (
            vfp(&c["hostFingerprint"]),
            vfp(&c["sharerDeviceFingerprint"]),
            vfp(&c["deviceFingerprint"]),
            vfp(&c["viewerHostFingerprint"]),
        );
        let host_proof = pairing::hex32(c["hostProof"].as_str().unwrap()).unwrap();
        let device_proof = pairing::hex32(c["deviceProof"].as_str().unwrap()).unwrap();
        assert_eq!(k.host_proof(&h, &cd), host_proof);
        assert_eq!(k.device_proof(&d, &rh), device_proof);
        assert!(k.verify_host_proof(&h, &cd, &host_proof));
        assert!(k.verify_device_proof(&d, &rh, &device_proof));
        // Any other key, field order, flipped bit or length fails.
        assert!(!k.verify_host_proof(&cd, &h, &host_proof) || h == cd);
        assert!(!k.verify_device_proof(&rh, &d, &device_proof) || d == rh);
        let mut bad = host_proof;
        bad[31] ^= 1;
        assert!(!k.verify_host_proof(&h, &cd, &bad));
        assert!(!k.verify_host_proof(&h, &cd, &host_proof[..31]));
        assert!(!k.verify_device_proof(&d, &rh, &host_proof));
        assert_eq!(pairing::check(&h, &cd, &d, &rh).as_str(), c["check"]);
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
    d.trust_pair(PAIR, 2, Some(key), None).unwrap();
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
fn bridge_pair_ops_reproduce_the_vectors() {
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
        let prepared = call(
            0,
            "pair.prepare",
            json!({"code": c["code"], "accountId": c["accountId"],
            "deviceFingerprint": c["deviceFingerprint"],
            "viewerHostFingerprint": c["viewerHostFingerprint"]}),
            &[],
        )
        .unwrap();
        assert_eq!(
            prepared,
            json!({"lookup": c["lookup"], "deviceProof": c["deviceProof"]})
        );
    }
    assert_eq!(
        call(
            0,
            "pair.prepare",
            json!({"code": "k7q4-m2xd", "accountId": ACCOUNT, "deviceFingerprint": hex(&[1; 32])}),
            &[]
        ),
        Err(json!({"code": "invalidCode"}))
    );
}

/// The `pairing` scenario of `core-scenarios.json`: every compilation (Rust, WASM, mobile)
/// parses, prepares, verifies a redeem, lists only the partner, applies `access.changed` and
/// `pair.revoked` with identical bytes.
fn scenario() -> Value {
    let v = vectors();
    let mut steps = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        steps.push(
            json!({"op": "pair.parseCode", "args": {"input": c["display"]},
            "expect": {"json": {"code": c["code"], "display": c["display"]}}}),
        );
        steps.push(json!({"op": "pair.prepare", "args": {"code": c["code"], "accountId": c["accountId"],
            "deviceFingerprint": c["deviceFingerprint"], "viewerHostFingerprint": c["viewerHostFingerprint"]},
            "expect": {"json": {"lookup": c["lookup"], "deviceProof": c["deviceProof"]}}}));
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
    let check = r.check();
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
    steps.push(json!({"op": "directory.applyPairCreated", "on": "d",
        "args": {"data": r.event([7; 32]), "nowMs": NOW},
        "expect": {"error": {"code": "proofMismatch"}}}));
    // The desktop's own Host verified the pair: the key is pinned through `pair.trust`.
    steps.push(
        json!({"op": "directory.trustPair", "on": "d", "args": {"pairId": PAIR, "epoch": "1",
        "hostFingerprint": hex(&r.host_fp()), "check": check}, "expect": {"json": {"effect": "changed"}}}),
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
    let pair_view = json!({"pairId": PAIR, "epoch": "2", "check": check, "partnerName": "woro-macbook",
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
