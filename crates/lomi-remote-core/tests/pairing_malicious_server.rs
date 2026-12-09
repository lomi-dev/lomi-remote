//! A malicious server between the viewer and the sharer's Host (`docs/specs/pairing.md` §5.4-5.6,
//! §8.2). The viewer is the real core driven through `bridge::call` (`directory.pairCodeNew`,
//! `directory.applyPairCreated`); the Host side is the real CPace in `lomi_remote_crypto::pairing`
//! given the code its owner typed. The server relays, replaces and replays; it never knows the
//! code, so every attack must end in `retry`/`failed`/`ignored`, never in `paired`. The Host's own
//! state machine is covered in `lomi-host` (`unix/pairing.rs` tests, wrong `deviceConfirm`, open
//! exchange mismatch); here the Host side is the crypto: `verify_device_confirm`.
use lomi_remote_core::bridge;
use lomi_remote_crypto::pairing::{self, HostResponse, PairCode, ViewerExchange, parse_code};
use lomi_remote_crypto::{Identity, Role};
use serde_json::{Value, json};

const ACCOUNT: &str = "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7";
const DEVICE: &str = "9c8b7a6f-5e4d-4c3b-8a2f-1e0d9c8b7a6f";
const HOST: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
const PAIR: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";
const NOW: u64 = 1_765_031_300_000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn uuid(s: &str) -> [u8; 16] {
    lomi_remote_core::tunnel::unhex(&s.replace('-', "")).unwrap()
}
fn unhex<const N: usize>(v: &Value) -> [u8; N] {
    lomi_remote_core::tunnel::unhex(v.as_str().unwrap()).unwrap()
}
fn fp(label: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(label.as_bytes()).into()
}
fn guess(n: usize) -> PairCode {
    // Distinct wrong codes; none equals a random real code except with probability 2^-40.
    parse_code(&format!("K7Q4M2X{}", ["E", "F", "G", "H", "J", "K"][n])).unwrap()
}

/// The four keys of `T` as the honest parties hold them.
#[derive(Clone, Copy)]
struct Keys {
    host: [u8; 32],
    sharer_device: [u8; 32],
    device: [u8; 32],
    viewer_host: [u8; 32],
}
impl Keys {
    fn new() -> Self {
        let mut blob = vec![2u8];
        blob.extend((0..96u8).map(|i| i.wrapping_mul(3) | 1));
        let host = Identity::from_seed_blob(&blob, uuid(ACCOUNT), uuid(HOST), Role::Host, 1)
            .unwrap()
            .public_bundle()
            .bundle
            .fingerprint()
            .unwrap();
        Keys {
            host,
            sharer_device: fp("sharer-device"),
            device: fp("device"),
            viewer_host: fp("viewer-host"),
        }
    }
    /// The Host's computation for the exchange the server showed it (`open`: sid, Ya and the
    /// viewer keys as the server reports them; `own`: the Host's real keys).
    fn host(&self, code: &PairCode, sid: &[u8; 16], ya: &[u8; 32], open: &Keys) -> HostResponse {
        pairing::respond(
            code,
            &uuid(ACCOUNT),
            sid,
            ya,
            &self.host,
            &self.sharer_device,
            &open.device,
            &open.viewer_host,
            &uuid(PAIR),
        )
        .unwrap()
    }
    /// The `pair.created` event the server hands the viewer; `shown` are the sharer keys in it.
    fn event(&self, sid: &[u8; 16], yb: &[u8; 32], confirm: &[u8; 32], shown: &Keys) -> Value {
        json!({
            "seq": "9120", "pairId": PAIR, "epoch": "1", "you": 2,
            "partner": {"slot": 1, "kind": "desktop", "name": "woro-macbook",
                "deviceId": "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c", "hostId": HOST,
                "deviceFingerprint": hex(&shown.sharer_device),
                "hostFingerprint": hex(&shown.host), "lastSeenAt": null},
            "sid": hex(sid), "yb": hex(yb), "hostConfirm": hex(confirm),
        })
    }
    fn honest_event(&self, sid: &[u8; 16], r: &HostResponse) -> Value {
        self.event(sid, &r.yb, &r.host_confirm, self)
    }
}

/// The real viewer core behind the bridge; `to_server` collects every body it would send.
struct Viewer {
    h: u32,
    keys: Keys,
    code: PairCode,
    sid: [u8; 16],
    ya: [u8; 32],
    to_server: Vec<Value>,
}
impl Viewer {
    fn new(keys: Keys) -> Self {
        let call = |op, args: Value| {
            let out = bridge::call(0, op, &serde_json::to_vec(&args).unwrap(), &[]);
            serde_json::from_slice::<Value>(&out[1..]).unwrap()
        };
        let h = call(
            "directory.new",
            json!({"accountId": ACCOUNT, "deviceId": DEVICE}),
        )["handle"]
            .as_u64()
            .unwrap() as u32;
        let new = Self::call(
            h,
            "directory.pairCodeNew",
            json!({"deviceFingerprint": hex(&keys.device),
                "viewerHostFingerprint": hex(&keys.viewer_host),
                "name": "iPhone", "hostId": null, "nowMs": NOW}),
        )
        .unwrap();
        Viewer {
            h,
            keys,
            code: parse_code(new["code"].as_str().unwrap()).unwrap(),
            sid: unhex(&new["request"]["sid"]),
            ya: unhex(&new["request"]["ya"]),
            to_server: vec![new["request"].clone()],
        }
    }
    fn call(h: u32, op: &str, args: Value) -> Result<Value, Value> {
        let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), &[]);
        let v = serde_json::from_slice(&out[1..]).unwrap();
        if out[0] == 0 { Ok(v) } else { Err(v) }
    }
    /// Deliver `pair.created`; records what the platform would send to the server and follows a
    /// retry to the new exchange.
    fn deliver(&mut self, event: &Value) -> Result<Value, Value> {
        let out = Self::call(
            self.h,
            "directory.applyPairCreated",
            json!({"data": event, "nowMs": NOW + 1}),
        )?;
        for key in ["retry", "confirm"] {
            if let Some(body) = out.get(key) {
                self.to_server.push(body.clone());
            }
        }
        if out["outcome"] == "retry" {
            self.sid = unhex(&out["retry"]["sid"]);
            self.ya = unhex(&out["retry"]["ya"]);
        }
        Ok(out)
    }
    fn exchange(&self) -> Value {
        Self::call(self.h, "directory.pairCodeState", json!({"nowMs": NOW})).unwrap()["exchange"]
            .clone()
    }
    fn is_open(&self) -> bool {
        Self::call(self.h, "directory.pairCodeState", json!({"nowMs": NOW})).unwrap()["open"]
            == true
    }
    fn paired(&self) -> bool {
        Self::call(self.h, "directory.snapshot", json!({})).unwrap()["pair"] != Value::Null
    }
    /// What an honest Host answers for the exchange currently open.
    fn honest(&self, code: &PairCode) -> HostResponse {
        self.keys.host(code, &self.sid, &self.ya, &self.keys)
    }
    /// Nothing the viewer sent to the server contains the code in any spelling.
    fn assert_code_not_sent(&self) {
        let sent = serde_json::to_string(&self.to_server)
            .unwrap()
            .to_uppercase();
        let (plain, shown) = (
            self.code.as_str().to_uppercase(),
            self.code.display().to_uppercase(),
        );
        assert!(
            !sent.contains(&plain) && !sent.contains(&shown),
            "code in {sent}"
        );
    }
}
impl Drop for Viewer {
    fn drop(&mut self) {
        bridge::free(self.h);
    }
}

fn outcome(v: &Result<Value, Value>) -> &str {
    v.as_ref()
        .map(|o| o["outcome"].as_str().unwrap())
        .unwrap_or("error")
}

#[test]
fn honest_relay_pairs_and_the_host_accepts_the_device_confirm() {
    let keys = Keys::new();
    let mut v = Viewer::new(keys);
    let host = v.honest(&v.code.clone());
    let out = v
        .deliver(&keys.honest_event(&v.sid.clone(), &host))
        .unwrap();
    assert_eq!(out["outcome"], "paired");
    let sent: [u8; 32] = unhex(&out["confirm"]["deviceConfirm"]);
    assert!(pairing::verify_device_confirm(
        &host.expected_device_confirm,
        &sent
    ));
    assert!(v.paired() && !v.is_open());
    v.assert_code_not_sent();
}

#[test]
fn replacing_ya_or_yb_with_a_point_from_a_guessed_code_never_pairs() {
    let keys = Keys::new();
    // Yb replaced (the viewer side): the server answers as a Host that typed a wrong code.
    let mut v = Viewer::new(keys);
    let forged = v.honest(&guess(0));
    let real = v.honest(&v.code.clone());
    let sid = v.sid;
    // Forged Yb, forged hostConfirm.
    assert_eq!(
        outcome(&v.deliver(&keys.honest_event(&sid, &forged))),
        "retry"
    );
    assert!(!v.paired() && v.is_open());
    // Real Host answer with only Yb swapped for the guessed one (confirm no longer matches).
    let mut v2 = Viewer::new(keys);
    let (real2, forged2) = (v2.honest(&v2.code.clone()), v2.honest(&guess(1)));
    let e = keys.event(&v2.sid.clone(), &forged2.yb, &real2.host_confirm, &keys);
    assert_eq!(outcome(&v2.deliver(&e)), "retry");
    assert!(!v2.paired());
    drop(real);

    // Ya replaced (the Host side): the Host, which typed the right code, sees a point built
    // from the server's guess. Its viewer-side confirm cannot be matched by the server.
    let v3 = Viewer::new(keys);
    let bad_ya = *ViewerExchange::start(&guess(2), &uuid(ACCOUNT))
        .unwrap()
        .ya();
    let host = keys.host(&v3.code, &v3.sid, &bad_ya, &keys);
    // The viewer gets that Host's answer: Yb is for another Ya, so it is a typo, not a pair.
    let mut v3 = v3;
    assert_eq!(
        outcome(&v3.deliver(&keys.honest_event(&v3.sid.clone(), &host))),
        "retry"
    );
    // What the server can compute without the code: a confirm run with its own guess, or with
    // the honest viewer's confirm for the real Ya. Neither is what the Host expects.
    let mitm = keys.host(&guess(2), &v3.sid, &bad_ya, &keys);
    assert!(!pairing::verify_device_confirm(
        &host.expected_device_confirm,
        &mitm.expected_device_confirm
    ));
    assert!(!pairing::verify_device_confirm(
        &host.expected_device_confirm,
        &mitm.host_confirm
    ));
    assert!(!pairing::verify_device_confirm(
        &host.expected_device_confirm,
        &host.host_confirm
    ));
    assert!(!pairing::verify_device_confirm(
        &host.expected_device_confirm,
        &[0; 32]
    ));
    for v in [&v, &v2, &v3] {
        v.assert_code_not_sent();
    }
}

#[test]
fn swapping_any_one_of_the_four_fingerprints_never_pairs() {
    let keys = Keys::new();
    let other = fp("attacker");
    // Fingerprints the viewer reads from the event (sharer host key, sharer device key).
    for (name, shown) in [
        (
            "host",
            Keys {
                host: other,
                ..keys
            },
        ),
        (
            "sharer device",
            Keys {
                sharer_device: other,
                ..keys
            },
        ),
    ] {
        let mut v = Viewer::new(keys);
        let host = v.honest(&v.code.clone());
        assert_eq!(
            outcome(&v.deliver(&keys.event(&v.sid.clone(), &host.yb, &host.host_confirm, &shown))),
            "retry",
            "{name}"
        );
        assert!(!v.paired(), "{name}");
        v.assert_code_not_sent();
    }
    // Viewer keys in the Host's open result. The Host folds them into T, so hostConfirm no longer
    // matches the viewer's own keys, and the Host's expected deviceConfirm is not the honest one.
    let (code, account) = (parse_code("K7Q4M2XE").unwrap(), uuid(ACCOUNT));
    let (sid, scalar) = ([7u8; 16], [9u8; 64]);
    for (name, open) in [
        (
            "viewer device",
            Keys {
                device: other,
                ..keys
            },
        ),
        (
            "viewer host",
            Keys {
                viewer_host: other,
                ..keys
            },
        ),
    ] {
        let mut v = Viewer::new(keys);
        let host = keys.host(&v.code, &v.sid, &v.ya, &open);
        assert_eq!(
            outcome(&v.deliver(&keys.honest_event(&v.sid.clone(), &host))),
            "retry",
            "{name}"
        );
        assert!(!v.paired(), "{name}");
        v.assert_code_not_sent();

        // Same exchange, same Host scalar: only the swapped key differs.
        let viewer = ViewerExchange::start_with(&code, &account, sid, &scalar).unwrap();
        let args = |k: &Keys| {
            (
                code.clone(),
                account,
                sid,
                *viewer.ya(),
                keys.host,
                keys.sharer_device,
                k.device,
                k.viewer_host,
                uuid(PAIR),
            )
        };
        let run = |k: &Keys| {
            let (c, a, s, y, h, sd, d, vh, p) = args(k);
            pairing::respond_with(&c, &a, &s, &y, &h, &sd, &d, &vh, &p, &[5; 64]).unwrap()
        };
        let (honest, swapped) = (run(&keys), run(&open));
        let confirm = viewer
            .finish(
                &honest.yb,
                &honest.host_confirm,
                &keys.host,
                &keys.sharer_device,
                &keys.device,
                &keys.viewer_host,
                &uuid(PAIR),
            )
            .unwrap();
        assert!(
            pairing::verify_device_confirm(&honest.expected_device_confirm, &confirm),
            "{name}"
        );
        assert!(
            !pairing::verify_device_confirm(&swapped.expected_device_confirm, &confirm),
            "{name}"
        );
    }
}

#[test]
fn replaying_an_old_exchange_never_pairs() {
    let keys = Keys::new();
    let mut v = Viewer::new(keys);
    let (sid1, ya1) = (v.sid, v.ya);
    let old = v.honest(&v.code.clone()); // exchange 1, right code: valid only for sid1
    let old_event = keys.honest_event(&sid1, &old);
    // Exchange 1 fails (the server guesses), exchange 2 starts with a new sid.
    assert_eq!(
        outcome(&v.deliver(&keys.honest_event(&sid1, &v.honest(&guess(0))))),
        "retry"
    );
    assert_ne!(v.sid, sid1);
    assert_ne!(v.ya, ya1);
    // The valid-looking pair.created of the old sid is ignored.
    assert_eq!(outcome(&v.deliver(&old_event)), "ignored");
    assert_eq!(v.exchange(), 2);
    // Old Yb and hostConfirm under the new sid: wrong transcript, a typo.
    let replay = keys.event(&v.sid.clone(), &old.yb, &old.host_confirm, &keys);
    assert_eq!(outcome(&v.deliver(&replay)), "retry");
    assert!(!v.paired());
    assert_eq!(v.exchange(), 3);
    v.assert_code_not_sent();
}

#[test]
fn one_exchange_is_one_guess_and_a_code_allows_three() {
    let keys = Keys::new();
    let mut v = Viewer::new(keys);
    let mut counted = 0;
    let mut last = String::new();
    for round in 0..6 {
        let sid = v.sid;
        // The same exchange (same sid) answered twice with different guesses.
        let first = v.deliver(&keys.honest_event(&sid, &v.honest(&guess(round))));
        let second = v.deliver(&keys.honest_event(&sid, &v.honest(&guess(round + 1))));
        let third = v.deliver(&keys.honest_event(&sid, &v.honest(&v.code.clone())));
        if matches!(outcome(&first), "retry" | "failed") {
            counted += 1;
        }
        // The first event consumed the exchange: later ones for that sid are ignored or refused.
        for o in [&second, &third] {
            assert!(matches!(outcome(o), "ignored" | "error"), "{o:?}");
        }
        assert!(!v.paired());
        last = outcome(&first).to_owned();
        if !v.is_open() {
            break;
        }
    }
    assert_eq!(counted, 3);
    assert_eq!(last, "failed");
    v.assert_code_not_sent();
}

#[test]
fn after_three_failed_exchanges_the_code_is_gone_and_nothing_pairs() {
    let keys = Keys::new();
    let mut v = Viewer::new(keys);
    let mut sids = vec![v.sid];
    for n in 0..2 {
        let e = keys.honest_event(&v.sid.clone(), &v.honest(&guess(n)));
        assert_eq!(outcome(&v.deliver(&e)), "retry");
        sids.push(v.sid);
    }
    let right = v.honest(&v.code.clone());
    let right_event = keys.honest_event(&v.sid.clone(), &right);
    let e = keys.honest_event(&v.sid.clone(), &v.honest(&guess(2)));
    let out = v.deliver(&e).unwrap();
    assert_eq!(
        (&out["outcome"], &out["reason"]),
        (&json!("failed"), &json!("exhausted"))
    );
    assert!(!v.is_open());
    // Even the correct answer for the last exchange, and for every earlier sid, cannot pair now.
    for sid in &sids {
        let r = v.deliver(&keys.honest_event(sid, &v.honest(&v.code.clone())));
        assert!(
            matches!(&r, Err(e) if e.to_string().contains("proofMismatch")),
            "{r:?}"
        );
    }
    let r = v.deliver(&right_event);
    assert!(
        matches!(&r, Err(e) if e.to_string().contains("proofMismatch")),
        "{r:?}"
    );
    assert!(!v.paired());
    v.assert_code_not_sent();
}
