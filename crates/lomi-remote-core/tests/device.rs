//! `device.*` bridge operations: create, re-derive, registration signature.

use lomi_remote_core::bridge;
use lomi_remote_crypto::{SignedBundle, device_registration_message};
use serde_json::{Value, json};

const ACC: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const DEV: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

fn call(op: &str, args: Value, payload: &[u8]) -> Result<Vec<u8>, Value> {
    let out = bridge::call(0, op, &serde_json::to_vec(&args).unwrap(), payload);
    match out[0] {
        0 => Ok(out[1..].to_vec()),
        _ => Err(serde_json::from_slice(&out[1..]).unwrap()),
    }
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    lomi_remote_core::tunnel::unhex(s).unwrap()
}

/// `(info json, seed blob)` from the record list of `device.create`.
fn create(random: &str) -> (Value, Vec<u8>) {
    let data = call(
        "device.create",
        json!({"accountId": ACC, "deviceId": DEV, "random": random}),
        &[],
    )
    .unwrap();
    assert_eq!(data[0], 1);
    let n = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
    let info = serde_json::from_slice(&data[5..5 + n]).unwrap();
    assert_eq!(data[5 + n], 2);
    assert_eq!(&data[6 + n..10 + n], 97u32.to_be_bytes());
    let seeds = data[10 + n..].to_vec();
    assert_eq!(seeds.len(), 97);
    (info, seeds)
}

#[test]
fn create_then_rederive_the_same_bundle_and_sign_the_registration() {
    let random = "5a".repeat(100); // more than needed: the first 96 bytes count
    let (info, seeds) = create(&random);
    assert_eq!(seeds[0], 2);
    assert_eq!(seeds[1..], [0x5a; 96]);

    let again = call(
        "device.bundle",
        json!({"accountId": ACC, "deviceId": DEV}),
        &seeds,
    )
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&again).unwrap(), info);

    let bundle: SignedBundle = serde_json::from_value(info["bundle"].clone()).unwrap();
    let fp = bundle.bundle.fingerprint().unwrap();
    assert_eq!(info["fingerprint"], lomi_remote_core::tunnel::hex(&fp));
    assert_eq!(bundle.bundle.account_id, unhex::<16>(ACC));
    assert_eq!(bundle.bundle.subject_id, unhex::<16>(DEV));
    bundle.verify(&fp).unwrap();

    // The check auth-app makes: composite signature over the CBOR registration message.
    let challenge = [9u8; 32];
    let sig = call(
        "device.signRegistration",
        json!({"accountId": ACC, "deviceId": DEV, "challenge": "09".repeat(32)}),
        &seeds,
    )
    .unwrap();
    let sig: Value = serde_json::from_slice(&sig).unwrap();
    let sig = unhex::<3373>(sig["signature"].as_str().unwrap());
    lomi_remote_crypto::sig::verify(
        &bundle.bundle.identity_key,
        &device_registration_message(&challenge, &unhex(ACC), &fp),
        &sig,
    )
    .unwrap();
}

#[test]
fn different_random_gives_a_different_identity() {
    let (a, _) = create(&"01".repeat(96));
    let (b, _) = create(&"02".repeat(96));
    assert_ne!(a["fingerprint"], b["fingerprint"]);
}

#[test]
fn bad_input_is_rejected() {
    let args = |random: &str| json!({"accountId": ACC, "deviceId": DEV, "random": random});
    let one_zero_seed = "00".repeat(32) + &"01".repeat(64);
    for bad in [
        "".to_owned(),
        "00".repeat(95),
        "zz".repeat(96),
        "00".repeat(96),
        one_zero_seed,
    ] {
        assert_eq!(
            call("device.create", args(&bad), &[]).unwrap_err()["code"],
            "badArgs"
        );
    }
    let ids = json!({"accountId": ACC, "deviceId": DEV});
    assert_eq!(
        call("device.bundle", ids.clone(), &[2; 96]).unwrap_err()["code"],
        "badIdentity"
    );
    let (_, seeds) = create(&"03".repeat(96));
    assert_eq!(
        call("device.signRegistration", ids, &seeds).unwrap_err()["code"],
        "badArgs"
    );
}

fn hex(b: &[u8]) -> String {
    lomi_remote_core::tunnel::hex(b)
}

/// The `device-identity` scenario of `core-scenarios.json`, produced by this core
/// (`LOMI_WRITE_DEVICE_SCENARIO=1` regenerates it): the same bytes in every compilation.
#[test]
fn shared_device_scenario_is_current() {
    let random = hex(&(0..96u8).collect::<Vec<_>>());
    let ids = json!({"accountId": ACC, "deviceId": DEV});
    let with = |k: &str, v: &str| {
        let mut a = ids.clone();
        a[k] = json!(v);
        a
    };
    let run = |op: &str, args: &Value, payload: &[u8]| call(op, args.clone(), payload);
    let create_args = with("random", &random);
    let created = run("device.create", &create_args, &[]).unwrap();
    let (_, seeds) = create(&random);
    let blob = format!("hex:{}", hex(&seeds));
    let ok = |op: &str, args: Value, out: Vec<u8>| json!({"op": op, "args": args, "payload": blob, "expect": {"hex": hex(&out)}});
    let reg = with("challenge", &"09".repeat(32));
    let bad_reg = with("challenge", "09");
    let zeros = with("random", &"00".repeat(96));
    let mut steps = vec![
        json!({"op": "device.create", "args": create_args, "expect": {"hex": hex(&created)}}),
        ok(
            "device.bundle",
            ids.clone(),
            run("device.bundle", &ids, &seeds).unwrap(),
        ),
        ok(
            "device.signRegistration",
            reg.clone(),
            run("device.signRegistration", &reg, &seeds).unwrap(),
        ),
    ];
    steps.push(
        json!({"op": "device.signRegistration", "args": bad_reg, "payload": blob,
        "expect": {"error": {"code": "badArgs"}}}),
    );
    steps.push(
        json!({"op": "device.create", "args": zeros, "expect": {"error": {"code": "badArgs"}}}),
    );
    let want = json!({"name": "device-identity", "steps": steps});

    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test-vectors/core-scenarios.json");
    let mut file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let list = file["scenarios"].as_array_mut().unwrap();
    let at = list
        .iter()
        .position(|s| s["name"] == "device-identity")
        .unwrap();
    if std::env::var_os("LOMI_WRITE_DEVICE_SCENARIO").is_some() {
        list[at] = want;
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&file).unwrap()),
        )
        .unwrap();
    } else {
        assert_eq!(list[at], want, "regenerate: LOMI_WRITE_DEVICE_SCENARIO=1");
    }
}
