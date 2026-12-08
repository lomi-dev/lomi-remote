//! Reference generator and check of `contracts/pq-vectors.json` (docs/specs/pq-crypto.md §3, §4,
//! §7): composite signatures, a public bundle, the device registration message and a Host key
//! commitment, for every other language and runtime. Every signature is deterministic, so the
//! file never changes unless the format does.
//! Regenerate: `LOMI_WRITE_PQ_VECTORS=1 cargo test -p lomi-remote-core --test pq_vectors`
use lomi_remote_core::tunnel::hex;
use lomi_remote_crypto::sig::{self, SigningKey};
use lomi_remote_crypto::{
    AccountIndependentHostKey, Identity, Role, SignedHostKeyCommitment, device_registration_message,
};
use lomi_remote_protocol::{SignedHostKeyCommitmentWire, SignedIdentityWire};
use serde_json::{Value, json};
use std::path::PathBuf;

fn seq(from: u8) -> [u8; 32] {
    std::array::from_fn(|i| from.wrapping_add(i as u8))
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
/// `0x02 | ed25519 seed | ml-dsa seed | channel seed`.
fn blob(ed: u8, ml: u8, ch: u8) -> Vec<u8> {
    [&[2u8][..], &seq(ed), &seq(ml), &seq(ch)].concat()
}

fn composite() -> Value {
    let key = SigningKey::from_seeds(&seq(0), &seq(32));
    let pk = key.public_key().to_bytes();
    let mut cases = Vec::new();
    for (name, msg) in [
        ("empty", Vec::new()),
        ("ascii", b"lomi post-quantum".to_vec()),
        ("bytes-300", (0..300).map(|i| i as u8).collect()),
    ] {
        let sig = key.sign(&msg);
        let mut case = |n: String, pk: &[u8], sig: &[u8], valid: bool| {
            let ok = sig::verify(pk, &msg, sig).is_ok();
            assert_eq!(ok, valid, "{n}");
            cases.push(
                json!({"name": n, "publicKey": hex(pk), "message": hex(&msg),
                "signature": hex(sig), "valid": valid}),
            );
        };
        case(format!("{name}/valid"), &pk, &sig, true);
        let mut bad = sig;
        bad[0] ^= 1; // Ed25519 half
        case(format!("{name}/ed25519-half-flipped"), &pk, &bad, false);
        let mut bad = sig;
        bad[64 + 100] ^= 1; // ML-DSA half
        case(format!("{name}/ml-dsa-half-flipped"), &pk, &bad, false);
        case(
            format!("{name}/signature-too-short"),
            &pk,
            &sig[..sig::SIGNATURE_LEN - 1],
            false,
        );
        case(format!("{name}/ed25519-half-only"), &pk, &sig[..64], false);
        case(
            format!("{name}/public-key-too-short"),
            &pk[..sig::PUBLIC_KEY_LEN - 1],
            &sig,
            false,
        );
    }
    json!({"edSeed": hex(&seq(0)), "mlDsaSeed": hex(&seq(32)), "publicKey": hex(&pk),
        "publicKeyLength": sig::PUBLIC_KEY_LEN, "signatureLength": sig::SIGNATURE_LEN,
        "messagePrefix": hex(b"lomi-remote/composite-sig/ed25519+ml-dsa-65\0"), "cases": cases})
}

fn vectors() -> Value {
    let account = [0xa1u8; 16];
    let device = [0xc3u8; 16];
    let device_blob = blob(0, 32, 64);
    let id = Identity::from_seed_blob(&device_blob, account, device, Role::Device, 1).unwrap();
    let signed = id.public_bundle();
    let canonical = signed.bundle.canonical().unwrap();
    let fp = signed.bundle.fingerprint().unwrap();
    signed.verify(&fp).unwrap();
    let wire = signed.to_wire().unwrap();
    let wire_json = serde_json::to_value(&wire).unwrap();
    let w: SignedIdentityWire = serde_json::from_value(wire_json.clone()).unwrap();
    assert_eq!(w.signature.expose_wire().len(), 2 * sig::SIGNATURE_LEN);
    assert_eq!(w.canonical_cbor.expose_wire().len(), 2 * canonical.len());
    let bundle = json!({
        "seedBlob": hex(&device_blob), "accountId": hex(&account), "subjectId": hex(&device),
        "role": 2, "keyVersion": 1,
        "identityKey": hex(&signed.bundle.identity_key), "channelKey": hex(&signed.bundle.channel_key),
        "canonicalCbor": hex(&canonical), "fingerprint": hex(&fp), "signature": hex(&signed.signature),
        "signedIdentityWire": wire_json,
    });

    let challenge = [9u8; 32];
    let message = device_registration_message(&challenge, &account, &fp);
    let registration = json!({"challenge": hex(&challenge), "accountId": hex(&account),
        "fingerprint": hex(&fp), "message": hex(&message),
        "signature": hex(&id.sign_device_registration(&challenge).unwrap())});

    // Host key commitment: seeds fixed, ids fixed.
    let host_blob = blob(100, 132, 164);
    let host = Identity::from_seed_blob(&host_blob, [0; 16], [0x5b; 16], Role::Host, 1).unwrap();
    let hb = host.public_bundle().bundle;
    let descriptor = AccountIndependentHostKey {
        version: 1,
        host_id: [0x5b; 16],
        role: Role::Host,
        key_version: 1,
        identity_key: hb.identity_key.clone(),
        channel_key: hb.channel_key,
    };
    let canonical = descriptor.canonical().unwrap();
    let signature = SigningKey::from_seeds(&seq(100), &seq(132))
        .sign(&canonical)
        .to_vec();
    let commitment = SignedHostKeyCommitment {
        descriptor: descriptor.clone(),
        signature,
    };
    commitment
        .verify(&descriptor.commitment().unwrap())
        .unwrap();
    let commitment_json = serde_json::to_value(&commitment).unwrap();
    serde_json::from_value::<SignedHostKeyCommitmentWire>(commitment_json.clone())
        .expect("matches the protocol DTO");
    let host_key_commitment = json!({"seedBlob": hex(&host_blob),
        "canonicalDescriptor": hex(&canonical), "commitment": hex(&descriptor.commitment().unwrap()),
        "signature": hex(&commitment.signature), "signedCommitment": commitment_json});

    json!({
        "description": "Post-quantum vectors (docs/specs/pq-crypto.md). Generated by crates/lomi-remote-core/tests/pq_vectors.rs; do not edit.",
        "composite": composite(),
        "bundle": bundle,
        "deviceRegistration": registration,
        "hostKeyCommitment": host_key_commitment,
    })
}

#[test]
fn pq_vectors_are_current() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/pq-vectors.json");
    let want = format!("{}\n", serde_json::to_string_pretty(&vectors()).unwrap());
    if std::env::var_os("LOMI_WRITE_PQ_VECTORS").is_some() {
        std::fs::write(&path, &want).unwrap();
    }
    let stored = std::fs::read_to_string(&path).expect("contracts/pq-vectors.json");
    assert!(stored == want, "regenerate: LOMI_WRITE_PQ_VECTORS=1");
    // Re-verify what a reader of the file sees.
    let v: Value = serde_json::from_str(&stored).unwrap();
    for c in v["composite"]["cases"].as_array().unwrap() {
        let ok = sig::verify(
            &unhex(c["publicKey"].as_str().unwrap()),
            &unhex(c["message"].as_str().unwrap()),
            &unhex(c["signature"].as_str().unwrap()),
        )
        .is_ok();
        assert_eq!(ok, c["valid"], "{}", c["name"]);
    }
}
