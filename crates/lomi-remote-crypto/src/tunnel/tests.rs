use super::*;
use serde_json::{json, Value};

const ACCOUNT: Id = [0xa1; 16];
const HOST_ID: Id = [0xb2; 16];
const DEVICE_ID: Id = [0xc3; 16];
const VECTOR_INTERVAL: u64 = 4;
const VECTORS: &str = include_str!("../../test-vectors/tunnel.json");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn seeded(role: Role, subject: Id, base: u8) -> Identity {
    let seed = |n: u8| Zeroizing::new([base + n; 32]);
    Identity::from_seeds(ACCOUNT, subject, role, 1, seed(0), seed(1), seed(2)).unwrap()
}

struct Fixture {
    host: Identity,
    device: Identity,
    prologue: TunnelPrologue,
}

fn fixture() -> Fixture {
    let host = seeded(Role::Host, HOST_ID, 0x10);
    let device = seeded(Role::Device, DEVICE_ID, 0x20);
    let prologue = TunnelPrologue {
        contract_hash: [0x77; 32],
        path: TunnelPath::Relay,
        circuit_id: [0x01; 16],
        nonce: [0x02; 16],
        host_id: HOST_ID,
        host_fingerprint: host.signed.bundle.fingerprint().unwrap(),
        device_fingerprint: device.signed.bundle.fingerprint().unwrap(),
        account_id: ACCOUNT,
    };
    Fixture {
        host,
        device,
        prologue,
    }
}

const E_DEVICE: [u8; 32] = [0x31; 32];
const E_HOST: [u8; 32] = [0x32; 32];
const HOST_SAS: [u8; SAS_LEN] = [0x41; SAS_LEN];
const DEVICE_SAS: [u8; SAS_LEN] = [0x42; SAS_LEN];
const HELLO: &[u8] = b"hello: device bundle and resume list";

/// Runs the full handshake; returns (device, host, msgs).
fn run(f: &Fixture, fixed: bool) -> (TunnelHandshake, TunnelHandshake, [Vec<u8>; 3]) {
    let (ed, eh) = (fixed.then_some(&E_DEVICE), fixed.then_some(&E_HOST));
    let mut d = TunnelHandshake::device_inner(&f.device, &f.prologue, &f.host.signed, ed).unwrap();
    let mut h = TunnelHandshake::host_inner(&f.host, &f.prologue, eh).unwrap();
    if fixed {
        d.device_sas = Some(Zeroizing::new(DEVICE_SAS));
        h.host_sas = Some(Zeroizing::new(HOST_SAS));
    }
    let m1 = d.write_message(&[]).unwrap();
    h.read_message(&m1).unwrap();
    let m2 = h.write_message(&[]).unwrap();
    d.read_message(&m2).unwrap();
    let m3 = d.write_message(HELLO).unwrap();
    assert_eq!(&**h.read_message(&m3).unwrap(), HELLO);
    h.verify_device(&f.device.signed).unwrap();
    (d, h, [m1, m2, m3])
}

fn pair(f: &Fixture) -> (Tunnel, Tunnel) {
    let (d, h, _) = run(f, false);
    (d.into_transport().unwrap(), h.into_transport().unwrap())
}

#[test]
fn happy_path_and_matching_codes() {
    let f = fixture();
    let (d, h, _) = run(&f, false);
    assert!(d.is_finished() && h.is_finished());
    let (ds, hsas) = (d.sas().unwrap(), h.sas().unwrap());
    let code = hsas.code().unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(code, ds.code_from_reveal(&hsas.reveal().unwrap()).unwrap());
    assert_eq!(
        h.remote_static().unwrap(),
        f.device.signed.bundle.channel_key
    );
    verify_device(
        &f.device.signed,
        &f.prologue.device_fingerprint,
        &ACCOUNT,
        &h.remote_static().unwrap(),
    )
    .unwrap();
    let (mut dt, mut ht) = (d.into_transport().unwrap(), h.into_transport().unwrap());
    assert_eq!(dt.handshake_hash(), ht.handshake_hash());
    let c = dt.encrypt(b"ping").unwrap();
    assert_eq!(&**ht.decrypt(&c).unwrap(), b"ping");
    let c = ht.encrypt(b"pong").unwrap();
    assert_eq!(&**dt.decrypt(&c).unwrap(), b"pong");
}

#[test]
fn code_unavailable_before_finish() {
    let f = fixture();
    let d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    assert!(d.sas().is_err() && !d.is_finished());
}

/// Message 1 carries no tag, so a prologue mismatch surfaces at message 3 at the latest.
fn completes(d: &mut TunnelHandshake, h: &mut TunnelHandshake) -> bool {
    let mut go = || -> Result<()> {
        let m1 = d.write_message(&[])?;
        h.read_message(&m1)?;
        let m2 = h.write_message(&[])?;
        d.read_message(&m2)?;
        let m3 = d.write_message(HELLO)?;
        h.read_message(&m3)?;
        Ok(())
    };
    go().is_ok()
}

#[test]
fn relay_swapping_device_fingerprint_fails() {
    let f = fixture();
    let mut p = f.prologue.clone();
    p.device_fingerprint = [9; 32];
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &p).unwrap();
    assert!(!completes(&mut d, &mut h));
}

#[test]
fn replayed_message_one_with_other_circuit_fails() {
    let f = fixture();
    let mut p = f.prologue.clone();
    p.circuit_id = [0x99; 16];
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &p).unwrap();
    assert!(!completes(&mut d, &mut h));
}

#[test]
fn wrong_host_static_fails_after_message_two() {
    let f = fixture();
    // Same prologue, impostor key: built by hand to bypass the Host's own fingerprint check.
    let impostor = seeded(Role::Host, HOST_ID, 0x40);
    assert!(TunnelHandshake::host(&impostor, &f.prologue).is_err());
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = build(false, &impostor, &f.prologue, None, None, None).unwrap();
    let m1 = d.write_message(&[]).unwrap();
    h.read_message(&m1).unwrap();
    let m2 = h.write_message(&[]).unwrap();
    assert_eq!(
        d.read_message(&m2).unwrap_err(),
        "Noise static pin mismatch"
    );
    assert!(d.write_message(&[]).is_err() && d.into_transport().is_err());
}

#[test]
fn device_bundle_with_other_channel_key_fails() {
    let f = fixture();
    let other = seeded(Role::Device, DEVICE_ID, 0x50);
    let fp = f.device.signed.bundle.fingerprint().unwrap();
    let key = other.signed.bundle.channel_key;
    assert!(verify_device(&f.device.signed, &fp, &ACCOUNT, &key).is_err());
    assert!(verify_device(
        &f.device.signed,
        &[0; 32],
        &ACCOUNT,
        &f.device.signed.bundle.channel_key
    )
    .is_err());
    assert!(verify_device(
        &f.device.signed,
        &fp,
        &[0; 16],
        &f.device.signed.bundle.channel_key
    )
    .is_err());
    assert!(verify_device(
        &f.host.signed,
        &f.prologue.host_fingerprint,
        &ACCOUNT,
        &f.host.signed.bundle.channel_key
    )
    .is_err());
}

#[test]
fn constructor_checks() {
    let f = fixture();
    assert!(TunnelHandshake::device(
        &f.host,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint
    )
    .is_err());
    assert!(TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.device.signed,
        &f.prologue.host_fingerprint
    )
    .is_err());
    assert!(TunnelHandshake::host(&f.device, &f.prologue).is_err());
    let mut p = f.prologue.clone();
    p.account_id = [0; 16];
    assert!(
        TunnelHandshake::device(&f.device, &p, &f.host.signed, &f.prologue.host_fingerprint)
            .is_err()
    );
}

#[test]
fn tampered_ciphertext_poisons_tunnel() {
    let f = fixture();
    let (mut d, mut h) = pair(&f);
    let mut c = d.encrypt(b"data").unwrap();
    c[0] ^= 1;
    assert!(h.decrypt(&c).is_err());
    let good = d.encrypt(b"more").unwrap();
    assert!(h.decrypt(&good).is_err());
    assert!(h.encrypt(b"x").is_err());
}

#[test]
fn size_limits() {
    let f = fixture();
    let (mut d, mut h) = pair(&f);
    assert!(d.encrypt(&vec![0; MAX_TUNNEL_PLAINTEXT + 1]).is_err());
    let max = vec![7u8; MAX_TUNNEL_PLAINTEXT];
    let c = d.encrypt(&max).unwrap();
    assert_eq!(c.len(), MAX_TUNNEL_CIPHERTEXT);
    assert_eq!(&**h.decrypt(&c).unwrap(), &max[..]);
    assert!(h.decrypt(&vec![0; MAX_TUNNEL_CIPHERTEXT + 1]).is_err());
    let mut hs = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    assert!(hs.write_message(&vec![0; MAX_HELLO_PAYLOAD + 1]).is_err());
}

#[test]
fn rekey_stays_in_sync_across_boundaries() {
    let f = fixture();
    let (mut d, mut h) = pair(&f);
    d.interval = 3;
    h.interval = 3;
    for i in 0..10u8 {
        let c = d.encrypt(&[i]).unwrap();
        assert_eq!(&**h.decrypt(&c).unwrap(), &[i]);
        if i % 2 == 0 {
            let c = h.encrypt(&[i, i]).unwrap();
            assert_eq!(&**d.decrypt(&c).unwrap(), &[i, i]);
        }
    }
}

#[test]
fn receiver_that_skipped_rekey_fails() {
    let f = fixture();
    let (mut d, mut h) = pair(&f);
    d.interval = 2;
    h.interval = 1 << 40;
    for i in 0..2u8 {
        let c = d.encrypt(&[i]).unwrap();
        h.decrypt(&c).unwrap();
    }
    let c = d.encrypt(b"after rekey").unwrap();
    assert!(h.decrypt(&c).is_err());
}

fn vectors() -> Value {
    let f = fixture();
    let (d, h, msgs) = run(&f, true);
    let (ds, hsas) = (d.sas().unwrap(), h.sas().unwrap());
    let code = hsas.code().unwrap();
    assert_eq!(code, ds.code_from_reveal(&hsas.reveal().unwrap()).unwrap());
    let commit = commitment(&HOST_SAS);
    let (mut dt, mut ht) = (d.into_transport().unwrap(), h.into_transport().unwrap());
    dt.interval = VECTOR_INTERVAL;
    ht.interval = VECTOR_INTERVAL;
    let mut transport = Vec::new();
    for i in 0..10u8 {
        let (from, to, dir) = if i % 3 == 2 {
            (&mut ht, &mut dt, "host_to_device")
        } else {
            (&mut dt, &mut ht, "device_to_host")
        };
        let pt = vec![i; usize::from(i) + 1];
        let ct = from.encrypt(&pt).unwrap();
        assert_eq!(*to.decrypt(&ct).unwrap(), pt);
        transport.push(json!({"direction": dir, "plaintext": hex(&pt), "ciphertext": hex(&ct)}));
    }
    // Extra messages so both directions cross at least two rekey boundaries.
    for i in 10..30u8 {
        let dir = if i % 2 == 0 {
            "device_to_host"
        } else {
            "host_to_device"
        };
        let (from, to) = if i % 2 == 0 {
            (&mut dt, &mut ht)
        } else {
            (&mut ht, &mut dt)
        };
        let pt = vec![i; 3];
        let ct = from.encrypt(&pt).unwrap();
        assert_eq!(*to.decrypt(&ct).unwrap(), pt);
        transport.push(json!({"direction": dir, "plaintext": hex(&pt), "ciphertext": hex(&ct)}));
    }
    let seed = |base: u8| json!({"ed25519": hex(&[base; 32]), "mldsa65": hex(&[base + 1; 32]), "channel": hex(&[base + 2; 32])});
    let p = &f.prologue;
    json!({
        "version": 2,
        "noise": NOISE,
        "ids": {"account": hex(&ACCOUNT), "host": hex(&HOST_ID), "device": hex(&DEVICE_ID)},
        "host_seeds": seed(0x10),
        "device_seeds": seed(0x20),
        "host_channel_key": hex(&f.host.signed.bundle.channel_key),
        "device_channel_key": hex(&f.device.signed.bundle.channel_key),
        "ephemeral": {"device": hex(&E_DEVICE), "host": hex(&E_HOST)},
        "prologue": {
            "contract_hash": hex(&p.contract_hash), "path": "relay", "circuit_id": hex(&p.circuit_id),
            "nonce": hex(&p.nonce), "host_id": hex(&p.host_id), "host_fingerprint": hex(&p.host_fingerprint),
            "device_fingerprint": hex(&p.device_fingerprint), "account_id": hex(&p.account_id),
            "encoded": hex(&p.encode()),
        },
        "hello_payload": hex(HELLO),
        "messages": [hex(&msgs[0]), hex(&msgs[1]), hex(&msgs[2])],
        "handshake_hash": hex(&dt.handshake_hash()),
        "host_sas": hex(&HOST_SAS),
        "device_sas": hex(&DEVICE_SAS),
        "sas_commitment": hex(&commit),
        "confirmation_code": code,
        "rekey_interval": VECTOR_INTERVAL,
        "transport": transport,
    })
}

/// Regenerate with: LOMI_REGEN_VECTORS=1 cargo test -p lomi-remote-crypto tunnel_vectors
#[test]
fn tunnel_vectors() {
    #[cfg(not(target_arch = "wasm32"))]
    if std::env::var_os("LOMI_REGEN_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&vectors()).unwrap() + "\n";
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/tunnel.json");
        std::fs::write(path, &text).unwrap();
        return;
    }
    // Compared as values: serde_json key order depends on workspace feature unification.
    let stored: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors(), stored, "tunnel vectors drifted");
}

#[test]
fn host_needs_verified_device_bundle() {
    let f = fixture();
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    assert!(completes(&mut d, &mut h));
    let other = seeded(Role::Device, DEVICE_ID, 0x50);
    assert!(h.verify_device(&other.signed).is_err());
    assert!(h.into_transport().is_err());
}

#[test]
fn payload_only_in_message_three() {
    let f = fixture();
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    assert!(d.write_message(b"leak").is_err());
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    h.read_message(&d.write_message(&[]).unwrap()).unwrap();
    assert!(h.write_message(b"early").is_err());
}

#[test]
fn reverify_with_wrong_bundle_clears_approval() {
    let f = fixture();
    let (_, mut h, _) = run(&f, false);
    let other = seeded(Role::Device, DEVICE_ID, 0x50);
    assert!(h.verify_device(&other.signed).is_err());
    assert!(h.into_transport().is_err());
}

#[test]
fn device_rejects_unpinned_host() {
    let f = fixture();
    assert!(TunnelHandshake::device(&f.device, &f.prologue, &f.host.signed, &[7; 32]).is_err());
}

/// Every prologue field the relay could alter on the Host side breaks the handshake by message 2 on the device side.
#[test]
fn any_prologue_field_mismatch_fails_the_handshake() {
    let f = fixture();
    let edits: [fn(&mut TunnelPrologue); 6] = [
        |p| p.contract_hash[0] ^= 1,
        |p| p.path = TunnelPath::Direct,
        |p| p.circuit_id[0] ^= 1,
        |p| p.nonce[0] ^= 1,
        |p| p.device_fingerprint[0] ^= 1,
        |p| p.account_id[0] ^= 1,
    ];
    for edit in edits {
        let mut p = f.prologue.clone();
        edit(&mut p);
        let mut d = TunnelHandshake::device(
            &f.device,
            &f.prologue,
            &f.host.signed,
            &f.prologue.host_fingerprint,
        )
        .unwrap();
        // The Host's own fields (host id, fingerprint) are checked against its identity at construction.
        let mut h = match TunnelHandshake::host(&f.host, &p) {
            Ok(h) => h,
            Err(_) => continue,
        };
        h.read_message(&d.write_message(&[]).unwrap()).unwrap();
        let m2 = h.write_message(&[]).unwrap();
        assert!(d.read_message(&m2).is_err(), "device must reject message 2");
    }
}

#[test]
fn reader_rejects_early_payload() {
    let f = fixture();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    let mut raw = snow::Builder::with_resolver(
        NOISE.parse().unwrap(),
        Box::new(crate::xwing_resolver::Resolver::default()),
    )
    .local_private_key(&[0x44; 32])
    .unwrap()
    .prologue(&f.prologue.encode())
    .unwrap()
    .build_initiator()
    .unwrap();
    let mut m1 = vec![0u8; 2048];
    let n = raw.write_message(b"cleartext", &mut m1).unwrap();
    assert!(h.read_message(&m1[..n]).is_err());
}

// Regression for audit H3-1 (inverts poc/H3-1-confirm-code-grind): the code depends on the Host's
// secret `host_sas`, which the initiator only learns after message 3 is fixed.
#[test]
fn code_depends_on_host_sas_and_the_initiator_cannot_compute_it_early() {
    let f = fixture();
    let (d, h, _) = run(&f, true);
    let (ds, hs) = (d.sas().unwrap(), h.sas().unwrap());
    let hash = hs.hash;
    let code = hs.code().unwrap();
    assert_eq!(code, confirm_code(&hash, &DEVICE_SAS, &HOST_SAS));
    // same transcript inputs, other host_sas -> other code (for these fixed values)
    assert_ne!(code, confirm_code(&hash, &DEVICE_SAS, &[0x43; SAS_LEN]));
    // the device side has no code of its own and no `reveal` before the Host sends it
    assert!(ds.code().is_err() && ds.reveal().is_err());
    // a reveal that does not match the commitment is rejected
    assert!(ds.code_from_reveal(&[0x43; SAS_LEN]).is_err());
    assert_eq!(ds.code_from_reveal(&HOST_SAS).unwrap(), code);
    // the Host has no commitment to check
    assert!(hs.code_from_reveal(&HOST_SAS).is_err());
}

#[test]
fn grinding_message_three_cannot_hit_a_code_that_depends_on_an_unknown_host_sas() {
    // The attacker is the initiator towards the real Host: it varies its hello and predicts the
    // code with its best guess of host_sas. The real Host (fixed, unknown host_sas) disagrees.
    let f = fixture();
    let trial = |i: u64| {
        let mut d =
            TunnelHandshake::device_inner(&f.device, &f.prologue, &f.host.signed, Some(&E_DEVICE))
                .unwrap();
        let mut h = TunnelHandshake::host_inner(&f.host, &f.prologue, Some(&E_HOST)).unwrap();
        d.device_sas = Some(Zeroizing::new(DEVICE_SAS));
        h.host_sas = Some(Zeroizing::new(HOST_SAS));
        let m1 = d.write_message(&[]).unwrap();
        h.read_message(&m1).unwrap();
        let m2 = h.write_message(&[]).unwrap();
        d.read_message(&m2).unwrap();
        let m3 = d.write_message(&i.to_be_bytes()).unwrap();
        h.read_message(&m3).unwrap();
        let predicted = confirm_code(&d.sas().unwrap().hash, &DEVICE_SAS, &[0; SAS_LEN]);
        (predicted, h.sas().unwrap().code().unwrap())
    };
    let trials: Vec<_> = (0..300).map(trial).collect();
    // the code the victim device shows: some code the attacker can predict
    let target = trials[100].0.clone();
    for (predicted, real) in &trials {
        if *predicted == target {
            assert_ne!(*real, target, "a grinded message 3 must not reach the code");
        }
    }
}

/// Device with message 1 sent against a Host whose message 2 payload is built by `payload`
/// from (commitment, hash before payload, Host handshake); returns the device's verdict.
fn message_two_with(
    f: &Fixture,
    payload: impl FnOnce(&[u8; SAS_LEN], &[u8], &TunnelHandshake) -> Vec<u8>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> Result<Zeroizing<Vec<u8>>> {
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut host = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    host.read_message(&d.write_message(&[]).unwrap()).unwrap();
    let commit = commitment(host.host_sas.as_ref().unwrap());
    let mut state = host.state.take().unwrap();
    let mut out = vec![0u8; MAX_HANDSHAKE_MESSAGE];
    let n = state
        .write_message_with(
            |h| Ok::<_, snow::Error>(payload(&commit, h, &host)),
            &mut out,
        )
        .unwrap();
    out.truncate(n);
    tamper(&mut out);
    d.read_message(&out)
}

fn honest_payload(commit: &[u8; SAS_LEN], h: &[u8], host: &TunnelHandshake) -> Vec<u8> {
    [
        &commit[..],
        &host.signer.sign(&auth_message(Role::Host, h))[..],
    ]
    .concat()
}

#[test]
fn message_two_must_carry_exactly_commitment_and_signature() {
    let f = fixture();
    assert!(message_two_with(&f, honest_payload, |_| {}).is_ok());
    for len in [0, SAS_LEN, SAS_LEN + AUTH_LEN - 1, SAS_LEN + AUTH_LEN + 1] {
        let r = message_two_with(&f, |_, _, _| vec![7; len], |_| {});
        assert!(r.is_err(), "len {len}");
    }
}

#[test]
fn tampered_host_auth_sig_is_rejected_per_half() {
    let f = fixture();
    // Offsets inside the composite signature: 0 = Ed25519 half, 64 + 5 = ML-DSA half.
    for off in [0usize, 63, 64 + 5, AUTH_LEN - 1] {
        let r = message_two_with(
            &f,
            |c, h, host| {
                let mut p = honest_payload(c, h, host);
                p[SAS_LEN + off] ^= 1;
                p
            },
            |_| {},
        );
        assert_eq!(r.unwrap_err(), "host authentication failed", "offset {off}");
    }
}

#[test]
fn host_signature_by_other_identity_or_other_hash_or_role_is_rejected() {
    let f = fixture();
    let other = seeded(Role::Host, HOST_ID, 0x40);
    let r = message_two_with(
        &f,
        |c, h, _| {
            [
                &c[..],
                &other.sign(&auth_message(Role::Host, h)).unwrap()[..],
            ]
            .concat()
        },
        |_| {},
    );
    assert_eq!(r.unwrap_err(), "host authentication failed");
    let r = message_two_with(
        &f,
        |c, h, host| {
            [
                &c[..],
                &host.signer.sign(&auth_message(Role::Device, h))[..],
            ]
            .concat()
        },
        |_| {},
    );
    assert!(r.is_err());
    let r = message_two_with(
        &f,
        |c, _, host| {
            [
                &c[..],
                &host.signer.sign(&auth_message(Role::Host, &[0; 32]))[..],
            ]
            .concat()
        },
        |_| {},
    );
    assert!(r.is_err());
}

#[test]
fn tampered_kem_ciphertext_or_public_key_fails() {
    let f = fixture();
    // Message 2: e (32) | encrypted ekem ciphertext.
    for off in [32usize, 32 + 600, 32 + 1119] {
        let r = message_two_with(&f, honest_payload, |m| m[off] ^= 1);
        assert!(r.is_err(), "ciphertext offset {off}");
    }
    // Message 1 carries the X-Wing public key in clear: any change breaks the handshake.
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    let mut m1 = d.write_message(&[]).unwrap();
    assert_eq!(m1.len(), 32 + crate::kem::PUBLIC_KEY_LEN);
    m1[32 + 100] ^= 1;
    h.read_message(&m1).unwrap();
    let m2 = h.write_message(&[]).unwrap();
    assert!(d.read_message(&m2).is_err());
}

/// Host side with a raw device whose message 3 payload is `sas | sig | hello`, signed by `signer`.
fn message_three_with(
    f: &Fixture,
    signer: impl Fn(&[u8]) -> Vec<u8>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> (TunnelHandshake, Result<Zeroizing<Vec<u8>>>) {
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    h.read_message(&d.write_message(&[]).unwrap()).unwrap();
    d.read_message(&h.write_message(&[]).unwrap()).unwrap();
    let mut state = d.state.take().unwrap();
    let mut out = vec![0u8; MAX_HANDSHAKE_MESSAGE];
    let n = state
        .write_message_with(
            |hash| Ok::<_, snow::Error>([&DEVICE_SAS[..], &signer(hash)[..], HELLO].concat()),
            &mut out,
        )
        .unwrap();
    out.truncate(n);
    tamper(&mut out);
    let r = h.read_message(&out);
    (h, r)
}

#[test]
fn device_auth_sig_is_checked_in_verify_device() {
    let f = fixture();
    let honest = |h: &[u8]| {
        f.device
            .sign(&auth_message(Role::Device, h))
            .unwrap()
            .to_vec()
    };
    let (mut h, r) = message_three_with(&f, honest, |_| {});
    assert_eq!(&**r.as_ref().unwrap(), HELLO);
    h.verify_device(&f.device.signed).unwrap();
    assert!(h.into_transport().is_ok());

    // Each half flipped, wrong identity, wrong role: read succeeds, verify_device refuses.
    let other = seeded(Role::Device, DEVICE_ID, 0x50);
    type Signer<'a> = Box<dyn Fn(&[u8]) -> Vec<u8> + 'a>;
    let bad: Vec<Signer> = vec![
        Box::new(|h| {
            let mut s = honest(h);
            s[0] ^= 1;
            s
        }),
        Box::new(|h| {
            let mut s = honest(h);
            s[64 + 5] ^= 1;
            s
        }),
        Box::new(|h| other.sign(&auth_message(Role::Device, h)).unwrap().to_vec()),
        Box::new(|h| {
            f.device
                .sign(&auth_message(Role::Host, h))
                .unwrap()
                .to_vec()
        }),
    ];
    for (i, signer) in bad.iter().enumerate() {
        let (mut h, r) = message_three_with(&f, signer, |_| {});
        r.unwrap();
        assert_eq!(
            h.verify_device(&f.device.signed).unwrap_err(),
            "device authentication failed",
            "case {i}"
        );
        assert!(h.into_transport().is_err());
    }
}

#[test]
fn oversize_and_malformed_handshake_messages_are_rejected() {
    let f = fixture();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    assert!(h.read_message(&vec![0; MAX_HANDSHAKE_MESSAGE + 1]).is_err());
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    assert!(d.write_message(&vec![0; MAX_HELLO_PAYLOAD + 1]).is_err());
    // A maximal hello still fits.
    let mut d = TunnelHandshake::device(
        &f.device,
        &f.prologue,
        &f.host.signed,
        &f.prologue.host_fingerprint,
    )
    .unwrap();
    let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
    h.read_message(&d.write_message(&[]).unwrap()).unwrap();
    d.read_message(&h.write_message(&[]).unwrap()).unwrap();
    let m3 = d.write_message(&vec![5; MAX_HELLO_PAYLOAD]).unwrap();
    assert!(m3.len() <= MAX_HANDSHAKE_MESSAGE);
    assert_eq!(h.read_message(&m3).unwrap().len(), MAX_HELLO_PAYLOAD);
}

#[test]
fn message_sizes() {
    let f = fixture();
    let (_, _, m) = run(&f, false);
    assert_eq!(m[0].len(), 32 + 1216);
    assert_eq!(m[1].len(), 32 + 1120 + 16 + 48 + SAS_LEN + AUTH_LEN + 16);
    assert_eq!(m[2].len(), 48 + SAS_LEN + AUTH_LEN + HELLO.len() + 16);
}

/// Per-connection handshake cost (identities made once). Run with:
/// cargo test --release -p lomi-remote-crypto bench_handshake -- --ignored --nocapture
#[test]
#[ignore]
fn bench_handshake() {
    use std::time::Instant;
    let n = if cfg!(target_family = "wasm") {
        50
    } else {
        200
    };
    let f = fixture();
    let once = || {
        let mut d = TunnelHandshake::device(
            &f.device,
            &f.prologue,
            &f.host.signed,
            &f.prologue.host_fingerprint,
        )
        .unwrap();
        let mut h = TunnelHandshake::host(&f.host, &f.prologue).unwrap();
        let m1 = d.write_message(&[]).unwrap();
        h.read_message(&m1).unwrap();
        let m2 = h.write_message(&[]).unwrap();
        d.read_message(&m2).unwrap();
        let m3 = d.write_message(HELLO).unwrap();
        h.read_message(&m3).unwrap();
        h.verify_device(&f.device.signed).unwrap();
        let _ = (d.into_transport().unwrap(), h.into_transport().unwrap());
        [m1.len(), m2.len(), m3.len()]
    };
    let mut sizes = [0; 3];
    for _ in 0..n.min(20) {
        sizes = once();
    }
    let mut t: Vec<u128> = (0..n)
        .map(|_| {
            let s = Instant::now();
            once();
            s.elapsed().as_micros()
        })
        .collect();
    t.sort();
    println!(
        "BENCH handshake n={n} median_us={} p95_us={} min_us={} msg_bytes(1,2,3)={:?} (m3 carries {}-byte hello)",
        t[n / 2],
        t[n * 95 / 100],
        t[0],
        sizes,
        HELLO.len()
    );
}
