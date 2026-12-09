//! Reference generator and check of `contracts/pairing-vectors.json` (docs/specs/pairing.md,
//! "Code cryptography"). The production implementation is `lomi-remote-crypto::pairing`; this
//! test only pins the bytes every platform must reproduce. The CPace primitive itself is
//! checked against the draft's appendix B.3 in `lomi-remote-crypto`.
//!
//! Regenerate: `LOMI_WRITE_PAIRING_VECTORS=1 cargo test -p lomi-remote-protocol --test pairing_vectors`
use lomi_remote_crypto::{
    cpace,
    pairing::{ViewerExchange, respond_with, verify_device_confirm},
};
use lomi_remote_protocol::{PAIR_CODE_ALPHABET, PairCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::path::PathBuf;

const NONE: [u8; 32] = [0; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
/// 40 bits, most significant first, 5 bits per symbol.
fn encode(bytes: [u8; 5]) -> String {
    let mut n = bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let mut out = [0u8; 8];
    for slot in out.iter_mut().rev() {
        *slot = PAIR_CODE_ALPHABET[(n & 31) as usize];
        n >>= 5;
    }
    String::from_utf8(out.to_vec()).unwrap()
}
/// User input → canonical code: drop `-` and spaces, uppercase, O→0, I/L→1.
fn parse(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    PairCode::try_from(code.clone()).ok().map(|_| code)
}
fn uuid_bytes(s: &str) -> Vec<u8> {
    unhex(&s.replace('-', ""))
}
fn uuid_string(b: &[u8; 16]) -> String {
    let h = hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
fn fp(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

struct Case {
    name: &'static str,
    code_bytes: [u8; 5],
    account: &'static str,
    sharer: &'static str,
    viewer: &'static str,
    sharer_device: bool,
    viewer_host: bool,
}

fn vectors() -> Value {
    let cases = [
        Case {
            name: "cli-to-mobile",
            code_bytes: [0x99, 0xee, 0x4a, 0x0b, 0xad],
            account: "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7",
            sharer: "host",
            viewer: "mobile",
            sharer_device: false,
            viewer_host: false,
        },
        Case {
            name: "desktop-to-desktop",
            code_bytes: [0x12, 0x34, 0x56, 0x78, 0x9a],
            account: "0b8f6a52-1c3d-4e5f-9a0b-1c2d3e4f5a6b",
            sharer: "desktop",
            viewer: "desktop",
            sharer_device: true,
            viewer_host: true,
        },
        Case {
            name: "desktop-to-web",
            code_bytes: [0xde, 0xad, 0xbe, 0xef, 0x01],
            account: "d3b07384-d113-4ec4-9f1b-2c6a7e8f9a0b",
            sharer: "desktop",
            viewer: "web",
            sharer_device: true,
            viewer_host: false,
        },
        Case {
            name: "cli-to-desktop",
            code_bytes: [0x5a, 0x5a, 0x5a, 0x5a, 0x5a],
            account: "c157a790-2b4c-4d6e-8f01-a2b3c4d5e6f8",
            sharer: "host",
            viewer: "desktop",
            sharer_device: false,
            viewer_host: true,
        },
        Case {
            name: "all-zero-code",
            code_bytes: [0; 5],
            account: "00000000-0000-4000-8000-000000000001",
            sharer: "host",
            viewer: "web",
            sharer_device: false,
            viewer_host: false,
        },
        Case {
            name: "all-ones-code",
            code_bytes: [0xff; 5],
            account: "ffffffff-ffff-4fff-bfff-fffffffffffe",
            sharer: "desktop",
            viewer: "mobile",
            sharer_device: true,
            viewer_host: false,
        },
    ];
    let cases: Vec<Value> = cases
        .iter()
        .map(|c| {
            let code = encode(c.code_bytes);
            let seed = |label: &str| Sha512::digest(format!("{}/{label}", c.name).as_bytes());
            let host_fp = fp(&format!("{}/host", c.name));
            let sharer_device_fp = c
                .sharer_device
                .then(|| fp(&format!("{}/sharer-device", c.name)));
            let device_fp = fp(&format!("{}/device", c.name));
            let viewer_host_fp = c
                .viewer_host
                .then(|| fp(&format!("{}/viewer-host", c.name)));
            let sid: [u8; 16] = seed("sid")[..16].try_into().unwrap();
            let pair_id: [u8; 16] = seed("pair")[..16].try_into().unwrap();
            let viewer_scalar: [u8; 64] = seed("viewer-scalar").into();
            let host_scalar: [u8; 64] = seed("host-scalar").into();
            let account = uuid_bytes(c.account);
            let account: [u8; 16] = account.try_into().unwrap();
            let pair_code = PairCode::try_from(code.clone()).unwrap();
            let (cd, rh) = (
                sharer_device_fp.unwrap_or(NONE),
                viewer_host_fp.unwrap_or(NONE),
            );
            let viewer =
                ViewerExchange::start_with(&pair_code, &account, sid, &viewer_scalar).unwrap();
            let ya = *viewer.ya();
            let host = respond_with(
                &pair_code,
                &account,
                &sid,
                viewer.ya(),
                &host_fp,
                &cd,
                &device_fp,
                &rh,
                &pair_id,
                &host_scalar,
            )
            .unwrap();
            let device_confirm = viewer
                .finish(
                    &host.yb,
                    &host.host_confirm,
                    &host_fp,
                    &cd,
                    &device_fp,
                    &rh,
                    &pair_id,
                )
                .unwrap();
            assert!(verify_device_confirm(
                &host.expected_device_confirm,
                &device_confirm
            ));
            // ISK from the CPace primitives, independent of the pairing module.
            let ci = [b"lomi-pair-v1".as_slice(), &account].concat();
            let g = cpace::generator(code.as_bytes(), &ci, &sid);
            let scalar = cpace::scalar_from_wide(&viewer_scalar);
            let k = cpace::scalar_mult_vfy(&scalar, &host.yb).unwrap();
            let isk = cpace::isk(&sid, &k, &ya, b"", &host.yb, b"");
            assert_eq!(cpace::message(&scalar, &g), ya);
            json!({
                "name": c.name,
                "sharerKind": c.sharer,
                "viewerKind": c.viewer,
                "codeBytes": hex(&c.code_bytes),
                "code": code,
                "display": format!("{}-{}", &code[..4], &code[4..]),
                "accountId": c.account,
                "sid": hex(&sid),
                "pairId": uuid_string(&pair_id),
                "viewerScalar": hex(&viewer_scalar),
                "hostScalar": hex(&host_scalar),
                "hostFingerprint": hex(&host_fp),
                "sharerDeviceFingerprint": sharer_device_fp.map(|f| hex(&f)),
                "deviceFingerprint": hex(&device_fp),
                "viewerHostFingerprint": viewer_host_fp.map(|f| hex(&f)),
                "ya": hex(&ya),
                "yb": hex(&host.yb),
                "isk": hex(&isk[..]),
                "hostConfirm": hex(&host.host_confirm),
                "deviceConfirm": hex(&device_confirm),
            })
        })
        .collect();
    let parse_cases: Vec<Value> = [
        "K7Q4M2XD",
        "K7Q4-M2XD",
        "k7q4-m2xd",
        " K7Q4 M2XD ",
        "KOQ4-LIXD",
        "koq4lixd",
        "K7Q4M2XU",
        "K7Q4M2X",
        "K7Q4M2XD0",
        "K7Q4_M2XD",
        "K7Q4–M2XD",
        "",
    ]
    .iter()
    .map(|input| json!({"input": input, "code": parse(input)}))
    .collect();
    json!({
        "description": "Pairing code vectors (docs/specs/pairing.md). Generated by crates/lomi-remote-protocol/tests/pairing_vectors.rs; do not edit.",
        "alphabet": std::str::from_utf8(PAIR_CODE_ALPHABET).unwrap(),
        "cpace": "draft-irtf-cfrg-cpace-21 CPACE-RISTR255-SHA512, initiator-responder, ADa = ADb = empty; scalars are 64 bytes reduced mod the group order; ci = labels.channel || accountId",
        "labels": {
            "channel": "lomi-pair-v1", "confirmHost": "lomi-pair-confirm-host",
            "confirmDevice": "lomi-pair-confirm-device",
        },
        "cases": cases,
        "parse": parse_cases,
    })
}

#[test]
fn pairing_vectors_are_current() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/pairing-vectors.json");
    if std::env::var_os("LOMI_WRITE_PAIRING_VECTORS").is_some() {
        let text = format!("{}\n", serde_json::to_string_pretty(&vectors()).unwrap());
        std::fs::write(&path, text).unwrap();
    }
    let stored = std::fs::read_to_string(&path).expect("contracts/pairing-vectors.json");
    let value: Value = serde_json::from_str(&stored).unwrap();
    // Values, not bytes: workspace feature unification may turn on serde_json `preserve_order`.
    assert!(
        value == vectors(),
        "pairing vectors drifted; regenerate (see the file header)"
    );
    assert!(value["cases"].as_array().unwrap().len() >= 5);
    assert_eq!(value["cases"][0]["code"], "K7Q4M2XD");
}
