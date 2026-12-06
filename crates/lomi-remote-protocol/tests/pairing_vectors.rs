//! Reference generator and check of `contracts/pairing-vectors.json` (docs/specs/pairing.md,
//! "Code cryptography"). The production implementation is `lomi-remote-crypto::pairing`; this
//! test only pins the bytes every platform must reproduce.
//!
//! Regenerate: `LOMI_WRITE_PAIRING_VECTORS=1 cargo test -p lomi-remote-protocol --test pairing_vectors`
use lomi_remote_protocol::{PAIR_CODE_ALPHABET, PairCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const KEY_INFO: &[u8] = b"lomi-pair-key";
const LOOKUP: &[u8] = b"lomi-pair-lookup";
const HOST: &[u8] = b"lomi-pair-host";
const DEVICE: &[u8] = b"lomi-pair-device";
const CHECK: &[u8] = b"lomi-pair-check";
const NONE: [u8; 32] = [0; 32];

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}
/// HKDF-SHA256 with a 32-byte output (one expand block).
fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac(salt, &[ikm]);
    hmac(&prk, &[info, &[1]])
}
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
fn fp(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

struct Case {
    name: &'static str,
    code_bytes: [u8; 5],
    account: &'static str,
    creator: &'static str,
    redeemer: &'static str,
    creator_device: bool,
    redeemer_host: bool,
}

fn vectors() -> Value {
    let cases = [
        Case {
            name: "cli-to-mobile",
            code_bytes: [0x99, 0xee, 0x4a, 0x0b, 0xad],
            account: "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7",
            creator: "host",
            redeemer: "mobile",
            creator_device: false,
            redeemer_host: false,
        },
        Case {
            name: "desktop-to-desktop",
            code_bytes: [0x12, 0x34, 0x56, 0x78, 0x9a],
            account: "0b8f6a52-1c3d-4e5f-9a0b-1c2d3e4f5a6b",
            creator: "desktop",
            redeemer: "desktop",
            creator_device: true,
            redeemer_host: true,
        },
        Case {
            name: "desktop-to-web",
            code_bytes: [0xde, 0xad, 0xbe, 0xef, 0x01],
            account: "d3b07384-d113-4ec4-9f1b-2c6a7e8f9a0b",
            creator: "desktop",
            redeemer: "web",
            creator_device: true,
            redeemer_host: false,
        },
        Case {
            name: "cli-to-desktop",
            code_bytes: [0x5a, 0x5a, 0x5a, 0x5a, 0x5a],
            account: "c157a790-2b4c-4d6e-8f01-a2b3c4d5e6f8",
            creator: "host",
            redeemer: "desktop",
            creator_device: false,
            redeemer_host: true,
        },
        Case {
            name: "all-zero-code",
            code_bytes: [0; 5],
            account: "00000000-0000-4000-8000-000000000001",
            creator: "host",
            redeemer: "web",
            creator_device: false,
            redeemer_host: false,
        },
        Case {
            name: "all-ones-code",
            code_bytes: [0xff; 5],
            account: "ffffffff-ffff-4fff-bfff-fffffffffffe",
            creator: "desktop",
            redeemer: "mobile",
            creator_device: true,
            redeemer_host: false,
        },
    ];
    let cases: Vec<Value> = cases
        .iter()
        .map(|c| {
            let code = encode(c.code_bytes);
            let host_fp = fp(&format!("{}/host", c.name));
            let creator_device_fp = c
                .creator_device
                .then(|| fp(&format!("{}/creator-device", c.name)));
            let device_fp = fp(&format!("{}/device", c.name));
            let redeemer_host_fp = c
                .redeemer_host
                .then(|| fp(&format!("{}/redeemer-host", c.name)));
            let key = hkdf32(&uuid_bytes(c.account), code.as_bytes(), KEY_INFO);
            let cd = creator_device_fp.unwrap_or(NONE);
            let rh = redeemer_host_fp.unwrap_or(NONE);
            let digest = Sha256::new()
                .chain_update(CHECK)
                .chain_update(host_fp)
                .chain_update(cd)
                .chain_update(device_fp)
                .chain_update(rh)
                .finalize();
            json!({
                "name": c.name,
                "creatorKind": c.creator,
                "redeemerKind": c.redeemer,
                "codeBytes": hex(&c.code_bytes),
                "code": code,
                "display": format!("{}-{}", &code[..4], &code[4..]),
                "accountId": c.account,
                "hostFingerprint": hex(&host_fp),
                "creatorDeviceFingerprint": creator_device_fp.map(|f| hex(&f)),
                "deviceFingerprint": hex(&device_fp),
                "redeemerHostFingerprint": redeemer_host_fp.map(|f| hex(&f)),
                "key": hex(&key),
                "lookup": hex(&hmac(&key, &[LOOKUP])),
                "hostProof": hex(&hmac(&key, &[HOST, &host_fp, &cd])),
                "deviceProof": hex(&hmac(&key, &[DEVICE, &device_fp, &rh])),
                "check": encode(digest[..5].try_into().unwrap()),
                "links": {
                    "web": format!("https://remote.lomi.dev/pair#{code}"),
                    "desktop": format!("lomi://pair?code={code}"),
                    "mobile": format!("https://mobile.lomi.dev/pair#{code}"),
                },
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
        "labels": {
            "keyInfo": "lomi-pair-key", "lookup": "lomi-pair-lookup", "host": "lomi-pair-host",
            "device": "lomi-pair-device", "check": "lomi-pair-check",
        },
        "cases": cases,
        "parse": parse_cases,
    })
}

#[test]
fn reference_primitives_match_rfcs() {
    // RFC 4231 test case 2.
    assert_eq!(
        hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // RFC 4231 test case 6 (key longer than the block).
    assert_eq!(
        hex(&hmac(
            &[0xaa; 131],
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    // RFC 5869 test case 1, first 32 bytes of OKM.
    let okm = hkdf32(
        &unhex("000102030405060708090a0b0c"),
        &[0x0b; 22],
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
    );
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );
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
