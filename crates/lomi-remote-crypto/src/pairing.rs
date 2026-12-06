//! Pairing code cryptography (`docs/specs/pairing.md` §5), the one implementation used by the
//! Host, the desktop, the browser (core WASM) and mobile (vendored). Pinned by
//! `contracts/pairing-vectors.json`.
//!
//! ```text
//! K           = HKDF-SHA256(salt = account id (16 bytes), ikm = ASCII(code), info = "lomi-pair-key")
//! lookup      = HMAC(K, "lomi-pair-lookup")
//! hostProof   = HMAC(K, "lomi-pair-host"   ‖ hostFp   ‖ creatorDeviceFp)
//! deviceProof = HMAC(K, "lomi-pair-device" ‖ deviceFp ‖ redeemerHostFp)
//! check       = Crockford8(SHA-256("lomi-pair-check" ‖ hostFp ‖ creatorDeviceFp ‖ deviceFp ‖ redeemerHostFp)[..5])
//! ```
//!
//! HMAC and HKDF are written out over `sha2` (RFC 2104 / RFC 5869, checked against the RFC
//! vectors below) so the code, `K`, the PRK and the padded key blocks are wiped; proofs compare
//! in constant time. shortcut: sha2 0.10 cannot wipe its internal hasher state (equivalent to
//! the padded key); upgrade to a sha2 with `zeroize` when the workspace moves to it.
use crate::{random, Result};
pub use lomi_remote_protocol::{PairCheck, PairCode, PAIR_CODE_ALPHABET, PAIR_CODE_LEN};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A SHA-256 key fingerprint (`identity.rs` `fingerprint()`); [`NONE`] when the key is absent.
pub type Fingerprint = [u8; 32];
/// The fingerprint of an absent key (CLI creator device, redeemer without a Host).
pub const NONE: Fingerprint = [0; 32];

pub const WEB_LINK_PREFIX: &str = "https://remote.lomi.dev/pair#";
pub const DESKTOP_LINK_PREFIX: &str = "lomi://pair?code=";
pub const MOBILE_LINK_PREFIX: &str = "https://mobile.lomi.dev/pair#";

const KEY_INFO: &[u8] = b"lomi-pair-key";
const LOOKUP: &[u8] = b"lomi-pair-lookup";
const HOST: &[u8] = b"lomi-pair-host";
const DEVICE: &[u8] = b"lomi-pair-device";
const CHECK: &[u8] = b"lomi-pair-check";

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut pad = Zeroizing::new([0u8; 64]);
    pad.iter_mut()
        .zip(block.iter())
        .for_each(|(p, b)| *p = b ^ 0x36);
    let mut inner = Sha256::new_with_prefix(&pad[..]);
    for part in parts {
        inner.update(part);
    }
    let inner = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));
    pad.iter_mut()
        .zip(block.iter())
        .for_each(|(p, b)| *p = b ^ 0x5c);
    Sha256::new_with_prefix(&pad[..])
        .chain_update(&inner[..])
        .finalize()
        .into()
}

/// HKDF-SHA256 with one 32-byte output block.
fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hmac(salt, &[ikm]));
    Zeroizing::new(hmac(&prk[..], &[info, &[1]]))
}

/// 40 bits, most significant first, 5 bits per symbol.
fn crockford8(bytes: &[u8; 5]) -> Zeroizing<String> {
    let n = Zeroizing::new(bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)));
    let mut out = Zeroizing::new(String::with_capacity(PAIR_CODE_LEN));
    for shift in (0..PAIR_CODE_LEN).rev() {
        out.push(char::from(
            PAIR_CODE_ALPHABET[((*n >> (shift * 5)) & 31) as usize],
        ));
    }
    out
}

fn code_of(canonical: Zeroizing<String>) -> PairCode {
    // Every caller builds it from the alphabet, PAIR_CODE_LEN symbols long.
    PairCode::try_from(String::clone(&canonical)).expect("canonical pairing code")
}

/// The code for 5 given bytes (vectors: `codeBytes` → `code`).
pub fn code_from_bytes(bytes: &[u8; 5]) -> PairCode {
    code_of(crockford8(bytes))
}

/// A fresh code from the OS CSPRNG (40 bits).
pub fn generate_code() -> Result<PairCode> {
    let bytes = Zeroizing::new(random::<5>()?);
    Ok(code_from_bytes(&bytes))
}

/// User input → canonical code: a bare code or one of the three links (§5.2); drops `-` and
/// ASCII spaces, uppercases, maps `O`→`0`, `I`/`L`→`1`. `None` unless exactly 8 alphabet symbols.
pub fn parse_code(input: &str) -> Option<PairCode> {
    let input = input.trim_matches(' ');
    let bare = [WEB_LINK_PREFIX, DESKTOP_LINK_PREFIX, MOBILE_LINK_PREFIX]
        .iter()
        .find_map(|p| input.strip_prefix(p))
        .unwrap_or(input);
    let mut code = Zeroizing::new(String::with_capacity(PAIR_CODE_LEN));
    for c in bare.chars().filter(|c| *c != '-' && *c != ' ') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if code.len() == PAIR_CODE_LEN || !c.is_ascii() || !PAIR_CODE_ALPHABET.contains(&(c as u8))
        {
            return None;
        }
        code.push(c);
    }
    (code.len() == PAIR_CODE_LEN).then(|| code_of(code))
}

/// `K`, derived from the code and the account; wiped on drop, never printed.
pub struct PairKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for PairKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairKey([REDACTED])")
    }
}

impl PairKey {
    /// `account_id` is the 16 raw bytes of the account UUID.
    pub fn derive(code: &PairCode, account_id: &[u8; 16]) -> Self {
        Self(hkdf32(account_id, code.as_str().as_bytes(), KEY_INFO))
    }
    /// What the server stores and matches (`lookup` in `POST /remote/pair/codes` and `redeem`).
    pub fn lookup(&self) -> [u8; 32] {
        hmac(&self.0[..], &[LOOKUP])
    }
    /// Computed by the creator's Host over its own key and the creator desktop's device key.
    pub fn host_proof(&self, host_fp: &Fingerprint, creator_device_fp: &Fingerprint) -> [u8; 32] {
        hmac(&self.0[..], &[HOST, host_fp, creator_device_fp])
    }
    /// Computed by the redeemer over its device key and its embedded Host key.
    pub fn device_proof(
        &self,
        device_fp: &Fingerprint,
        redeemer_host_fp: &Fingerprint,
    ) -> [u8; 32] {
        hmac(&self.0[..], &[DEVICE, device_fp, redeemer_host_fp])
    }
    /// Redeemer: constant-time check of the `hostProof` the server returned.
    pub fn verify_host_proof(
        &self,
        host_fp: &Fingerprint,
        creator_device_fp: &Fingerprint,
        proof: &[u8],
    ) -> bool {
        self.host_proof(host_fp, creator_device_fp)
            .ct_eq(proof)
            .into()
    }
    /// Creator's Host: constant-time check of the `deviceProof` in `pair.created`.
    pub fn verify_device_proof(
        &self,
        device_fp: &Fingerprint,
        redeemer_host_fp: &Fingerprint,
        proof: &[u8],
    ) -> bool {
        self.device_proof(device_fp, redeemer_host_fp)
            .ct_eq(proof)
            .into()
    }
}

/// The value both devices show after pairing (D4); equal on both screens means no key was swapped.
pub fn check(
    host_fp: &Fingerprint,
    creator_device_fp: &Fingerprint,
    device_fp: &Fingerprint,
    redeemer_host_fp: &Fingerprint,
) -> PairCheck {
    let digest = Sha256::new()
        .chain_update(CHECK)
        .chain_update(host_fp)
        .chain_update(creator_device_fp)
        .chain_update(device_fp)
        .chain_update(redeemer_host_fp)
        .finalize();
    let mut first = [0u8; 5];
    first.copy_from_slice(&digest[..5]);
    PairCheck::try_from(String::clone(&crockford8(&first))).expect("canonical check value")
}

/// 64 lowercase or uppercase hex characters → 32 bytes (fingerprints, proofs on the wire).
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn primitives_match_rfcs() {
        // RFC 4231 test cases 2 and 6, RFC 5869 test case 1 (first 32 bytes of OKM).
        assert_eq!(
            hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac(
                &[0xaa; 131],
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let okm = hkdf32(
            &unhex("000102030405060708090a0b0c"),
            &[0x0b; 22],
            &unhex("f0f1f2f3f4f5f6f7f8f9"),
        );
        assert_eq!(
            hex(&okm[..]),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn parse_refuses_foreign_input() {
        for bad in [
            "https://evil.example/pair#K7Q4M2XD",
            "lomi://pair?code=K7Q4M2XD&x=1",
            "K7Q4M2XDK7Q4M2XD",
            "ŁK7Q4M2X",
            "K7Q4\u{0}M2XD",
        ] {
            assert!(parse_code(bad).is_none(), "{bad}");
        }
        assert_eq!(
            parse_code("lomi://pair?code=k7q4-m2xd").unwrap().as_str(),
            "K7Q4M2XD"
        );
    }

    #[test]
    fn generated_codes_are_canonical_and_distinct() {
        let a = generate_code().unwrap();
        let b = generate_code().unwrap();
        assert_eq!(parse_code(&a.display()).unwrap(), a);
        assert_ne!(a, b);
        assert_eq!(
            format!("{:?}", PairKey::derive(&a, &[0; 16])),
            "PairKey([REDACTED])"
        );
    }
}
