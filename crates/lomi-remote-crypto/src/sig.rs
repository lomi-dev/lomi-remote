//! Composite signature Ed25519 || ML-DSA-65 (docs/specs/pq-crypto.md section 3).
//! Both components sign the same prefixed message and both must verify; there is no
//! algorithm identifier and no path that accepts one component alone.
use crate::Result;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlSignature,
    SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use zeroize::Zeroizing;

const ED_PK: usize = 32;
const ED_SIG: usize = 64;
const ML_PK: usize = 1952;
const ML_SIG: usize = 3309;
pub const PUBLIC_KEY_LEN: usize = ED_PK + ML_PK;
pub const SIGNATURE_LEN: usize = ED_SIG + ML_SIG;
const PREFIX: &[u8] = b"lomi-remote/composite-sig/ed25519+ml-dsa-65\0";

fn prefixed(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PREFIX.len() + msg.len());
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(msg);
    m
}

/// Secret halves zeroize on drop (dalek `zeroize` feature, ml-dsa `zeroize` feature).
pub struct SigningKey {
    ed: EdSigningKey,
    ml: MlSigningKey<MlDsa65>,
}
impl SigningKey {
    pub fn from_seeds(ed_seed: &[u8; 32], ml_seed: &[u8; 32]) -> Self {
        let xi = Zeroizing::new(ml_dsa::Seed::from(*ml_seed));
        Self {
            ed: EdSigningKey::from_bytes(ed_seed),
            ml: MlSigningKey::from_seed(&xi),
        }
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
        let m = prefixed(msg);
        let mut out = [0u8; SIGNATURE_LEN];
        out[..ED_SIG].copy_from_slice(&self.ed.sign(&m).to_bytes());
        // Deterministic ML-DSA with empty context; fails only if rejection sampling
        // exhausts its bound, which is cryptographically negligible.
        let ml = ml_dsa::Signer::try_sign(&self.ml, &m).expect("ML-DSA signing bound exhausted");
        out[ED_SIG..].copy_from_slice(&ml.encode());
        out
    }
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            ed: self.ed.verifying_key(),
            ml: ml_dsa::Keypair::verifying_key(&self.ml),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublicKey {
    ed: EdVerifyingKey,
    ml: MlVerifyingKey<MlDsa65>,
}
impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}
impl Eq for PublicKey {}
impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err("invalid signing key length".into());
        }
        let ed = EdVerifyingKey::from_bytes(bytes[..ED_PK].try_into().map_err(|_| "key length")?)
            .map_err(|_| "invalid signing key")?;
        if ed.is_weak() {
            return Err("invalid signing key".into());
        }
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[ED_PK..])
            .map_err(|_| "invalid signing key length")?;
        Ok(Self {
            ed,
            ml: MlVerifyingKey::decode(&enc),
        })
    }
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[..ED_PK].copy_from_slice(self.ed.as_bytes());
        out[ED_PK..].copy_from_slice(&self.ml.encode());
        out
    }
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != SIGNATURE_LEN {
            return Err("invalid signature length".into());
        }
        let m = prefixed(msg);
        let ed = ed25519_dalek::Signature::from_slice(&sig[..ED_SIG])
            .map_err(|_| "invalid signature")?;
        let ml = EncodedSignature::<MlDsa65>::try_from(&sig[ED_SIG..])
            .ok()
            .and_then(|e| MlSignature::<MlDsa65>::decode(&e))
            .ok_or("invalid signature")?;
        // Evaluate both before deciding so a failure does not reveal which half failed.
        let ed_ok = self.ed.verify_strict(&m, &ed).is_ok();
        let ml_ok = self.ml.verify_with_context(&m, &[], &ml);
        if ed_ok & ml_ok {
            Ok(())
        } else {
            Err("invalid signature".into())
        }
    }
}

/// Length-checked one-shot verification; lengths are rejected before any math.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != SIGNATURE_LEN {
        return Err("invalid signature length".into());
    }
    PublicKey::from_bytes(pk)?.verify(msg, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_halves_zeroize_on_drop() {
        fn assert_zod<T: zeroize::ZeroizeOnDrop>() {}
        assert_zod::<MlSigningKey<MlDsa65>>();
        assert_zod::<EdSigningKey>();
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn key() -> SigningKey {
        SigningKey::from_seeds(&[1; 32], &[2; 32])
    }

    #[test]
    fn round_trip_and_sizes() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(b"hello");
        assert_eq!(sig.len(), 3373);
        assert_eq!(pk.to_bytes().len(), 1984);
        pk.verify(b"hello", &sig).unwrap();
        verify(&pk.to_bytes(), b"hello", &sig).unwrap();
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        assert!(pk.verify(b"hellp", &sig).is_err());
        assert_eq!(sig, key().sign(b"hello"), "deterministic");
    }

    #[test]
    fn either_half_tampered_is_rejected() {
        let k = key();
        let pk = k.public_key().to_bytes();
        let sig = k.sign(b"m");
        for i in [0, 63, 64, 1000, SIGNATURE_LEN - 1] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(verify(&pk, b"m", &bad).is_err(), "byte {i}");
        }
        // A valid ML-DSA half with an Ed25519 half from another key, and vice versa.
        let other = SigningKey::from_seeds(&[9; 32], &[2; 32]).sign(b"m");
        let mut mixed = sig;
        mixed[..64].copy_from_slice(&other[..64]);
        assert!(verify(&pk, b"m", &mixed).is_err());
        let other = SigningKey::from_seeds(&[1; 32], &[9; 32]).sign(b"m");
        let mut mixed = sig;
        mixed[64..].copy_from_slice(&other[64..]);
        assert!(verify(&pk, b"m", &mixed).is_err());
        // Wrong public key halves.
        let mut wrong = pk;
        wrong[40] ^= 1;
        assert!(verify(&wrong, b"m", &sig).is_err());
        let wrong = SigningKey::from_seeds(&[1; 32], &[9; 32])
            .public_key()
            .to_bytes();
        assert!(verify(&wrong, b"m", &sig).is_err());
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        let k = key();
        let pk = k.public_key().to_bytes();
        let sig = k.sign(b"m");
        for n in [0, 64, 3309, SIGNATURE_LEN - 1] {
            assert!(verify(&pk, b"m", &sig[..n]).is_err());
        }
        let mut long = sig.to_vec();
        long.push(0);
        assert!(verify(&pk, b"m", &long).is_err());
        assert!(verify(&pk[..1983], b"m", &sig).is_err());
        assert!(verify(&pk[..32], b"m", &sig).is_err());
        let mut long = pk.to_vec();
        long.push(0);
        assert!(verify(&long, b"m", &sig).is_err());
    }

    #[test]
    fn components_do_not_verify_alone() {
        // The raw Ed25519 signature over the bare message must not satisfy the composite.
        let k = key();
        let pk = k.public_key().to_bytes();
        let mut sig = k.sign(b"m");
        sig[..64].copy_from_slice(&EdSigningKey::from_bytes(&[1; 32]).sign(b"m").to_bytes());
        assert!(verify(&pk, b"m", &sig).is_err());
    }

    #[test]
    fn fips204_acvp_vectors_match_ml_dsa_crate() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/acvp.json")).unwrap();
        for t in v["mldsa65_keygen"].as_array().unwrap() {
            let xi = ml_dsa::Seed::try_from(hex(t["seed"].as_str().unwrap()).as_slice()).unwrap();
            let sk = MlSigningKey::<MlDsa65>::from_seed(&xi);
            let pk = ml_dsa::Keypair::verifying_key(&sk).encode();
            assert_eq!(pk.as_slice(), hex(t["pk"].as_str().unwrap()).as_slice());
        }
        let cases = v["mldsa65_sigver"].as_array().unwrap();
        assert!(cases.iter().any(|t| t["passed"] == true));
        assert!(cases.iter().any(|t| t["passed"] == false));
        for t in cases {
            let enc =
                EncodedVerifyingKey::<MlDsa65>::try_from(hex(t["pk"].as_str().unwrap()).as_slice())
                    .unwrap();
            let vk = MlVerifyingKey::<MlDsa65>::decode(&enc);
            let sig =
                EncodedSignature::<MlDsa65>::try_from(hex(t["sig"].as_str().unwrap()).as_slice())
                    .ok()
                    .and_then(|e| MlSignature::<MlDsa65>::decode(&e));
            let ok = sig.is_some_and(|s| {
                vk.verify_with_context(
                    &hex(t["msg"].as_str().unwrap()),
                    &hex(t["ctx"].as_str().unwrap()),
                    &s,
                )
            });
            assert_eq!(ok, t["passed"].as_bool().unwrap(), "{}", t["reason"]);
        }
    }
}
