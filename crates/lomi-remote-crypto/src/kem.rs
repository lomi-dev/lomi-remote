//! X-Wing KEM (ML-KEM-768 + X25519, SHA3-256 combiner; draft-connolly-cfrg-xwing-kem) as a
//! plain byte API. Used for the tunnel's ephemeral hybrid key exchange.
use crate::Result;
use x_wing::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport};
use zeroize::Zeroizing;

pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 1216;
pub const CIPHERTEXT_LEN: usize = 1120;
pub const SHARED_LEN: usize = 32;

/// Wiped on drop (`x-wing` `zeroize` feature).
pub struct SecretKey(DecapsulationKey);
impl SecretKey {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(DecapsulationKey::from(*seed))
    }
    pub fn generate() -> Result<Self> {
        Ok(Self::from_seed(&Zeroizing::new(crate::random()?)))
    }
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        use x_wing::Decapsulator;
        self.0
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("X-Wing public key length")
    }
    /// Implicit rejection: a malformed-but-right-length ciphertext yields an unrelated secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_LEN]>> {
        let ct = <&[u8; CIPHERTEXT_LEN]>::try_from(ciphertext)
            .map_err(|_| "invalid KEM ciphertext length")?;
        Ok(Zeroizing::new(self.0.decapsulate(&(*ct).into()).0))
    }
}

pub fn encapsulate(
    public_key: &[u8],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_LEN]>)> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err("invalid KEM public key length".into());
    }
    let pk = EncapsulationKey::try_from(public_key).map_err(|_| "invalid KEM public key")?;
    let (ct, ss) = pk.encapsulate();
    Ok((
        ct.as_slice()
            .try_into()
            .map_err(|_| "KEM ciphertext length")?,
        Zeroizing::new(ss.0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x_wing::kem::common::rand_core::{utils, TryRng};
    use x_wing::{Kem, TryCryptoRng, XWingKem};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Feeds fixed bytes, like the draft's `eseed`.
    struct SeedRng(Vec<u8>);
    impl TryRng for SeedRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
            dest.copy_from_slice(&self.0[..dest.len()]);
            self.0.drain(..dest.len());
            Ok(())
        }
    }
    impl TryCryptoRng for SeedRng {}

    #[test]
    fn draft_test_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/xwing.json")).unwrap();
        let v = v.as_array().unwrap();
        assert!(v.len() >= 3);
        for t in v {
            let f = |k: &str| hex(t[k].as_str().unwrap());
            let seed: [u8; 32] = f("seed").try_into().unwrap();
            let sk = SecretKey::from_seed(&seed);
            assert_eq!(sk.public_key().as_slice(), f("pk"));
            // Draft encapsulation with fixed randomness, then our decapsulation.
            let pk = EncapsulationKey::try_from(f("pk").as_slice()).unwrap();
            let (ct, ss) = pk.encapsulate_with_rng(&mut SeedRng(f("eseed")));
            assert_eq!(ct.as_slice(), f("ct"));
            assert_eq!(ss.as_slice(), f("ss"));
            assert_eq!(&*sk.decapsulate(&f("ct")).unwrap(), f("ss").as_slice());
        }
        // Same key through the draft's generate-from-rng path.
        let t = &v[0];
        let (dk, _) =
            XWingKem::generate_keypair_from_rng(&mut SeedRng(hex(t["seed"].as_str().unwrap())));
        assert_eq!(dk.as_bytes().as_slice(), hex(t["sk"].as_str().unwrap()));
    }

    #[test]
    fn round_trip_and_lengths() {
        let sk = SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let (ct, ss) = encapsulate(&pk).unwrap();
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
        let mut bad = ct;
        bad[5] ^= 1;
        assert_ne!(*sk.decapsulate(&bad).unwrap(), *ss);
        assert!(sk.decapsulate(&ct[..1119]).is_err());
        assert!(encapsulate(&pk[..1215]).is_err());
        assert!(encapsulate(&[]).is_err());
    }

    #[test]
    fn fips203_ml_kem_768_keygen_acvp() {
        use ml_kem::{FromSeed, KeyExport, MlKem768};
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/acvp.json")).unwrap();
        for t in v["mlkem768_keygen"].as_array().unwrap() {
            let mut seed = hex(t["d"].as_str().unwrap());
            seed.extend(hex(t["z"].as_str().unwrap()));
            let (_, ek) = MlKem768::from_seed(&seed.as_slice().try_into().unwrap());
            assert_eq!(ek.to_bytes().as_slice(), hex(t["ek"].as_str().unwrap()));
        }
    }
}
