//! Snow resolver: everything from the default resolver, plus `KemChoice::XWing` backed by
//! `crate::kem`. Tests can fix the KEM key seed and the encapsulation randomness; production
//! builds cannot.
use crate::kem;
use snow::{
    params::{CipherChoice, DHChoice, HashChoice, KemChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
    Error,
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Resolver {
    /// (key seed, 64-byte encapsulation randomness)
    #[cfg(test)]
    pub(crate) fixed_kem: Option<([u8; 32], Vec<u8>)>,
}

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, c: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(c)
    }
    fn resolve_hash(&self, c: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(c)
    }
    fn resolve_cipher(&self, c: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(c)
    }
    fn resolve_kem(&self, c: &KemChoice) -> Option<Box<dyn Kem>> {
        (*c == KemChoice::XWing).then(|| {
            Box::new(XWing {
                sk: None,
                pk: [0; kem::PUBLIC_KEY_LEN],
                #[cfg(test)]
                fixed: self.fixed_kem.clone(),
            }) as Box<dyn Kem>
        })
    }
}

/// The secret key is wiped on drop (`kem::SecretKey`).
struct XWing {
    sk: Option<kem::SecretKey>,
    pk: [u8; kem::PUBLIC_KEY_LEN],
    #[cfg(test)]
    fixed: Option<([u8; 32], Vec<u8>)>,
}

impl Kem for XWing {
    fn name(&self) -> &'static str {
        "XWing"
    }
    fn pub_len(&self) -> usize {
        kem::PUBLIC_KEY_LEN
    }
    fn ciphertext_len(&self) -> usize {
        kem::CIPHERTEXT_LEN
    }
    fn shared_secret_len(&self) -> usize {
        kem::SHARED_LEN
    }
    fn generate(&mut self, rng: &mut dyn Random) {
        let mut seed = Zeroizing::new([0u8; kem::SEED_LEN]);
        #[cfg(test)]
        if let Some((s, _)) = &self.fixed {
            *seed = *s;
        }
        #[cfg(test)]
        let fixed = self.fixed.is_some();
        #[cfg(not(test))]
        let fixed = false;
        // On RNG failure no secret is set: message 1 carries a zero key and our `decapsulate`
        // fails on message 2, so the handshake closes without deriving keys.
        if !fixed && rng.try_fill_bytes(&mut *seed).is_err() {
            return;
        }
        let sk = kem::SecretKey::from_seed(&seed);
        self.pk = sk.public_key();
        self.sk = Some(sk);
    }
    fn pubkey(&self) -> &[u8] {
        &self.pk
    }
    fn encapsulate(
        &self,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(usize, usize), Error> {
        if shared_secret_out.len() != kem::SHARED_LEN || ciphertext_out.len() != kem::CIPHERTEXT_LEN
        {
            return Err(Error::Kem);
        }
        #[cfg(test)]
        let (ct, ss) = match &self.fixed {
            Some((_, e)) => test_encapsulate(pubkey, e)?,
            None => kem::encapsulate(pubkey).map_err(|_| Error::Kem)?,
        };
        #[cfg(not(test))]
        let (ct, ss) = kem::encapsulate(pubkey).map_err(|_| Error::Kem)?;
        shared_secret_out.copy_from_slice(&*ss);
        ciphertext_out.copy_from_slice(&ct);
        Ok((kem::SHARED_LEN, kem::CIPHERTEXT_LEN))
    }
    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<usize, Error> {
        if shared_secret_out.len() != kem::SHARED_LEN {
            return Err(Error::Kem);
        }
        let ss = self
            .sk
            .as_ref()
            .ok_or(Error::Kem)?
            .decapsulate(ciphertext)
            .map_err(|_| Error::Kem)?;
        shared_secret_out.copy_from_slice(&*ss);
        Ok(kem::SHARED_LEN)
    }
}

#[cfg(test)]
fn test_encapsulate(
    pubkey: &[u8],
    eseed: &[u8],
) -> Result<([u8; kem::CIPHERTEXT_LEN], Zeroizing<[u8; kem::SHARED_LEN]>), Error> {
    use x_wing::kem::common::rand_core::{utils, TryRng};
    use x_wing::{Encapsulate, EncapsulationKey, TryCryptoRng};
    struct SeedRng(Vec<u8>);
    impl TryRng for SeedRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            dest.copy_from_slice(&self.0[..dest.len()]);
            self.0.drain(..dest.len());
            Ok(())
        }
    }
    impl TryCryptoRng for SeedRng {}
    let pk = EncapsulationKey::try_from(pubkey).map_err(|_| Error::Kem)?;
    let (ct, ss) = pk.encapsulate_with_rng(&mut SeedRng(eseed.to_vec()));
    Ok((
        ct.as_slice().try_into().map_err(|_| Error::Kem)?,
        Zeroizing::new(ss.0),
    ))
}
