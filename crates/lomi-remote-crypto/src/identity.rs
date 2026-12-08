use crate::{
    random, sig,
    wire::{self, Id},
    Result, Role,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};
const SEED_BLOB_TAG: u8 = 2;
pub(crate) const SEED_BLOB_LEN: usize = 97;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicBundle {
    pub version: u32,
    pub account_id: Id,
    pub subject_id: Id,
    pub role: Role,
    pub key_version: u32,
    /// Composite Ed25519 || ML-DSA-65 public key, exactly `sig::PUBLIC_KEY_LEN` bytes.
    pub identity_key: Vec<u8>,
    pub channel_key: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
    pub bundle: PublicBundle,
    /// Composite signature, exactly `sig::SIGNATURE_LEN` bytes.
    pub signature: Vec<u8>,
}
impl PublicBundle {
    pub fn canonical(&self) -> Result<Vec<u8>> {
        if self.version != 2 || self.key_version == 0 {
            return Err("unsupported bundle version".into());
        }
        if self.identity_key.len() != sig::PUBLIC_KEY_LEN {
            return Err("invalid bundle identity key length".into());
        }
        let mut e = wire::encoder();
        wire::domain(&mut e, 9, "public-bundle");
        wire::number(&mut e, u64::from(self.version));
        wire::bytes(&mut e, &self.account_id);
        wire::bytes(&mut e, &self.subject_id);
        wire::number(&mut e, self.role.code());
        wire::number(&mut e, u64::from(self.key_version));
        wire::bytes(&mut e, &self.identity_key);
        wire::bytes(&mut e, &self.channel_key);
        Ok(e.into_writer())
    }
    pub fn fingerprint(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(self.canonical()?).into())
    }
}
impl SignedBundle {
    pub fn verify(&self, pinned_fingerprint: &[u8; 32]) -> Result<()> {
        if self.bundle.fingerprint()? != *pinned_fingerprint {
            return Err("pinned bundle mismatch".into());
        }
        sig::verify(
            &self.bundle.identity_key,
            &self.bundle.canonical()?,
            &self.signature,
        )
    }
}
pub struct Identity {
    pub(crate) signing: std::sync::Arc<sig::SigningKey>,
    seeds: Zeroizing<[u8; 96]>,
    pub(crate) disposed: bool,
    pub(crate) channel_secret: Zeroizing<[u8; 32]>,
    pub(crate) signed: SignedBundle,
}
impl Identity {
    pub fn generate(account_id: Id, subject_id: Id, role: Role, key_version: u32) -> Result<Self> {
        Self::from_seeds(
            account_id,
            subject_id,
            role,
            key_version,
            Zeroizing::new(random()?),
            Zeroizing::new(random()?),
            Zeroizing::new(random()?),
        )
    }
    pub(crate) fn from_seeds(
        account_id: Id,
        subject_id: Id,
        role: Role,
        key_version: u32,
        ed_seed: Zeroizing<[u8; 32]>,
        ml_seed: Zeroizing<[u8; 32]>,
        channel_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; 96]);
        seeds[..32].copy_from_slice(&*ed_seed);
        seeds[32..64].copy_from_slice(&*ml_seed);
        seeds[64..].copy_from_slice(&*channel_seed);
        use snow::resolvers::{CryptoResolver, DefaultResolver};
        let mut dh = DefaultResolver
            .resolve_dh(&snow::params::DHChoice::Curve25519)
            .ok_or("DH unavailable")?;
        dh.set(channel_seed.as_ref());
        let channel_key = dh.pubkey().try_into().map_err(|_| "DH key length")?;
        let signing = sig::SigningKey::from_seeds(&ed_seed, &ml_seed);
        let bundle = PublicBundle {
            version: 2,
            account_id,
            subject_id,
            role,
            key_version,
            identity_key: signing.public_key().to_bytes().to_vec(),
            channel_key,
        };
        let signature = signing.sign(&bundle.canonical()?).to_vec();
        Ok(Self {
            signing: std::sync::Arc::new(signing),
            seeds,
            disposed: false,
            channel_secret: channel_seed,
            signed: SignedBundle { bundle, signature },
        })
    }
    pub fn public_bundle(&self) -> SignedBundle {
        self.signed.clone()
    }
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; sig::SIGNATURE_LEN]> {
        if self.disposed {
            return Err("identity disposed".into());
        }
        Ok(self.signing.sign(message))
    }
    /// Composite signature over `device_registration_message` for `POST /remote/devices`.
    pub fn sign_device_registration(
        &self,
        challenge: &[u8; 32],
    ) -> Result<[u8; sig::SIGNATURE_LEN]> {
        if self.disposed || self.signed.bundle.role != Role::Device {
            return Err("not a live device identity".into());
        }
        let b = &self.signed.bundle;
        let message = device_registration_message(challenge, &b.account_id, &b.fingerprint()?);
        self.sign(&message)
    }
}

/// CBOR array(4) `["lomi-remote/device-registration", challenge, account, fingerprint]`, the
/// bytes auth-app `deviceRegistrationMessage` (src/remote/api/crypto.ts) verifies.
pub fn device_registration_message(
    challenge: &[u8; 32],
    account: &Id,
    fingerprint: &[u8; 32],
) -> Vec<u8> {
    const DOMAIN: &str = "lomi-remote/device-registration";
    let mut m = vec![0x84, 0x78, DOMAIN.len() as u8];
    m.extend_from_slice(DOMAIN.as_bytes());
    m.extend_from_slice(&[0x58, 32]);
    m.extend_from_slice(challenge);
    m.push(0x50);
    m.extend_from_slice(account);
    m.extend_from_slice(&[0x58, 32]);
    m.extend_from_slice(fingerprint);
    m
}

impl Identity {
    pub fn dispose(&mut self) {
        self.disposed = true;
        self.channel_secret.zeroize();
        self.seeds.zeroize();
        // Replacing drops the old signing key, which wipes itself.
        self.signing = std::sync::Arc::new(sig::SigningKey::from_seeds(&[0; 32], &[0; 32]));
    }
    /// `0x02 | ed25519_seed | mldsa65_seed | channel_seed` (97 bytes).
    pub fn export_secret_seed_blob(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.disposed {
            return Err("identity disposed".into());
        }
        let mut blob = Zeroizing::new(Vec::with_capacity(SEED_BLOB_LEN));
        blob.push(SEED_BLOB_TAG);
        blob.extend_from_slice(&*self.seeds);
        Ok(blob)
    }
    // Restricted native pending-host import.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn pending_host_from_seed_blob(
        blob: &[u8],
        host_id: Id,
        key_version: u32,
    ) -> Result<Self> {
        if host_id == [0; 16] || key_version == 0 {
            return Err("invalid pending host seed blob".into());
        }
        Self::from_seed_blob(blob, [0; 16], host_id, Role::Host, key_version)
    }
    /// Rebuilds the identity from a 97-byte seed blob and the ids that frame it; the same blob
    /// and ids always give the same bundle. Any other tag or length is rejected.
    pub fn from_seed_blob(
        blob: &[u8],
        account_id: Id,
        subject_id: Id,
        role: Role,
        key_version: u32,
    ) -> Result<Self> {
        if blob.len() != SEED_BLOB_LEN || blob[0] != SEED_BLOB_TAG {
            return Err("invalid identity seed blob".into());
        }
        let seed = |i: usize| -> Result<Zeroizing<[u8; 32]>> {
            Ok(Zeroizing::new(
                blob[1 + 32 * i..33 + 32 * i]
                    .try_into()
                    .map_err(|_| "seed length")?,
            ))
        };
        Self::from_seeds(
            account_id,
            subject_id,
            role,
            key_version,
            seed(0)?,
            seed(1)?,
            seed(2)?,
        )
    }
    pub fn import_secret_seed_blob(blob: &[u8], expected: &SignedBundle) -> Result<Self> {
        expected.verify(&expected.bundle.fingerprint()?)?;
        let b = &expected.bundle;
        let identity =
            Self::from_seed_blob(blob, b.account_id, b.subject_id, b.role, b.key_version)?;
        if identity.signed != *expected {
            return Err("persisted identity bundle mismatch".into());
        }
        Ok(identity)
    }
}
impl Drop for Identity {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(test)]
mod device_registration_tests {
    use super::*;

    #[test]
    fn registration_message_is_canonical_cbor_and_the_signature_verifies() {
        let m = device_registration_message(&[7; 32], &[9; 16], &[5; 32]);
        let mut d = minicbor::Decoder::new(&m);
        assert_eq!(d.array().unwrap(), Some(4));
        assert_eq!(d.str().unwrap(), "lomi-remote/device-registration");
        assert_eq!(d.bytes().unwrap(), &[7; 32]);
        assert_eq!(d.bytes().unwrap(), &[9; 16]);
        assert_eq!(d.bytes().unwrap(), &[5; 32]);
        assert_eq!(d.position(), m.len());

        let device = Identity::generate([9; 16], [3; 16], Role::Device, 1).unwrap();
        let b = device.public_bundle().bundle;
        let signature = device.sign_device_registration(&[7; 32]).unwrap();
        let m = device_registration_message(&[7; 32], &b.account_id, &b.fingerprint().unwrap());
        sig::verify(&b.identity_key, &m, &signature).unwrap();
        let host = Identity::generate([9; 16], [3; 16], Role::Host, 1).unwrap();
        assert!(host.sign_device_registration(&[7; 32]).is_err());
    }
}

#[cfg(test)]
mod pq_identity_tests {
    use super::*;

    #[test]
    fn seed_blob_round_trip_and_strict_format() {
        let id = Identity::generate([9; 16], [3; 16], Role::Device, 1).unwrap();
        let blob = id.export_secret_seed_blob().unwrap();
        assert_eq!((blob.len(), blob[0]), (97, 2));
        let again = Identity::import_secret_seed_blob(&blob, &id.public_bundle()).unwrap();
        assert_eq!(again.public_bundle(), id.public_bundle());
        let from = |b: &[u8]| Identity::from_seed_blob(b, [9; 16], [3; 16], Role::Device, 1);
        let mut old = blob.to_vec();
        old[0] = 1;
        assert!(from(&old).is_err());
        assert!(from(&blob[..96]).is_err());
        assert!(from(&[blob.as_slice(), &[0]].concat()).is_err());
        assert!(from(&[]).is_err());
    }

    #[test]
    fn bundle_has_composite_key_and_signature() {
        let id = Identity::generate([9; 16], [3; 16], Role::Host, 1).unwrap();
        let s = id.public_bundle();
        assert_eq!(s.bundle.version, 2);
        assert_eq!(s.bundle.identity_key.len(), 1984);
        assert_eq!(s.signature.len(), 3373);
        let canonical = s.bundle.canonical().unwrap();
        assert!(canonical.len() < 2200);
        assert_eq!(PublicBundle::from_canonical(&canonical).unwrap(), s.bundle);
        s.verify(&s.bundle.fingerprint().unwrap()).unwrap();
        let mut bad = s.clone();
        bad.signature[10] ^= 1;
        assert!(bad.verify(&s.bundle.fingerprint().unwrap()).is_err());
        let mut v1 = s.bundle.clone();
        v1.version = 1;
        assert!(v1.canonical().is_err());
        let mut short = s.bundle.clone();
        short.identity_key.truncate(32);
        assert!(short.canonical().is_err());
        // Classical half alone is never a bundle key.
        assert!(PublicBundle::from_canonical(&canonical[..canonical.len() - 1]).is_err());
    }
}
