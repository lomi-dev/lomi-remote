//! Canonical public identities. A self-signature proves possession, not approval.
use crate::{sig, PublicBundle, Result, Role, SignedBundle, SignedHostKeyCommitment, PROFILE};
use lomi_remote_protocol::EnrollmentProof;

const MAX_CANONICAL_BUNDLE: usize = 8192;
impl PublicBundle {
    /// Decode the historical encoder's exact representation, without changing
    /// its semantics (including account-zero pending host projections).
    pub fn from_canonical(bytes: &[u8]) -> Result<Self> {
        // array, profile, label, version, two ids, role, key version, 1984-byte key, channel key.
        const MAX: usize =
            1 + 1 + PROFILE.len() + 1 + 13 + 5 + 2 * 17 + 1 + 5 + 3 + sig::PUBLIC_KEY_LEN + 34;
        let invalid = "invalid canonical public bundle";
        if bytes.len() > MAX {
            return Err(invalid.into());
        }
        let mut d = minicbor::Decoder::new(bytes);
        if d.array().map_err(|_| invalid)? != Some(9)
            || d.str().map_err(|_| invalid)? != PROFILE
            || d.str().map_err(|_| invalid)? != "public-bundle"
        {
            return Err(invalid.into());
        }
        let version = d.u32().map_err(|_| invalid)?;
        let account_id = fixed(&mut d)?;
        let subject_id = fixed(&mut d)?;
        let role = match d.u8().map_err(|_| invalid)? {
            1 => Role::Host,
            2 => Role::Device,
            _ => return Err(invalid.into()),
        };
        let value = Self {
            version,
            account_id,
            subject_id,
            role,
            key_version: d.u32().map_err(|_| invalid)?,
            identity_key: {
                let key = d.bytes().map_err(|_| invalid)?;
                if key.len() != sig::PUBLIC_KEY_LEN {
                    return Err(invalid.into());
                }
                key.to_vec()
            },
            channel_key: fixed(&mut d)?,
        };
        if d.position() != bytes.len() || value.canonical()? != bytes {
            return Err(invalid.into());
        }
        Ok(value)
    }
}
pub(crate) fn fixed<const N: usize>(d: &mut minicbor::Decoder<'_>) -> Result<[u8; N]> {
    d.bytes()
        .map_err(|_| "invalid fixed canonical bytes")?
        .try_into()
        .map_err(|_| "invalid fixed canonical length".into())
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn wire(bytes: &[u8], signature: &[u8]) -> Result<EnrollmentProof> {
    Ok(EnrollmentProof {
        canonical_cbor: hex(bytes)
            .try_into()
            .map_err(|_| "invalid canonical wire bytes")?,
        signature: hex(signature)
            .try_into()
            .map_err(|_| "invalid canonical wire signature")?,
    })
}
impl SignedBundle {
    pub fn to_wire(&self) -> Result<EnrollmentProof> {
        self.verify(&self.bundle.fingerprint()?)?;
        wire(&self.bundle.canonical()?, &self.signature)
    }
    pub fn from_wire(value: &EnrollmentProof) -> Result<Self> {
        let bytes = crate::enrollment_wire::hex_bytes(
            value.canonical_cbor.expose_wire(),
            MAX_CANONICAL_BUNDLE,
        )?;
        let signed = Self {
            bundle: PublicBundle::from_canonical(&bytes)?,
            signature: crate::enrollment_wire::signature(value)?,
        };
        sig::verify(&signed.bundle.identity_key, &bytes, &signed.signature)?;
        Ok(signed)
    }
    /// Compact binary form for the tunnel `hello`: canonical CBOR followed by the composite
    /// signature (fixed length, so no framing is needed).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = self.bundle.canonical()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }
    /// Inverse of `to_bytes`; checks the self-signature. Pinning stays the caller's duty.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= sig::SIGNATURE_LEN
            || bytes.len() > MAX_CANONICAL_BUNDLE + sig::SIGNATURE_LEN
        {
            return Err("invalid signed bundle length".into());
        }
        let (canonical, signature) = bytes.split_at(bytes.len() - sig::SIGNATURE_LEN);
        let signed = Self {
            bundle: PublicBundle::from_canonical(canonical)?,
            signature: signature.to_vec(),
        };
        sig::verify(&signed.bundle.identity_key, canonical, signature)?;
        Ok(signed)
    }
}
/// Verify the finalized account-bound self-signature against the independently
/// retained init commitment, deriving every public field inside Rust.
pub fn verify_registered_host_identity(
    committed: &SignedHostKeyCommitment,
    pin: &[u8; 32],
    approved_account_id: [u8; 16],
    value: &EnrollmentProof,
) -> Result<SignedBundle> {
    committed.verify(pin)?;
    let expected = committed
        .descriptor
        .account_bound_bundle(approved_account_id)?;
    let signed = SignedBundle::from_wire(value)?;
    if signed.bundle != expected {
        return Err("registered host identity context mismatch".into());
    }
    Ok(signed)
}

#[cfg(test)]
mod bytes_tests {
    use crate::{Identity, Role, SignedBundle};

    #[test]
    fn signed_bundle_bytes_round_trip_and_reject_tampering() {
        let id = Identity::generate([1; 16], [2; 16], Role::Device, 1).unwrap();
        let signed = id.public_bundle();
        let bytes = signed.to_bytes().unwrap();
        assert!(bytes.len() < 6 * 1024);
        assert_eq!(SignedBundle::from_bytes(&bytes).unwrap(), signed);
        for i in [0, bytes.len() - 3000, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(SignedBundle::from_bytes(&bad).is_err());
        }
        assert!(SignedBundle::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(SignedBundle::from_bytes(&[0; 3373]).is_err());
    }
}
