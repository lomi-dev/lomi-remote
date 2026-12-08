//! Hybrid (Ed25519 + ML-DSA-65) release manifest check, run before the TUF
//! target bytes are accepted (docs/specs/pq-crypto.md section 6, kind `host-manifest`).
use super::{Result, digest_hex, invalid};
use lomi_remote_crypto::sig::{PublicKey, SIGNATURE_LEN};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const MANIFEST_TARGET: &str = "lomiremote-release.json";
pub const SIGNATURE_TARGET: &str = "lomiremote-release.json.pqsig";
pub const MAX_MANIFEST: usize = 256 * 1024;
pub const MAX_SIGNATURE: usize = SIGNATURE_LEN;
const PRODUCT: &str = "lomiremote";

/// Production `lomiremote` release public key: composite key, 1984 bytes as 3968 lowercase hex
/// chars. PLACEHOLDER: supplied by the owner (D17); while empty every release install is refused.
const PRODUCTION_PUBLIC_KEY_HEX: &str = "";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    product: String,
    version: String,
    artifacts: Vec<Artifact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    #[allow(dead_code)]
    target: String,
    name: String,
    sha256: String,
    size: u64,
}

/// `["lomi-release", "host-manifest", SHA-256(manifest)]` as definite-length CBOR.
fn signed_message(manifest: &[u8]) -> Vec<u8> {
    let mut m = vec![0x83, 0x6c];
    m.extend_from_slice(b"lomi-release");
    m.push(0x6d);
    m.extend_from_slice(b"host-manifest");
    m.extend_from_slice(&[0x58, 0x20]);
    m.extend_from_slice(&Sha256::digest(manifest));
    m
}

pub(crate) fn release_public_key() -> Result<PublicKey> {
    // Local-release-test builds trust a fixed public test key: secret = 0x07*32 || 0x08*32.
    #[cfg(feature = "local-release-test")]
    return Ok(lomi_remote_crypto::sig::SigningKey::from_seeds(&[7; 32], &[8; 32]).public_key());
    #[cfg(not(feature = "local-release-test"))]
    {
        let bytes = decode_hex(PRODUCTION_PUBLIC_KEY_HEX)
            .ok_or_else(|| invalid("release signing key is not provisioned"))?;
        PublicKey::from_bytes(&bytes).map_err(|_| invalid("release signing key is invalid"))
    }
}

#[cfg(not(feature = "local-release-test"))]
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Verify the signature over the exact manifest bytes and that `product`, `version` and the
/// artifact entry (name, size, SHA-256) match what is being installed.
pub(crate) fn verify_host_manifest(
    key: &PublicKey,
    manifest: &[u8],
    signature: &[u8],
    version: &str,
    name: &str,
    artifact: &[u8],
) -> Result<()> {
    if manifest.len() > MAX_MANIFEST || key.verify(&signed_message(manifest), signature).is_err() {
        return Err(invalid("release manifest signature is invalid"));
    }
    let parsed: Manifest = serde_json::from_slice(manifest)?;
    if parsed.product != PRODUCT || parsed.version != version {
        return Err(invalid("release manifest product or version mismatch"));
    }
    let digest = digest_hex(artifact);
    let mut matches = parsed.artifacts.iter().filter(|a| a.name == name);
    match (matches.next(), matches.next()) {
        (Some(a), None) if a.size == artifact.len() as u64 && a.sha256 == digest => Ok(()),
        _ => Err(invalid(
            "artifact does not match the signed release manifest",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_remote_crypto::sig::SigningKey;

    fn fixture(version: &str) -> (SigningKey, Vec<u8>, Vec<u8>, Vec<u8>) {
        let sk = SigningKey::from_seeds(&[1; 32], &[2; 32]);
        let art = b"binary".to_vec();
        let manifest = format!(
            r#"{{"product":"lomiremote","version":"{version}","artifacts":[{{"target":"x86_64-unknown-linux-gnu","name":"linux/x86_64/lomiremote","sha256":"{}","size":{}}}]}}"#,
            digest_hex(&art),
            art.len()
        )
        .into_bytes();
        let sig = sk.sign(&signed_message(&manifest)).to_vec();
        (sk, manifest, sig, art)
    }

    #[test]
    fn accepts_matching_manifest_and_rejects_every_mismatch() {
        let (sk, m, sig, art) = fixture("0.5.0");
        let pk = sk.public_key();
        let name = "linux/x86_64/lomiremote";
        verify_host_manifest(&pk, &m, &sig, "0.5.0", name, &art).unwrap();
        assert!(verify_host_manifest(&pk, &m, &sig, "0.5.1", name, &art).is_err());
        assert!(verify_host_manifest(&pk, &m, &sig, "0.5.0", "other", &art).is_err());
        assert!(verify_host_manifest(&pk, &m, &sig, "0.5.0", name, b"binarz").is_err());
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(verify_host_manifest(&pk, &m, &bad, "0.5.0", name, &art).is_err());
        assert!(verify_host_manifest(&pk, &m, &sig[..100], "0.5.0", name, &art).is_err());
        let other = SigningKey::from_seeds(&[3; 32], &[2; 32]).public_key();
        assert!(verify_host_manifest(&other, &m, &sig, "0.5.0", name, &art).is_err());
    }

    /// Cross-check with the release side: the manifest bytes come from release/trust.py
    /// (`host_manifest`) and the signature from release/pq-sign, both with the
    /// local-release-test key (0x07*32 || 0x08*32).
    #[test]
    fn verifies_manifest_signed_by_the_release_tool() {
        let pk = SigningKey::from_seeds(&[7; 32], &[8; 32]).public_key();
        let m = include_bytes!("testdata/lomiremote-release.json");
        let sig = include_bytes!("testdata/lomiremote-release.json.pqsig");
        let name = "linux/x86_64/lomiremote";
        verify_host_manifest(&pk, m, sig, "0.5.0", name, b"binary").unwrap();
        assert!(verify_host_manifest(&pk, m, sig, "0.5.0", name, b"binarz").is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_product() {
        let (sk, m, _, art) = fixture("0.5.0");
        let pk = sk.public_key();
        let name = "linux/x86_64/lomiremote";
        let sign = |b: &[u8]| sk.sign(&signed_message(b)).to_vec();
        let extra = String::from_utf8(m.clone())
            .unwrap()
            .replace("\"version\"", "\"extra\":1,\"version\"")
            .into_bytes();
        assert!(verify_host_manifest(&pk, &extra, &sign(&extra), "0.5.0", name, &art).is_err());
        let wrong = String::from_utf8(m)
            .unwrap()
            .replace("lomiremote\"", "other\"")
            .into_bytes();
        assert!(verify_host_manifest(&pk, &wrong, &sign(&wrong), "0.5.0", name, &art).is_err());
    }
}
