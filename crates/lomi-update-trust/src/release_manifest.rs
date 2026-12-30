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
/// chars. The secret half signs in CI (release/PQ-KEYS.md).
const PRODUCTION_PUBLIC_KEY_HEX: &str = "370060c848750a141de67cdeb67019b4824f0cf6580d7fed4dc5a7e77b328b47d18a93a97a088a1a398cb048b7d1f6623dc00d5459bc01725f823fedeac31c2a4112dda90409f8a1c150f9fbdf49fc87a5cb5864a12e49b3fe70144cec62afa992d5fc2b6c4957d0269e83b1fe0ca116936e9214d1e383053a1c4e5017945e35bfc64512cf1b3a67fb2a9eac8da80ee20aefe12796727f58f54b263ab2a0cadb56115e50b18e557e5e403d60de93a5636469cef9367b8372e318680e0f24ec9ef3f75a035f84324569640f288a9734f5c6a043bacee7e14221280f492125eb810305165c37a58d7e00bdf945f0989e3d8856da9a4efcb3c3c68a9caba42099cff606654a0e630df86710b8b6312d1a758f743c45e22ff0d1a2658ea9718f295be3749df2fed9bbec4ead2f165b9e5615aee380756c6c2c39341701fc15d0809c3204d9d98bb03282169864ec0f7e71029c07d4926baaa45bae38e4e21c7516da9bd1f56f38f4658b63a9eadc922a19dbb58369819670960ccf035e1b79fcb69160e800d765b2a2b1a67f22a526f64e375d03bdc097527fe1da143081011e9b2875fe0670efa26da898e5ba1db5ddebd24caa719e696be98ec36c54744a3a053ae6ad1ba935eed70b4c81d08fe1f8cf85732469907ce99e17cd8e362d24d239e3eec1e7c1e01b8afd7111fd9349a738efa1d99ee808429fe0063397042b4959f1a4cd50bf1993301c0a94cc78035cbb5f2321b07d849fc9ca7f7cede02b65d0233bbdef40b495af15bd0911bb1dd760eb5508a81d541fec0e84fcb23e4c4e397795410e75bb58af05a3464a9f3751519ade73aa4a9e3f1550f33f7c78a663918a5d722f3d8f00ca89a431b15b762a5fb136579338e8d016a24d7dda689c784012c46879414f72074e17c708cd3f4a656138922633f909806ff7fdb107e55f40df284543e384fc83d669184a348eef721f7f75dd33c782386d056c54b53f8880de147a401fb6db6e91a269fa4b3d097bd6f70d47ef93bf27f133f1e093cd3f242f672a1720cded68d5c7ea9c7e4c6341b9194fabd53d2334dcabc4c5503a8ed43a486e04ab23f6eab62df978203cc9c03ea93f98d87d6f5d148410076280b06011cce3733338be23596ce7f041dfb1e3f3d87235f51f8475780ee54b18221ca0aeabb077fbeac2d3bfe4788c784ad49c9ce7aa8bf6237cfb80211c4db4bc0540312328883fb2bd80d16010919b817448b6591a9208d1a6de3551e270499e55165f2d6836bde798c2fe958dd344da4bec1d36ba1490f97d83fb730abbabbf6dbfefc930ca7c95f728e6d20664df619eef75cbf305123e6ddc878dc0eb744043775209fcac9d3d6071ecb189796e3701b2faff5ed3072457b9d46e18c23f75ceed416202bba184dc7625b4c99d9bc82b7f3d63464593ecf8317f995675a8e0a306a752e6fb9bcb74627c60f94514d2cfb6e1ab7c270ee2cb04d977e3c5e65f27f2ef21c87a050c1ae48f5c9f242fd52a1588d147ddbb77eb8e1ae864486601eb87f4b39052af3d5eea95d82c108d5c679d2d7e8d5bd56e4fea2455b858b9dd831a3da79bf5e55e7074ec8ecd71d5e40110dd906affa86dbeb2abeedb3ab9e0e13b618f5e3e06c3322476e65a3706f55ab19477e3ff6d85fb3e54075e9d18ccc80927f41635e2480aee23f8b0c33cf757f192fdf79d8459b96515a971b840250acc48956321fc0d47f2319173e704554b38f1c98af959126359f7f746d7c937563dcc68fc98fadcf3897e1f4bb97fc0ef84a175e65d5b97365092b1e5c081e9e889a88ad31bef351b104317b5bb7e7c63009c4d8c8aeb74008996ebf7afb42a353f93fb6d67ddcd71e07f44c83143f2459c2341715dbb86922ddb1542353de8625a242dc7105fdfdf0a17513923503a65f59820fde0c7cb8be734d78d95f8801de6fe5a676407048daa14b88d6d3d2fa3f29b7201d4d23c7c2b4b006361a6cf11eed6caf5f49c4bac92b11036dcaf39cbcfcf3559bbf4c3cd6ffc9bc0441b1d5f53eb127f9aa2fbeebab1fab61f311449093c4c725858d4bb39acec447044217f51a2fb7f1415499c6b666812c72daec334e296aa3a177df4e76e9206ac5bf1706a1fad41407a89ed7fa27b26c9cf9aea7bb25f0215b6a5431b8c62a16b9062d5403980a649daae02855637bb8724db295fbf5649c63b3647cdb01cca8ec6256d49eb3d97ff1829113970506f4037999e2bb80743a5416219e183e878ade5c2491b7f8e3aee6fd95de69ba05ebc86c1c1d8ea93fda3ff160786dc15d0d5c655a6c32819cba8d635649effec2a6f94602339442d7a38b593da0e9184d34cb2db11cb3544750a86241f16bb4b2d657244746af25157f8da7b838e267c4e68e4da19c04b6b5443fe149cf1ce7cc6e6ebbff3a20d7b14b2d5a763f8b3a480a5269f192ca60b04a4b074601e4ff3863315a9c62663ae05b36785ddecf57db0ab08d05c3c71aa69d4fa621c1adfe75c219f89e9397e5cfdebbc9ce25d197167fe29dc9430e05889924b9820f1f98811cfc6bc3ca1fa8187b0da653933db48d44f482f614130deae11977ea82e00bbba02b74b11b1447034d0d90446509aa2551ad721ef5a5c96362707b41f0be6996d324e139b4450c5109163d065489ddd94db0eaea8ad6e295441b1e3828a4f475897c3978605358019ccd549a94364542a7102f729f3c109e049f15eb58bde9c8de4d411df029740a8a520571c0cfeeb12eeb1754210eca1b2a3ab3bdb0fbdb6b848a0bce42f83e2d463e434cc6a2212f0edee4d6b93a7";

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
