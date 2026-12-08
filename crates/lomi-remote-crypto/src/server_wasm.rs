//! Server-side verifier (docs/specs/pq-crypto.md section 7). Plain functions are always built
//! (native tests compare them with the WASM build); the C ABI exports exist only with the
//! `server-wasm` feature on wasm32, so no other build gains exported symbols.
use crate::{sig, PublicBundle, Role};

/// version u32le, account 16, subject 16, role 1 (1 host | 2 device), key_version u32le,
/// channel_key 32, fingerprint 32, identity_key 1984.
pub const BUNDLE_INFO_LEN: usize = 4 + 16 + 16 + 1 + 4 + 32 + 32 + sig::PUBLIC_KEY_LEN;

pub fn composite_verify(pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    sig::verify(pk, msg, signature).is_ok()
}

/// Strictly decode a canonical public bundle, check it is signed by its own identity key and
/// return the fixed-layout fields above. Any failure is an error; nothing is partially returned.
pub fn verify_signed_bundle(canonical: &[u8], signature: &[u8]) -> crate::Result<Vec<u8>> {
    let b = PublicBundle::from_canonical(canonical)?;
    sig::verify(&b.identity_key, canonical, signature)?;
    let mut out = Vec::with_capacity(BUNDLE_INFO_LEN);
    out.extend_from_slice(&b.version.to_le_bytes());
    out.extend_from_slice(&b.account_id);
    out.extend_from_slice(&b.subject_id);
    out.push(if b.role == Role::Host { 1 } else { 2 });
    out.extend_from_slice(&b.key_version.to_le_bytes());
    out.extend_from_slice(&b.channel_key);
    out.extend_from_slice(&b.fingerprint()?);
    out.extend_from_slice(&b.identity_key);
    Ok(out)
}

#[cfg(all(feature = "server-wasm", target_arch = "wasm32"))]
mod abi {
    use super::*;
    // Safety (all fns): the loader passes pointers it got from `lomi_alloc` with these lengths.
    unsafe fn slice<'a>(p: *const u8, n: usize) -> &'a [u8] {
        if n == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(p, n)
        }
    }
    #[no_mangle]
    pub extern "C" fn lomi_alloc(n: usize) -> *mut u8 {
        Box::into_raw(vec![0u8; n.max(1)].into_boxed_slice()).cast::<u8>()
    }
    #[no_mangle]
    pub unsafe extern "C" fn lomi_free(p: *mut u8, n: usize) {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            p,
            n.max(1),
        )));
    }
    #[no_mangle]
    pub unsafe extern "C" fn lomi_composite_verify(
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> i32 {
        i32::from(composite_verify(
            slice(pk, pk_len),
            slice(msg, msg_len),
            slice(sig, sig_len),
        ))
    }
    /// Writes `BUNDLE_INFO_LEN` bytes to `out`; returns 1 on success, 0 on any failure.
    #[no_mangle]
    pub unsafe extern "C" fn lomi_verify_signed_bundle(
        canonical: *const u8,
        canonical_len: usize,
        sig: *const u8,
        sig_len: usize,
        out: *mut u8,
    ) -> i32 {
        match verify_signed_bundle(slice(canonical, canonical_len), slice(sig, sig_len)) {
            Ok(v) => {
                std::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len());
                1
            }
            Err(_) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, Role};

    /// Regenerates (LOMI_WRITE_FIXTURES=1) or checks packages/remote-crypto-wasm/test/fixtures.json.
    /// All inputs are deterministic seeds, so the file is byte-stable.
    #[test]
    fn fixtures() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let k = sig::SigningKey::from_seeds(&[1; 32], &[2; 32]);
        let pk = k.public_key().to_bytes();
        let msg = b"lomi server wasm fixture".to_vec();
        let s = k.sign(&msg);
        let id = Identity::generate([7; 16], [9; 16], Role::Device, 1).unwrap();
        let sb = id.public_bundle();
        let canonical = sb.bundle.canonical().unwrap();
        let info = verify_signed_bundle(&canonical, &sb.signature).unwrap();
        assert_eq!(info.len(), BUNDLE_INFO_LEN);
        assert!(composite_verify(&pk, &msg, &s));
        let json = format!(
            "{{\n  \"publicKey\": \"{}\",\n  \"message\": \"{}\",\n  \"signature\": \"{}\",\n  \"bundleCanonical\": \"{}\",\n  \"bundleSignature\": \"{}\",\n  \"bundleInfo\": \"{}\"\n}}\n",
            hex(&pk), hex(&msg), hex(&s), hex(&canonical), hex(&sb.signature), hex(&info)
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packages/remote-crypto-wasm/test/fixtures.json"
        );
        if std::env::var("LOMI_WRITE_FIXTURES").is_ok() {
            std::fs::write(path, json).unwrap();
        } else {
            // Identity::generate is random for the bundle, so only the signature half is byte-checked.
            let have = std::fs::read_to_string(path).unwrap();
            assert!(
                have.contains(&hex(&s)),
                "fixture signature drift; rerun with LOMI_WRITE_FIXTURES=1"
            );
        }
    }
}
