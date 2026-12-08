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

// ---- Host enrollment/refresh verification (JSON glue, docs/specs/pq-crypto.md section 7) ----
// One call = `host_op(op, packed)`. `packed` is exactly the op's argument count of
// `u32le length || bytes` items; every item is capped at MAX_JSON and no trailing bytes are allowed.
pub const OP_HOST_KEY_INITIATION: u32 = 1;
pub const OP_PREPARE_ENROLLMENT_CHALLENGE: u32 = 2;
pub const OP_VERIFY_ENROLLMENT_PROOF: u32 = 3;
pub const OP_VERIFY_REFRESH_PROOF: u32 = 4;
pub const OP_VERIFY_REGISTERED_HOST_IDENTITY: u32 = 5;

fn unpack<const N: usize>(input: &[u8]) -> crate::Result<[&[u8]; N]> {
    let bad = || "invalid host call arguments".to_string();
    let mut rest = input;
    let mut items: [&[u8]; N] = [&[]; N];
    for item in &mut items {
        let (head, tail) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let n = u32::from_le_bytes(*head) as usize;
        if n > crate::MAX_JSON || n > tail.len() {
            return Err(bad());
        }
        (*item, rest) = tail.split_at(n);
    }
    if rest.is_empty() {
        Ok(items)
    } else {
        Err(bad())
    }
}
fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> crate::Result<T> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid JSON input")?;
    serde_json::from_str(text).map_err(|_| "invalid JSON input".into())
}
fn fixed<const N: usize>(bytes: &[u8]) -> crate::Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| "wrong byte array length".into())
}
fn encode<T: serde::Serialize>(value: &T) -> crate::Result<Vec<u8>> {
    let out = serde_json::to_vec(value).map_err(|_| "JSON encoding failed")?;
    if out.len() > crate::MAX_JSON {
        return Err("JSON reply limit".into());
    }
    Ok(out)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PreparedChallenge {
    challenge: crate::EnrollmentChallenge,
    canonical_cbor: String,
}
#[derive(serde::Serialize)]
struct VerifiedPublicIdentity {
    identity: crate::SignedBundle,
    fingerprint: [u8; 32],
}

/// Returns the reply payload (JSON bytes, empty for verify-only ops) or an error message.
pub fn host_op(op: u32, input: &[u8]) -> crate::Result<Vec<u8>> {
    use lomi_remote_protocol::{EnrollmentInitiateParams, EnrollmentProof};
    match op {
        OP_HOST_KEY_INITIATION => {
            let [init] = unpack(input)?;
            let request: EnrollmentInitiateParams = json(init)?;
            encode(&crate::verify_host_key_initiation(&request)?)
        }
        OP_PREPARE_ENROLLMENT_CHALLENGE => {
            let [committed, pin, account, context] = unpack(input)?;
            let challenge = crate::prepare_host_enrollment_challenge(
                &json(committed)?,
                &fixed(pin)?,
                fixed(account)?,
                &json(context)?,
            )?;
            let canonical_cbor = crate::public_identity_wire::hex(&challenge.canonical()?);
            encode(&PreparedChallenge {
                challenge,
                canonical_cbor,
            })
        }
        OP_VERIFY_ENROLLMENT_PROOF => {
            let [proof, expected, committed, pin, account, now] = unpack(input)?;
            let proof: EnrollmentProof = json(proof)?;
            crate::verify_host_enrollment_proof(
                &proof,
                &json(expected)?,
                &json(committed)?,
                &fixed(pin)?,
                fixed(account)?,
                u64::from_le_bytes(fixed(now)?),
            )?;
            Ok(Vec::new())
        }
        OP_VERIFY_REFRESH_PROOF => {
            let [proof, committed, pin, account, context] = unpack(input)?;
            let proof: EnrollmentProof = json(proof)?;
            let committed: crate::SignedHostKeyCommitment = json(committed)?;
            let context: crate::HostRefreshContext = json(context)?;
            let (pin, account) = (fixed(pin)?, fixed(account)?);
            let expected =
                crate::prepare_host_refresh_statement(&committed, &pin, account, &context)?;
            crate::verify_host_refresh_proof(&proof, &expected, &committed, &pin, account)?;
            Ok(Vec::new())
        }
        OP_VERIFY_REGISTERED_HOST_IDENTITY => {
            let [proof, committed, pin, account] = unpack(input)?;
            let proof: EnrollmentProof = json(proof)?;
            let identity = crate::verify_registered_host_identity(
                &json(committed)?,
                &fixed(pin)?,
                fixed(account)?,
                &proof,
            )?;
            let fingerprint = identity.bundle.fingerprint()?;
            encode(&VerifiedPublicIdentity {
                identity,
                fingerprint,
            })
        }
        _ => Err("unknown host operation".into()),
    }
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
    /// Reply is `status (0 ok | 1 error) || payload`; its length is written to `out_len`. The
    /// caller frees it with `lomi_free(ptr, len)`. Never panics on untrusted input.
    #[no_mangle]
    pub unsafe extern "C" fn lomi_host_op(
        op: u32,
        input: *const u8,
        input_len: usize,
        out_len: *mut u32,
    ) -> *mut u8 {
        let mut reply = match host_op(op, slice(input, input_len)) {
            Ok(payload) => [&[0u8][..], &payload].concat(),
            Err(message) => [&[1u8][..], message.as_bytes()].concat(),
        };
        reply.shrink_to_fit();
        *out_len = reply.len() as u32;
        Box::into_raw(reply.into_boxed_slice()).cast::<u8>()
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
    use crate::{Identity, PendingHostIdentity, Role};
    use serde_json::{json, Value};

    const REFRESH: &str = "synthetic_refresh_credential_01";
    const AUDIENCE: &str = "https://auth.lomi.dev/v2/remote/host-authorizations/refresh";
    const NOW: u64 = 1_700_000_000;
    const HOST: [u8; 16] = [3; 16];
    const ACCOUNT: [u8; 16] = [4; 16];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn pack(items: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in items {
            out.extend_from_slice(&(i.len() as u32).to_le_bytes());
            out.extend_from_slice(i);
        }
        out
    }
    fn call(op: u32, items: &[&[u8]]) -> crate::Result<Vec<u8>> {
        host_op(op, &pack(items))
    }
    /// Flips one hex digit of the byte at `index` inside the proof's `signature`.
    fn flip_sig(proof: &str, index: usize) -> String {
        let mut v: Value = serde_json::from_str(proof).unwrap();
        let mut s = v["signature"].as_str().unwrap().to_owned().into_bytes();
        s[index * 2] = if s[index * 2] == b'0' { b'1' } else { b'0' };
        v["signature"] = Value::String(String::from_utf8(s).unwrap());
        v.to_string()
    }

    /// Every public JSON input and output of one complete Host flow.
    struct Flow {
        init: String,
        commitment: String,
        pin: [u8; 32],
        context: String,
        prepared: String,
        enrollment_proof: String,
        refresh_context: String,
        refresh_proof: String,
        identity_proof: String,
    }
    fn flow() -> Flow {
        let pending = PendingHostIdentity::generate(HOST, 1).unwrap();
        let commitment = pending.signed_commitment().unwrap();
        let pin = commitment.descriptor.commitment().unwrap();
        let identity = pending.finalize(ACCOUNT, &pin).unwrap();
        let init = json!({
            "clientId": "lomi-host",
            "keyCommitment": hex(&pin),
            "proof": {
                "canonicalCbor": hex(&commitment.descriptor.canonical().unwrap()),
                "signature": hex(&commitment.signature),
            },
        })
        .to_string();
        let commitment_json = serde_json::to_string(&commitment).unwrap();
        let context = json!({
            "enrollmentId": vec![5u8; 16], "bootstrapSessionId": vec![6u8; 16], "operationId": vec![7u8; 16],
            "nonce": vec![8u8; 32], "audience": "https://auth.lomi.dev/enroll",
            "expiresAt": (NOW + 300).to_string(),
        })
        .to_string();
        let prepared = call(
            OP_PREPARE_ENROLLMENT_CHALLENGE,
            &[
                commitment_json.as_bytes(),
                &pin,
                &ACCOUNT,
                context.as_bytes(),
            ],
        )
        .unwrap();
        let prepared = String::from_utf8(prepared).unwrap();
        let p: Value = serde_json::from_str(&prepared).unwrap();
        let challenge: crate::EnrollmentChallenge =
            serde_json::from_value(p["challenge"].clone()).unwrap();
        let signed = identity.sign_enrollment_proof(&challenge).unwrap();
        let wire = |c: &[u8], s: &[u8]| {
            serde_json::to_string(&crate::public_identity_wire::wire(c, s).unwrap()).unwrap()
        };
        let enrollment_proof = wire(&challenge.canonical().unwrap(), &signed.signature);
        let refresh = identity
            .sign_host_refresh_proof([9; 16], [10; 16], REFRESH, AUDIENCE)
            .unwrap();
        let refresh_context = json!({
            "hostAuthorizationId": vec![9u8; 16], "rotationId": vec![10u8; 16],
            "refreshHash": crate::host_refresh_credential_hash(REFRESH).unwrap(),
            "audience": AUDIENCE,
        })
        .to_string();
        Flow {
            init,
            commitment: commitment_json,
            pin,
            context,
            prepared,
            enrollment_proof,
            refresh_context,
            refresh_proof: serde_json::to_string(&refresh).unwrap(),
            identity_proof: serde_json::to_string(&identity.public_bundle().to_wire().unwrap())
                .unwrap(),
        }
    }
    impl Flow {
        fn challenge_json(&self) -> String {
            let p: Value = serde_json::from_str(&self.prepared).unwrap();
            p["challenge"].to_string()
        }
        fn enroll(
            &self,
            proof: &str,
            challenge: &str,
            pin: &[u8],
            now: u64,
        ) -> crate::Result<Vec<u8>> {
            call(
                OP_VERIFY_ENROLLMENT_PROOF,
                &[
                    proof.as_bytes(),
                    challenge.as_bytes(),
                    self.commitment.as_bytes(),
                    pin,
                    &ACCOUNT,
                    &now.to_le_bytes(),
                ],
            )
        }
        fn refresh(&self, proof: &str, context: &str, account: &[u8]) -> crate::Result<Vec<u8>> {
            call(
                OP_VERIFY_REFRESH_PROOF,
                &[
                    proof.as_bytes(),
                    self.commitment.as_bytes(),
                    &self.pin,
                    account,
                    context.as_bytes(),
                ],
            )
        }
    }

    #[test]
    fn host_flow_verifies_through_the_json_glue() {
        let f = flow();
        let committed = host_op(OP_HOST_KEY_INITIATION, &pack(&[f.init.as_bytes()])).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&committed).unwrap(),
            serde_json::from_str::<Value>(&f.commitment).unwrap()
        );
        let p: Value = serde_json::from_str(&f.prepared).unwrap();
        assert_eq!(p["challenge"]["hostId"], json!(HOST));
        assert!(p["canonicalCbor"].as_str().unwrap().len() > 64);
        f.enroll(&f.enrollment_proof, &f.challenge_json(), &f.pin, NOW)
            .unwrap();
        f.refresh(&f.refresh_proof, &f.refresh_context, &ACCOUNT)
            .unwrap();
        let id = call(
            OP_VERIFY_REGISTERED_HOST_IDENTITY,
            &[
                f.identity_proof.as_bytes(),
                f.commitment.as_bytes(),
                &f.pin,
                &ACCOUNT,
            ],
        )
        .unwrap();
        let id: Value = serde_json::from_slice(&id).unwrap();
        assert_eq!(id["fingerprint"].as_array().unwrap().len(), 32);
        assert_eq!(id["identity"]["bundle"]["account_id"], json!(ACCOUNT));
    }

    #[test]
    fn flipping_either_signature_half_is_rejected() {
        let f = flow();
        for index in [5, 100, crate::sig::SIGNATURE_LEN - 1] {
            let bad = flip_sig(&f.enrollment_proof, index);
            assert!(
                f.enroll(&bad, &f.challenge_json(), &f.pin, NOW).is_err(),
                "enroll {index}"
            );
            let bad = flip_sig(&f.refresh_proof, index);
            assert!(
                f.refresh(&bad, &f.refresh_context, &ACCOUNT).is_err(),
                "refresh {index}"
            );
            let bad = flip_sig(&f.identity_proof, index);
            assert!(call(
                OP_VERIFY_REGISTERED_HOST_IDENTITY,
                &[bad.as_bytes(), f.commitment.as_bytes(), &f.pin, &ACCOUNT]
            )
            .is_err());
        }
    }

    #[test]
    fn wrong_trusted_state_is_rejected() {
        let f = flow();
        let challenge = f.challenge_json();
        assert!(
            f.enroll(&f.enrollment_proof, &challenge, &f.pin, NOW + 300)
                .is_err(),
            "expired"
        );
        assert!(
            f.enroll(&f.enrollment_proof, &challenge, &[0; 32], NOW)
                .is_err(),
            "pin"
        );
        assert!(
            f.enroll(&f.enrollment_proof, &challenge, &f.pin[..31], NOW)
                .is_err(),
            "pin length"
        );
        let other_nonce = challenge.replace("[8,8", "[9,8");
        assert!(
            f.enroll(&f.enrollment_proof, &other_nonce, &f.pin, NOW)
                .is_err(),
            "challenge"
        );
        // An enrollment proof is not a refresh proof, and a refresh context mismatch fails.
        assert!(f
            .refresh(&f.enrollment_proof, &f.refresh_context, &ACCOUNT)
            .is_err());
        assert!(
            f.refresh(&f.refresh_proof, &f.refresh_context, &[5; 16])
                .is_err(),
            "account"
        );
        let other = f.refresh_context.replace("[10,10", "[11,10");
        assert!(
            f.refresh(&f.refresh_proof, &other, &ACCOUNT).is_err(),
            "rotation"
        );
        // Initiation: a wrong commitment is rejected.
        let init = f.init.replace(&hex(&f.pin), &hex(&[1; 32]));
        assert_ne!(init, f.init);
        assert!(host_op(OP_HOST_KEY_INITIATION, &pack(&[init.as_bytes()])).is_err());
    }

    #[test]
    fn malformed_calls_error_without_panicking() {
        let f = flow();
        assert!(host_op(99, &[]).is_err());
        assert!(host_op(OP_HOST_KEY_INITIATION, &[]).is_err());
        assert!(host_op(OP_HOST_KEY_INITIATION, &[1, 0, 0]).is_err());
        assert!(host_op(OP_HOST_KEY_INITIATION, &[255, 255, 255, 255]).is_err());
        assert!(
            host_op(OP_HOST_KEY_INITIATION, &[5, 0, 0, 0, b'{']).is_err(),
            "short item"
        );
        assert!(call(OP_HOST_KEY_INITIATION, &[b"{}"]).is_err());
        assert!(
            call(OP_HOST_KEY_INITIATION, &[&[0xff, 0xfe]]).is_err(),
            "not utf-8"
        );
        assert!(
            call(OP_HOST_KEY_INITIATION, &[f.init.as_bytes(), b""]).is_err(),
            "extra arg"
        );
        let mut trailing = pack(&[f.init.as_bytes()]);
        trailing.push(0);
        assert!(host_op(OP_HOST_KEY_INITIATION, &trailing).is_err());
        let huge = vec![b' '; crate::MAX_JSON + 1];
        assert!(call(OP_HOST_KEY_INITIATION, &[&huge]).is_err());
        assert!(call(
            OP_VERIFY_ENROLLMENT_PROOF,
            &[b"{}", b"{}", b"{}", b"", b"", b"abc"]
        )
        .is_err());
    }

    /// Regenerates (LOMI_WRITE_FIXTURES=1) or checks packages/remote-crypto-wasm/test/fixtures.json.
    /// The composite vector is deterministic; bundle/host parts use random keys, so they are
    /// re-verified natively instead of byte-compared.
    #[test]
    fn fixtures() {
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
        let f = flow();
        let prepared: Value = serde_json::from_str(&f.prepared).unwrap();
        let fixture = json!({
            "publicKey": hex(&pk), "message": hex(&msg), "signature": hex(&s),
            "bundleCanonical": hex(&canonical), "bundleSignature": hex(&sb.signature),
            "bundleInfo": hex(&info),
            "host": {
                "initJson": f.init, "commitmentJson": f.commitment, "pinHex": hex(&f.pin),
                "accountHex": hex(&ACCOUNT), "contextJson": f.context,
                "challengeJson": f.challenge_json(), "canonicalCbor": prepared["canonicalCbor"],
                "enrollmentProofJson": f.enrollment_proof, "now": NOW.to_string(),
                "refreshContextJson": f.refresh_context, "refreshProofJson": f.refresh_proof,
                "identityProofJson": f.identity_proof,
            },
        });
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packages/remote-crypto-wasm/test/fixtures.json"
        );
        if std::env::var("LOMI_WRITE_FIXTURES").is_ok() {
            std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
        } else {
            let have: Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(
                have["signature"], fixture["signature"],
                "rerun with LOMI_WRITE_FIXTURES=1"
            );
            let h = &have["host"];
            let text = |k: &str| h[k].as_str().unwrap().to_owned();
            let pin = hex_decode(&text("pinHex"));
            let g = Flow {
                init: text("initJson"),
                commitment: text("commitmentJson"),
                pin: pin.clone().try_into().unwrap(),
                context: text("contextJson"),
                prepared: String::new(),
                enrollment_proof: text("enrollmentProofJson"),
                refresh_context: text("refreshContextJson"),
                refresh_proof: text("refreshProofJson"),
                identity_proof: text("identityProofJson"),
            };
            host_op(OP_HOST_KEY_INITIATION, &pack(&[g.init.as_bytes()])).unwrap();
            g.enroll(&g.enrollment_proof, &text("challengeJson"), &pin, NOW)
                .unwrap();
            g.refresh(&g.refresh_proof, &g.refresh_context, &ACCOUNT)
                .unwrap();
        }
    }
    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
}
