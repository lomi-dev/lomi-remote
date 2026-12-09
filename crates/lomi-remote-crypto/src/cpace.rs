//! CPace (`draft-irtf-cfrg-cpace-21`), ciphersuite `CPACE-RISTR255-SHA512`, initiator-responder
//! mode: the password-authenticated key exchange behind device pairing
//! (`docs/specs/pairing.md` §5.4). Only the group and key-schedule primitives live here; the
//! pairing protocol is in `pairing.rs`. Checked against draft appendix B.3 in the tests below.
//!
//! shortcut: curve25519-dalek 4.1 `Scalar`/`RistrettoPoint` temporaries on the stack are not
//! wiped (only values held in `Zeroizing` are); upgrade with the dalek release that wipes them.
use crate::Result;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

const DSI: &[u8] = b"CPaceRistretto255";
const DSI_ISK: &[u8] = b"CPaceRistretto255_ISK";
/// `H.s_in_bytes` of SHA-512.
const S_IN_BYTES: usize = 128;

/// The one error of this module: bad point, identity result, wrong length. Callers must not tell
/// the cases apart (all mean "the code did not match").
pub const CODE_MISMATCH: &str = "pairing code did not match";

fn prepend_len(out: &mut Vec<u8>, data: &[u8]) {
    let mut n = data.len();
    loop {
        let low = (n & 0x7f) as u8;
        n >>= 7;
        out.push(if n == 0 { low } else { low | 0x80 });
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
}

fn lv_cat(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    // Sized up front: a reallocation would free an unwiped copy of the password or K.
    let mut out = Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len() + 10).sum()));
    for part in parts {
        prepend_len(&mut out, part);
    }
    out
}

/// `generator_string(DSI, PRS, CI, sid, s_in_bytes)`; holds the password, so it is wiped.
pub fn generator_string(prs: &[u8], ci: &[u8], sid: &[u8]) -> Zeroizing<Vec<u8>> {
    let lv_len = |d: &[u8]| lv_cat(&[d]).len();
    let zpad = S_IN_BYTES.saturating_sub(lv_len(prs) + lv_len(DSI) + 1);
    lv_cat(&[DSI, prs, &vec![0; zpad], ci, sid])
}

/// The password-dependent generator `g`.
pub fn generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    let hash = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(
        &generator_string(prs, ci, sid)[..],
    )));
    RistrettoPoint::from_uniform_bytes(&hash)
}

/// A scalar from 64 random bytes, reduced mod the group order.
pub fn scalar_from_wide(bytes: &[u8; 64]) -> Zeroizing<Scalar> {
    Zeroizing::new(Scalar::from_bytes_mod_order_wide(bytes))
}

/// `Ya` / `Yb`: the encoded `y·g`.
pub fn message(y: &Scalar, g: &RistrettoPoint) -> [u8; 32] {
    (y * g).compress().to_bytes()
}

/// `scalar_mult_vfy`: decoding failure, wrong length or an identity result is an error.
pub fn scalar_mult_vfy(y: &Scalar, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let point = CompressedRistretto::from_slice(peer)
        .ok()
        .and_then(|c| c.decompress())
        .ok_or(CODE_MISMATCH)?;
    let k = y * point;
    if k.is_identity() {
        return Err(CODE_MISMATCH.into());
    }
    Ok(Zeroizing::new(k.compress().to_bytes()))
}

/// `ISK` for the initiator-responder order, with the associated data of both sides.
pub fn isk(
    sid: &[u8],
    k: &[u8; 32],
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> Zeroizing<[u8; 64]> {
    // lv_cat(DSI_ISK, sid, K) ‖ lv_cat(Ya, ADa) ‖ lv_cat(Yb, ADb) is one lv_cat of all seven.
    let input = lv_cat(&[DSI_ISK, sid, k, ya, ada, yb, adb]);
    Zeroizing::new(Sha512::digest(&input[..]).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn scalar32(s: &str) -> Scalar {
        Scalar::from_bytes_mod_order(unhex(s).try_into().unwrap())
    }

    // draft-irtf-cfrg-cpace-21 appendix B.3 (ristretto255, SHA-512)
    const PRS: &[u8] = b"Password";
    const CI: &str = "0b415f696e69746961746f720b425f726573706f6e646572";
    const SID: &str = "7e4b4791d6a8ef019b936c79fb7f2c57";
    const YA: &str = "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08";
    const YB: &str = "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d";

    #[test]
    fn draft_b3_generator() {
        let gs = generator_string(PRS, &unhex(CI), &unhex(SID));
        assert_eq!(gs.len(), 170);
        assert_eq!(
            gs[..],
            unhex(
                "11435061636552697374726574746f3235350850617373776f726464\
                 00000000000000000000000000000000000000000000000000000000\
                 00000000000000000000000000000000000000000000000000000000\
                 00000000000000000000000000000000000000000000000000000000\
                 00000000000000000000000000000000180b415f696e69746961746f\
                 720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f\
                 2c57"
            )[..]
        );
        assert_eq!(
            Sha512::digest(&gs[..])[..],
            unhex(
                "da6d3ddc8802fca9058755ffd3ebde08a9c2c74945901a258482a288\
                 b6663af06bf645c93cd1c51512307199c80e84908916d983b34af772\
                 05f90851a657ee27"
            )[..]
        );
        let g = generator(PRS, &unhex(CI), &unhex(SID));
        assert_eq!(
            g.compress().to_bytes()[..],
            unhex("222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56")[..]
        );
    }

    #[test]
    fn draft_b3_messages_k_and_isk() {
        let g = generator(PRS, &unhex(CI), &unhex(SID));
        let (ya, yb) = (scalar32(YA), scalar32(YB));
        let ya_msg = message(&ya, &g);
        let yb_msg = message(&yb, &g);
        assert_eq!(
            ya_msg[..],
            unhex("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157")[..]
        );
        assert_eq!(
            yb_msg[..],
            unhex("3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258")[..]
        );
        let k = scalar_mult_vfy(&ya, &yb_msg).unwrap();
        assert_eq!(k[..], scalar_mult_vfy(&yb, &ya_msg).unwrap()[..]);
        assert_eq!(
            k[..],
            unhex("80b69a8a76457ab6a4d7f887a4bf6b55a2f80ac19c333f917a05fc9887c8b40f")[..]
        );
        let isk = isk(&unhex(SID), &k, &ya_msg, b"ADa", &yb_msg, b"ADb");
        assert_eq!(
            isk[..],
            unhex(
                "b69effbf61b51d56401c0f65601abe428de8206feaaf0e32198896dc\
                 ae7b35cd2b38950a39dfd5d4a79164614c2984f7daa460b588c1e80c\
                 3fa2068af7900447"
            )[..]
        );
    }

    #[test]
    fn draft_b3_scalar_mult_vectors() {
        let s = scalar32("7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05");
        let x = unhex("2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
        assert_eq!(
            scalar_mult_vfy(&s, &x).unwrap()[..],
            unhex("7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e")[..]
        );
        // Y_i1 does not decode, Y_i2 is the identity, plus wrong lengths.
        let bad = unhex("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
        for y in [&bad[..], &[0u8; 32], &x[..31], &[]] {
            assert_eq!(scalar_mult_vfy(&s, y).unwrap_err(), CODE_MISMATCH);
        }
    }

    #[test]
    fn long_inputs_use_multibyte_lengths() {
        let mut out = Vec::new();
        prepend_len(&mut out, &[7; 300]);
        assert_eq!(out[..2], [0xac, 0x02]);
        // No zero padding once PRS and DSI already fill a block.
        let gs = generator_string(&[1; 200], b"ci", b"sid");
        assert_eq!(gs.len(), 18 + 202 + 1 + 3 + 4);
    }
}
