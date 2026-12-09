//! Pairing cryptography (`docs/specs/pairing.md` §5), the one implementation used by the Host,
//! the desktop, the browser (core WASM) and mobile (vendored). Pinned by
//! `contracts/pairing-vectors.json`.
//!
//! The viewer shows the 8-symbol code, the sharer types it. Both run CPace
//! ([`crate::cpace`], `CPACE-RISTR255-SHA512`) over the code, then confirm the session key
//! `ISK` over a transcript of `sid`, both CPace messages, the four key fingerprints and the pair
//! id:
//!
//! ```text
//! PRS = ASCII(code)      CI = "lomi-pair-v1" ‖ accountId      sid = 16 random bytes per exchange
//! T            = sid ‖ Ya ‖ Yb ‖ hostFp ‖ sharerDeviceFp ‖ deviceFp ‖ viewerHostFp ‖ pairId
//! hostConfirm   = HMAC-SHA256(ISK, "lomi-pair-confirm-host"   ‖ SHA-256(T))
//! deviceConfirm = HMAC-SHA256(ISK, "lomi-pair-confirm-device" ‖ SHA-256(T))
//! ```
//!
//! Every failure of a received value (bad point, identity, wrong length, wrong confirmation) is the
//! one error [`CODE_MISMATCH`]. Scalars, `K`, `ISK` and the code are wiped; confirmations compare
//! in constant time. HMAC is written out over `sha2` (RFC 2104, checked against RFC 4231 below)
//! so the padded key blocks are wiped. shortcut: sha2 0.10 cannot wipe its internal hasher state
//! (equivalent to the padded key); upgrade to a sha2 with `zeroize` when the workspace moves to it.
use crate::cpace;
pub use crate::cpace::CODE_MISMATCH;
use crate::{random, Result};
use curve25519_dalek::scalar::Scalar;
pub use lomi_remote_protocol::{PairCode, PAIR_CODE_ALPHABET, PAIR_CODE_LEN};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// A SHA-256 key fingerprint (`identity.rs` `fingerprint()`); [`NONE`] when the key is absent.
pub type Fingerprint = [u8; 32];
/// The fingerprint of an absent key (CLI sharer device, viewer without a Host).
pub const NONE: Fingerprint = [0; 32];
/// Length of the per-exchange session id `sid`.
pub const SID_LEN: usize = 16;

const CHANNEL: &[u8] = b"lomi-pair-v1";
const CONFIRM_HOST: &[u8] = b"lomi-pair-confirm-host";
const CONFIRM_DEVICE: &[u8] = b"lomi-pair-confirm-device";

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut pad = Zeroizing::new([0u8; 64]);
    pad.iter_mut()
        .zip(block.iter())
        .for_each(|(p, b)| *p = b ^ 0x36);
    let mut inner = Sha256::new_with_prefix(&pad[..]);
    for part in parts {
        inner.update(part);
    }
    let inner = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));
    pad.iter_mut()
        .zip(block.iter())
        .for_each(|(p, b)| *p = b ^ 0x5c);
    Sha256::new_with_prefix(&pad[..])
        .chain_update(&inner[..])
        .finalize()
        .into()
}

/// 40 bits, most significant first, 5 bits per symbol.
fn crockford8(bytes: &[u8; 5]) -> Zeroizing<String> {
    let n = Zeroizing::new(bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)));
    let mut out = Zeroizing::new(String::with_capacity(PAIR_CODE_LEN));
    for shift in (0..PAIR_CODE_LEN).rev() {
        out.push(char::from(
            PAIR_CODE_ALPHABET[((*n >> (shift * 5)) & 31) as usize],
        ));
    }
    out
}

fn code_of(canonical: Zeroizing<String>) -> PairCode {
    // Every caller builds it from the alphabet, PAIR_CODE_LEN symbols long.
    PairCode::try_from(String::clone(&canonical)).expect("canonical pairing code")
}

/// The code for 5 given bytes (vectors: `codeBytes` → `code`).
pub fn code_from_bytes(bytes: &[u8; 5]) -> PairCode {
    code_of(crockford8(bytes))
}

/// A fresh code from the OS CSPRNG (40 bits).
pub fn generate_code() -> Result<PairCode> {
    let bytes = Zeroizing::new(random::<5>()?);
    Ok(code_from_bytes(&bytes))
}

/// User input → canonical code: drops `-` and ASCII spaces, uppercases, maps `O`→`0`,
/// `I`/`L`→`1`. `None` unless exactly 8 alphabet symbols.
pub fn parse_code(input: &str) -> Option<PairCode> {
    let mut code = Zeroizing::new(String::with_capacity(PAIR_CODE_LEN));
    for c in input.chars().filter(|c| *c != '-' && *c != ' ') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if code.len() == PAIR_CODE_LEN || !c.is_ascii() || !PAIR_CODE_ALPHABET.contains(&(c as u8))
        {
            return None;
        }
        code.push(c);
    }
    (code.len() == PAIR_CODE_LEN).then(|| code_of(code))
}

/// `CI`: the channel identifier, `"lomi-pair-v1" ‖ accountId` (16 raw UUID bytes).
fn channel_id(account_id: &[u8; 16]) -> Vec<u8> {
    [CHANNEL, account_id].concat()
}

/// The signed-over transcript `T` (§5.5): 224 bytes in this field order.
pub struct Transcript {
    pub sid: [u8; SID_LEN],
    pub ya: [u8; 32],
    pub yb: [u8; 32],
    pub host_fp: Fingerprint,
    pub sharer_device_fp: Fingerprint,
    pub device_fp: Fingerprint,
    pub viewer_host_fp: Fingerprint,
    pub pair_id: [u8; 16],
}

impl Transcript {
    pub fn to_bytes(&self) -> [u8; 224] {
        let mut out = [0u8; 224];
        let mut at = 0;
        for part in [
            &self.sid[..],
            &self.ya,
            &self.yb,
            &self.host_fp,
            &self.sharer_device_fp,
            &self.device_fp,
            &self.viewer_host_fp,
            &self.pair_id,
        ] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    fn confirm(&self, isk: &[u8; 64], label: &[u8]) -> [u8; 32] {
        hmac(isk, &[label, &Sha256::digest(self.to_bytes())])
    }
}

fn mismatch<T>() -> Result<T> {
    Err(CODE_MISMATCH.into())
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().or_else(|_| mismatch())
}

/// Viewer side of one exchange: the code-derived scalar and the messages sent. Create a new one
/// with [`ViewerExchange::start`] for every exchange of the same code; wiped on drop.
pub struct ViewerExchange {
    sid: [u8; SID_LEN],
    ya: [u8; 32],
    scalar: Zeroizing<Scalar>,
}

impl std::fmt::Debug for ViewerExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ViewerExchange([REDACTED])")
    }
}

impl ViewerExchange {
    /// Fresh `sid` and scalar from the OS CSPRNG. `account_id` is the 16 raw UUID bytes.
    pub fn start(code: &PairCode, account_id: &[u8; 16]) -> Result<Self> {
        let wide = Zeroizing::new(random::<64>()?);
        Ok(Self::new(code, account_id, random::<SID_LEN>()?, &wide))
    }

    fn new(
        code: &PairCode,
        account_id: &[u8; 16],
        sid: [u8; SID_LEN],
        scalar64: &[u8; 64],
    ) -> Self {
        let scalar = cpace::scalar_from_wide(scalar64);
        let g = cpace::generator(code.as_str().as_bytes(), &channel_id(account_id), &sid);
        Self {
            sid,
            ya: cpace::message(&scalar, &g),
            scalar,
        }
    }

    /// [`start`](Self::start) with given `sid` and scalar bytes, for vectors only.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn start_with(
        code: &PairCode,
        account_id: &[u8; 16],
        sid: [u8; SID_LEN],
        scalar64: &[u8; 64],
    ) -> Result<Self> {
        Ok(Self::new(code, account_id, sid, scalar64))
    }

    pub fn sid(&self) -> &[u8; SID_LEN] {
        &self.sid
    }

    pub fn ya(&self) -> &[u8; 32] {
        &self.ya
    }

    /// On `pair.created`: checks `Yb`, derives `ISK`, verifies `host_confirm` in constant time and
    /// returns the `deviceConfirm` to send. Any failure is [`CODE_MISMATCH`]. Fingerprints:
    /// `host_fp` and `sharer_device_fp` as delivered, `device_fp` and `viewer_host_fp` are own.
    /// Consumes the exchange: one `pair.created` per exchange is one guess, never more.
    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        self,
        yb: &[u8],
        host_confirm: &[u8],
        host_fp: &Fingerprint,
        sharer_device_fp: &Fingerprint,
        device_fp: &Fingerprint,
        viewer_host_fp: &Fingerprint,
        pair_id: &[u8; 16],
    ) -> Result<[u8; 32]> {
        let yb: [u8; 32] = array(yb)?;
        let k = cpace::scalar_mult_vfy(&self.scalar, &yb)?;
        let isk = cpace::isk(&self.sid, &k, &self.ya, b"", &yb, b"");
        let t = Transcript {
            sid: self.sid,
            ya: self.ya,
            yb,
            host_fp: *host_fp,
            sharer_device_fp: *sharer_device_fp,
            device_fp: *device_fp,
            viewer_host_fp: *viewer_host_fp,
            pair_id: *pair_id,
        };
        if !bool::from(t.confirm(&isk, CONFIRM_HOST).ct_eq(host_confirm)) {
            return mismatch();
        }
        Ok(t.confirm(&isk, CONFIRM_DEVICE))
    }
}

/// The sharer Host's answer to the viewer's exchange.
pub struct HostResponse {
    pub yb: [u8; 32],
    pub host_confirm: [u8; 32],
    /// Kept (with the pending pair) until `pair.confirmed`; see [`verify_device_confirm`].
    pub expected_device_confirm: [u8; 32],
}

impl Drop for HostResponse {
    fn drop(&mut self) {
        self.yb.zeroize();
        self.host_confirm.zeroize();
        self.expected_device_confirm.zeroize();
    }
}

impl std::fmt::Debug for HostResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostResponse([REDACTED])")
    }
}

/// Sharer's Host: from the typed code and the open exchange (`sid`, `ya`, `pair_id`, the viewer's
/// fingerprints) computes `Yb`, `hostConfirm` and the expected `deviceConfirm`. `host_fp` and
/// `sharer_device_fp` are its own, `device_fp` and `viewer_host_fp` as the server delivered them.
#[allow(clippy::too_many_arguments)]
pub fn respond(
    code: &PairCode,
    account_id: &[u8; 16],
    sid: &[u8],
    ya: &[u8],
    host_fp: &Fingerprint,
    sharer_device_fp: &Fingerprint,
    device_fp: &Fingerprint,
    viewer_host_fp: &Fingerprint,
    pair_id: &[u8; 16],
) -> Result<HostResponse> {
    let wide = Zeroizing::new(random::<64>()?);
    respond_inner(
        code,
        account_id,
        sid,
        ya,
        host_fp,
        sharer_device_fp,
        device_fp,
        viewer_host_fp,
        pair_id,
        &wide,
    )
}

/// [`respond`] with given scalar bytes, for vectors only.
#[cfg(any(test, feature = "test-vectors"))]
#[allow(clippy::too_many_arguments)]
pub fn respond_with(
    code: &PairCode,
    account_id: &[u8; 16],
    sid: &[u8],
    ya: &[u8],
    host_fp: &Fingerprint,
    sharer_device_fp: &Fingerprint,
    device_fp: &Fingerprint,
    viewer_host_fp: &Fingerprint,
    pair_id: &[u8; 16],
    scalar64: &[u8; 64],
) -> Result<HostResponse> {
    respond_inner(
        code,
        account_id,
        sid,
        ya,
        host_fp,
        sharer_device_fp,
        device_fp,
        viewer_host_fp,
        pair_id,
        scalar64,
    )
}

#[allow(clippy::too_many_arguments)]
fn respond_inner(
    code: &PairCode,
    account_id: &[u8; 16],
    sid: &[u8],
    ya: &[u8],
    host_fp: &Fingerprint,
    sharer_device_fp: &Fingerprint,
    device_fp: &Fingerprint,
    viewer_host_fp: &Fingerprint,
    pair_id: &[u8; 16],
    scalar64: &[u8; 64],
) -> Result<HostResponse> {
    let sid: [u8; SID_LEN] = array(sid)?;
    let ya: [u8; 32] = array(ya)?;
    let scalar = cpace::scalar_from_wide(scalar64);
    let g = cpace::generator(code.as_str().as_bytes(), &channel_id(account_id), &sid);
    let yb = cpace::message(&scalar, &g);
    let k = cpace::scalar_mult_vfy(&scalar, &ya)?;
    let isk = cpace::isk(&sid, &k, &ya, b"", &yb, b"");
    let t = Transcript {
        sid,
        ya,
        yb,
        host_fp: *host_fp,
        sharer_device_fp: *sharer_device_fp,
        device_fp: *device_fp,
        viewer_host_fp: *viewer_host_fp,
        pair_id: *pair_id,
    };
    Ok(HostResponse {
        yb,
        host_confirm: t.confirm(&isk, CONFIRM_HOST),
        expected_device_confirm: t.confirm(&isk, CONFIRM_DEVICE),
    })
}

/// Sharer's Host, on `pair.confirmed`: constant-time comparison.
pub fn verify_device_confirm(expected: &[u8; 32], got: &[u8]) -> bool {
    expected.ct_eq(got).into()
}

/// 64 lowercase or uppercase hex characters → 32 bytes (fingerprints, proofs on the wire).
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // Test cases 2 and 6.
        assert_eq!(
            hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac(
                &[0xaa; 131],
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn parse_refuses_foreign_input() {
        for bad in [
            "https://example.test/K7Q4M2XD",
            "scheme://K7Q4M2XD",
            "K7Q4M2XDK7Q4M2XD",
            "ŁK7Q4M2X",
            "K7Q4\u{0}M2XD",
        ] {
            assert!(parse_code(bad).is_none(), "{bad}");
        }
        assert_eq!(parse_code(" k7q4-m2xd ").unwrap().as_str(), "K7Q4M2XD");
    }

    #[test]
    fn generated_codes_are_canonical_and_distinct() {
        let a = generate_code().unwrap();
        let b = generate_code().unwrap();
        assert_eq!(parse_code(&a.display()).unwrap(), a);
        assert_ne!(a, b);
    }

    const ACCOUNT: [u8; 16] = [7; 16];
    const PAIR_ID: [u8; 16] = [9; 16];
    fn fp(n: u8) -> Fingerprint {
        [n; 32]
    }

    struct Run {
        code: PairCode,
        sid: [u8; SID_LEN],
        wide: [u8; 64],
        host: HostResponse,
    }

    impl Run {
        /// The same viewer exchange again (`finish` consumes it).
        fn viewer(&self) -> ViewerExchange {
            ViewerExchange::start_with(&self.code, &ACCOUNT, self.sid, &self.wide).unwrap()
        }
    }

    /// One exchange of the viewer with `view_code` and a Host typed `host_code`; the Host uses
    /// the fingerprints 1..4 (host, sharer device, device, viewer host) and `PAIR_ID`.
    fn run(view_code: &str, host_code: &str) -> Run {
        let code = parse_code(view_code).unwrap();
        let (sid, wide) = (random::<SID_LEN>().unwrap(), random::<64>().unwrap());
        let viewer = ViewerExchange::start_with(&code, &ACCOUNT, sid, &wide).unwrap();
        let host = respond(
            &parse_code(host_code).unwrap(),
            &ACCOUNT,
            viewer.sid(),
            viewer.ya(),
            &fp(1),
            &fp(2),
            &fp(3),
            &fp(4),
            &PAIR_ID,
        )
        .unwrap();
        Run {
            code,
            sid,
            wide,
            host,
        }
    }

    fn finish(r: &Run, vfp: [Fingerprint; 4], pair_id: &[u8; 16]) -> Result<[u8; 32]> {
        r.viewer().finish(
            &r.host.yb,
            &r.host.host_confirm,
            &vfp[0],
            &vfp[1],
            &vfp[2],
            &vfp[3],
            pair_id,
        )
    }

    const OK_FP: [Fingerprint; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

    #[test]
    fn round_trip_confirms_both_ways() {
        let r = run("K7Q4M2XD", "K7Q4M2XD");
        let device_confirm = finish(&r, OK_FP, &PAIR_ID).unwrap();
        assert!(verify_device_confirm(
            &r.host.expected_device_confirm,
            &device_confirm
        ));
        assert!(!verify_device_confirm(
            &r.host.expected_device_confirm,
            &[0; 32]
        ));
        assert!(!verify_device_confirm(
            &r.host.expected_device_confirm,
            &device_confirm[..31]
        ));
        assert_ne!(r.host.host_confirm, device_confirm);
    }

    #[test]
    fn restart_for_the_same_code_gives_a_fresh_exchange() {
        let code = parse_code("K7Q4M2XD").unwrap();
        let a = ViewerExchange::start(&code, &ACCOUNT).unwrap();
        let b = ViewerExchange::start(&code, &ACCOUNT).unwrap();
        assert_ne!(a.sid(), b.sid());
        assert_ne!(a.ya(), b.ya());
    }

    #[test]
    fn viewer_rejects_any_difference() {
        assert!(finish(&run("K7Q4M2XD", "K7Q4M2XE"), OK_FP, &PAIR_ID).is_err());
        let r = run("K7Q4M2XD", "K7Q4M2XD");
        for i in 0..4 {
            let mut bad = OK_FP;
            bad[i][0] ^= 1;
            assert_eq!(
                finish(&r, bad, &PAIR_ID).unwrap_err(),
                CODE_MISMATCH,
                "fp {i}"
            );
        }
        assert!(finish(&r, OK_FP, &[8; 16]).is_err());
        // A Host that used another sid, account or ya answers for a different exchange.
        let code = parse_code("K7Q4M2XD").unwrap();
        let other = ViewerExchange::start(&code, &ACCOUNT).unwrap();
        for (sid, ya, account) in [
            (&other.sid()[..], &r.viewer().ya()[..], ACCOUNT),
            (&r.viewer().sid()[..], &other.ya()[..], ACCOUNT),
            (&r.viewer().sid()[..], &r.viewer().ya()[..], [8; 16]),
        ] {
            let h = respond(
                &code,
                &account,
                sid,
                ya,
                &fp(1),
                &fp(2),
                &fp(3),
                &fp(4),
                &PAIR_ID,
            );
            if let Ok(h) = h {
                let out = r.viewer().finish(
                    &h.yb,
                    &h.host_confirm,
                    &fp(1),
                    &fp(2),
                    &fp(3),
                    &fp(4),
                    &PAIR_ID,
                );
                assert!(out.is_err());
            }
        }
    }

    #[test]
    fn viewer_rejects_swapped_or_malformed_points() {
        let r = run("K7Q4M2XD", "K7Q4M2XD");
        let f = |yb: &[u8], hc: &[u8]| {
            r.viewer()
                .finish(yb, hc, &fp(1), &fp(2), &fp(3), &fp(4), &PAIR_ID)
        };
        let hc = &r.host.host_confirm;
        // Ya in place of Yb, identity, undecodable, wrong lengths.
        for yb in [
            &r.viewer().ya()[..],
            &[0u8; 32],
            &[0xff; 32],
            &r.host.yb[..31],
            &[],
        ] {
            assert_eq!(f(yb, hc).unwrap_err(), CODE_MISMATCH);
        }
        assert!(f(&r.host.yb, &hc[..31]).is_err());
        assert!(f(&r.host.yb, &[0; 32]).is_err());
        assert!(f(&r.host.yb, hc).is_ok());
    }

    #[test]
    fn host_rejects_bad_viewer_messages_and_wrong_device_confirm() {
        let code = parse_code("K7Q4M2XD").unwrap();
        let v = ViewerExchange::start(&code, &ACCOUNT).unwrap();
        let go = |sid: &[u8], ya: &[u8]| {
            respond(
                &code,
                &ACCOUNT,
                sid,
                ya,
                &fp(1),
                &fp(2),
                &fp(3),
                &fp(4),
                &PAIR_ID,
            )
        };
        for (sid, ya) in [
            (&v.sid()[..], &[0u8; 32][..]),
            (&v.sid()[..], &[0xff; 32][..]),
            (&v.sid()[..], &v.ya()[..31]),
            (&v.sid()[..15], &v.ya()[..]),
        ] {
            assert_eq!(go(sid, ya).unwrap_err(), CODE_MISMATCH);
        }
        // A viewer that typed another code confirms for a different key.
        let wrong = ViewerExchange::start(&parse_code("K7Q4M2XE").unwrap(), &ACCOUNT).unwrap();
        let h = go(wrong.sid(), wrong.ya()).unwrap();
        let ok = go(v.sid(), v.ya()).unwrap();
        let confirm = v
            .finish(
                &ok.yb,
                &ok.host_confirm,
                &fp(1),
                &fp(2),
                &fp(3),
                &fp(4),
                &PAIR_ID,
            )
            .unwrap();
        assert!(!verify_device_confirm(&h.expected_device_confirm, &confirm));
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let r = run("K7Q4M2XD", "K7Q4M2XD");
        assert_eq!(format!("{:?}", r.viewer()), "ViewerExchange([REDACTED])");
        assert_eq!(format!("{:?}", r.host), "HostResponse([REDACTED])");
    }

    #[test]
    fn transcript_is_224_bytes_in_field_order() {
        let t = Transcript {
            sid: [1; 16],
            ya: [2; 32],
            yb: [3; 32],
            host_fp: [4; 32],
            sharer_device_fp: [5; 32],
            device_fp: [6; 32],
            viewer_host_fp: [7; 32],
            pair_id: [8; 16],
        };
        let b = t.to_bytes();
        assert_eq!(
            (b[0], b[16], b[48], b[80], b[112], b[144], b[176], b[208]),
            (1, 2, 3, 4, 5, 6, 7, 8)
        );
    }
}
