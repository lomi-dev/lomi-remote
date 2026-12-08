#![cfg(all(feature = "hfs", feature = "std"))]
//! XXhfs with a toy KEM (the real X-Wing lives in `lomi-remote-crypto`).

use snow::{
    Builder, Error,
    params::{KemChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
};

const NAME: &str = "Noise_XXhfs_25519+XWing_ChaChaPoly_SHA256";
const SS: [u8; 32] = [0x42; 32];

#[derive(Default)]
struct ToyKem {
    sk: [u8; 32],
    pk: Vec<u8>,
}

impl ToyKem {
    fn pk_of(sk: &[u8; 32]) -> Vec<u8> {
        (0..1216).map(|i| sk[i % 32] ^ 0x5a).collect()
    }
}

impl Kem for ToyKem {
    fn name(&self) -> &'static str {
        "XWing"
    }
    fn pub_len(&self) -> usize {
        1216
    }
    fn ciphertext_len(&self) -> usize {
        1120
    }
    fn shared_secret_len(&self) -> usize {
        32
    }
    fn generate(&mut self, rng: &mut dyn Random) {
        rng.try_fill_bytes(&mut self.sk).unwrap();
        self.pk = Self::pk_of(&self.sk);
    }
    fn pubkey(&self) -> &[u8] {
        &self.pk
    }
    fn encapsulate(&self, pubkey: &[u8], ss: &mut [u8], ct: &mut [u8]) -> Result<(usize, usize), Error> {
        ss.copy_from_slice(&SS);
        ct.fill(0xc3);
        for i in 0..32 {
            ct[i] = SS[i] ^ pubkey[i];
        }
        Ok((32, 1120))
    }
    fn decapsulate(&self, ct: &[u8], ss: &mut [u8]) -> Result<usize, Error> {
        let pk = Self::pk_of(&self.sk);
        for i in 0..32 {
            ss[i] = ct[i] ^ pk[i];
        }
        Ok(32)
    }
}

struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, c: &snow::params::DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(c)
    }
    fn resolve_hash(&self, c: &snow::params::HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(c)
    }
    fn resolve_cipher(&self, c: &snow::params::CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(c)
    }
    fn resolve_kem(&self, c: &KemChoice) -> Option<Box<dyn Kem>> {
        (*c == KemChoice::XWing).then(|| Box::new(ToyKem::default()) as Box<dyn Kem>)
    }
}

fn pair() -> (snow::HandshakeState, snow::HandshakeState) {
    let params: NoiseParams = NAME.parse().unwrap();
    let ki = Builder::new(params.clone()).generate_keypair().unwrap();
    let kr = Builder::new(params.clone()).generate_keypair().unwrap();
    let i = Builder::with_resolver(params.clone(), Box::new(Resolver))
        .local_private_key(&ki.private)
        .unwrap()
        .build_initiator()
        .unwrap();
    let r = Builder::with_resolver(params, Box::new(Resolver))
        .local_private_key(&kr.private)
        .unwrap()
        .build_responder()
        .unwrap();
    (i, r)
}

#[test]
fn parses_xwing() {
    let p: NoiseParams = NAME.parse().unwrap();
    assert_eq!(p.kem, Some(KemChoice::XWing));
}

#[test]
fn xxhfs_payload_hash_matches_on_both_sides() {
    let (mut i, mut r) = pair();
    let mut buf = vec![0_u8; 8192];
    let mut out = vec![0_u8; 8192];
    for round in 0..3 {
        let (w, rd) = if round % 2 == 0 { (&mut i, &mut r) } else { (&mut r, &mut i) };
        let mut seen = Vec::new();
        let n = w
            .write_message_with(
                |h| {
                    seen = h.to_vec();
                    Ok(format!("payload {round} {}", seen[0]).into_bytes())
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(seen.len(), 32);
        assert_eq!(w.payload_hash(), &seen[..]);
        let m = rd.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(rd.payload_hash(), &seen[..], "round {round}");
        assert_eq!(&out[..m], format!("payload {round} {}", seen[0]).as_bytes());
        // the hash really is "before payload": it differs from the post-payload hash
        assert_ne!(w.get_handshake_hash(), &seen[..]);
    }
    assert!(i.is_handshake_finished() && r.is_handshake_finished());
    assert_eq!(i.get_handshake_hash(), r.get_handshake_hash());
}

#[test]
fn builder_error_leaves_state_usable() {
    let (mut i, _r) = pair();
    let mut buf = vec![0_u8; 8192];
    assert!(i.write_message_with(|_| Err::<Vec<u8>, _>(Error::Input), &mut buf).is_err());
    assert!(i.write_message(b"x", &mut buf).is_ok());
}

#[test]
fn tampered_kem_ciphertext_fails() {
    let (mut i, mut r) = pair();
    let mut buf = vec![0_u8; 8192];
    let mut out = vec![0_u8; 8192];
    let n = i.write_message(b"", &mut buf).unwrap();
    r.read_message(&buf[..n], &mut out).unwrap();
    let n = r.write_message(b"", &mut buf).unwrap();
    // message 2 = e(32) ‖ enc(ct)(1120+16) ‖ ...; flip a byte inside the ciphertext
    buf[32 + 500] ^= 1;
    assert!(i.read_message(&buf[..n], &mut out).is_err());
}
