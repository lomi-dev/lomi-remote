//! Device-to-Host tunnel: Noise XX bound to a canonical prologue, a commit-then-reveal confirmation
//! code, and a rekeying transport whose wire frame is the bare Noise ciphertext
//! (plan-1.0/03-protokol.md §4).
//!
//! Confirmation code (audit H3-1): the Host commits to a random `host_sas` in message 2 (the crypto
//! layer writes the commitment itself), the device adds a random `device_sas` in front of its
//! `hello` in message 3, and the Host reveals `host_sas` only after message 3 (inside the tunnel).
//! The code hashes the handshake hash, both values; a last writer cannot grind it.
use crate::{
    sig,
    wire::{self, Id},
    xwing_resolver::Resolver,
    Identity, Result, Role, SignedBundle,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const NOISE: &str = "Noise_XXhfs_25519+XWing_ChaChaPoly_SHA256";
const AUTH_DOMAIN: &str = "lomi-remote/tunnel-auth";
const PROLOGUE_DOMAIN: &str = "lomi-remote/tunnel";
const SAS_COMMIT_DOMAIN: &str = "lomi-remote/tunnel-sas-commit";
const CONFIRM_DOMAIN: &str = "lomi-remote/tunnel-confirm-v2";
/// Length of `host_sas`, `device_sas` and the commitment.
pub const SAS_LEN: usize = 32;
/// Largest payload accepted or produced in a handshake message (the encrypted `hello`).
pub const MAX_HELLO_PAYLOAD: usize = 16384;
/// Composite signature carried after the SAS value in messages 2 and 3.
const AUTH_LEN: usize = sig::SIGNATURE_LEN;
/// Largest message: SAS + composite signature + hello + Noise overhead (<= 2 * 1216 + 1120 +
/// 4 * 16 + 2 * 32 bytes), rounded up (spec section 5).
const MAX_HANDSHAKE_MESSAGE: usize = 24576;
const _: () = assert!(
    MAX_HANDSHAKE_MESSAGE
        >= SAS_LEN + AUTH_LEN + MAX_HELLO_PAYLOAD + 2 * 1216 + 1120 + 4 * 16 + 2 * 32
);
const _: () = assert!(REKEY_INTERVAL == 1 << 20);
/// A relay DATA frame is type byte + 16-byte circuitId + bytes and must fit in 65535.
pub const MAX_TUNNEL_CIPHERTEXT: usize = 65535 - 17;
pub const MAX_TUNNEL_PLAINTEXT: usize = MAX_TUNNEL_CIPHERTEXT - 16;
/// Messages per direction between key rotations.
pub const REKEY_INTERVAL: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelPath {
    Relay,
    Direct,
}

/// Ids are the crate's raw 16-byte `wire::Id`, not UUID strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelPrologue {
    pub contract_hash: [u8; 32],
    pub path: TunnelPath,
    pub circuit_id: Id,
    pub nonce: [u8; 16],
    pub host_id: Id,
    pub host_fingerprint: [u8; 32],
    pub device_fingerprint: [u8; 32],
    pub account_id: Id,
}

impl TunnelPrologue {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = wire::encoder();
        e.array(9).unwrap();
        e.str(PROLOGUE_DOMAIN).unwrap();
        wire::bytes(&mut e, &self.contract_hash);
        wire::number(
            &mut e,
            match self.path {
                TunnelPath::Relay => 1,
                TunnelPath::Direct => 2,
            },
        );
        wire::bytes(&mut e, &self.circuit_id);
        wire::bytes(&mut e, &self.nonce);
        wire::bytes(&mut e, &self.host_id);
        wire::bytes(&mut e, &self.host_fingerprint);
        wire::bytes(&mut e, &self.device_fingerprint);
        wire::bytes(&mut e, &self.account_id);
        e.into_writer()
    }
}

pub struct TunnelHandshake {
    state: Option<snow::HandshakeState>,
    /// Device side: the pinned Host static key. Host side: unknown until `verify_device`.
    expected_remote: Option<[u8; 32]>,
    hash: Option<[u8; 32]>,
    /// Host side: the relay-attested device fingerprint and account the bundle must match.
    attested: Option<([u8; 32], Id)>,
    device_verified: bool,
    /// Handshake messages written or read so far.
    messages: u8,
    /// Host: drawn at construction, committed in message 2, revealed after message 3.
    host_sas: Option<Zeroizing<[u8; SAS_LEN]>>,
    /// Device: drawn when message 3 is written. Host: read from message 3.
    device_sas: Option<Zeroizing<[u8; SAS_LEN]>>,
    /// Device: the commitment read from message 2.
    peer_commit: Option<[u8; SAS_LEN]>,
    /// Re-derived from the identity seeds so the handshake owns no borrow.
    signer: sig::SigningKey,
    /// Device side: the pinned Host's composite key, checked against `host_auth_sig`.
    host_key: Option<sig::PublicKey>,
    /// Host side: the device's `device_auth_sig` and the hash it signs, checked in `verify_device`.
    device_auth: Option<(Box<[u8; AUTH_LEN]>, [u8; 32])>,
}

/// CBOR `["lomi-remote/tunnel-auth", role, h]`, `h` = handshake hash before the payload.
fn auth_message(role: Role, h: &[u8]) -> Vec<u8> {
    let mut e = wire::encoder();
    e.array(3).unwrap();
    e.str(AUTH_DOMAIN).unwrap();
    wire::number(&mut e, role.code());
    wire::bytes(&mut e, h);
    e.into_writer()
}

fn digest(parts: &[&[u8]], domain: &str) -> [u8; 32] {
    let mut e = wire::encoder();
    e.array(1 + parts.len() as u64).unwrap();
    e.str(domain).unwrap();
    for p in parts {
        wire::bytes(&mut e, p);
    }
    Sha256::digest(e.into_writer()).into()
}
fn commitment(host_sas: &[u8; SAS_LEN]) -> [u8; 32] {
    digest(&[host_sas], SAS_COMMIT_DOMAIN)
}
fn confirm_code(h: &[u8; 32], device_sas: &[u8; SAS_LEN], host_sas: &[u8; SAS_LEN]) -> String {
    let d = digest(&[h, device_sas, host_sas], CONFIRM_DOMAIN);
    format!(
        "{:06}",
        u64::from_be_bytes(d[..8].try_into().unwrap()) % 1_000_000
    )
}

/// The material of the confirmation code, taken before `into_transport`. The device cannot
/// compute the code until the Host reveals `host_sas`; the Host can at once.
pub struct Sas {
    hash: [u8; 32],
    device_sas: Zeroizing<[u8; SAS_LEN]>,
    host_sas: Option<Zeroizing<[u8; SAS_LEN]>>,
    peer_commit: Option<[u8; SAS_LEN]>,
}
impl Sas {
    /// Host side: the code the owner must type.
    pub fn code(&self) -> Result<String> {
        let host_sas = self.host_sas.as_ref().ok_or("not a Host handshake")?;
        Ok(confirm_code(&self.hash, &self.device_sas, host_sas))
    }
    /// Host side: sent to the device inside the tunnel, once message 3 has been read.
    pub fn reveal(&self) -> Result<[u8; SAS_LEN]> {
        Ok(**self.host_sas.as_ref().ok_or("not a Host handshake")?)
    }
    /// Device side: checks the Host's reveal against its message 2 commitment, then derives the
    /// code to display. The device never trusts a code number sent by the Host.
    pub fn code_from_reveal(&self, reveal: &[u8; SAS_LEN]) -> Result<String> {
        let commit = self.peer_commit.ok_or("not a device handshake")?;
        if commitment(reveal) != commit {
            return Err("confirmation reveal mismatch".into());
        }
        Ok(confirm_code(&self.hash, &self.device_sas, reveal))
    }
}

fn build(
    initiator: bool,
    identity: &Identity,
    prologue: &TunnelPrologue,
    expected_remote: Option<[u8; 32]>,
    host_key: Option<sig::PublicKey>,
    ephemeral: Option<&[u8; 32]>,
) -> Result<TunnelHandshake> {
    if identity.disposed {
        return Err("identity disposed".into());
    }
    let blob = identity.export_secret_seed_blob()?;
    let signer = sig::SigningKey::from_seeds(
        blob[1..33].try_into().map_err(|_| "seed length")?,
        blob[33..65].try_into().map_err(|_| "seed length")?,
    );
    #[allow(unused_mut)]
    let mut resolver = Resolver::default();
    #[cfg(test)]
    if let Some(e) = ephemeral {
        // Deterministic X-Wing key seed and encapsulation randomness for the vectors.
        let h = |tag: &[u8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(e)
                .chain_update(tag)
                .finalize()
                .into()
        };
        resolver.fixed_kem = Some((h(b"kem-seed"), [h(b"eseed-1"), h(b"eseed-2")].concat()));
    }
    let encoded = prologue.encode();
    let builder = snow::Builder::with_resolver(
        NOISE.parse().map_err(|_| "Noise profile unavailable")?,
        Box::new(resolver),
    )
    .local_private_key(identity.channel_secret.as_ref())
    .map_err(|_| "Noise key rejected")?
    .prologue(&encoded)
    .map_err(|_| "Noise prologue rejected")?;
    #[cfg(test)]
    let builder = match ephemeral {
        Some(key) => builder.fixed_ephemeral_key_for_testing_only(key),
        None => builder,
    };
    #[cfg(not(test))]
    let _ = ephemeral;
    let state = if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|_| "Noise construction failed")?;
    Ok(TunnelHandshake {
        state: Some(state),
        expected_remote,
        hash: None,
        attested: (!initiator).then_some((prologue.device_fingerprint, prologue.account_id)),
        device_verified: false,
        messages: 0,
        host_sas: if initiator {
            None
        } else {
            Some(Zeroizing::new(crate::random()?))
        },
        device_sas: None,
        peer_commit: None,
        signer,
        host_key,
        device_auth: None,
    })
}

fn check_local(
    identity: &Identity,
    role: Role,
    fingerprint: &[u8; 32],
    p: &TunnelPrologue,
) -> Result<()> {
    let b = &identity.signed.bundle;
    if b.role != role || b.account_id != p.account_id || b.fingerprint()? != *fingerprint {
        return Err("tunnel local identity mismatch".into());
    }
    Ok(())
}

impl TunnelHandshake {
    /// `pinned_host_fingerprint` must come from the device's own stored pairing or inventory,
    /// never from the relay; `host` may come from anywhere since it is checked against the pin.
    pub fn device(
        identity: &Identity,
        prologue: &TunnelPrologue,
        host: &SignedBundle,
        pinned_host_fingerprint: &[u8; 32],
    ) -> Result<Self> {
        if prologue.host_fingerprint != *pinned_host_fingerprint {
            return Err("tunnel host pin mismatch".into());
        }
        Self::device_inner(identity, prologue, host, None)
    }
    pub fn host(identity: &Identity, prologue: &TunnelPrologue) -> Result<Self> {
        Self::host_inner(identity, prologue, None)
    }
    fn device_inner(
        identity: &Identity,
        prologue: &TunnelPrologue,
        host: &SignedBundle,
        ephemeral: Option<&[u8; 32]>,
    ) -> Result<Self> {
        host.verify(&prologue.host_fingerprint)?;
        let h = &host.bundle;
        if h.role != Role::Host
            || h.account_id != prologue.account_id
            || h.subject_id != prologue.host_id
        {
            return Err("tunnel host identity mismatch".into());
        }
        check_local(
            identity,
            Role::Device,
            &prologue.device_fingerprint,
            prologue,
        )?;
        let host_key = sig::PublicKey::from_bytes(&h.identity_key)?;
        build(
            true,
            identity,
            prologue,
            Some(h.channel_key),
            Some(host_key),
            ephemeral,
        )
    }
    fn host_inner(
        identity: &Identity,
        prologue: &TunnelPrologue,
        ephemeral: Option<&[u8; 32]>,
    ) -> Result<Self> {
        check_local(identity, Role::Host, &prologue.host_fingerprint, prologue)?;
        if identity.signed.bundle.subject_id != prologue.host_id {
            return Err("tunnel local identity mismatch".into());
        }
        build(false, identity, prologue, None, None, ephemeral)
    }

    fn settle(&mut self, state: snow::HandshakeState) {
        self.messages += 1;
        if state.is_handshake_finished() {
            self.hash = state.get_handshake_hash().try_into().ok();
        }
        self.state = Some(state);
    }

    /// Any failure closes the handshake. Only message 3 may carry a caller payload (the `hello`):
    /// message 1 is cleartext and message 2 goes to a not yet authenticated device. The crypto
    /// layer adds the SAS parts itself: the commitment in message 2, `device_sas` in message 3.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut state = self.state.take().ok_or("handshake closed")?;
        if payload.len() > MAX_HELLO_PAYLOAD || (self.messages < 2 && !payload.is_empty()) {
            return Err("handshake payload limit".into());
        }
        // Messages 2 (Host) and 3 (device) carry `sas | composite auth signature | payload`.
        let (host, messages) = (self.attested.is_some(), self.messages);
        let role = if host { Role::Host } else { Role::Device };
        let sas = match (host, messages) {
            (true, 1) => commitment(self.host_sas.as_ref().ok_or("handshake closed")?),
            (false, 2) => {
                let sas = match self.device_sas.take() {
                    Some(s) => s, // fixed by a test
                    None => Zeroizing::new(crate::random()?),
                };
                let v = *sas;
                self.device_sas = Some(sas);
                v
            }
            _ => [0; SAS_LEN],
        };
        let signer = &self.signer;
        let mut out = vec![0u8; MAX_HANDSHAKE_MESSAGE];
        let n = state
            .write_message_with(
                |h| -> std::result::Result<Zeroizing<Vec<u8>>, snow::Error> {
                    if !(1..=2).contains(&messages) {
                        return Ok(Zeroizing::new(payload.to_vec()));
                    }
                    let mut v =
                        Zeroizing::new(Vec::with_capacity(SAS_LEN + AUTH_LEN + payload.len()));
                    v.extend_from_slice(&sas);
                    v.extend_from_slice(&signer.sign(&auth_message(role, h)));
                    v.extend_from_slice(payload);
                    Ok(v)
                },
                &mut out,
            )
            .map_err(|_| "handshake write rejected")?;
        out.truncate(n);
        self.settle(state);
        Ok(out)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut state = self.state.take().ok_or("handshake closed")?;
        if message.len() > MAX_HANDSHAKE_MESSAGE {
            return Err("handshake frame limit".into());
        }
        let mut out = Zeroizing::new(vec![0u8; MAX_HANDSHAKE_MESSAGE]);
        let n = state
            .read_message(message, &mut out)
            .map_err(|_| "handshake authentication failed")?;
        out.truncate(n);
        if let (Some(expected), Some(remote)) = (self.expected_remote, state.get_remote_static()) {
            if remote != expected {
                return Err("Noise static pin mismatch".into());
            }
        }
        match (self.attested.is_some(), self.messages) {
            // Host reads message 1: nothing.
            (true, 0) if n == 0 => {}
            // Device reads message 2: exactly commitment | host_auth_sig. The signature must
            // verify under the pinned Host key over the hash before the payload.
            (false, 1) if n == SAS_LEN + AUTH_LEN => {
                let key = self.host_key.as_ref().ok_or("handshake closed")?;
                key.verify(
                    &auth_message(Role::Host, state.payload_hash()),
                    &out[SAS_LEN..],
                )
                .map_err(|_| "host authentication failed")?;
                self.peer_commit = out[..SAS_LEN].try_into().ok();
                out.clear();
            }
            // Host reads message 3: `device_sas | device_auth_sig | hello`; the signature is
            // checked in `verify_device` once the bundle is known.
            (true, 2)
                if (SAS_LEN + AUTH_LEN..=SAS_LEN + AUTH_LEN + MAX_HELLO_PAYLOAD).contains(&n) =>
            {
                self.device_sas = Some(Zeroizing::new(out[..SAS_LEN].try_into().unwrap()));
                let auth = out[SAS_LEN..SAS_LEN + AUTH_LEN].try_into().unwrap();
                let hash = state
                    .payload_hash()
                    .try_into()
                    .map_err(|_| "handshake hash")?;
                self.device_auth = Some((Box::new(auth), hash));
                out.drain(..SAS_LEN + AUTH_LEN);
            }
            _ => return Err("unexpected handshake payload".into()),
        }
        self.settle(state);
        Ok(out)
    }

    pub fn is_finished(&self) -> bool {
        self.hash.is_some()
    }

    /// The peer's static key once received (Host: after message 3).
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.state.as_ref()?.get_remote_static()?.try_into().ok()
    }

    /// The confirmation material once the handshake is finished (before `into_transport`).
    pub fn sas(&self) -> Result<Sas> {
        Ok(Sas {
            hash: self.hash.ok_or("handshake not finished")?,
            device_sas: self.device_sas.clone().ok_or("handshake not finished")?,
            host_sas: self.host_sas.clone(),
            peer_commit: self.peer_commit,
        })
    }

    /// Host side, after message 3: checks the device bundle from `hello` against the
    /// relay-attested fingerprint, the account and the Noise static key. Required before
    /// `into_transport`.
    pub fn verify_device(&mut self, bundle: &SignedBundle) -> Result<()> {
        self.device_verified = false;
        let (fingerprint, account) = self.attested.ok_or("not a Host handshake")?;
        let remote = self.remote_static().ok_or("device static not received")?;
        verify_device(bundle, &fingerprint, &account, &remote)?;
        let (signature, hash) = self
            .device_auth
            .as_ref()
            .ok_or("device signature not received")?;
        sig::PublicKey::from_bytes(&bundle.bundle.identity_key)?
            .verify(&auth_message(Role::Device, hash), &**signature)
            .map_err(|_| "device authentication failed")?;
        self.device_verified = true;
        Ok(())
    }

    pub fn into_transport(mut self) -> Result<Tunnel> {
        if self.attested.is_some() && !self.device_verified {
            return Err("device bundle not verified".into());
        }
        let state = self.state.take().ok_or("handshake closed")?;
        let hash = self.hash.ok_or("handshake not finished")?;
        let remote = state.get_remote_static().ok_or("missing remote static")?;
        if self.expected_remote.is_some_and(|k| remote != k) {
            return Err("Noise static pin mismatch".into());
        }
        Ok(Tunnel {
            state: Some(
                state
                    .into_transport_mode()
                    .map_err(|_| "transport unavailable")?,
            ),
            hash,
            sent: 0,
            received: 0,
            interval: REKEY_INTERVAL,
            poisoned: false,
        })
    }
}

fn verify_device(
    bundle: &SignedBundle,
    attested_fingerprint: &[u8; 32],
    account_id: &Id,
    remote_static: &[u8; 32],
) -> Result<()> {
    bundle.verify(attested_fingerprint)?;
    let b = &bundle.bundle;
    if b.role != Role::Device || b.account_id != *account_id || b.channel_key != *remote_static {
        return Err("tunnel device identity mismatch".into());
    }
    Ok(())
}

pub struct Tunnel {
    state: Option<snow::TransportState>,
    hash: [u8; 32],
    sent: u64,
    received: u64,
    interval: u64,
    poisoned: bool,
}

impl Tunnel {
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.hash
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let state = self
            .state
            .as_mut()
            .filter(|_| !self.poisoned)
            .ok_or("tunnel closed")?;
        if plaintext.len() > MAX_TUNNEL_PLAINTEXT {
            return Err("tunnel plaintext limit".into());
        }
        let mut out = vec![0u8; plaintext.len() + 16];
        let n = match state.write_message(plaintext, &mut out) {
            Ok(n) => n,
            Err(_) => {
                self.poisoned = true;
                return Err("tunnel encryption failed".into());
            }
        };
        out.truncate(n);
        self.sent += 1;
        if self.sent.is_multiple_of(self.interval) {
            state.rekey_outgoing();
        }
        Ok(out)
    }

    /// Any failure poisons the tunnel; the caller must close the circuit.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let state = self
            .state
            .as_mut()
            .filter(|_| !self.poisoned)
            .ok_or("tunnel closed")?;
        if ciphertext.len() < 16 || ciphertext.len() > MAX_TUNNEL_CIPHERTEXT {
            self.poisoned = true;
            return Err("tunnel ciphertext limit".into());
        }
        let mut out = Zeroizing::new(vec![0u8; ciphertext.len()]);
        let n = match state.read_message(ciphertext, &mut out) {
            Ok(n) => n,
            Err(_) => {
                self.poisoned = true;
                return Err("tunnel authentication failed".into());
            }
        };
        out.truncate(n);
        self.received += 1;
        if self.received.is_multiple_of(self.interval) {
            state.rekey_incoming();
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
