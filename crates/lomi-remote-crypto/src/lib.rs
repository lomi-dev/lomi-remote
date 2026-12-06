//! Imported historical live-profile implementation plus isolated enrollment proof.
//! Historical qualification constants do not qualify Remote API 2 or grant/context 3.
mod enrollment;
mod enrollment_wire;
mod permissions;
pub use enrollment_wire::{
    prepare_host_enrollment_challenge, verify_host_enrollment_proof, verify_host_key_initiation,
    HostEnrollmentChallengeContext,
};
mod host_key_enrollment;
mod host_refresh;
pub use host_refresh::{
    host_refresh_credential_hash, host_self_retirement_audience, prepare_host_refresh_statement,
    prepare_host_self_retirement_statement, verify_host_refresh_proof,
    verify_host_self_retirement_proof, HostRefreshContext, HostRefreshStatement,
    HOST_REFRESH_PROOF_DOMAIN,
};
mod identity;
pub use host_key_enrollment::{
    AccountIndependentHostKey, PendingHostIdentity, SignedHostKeyCommitment,
    HOST_KEY_COMMITMENT_DOMAIN,
};
mod mailbox;
pub mod pairing;
mod tunnel;
pub use tunnel::{
    Sas, Tunnel, TunnelHandshake, TunnelPath, TunnelPrologue, MAX_HELLO_PAYLOAD,
    MAX_TUNNEL_CIPHERTEXT, MAX_TUNNEL_PLAINTEXT, REKEY_INTERVAL, SAS_LEN,
};
mod wire;
pub use enrollment::{EnrollmentChallenge, SignedEnrollmentProof, ENROLLMENT_PROOF_DOMAIN};
pub use identity::{device_registration_message, Identity, PublicBundle, SignedBundle};
pub use permissions::Permissions;
pub const REMOTE_PRODUCTION_QUALIFIED: bool = false;
pub use mailbox::{Envelope, EnvelopeMetadata, MailboxPolicy};
pub use wire::Role;
pub type Result<T> = std::result::Result<T, String>;
pub const PROFILE: &str = "lomi-remote-live-v1";
pub const MAX_PLAINTEXT: usize = 16 * 1024;
pub const MAX_MAILBOX_PAYLOAD: usize = 8 * 1024;
pub const MAX_JSON: usize = 128 * 1024;
pub const PRODUCTION_QUALIFIED: bool = false;
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom04::fill(&mut bytes).map_err(|_| "entropy unavailable")?;
    Ok(bytes)
}

pub const LIVE_PRODUCTION_QUALIFIED: bool = true;
pub const MAILBOX_PRODUCTION_QUALIFIED: bool = false;

mod public_identity_wire;
pub use public_identity_wire::verify_registered_host_identity;
