//! The identity held by the validated protected HostAuth record, for the device tunnel and the
//! Host's data requests.
use super::*;

/// Public binding of the currently confirmed, fresh host credentials.
/// This contains no seed, bearer credential or general signing capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicHostIdentity {
    pub account_id: AccountId,
    pub host_id: HostId,
    pub identity: EnrollmentProof,
    pub fingerprint: [u8; 32],
    pub host_authorization_id: HostAuthorizationId,
    pub access_epoch: u64,
}

impl<S: SecretStorage + ?Sized> HostAuth<'_, S> {
    /// Shared guard for every new scoped cryptographic operation. It uses only
    /// the existing validated record, never another provider load or identity.
    fn crypto_ready(&self, now: u64) -> Result<(&Record, &SignedBundle, &Credentials, u64)> {
        self.observe(now)?;
        self.crypto_ready_at(now)
    }

    // Internal freshness time must not advance the caller-owned observation
    // watermark: Unix-second projections may straddle a wall-clock second.
    fn crypto_ready_at(&self, now: u64) -> Result<(&Record, &SignedBundle, &Credentials, u64)> {
        let record = self.current()?;
        // Re-deriving and re-verifying the identity is the actor's hottest
        // path; the result only changes when commit() replaces the record.
        if !self.record_validated.get() {
            validate(record, &self.config)?;
            self.record_validated.set(true);
        }
        let State::Ready {
            signed,
            credentials,
            epoch,
            ..
        } = &record.lifecycle
        else {
            return Err(Error::InvalidState);
        };
        check_time(credentials.expires, now)?;
        Ok((record, signed, credentials, *epoch))
    }

    /// The Host's own identity for the device tunnel handshake, with its host id. Same record
    /// and freshness rules as `public_host_identity`; the caller keeps the secret in memory only.
    pub fn tunnel_identity(&self, now: u64) -> Result<(Identity, HostId, AccountId)> {
        let (record, signed, credentials, _) = self.crypto_ready(now)?;
        Ok((
            crypto(Identity::import_secret_seed_blob(&record.seed.0, signed))?,
            credentials.host,
            credentials.account,
        ))
    }

    pub fn public_host_identity(&self, now: u64) -> Result<PublicHostIdentity> {
        let (_, signed, credentials, epoch) = self.crypto_ready(now)?;
        Ok(PublicHostIdentity {
            account_id: credentials.account,
            host_id: credentials.host,
            identity: crypto(signed.to_wire())?,
            fingerprint: crypto(signed.bundle.fingerprint())?,
            host_authorization_id: credentials.family,
            access_epoch: epoch,
        })
    }

    /// Accept an authoritative runtime GET made with this current family's host
    /// access credential against the caller's independently pinned Remote API.
    /// The caller must authenticate TLS and recheck its store generation and
    /// volatile logout gate before calling; this method cannot verify transport.
    /// `expected_local_epoch` is the saved epoch captured for that request, not a
    /// clock. Only the confirmed epoch is synchronized, never runtime ownership,
    /// lease/readiness or local workspace context.
    pub fn accept_runtime_observation(
        &mut self,
        expected_local_epoch: DecimalU64,
        snapshot: HostRuntimeGetResult,
        now: u64,
    ) -> Result<()> {
        let (record, _, _, epoch) = self.crypto_ready(now)?;
        let maximum = i64::MAX as u64;
        if epoch != expected_local_epoch.0
            || epoch == 0
            || epoch > maximum
            || snapshot.host_id != record.config.host
            || snapshot.host_access_epoch.0 < epoch
            || snapshot.host_access_epoch.0 > maximum
            || snapshot.runtime_generation.0 > maximum
            || snapshot.publication_seq.0 > maximum
            || snapshot.lease_ms.0 > 30_000
            || snapshot.freshness_ms.0 > 5_000
            || snapshot.freshness_ms.0 > snapshot.lease_ms.0
        {
            return Err(Error::InvalidResponse);
        }
        match &snapshot.runtime {
            None if snapshot.publication_seq.0 != 0
                || snapshot.lease_ms.0 != 0
                || snapshot.freshness_ms.0 != 0 =>
            {
                return Err(Error::InvalidResponse);
            }
            Some(binding)
                if snapshot.runtime_generation.0 == 0
                    || binding.runtime_generation != snapshot.runtime_generation
                    || binding.host_access_epoch != snapshot.host_access_epoch =>
            {
                return Err(Error::InvalidResponse);
            }
            _ => {}
        }
        if snapshot.host_access_epoch.0 == epoch {
            return Ok(());
        }
        let mut next = record.clone();
        let State::Ready { epoch, .. } = &mut next.lifecycle else {
            return Err(Error::InvalidState);
        };
        *epoch = snapshot.host_access_epoch.0;
        self.commit(next)
    }
}
