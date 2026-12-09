//! Fixed host-access data routes; callers retain all runtime and consent policy.
use super::*;

struct DataBounded(Zeroizing<Vec<u8>>, usize);
impl Write for DataBounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.1 - self.0.len() {
            return Err(io::Error::other("request limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) fn encode_bounded<T: Serialize>(value: &T, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = DataBounded(Zeroizing::new(Vec::with_capacity(limit)), limit);
    serde_json::to_writer(&mut out, value).map_err(|_| Error::Request)?;
    Ok(out.0)
}

const LARGE: usize = 1024 * 1024;

/// Canonical data-route failures, separate from credential endpoint semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataFailure {
    InvalidArgument,
    AuthRequired,
    ScopeDenied,
    ResourceNotFound,
    StaleEpoch,
    HostBusy,
    OutcomeUnknown,
    ServiceUnavailable,
}
impl DataFailure {
    pub fn code(self) -> ErrorCode {
        match self {
            Self::InvalidArgument => ErrorCode::InvalidArgument,
            Self::AuthRequired => ErrorCode::AuthRequired,
            Self::ScopeDenied => ErrorCode::ScopeDenied,
            Self::ResourceNotFound => ErrorCode::ResourceNotFound,
            Self::StaleEpoch => ErrorCode::StaleEpoch,
            Self::HostBusy => ErrorCode::HostBusy,
            Self::OutcomeUnknown => ErrorCode::OutcomeUnknown,
            Self::ServiceUnavailable => ErrorCode::ServiceUnavailable,
        }
    }
    pub fn effect(self) -> Effect {
        if self == Self::OutcomeUnknown {
            Effect::Unknown
        } else {
            Effect::None
        }
    }
    pub fn retryable(self) -> bool {
        matches!(self, Self::HostBusy | Self::ServiceUnavailable)
    }
    pub(super) fn safe_code(self) -> &'static str {
        match self {
            Self::InvalidArgument => "HOST_HTTP_DATA_INVALID_ARGUMENT",
            Self::AuthRequired => "HOST_HTTP_DATA_AUTH_REQUIRED",
            Self::ScopeDenied => "HOST_HTTP_DATA_SCOPE_DENIED",
            Self::ResourceNotFound => "HOST_HTTP_DATA_RESOURCE_NOT_FOUND",
            Self::StaleEpoch => "HOST_HTTP_DATA_STALE_EPOCH",
            Self::HostBusy => "HOST_HTTP_DATA_HOST_BUSY",
            Self::OutcomeUnknown => "HOST_HTTP_DATA_OUTCOME_UNKNOWN",
            Self::ServiceUnavailable => "HOST_HTTP_DATA_SERVICE_UNAVAILABLE",
        }
    }
}

/// An explicitly pinned Remote API origin, distinct from the identity origin.
/// The caller must obtain this pin from trusted configuration, never a response.
/// No deserialization or mutation can bypass the canonical origin checks.
pub struct RemoteApiOrigin(pub(super) String);
impl RemoteApiOrigin {
    pub fn new(identity: &Config, pinned_remote_origin: String) -> Result<Self> {
        identity.validate().map_err(|_| Error::InvalidConfig)?;
        validate_remote_origin(&pinned_remote_origin)?;
        if pinned_remote_origin == identity.origin() {
            return Err(Error::InvalidConfig);
        }
        Ok(Self(pinned_remote_origin))
    }
}
// Match HostAuth Config's deliberately narrow canonical DNS/IPv4 authority
// syntax, without reusing its identity/audience configuration for data routing.
fn validate_remote_origin(origin: &str) -> Result<()> {
    let authority = origin
        .strip_prefix("https://")
        .ok_or(Error::InvalidConfig)?;
    let (hostname, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    if origin.len() > 180
        || hostname.len() > 253
        || hostname.is_empty()
        || hostname.starts_with('.')
        || hostname.ends_with('.')
        || hostname.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || port.is_some_and(|p| {
            p.is_empty()
                || p.starts_with('0')
                || p == "443"
                || p.parse::<u16>().is_err()
                || !p.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(Error::InvalidConfig);
    }
    let last = hostname.rsplit('.').next().ok_or(Error::InvalidConfig)?;
    let numeric_ending = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|suffix| suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric_ending
        && !hostname
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| address.to_string() == hostname)
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

/// Host-access data routes go only to the separately pinned Remote API listener.
/// Identity enrollment and credential methods remain on `Transport`.
/// Direct methods have transport-local caps only; use `with_budget` for an
/// original operation deadline and authoritative cancellation check.
pub struct DataTransport {
    pub(super) budget: Option<Arc<budget::State>>,
    pub(super) agent: ureq::Agent,
    pub(super) pooled: ureq::Agent,
    pub(super) origin: RemoteApiOrigin,
}
impl DataTransport {
    pub fn new(origin: RemoteApiOrigin) -> Result<Self> {
        Self::with_tls(origin, tls_config()?)
    }

    pub(super) fn with_tls(origin: RemoteApiOrigin, tls: ureq::tls::TlsConfig) -> Result<Self> {
        Ok(Self {
            budget: None,
            pooled: budget::pooled_agent()?,
            agent: configured_agent(tls)?,
            origin,
        })
    }
    pub fn runtime_get(
        &self,
        host: HostId,
        access: &HostAccessCredential,
    ) -> Result<HostRuntimeGetResult> {
        let result: HostRuntimeGetResult = self.data_get(
            &format!("/remote/hosts/{}/runtime", String::from(host)),
            access,
            RESPONSE_LIMIT,
        )?;
        crate::uplink::note_runtime_get(&result);
        Ok(result)
    }
    /// The one periodic read the actor may serve from the uplink (see `uplink::allow_cached_runtime_read`).
    pub fn runtime_get_cached(
        &self,
        host: HostId,
        access: &HostAccessCredential,
    ) -> Result<HostRuntimeGetResult> {
        if let Some(result) = crate::uplink::runtime_get_cached(host) {
            return Ok(result);
        }
        self.runtime_get(host, access)
    }
    pub fn runtime_claim(
        &self,
        host: HostId,
        request: &RuntimeClaimParams,
        access: &HostAccessCredential,
    ) -> Result<RuntimeClaimResult> {
        self.data_mutate(
            "POST",
            &format!("/remote/hosts/{}/runtime/claim", String::from(host)),
            request,
            access,
            LARGE,
            RESPONSE_LIMIT,
        )
    }
    pub fn heartbeat(
        &self,
        host: HostId,
        request: &HeartbeatParams,
        access: &HostAccessCredential,
    ) -> Result<HeartbeatResult> {
        crate::push::offer(host, access, &self.origin.0);
        // Uplink on and admitted for this exact runtime: no request (P2.14).
        if let Some(result) =
            crate::uplink::heartbeat(host, &request.runtime, access, &self.origin.0)
        {
            return Ok(result);
        }
        let started = std::time::Instant::now();
        let result: Result<HeartbeatResult> = self.data_mutate(
            "POST",
            &format!("/remote/hosts/{}/heartbeat", String::from(host)),
            request,
            access,
            LARGE,
            RESPONSE_LIMIT,
        );
        if let Ok(r) = &result {
            crate::uplink::note_http_heartbeat(started, r.lease_ms.0);
        }
        result
    }
    pub fn publication(
        &self,
        host: HostId,
        request: &PublicationParams,
        access: &HostAccessCredential,
    ) -> Result<PublicationResult> {
        // The uplink is the only publication path: no link for this runtime means no publication.
        crate::uplink::publication(host, request, access, self.budget.as_deref())
    }
    /// P5.7 (see `push`): one POST, no retry; the answer carries nothing the caller needs.
    pub(super) fn chat_reply_push<T: Serialize>(
        &self,
        host: HostId,
        request: &T,
        access: &HostAccessCredential,
    ) -> Result<()> {
        let _: serde::de::IgnoredAny = self.data_mutate(
            "POST",
            &format!("/remote/hosts/{}/push/events", String::from(host)),
            request,
            access,
            REQUEST_LIMIT,
            RESPONSE_LIMIT,
        )?;
        Ok(())
    }
    pub fn pair_open(&self, access: &HostAccessCredential) -> Result<PairCodeOpenResult> {
        self.pair_call(
            "POST",
            "/remote/pair/codes/open",
            Some(&serde_json::json!({})),
            access,
        )
    }
    pub fn pair_redeem(
        &self,
        request: &PairRedeemParams,
        access: &HostAccessCredential,
    ) -> Result<PairRedeemResult> {
        self.pair_call("POST", "/remote/pair/redeem", Some(request), access)
    }
    pub fn pair_get(&self, access: &HostAccessCredential) -> Result<PairGetResult> {
        self.pair_call::<(), _>("GET", "/remote/pair", None, access)
    }
    pub fn pair_access_put(
        &self,
        request: &PairAccessPutParams,
        access: &HostAccessCredential,
    ) -> Result<PairAccessPutResult> {
        self.pair_call("PUT", "/remote/pair/access", Some(request), access)
    }
    pub fn pair_delete(&self, access: &HostAccessCredential) -> Result<PairDeleteResult> {
        self.pair_call::<(), _>("DELETE", "/remote/pair", None, access)
    }
    /// Pairing routes (spec section 7): one send, no retry; failures keep their `ErrorCode`.
    fn pair_call<T: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        request: Option<&T>,
        access: &HostAccessCredential,
    ) -> Result<R> {
        let bearer = Zeroizing::new(format!("Bearer {}", access.expose_wire()));
        let url = format!("{}{path}", self.origin.0);
        let body = request.map(|r| encode_bounded(r, LARGE)).transpose()?;
        let remaining = budget::remaining(self.budget.as_deref())?;
        let timeout = Some(remaining);
        let response = match (method, &body) {
            ("GET", _) => self
                .agent
                .get(url)
                .header("accept", "application/json")
                .header("authorization", bearer.as_str())
                .config()
                .timeout_global(timeout)
                .build()
                .call()
                .map_err(network_error)?,
            (_, None) => self
                .agent
                .delete(url)
                .header("accept", "application/json")
                .header("authorization", bearer.as_str())
                .config()
                .timeout_global(timeout)
                .build()
                .call()
                .map_err(data_mutation_network_error)?,
            (m, Some(body)) => {
                let builder = if m == "PUT" {
                    self.agent.put(url)
                } else {
                    self.agent.post(url)
                };
                builder
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .header("authorization", bearer.as_str())
                    .config()
                    .timeout_global(timeout)
                    .build()
                    .send(body.as_slice())
                    .map_err(data_mutation_network_error)?
            }
        };
        diagnostics::response_received();
        data_response_with(response, RESPONSE_LIMIT, pair_failure, decode_pair_data)
    }
    fn data_get<R: DeserializeOwned>(
        &self,
        path: &str,
        access: &HostAccessCredential,
        limit: usize,
    ) -> Result<R> {
        let bearer = Zeroizing::new(format!("Bearer {}", access.expose_wire()));
        let builder = self
            .agent
            .get(format!("{}{path}", self.origin.0))
            .header("accept", "application/json")
            .header("authorization", bearer.as_str());
        let remaining = budget::remaining(self.budget.as_deref())?;
        let response = builder
            .config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .map_err(network_error)?;
        diagnostics::response_received();
        data_response(response, limit)
    }
    #[allow(clippy::too_many_arguments)]
    fn data_mutate<T: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        request: &T,
        access: &HostAccessCredential,
        request_limit: usize,
        response_limit: usize,
    ) -> Result<R> {
        let body = encode_bounded(request, request_limit)?;
        let bearer = Zeroizing::new(format!("Bearer {}", access.expose_wire()));
        let url = format!("{}{path}", self.origin.0);
        let builder = if method == "PUT" {
            self.agent.put(url)
        } else {
            self.agent.post(url)
        };
        // One send only; no retry, body replay or semantic recovery.
        let builder = builder
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("authorization", bearer.as_str());
        let remaining = budget::remaining(self.budget.as_deref())?;
        let response = builder
            .config()
            .timeout_global(Some(remaining))
            .build()
            .send(body.as_slice())
            .map_err(data_mutation_network_error)?;
        diagnostics::response_received();
        data_response(response, response_limit)
    }
}
fn data_mutation_network_error(error: ureq::Error) -> Error {
    diagnostics::transport_error(&error);
    // These failures happen before a connection can carry the HTTP mutation.
    // For errors after connect, ureq does not expose whether the request body
    // reached the server, so callers must reconcile instead of replaying it.
    let definitely_not_sent = match &error {
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => true,
        ureq::Error::Io(io_error) => io_error.kind() == io::ErrorKind::ConnectionRefused,
        _ => false,
    };
    if definitely_not_sent {
        network_error(error)
    } else {
        Error::DataRemote(DataFailure::OutcomeUnknown)
    }
}
fn data_response<R: DeserializeOwned>(
    response: ureq::http::Response<ureq::Body>,
    limit: usize,
) -> Result<R> {
    data_response_with(response, limit, data_failure, decode_data)
}
fn data_response_with<R: DeserializeOwned>(
    mut response: ureq::http::Response<ureq::Body>,
    limit: usize,
    failure: fn(u16, &[u8]) -> Error,
    decode: fn(&[u8]) -> Result<R>,
) -> Result<R> {
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        return Err(Error::Redirect);
    }
    let mut cache = response.headers().get_all("cache-control").iter();
    if cache.next().and_then(|v| v.to_str().ok()) != Some("no-store") || cache.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    let bytes = read_response_bounded(&mut response, limit)?;
    if status != 200 {
        return Err(failure(status, &bytes));
    }
    decode(&bytes)
}
/// Pair answers carry user-chosen device names (any Unicode, sent with JSON escapes) and no
/// secrets, so unlike [`decode_data`] they may contain escapes and non-ASCII text.
pub(super) fn decode_pair_data<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::InvalidResponse);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidResponse)
}
pub(super) fn decode_data<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    // Canonical DTO map visitors reject positional DTO arrays while bounded list
    // wrappers accept actual lists. No intermediate secret-bearing JSON tree.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
        || bytes.iter().any(|b| !b.is_ascii() || *b == b'\\')
    {
        return Err(Error::InvalidResponse);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidResponse)
}
pub(super) fn data_failure(status: u16, bytes: &[u8]) -> Error {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire<'a> {
        code: ErrorCode,
        message: &'a str,
        retryable: bool,
        effect: Effect,
        details: Empty,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    // Errors have no list fields, retaining the stricter object/scalar guard.
    if !object_json(bytes, true) {
        return Error::HttpStatus;
    }
    let Ok(wire) = serde_json::from_slice::<Wire<'_>>(bytes) else {
        return Error::HttpStatus;
    };
    let failure = match wire.code {
        ErrorCode::InvalidArgument => DataFailure::InvalidArgument,
        ErrorCode::AuthRequired => DataFailure::AuthRequired,
        ErrorCode::ScopeDenied => DataFailure::ScopeDenied,
        ErrorCode::ResourceNotFound => DataFailure::ResourceNotFound,
        ErrorCode::StaleEpoch => DataFailure::StaleEpoch,
        ErrorCode::OutcomeUnknown => DataFailure::OutcomeUnknown,
        ErrorCode::ServiceUnavailable => DataFailure::ServiceUnavailable,
        ErrorCode::HostBusy => DataFailure::HostBusy,
        _ => return Error::HttpStatus,
    };
    let _ = wire.details;
    if status != wire.code.http_status()
        || wire.message != wire.code.message()
        || wire.effect != failure.effect()
        || wire.retryable != failure.retryable()
    {
        return Error::HttpStatus;
    }
    Error::DataRemote(failure)
}

/// A canonical `RemoteError` whose status matches its code, kept as the code alone.
pub(super) fn pair_failure(status: u16, bytes: &[u8]) -> Error {
    if !object_json(bytes, true) {
        return Error::HttpStatus;
    }
    match serde_json::from_slice::<RemoteError>(bytes) {
        Ok(e) if e.http_status() == status => Error::PairRemote(e.code()),
        _ => Error::HttpStatus,
    }
}

#[cfg(test)]
mod loopback_origin_tests {
    use super::{pair_failure, validate_remote_origin};
    use crate::{Error, ErrorCode};

    #[test]
    fn pair_answers_accept_unicode_device_names() {
        #[derive(serde::Deserialize)]
        struct Named {
            name: String,
        }
        let body = br#"{"name":"Przegl\u0105darka \u00b7 Chrome"}"#;
        let named: Named = super::decode_pair_data(body).unwrap();
        assert_eq!(named.name, "Przegl\u{105}darka \u{b7} Chrome");
        assert!(super::decode_data::<Named>(body).is_err());
        assert!(super::decode_pair_data::<Named>(b"[1]").is_err());
    }

    #[test]
    fn pair_failures_keep_the_code_and_check_the_status() {
        let body = |code: &str, msg: &str| {
            format!(
                r#"{{"code":"{code}","message":"{msg}","retryable":false,"effect":"none","details":{{}}}}"#
            )
        };
        let exists = body("PAIR_EXISTS", "Account already has a device pair.");
        assert_eq!(
            pair_failure(409, exists.as_bytes()),
            Error::PairRemote(ErrorCode::PairExists)
        );
        assert_eq!(pair_failure(400, exists.as_bytes()), Error::HttpStatus);
        let cancelled = body("PAIR_CODE_CANCELLED", "Pairing code was cancelled.");
        assert_eq!(
            pair_failure(409, cancelled.as_bytes()),
            Error::PairRemote(ErrorCode::PairCodeCancelled)
        );
        let denied = body("SCOPE_DENIED", "Access denied.");
        assert_eq!(
            pair_failure(403, denied.as_bytes()),
            Error::PairRemote(ErrorCode::ScopeDenied)
        );
        assert_eq!(pair_failure(403, b"{}"), Error::HttpStatus);
        let conflict = r#"{"code":"REVISION_CONFLICT","message":"Workspace state changed.","retryable":false,"effect":"none","details":{"expectedRevision":"5","actualRevision":"4"}}"#;
        assert_eq!(
            pair_failure(409, conflict.as_bytes()),
            Error::PairRemote(ErrorCode::RevisionConflict)
        );
    }

    #[test]
    fn loopback_origins_with_explicit_ports_are_canonical() {
        assert!(validate_remote_origin("https://localhost:8444").is_ok());
        assert!(validate_remote_origin("https://127.0.0.1:8444").is_ok());
    }
}
