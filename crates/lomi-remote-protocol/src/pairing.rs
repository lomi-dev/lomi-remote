//! Device pairing contract: one pair of two devices per account, access granted per direction
//! by the sharing Host. Normative text: `docs/specs/pairing.md`. Cryptography (code generation,
//! CPace, key confirmation, user-input parsing) lives in `lomi-remote-crypto`; this module holds wire types.
use crate::ipc::{ChatLevel, LocalProjectName, LocalRootPath};
use crate::rpc::{BoundedList, Confirmed, DisplayText, bounded_number, dto};
use crate::*;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A pairing code lives 10 minutes on the viewing device and on the server.
pub const PAIR_CODE_TTL_MS: u64 = 600_000;
/// Canonical code: 8 Crockford base32 symbols (40 bits), uppercase, no separator.
pub const PAIR_CODE_LEN: usize = 8;
pub const PAIR_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Recent workspaces a Host offers through `workspace.recent`.
pub const MAX_RECENT_WORKSPACES: usize = 20;
pub const DEVICE_NAME_MAX_CHARS: usize = 40;

fn crockford8(s: &str) -> Result<(), &'static str> {
    if s.len() == PAIR_CODE_LEN && s.bytes().all(|b| PAIR_CODE_ALPHABET.contains(&b)) {
        Ok(())
    } else {
        Err("invalid canonical pairing code")
    }
}
fn crockford8_schema() -> Schema {
    json_schema!({"type":"string","pattern":"^[0-9A-HJKMNP-TV-Z]{8}$","minLength":8,"maxLength":8})
}

/// The secret pairing code in canonical form. Only the two devices ever hold it; it never
/// reaches the server or a log (redacted `Debug`, wiped on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PairCode(String);
impl PairCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// `XXXX-XXXX`, as shown to people.
    pub fn display(&self) -> String {
        format!("{}-{}", &self.0[..4], &self.0[4..])
    }
}
impl Drop for PairCode {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
impl fmt::Debug for PairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairCode([REDACTED])")
    }
}
impl TryFrom<String> for PairCode {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        crockford8(&s).map(|()| Self(s))
    }
}
impl From<PairCode> for String {
    fn from(code: PairCode) -> Self {
        code.0.clone()
    }
}
impl JsonSchema for PairCode {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PairCode".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        crockford8_schema()
    }
}

/// Editable device name (`woro-macbook`, `iPhone`): 1–40 characters, no control characters,
/// no leading or trailing whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceDisplayName(String);
impl DeviceDisplayName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for DeviceDisplayName {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let count = s.chars().count();
        if count == 0
            || count > DEVICE_NAME_MAX_CHARS
            || s.trim() != s
            || s.chars().any(char::is_control)
        {
            return Err("invalid device name");
        }
        Ok(Self(s))
    }
}
impl From<DeviceDisplayName> for String {
    fn from(name: DeviceDisplayName) -> Self {
        name.0
    }
}
impl JsonSchema for DeviceDisplayName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DeviceDisplayName".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string","minLength":1,"maxLength":40,"pattern":"^\\S(.*\\S)?$",
            "not":{"pattern":r"[\u0000-\u001F\u007F-\u009F]"},"x-lomi-maxUtf8Bytes":160})
    }
}

/// Permission preset of one access direction. `Custom` is an explicit capability set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AccessPreset {
    View,
    Work,
    Full,
    Custom,
}
impl AccessPreset {
    /// The one preset → capabilities map (pairing.md, "Presets"). `None` for `Custom`.
    pub fn capabilities(self) -> Option<CapabilitySet> {
        use Capability::*;
        let view = [WorkspaceRead, TerminalObserve, FilesRead, GitRead, ChatRead];
        let work = [
            TerminalControl,
            TerminalManage,
            FilesWrite,
            GitWrite,
            ChatSend,
            WorkspaceOpen,
        ];
        let full = [
            GitNetwork,
            GitExecute,
            ChatPermissionsEdit,
            ChatPermissionsFull,
        ];
        let set: Vec<_> = match self {
            Self::View => view.to_vec(),
            Self::Work => [&view[..], &work].concat(),
            Self::Full => [&view[..], &work, &full].concat(),
            Self::Custom => return None,
        };
        Some(CapabilitySet::try_from(set).expect("presets are dependency-closed"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairAccessWire {
    pub preset: AccessPreset,
    pub capabilities: CapabilitySet,
}
/// One access direction: what the viewing device may do on the sharing Host. A named preset
/// always carries exactly its capabilities; `custom` carries any non-empty closed set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "PairAccessWire", into = "PairAccessWire")]
pub struct PairAccess(PairAccessWire);
impl TryFrom<PairAccessWire> for PairAccess {
    type Error = &'static str;
    fn try_from(wire: PairAccessWire) -> Result<Self, Self::Error> {
        match wire.preset.capabilities() {
            Some(expected) if expected != wire.capabilities => Err("preset capability mismatch"),
            None if !wire.capabilities.contains(Capability::WorkspaceRead) => {
                Err("empty custom access")
            }
            _ => Ok(Self(wire)),
        }
    }
}
impl From<PairAccess> for PairAccessWire {
    fn from(access: PairAccess) -> Self {
        access.0
    }
}
impl PairAccess {
    pub fn preset(preset: AccessPreset) -> Option<Self> {
        Some(Self(PairAccessWire {
            preset,
            capabilities: preset.capabilities()?,
        }))
    }
    pub fn custom(capabilities: CapabilitySet) -> Result<Self, &'static str> {
        PairAccessWire {
            preset: AccessPreset::Custom,
            capabilities,
        }
        .try_into()
    }
    pub fn kind(&self) -> AccessPreset {
        self.0.preset
    }
    pub fn capabilities(&self) -> &CapabilitySet {
        &self.0.capabilities
    }
    /// The Host chat level this access implies (view → off, work → send, full → full).
    pub fn chat_level(&self) -> ChatLevel {
        let caps = &self.0.capabilities;
        if caps.contains(Capability::ChatPermissionsFull) {
            ChatLevel::Full
        } else if caps.contains(Capability::ChatPermissionsEdit) {
            ChatLevel::Edit
        } else if caps.contains(Capability::ChatSend) {
            ChatLevel::Send
        } else {
            ChatLevel::Off
        }
    }
}

bounded_number!(PairSlot, 1, 2);
impl PairSlot {
    /// Slot 1 shares (it redeems the code), slot 2 views (it created the code).
    pub const SHARER: Self = Self(1);
    pub const VIEWER: Self = Self(2);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PairMemberKind {
    Desktop,
    /// Remote Host CLI (`lomiremote`): shares only.
    Host,
    Mobile,
    Web,
}
impl PairMemberKind {
    pub fn can_share(self) -> bool {
        matches!(self, Self::Desktop | Self::Host)
    }
    pub fn can_view(self) -> bool {
        !matches!(self, Self::Host)
    }
    /// The code is always shown by a viewing device (`creator`) and typed on a sharing one
    /// (`redeemer`).
    pub fn may_pair(creator: Self, redeemer: Self) -> bool {
        creator.can_view() && redeemer.can_share()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PairRevokedBy {
    /// A member device or Host disconnected (also after a failed key confirmation).
    Device,
    /// The account owner on auth.lomi.dev.
    Account,
    /// A member signed out, was removed or its authorization was revoked.
    Signout,
    /// A web member was unused for 30 days (D3).
    Expiry,
}

// ---- HTTP (auth-app `/remote/...`) ----

// CPace exchange of the viewer (docs/specs/pairing.md §5.4): `sid` 16 bytes, `ya` 32 bytes.
dto!(PairCodeCreateParams {
    sid: PairSidHex,
    ya: PairPointHex,
    name: DeviceDisplayName,
    // Only a desktop viewer with an embedded Host identity.
    host_id: Option<HostId>
});
dto!(PairCodeCreateResult {
    expires_at: DecimalU64
});
bounded_number!(PairExchange, 1, 3);
// Next exchange for the same code after a failed key confirmation (`PUT /pair/codes`).
dto!(PairCodeExchangeParams {
    sid: PairSidHex,
    ya: PairPointHex
});
dto!(PairCodeExchangeResult {
    exchange: PairExchange,
    expires_at: DecimalU64
});
dto!(PairCodeCancelResult { cancelled: bool });
// The viewer as the server knows it, for the sharer's transcript.
dto!(PairOpenViewer {
    kind: PairMemberKind,
    name: DeviceDisplayName,
    device_id: Option<DeviceId>,
    host_id: Option<HostId>,
    device_fingerprint: Option<IdentityFingerprintHex>,
    host_fingerprint: Option<IdentityFingerprintHex>
});
// The sharer's Host fetches the open exchange of the typed code (`POST /pair/codes/open`).
dto!(PairCodeOpenResult {
    sid: PairSidHex,
    ya: PairPointHex,
    pair_id: PairId,
    exchange: PairExchange,
    viewer: PairOpenViewer
});
// The sharer's CPace answer `yb` and `hostConfirm` for the opened exchange.
dto!(PairRedeemParams {
    sid: PairSidHex,
    yb: PairPointHex,
    host_confirm: PairConfirmHex,
    name: DeviceDisplayName,
    // The sharer desktop's own `remote_device`; None on the CLI.
    device_id: Option<DeviceId>
});
dto!(PairMemberRecord {
    slot: PairSlot,
    kind: PairMemberKind,
    name: DeviceDisplayName,
    device_id: Option<DeviceId>,
    host_id: Option<HostId>,
    device_fingerprint: Option<IdentityFingerprintHex>,
    host_fingerprint: Option<IdentityFingerprintHex>,
    last_seen_at: Option<DecimalU64>
});
dto!(PairAccessRecord {
    from_slot: PairSlot,
    to_slot: PairSlot,
    access: PairAccess,
    version: DecimalU64,
    updated_at: DecimalU64
});
dto!(PairRecord {
    pair_id: PairId,
    epoch: DecimalU64,
    created_at: DecimalU64,
    you: Option<PairSlot>,
    members: BoundedList<PairMemberRecord, 2>,
    access: BoundedList<PairAccessRecord, 2>
});
dto!(PairRedeemResult { pair: PairRecord });
// The viewer verified `hostConfirm` and proves the same key (`POST /pair/confirm`).
dto!(PairConfirmParams {
    pair_id: PairId,
    device_confirm: PairConfirmHex
});
dto!(PairConfirmResult { confirmed: bool });
dto!(PairGetResult { pair: Option<PairRecord> });
dto!(PairAccessPutParams {
    to_slot: PairSlot,
    access: Option<PairAccess>,
    version: DecimalU64
});
dto!(PairAccessPutResult {
    epoch: DecimalU64,
    access: Option<PairAccessRecord>
});
dto!(PairDeleteResult { revoked: bool });
dto!(DeviceRenameParams {
    name: DeviceDisplayName
});
dto!(DeviceRenameResult {
    device_id: DeviceId,
    name: DeviceDisplayName
});
dto!(SessionPairPeer {
    slot: PairSlot,
    kind: PairMemberKind,
    name: DeviceDisplayName,
    last_seen_at: Option<DecimalU64>
});
// `pair` in `POST /remote/session`.
dto!(SessionPairSummary {
    pair_id: PairId,
    epoch: DecimalU64,
    you: PairSlot,
    partner: SessionPairPeer
});
// Fields added to every `hosts[]` entry of `POST /remote/session` (only the partner's Host,
// only while it grants access to the caller).
dto!(SessionPairHost {
    name: DeviceDisplayName,
    kind: PairMemberKind,
    preset: AccessPreset,
    capabilities: CapabilitySet
});

// ---- Relay feed EVENT `data` (authorization_event → relay link) ----

// To the viewer device (slot 2, with the exchange `sid`, `yb` and `hostConfirm`) and to each
// member Host (`you` is its slot, no key material).
dto!(PairCreatedEvent {
    seq: DecimalU64,
    pair_id: PairId,
    epoch: DecimalU64,
    you: PairSlot,
    partner: PairMemberRecord,
    sid: Option<PairSidHex>,
    yb: Option<PairPointHex>,
    host_confirm: Option<PairConfirmHex>
});
// To the sharer's Host (slot 1) once the viewer sent its key confirmation.
dto!(PairConfirmedEvent {
    seq: DecimalU64,
    pair_id: PairId,
    device_confirm: PairConfirmHex
});
// To both member Hosts and member devices; the relay closes their circuits (1008).
dto!(PairRevokedEvent {
    seq: DecimalU64,
    pair_id: PairId,
    epoch: DecimalU64,
    revoked_by: PairRevokedBy
});
// To both member Hosts; the viewing device gets `inventory.changed`.
dto!(PairAccessChangedEvent {
    seq: DecimalU64,
    pair_id: PairId,
    epoch: DecimalU64,
    from_slot: PairSlot,
    to_slot: PairSlot,
    access: Option<PairAccess>,
    version: DecimalU64
});

// ---- Tunnel RPC (D6 variant B) ----

dto!(WorkspaceRecentParams {});
dto!(RecentWorkspace {
    recent_id: RecentWorkspaceId,
    name: DisplayText,
    last_opened_at: DecimalU64,
    // Set while the workspace is open on the Host.
    workspace_id: Option<WorkspaceId>
});
dto!(WorkspaceRecentResult {
    entries: BoundedList<RecentWorkspace, MAX_RECENT_WORKSPACES>
});
dto!(WorkspaceOpenParams {
    recent_id: RecentWorkspaceId
});
// `workspaceId` is known at once on a CLI Host; the desktop opens asynchronously and the
// workspace arrives on the `directory` stream.
dto!(WorkspaceOpenResult {
    recent_id: RecentWorkspaceId,
    workspace_id: Option<WorkspaceId>
});

// ---- Local IPC (desktop app / CLI ↔ Host) ----

dto!(LocalPairDevice {
    device_id: DeviceId,
    fingerprint: IdentityFingerprintHex
});
// The sharer redeems the viewer's code and chooses the access in the same step.
dto!(LocalPairRedeem {
    code: PairCode,
    access: PairAccess,
    name: DeviceDisplayName,
    // The desktop's own `remote_device` (None on the CLI): bound into the key confirmation transcript.
    device: Option<LocalPairDevice>,
    operator_intent: Confirmed
});
// Desktop viewer only: the partner identity it verified with `hostConfirm`, so its own Host
// can later share back (reverse access) without trusting the server.
dto!(LocalPairTrust {
    pair_id: PairId,
    partner_device_fingerprint: IdentityFingerprintHex,
    partner_host_fingerprint: IdentityFingerprintHex,
    operator_intent: Confirmed
});
// `None` turns this Host's access for the partner off.
dto!(LocalPairAccessSet {
    access: Option<PairAccess>,
    operator_intent: Confirmed
});
dto!(PairPeer {
    slot: PairSlot,
    kind: PairMemberKind,
    name: DeviceDisplayName,
    last_seen_at: Option<DecimalU64>
});
dto!(PairView {
    pair_id: PairId,
    epoch: DecimalU64,
    me: PairPeer,
    partner: PairPeer,
    // This Host → partner (the Host's own record, the source of truth).
    outgoing: Option<PairAccess>,
    // Partner → this device (server mirror).
    incoming: Option<PairAccess>,
    // Verified by the key confirmation; None until verified.
    partner_device_fingerprint: Option<IdentityFingerprintHex>,
    partner_host_fingerprint: Option<IdentityFingerprintHex>,
    // Sharer: waiting for the viewer's key confirmation; `outgoing` stays None until then.
    awaiting_confirm: bool
});
// This Host's own identity, so a desktop can name it in `POST /remote/pair/codes`.
dto!(PairHostIdentity {
    host_id: HostId,
    fingerprint: IdentityFingerprintHex
});
dto!(PairStatus {
    pair: Option<PairView>,
    // None until the Host is signed in with its identity ready.
    host: Option<PairHostIdentity>
});
dto!(LocalWorkspaceOpenRequest {
    recent_id: RecentWorkspaceId,
    name: LocalProjectName,
    root_path: LocalRootPath,
    by: DeviceDisplayName
});
/// Host → local client events after `host.events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", content = "data", deny_unknown_fields)]
pub enum LocalHostEvent {
    #[serde(rename = "pair.changed")]
    PairChanged(Box<PairStatus>),
    /// The partner called `workspace.open`: the desktop opens it like a local one.
    #[serde(rename = "workspace.open")]
    WorkspaceOpen(LocalWorkspaceOpenRequest),
}

// ---- Tunnel `directory` stream ----

/// Sent by the Host right after the `Snapshot` and whenever this device's access changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessChanged {
    pub seq: u64,
    pub access: PairAccess,
}

#[cfg(test)]
mod tests {
    use super::*;
    use Capability::*;

    fn names(preset: AccessPreset) -> Vec<String> {
        let set = preset.capabilities().unwrap();
        let list: Vec<Capability> = set.into();
        list.iter()
            .map(|c| {
                serde_json::to_value(c)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn presets_map_to_the_spec_table() {
        assert_eq!(
            names(AccessPreset::View),
            [
                "workspace.read",
                "terminal.observe",
                "files.read",
                "git.read",
                "chat.read"
            ]
        );
        let work = names(AccessPreset::Work);
        for c in [
            "terminal.control",
            "terminal.manage",
            "files.write",
            "git.write",
            "chat.send",
            "workspace.open",
        ] {
            assert!(work.contains(&c.to_owned()), "{c}");
        }
        assert_eq!(work.len(), 11);
        assert_eq!(names(AccessPreset::Full).len(), Capability::ALL.len());
        assert!(AccessPreset::Custom.capabilities().is_none());
        assert!(
            !AccessPreset::View
                .capabilities()
                .unwrap()
                .contains(WorkspaceOpen)
        );
    }

    #[test]
    fn chat_level_follows_the_preset() {
        let level = |p| PairAccess::preset(p).unwrap().chat_level();
        assert_eq!(level(AccessPreset::View), ChatLevel::Off);
        assert_eq!(level(AccessPreset::Work), ChatLevel::Send);
        assert_eq!(level(AccessPreset::Full), ChatLevel::Full);
    }

    #[test]
    fn access_rejects_a_preset_with_other_capabilities() {
        let bad = serde_json::json!({"preset": "view", "capabilities": ["workspace.read"]});
        assert!(serde_json::from_value::<PairAccess>(bad).is_err());
        let empty = serde_json::json!({"preset": "custom", "capabilities": []});
        assert!(serde_json::from_value::<PairAccess>(empty).is_err());
        let custom = serde_json::json!({"preset": "custom", "capabilities": ["workspace.read", "files.read"]});
        let access: PairAccess = serde_json::from_value(custom.clone()).unwrap();
        assert_eq!(serde_json::to_value(&access).unwrap(), custom);
        let work = PairAccess::preset(AccessPreset::Work).unwrap();
        let back: PairAccess =
            serde_json::from_value(serde_json::to_value(&work).unwrap()).unwrap();
        assert_eq!(back, work);
    }

    #[test]
    fn only_a_viewing_device_shows_the_code() {
        use PairMemberKind::*;
        for (creator, redeemer, ok) in [
            (Desktop, Desktop, true),
            (Mobile, Desktop, true),
            (Web, Desktop, true),
            (Desktop, Host, true),
            (Mobile, Host, true),
            (Web, Host, true),
            (Host, Host, false),
            (Host, Desktop, false),
            (Desktop, Mobile, false),
            (Mobile, Web, false),
            (Web, Mobile, false),
        ] {
            assert_eq!(
                PairMemberKind::may_pair(creator, redeemer),
                ok,
                "{creator:?}->{redeemer:?}"
            );
        }
    }

    #[test]
    fn code_and_names_validate() {
        let code = PairCode::try_from("K7Q4M2XD".to_owned()).unwrap();
        assert_eq!(code.display(), "K7Q4-M2XD");
        assert_eq!(format!("{code:?}"), "PairCode([REDACTED])");
        for bad in ["K7Q4-M2XD", "k7q4m2xd", "K7Q4M2XU", "K7Q4M2X", "K7Q4M2XDO"] {
            assert!(PairCode::try_from(bad.to_owned()).is_err(), "{bad}");
        }
        assert!(DeviceDisplayName::try_from("woro-macbook".to_owned()).is_ok());
        assert!(DeviceDisplayName::try_from("Przeglądarka · Safari".to_owned()).is_ok());
        for bad in ["", " lead", "trail ", "a\tb", "a\nb", &"x".repeat(41)] {
            assert!(
                DeviceDisplayName::try_from(bad.to_owned()).is_err(),
                "{bad:?}"
            );
        }
        assert!(DeviceDisplayName::try_from("ż".repeat(40)).is_ok());
    }

    #[test]
    fn workspace_methods_need_workspace_open() {
        for method in ["workspace.recent", "workspace.open"] {
            assert_eq!(
                required_capabilities(method),
                Some(&[WorkspaceRead, WorkspaceOpen][..])
            );
            let view = AccessPreset::View.capabilities().unwrap();
            assert_eq!(view.authorize(method, false), Err("SCOPE_DENIED"));
            assert!(
                AccessPreset::Work
                    .capabilities()
                    .unwrap()
                    .authorize(method, false)
                    .is_ok()
            );
        }
        assert!(!CapabilitySet::control_with_workspace_tools().contains(WorkspaceOpen));
    }
}
