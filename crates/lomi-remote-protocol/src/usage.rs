//! `cli.usage`: the Host's CLI account quota for the CLIs a workspace runs.
//! Reports carry REMAINING quota only, in permille, and an opaque per-Host-run account
//! key for grouping; never a credential, a path or an endpoint.
use crate::rpc::{BoundedList, DisplayText, bounded_number, dto, text_type};
use crate::{DecimalU64, WorkspaceContext};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// A CLI agent the Host can recognize in a terminal or run for a chat.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum CliId {
    Codex,
    Agy,
    Claude,
    Gemini,
    Copilot,
    Opencode,
    Openclaw,
    Hermes,
    Pi,
    Kilo,
    Qwen,
    Kiro,
    Vibe,
    Kimi,
    Grok,
    Dsh,
    Openhands,
    Cline,
    Goose,
    Aider,
    Codewhale,
    Continue,
    Reasonix,
    Crush,
    Codebuff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CliUsageStatus {
    Ready,
    Unauthenticated,
    Unsupported,
    Error,
    RateLimited,
}

// Remaining quota in tenths of a percent: 0 is exhausted, 1000 fully available.
bounded_number!(UsagePermille, 0, 1000);
// Keyed HMAC of the account identity, random per Host run: groups, never identifies.
text_type!(UsageAccountKey, 128, true);

dto!(CliUsageWindow {
    label: DisplayText,
    remaining_permille: Option<UsagePermille>,
    resets_at_ms: Option<DecimalU64>,
    window_seconds: Option<DecimalU64>
});
// One CLI session (a terminal process or a chat CLI) and its account's quota.
dto!(CliUsageReport {
    cli: CliId,
    account_key: Option<UsageAccountKey>,
    status: CliUsageStatus,
    windows: BoundedList<CliUsageWindow, 32>,
    updated_ms: Option<DecimalU64>,
    retry_at_ms: Option<DecimalU64>,
    message: Option<DisplayText>,
    // The Host terminal the CLI runs in; `None` for a chat CLI.
    pane_id: Option<crate::PaneId>
});
// `clis`: CLIs of chat panes the device shows for this workspace; the Host adds the CLIs
// running in the workspace's terminals and its running chat turns.
dto!(CliUsageParams {
    context: WorkspaceContext,
    clis: BoundedList<CliId, 32>
});
dto!(CliUsageResult {
    reports: BoundedList<CliUsageReport, 64>
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Capability;
    use serde_json::json;

    #[test]
    fn usage_needs_only_workspace_read() {
        assert_eq!(
            crate::required_capabilities("cli.usage"),
            Some(&[Capability::WorkspaceRead][..])
        );
    }

    #[test]
    fn reports_reject_fractions_unknown_clis_and_out_of_range_quota() {
        let window = |permille| json!({"label":"5-hour","remainingPermille":permille,"resetsAtMs":"1","windowSeconds":"18000"});
        let report = |cli, permille| json!({"cli":cli,"accountKey":"ab12","status":"ready","windows":[window(permille)],"updatedMs":"5","retryAtMs":null,"message":null});
        let ok: CliUsageReport = serde_json::from_value(report("claude", json!(1000))).unwrap();
        assert_eq!(
            ok.windows.0[0].remaining_permille,
            Some(UsagePermille(1000))
        );
        assert!(serde_json::from_value::<CliUsageReport>(report("claude", json!(1001))).is_err());
        assert!(serde_json::from_value::<CliUsageReport>(report("claude", json!(12.5))).is_err());
        assert!(serde_json::from_value::<CliUsageReport>(report("cursor", json!(5))).is_err());
        let status = serde_json::to_value(CliUsageStatus::RateLimited).unwrap();
        assert_eq!(status, json!("rate-limited"));
    }
}
