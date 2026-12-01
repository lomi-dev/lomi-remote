//! `cli.usage`: the Host machine's CLI account quota for the CLIs a workspace runs.
//! The shared `lomi-cli-usage` readers do the work, exactly as on the desktop: no-UI
//! credential reads, bounded provider requests and a short scoped cache. Only normalized,
//! remaining-quota reports leave the Host; credentials and paths never do.
use super::remote_terminal::fault;
#[cfg(unix)]
use lomi_cli_usage::process::process_in_group;
use lomi_cli_usage::{
    CliUsage, UsageEntry, UsageStatus, UsageTarget, UsageTargets,
    process::{TitleCli, TitleProcess},
};
use lomi_remote_protocol::{
    CliId, CliUsageReport, CliUsageResult, CliUsageStatus, CliUsageWindow, DecimalU64, ErrorCode,
    PaneId, RemoteError, TerminalSessionId, UsageAccountKey, UsagePermille,
    rpc::{BoundedList, DisplayText, TerminalLayout, WorkspaceState},
    tunnel::DirectoryAgent,
};
use lomi_terminal::TerminalService;
use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Instant,
};

const MAX_REPORTS: usize = 64;

/// Terminal targets are `terminal:<index into sessions>`; chat targets `chat:<cli>`, pid 0.
struct HostTargets {
    terminals: Arc<TerminalService>,
    sessions: Vec<(PaneId, TerminalSessionId)>,
}

impl HostTargets {
    #[cfg(unix)]
    fn cli_in(&self, session: TerminalSessionId) -> Option<TitleProcess> {
        process_in_group(self.terminals.foreground_process_group(session).ok()??)
    }
    // Windows terminals expose no foreground process group to identify the CLI.
    #[cfg(not(unix))]
    fn cli_in(&self, _session: TerminalSessionId) -> Option<TitleProcess> {
        None
    }
}

impl UsageTargets for HostTargets {
    fn is_current(&self, id: &str, process: TitleProcess) -> bool {
        id.strip_prefix("terminal:")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| self.sessions.get(index))
            .is_some_and(|(_, session)| self.cli_in(*session) == Some(process))
    }
    fn chat_executable(&self, cli: TitleCli) -> Option<PathBuf> {
        lomi_chat::cli_bin::resolve(wire(&cli)?.as_str())
    }
}

/// The lowercase wire name both enums share.
fn wire<T: serde::Serialize>(value: &T) -> Option<String> {
    serde_json::to_value(value)
        .ok()?
        .as_str()
        .map(str::to_owned)
}
fn convert<T: serde::Serialize, U: serde::de::DeserializeOwned>(value: &T) -> Option<U> {
    serde_json::from_value(serde_json::to_value(value).ok()?).ok()
}

fn sessions(state: &WorkspaceState) -> Vec<(PaneId, TerminalSessionId)> {
    let mut found = Vec::new();
    let mut pending: Vec<&TerminalLayout> = state.tabs.0.iter().map(|tab| &tab.layout).collect();
    while let Some(node) = pending.pop() {
        match node {
            TerminalLayout::Pane { pane } => {
                found.extend(pane.session.as_ref().map(|s| (pane.pane_id, s.session_id)))
            }
            TerminalLayout::Split { first, second, .. } => pending.extend([&**first, &**second]),
        }
    }
    found
}

/// Usage targets: one per terminal running a recognized CLI, then one chat target per
/// requested or running chat CLI that no terminal already covers (as the desktop does).
fn targets(
    terminals: Arc<TerminalService>,
    state: &WorkspaceState,
    chats: impl IntoIterator<Item = CliId>,
) -> (Arc<dyn UsageTargets>, Vec<UsageTarget>) {
    let host = HostTargets {
        terminals,
        sessions: sessions(state),
    };
    let mut list = Vec::new();
    for (index, (_, session)) in host.sessions.iter().enumerate() {
        if let Some(process) = host.cli_in(*session) {
            list.push(UsageTarget {
                id: format!("terminal:{index}"),
                process,
            });
        }
    }
    let mut chats: Vec<TitleCli> = chats.into_iter().filter_map(|cli| convert(&cli)).collect();
    chats.sort_by_key(wire);
    chats.dedup();
    for cli in chats {
        if list.iter().any(|target| target.process.cli == cli) {
            continue;
        }
        let Some(name) = wire(&cli) else { continue };
        list.push(UsageTarget {
            id: format!("chat:{name}"),
            process: TitleProcess { cli, pid: 0 },
        });
    }
    list.truncate(MAX_REPORTS);
    (Arc::new(host), list)
}

/// The directory's view of a terminal's CLI: the recognized foreground CLI (as `cli.usage`
/// finds it) and the OSC reports the session kept. `None` when there is neither.
#[cfg(not(unix))]
pub(super) fn terminal_agent(
    _terminals: &TerminalService,
    _session: TerminalSessionId,
) -> Option<DirectoryAgent> {
    None
}

#[cfg(unix)]
pub(super) fn terminal_agent(
    terminals: &TerminalService,
    session: TerminalSessionId,
) -> Option<DirectoryAgent> {
    let context = terminals.agent(session).ok()?;
    let cli = context
        .foreground_group
        .and_then(process_in_group)
        .and_then(|process| convert(&process.cli));
    agent_entry(cli, context)
}

#[cfg_attr(not(unix), allow(dead_code))]
fn agent_entry(cli: Option<CliId>, context: lomi_terminal::AgentContext) -> Option<DirectoryAgent> {
    let signals = context.signals;
    let text = |value: Option<String>| value.and_then(|v| DisplayText::try_from(v).ok());
    let agent = DirectoryAgent {
        cli,
        busy: context.busy,
        status: text(signals.status),
        signal: text(signals.signal),
        signal_seq: signals.signal_seq,
        notices: signals.notices,
    };
    let idle = agent.cli.is_none()
        && agent.status.is_none()
        && agent.signal.is_none()
        && agent.signal_seq == 0
        && agent.notices == 0;
    (!idle).then_some(agent)
}

fn decimal(value: Option<i64>) -> Option<DecimalU64> {
    u64::try_from(value?).ok().map(DecimalU64)
}
fn text(value: Option<String>) -> Option<DisplayText> {
    DisplayText::try_from(value?).ok()
}

fn report(entry: UsageEntry, pane_id: Option<PaneId>) -> Option<CliUsageReport> {
    let windows = entry
        .windows
        .into_iter()
        .filter_map(|window| {
            Some(CliUsageWindow {
                label: DisplayText::try_from(window.label).ok()?,
                remaining_permille: window
                    .remaining_percent
                    .filter(|value| value.is_finite())
                    .map(|value| UsagePermille((value * 10.0).round().clamp(0.0, 1000.0) as u32)),
                resets_at_ms: decimal(window.resets_at),
                window_seconds: decimal(window.window_seconds),
            })
        })
        .take(32)
        .collect();
    Some(CliUsageReport {
        cli: convert(&entry.process.cli)?,
        account_key: entry
            .account_key
            .and_then(|key| UsageAccountKey::try_from(key).ok()),
        status: match entry.status {
            UsageStatus::Ready => CliUsageStatus::Ready,
            UsageStatus::Unauthenticated => CliUsageStatus::Unauthenticated,
            UsageStatus::KeychainAccessRequired => CliUsageStatus::KeychainAccessRequired,
            UsageStatus::Unsupported => CliUsageStatus::Unsupported,
            UsageStatus::Error => CliUsageStatus::Error,
            UsageStatus::RateLimited => CliUsageStatus::RateLimited,
        },
        windows: BoundedList(windows),
        updated_ms: decimal(entry.updated_at),
        retry_at_ms: decimal(entry.retry_at),
        message: text(entry.message),
        pane_id,
    })
}

/// One small runtime for every usage check: the HTTP client's pool lives on it.
fn runtime() -> Option<&'static (tokio::runtime::Handle, CliUsage)> {
    static RUNTIME: OnceLock<Option<(tokio::runtime::Handle, CliUsage)>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            let handle = runtime.handle().clone();
            std::thread::Builder::new()
                .name("lomi-cli-usage".into())
                .spawn(move || runtime.block_on(std::future::pending::<()>()))
                .ok()?;
            Some((handle, CliUsage::default()))
        })
        .as_ref()
}

pub(super) fn execute(
    terminals: Arc<TerminalService>,
    state: &WorkspaceState,
    chats: Vec<CliId>,
    deadline: Instant,
) -> Result<CliUsageResult, RemoteError> {
    let (handle, usage) = runtime().ok_or_else(|| fault(ErrorCode::ServiceUnavailable))?;
    let panes: Vec<PaneId> = sessions(state).into_iter().map(|(pane, _)| pane).collect();
    let (owner, list) = targets(terminals, state, chats);
    let (reply, answer) = std::sync::mpsc::sync_channel(1);
    handle.spawn(async move {
        let _ = reply.send(lomi_cli_usage::inspect(usage, &owner, list, false).await);
    });
    let wait = deadline.saturating_duration_since(Instant::now());
    let entries = answer
        .recv_timeout(wait)
        .map_err(|_| fault(ErrorCode::DeadlineExceeded))?
        .map_err(|_| fault(ErrorCode::InvalidArgument))?
        .entries;
    Ok(CliUsageResult {
        reports: BoundedList(
            entries
                .into_iter()
                .filter_map(|entry| {
                    let pane = entry
                        .id
                        .strip_prefix("terminal:")
                        .and_then(|index| panes.get(index.parse::<usize>().ok()?).copied());
                    report(entry, pane)
                })
                .collect(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_cli_usage::UsageWindow;

    fn entry(cli: TitleCli, percent: Option<f64>) -> UsageEntry {
        UsageEntry {
            id: "chat:claude".into(),
            process: TitleProcess { cli, pid: 0 },
            account_key: Some("ab".repeat(32)),
            status: UsageStatus::Ready,
            windows: vec![UsageWindow {
                label: "5-hour".into(),
                remaining_percent: percent,
                used: None,
                limit: None,
                unit: None,
                resets_at: Some(1_700_000_000_000),
                window_seconds: Some(18_000),
            }],
            updated_at: Some(5),
            retry_at: Some(-1),
            message: Some(String::new()),
            source: Some("Claude Code".into()),
        }
    }

    #[test]
    fn reports_carry_remaining_permille_and_nothing_private() {
        let report = report(entry(TitleCli::Claude, Some(42.36)), None).unwrap();
        assert_eq!(report.cli, CliId::Claude);
        assert_eq!(
            report.windows.0[0].remaining_permille,
            Some(UsagePermille(424))
        );
        assert_eq!(
            report.windows.0[0].resets_at_ms,
            Some(DecimalU64(1_700_000_000_000))
        );
        // A negative time and an empty message are dropped, not sent.
        assert!(report.retry_at_ms.is_none() && report.message.is_none());
        let wire = serde_json::to_value(&report).unwrap();
        assert!(wire.get("source").is_none() && wire.get("process").is_none());
        let clamped = super::report(entry(TitleCli::Codex, Some(130.0)), None).unwrap();
        assert_eq!(
            clamped.windows.0[0].remaining_permille,
            Some(UsagePermille(1000))
        );
        let unknown = super::report(entry(TitleCli::Codex, Some(f64::NAN)), None).unwrap();
        assert_eq!(unknown.windows.0[0].remaining_permille, None);
    }

    #[test]
    fn terminal_agents_carry_cli_and_reports_and_drop_idle_shells() {
        assert_eq!(
            agent_entry(None, lomi_terminal::AgentContext::default()),
            None
        );
        let context = lomi_terminal::AgentContext {
            busy: true,
            signals: lomi_terminal::AgentSignals {
                status: Some("state=blocked:app=codex:kind=question".into()),
                notices: 2,
                ..Default::default()
            },
            foreground_group: None,
        };
        let agent = agent_entry(Some(CliId::Codex), context).unwrap();
        let wire = serde_json::to_value(&agent).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"cli": "codex", "busy": true,
                "status": "state=blocked:app=codex:kind=question", "signal": null,
                "signalSeq": 0, "notices": 2})
        );
        // Counters alone keep the entry: a notification after the CLI left still counts.
        let signals = lomi_terminal::AgentSignals {
            notices: 1,
            ..Default::default()
        };
        let context = lomi_terminal::AgentContext {
            signals,
            ..Default::default()
        };
        assert!(agent_entry(None, context).is_some());
    }

    #[test]
    fn chat_targets_are_deduplicated_and_skip_clis_terminals_run() {
        let state: WorkspaceState = serde_json::from_value(serde_json::json!({
            "context": {"workspaceId":"00000000-0000-4000-8000-000000000001",
                "workspaceEpoch":"00000000-0000-4000-8000-000000000002",
                "runtimeId":"00000000-0000-4000-8000-000000000003","runtimeGeneration":"1",
                "hostAccessEpoch":"1","grantRevision":"1"},
            "domainRevision":"1","name":"w","tabs":[]
        }))
        .unwrap();
        let (_, list) = targets(
            Arc::new(TerminalService::new()),
            &state,
            [CliId::Codex, CliId::Claude, CliId::Codex],
        );
        let ids: Vec<_> = list
            .iter()
            .map(|t| (t.id.as_str(), t.process.pid))
            .collect();
        assert_eq!(ids, [("chat:claude", 0), ("chat:codex", 0)]);
    }
}
