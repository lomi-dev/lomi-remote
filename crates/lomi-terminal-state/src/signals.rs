//! Agent signals a CLI writes to its terminal, kept on the Host where the raw PTY bytes are.
//! The desktop parses the same OSC sequences in xterm for local terminals; a remote client
//! only sees the grid, so the Host keeps the last activity reports and counts notifications
//! (their text is never kept). Clients validate the values again with their own parsers.

/// A kept OSC 7501 status (`state`, `app`, `kind`), at most this long.
const MAX_STATUS: usize = 256;
/// Lomi's own CLI hooks print `notify;Lomi;<cli>;<signal>`.
const HOOK_NOTIFY: &str = "notify;Lomi;";
/// A program asks whether the terminal knows OSC 7501. Without the answer most CLIs that can
/// report their state (Claude Code, Antigravity, Grok, Pi, Vibe) stay silent.
pub(crate) const STATUS_QUERY: &str = "7501;?";
pub(crate) const STATUS_REPLY: &str = "\x1b]7501;?\x1b\\";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentSignals {
    /// The last OSC 7501 status (`state=...`) without its texts; `None` after `state=clear`.
    pub status: Option<String>,
    /// The last activity report: an OSC 9;4 progress (`9;4;...`) or a Lomi hook notify
    /// (`777;notify;Lomi;<cli>;...`), with its OSC number.
    pub signal: Option<String>,
    /// Counts `signal` reports, so a repeated one is seen again.
    pub signal_seq: u32,
    /// Counts freeform OSC 9 notifications.
    pub notices: u32,
}

impl AgentSignals {
    /// Applies one OSC body (`<number>;<payload>`).
    pub(crate) fn observe(&mut self, report: &str) {
        let Some((command, payload)) = report.split_once(';') else {
            return;
        };
        match command {
            "7501" => {
                if let Some(status) = root_status(payload) {
                    self.status = (status != "state=clear").then_some(status);
                }
            }
            "9" if payload.starts_with("4;") && payload.len() <= 32 => self.signal(report),
            // OSC 9;<digit>;... are other ConEmu commands, never a notification (as on the desktop).
            "9" if !payload.is_empty()
                && !(payload.as_bytes()[0].is_ascii_digit()
                    && payload.as_bytes().get(1) == Some(&b';')) =>
            {
                self.notices = self.notices.wrapping_add(1);
            }
            "777" if payload.starts_with(HOOK_NOTIFY) && payload.len() <= 64 => self.signal(report),
            _ => {}
        }
    }

    fn signal(&mut self, report: &str) {
        self.signal = Some(report.to_owned());
        self.signal_seq = self.signal_seq.wrapping_add(1);
    }
}

/// The `state`, `app` and `kind` fields of an OSC 7501 record, never its title or message.
/// As the protocol asks, malformed pairs are skipped and the last value of a key wins.
/// `None` without a state and for a record with an `id`: a sub-task, not the CLI's turn.
fn root_status(payload: &str) -> Option<String> {
    let (mut state, mut app, mut kind) = (None, None, None);
    for (key, value) in payload.split(':').filter_map(|pair| pair.split_once('=')) {
        match key {
            "id" if !value.is_empty() => return None,
            "state" => state = Some(value),
            "app" => app = Some(value),
            "kind" => kind = Some(value),
            _ => {}
        }
    }
    let mut status = format!("state={}", state?);
    for (key, value) in [("app", app), ("kind", kind)] {
        if let Some(value) = value {
            status.push_str(&format!(":{key}={value}"));
        }
    }
    (status.len() <= MAX_STATUS).then_some(status)
}

/// A leading braille spinner frame in the title: the CLI reports it is working (the
/// desktop's `titleBusy`).
pub(crate) fn title_busy(title: &str) -> bool {
    let title: String = title.chars().filter(|c| !c.is_control()).collect();
    let mut chars = title.trim().chars();
    chars.next().is_some_and(|c| "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(c))
        && chars.next().is_none_or(char::is_whitespace)
}

/// Gemini CLI reports no OSC 7501 status but marks its state in the title.
pub(crate) fn title_status(title: &str) -> Option<&'static str> {
    let mut chars = title.trim().chars();
    let mark = chars.next()?;
    if !chars.next().is_none_or(char::is_whitespace) {
        return None;
    }
    match mark {
        '✦' => Some("state=working:app=gemini"),
        '✋' => Some("state=blocked:app=gemini:kind=permission"),
        '◇' => Some("state=done:app=gemini"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TerminalState;

    #[test]
    fn osc_reports_become_status_signal_and_notice_counts() {
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        state
            .feed(b"\x1b]7501;state=working:app=codex\x07\x1b]9;Done here\x1b\\")
            .unwrap();
        let s = state.agent_signals();
        assert_eq!(s.status.as_deref(), Some("state=working:app=codex"));
        assert_eq!((s.signal.as_deref(), s.notices), (None, 1));
        // Split across chunks, 8-bit ST, a progress and a Claude notify.
        state.feed(b"\x1b]777;notify;Lomi;cla").unwrap();
        state.feed(b"ude;attention\x07\x1b]9;4;1;50\x07").unwrap();
        let s = state.agent_signals().clone();
        assert_eq!((s.signal.as_deref(), s.signal_seq), (Some("9;4;1;50"), 2));
        state
            .feed(b"\x1b]7501;state=clear\x07\x1b]9;4;0\x07\x1b]9;1;x\x07\x1b]9;\x07")
            .unwrap();
        let s = state.agent_signals();
        assert_eq!(s.status, None);
        assert_eq!(
            (s.signal.as_deref(), s.signal_seq, s.notices),
            (Some("9;4;0"), 3, 1)
        );
    }

    #[test]
    fn any_cli_may_report_and_no_text_is_kept() {
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        state
            .feed(b"\x1b]7501;app=crush:state=blocked:kind=permission:progress=40:msg=c2VjcmV0\x07")
            .unwrap();
        state
            .feed(b"\x1b]7501;state=working:app=crush:id=agent-2\x07\x1b]777;notify;Lomi;goose;finished\x07")
            .unwrap();
        let s = state.agent_signals();
        assert_eq!(
            s.status.as_deref(),
            Some("state=blocked:app=crush:kind=permission")
        );
        assert_eq!(s.signal.as_deref(), Some("777;notify;Lomi;goose;finished"));
    }

    #[test]
    fn foreign_or_malformed_reports_are_ignored() {
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        state
            .feed(b"\x1b]777;notify;Other;x\x07\x1b]7501;nope\x07\x1b]9;a\x01b\x07\x1b]99;x\x07")
            .unwrap();
        state
            .feed(format!("\x1b]7501;state={}\x07", "w".repeat(300)).as_bytes())
            .unwrap();
        assert_eq!(*state.agent_signals(), AgentSignals::default());
    }

    #[test]
    fn spinner_titles_are_busy() {
        assert!(title_busy("⠙ Fix the parser"));
        assert!(title_busy(" ⠋"));
        assert!(!title_busy("⠙x"));
        assert!(!title_busy("✳ Claude Code"));
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        assert!(!state.agent_busy());
        state.feed("\x1b]2;⠹ Working\x07".as_bytes()).unwrap();
        assert!(state.agent_busy());
    }

    #[test]
    fn gemini_reports_through_its_title() {
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        let mut at = |title: &str| {
            state
                .feed(format!("\x1b]0;{title}\x07").as_bytes())
                .unwrap();
            state.agent_title_status()
        };
        assert_eq!(at("✦  Working… (lomi)"), Some("state=working:app=gemini"));
        assert_eq!(
            at("✋  Action Required (lomi)"),
            Some("state=blocked:app=gemini:kind=permission")
        );
        assert_eq!(at("◇  Ready (lomi)"), Some("state=done:app=gemini"));
        assert_eq!(at("✦star"), None);
    }

    #[test]
    fn the_status_query_is_answered_once_and_is_no_report() {
        let mut state = TerminalState::new(4, 20, 0).unwrap();
        state.feed(b"\x1b]7501;?\x1b\\").unwrap();
        assert_eq!(state.take_replies(), ["\x1b]7501;?\x1b\\"]);
        assert_eq!(state.agent_signals(), &AgentSignals::default());
        // Last value wins and a broken pair does not lose the report.
        state
            .feed(b"\x1b]7501;state=working:app=pi:broken:state=done\x07")
            .unwrap();
        assert_eq!(
            state.agent_signals().status.as_deref(),
            Some("state=done:app=pi")
        );
        assert!(state.take_replies().is_empty());
    }
}
