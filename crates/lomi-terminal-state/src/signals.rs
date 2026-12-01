//! Agent signals a CLI writes to its terminal, kept on the Host where the raw PTY bytes are.
//! The desktop parses the same OSC sequences in xterm for local terminals; a remote client
//! only sees the grid, so the Host keeps the last activity reports and counts notifications
//! (their text is never kept). Clients validate the values again with their own parsers.

/// Codex's OSC 7501 lifecycle status, at most this long (as the desktop parser accepts).
const MAX_STATUS: usize = 256;
const CLAUDE_NOTIFY: &str = "notify;Lomi;claude;";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentSignals {
    /// The last OSC 7501 body (`state=...`); `None` after `state=clear`.
    pub status: Option<String>,
    /// The last activity report: an OSC 9;4 progress (`9;4;...`) or a Lomi Claude Code
    /// notify (`777;notify;Lomi;claude;...`), with its OSC number.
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
            "7501" if payload.len() <= MAX_STATUS && payload.starts_with("state=") => {
                self.status = (payload != "state=clear").then(|| payload.to_owned());
            }
            "9" if payload.starts_with("4;") && payload.len() <= 32 => self.signal(report),
            // OSC 9;<digit>;... are other ConEmu commands, never a notification (as on the desktop).
            "9" if !payload.is_empty()
                && !(payload.as_bytes()[0].is_ascii_digit()
                    && payload.as_bytes().get(1) == Some(&b';')) =>
            {
                self.notices = self.notices.wrapping_add(1);
            }
            "777" if payload.starts_with(CLAUDE_NOTIFY) && payload.len() <= 64 => {
                self.signal(report)
            }
            _ => {}
        }
    }

    fn signal(&mut self, report: &str) {
        self.signal = Some(report.to_owned());
        self.signal_seq = self.signal_seq.wrapping_add(1);
    }
}

/// A leading braille spinner frame in the title: the CLI reports it is working (the
/// desktop's `titleBusy`).
pub(crate) fn title_busy(title: &str) -> bool {
    let title: String = title.chars().filter(|c| !c.is_control()).collect();
    let mut chars = title.trim().chars();
    chars.next().is_some_and(|c| "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(c))
        && chars.next().is_none_or(char::is_whitespace)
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
}
