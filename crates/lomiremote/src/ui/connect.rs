//! "Connect a device" screen: pairing status, "I have a code" (the other device's code and the
//! access preset in one form), confirming the check value, the access and unpairing, over the
//! Host's `pair.*` calls (pairing.md §10). Same flow as `lomiremote pair|access|unpair`; the Host
//! answers each poll, nothing is pushed here.
use super::{Backend, shortcuts, theme};
use crate::pairing;
use crossterm::event::{KeyCode, KeyEvent};
use lomi_remote_crypto::pairing::parse_code;
use lomi_remote_protocol::{
    LocalPairConfirm, PairStatus,
    ipc::{LocalCall, LocalOperatorIntent, LocalResult},
    rpc::Confirmed,
};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph},
};

const LEVELS: [&str; 4] = ["view", "work", "full", "off"];

#[derive(Clone, PartialEq, Eq)]
enum Mode {
    Status,
    /// Choosing the access of the pair.
    Choose {
        index: usize,
    },
    /// The other device's code and the preset for it; no auto-submit, the preset is chosen first.
    Code {
        input: String,
        index: usize,
    },
    ConfirmUnpair,
}

pub(super) struct Connect {
    pub(super) open: bool,
    status: Option<PairStatus>,
    mode: Mode,
    message: Option<&'static str>,
}
impl Default for Connect {
    fn default() -> Self {
        Self {
            open: false,
            status: None,
            mode: Mode::Status,
            message: None,
        }
    }
}

impl Connect {
    fn apply(&mut self, result: Result<LocalResult, &'static str>, failure: &'static str) {
        match result {
            Ok(LocalResult::PairStatus(status)) => {
                self.message = None;
                self.status = Some(*status);
            }
            _ => self.message = Some(failure),
        }
    }
    pub(super) fn refresh(&mut self, backend: &mut impl Backend) {
        self.mode = Mode::Status;
        let result = backend.request(LocalCall::PairStatus {});
        self.apply(
            result,
            "Pairing is unavailable. Sign in and check the connection.",
        );
    }
    /// Called about once a second: keeps the pair current.
    pub(super) fn poll(&mut self, backend: &mut impl Backend) -> bool {
        if self.open && self.mode == Mode::Status {
            let result = backend.request(LocalCall::PairStatus {});
            self.apply(
                result,
                "Pairing is unavailable. Sign in and check the connection.",
            );
        }
        self.open
    }
    fn paired(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.pair.is_some())
    }
    fn awaiting(&self) -> Option<lomi_remote_protocol::PairId> {
        let p = self.status.as_ref()?.pair.as_ref()?;
        p.awaiting_confirm.then_some(p.pair_id)
    }
    fn close(&mut self) {
        self.open = false;
        self.mode = Mode::Status;
    }

    pub(super) fn handle_key(&mut self, key: KeyEvent, backend: &mut impl Backend) {
        match self.mode.clone() {
            Mode::ConfirmUnpair => {
                if matches!(key.code, KeyCode::Char('y') | KeyCode::Enter) {
                    let result = backend.request(LocalCall::Unpair(LocalOperatorIntent {
                        operator_intent: Confirmed::Confirmed,
                    }));
                    self.apply(result, "Disconnecting did not work. Try again.");
                }
                self.mode = Mode::Status;
            }
            Mode::Code { input, index } => match key.code {
                KeyCode::Up => {
                    self.mode = Mode::Code {
                        input,
                        index: index.saturating_sub(1),
                    }
                }
                KeyCode::Down => {
                    self.mode = Mode::Code {
                        input,
                        index: (index + 1).min(2),
                    }
                }
                KeyCode::Backspace => {
                    let mut input = input;
                    input.pop();
                    self.mode = Mode::Code { input, index };
                }
                KeyCode::Char(c) if input.len() < 16 && (c.is_ascii_alphanumeric() || c == '-') => {
                    self.mode = Mode::Code {
                        input: format!("{input}{c}"),
                        index,
                    };
                }
                KeyCode::Enter => match (parse_code(&input), pairing::preset_of(LEVELS[index])) {
                    (Some(code), Some(preset)) => {
                        self.mode = Mode::Status;
                        let result = backend.request(pairing::redeem_call(code, preset));
                        self.apply(
                            result,
                            "That did not work: the code did not match or has expired, or a device is already paired.",
                        );
                    }
                    _ => self.mode = Mode::Code { input, index },
                },
                KeyCode::Esc => self.mode = Mode::Status,
                _ => self.mode = Mode::Code { input, index },
            },
            Mode::Choose { index } => match key.code {
                KeyCode::Up => {
                    self.mode = Mode::Choose {
                        index: index.saturating_sub(1),
                    }
                }
                KeyCode::Down => {
                    self.mode = Mode::Choose {
                        index: (index + 1).min(LEVELS.len() - 1),
                    }
                }
                KeyCode::Enter => {
                    self.mode = Mode::Status;
                    if let Some(call) = pairing::access_set_call(LEVELS[index]) {
                        let result = backend.request(call);
                        self.apply(result, "That did not work. Confirm the check value first.");
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => self.mode = Mode::Status,
                _ => {}
            },
            Mode::Status => match key.code {
                KeyCode::Esc | KeyCode::Char('q' | 'i') => self.close(),
                KeyCode::Char('r') => self.refresh(backend),
                KeyCode::Char('c') if !self.paired() => {
                    self.mode = Mode::Code {
                        input: String::new(),
                        index: 1,
                    }
                }
                KeyCode::Char('y') if self.awaiting().is_some() => {
                    if let Some(pair_id) = self.awaiting() {
                        let result = backend.request(LocalCall::PairConfirm(LocalPairConfirm {
                            pair_id,
                            operator_intent: Confirmed::Confirmed,
                        }));
                        self.apply(result, "The pair could not be confirmed. Try again.");
                    }
                }
                KeyCode::Char('a') if self.paired() && self.awaiting().is_none() => {
                    self.mode = Mode::Choose { index: 1 }
                }
                KeyCode::Char('u') if self.paired() => self.mode = Mode::ConfirmUnpair,
                _ => {}
            },
        }
    }

    fn lines(&self) -> Vec<Line<'static>> {
        let plain = |t: String| Line::styled(format!(" {t}"), Style::default().fg(theme::TEXT));
        let muted = |t: String| Line::styled(format!(" {t}"), Style::default().fg(theme::MUTED));
        let mut lines = Vec::new();
        if let Some(message) = self.message {
            lines.push(Line::styled(
                format!(" {message}"),
                Style::default().fg(theme::WARNING),
            ));
        }
        let Some(status) = &self.status else {
            return lines;
        };
        for line in pairing::render(status).lines() {
            lines.push(plain(line.to_owned()));
        }
        if self.awaiting().is_some() {
            lines.push(Line::raw(""));
            lines.push(muted(
                "Compare the check value on both devices. y: codes match (grants access)."
                    .to_owned(),
            ));
            lines.push(muted(
                "u: codes differ (disconnects). Unconfirmed, the pair dissolves after 10 minutes."
                    .to_owned(),
            ));
        }
        lines
    }

    pub(super) fn draw(&self, frame: &mut Frame) {
        shortcuts::dim_frame(frame);
        let area = frame.area();
        let width = area.width.min(90);
        let height = area.height.min(34);
        let popup = Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme::BORDER))
            .style(Style::default().fg(theme::TEXT).bg(theme::SURFACE))
            .title(Span::styled(
                " Connect a device ",
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(popup);
        frame.render_widget(Clear, popup);
        frame.render_widget(block, popup);

        let mut lines = self.lines();
        let hint = match self.mode {
            Mode::Status if self.awaiting().is_some() => {
                "y codes match  u codes differ  r refresh  esc close"
            }
            Mode::Status if self.paired() => "a access  u disconnect  r refresh  esc close",
            Mode::Status => "c I have a code  r refresh  esc close",
            Mode::Choose { .. } => "up/down choose  enter confirm  esc back",
            Mode::Code { .. } => "type the code  up/down access  enter connect  esc back",
            Mode::ConfirmUnpair => "y disconnect  any other key cancels",
        };
        let picker = match &self.mode {
            Mode::Choose { index } => Some(("Access for the other device:", *index, 4)),
            Mode::Code { input, index } => {
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    format!(" Code from the other device: {input}_"),
                    Style::default()
                        .fg(theme::TEXT)
                        .add_modifier(Modifier::BOLD),
                ));
                Some(("The other device may:", *index, 3))
            }
            _ => None,
        };
        if let Some((what, index, count)) = picker {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                format!(" {what}"),
                Style::default().fg(theme::TEXT),
            ));
            let describe = |level: &str| match level {
                "view" => "view - look at workspaces, terminals, files, Git and chat",
                "work" => "work - also type, edit files, commit and chat; a terminal can do anything your account can",
                "full" => "full - also push, run Git commands, let chat edit and run code",
                _ => "off - share nothing",
            };
            for (i, level) in LEVELS.iter().enumerate().take(count) {
                let style = if i == index {
                    theme::selection_style(true)
                } else {
                    Style::default().fg(theme::TEXT)
                };
                lines.push(Line::styled(format!("  {}", describe(level)), style));
            }
        }
        if self.mode == Mode::ConfirmUnpair {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                " Disconnect this device? Its connections close now.",
                Style::default()
                    .fg(theme::WARNING)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        frame.render_widget(Paragraph::new(lines), inner);
        let hints = Rect::new(
            inner.x,
            inner.bottom().saturating_sub(1),
            inner.width,
            1.min(inner.height),
        );
        frame.render_widget(
            Paragraph::new(Line::styled(
                format!(" {hint}"),
                Style::default().fg(theme::MUTED),
            )),
            hints,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Dashboard;
    use crossterm::event::KeyModifiers;
    use lomi_remote_protocol::{AccessPreset, PairAccess};
    use ratatui::{Terminal, backend::TestBackend};

    struct Fake(Vec<LocalCall>);
    impl Backend for Fake {
        fn request(&mut self, call: LocalCall) -> Result<LocalResult, &'static str> {
            self.0.push(call);
            Ok(LocalResult::PairStatus(Box::new(PairStatus {
                pair: None,
                host: None,
            })))
        }
    }
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn the_screen_redeems_the_typed_code_with_the_chosen_preset() {
        let mut dashboard = Dashboard::default();
        let mut backend = Fake(Vec::new());
        dashboard.dispatch_key(key(KeyCode::Char('i')), &mut backend);
        assert!(dashboard.connect.open);
        dashboard.dispatch_key(key(KeyCode::Char('c')), &mut backend);
        for c in "k7q4-m2xd".chars() {
            dashboard.dispatch_key(key(KeyCode::Char(c)), &mut backend);
        }
        dashboard.dispatch_key(key(KeyCode::Down), &mut backend);
        let mut terminal = Terminal::new(TestBackend::new(100, 40)).unwrap();
        terminal.draw(|frame| dashboard.draw(frame)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("k7q4-m2xd_") && text.contains("full - also push"));
        // An incomplete code is not sent.
        dashboard.dispatch_key(key(KeyCode::Backspace), &mut backend);
        dashboard.dispatch_key(key(KeyCode::Enter), &mut backend);
        assert!(
            !backend
                .0
                .iter()
                .any(|c| matches!(c, LocalCall::PairRedeem(_)))
        );
        dashboard.dispatch_key(key(KeyCode::Char('d')), &mut backend);
        dashboard.dispatch_key(key(KeyCode::Enter), &mut backend);
        assert!(matches!(backend.0.last(),
            Some(LocalCall::PairRedeem(r)) if r.code.as_str() == "K7Q4M2XD"
                && r.access == PairAccess::preset(AccessPreset::Full).unwrap()));
        dashboard.dispatch_key(key(KeyCode::Esc), &mut backend);
        assert!(!dashboard.connect.open);
    }
}
