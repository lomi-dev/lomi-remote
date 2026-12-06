//! "Connect a device" screen: pairing status, a one-time code with QR and countdown, the access
//! preset and unpairing, over the Host's `pair.*` calls (pairing.md §10). Same flow as
//! `lomiremote pair|access|unpair`; the Host answers each poll, nothing is pushed here.
use super::{Backend, shortcuts, theme};
use crate::pairing::{self, countdown, now_ms, pair_link, qr_lines};
use crossterm::event::{KeyCode, KeyEvent};
use lomi_remote_protocol::{
    PairStatus,
    ipc::{LocalCall, LocalOperatorIntent, LocalResult},
    rpc::Confirmed,
};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph},
};

const LEVELS: [&str; 4] = ["view", "work", "full", "off"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Status,
    /// Choosing the preset for a new code (`false`) or the access of the pair (`true`).
    Choose {
        access: bool,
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
            Ok(LocalResult::PairCode(code)) => {
                self.message = None;
                self.status = Some(PairStatus {
                    pair: None,
                    code: Some(code),
                });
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
    /// Called about once a second: keeps the countdown and a redeemed code current.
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
    fn code_open(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.code.is_some())
    }
    fn close(&mut self, backend: &mut impl Backend) {
        if self.code_open() && !self.paired() {
            let _ = backend.request(LocalCall::PairCodeCancel {});
        }
        self.open = false;
        self.mode = Mode::Status;
    }

    pub(super) fn handle_key(&mut self, key: KeyEvent, backend: &mut impl Backend) {
        match self.mode {
            Mode::ConfirmUnpair => {
                if matches!(key.code, KeyCode::Char('y') | KeyCode::Enter) {
                    let result = backend.request(LocalCall::Unpair(LocalOperatorIntent {
                        operator_intent: Confirmed::Confirmed,
                    }));
                    self.apply(result, "Disconnecting did not work. Try again.");
                }
                self.mode = Mode::Status;
            }
            Mode::Choose { access, index } => {
                let count = if access { LEVELS.len() } else { 3 };
                match key.code {
                    KeyCode::Up => {
                        self.mode = Mode::Choose {
                            access,
                            index: index.saturating_sub(1),
                        }
                    }
                    KeyCode::Down => {
                        self.mode = Mode::Choose {
                            access,
                            index: (index + 1).min(count - 1),
                        }
                    }
                    KeyCode::Enter => {
                        self.mode = Mode::Status;
                        let level = LEVELS[index];
                        let call = if access {
                            pairing::access_set_call(level)
                        } else {
                            pairing::preset_of(level).map(pairing::create_call)
                        };
                        if let Some(call) = call {
                            let result = backend.request(call);
                            self.apply(result, "That did not work. If a device is already paired, disconnect it first.");
                        }
                    }
                    KeyCode::Esc | KeyCode::Char('q') => self.mode = Mode::Status,
                    _ => {}
                }
            }
            Mode::Status => match key.code {
                KeyCode::Esc | KeyCode::Char('q' | 'i') => self.close(backend),
                KeyCode::Char('r') => self.refresh(backend),
                KeyCode::Char('c') if !self.paired() => {
                    self.mode = Mode::Choose {
                        access: false,
                        index: 1,
                    }
                }
                KeyCode::Char('x') if self.code_open() => {
                    let result = backend.request(LocalCall::PairCodeCancel {});
                    self.apply(result, "The code could not be cancelled.");
                }
                KeyCode::Char('a') if self.paired() => {
                    self.mode = Mode::Choose {
                        access: true,
                        index: 1,
                    }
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
        if let Some(code) = &status.code {
            let link = pair_link(&code.code);
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                format!(" Code: {}", code.code.display()),
                Style::default()
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD),
            ));
            lines.push(muted(format!("or open {link}")));
            let qr = Style::default().fg(Color::White).bg(Color::Black);
            for row in qr_lines(&link) {
                lines.push(Line::from(vec![Span::raw(" "), Span::styled(row, qr)]));
            }
            lines.push(muted(format!(
                "Expires in {}",
                countdown(code.expires_at.0, now_ms())
            )));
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
            Mode::Status if self.paired() => "a access  u disconnect  r refresh  esc close",
            Mode::Status if self.code_open() => "x cancel code  r refresh  esc cancel and close",
            Mode::Status => "c connect a device  r refresh  esc close",
            Mode::Choose { .. } => "up/down choose  enter confirm  esc back",
            Mode::ConfirmUnpair => "y disconnect  any other key cancels",
        };
        if let Mode::Choose { access, index } = self.mode {
            lines.push(Line::raw(""));
            let what = if access {
                "Access for the other device:"
            } else {
                "The other device may:"
            };
            lines.push(Line::styled(
                format!(" {what}"),
                Style::default().fg(theme::TEXT),
            ));
            let describe = |level: &str| match level {
                "view" => "view - look at workspaces, terminals, files, Git and chat",
                "work" => "work - also type, edit files, commit and chat",
                "full" => "full - also push, run Git commands, let chat edit and run code",
                _ => "off - share nothing",
            };
            for (i, level) in LEVELS.iter().enumerate().take(if access { 4 } else { 3 }) {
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
    use lomi_remote_protocol::{AccessPreset, DecimalU64, LocalPairCode, PairAccess, PairCode};
    use ratatui::{Terminal, backend::TestBackend};

    struct Fake(Vec<LocalCall>);
    impl Backend for Fake {
        fn request(&mut self, call: LocalCall) -> Result<LocalResult, &'static str> {
            self.0.push(call.clone());
            match call {
                LocalCall::PairCodeCreate(c) => Ok(LocalResult::PairCode(LocalPairCode {
                    code: PairCode::try_from("K7Q4M2XD".to_owned()).unwrap(),
                    expires_at: DecimalU64(now_ms() + 600_000),
                    access: c.access,
                })),
                _ => Ok(LocalResult::PairStatus(Box::new(PairStatus {
                    pair: None,
                    code: None,
                }))),
            }
        }
    }
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn the_screen_creates_a_code_with_the_chosen_preset_and_cancels_it_on_close() {
        let mut dashboard = Dashboard::default();
        let mut backend = Fake(Vec::new());
        dashboard.dispatch_key(key(KeyCode::Char('i')), &mut backend);
        assert!(dashboard.connect.open);
        dashboard.dispatch_key(key(KeyCode::Char('c')), &mut backend);
        dashboard.dispatch_key(key(KeyCode::Down), &mut backend);
        dashboard.dispatch_key(key(KeyCode::Enter), &mut backend);
        assert!(matches!(&backend.0[1],
            LocalCall::PairCodeCreate(c) if c.access == PairAccess::preset(AccessPreset::Full).unwrap()));

        let mut terminal = Terminal::new(TestBackend::new(100, 40)).unwrap();
        terminal.draw(|frame| dashboard.draw(frame)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("K7Q4-M2XD") && text.contains("Expires in 9:"));

        dashboard.dispatch_key(key(KeyCode::Esc), &mut backend);
        assert!(!dashboard.connect.open);
        assert!(matches!(
            backend.0.last(),
            Some(LocalCall::PairCodeCancel {})
        ));
    }
}
