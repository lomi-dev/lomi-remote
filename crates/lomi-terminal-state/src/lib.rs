//! Experimental authoritative terminal state. Snapshots never replay bytes or reset the parser.
mod cwd;
mod signals;
mod wire;
pub use signals::AgentSignals;
pub use wire::Update;

use alacritty_terminal::{
    Term,
    event::{Event, EventListener, WindowSize},
    grid::{Dimensions, Grid, Row as EngineRow},
    index::{Column, Line},
    term::{
        Config, Osc52, TermMode,
        cell::{Cell as EngineCell, Flags},
    },
    vte::ansi::{Color as EngineColor, CursorShape, NamedColor, Processor, Rgb},
};
use lomi_remote_protocol::SessionEpoch;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Instant,
};
use uuid::Uuid;
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_OUTPUT_CHUNK: usize = 64 * 1024;
pub const MAX_CELLS: usize = 32_768;
/// Size limits of a model. `HOST` is what remote subscribers can be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub rows: usize,
    pub cols: usize,
    pub cells: usize,
    pub snapshot_bytes: usize,
}
impl Limits {
    pub const HOST: Self = Self {
        rows: 256,
        cols: 512,
        cells: MAX_CELLS,
        snapshot_bytes: MAX_SNAPSHOT_BYTES,
    };
    /// Owner-local terminals: the snapshot budget is not enforced (no wire to fit).
    pub const ATTENDED: Self = Self {
        rows: 1000,
        cols: 1000,
        cells: 4_000_000,
        snapshot_bytes: usize::MAX,
    };
}
const MAX_REPLY_BYTES: usize = 8192;
const MAX_REPLIES: usize = 64;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidDimensions,
    OutputTooLarge,
    SnapshotTooLarge,
    CounterOverflow,
    InvalidState,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostStats {
    pub dropped_replies: u64,
    pub unsupported_events: u64,
}
#[derive(Default)]
struct Replies {
    queue: VecDeque<String>,
    bytes: usize,
    stats: HostStats,
    rows: u16,
    cols: u16,
}
#[derive(Clone, Default)]
pub struct HostEventListener(Arc<Mutex<Replies>>);
impl HostEventListener {
    fn push(replies: &mut Replies, text: String) {
        if replies.queue.len() >= MAX_REPLIES || text.len() > MAX_REPLY_BYTES - replies.bytes {
            replies.stats.dropped_replies = replies.stats.dropped_replies.saturating_add(1);
        } else {
            replies.bytes += text.len();
            replies.queue.push_back(text);
        }
    }
}
impl EventListener for HostEventListener {
    fn send_event(&self, event: Event) {
        let mut r = self.0.lock().expect("reply lock");
        let reply = match event {
            Event::PtyWrite(s) => Some(s),
            Event::ColorRequest(i, f) => Some(f(default_color(i))),
            Event::TextAreaSizeRequest(f) => Some(f(WindowSize {
                num_lines: r.rows,
                num_cols: r.cols,
                cell_width: 8,
                cell_height: 16,
            })),
            Event::ClipboardLoad(..) | Event::ClipboardStore(..) => {
                r.stats.unsupported_events = r.stats.unsupported_events.saturating_add(1);
                None
            }
            _ => None,
        };
        if let Some(text) = reply {
            Self::push(&mut r, text);
        }
    }
}
fn default_color(i: usize) -> Rgb {
    let (r, g, b) = match i {
        0..=15 => {
            let v = if i & 8 != 0 { 255 } else { 170 };
            (
                if i & 1 != 0 { v } else { 0 },
                if i & 2 != 0 { v } else { 0 },
                if i & 4 != 0 { v } else { 0 },
            )
        }
        16..=231 => {
            let n = i - 16;
            let level = |n| if n == 0 { 0 } else { 55 + 40 * n as u8 };
            (level(n / 36), level(n / 6 % 6), level(n % 6))
        }
        232..=255 => {
            let n = 8 + 10 * (i - 232) as u8;
            (n, n, n)
        }
        257 => (0, 0, 0),
        _ => (229, 229, 229),
    };
    Rgb { r, g, b }
}
struct Size(usize, usize);
impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.0
    }
    fn screen_lines(&self) -> usize {
        self.0
    }
    fn columns(&self) -> usize {
        self.1
    }
}
pub struct TerminalState {
    term: Term<HostEventListener>,
    parser: Processor,
    cwd_parser: cwd::Osc7Parser,
    working_directory: Option<String>,
    agent: AgentSignals,
    listener: HostEventListener,
    sequence: u64,
    offset: u64,
    rows: usize,
    cols: usize,
    history: usize,
    faulted: bool,
    published: wire::Published,
    /// Drop combining marks and links from the wire (see `wire::STRIP_ABOVE`).
    strip: bool,
    limits: Limits,
}
impl TerminalState {
    pub fn new(rows: usize, cols: usize, history: usize) -> Result<Self, Error> {
        let epoch = SessionEpoch::from_bytes(*Uuid::new_v4().as_bytes())
            .map_err(|_| Error::InvalidState)?;
        Self::new_with_epoch(rows, cols, history, epoch)
    }
    /// Bind the sole parser to the same nonnil epoch as the host's persisted
    /// session descriptor. The typed epoch cannot represent nil UUIDs.
    pub fn new_with_epoch(
        rows: usize,
        cols: usize,
        history: usize,
        epoch: SessionEpoch,
    ) -> Result<Self, Error> {
        Self::new_with_limits(rows, cols, history, epoch, Limits::HOST)
    }
    pub fn new_with_limits(
        rows: usize,
        cols: usize,
        history: usize,
        _epoch: SessionEpoch,
        limits: Limits,
    ) -> Result<Self, Error> {
        // `history` is what the caller asked for; the model keeps what fits.
        let wanted = history;
        let history = fit_history(rows, cols, wanted, limits.cells.min(MAX_CELLS));
        Self::check_size(rows, cols, history, &limits)?;
        let listener = HostEventListener::default();
        {
            let mut r = listener.0.lock().expect("reply lock");
            r.rows = rows as u16;
            r.cols = cols as u16;
        }
        let term = Term::new(
            Config {
                scrolling_history: history,
                kitty_keyboard: false,
                osc52: Osc52::Disabled,
                ..Config::default()
            },
            &Size(rows, cols),
            listener.clone(),
        );
        let mut state = Self {
            term,
            parser: Processor::new(),
            cwd_parser: cwd::Osc7Parser::default(),
            working_directory: None,
            agent: AgentSignals::default(),
            listener,
            sequence: 0,
            offset: 0,
            rows,
            cols,
            history: wanted,
            faulted: false,
            published: Default::default(),
            strip: false,
            limits,
        };
        state.rebase();
        Ok(state)
    }
    /// Whether `resize` to this size would be accepted; changes nothing.
    pub fn validate_size(&self, rows: usize, cols: usize) -> Result<(), Error> {
        let history = fit_history(rows, cols, self.history, self.limits.cells.min(MAX_CELLS));
        Self::check_size(rows, cols, history, &self.limits)
    }
    fn check_size(rows: usize, cols: usize, history: usize, limits: &Limits) -> Result<(), Error> {
        if !(2..=limits.rows).contains(&rows)
            || !(2..=limits.cols).contains(&cols)
            || history > 4096
            || rows
                .checked_mul(2)
                .and_then(|r| r.checked_add(history))
                .and_then(|r| r.checked_mul(cols))
                .is_none_or(|c| c > limits.cells)
        {
            Err(Error::InvalidDimensions)
        } else {
            Ok(())
        }
    }
    /// Counts every feed, resize and sync flush; a published update carries the current value.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn rows(&self) -> usize {
        self.rows
    }
    pub fn cols(&self) -> usize {
        self.cols
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.faulted {
            return Err(Error::SnapshotTooLarge);
        }
        if bytes.len() > MAX_OUTPUT_CHUNK {
            return Err(Error::OutputTooLarge);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::CounterOverflow)?;
        let offset = self
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or(Error::CounterOverflow)?;
        if let Some(path) = self.cwd_parser.advance(bytes) {
            self.working_directory = Some(path);
        }
        for report in self.cwd_parser.signals.drain(..) {
            if report == signals::STATUS_QUERY {
                let mut replies = self.listener.0.lock().expect("reply lock");
                HostEventListener::push(&mut replies, signals::STATUS_REPLY.to_owned());
            } else {
                self.agent.observe(&report);
            }
        }
        self.parser.advance(&mut self.term, bytes);
        self.sequence = sequence;
        self.offset = offset;
        if self.check_budget().is_err() {
            self.faulted = true;
            return Err(Error::SnapshotTooLarge);
        }
        Ok(())
    }
    /// The most recent valid Host-side OSC 7 path, when the shell has reported
    /// one. This advisory metadata never changes the terminal grid or authority.
    pub fn working_directory(&self) -> Option<&str> {
        self.working_directory.as_deref()
    }
    /// The CLI activity reports seen in the output (OSC 7501, 9 and 777).
    pub fn agent_signals(&self) -> &AgentSignals {
        &self.agent
    }
    /// The title starts with a spinner frame: the CLI says it is working.
    pub fn agent_busy(&self) -> bool {
        self.term
            .checkpoint_title()
            .is_some_and(signals::title_busy)
    }
    /// The status a CLI without OSC 7501 marks in its title, in the same form.
    pub fn agent_title_status(&self) -> Option<&'static str> {
        self.term.checkpoint_title().and_then(signals::title_status)
    }
    /// The owner must schedule this monotonic deadline even when the PTY is
    /// idle. Taking an observer snapshot must never flush the parser itself.
    pub fn sync_deadline(&self) -> Option<Instant> {
        self.parser.sync_timeout().sync_timeout()
    }
    /// Flush an expired synchronized update as one ordered host event. A true
    /// result requires publishing a delta, just like feed/resize, but accepts
    /// no new output bytes. Call from the owner timer, never from an observer.
    pub fn expire_sync(&mut self, now: Instant) -> Result<bool, Error> {
        if self.faulted {
            return Err(Error::SnapshotTooLarge);
        }
        if self.sync_deadline().is_none_or(|deadline| now < deadline) {
            return Ok(false);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::CounterOverflow)?;
        self.parser.stop_sync(&mut self.term);
        self.sequence = sequence;
        if self.check_budget().is_err() {
            self.faulted = true;
            return Err(Error::SnapshotTooLarge);
        }
        Ok(true)
    }
    pub fn resize(&mut self, rows: usize, cols: usize) -> Result<(), Error> {
        // Allowed while faulted: a resize that makes the state fit again clears the fault.
        // A large view keeps less history instead of being refused: the cell
        // budget covers both screens plus history, and the screen wins.
        let history = fit_history(rows, cols, self.history, self.limits.cells.min(MAX_CELLS));
        Self::check_size(rows, cols, history, &self.limits)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::CounterOverflow)?;
        if history
            != fit_history(
                self.rows,
                self.cols,
                self.history,
                self.limits.cells.min(MAX_CELLS),
            )
        {
            self.term.set_options(Config {
                scrolling_history: history,
                kitty_keyboard: false,
                osc52: Osc52::Disabled,
                ..Config::default()
            });
        }
        self.term.resize(Size(rows, cols));
        self.rows = rows;
        self.cols = cols;
        self.sequence = sequence;
        let mut r = self.listener.0.lock().expect("reply lock");
        r.rows = rows as u16;
        r.cols = cols as u16;
        drop(r);
        self.faulted = self.check_budget().is_err();
        if self.faulted {
            return Err(Error::SnapshotTooLarge);
        }
        Ok(())
    }
    pub fn take_replies(&mut self) -> Vec<String> {
        let mut r = self.listener.0.lock().expect("reply lock");
        r.bytes = 0;
        r.queue.drain(..).collect()
    }
    pub fn stats(&self) -> HostStats {
        self.listener.0.lock().expect("reply lock").stats.clone()
    }
    fn check_budget(&self) -> Result<(), Error> {
        if self.limits.snapshot_bytes == usize::MAX {
            return Ok(());
        }
        let (normal, alternate) = self.term.checkpoint_grids();
        let mut size = 0usize;
        for grid in [normal, alternate] {
            // A link is one style entry however many cells share it (as in `wire.rs`).
            let mut link: Option<(String, String)> = None;
            for line in -(grid.history_size() as i32)..grid.screen_lines() as i32 {
                for col in 0..grid.columns() {
                    let c = &grid[Line(line)][Column(col)];
                    let mut extra = 0;
                    match c.hyperlink() {
                        Some(h)
                            if link
                                .as_ref()
                                .is_none_or(|(i, u)| i != h.id() || u != h.uri()) =>
                        {
                            extra = (h.id().len() + h.uri().len()) * 6;
                            link = Some((h.id().to_owned(), h.uri().to_owned()));
                        }
                        Some(_) => {}
                        None => link = None,
                    }
                    size =
                        size.saturating_add(256 + c.zerowidth().map_or(0, |v| v.len() * 6) + extra);
                    if size > self.limits.snapshot_bytes {
                        return Err(Error::SnapshotTooLarge);
                    }
                }
            }
        }
        Ok(())
    }
}
/// The largest history up to `wanted` that fits `cells` at this size. Callers cap `cells` at the
/// wire's `MAX_CELLS`: history only serves remote viewers, and an owner-local (attended) model's
/// larger screen budget must not grow it past what one snapshot can carry.
fn fit_history(rows: usize, cols: usize, wanted: usize, cells: usize) -> usize {
    (cells / cols.max(1))
        .saturating_sub(rows.saturating_mul(2))
        .min(wanted)
}
// JavaScript string.length counts UTF-16 units. Rust strings cannot contain
// lone surrogates; the remaining forbidden code points match the renderer's C0/C1 policy.
fn valid_text(text: &str, max: usize) -> bool {
    text.encode_utf16().count() <= max && !text.chars().any(char::is_control)
}
fn project_text(text: &str, max: usize) -> String {
    let mut units = 0;
    text.chars()
        .filter(|c| !c.is_control())
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect()
}
fn valid_hyperlink(id: &str, uri: &str) -> bool {
    valid_text(id, 1024)
        && valid_text(uri, 4096)
        && uri.split_once(':').is_some_and(|(scheme, _)| {
            ["http", "https", "mailto"]
                .iter()
                .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
        })
        && url::Url::parse(uri).is_ok()
}

#[cfg(test)]
mod compat;
#[cfg(test)]
mod tests;
