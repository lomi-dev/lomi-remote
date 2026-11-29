//! Binary `terminal` stream messages (postcard), one message per tunnel message.
//!
//! The Host keeps the terminal model; these messages carry its state to every client and
//! the client's input and lease requests back. Each Host message is self-contained: a
//! snapshot or delta brings its own style table, so a client holds no palette state and a
//! resync only has to replace the grid. Cells are runs: `Text` is consecutive width-1 cells
//! of one scalar each, `Fill` repeats one cell, `Cells` is the general form (wide cells with
//! their spacers, combining marks).
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const MAX_COLS: usize = 512;
pub const MAX_ROWS: usize = 256;
/// History plus screen rows of one buffer.
pub const MAX_LINES: usize = 4096 + MAX_ROWS;
pub const MAX_INPUT: usize = 16384;
pub const MAX_STYLES: usize = 65535;
/// The Host model keeps at most this many cells (both buffers and history); a message may
/// not describe more.
pub const MAX_CELLS: usize = 32_768;
/// Logical messages are capped by the tunnel at 1 MiB.
pub const MAX_MESSAGE: usize = 1 << 20;

pub const FLAG_BOLD: u8 = 1;
pub const FLAG_DIM: u8 = 2;
pub const FLAG_ITALIC: u8 = 4;
pub const FLAG_INVERSE: u8 = 8;
pub const FLAG_HIDDEN: u8 = 16;
pub const FLAG_STRIKE: u8 = 32;
pub const FLAG_BLINK: u8 = 64;

pub const MODE_APP_CURSOR: u16 = 1;
pub const MODE_APP_KEYPAD: u16 = 2;
pub const MODE_BRACKETED_PASTE: u16 = 4;
pub const MODE_INSERT: u16 = 8;
pub const MODE_ORIGIN: u16 = 16;
pub const MODE_WRAPAROUND: u16 = 32;
pub const MODE_SEND_FOCUS: u16 = 64;
pub const MODE_CURSOR_VISIBLE: u16 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Color {
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Link {
    pub id: String,
    pub uri: String,
}
/// `flags` are the `FLAG_*` bits; `underline` is 0 (none) to 5 (dashed).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub underline_color: Option<Color>,
    pub flags: u8,
    pub underline: u8,
    pub link: Option<Link>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Cell {
    pub text: String,
    /// 0 for the spacer behind a wide cell, 1, or 2.
    pub width: u8,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Run {
    /// One width-1 cell per scalar value of `text`.
    Text { col: u16, style: u16, text: String },
    /// `count` width-1 cells holding the one scalar in `text`.
    Fill {
        col: u16,
        style: u16,
        count: u16,
        text: String,
    },
    Cells {
        col: u16,
        style: u16,
        cells: Vec<Cell>,
    },
}
impl Run {
    pub fn col(&self) -> usize {
        match self {
            Self::Text { col, .. } | Self::Fill { col, .. } | Self::Cells { col, .. } => {
                *col as usize
            }
        }
    }
    pub fn style(&self) -> usize {
        match self {
            Self::Text { style, .. } | Self::Fill { style, .. } | Self::Cells { style, .. } => {
                *style as usize
            }
        }
    }
    /// Columns covered.
    pub fn len(&self) -> usize {
        match self {
            Self::Text { text, .. } => text.chars().count(),
            Self::Fill { count, .. } => *count as usize,
            Self::Cells { cells, .. } => cells.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Row {
    pub wrapped: bool,
    pub runs: Vec<Run>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RowDelta {
    /// Index in the buffer's line list after the change (history first, then the screen).
    pub index: u32,
    pub wrapped: bool,
    /// Only the changed cells; a row beyond the old line count is complete.
    pub runs: Vec<Run>,
}
/// `active`: 0 normal, 1 alternate. `cursor_x` may equal the column count (a pending wrap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct State {
    pub active: u8,
    pub cursor_x: u16,
    pub cursor_y: u16,
    /// 0 block, 1 underline, 2 bar.
    pub cursor_shape: u8,
    pub cursor_blinking: bool,
    /// `MODE_*` bits.
    pub modes: u16,
    /// 0 none, 1 x10, 2 vt200, 3 drag, 4 any.
    pub mouse_tracking: u8,
    /// 0 default, 1 utf8, 2 sgr.
    pub mouse_encoding: u8,
}
/// A dynamically set palette entry (index 0..=258).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ColorEntry {
    pub index: u16,
    pub rgb: [u8; 3],
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Snapshot {
    /// The sequence this state is current through.
    pub through_seq: u64,
    pub cols: u16,
    pub rows: u16,
    pub styles: Vec<Style>,
    /// History then screen: `base_y + rows` lines, each covering every column.
    pub normal: Vec<Row>,
    pub alternate: Vec<Row>,
    pub state: State,
    pub title: Option<String>,
    pub colors: Vec<ColorEntry>,
    pub cwd: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BufferDelta {
    /// Lines removed from the front (history that fell out) before anything else.
    pub drop_front: u32,
    /// The line count after the change; new lines are appended at the end.
    pub lines: u32,
    pub rows: Vec<RowDelta>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Delta {
    pub seq: u64,
    pub styles: Vec<Style>,
    pub normal: Option<BufferDelta>,
    pub alternate: Option<BufferDelta>,
    pub state: Option<State>,
    pub title: Option<Option<String>>,
    pub colors: Option<Vec<ColorEntry>>,
    pub cwd: Option<Option<String>>,
}
/// Host to client. Replies to client messages come in the order of the requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum TerminalHostMessage {
    Snapshot(Snapshot),
    Delta(Delta),
    Exit {
        seq: u64,
        code: Option<i32>,
    },
    /// The lease changed hands; `controlled` is whether this stream's device holds it.
    Control {
        seq: u64,
        version: u64,
        controlled: bool,
    },
    /// The client fell behind; a fresh snapshot follows on this stream.
    Resync {
        reason: crate::streams::ResyncReason,
    },
    /// Reply to `claim` and `renew`.
    Lease {
        version: u64,
        expires_in_ms: u32,
        next_input_seq: u64,
        next_resize_seq: u64,
    },
    Released,
    InputAck {
        input_seq: u64,
        accepted: u32,
    },
    ResizeAck {
        resize_seq: u64,
        cols: u16,
        rows: u16,
    },
    /// Reply to a request that failed; `code` is the `RemoteError` code name.
    Error {
        code: String,
    },
}
/// Client to Host. The stream is bound to one terminal and holds at most one lease, so
/// requests carry no lease token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum TerminalClientMessage {
    Input {
        input_seq: u64,
        bytes: Vec<u8>,
    },
    Resize {
        resize_seq: u64,
        cols: u16,
        rows: u16,
    },
    Claim,
    Renew,
    Release,
}

fn from_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, &'static str> {
    if bytes.len() > MAX_MESSAGE {
        return Err("terminal message too large");
    }
    let (value, rest) =
        postcard::take_from_bytes(bytes).map_err(|_| "malformed terminal message")?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err("trailing bytes")
    }
}
/// UTF-16 length bound, as the renderer counts it, and no C0/C1 control characters.
fn valid_text(text: &str, max: usize) -> bool {
    text.encode_utf16().count() <= max && !text.chars().any(char::is_control)
}
fn check_styles(styles: &[Style]) -> Result<(), &'static str> {
    if styles.len() > MAX_STYLES {
        return Err("too many styles");
    }
    for s in styles {
        if s.flags & 0x80 != 0 || s.underline > 5 {
            return Err("invalid style");
        }
        if let Some(l) = &s.link
            && (!valid_text(&l.id, 1024)
                || !valid_text(&l.uri, 4096)
                || !l.uri.split_once(':').is_some_and(|(scheme, _)| {
                    ["http", "https", "mailto"]
                        .iter()
                        .any(|ok| scheme.eq_ignore_ascii_case(ok))
                }))
        {
            return Err("invalid hyperlink");
        }
    }
    Ok(())
}
fn check_meta(title: Option<&str>, cwd: Option<&str>) -> Result<(), &'static str> {
    if title.is_some_and(|t| !valid_text(t, 4096)) || cwd.is_some_and(|c| !valid_text(c, 4096)) {
        return Err("invalid title or working directory");
    }
    Ok(())
}
/// Order, bounds, text and wide-cell topology of one row's runs; returns the cells covered.
/// A wide cell is followed by its zero-width spacer in the same run list, and a spacer
/// follows a wide cell.
fn check_runs(runs: &[Run], styles: usize) -> Result<usize, &'static str> {
    let mut end = 0;
    let mut total = 0;
    let mut previous: Option<u8> = None;
    for run in runs {
        let len = run.len();
        if run.col() < end || len == 0 || run.col() + len > MAX_COLS || run.style() >= styles {
            return Err("invalid run");
        }
        if run.col() > end {
            if previous == Some(2) {
                return Err("wide cell without its spacer");
            }
            previous = None;
        }
        match run {
            Run::Text { text, .. } => {
                if !valid_text(text, MAX_COLS) || previous == Some(2) {
                    return Err("invalid text run");
                }
                previous = Some(1);
            }
            Run::Fill { text, .. } => {
                if text.chars().count() != 1 || !valid_text(text, 2) || previous == Some(2) {
                    return Err("invalid fill");
                }
                previous = Some(1);
            }
            Run::Cells { cells, .. } => {
                for c in cells {
                    let ok = match (previous, c.width) {
                        (Some(2), 0) => c.text.is_empty(),
                        (Some(2), _) | (_, 3..) => false,
                        (_, 0) => false,
                        _ => true,
                    };
                    if !ok || !valid_text(&c.text, 128) {
                        return Err("invalid cell");
                    }
                    previous = Some(c.width);
                }
            }
        }
        end = run.col() + len;
        total += len;
    }
    if previous == Some(2) {
        return Err("wide cell without its spacer");
    }
    Ok(total)
}
fn check_state(s: &State) -> Result<(), &'static str> {
    if s.active > 1
        || s.cursor_shape > 2
        || s.mouse_tracking > 4
        || s.mouse_encoding > 2
        || s.cursor_x as usize > MAX_COLS
        || s.cursor_y as usize >= MAX_ROWS
    {
        return Err("invalid terminal state");
    }
    Ok(())
}
fn runs_bytes(runs: &[Run]) -> usize {
    runs.iter()
        .map(|r| {
            8 + match r {
                Run::Text { text, .. } | Run::Fill { text, .. } => text.len(),
                Run::Cells { cells, .. } => cells.iter().map(|c| c.text.len() + 2).sum(),
            }
        })
        .sum()
}
fn styles_bytes(styles: &[Style]) -> usize {
    styles
        .iter()
        .map(|s| 16 + s.link.as_ref().map_or(0, |l| l.id.len() + l.uri.len()))
        .sum()
}
impl Snapshot {
    /// A cheap upper-ish estimate of the encoded size, for queue accounting.
    pub fn approx_bytes(&self) -> usize {
        64 + styles_bytes(&self.styles)
            + [&self.normal, &self.alternate]
                .into_iter()
                .flatten()
                .map(|r| 4 + runs_bytes(&r.runs))
                .sum::<usize>()
            + self.title.as_ref().map_or(0, String::len)
    }
    /// Stateless checks: bounds, run order and style indices; every line covers `cols`.
    pub fn validate(&self) -> Result<(), &'static str> {
        let (cols, rows) = (self.cols as usize, self.rows as usize);
        if cols == 0 || cols > MAX_COLS || rows == 0 || rows > MAX_ROWS {
            return Err("invalid dimensions");
        }
        if self.colors.iter().any(|c| c.index > 258) {
            return Err("invalid colour table");
        }
        check_styles(&self.styles)?;
        check_meta(self.title.as_deref(), self.cwd.as_deref())?;
        if (self.normal.len() + self.alternate.len()) * cols > MAX_CELLS {
            return Err("too many cells");
        }
        check_state(&self.state)?;
        if self.state.cursor_x as usize > cols || self.state.cursor_y as usize >= rows {
            return Err("cursor outside the screen");
        }
        for (buffer, alternate) in [(&self.normal, false), (&self.alternate, true)] {
            if buffer.len() < rows
                || buffer.len() > MAX_LINES
                || (alternate && buffer.len() != rows)
            {
                return Err("invalid line count");
            }
            for row in buffer {
                if check_runs(&row.runs, self.styles.len())? != cols
                    || row.runs.first().is_some_and(|r| r.col() != 0)
                    || row
                        .runs
                        .windows(2)
                        .any(|w| w[0].col() + w[0].len() != w[1].col())
                {
                    return Err("line does not cover every column");
                }
            }
        }
        Ok(())
    }
}
impl Delta {
    /// See [`Snapshot::approx_bytes`].
    pub fn approx_bytes(&self) -> usize {
        64 + styles_bytes(&self.styles)
            + [&self.normal, &self.alternate]
                .into_iter()
                .flatten()
                .flat_map(|b| &b.rows)
                .map(|r| 6 + runs_bytes(&r.runs))
                .sum::<usize>()
            + self.title.iter().flatten().map(String::len).sum::<usize>()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.seq == 0 {
            return Err("invalid delta");
        }
        check_styles(&self.styles)?;
        check_meta(
            self.title.iter().flatten().next().map(String::as_str),
            self.cwd.iter().flatten().next().map(String::as_str),
        )?;
        let mut cells = 0;
        if let Some(s) = &self.state {
            check_state(s)?;
        }
        if self.colors.iter().flatten().any(|c| c.index > 258) {
            return Err("invalid colour table");
        }
        for b in [&self.normal, &self.alternate].into_iter().flatten() {
            let mut previous = None;
            if b.lines as usize > MAX_LINES || b.drop_front as usize > MAX_LINES {
                return Err("invalid line count");
            }
            for row in &b.rows {
                if row.index >= b.lines || previous.is_some_and(|p| p >= row.index) {
                    return Err("invalid row index");
                }
                previous = Some(row.index);
                cells += check_runs(&row.runs, self.styles.len())?;
            }
        }
        if cells > MAX_CELLS {
            return Err("too many cells");
        }
        Ok(())
    }
}
impl TerminalHostMessage {
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let out = postcard::to_allocvec(self).map_err(|_| "terminal message encoding failed")?;
        if out.len() > MAX_MESSAGE {
            Err("terminal message too large")
        } else {
            Ok(out)
        }
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let message: Self = from_postcard(bytes)?;
        match &message {
            Self::Snapshot(s) => s.validate()?,
            Self::Delta(d) => d.validate()?,
            _ => {}
        }
        Ok(message)
    }
}
impl TerminalClientMessage {
    /// Refuses what [`Self::decode`] rejects, so a client fails locally
    /// instead of having the Host reset the stream.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        postcard::to_allocvec(self).map_err(|_| "terminal message encoding failed")
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let message: Self = from_postcard(bytes)?;
        message.check()?;
        Ok(message)
    }
    fn check(&self) -> Result<(), &'static str> {
        let message = self;
        if let Self::Input { bytes, .. } = &message
            && (bytes.is_empty() || bytes.len() > MAX_INPUT)
        {
            return Err("invalid input length");
        }
        if let Self::Resize { cols, rows, .. } = &message
            && (*cols == 0 || *rows == 0)
        {
            return Err("invalid size");
        }
        Ok(())
    }
}

/// One cell of a [`Screen`]: `style` indexes [`Screen::style`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GridCell {
    pub text: String,
    pub width: u8,
    pub style: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub wrapped: bool,
    pub cells: Vec<GridCell>,
}
/// The terminal as a client holds it: a snapshot with the deltas applied. For native clients
/// and tests; the web and mobile clients use the core's flat decoder instead.
#[derive(Debug, Clone)]
pub struct Screen {
    pub cols: usize,
    pub rows: usize,
    pub seq: u64,
    /// History then screen, `rows` last lines being the screen.
    pub normal: Vec<Line>,
    pub alternate: Vec<Line>,
    pub state: State,
    pub title: Option<String>,
    pub colors: Vec<ColorEntry>,
    pub cwd: Option<String>,
    styles: Vec<Style>,
    index: std::collections::HashMap<Style, u32>,
}
impl Screen {
    fn intern(&mut self, style: &Style) -> u32 {
        if let Some(i) = self.index.get(style) {
            return *i;
        }
        let i = self.styles.len() as u32;
        self.styles.push(style.clone());
        self.index.insert(style.clone(), i);
        i
    }
    pub fn style(&self, cell: &GridCell) -> &Style {
        &self.styles[cell.style as usize]
    }
    /// The visible lines of the active buffer.
    pub fn visible(&self) -> &[Line] {
        let lines = if self.state.active == 1 {
            &self.alternate
        } else {
            &self.normal
        };
        &lines[lines.len() - self.rows..]
    }
    fn cells(&mut self, runs: &[Run], styles: &[Style]) -> Vec<(usize, Vec<GridCell>)> {
        runs.iter()
            .map(|run| {
                let style = self.intern(&styles[run.style()]);
                let cell = |text: &str, width| GridCell {
                    text: text.to_owned(),
                    width,
                    style,
                };
                let cells = match run {
                    Run::Text { text, .. } => text
                        .chars()
                        .map(|c| cell(c.encode_utf8(&mut [0; 4]), 1))
                        .collect(),
                    Run::Fill { count, text, .. } => (0..*count).map(|_| cell(text, 1)).collect(),
                    Run::Cells { cells, .. } => {
                        cells.iter().map(|c| cell(&c.text, c.width)).collect()
                    }
                };
                (run.col(), cells)
            })
            .collect()
    }
    fn lines(&mut self, rows: &[Row], styles: &[Style]) -> Vec<Line> {
        rows.iter()
            .map(|r| Line {
                wrapped: r.wrapped,
                cells: self
                    .cells(&r.runs, styles)
                    .into_iter()
                    .flat_map(|(_, c)| c)
                    .collect(),
            })
            .collect()
    }
    pub fn from_snapshot(s: &Snapshot) -> Result<Self, &'static str> {
        s.validate()?;
        let mut screen = Self {
            cols: s.cols as usize,
            rows: s.rows as usize,
            seq: s.through_seq,
            normal: Vec::new(),
            alternate: Vec::new(),
            state: s.state,
            title: s.title.clone(),
            colors: s.colors.clone(),
            cwd: s.cwd.clone(),
            styles: Vec::new(),
            index: Default::default(),
        };
        screen.normal = screen.lines(&s.normal, &s.styles);
        screen.alternate = screen.lines(&s.alternate, &s.styles);
        Ok(screen)
    }
    /// Applies the next delta. An error means the screen is out of step: resync.
    pub fn apply(&mut self, d: &Delta) -> Result<(), &'static str> {
        d.validate()?;
        if self.seq.checked_add(1) != Some(d.seq) {
            return Err("sequence gap");
        }
        // Check everything first, so a refused delta leaves the screen as it was.
        for (b, now) in [(&d.normal, &self.normal), (&d.alternate, &self.alternate)] {
            let Some(b) = b else { continue };
            let kept = now
                .len()
                .checked_sub(b.drop_front as usize)
                .ok_or("drop past start")?;
            let mut next = kept.min(b.lines as usize);
            for row in &b.rows {
                let i = row.index as usize;
                let appended = i >= next;
                if (appended && i != next)
                    || row.runs.iter().any(|r| r.col() + r.len() > self.cols)
                    || (appended && row.runs.iter().map(Run::len).sum::<usize>() != self.cols)
                {
                    return Err("invalid row");
                }
                next += usize::from(appended);
            }
            if next != b.lines as usize || (b.lines as usize) < self.rows {
                return Err("line count mismatch");
            }
        }
        for (i, b) in [&d.normal, &d.alternate].into_iter().enumerate() {
            let Some(b) = b else { continue };
            let mut lines = std::mem::take(if i == 0 {
                &mut self.normal
            } else {
                &mut self.alternate
            });
            lines.drain(..b.drop_front as usize);
            lines.truncate(b.lines as usize);
            for row in &b.rows {
                let idx = row.index as usize;
                let segments = self.cells(&row.runs, &d.styles);
                if idx >= lines.len() {
                    lines.push(Line {
                        wrapped: row.wrapped,
                        cells: segments.into_iter().flat_map(|(_, c)| c).collect(),
                    });
                } else {
                    lines[idx].wrapped = row.wrapped;
                    for (col, cells) in segments {
                        let end = col + cells.len();
                        lines[idx].cells.splice(col..end, cells);
                    }
                }
            }
            *(if i == 0 {
                &mut self.normal
            } else {
                &mut self.alternate
            }) = lines;
        }
        self.seq = d.seq;
        if let Some(s) = d.state {
            self.state = s;
        }
        if let Some(t) = &d.title {
            self.title = t.clone();
        }
        if let Some(c) = &d.colors {
            self.colors = c.clone();
        }
        if let Some(c) = &d.cwd {
            self.cwd = c.clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl TerminalClientMessage {
        /// Encodes without the client-side checks, to feed `decode` bad input.
        fn raw(&self) -> Vec<u8> {
            postcard::to_allocvec(self).unwrap()
        }
    }

    fn plain() -> Style {
        Style {
            fg: Color::Default,
            bg: Color::Default,
            underline_color: None,
            flags: 0,
            underline: 0,
            link: None,
        }
    }
    fn state() -> State {
        State {
            active: 0,
            cursor_x: 5,
            cursor_y: 3,
            cursor_shape: 0,
            cursor_blinking: false,
            modes: MODE_CURSOR_VISIBLE | MODE_WRAPAROUND,
            mouse_tracking: 0,
            mouse_encoding: 0,
        }
    }
    fn blank(cols: u16) -> Row {
        Row {
            wrapped: false,
            runs: vec![Run::Fill {
                col: 0,
                style: 0,
                count: cols,
                text: " ".into(),
            }],
        }
    }
    fn snapshot(cols: u16, rows: u16) -> Snapshot {
        Snapshot {
            through_seq: 7,
            cols,
            rows,
            styles: vec![plain()],
            normal: (0..rows).map(|_| blank(cols)).collect(),
            alternate: (0..rows).map(|_| blank(cols)).collect(),
            state: State {
                cursor_x: 0,
                cursor_y: 0,
                ..state()
            },
            title: None,
            colors: vec![],
            cwd: None,
        }
    }

    #[test]
    fn echo_delta_is_tens_of_bytes() {
        let delta = Delta {
            seq: 1234,
            styles: vec![plain()],
            normal: Some(BufferDelta {
                drop_front: 0,
                lines: 24,
                rows: vec![RowDelta {
                    index: 3,
                    wrapped: false,
                    runs: vec![Run::Text {
                        col: 4,
                        style: 0,
                        text: "a".into(),
                    }],
                }],
            }),
            alternate: None,
            state: Some(state()),
            title: None,
            colors: None,
            cwd: None,
        };
        let bytes = TerminalHostMessage::Delta(delta.clone()).encode().unwrap();
        assert!(bytes.len() < 50, "echo delta is {} bytes", bytes.len());
        assert_eq!(
            TerminalHostMessage::decode(&bytes).unwrap(),
            TerminalHostMessage::Delta(delta)
        );
    }
    #[test]
    fn blank_200x60_snapshot_round_trips_small() {
        let message = TerminalHostMessage::Snapshot(snapshot(200, 60));
        let bytes = message.encode().unwrap();
        assert!(
            bytes.len() < 1500,
            "blank snapshot is {} bytes",
            bytes.len()
        );
        assert_eq!(TerminalHostMessage::decode(&bytes).unwrap(), message);
    }
    #[test]
    fn client_messages_round_trip() {
        for m in [
            TerminalClientMessage::Input {
                input_seq: 9,
                bytes: b"ls\r".to_vec(),
            },
            TerminalClientMessage::Resize {
                resize_seq: 2,
                cols: 80,
                rows: 24,
            },
            TerminalClientMessage::Claim,
            TerminalClientMessage::Renew,
            TerminalClientMessage::Release,
        ] {
            assert_eq!(
                TerminalClientMessage::decode(&m.encode().unwrap()).unwrap(),
                m
            );
        }
        // A one-byte input is the message tag, the sequence, a length and the byte.
        let one = TerminalClientMessage::Input {
            input_seq: 1,
            bytes: vec![b'a'],
        };
        assert_eq!(one.encode().unwrap().len(), 4);
    }
    #[test]
    fn rejects_malformed_messages() {
        let ok = TerminalHostMessage::Snapshot(snapshot(10, 3))
            .encode()
            .unwrap();
        let mut trailing = ok.clone();
        trailing.push(0);
        assert!(TerminalHostMessage::decode(&trailing).is_err());
        assert!(TerminalHostMessage::decode(&ok[..ok.len() - 1]).is_err());
        let mut short = snapshot(10, 3);
        short.normal[1] = Row {
            wrapped: false,
            runs: vec![Run::Fill {
                col: 0,
                style: 0,
                count: 9,
                text: " ".into(),
            }],
        };
        assert!(short.validate().is_err());
        let mut bad_style = snapshot(10, 3);
        bad_style.styles.clear();
        assert!(bad_style.validate().is_err());
        assert!(
            TerminalClientMessage::decode(
                &TerminalClientMessage::Input {
                    input_seq: 1,
                    bytes: vec![]
                }
                .raw()
            )
            .is_err()
        );
        assert!(
            TerminalClientMessage::decode(
                &TerminalClientMessage::Input {
                    input_seq: 1,
                    bytes: vec![0; MAX_INPUT + 1]
                }
                .raw()
            )
            .is_err()
        );
    }
    #[test]
    fn validation_restores_the_text_link_and_topology_checks() {
        let ok = snapshot(10, 3);
        let with = |f: &dyn Fn(&mut Snapshot)| {
            let mut s = ok.clone();
            f(&mut s);
            s.validate()
        };
        assert!(ok.validate().is_ok());
        let row = |runs| Row {
            wrapped: false,
            runs,
        };
        let cells = |col, cells: Vec<(&str, u8)>| Run::Cells {
            col,
            style: 0,
            cells: cells
                .into_iter()
                .map(|(t, w)| Cell {
                    text: t.into(),
                    width: w,
                })
                .collect(),
        };
        // control characters in text, title and the working directory
        assert!(
            with(&|s| s.normal[0] = row(vec![Run::Text {
                col: 0,
                style: 0,
                text: "ab\x07defghi".into()
            }]))
            .is_err()
        );
        assert!(with(&|s| s.title = Some("a\u{85}b".into())).is_err());
        assert!(with(&|s| s.title = Some("t".repeat(4097))).is_err());
        assert!(with(&|s| s.cwd = Some("/a\n".into())).is_err());
        // cell text length
        let long = "e".repeat(129);
        assert!(
            with(&|s| s.normal[0] = row(vec![
                cells(0, vec![(&long, 1)]),
                Run::Fill {
                    col: 1,
                    style: 0,
                    count: 9,
                    text: " ".into()
                }
            ]))
            .is_err()
        );
        // hyperlinks
        let link = |uri: &str| {
            let mut s = ok.clone();
            s.styles[0].link = Some(Link {
                id: "i".into(),
                uri: uri.into(),
            });
            s.validate()
        };
        assert!(link("https://example.com").is_ok());
        assert!(link("mailto:a@b.c").is_ok());
        assert!(link("javascript:alert(1)").is_err());
        assert!(link("file:///etc/passwd").is_err());
        assert!(link(&format!("https://e.x/{}", "a".repeat(4096))).is_err());
        // styles
        assert!(with(&|s| s.styles[0].underline = 6).is_err());
        assert!(with(&|s| s.styles[0].flags = 0x80).is_err());
        // wide cells need their spacer, spacers need a wide cell
        let wide = |first: Vec<(&str, u8)>| {
            let n = first.len() as u16;
            vec![
                cells(0, first),
                Run::Fill {
                    col: n,
                    style: 0,
                    count: 10 - n,
                    text: " ".into(),
                },
            ]
        };
        assert!(with(&|s| s.normal[0] = row(wide(vec![("\u{4f60}", 2), ("", 0)]))).is_ok());
        assert!(with(&|s| s.normal[0] = row(wide(vec![("\u{4f60}", 2)]))).is_err());
        assert!(with(&|s| s.normal[0] = row(wide(vec![("", 0), ("x", 1)]))).is_err());
        assert!(with(&|s| s.normal[0] = row(wide(vec![("a", 1), ("", 0)]))).is_err());
        assert!(with(&|s| s.normal[0] = row(wide(vec![("\u{4f60}", 2), ("x", 1)]))).is_err());
        // more cells than the Host model can hold
        let mut big = snapshot(200, 60);
        big.normal.extend((0..100).map(|_| blank(200)));
        assert!(big.validate().is_err());
    }
    #[test]
    fn encode_refuses_what_the_host_would_reject() {
        let input = |n| TerminalClientMessage::Input {
            input_seq: 1,
            bytes: vec![b'a'; n],
        };
        assert!(input(MAX_INPUT).encode().is_ok());
        assert!(input(MAX_INPUT + 1).encode().is_err());
        assert!(input(0).encode().is_err());
    }
    #[test]
    fn decoder_survives_arbitrary_bytes() {
        // Cheap deterministic fuzz: decoders must return an error, never panic.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..200 {
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let _ = TerminalHostMessage::decode(&bytes);
            let _ = TerminalClientMessage::decode(&bytes);
        }
    }
}
