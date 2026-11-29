//! Capture of the engine grids as `terminal_wire` messages, and the change tracking behind
//! deltas. The tracker keeps one hash per cell of what clients last received; a delta is the
//! cells whose hash moved, so nothing is built (or compared as text) for the unchanged rest.
use super::*;
use lomi_remote_protocol::terminal_wire as w;
use std::collections::HashMap;

/// Runs of changed cells closer than this are sent as one run.
const MERGE_GAP: usize = 3;
/// Identical cells from this count on are a `Fill`.
const FILL_MIN: usize = 4;
/// Shift candidates tried when lines moved; the result is exact for any shift, only its size
/// depends on the pick.
const SHIFT_CANDIDATES: usize = 16;
/// Encoded bytes one cell can cost at most: its own run, style entry and cell.
const CELL_WEIGHT: usize = 28;
/// Past this estimate the wire drops combining marks and links ("strip"), which bounds a
/// snapshot (and so a delta) well under the 1 MiB message limit: a stripped cell costs at
/// most about 20 bytes and the model holds at most `MAX_CELLS` of them.
const STRIP_ABOVE: usize = 700 * 1024;

#[derive(Default)]
struct Hash(u64);
impl Hash {
    fn mix(&mut self, v: u64) {
        self.0 = (self.0 ^ v)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(29);
    }
    fn text(&mut self, s: &str) {
        for b in s.bytes() {
            self.mix(u64::from(b));
        }
        self.mix(0xFF);
    }
}
fn color_bits(c: EngineColor) -> u64 {
    match c {
        EngineColor::Named(n) => n as u64,
        EngineColor::Indexed(i) => (1 << 32) | u64::from(i),
        EngineColor::Spec(c) => {
            (2 << 32) | u64::from(c.r) << 16 | u64::from(c.g) << 8 | u64::from(c.b)
        }
    }
}
fn cell_hash(c: &EngineCell) -> u64 {
    let mut h = Hash::default();
    h.mix(u64::from(c.c) | u64::from(c.flags.bits()) << 32);
    h.mix(color_bits(c.fg));
    h.mix(color_bits(c.bg));
    if let Some(z) = c.zerowidth() {
        for ch in z {
            h.mix(u64::from(*ch));
        }
    }
    if let Some(u) = c.underline_color() {
        h.mix(color_bits(u) | 1 << 40);
    }
    if let Some(l) = c.hyperlink() {
        h.text(l.id());
        h.text(l.uri());
    }
    h.0
}

/// What a client holds of one buffer.
#[derive(Default, Clone)]
struct Track {
    cols: usize,
    lines: usize,
    cells: Vec<u64>,
    rows: Vec<u64>,
    wrapped: Vec<bool>,
    /// Upper estimate of the encoded size of the whole buffer.
    weight: usize,
}
impl Track {
    fn capture(grid: &Grid<EngineCell>) -> Self {
        let cols = grid.columns();
        let history = grid.history_size();
        let lines = history + grid.screen_lines();
        let mut t = Self {
            cols,
            lines,
            cells: Vec::with_capacity(lines * cols),
            rows: Vec::with_capacity(lines),
            wrapped: Vec::with_capacity(lines),
            weight: 0,
        };
        let mut link: Option<(String, String)> = None;
        let mut wrapped = false;
        for line in -(history as i32)..grid.screen_lines() as i32 {
            let row = &grid[Line(line)];
            let mut h = Hash::default();
            for col in 0..cols {
                let cell = &row[Column(col)];
                let v = cell_hash(cell);
                t.weight += CELL_WEIGHT
                    + cell.c.len_utf8()
                    + cell
                        .zerowidth()
                        .map_or(0, |z| z.iter().map(|c| c.len_utf8()).sum());
                if let Some(l) = cell.hyperlink() {
                    // A link is one style entry however many cells share it.
                    if link
                        .as_ref()
                        .is_none_or(|(i, u)| i != l.id() || u != l.uri())
                    {
                        t.weight += l.id().len() + l.uri().len();
                        link = Some((l.id().to_owned(), l.uri().to_owned()));
                    }
                } else {
                    link = None;
                }
                h.mix(v);
                t.cells.push(v);
            }
            t.rows.push(h.0);
            t.wrapped.push(wrapped);
            wrapped = row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
        }
        t
    }
    fn row(&self, i: usize) -> &[u64] {
        &self.cells[i * self.cols..(i + 1) * self.cols]
    }
    /// Lines the client should drop from the front so most of the rest lines up.
    fn shift_to(&self, new: &Self) -> usize {
        let matches = |s: usize| {
            (0..new.lines.min(self.lines.saturating_sub(s)))
                .filter(|&i| new.rows[i] == self.rows[i + s])
                .count()
        };
        let mut best = (0, matches(0));
        let first = new.rows.first().copied();
        for s in (1..self.lines)
            .filter(|&s| Some(self.rows[s]) == first)
            .take(SHIFT_CANDIDATES)
        {
            let m = matches(s);
            if m > best.1 {
                best = (s, m);
            }
        }
        best.0
    }
}

/// Style indices of one message.
#[derive(Default)]
struct Styles {
    index: HashMap<w::Style, u16>,
    list: Vec<w::Style>,
}
impl Styles {
    fn id(&mut self, style: w::Style) -> u16 {
        if let Some(i) = self.index.get(&style) {
            return *i;
        }
        let i = self.list.len() as u16;
        self.index.insert(style.clone(), i);
        self.list.push(style);
        i
    }
}

fn wire_color(c: EngineColor) -> w::Color {
    match c {
        EngineColor::Spec(c) => w::Color::Rgb(c.r, c.g, c.b),
        EngineColor::Indexed(i) => w::Color::Indexed(i),
        EngineColor::Named(NamedColor::Foreground | NamedColor::Background) => w::Color::Default,
        // Dim and cursor colours sit beyond the 256 palette entries.
        EngineColor::Named(n) if (n as usize) < 256 => w::Color::Indexed(n as u8),
        EngineColor::Named(_) => w::Color::Default,
    }
}
fn wire_style(c: &EngineCell, strip: bool) -> w::Style {
    let flags = [
        (Flags::BOLD, w::FLAG_BOLD),
        (Flags::DIM, w::FLAG_DIM),
        (Flags::ITALIC, w::FLAG_ITALIC),
        (Flags::INVERSE, w::FLAG_INVERSE),
        (Flags::HIDDEN, w::FLAG_HIDDEN),
        (Flags::STRIKEOUT, w::FLAG_STRIKE),
    ]
    .into_iter()
    .filter(|(f, _)| c.flags.contains(*f))
    .fold(0, |acc, (_, bit)| acc | bit);
    let underline = [
        Flags::UNDERLINE,
        Flags::DOUBLE_UNDERLINE,
        Flags::UNDERCURL,
        Flags::DOTTED_UNDERLINE,
        Flags::DASHED_UNDERLINE,
    ]
    .iter()
    .position(|f| c.flags.contains(*f))
    .map_or(0, |i| i as u8 + 1);
    w::Style {
        fg: wire_color(c.fg),
        bg: wire_color(c.bg),
        underline_color: c.underline_color().map(wire_color),
        flags,
        underline,
        link: c.hyperlink().filter(|_| !strip).and_then(|h| {
            valid_hyperlink(h.id(), h.uri()).then(|| w::Link {
                id: h.id().into(),
                uri: h.uri().into(),
            })
        }),
    }
}

enum Repr {
    /// One width-1 cell, one scalar.
    Simple(char),
    Complex(String, u8),
}
fn repr(c: &EngineCell, strip: bool) -> Repr {
    let spacer = c.flags.contains(Flags::WIDE_CHAR_SPACER);
    let wide = c.flags.contains(Flags::WIDE_CHAR);
    if !spacer && !wide && (strip || c.zerowidth().is_none()) && !c.c.is_control() {
        return Repr::Simple(c.c);
    }
    let mut text = if spacer {
        String::new()
    } else {
        c.c.to_string()
    };
    if !spacer
        && !strip
        && let Some(extra) = c.zerowidth()
    {
        text.extend(extra);
    }
    Repr::Complex(
        project_text(&text, 128),
        if spacer {
            0
        } else if wide {
            2
        } else {
            1
        },
    )
}

/// Cells `from..to` of `row` as runs; one style table serves the whole message.
fn runs(
    row: &EngineRow<EngineCell>,
    from: usize,
    to: usize,
    styles: &mut Styles,
    strip: bool,
) -> Vec<w::Run> {
    let cells: Vec<(Repr, u16)> = (from..to)
        .map(|col| {
            let c = &row[Column(col)];
            (repr(c, strip), styles.id(wire_style(c, strip)))
        })
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cells.len() {
        let (col, style) = ((from + i) as u16, cells[i].1);
        let same_style = |j: usize| cells[j].1 == style;
        if let Repr::Simple(ch) = cells[i].0 {
            let n = (i..cells.len())
                .take_while(|&j| same_style(j) && matches!(cells[j].0, Repr::Simple(c) if c == ch))
                .count();
            if n >= FILL_MIN {
                out.push(w::Run::Fill {
                    col,
                    style,
                    count: n as u16,
                    text: ch.into(),
                });
                i += n;
                continue;
            }
            let mut text = String::new();
            let mut j = i;
            while j < cells.len() && same_style(j) {
                let Repr::Simple(c) = cells[j].0 else { break };
                let same = (j..cells.len())
                    .take_while(|&k| {
                        same_style(k) && matches!(cells[k].0, Repr::Simple(x) if x == c)
                    })
                    .count();
                if same >= FILL_MIN {
                    break;
                }
                text.push(c);
                j += 1;
            }
            out.push(w::Run::Text { col, style, text });
            i = j;
        } else {
            let mut list = Vec::new();
            let mut j = i;
            while j < cells.len() && same_style(j) {
                let cell = match &cells[j].0 {
                    Repr::Simple(c) => w::Cell {
                        text: c.to_string(),
                        width: 1,
                    },
                    Repr::Complex(t, width) => w::Cell {
                        text: t.clone(),
                        width: *width,
                    },
                };
                list.push(cell);
                j += 1;
                // Simple cells in the middle of a complex stretch stay in it.
                if matches!(cells.get(j), Some((Repr::Simple(_), _))) && same_style(j) {
                    let tail_simple = (j..cells.len())
                        .take_while(|&k| same_style(k) && matches!(cells[k].0, Repr::Simple(_)))
                        .count();
                    if tail_simple >= FILL_MIN || j + tail_simple >= cells.len() {
                        break;
                    }
                }
            }
            out.push(w::Run::Cells {
                col,
                style,
                cells: list,
            });
            i = j;
        }
    }
    out
}

fn buffer_state(grid: &Grid<EngineCell>) -> (u16, u16) {
    let c = &grid.cursor;
    (
        if c.input_needs_wrap {
            grid.columns()
        } else {
            c.point.column.0
        } as u16,
        c.point.line.0.max(0) as u16,
    )
}

/// What clients last received, apart from the cell hashes.
#[derive(Clone, Default)]
pub(super) struct Published {
    normal: Track,
    alternate: Track,
    state: Option<w::State>,
    title: Option<String>,
    colors: Vec<w::ColorEntry>,
    cwd: Option<String>,
}

/// A change to publish: `seq` is already the model's sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    Delta(Box<w::Delta>),
    /// Geometry changed: the client replaces everything.
    Snapshot(Box<w::Snapshot>),
}

impl TerminalState {
    fn wire_state(&self) -> w::State {
        let (normal, alternate) = self.term.checkpoint_grids();
        let m = *self.term.mode();
        let alt = m.contains(TermMode::ALT_SCREEN);
        let (cursor_x, cursor_y) = buffer_state(if alt { alternate } else { normal });
        let style = self.term.cursor_style();
        let bit = |mode, flag| if m.contains(mode) { flag } else { 0 };
        w::State {
            active: u8::from(alt),
            cursor_x,
            cursor_y,
            cursor_shape: match style.shape {
                CursorShape::Underline => 1,
                CursorShape::Beam => 2,
                _ => 0,
            },
            cursor_blinking: style.blinking,
            modes: bit(TermMode::APP_CURSOR, w::MODE_APP_CURSOR)
                | bit(TermMode::APP_KEYPAD, w::MODE_APP_KEYPAD)
                | bit(TermMode::BRACKETED_PASTE, w::MODE_BRACKETED_PASTE)
                | bit(TermMode::INSERT, w::MODE_INSERT)
                | bit(TermMode::ORIGIN, w::MODE_ORIGIN)
                | bit(TermMode::LINE_WRAP, w::MODE_WRAPAROUND)
                | bit(TermMode::FOCUS_IN_OUT, w::MODE_SEND_FOCUS)
                | bit(TermMode::SHOW_CURSOR, w::MODE_CURSOR_VISIBLE),
            mouse_tracking: if m.contains(TermMode::MOUSE_MOTION) {
                4
            } else if m.contains(TermMode::MOUSE_DRAG) {
                3
            } else if m.contains(TermMode::MOUSE_REPORT_CLICK) {
                2
            } else {
                0
            },
            mouse_encoding: if m.contains(TermMode::SGR_MOUSE) {
                2
            } else if m.contains(TermMode::UTF8_MOUSE) {
                1
            } else {
                0
            },
        }
    }
    fn wire_colors(&self) -> Vec<w::ColorEntry> {
        (0..259)
            .filter_map(|i| {
                self.term.colors()[i].map(|c| w::ColorEntry {
                    index: i as u16,
                    rgb: [c.r, c.g, c.b],
                })
            })
            .collect()
    }
    fn wire_title(&self) -> Option<String> {
        self.term.checkpoint_title().map(|s| project_text(s, 4096))
    }
    fn wire_cwd(&self) -> Option<String> {
        self.working_directory.clone()
    }
    fn wire_rows(grid: &Grid<EngineCell>, styles: &mut Styles, strip: bool) -> Vec<w::Row> {
        let history = grid.history_size();
        let cols = grid.columns();
        let mut wrapped = false;
        (-(history as i32)..grid.screen_lines() as i32)
            .map(|line| {
                let row = &grid[Line(line)];
                let out = w::Row {
                    wrapped,
                    runs: runs(row, 0, cols, styles, strip),
                };
                wrapped = row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
                out
            })
            .collect()
    }
    /// The whole state as one message, current through the model's sequence. Does not touch the
    /// change tracking: a client attaching later starts from this and then takes updates.
    pub fn snapshot(&self) -> Result<w::Snapshot, Error> {
        self.check_budget()?;
        let (normal, alternate) = self.term.checkpoint_grids();
        let strip = self.strip
            || Track::capture(normal).weight + Track::capture(alternate).weight > STRIP_ABOVE;
        let mut styles = Styles::default();
        let snapshot = w::Snapshot {
            through_seq: self.sequence,
            cols: self.cols as u16,
            rows: self.rows as u16,
            normal: Self::wire_rows(normal, &mut styles, strip),
            alternate: Self::wire_rows(alternate, &mut styles, strip),
            styles: Vec::new(),
            state: self.wire_state(),
            title: self.wire_title(),
            colors: self.wire_colors(),
            cwd: self.wire_cwd(),
        };
        let snapshot = w::Snapshot {
            styles: styles.list,
            ..snapshot
        };
        snapshot.validate().map_err(|_| Error::InvalidState)?;
        Ok(snapshot)
    }
    /// Makes the current state the one clients are known to hold. Call once at creation.
    pub(super) fn rebase(&mut self) {
        let (normal, alternate) = self.term.checkpoint_grids();
        self.published = Published {
            normal: Track::capture(normal),
            alternate: Track::capture(alternate),
            state: Some(self.wire_state()),
            title: self.wire_title(),
            colors: self.wire_colors(),
            cwd: self.wire_cwd(),
        };
    }
    /// What changed since the previous update (or creation), at the model's sequence. Always
    /// yields one: a sequence number with nothing to show is an empty delta.
    pub fn take_update(&mut self) -> Result<Update, Error> {
        let (normal_grid, alt_grid) = self.term.checkpoint_grids();
        let (normal, alternate) = (Track::capture(normal_grid), Track::capture(alt_grid));
        let old = &self.published;
        // A screen too heavy to encode in one message loses combining marks and links from
        // here on; the clients get a fresh snapshot at the switch.
        let heavy = !self.strip && normal.weight + alternate.weight > STRIP_ABOVE;
        if normal.cols != old.normal.cols || alternate.lines != old.alternate.lines || heavy {
            self.strip |= heavy;
            let snapshot = self.snapshot()?;
            self.rebase();
            return Ok(Update::Snapshot(Box::new(snapshot)));
        }
        let mut styles = Styles::default();
        let strip = self.strip;
        let normal_delta =
            Self::buffer_delta(&old.normal, &normal, normal_grid, &mut styles, strip);
        let alt_delta =
            Self::buffer_delta(&old.alternate, &alternate, alt_grid, &mut styles, strip);
        let (state, title, colors, cwd) = (
            self.wire_state(),
            self.wire_title(),
            self.wire_colors(),
            self.wire_cwd(),
        );
        let delta = w::Delta {
            seq: self.sequence,
            styles: styles.list,
            normal: normal_delta,
            alternate: alt_delta,
            state: (old.state != Some(state)).then_some(state),
            title: (old.title != title).then(|| title.clone()),
            colors: (old.colors != colors).then(|| colors.clone()),
            cwd: (old.cwd != cwd).then(|| cwd.clone()),
        };
        self.published = Published {
            normal,
            alternate,
            state: Some(state),
            title,
            colors,
            cwd,
        };
        Ok(Update::Delta(Box::new(delta)))
    }
    fn buffer_delta(
        old: &Track,
        new: &Track,
        grid: &Grid<EngineCell>,
        styles: &mut Styles,
        strip: bool,
    ) -> Option<w::BufferDelta> {
        let shift = old.shift_to(new);
        let kept = old.lines.saturating_sub(shift);
        let mut rows = Vec::new();
        for i in 0..new.lines {
            let line = Line(i as i32 - new.lines as i32 + grid.screen_lines() as i32);
            let row = &grid[line];
            let ranges: Vec<(usize, usize)> = if i < kept {
                if old.row(i + shift) == new.row(i) && old.wrapped[i + shift] == new.wrapped[i] {
                    continue;
                }
                let mut ranges: Vec<(usize, usize)> = Vec::new();
                for (col, (a, b)) in old.row(i + shift).iter().zip(new.row(i)).enumerate() {
                    if a == b {
                        continue;
                    }
                    match ranges.last_mut() {
                        Some(last) if col - last.1 <= MERGE_GAP => last.1 = col + 1,
                        _ => ranges.push((col, col + 1)),
                    }
                }
                widen(row, ranges, new.cols)
            } else {
                vec![(0, new.cols)]
            };
            rows.push(w::RowDelta {
                index: i as u32,
                wrapped: new.wrapped[i],
                runs: ranges
                    .into_iter()
                    .flat_map(|(from, to)| runs(row, from, to, styles, strip))
                    .collect(),
            });
        }
        (shift != 0 || new.lines != old.lines || !rows.is_empty()).then_some(w::BufferDelta {
            drop_front: shift as u32,
            lines: new.lines as u32,
            rows,
        })
    }
}

/// A run may not start at a spacer or end on a wide cell: take the other half along, and
/// join ranges that now touch.
fn widen(
    row: &EngineRow<EngineCell>,
    ranges: Vec<(usize, usize)>,
    cols: usize,
) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (mut from, mut to) in ranges {
        if from > 0 && row[Column(from)].flags.contains(Flags::WIDE_CHAR_SPACER) {
            from -= 1;
        }
        if to < cols && row[Column(to - 1)].flags.contains(Flags::WIDE_CHAR) {
            to += 1;
        }
        match out.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => out.push((from, to)),
        }
    }
    out
}
