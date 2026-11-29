//! Renderer-ready decoding of `terminal` stream messages, and the client-message encoder.
//! Sans-I/O and stateless: a Host message (postcard, [`terminal_wire`]) becomes flat
//! little-endian `u32` words plus one UTF-8 blob, so a platform can hand the buffer to a
//! typed array without parsing anything. The layout is documented in `README.md`
//! (`terminal.decode`).
use lomi_remote_protocol::{
    streams::ResyncReason,
    terminal_wire::{
        BufferDelta, Color, ColorEntry, Delta, Row, RowDelta, Run, Snapshot, State, Style,
        TerminalClientMessage, TerminalHostMessage,
    },
};

pub const KIND_SNAPSHOT: u32 = 1;
pub const KIND_DELTA: u32 = 2;
pub const KIND_EXIT: u32 = 3;
pub const KIND_CONTROL: u32 = 4;
pub const KIND_RESYNC: u32 = 5;
pub const KIND_LEASE: u32 = 6;
pub const KIND_RELEASED: u32 = 7;
pub const KIND_INPUT_ACK: u32 = 8;
pub const KIND_RESIZE_ACK: u32 = 9;
pub const KIND_ERROR: u32 = 10;

/// Bit 31 of a cell's first word: the text is in the blob at the offset in the low bits.
pub const GLYPH_BLOB: u32 = 1 << 31;

/// Words, then the blob. The first word is the kind, the second the number of words after
/// the two header words; whatever follows them is the blob.
#[derive(Default)]
struct Out {
    words: Vec<u32>,
    blob: Vec<u8>,
    /// A value did not fit its packed field; the message is refused rather than truncated.
    overflow: bool,
}
impl Out {
    /// A blob position or length as a word.
    fn at(&mut self) -> u32 {
        u32::try_from(self.blob.len()).unwrap_or_else(|_| {
            self.overflow = true;
            0
        })
    }
    fn w(&mut self, v: u32) {
        self.words.push(v);
    }
    fn w64(&mut self, v: u64) {
        self.w(v as u32);
        self.w((v >> 32) as u32);
    }
    /// `(offset, length)` words of a blob string.
    fn text(&mut self, s: &str) {
        let at = self.at();
        self.w(at);
        self.w(u32::try_from(s.len()).unwrap_or_default());
        self.blob.extend_from_slice(s.as_bytes());
    }
    fn opt_text(&mut self, s: Option<&str>) {
        self.w(u32::from(s.is_some()));
        self.text(s.unwrap_or(""));
    }
    fn finish(self, kind: u32) -> Result<Vec<u8>, &'static str> {
        if self.overflow {
            return Err("message too large to pack");
        }
        let mut out = Vec::with_capacity(8 + self.words.len() * 4 + self.blob.len());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(self.words.len() as u32).to_le_bytes());
        for w in self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&self.blob);
        Ok(out)
    }
    /// A cell is two words: the glyph (a scalar value, 0 for an empty spacer, or
    /// `GLYPH_BLOB | blob offset` for text of several scalars) and `style | width << 16 |
    /// blob length << 18` (the length only for blob text).
    fn cell(&mut self, text: &str, width: u8, style: u16) {
        let mut chars = text.chars();
        let (glyph, len) = match (chars.next(), chars.next()) {
            (None, _) => (0, 0),
            (Some(c), None) => (c as u32, 0),
            _ => {
                let at = self.at();
                self.blob.extend_from_slice(text.as_bytes());
                // 31 bits of offset and 14 bits of length are all a cell has room for.
                if at >= GLYPH_BLOB || text.len() >= 1 << 14 {
                    self.overflow = true;
                }
                (GLYPH_BLOB | at, text.len() as u32 & 0x3fff)
            }
        };
        self.w(glyph);
        self.w(u32::from(style) | u32::from(width) << 16 | len << 18);
    }
    /// A snapshot row: its runs cover every column, so only the cells are written.
    fn flat(&mut self, runs: &[Run]) {
        for run in runs {
            self.run(run);
        }
    }
    /// A delta row: the number of runs, then each as `col, length, cells`.
    fn segments(&mut self, runs: &[Run]) {
        self.w(runs.len() as u32);
        for run in runs {
            self.w(run.col() as u32);
            self.w(run.len() as u32);
            self.run(run);
        }
    }
    fn run(&mut self, run: &Run) {
        let style = run.style() as u16;
        match run {
            Run::Text { text, .. } => {
                for c in text.chars() {
                    self.cell(c.encode_utf8(&mut [0; 4]), 1, style);
                }
            }
            Run::Fill { count, text, .. } => {
                for _ in 0..*count {
                    self.cell(text, 1, style);
                }
            }
            Run::Cells { cells, .. } => {
                for c in cells {
                    self.cell(&c.text, c.width, style);
                }
            }
        }
    }
    /// Eight words: active, cursor x, cursor y, cursor shape, blinking, modes, mouse tracking,
    /// mouse encoding.
    fn state(&mut self, s: &State) {
        for v in [
            s.active.into(),
            s.cursor_x.into(),
            s.cursor_y.into(),
            s.cursor_shape.into(),
            u32::from(s.cursor_blinking),
            s.modes.into(),
            s.mouse_tracking.into(),
            s.mouse_encoding.into(),
        ] {
            self.w(v);
        }
    }
    fn colors(&mut self, colors: &[ColorEntry]) {
        self.w(colors.len() as u32);
        for c in colors {
            self.w(u32::from(c.index));
            self.w(u32::from(c.rgb[0]) << 16 | u32::from(c.rgb[1]) << 8 | u32::from(c.rgb[2]));
        }
    }
    /// Styles are five words each: fg, bg, underline colour, `flags | underline << 8`, link
    /// (index + 1 into the link table after the styles, 0 for none).
    fn styles(&mut self, styles: &[Style]) {
        self.w(styles.len() as u32);
        let mut links = Vec::new();
        for s in styles {
            self.w(color(Some(s.fg)));
            self.w(color(Some(s.bg)));
            self.w(color(s.underline_color));
            self.w(u32::from(s.flags) | u32::from(s.underline) << 8);
            self.w(s.link.as_ref().map_or(0, |l| {
                links.push(l);
                links.len() as u32
            }));
        }
        self.w(links.len() as u32);
        for l in links {
            self.text(&l.id);
            self.text(&l.uri);
        }
    }
}
/// `0` default, `1 << 24 | index`, `2 << 24 | 0xRRGGBB`; `3 << 24` for no colour.
fn color(c: Option<Color>) -> u32 {
    match c {
        Some(Color::Default) => 0,
        Some(Color::Indexed(i)) => 1 << 24 | u32::from(i),
        Some(Color::Rgb(r, g, b)) => {
            2 << 24 | u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b)
        }
        None => 3 << 24,
    }
}
fn resync_code(r: ResyncReason) -> u32 {
    use ResyncReason::*;
    match r {
        Gap => 0,
        StaleCursor => 1,
        WorkspaceEpochChanged => 2,
        RuntimeChanged => 3,
        SessionEpochChanged => 4,
        ProfileChanged => 5,
        SubscriberOverflow => 6,
        WatchOverflow => 7,
        SnapshotInvalid => 8,
        AssemblyTimeout => 9,
    }
}

fn snapshot(s: &Snapshot) -> Result<Vec<u8>, &'static str> {
    let mut o = Out::default();
    o.w64(s.through_seq);
    o.w(u32::from(s.cols));
    o.w(u32::from(s.rows));
    o.state(&s.state);
    o.opt_text(s.title.as_deref());
    o.opt_text(s.cwd.as_deref());
    o.colors(&s.colors);
    o.styles(&s.styles);
    for buffer in [&s.normal, &s.alternate] {
        o.w(buffer.len() as u32);
        for row in buffer.iter() {
            o.w(u32::from(row.wrapped));
        }
        for Row { runs, .. } in buffer.iter() {
            o.flat(runs);
        }
    }
    o.finish(KIND_SNAPSHOT)
}
fn buffer_delta(o: &mut Out, b: &BufferDelta) {
    o.w(b.drop_front);
    o.w(b.lines);
    o.w(b.rows.len() as u32);
    for RowDelta {
        index,
        wrapped,
        runs,
    } in &b.rows
    {
        o.w(*index);
        o.w(u32::from(*wrapped));
        o.segments(runs);
    }
}
fn delta(d: &Delta) -> Result<Vec<u8>, &'static str> {
    let mut o = Out::default();
    o.w64(d.seq);
    let present = [
        d.state.is_some(),
        d.title.is_some(),
        d.colors.is_some(),
        d.cwd.is_some(),
        d.normal.is_some(),
        d.alternate.is_some(),
    ];
    o.w(present
        .iter()
        .enumerate()
        .fold(0, |bits, (i, p)| bits | u32::from(*p) << i));
    if let Some(s) = &d.state {
        o.state(s);
    }
    if let Some(t) = &d.title {
        o.opt_text(t.as_deref());
    }
    if let Some(c) = &d.colors {
        o.colors(c);
    }
    if let Some(c) = &d.cwd {
        o.opt_text(c.as_deref());
    }
    o.styles(&d.styles);
    for b in [&d.normal, &d.alternate].into_iter().flatten() {
        buffer_delta(&mut o, b);
    }
    o.finish(KIND_DELTA)
}

/// One Host message as flat words and a blob. The result starts with three zero bytes so that,
/// behind the bridge's status byte, the words are 4-byte aligned.
pub fn decode(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let body = match TerminalHostMessage::decode(payload)? {
        TerminalHostMessage::Snapshot(s) => snapshot(&s)?,
        TerminalHostMessage::Delta(d) => delta(&d)?,
        TerminalHostMessage::Exit { seq, code } => {
            let mut o = Out::default();
            o.w64(seq);
            o.w(u32::from(code.is_some()));
            o.w(code.unwrap_or(0) as u32);
            o.finish(KIND_EXIT)?
        }
        TerminalHostMessage::Control {
            seq,
            version,
            controlled,
        } => {
            let mut o = Out::default();
            o.w64(seq);
            o.w64(version);
            o.w(u32::from(controlled));
            o.finish(KIND_CONTROL)?
        }
        TerminalHostMessage::Resync { reason } => {
            let mut o = Out::default();
            o.w(resync_code(reason));
            o.finish(KIND_RESYNC)?
        }
        TerminalHostMessage::Lease {
            version,
            expires_in_ms,
            next_input_seq,
            next_resize_seq,
        } => {
            let mut o = Out::default();
            o.w64(version);
            o.w(expires_in_ms);
            o.w64(next_input_seq);
            o.w64(next_resize_seq);
            o.finish(KIND_LEASE)?
        }
        TerminalHostMessage::Released => Out::default().finish(KIND_RELEASED)?,
        TerminalHostMessage::InputAck {
            input_seq,
            accepted,
        } => {
            let mut o = Out::default();
            o.w64(input_seq);
            o.w(accepted);
            o.finish(KIND_INPUT_ACK)?
        }
        TerminalHostMessage::ResizeAck {
            resize_seq,
            cols,
            rows,
        } => {
            let mut o = Out::default();
            o.w64(resize_seq);
            o.w(u32::from(cols));
            o.w(u32::from(rows));
            o.finish(KIND_RESIZE_ACK)?
        }
        TerminalHostMessage::Error { code } => {
            let mut o = Out::default();
            o.text(&code);
            o.finish(KIND_ERROR)?
        }
    };
    let mut out = vec![0; 3];
    out.extend(body);
    Ok(out)
}

pub fn encode(message: &TerminalClientMessage) -> Result<Vec<u8>, &'static str> {
    message.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lomi_remote_protocol::terminal_wire::*;

    fn plain() -> Style {
        Style {
            fg: Color::Default,
            bg: Color::Rgb(1, 2, 3),
            underline_color: None,
            flags: FLAG_BOLD,
            underline: 0,
            link: Some(Link {
                id: "i".into(),
                uri: "https://e.x".into(),
            }),
        }
    }
    fn state() -> State {
        State {
            active: 0,
            cursor_x: 2,
            cursor_y: 1,
            cursor_shape: 2,
            cursor_blinking: true,
            modes: MODE_CURSOR_VISIBLE,
            mouse_tracking: 0,
            mouse_encoding: 2,
        }
    }
    fn words(out: &[u8]) -> (u32, Vec<u32>, Vec<u8>) {
        assert_eq!(&out[..3], &[0, 0, 0]);
        let body = &out[3..];
        let word = |i: usize| u32::from_le_bytes(body[i * 4..i * 4 + 4].try_into().unwrap());
        let n = word(1) as usize;
        (
            word(0),
            (0..n).map(|i| word(2 + i)).collect(),
            body[8 + n * 4..].to_vec(),
        )
    }

    #[test]
    fn snapshot_is_a_dense_grid_with_a_blob() {
        let row = |text: &str| Row {
            wrapped: text == "ab",
            runs: vec![
                Run::Text {
                    col: 0,
                    style: 0,
                    text: text.into(),
                },
                Run::Cells {
                    col: 2,
                    style: 0,
                    cells: vec![Cell {
                        text: "e\u{301}".into(),
                        width: 1,
                    }],
                },
            ],
        };
        let message = TerminalHostMessage::Snapshot(Snapshot {
            through_seq: 5 | 1 << 32,
            cols: 3,
            rows: 2,
            styles: vec![plain()],
            normal: vec![row("ab"), row("cd")],
            alternate: vec![row("ab"), row("cd")],
            state: state(),
            title: Some("t".into()),
            colors: vec![ColorEntry {
                index: 4,
                rgb: [255, 0, 1],
            }],
            cwd: None,
        });
        let (kind, w, blob) = words(&decode(&message.encode().unwrap()).unwrap());
        assert_eq!(kind, KIND_SNAPSHOT);
        assert_eq!(&w[..4], &[5, 1, 3, 2]); // seq lo, hi, cols, rows
        assert_eq!(&w[4..12], &[0, 2, 1, 2, 1, 128, 0, 2]);
        // title (set, off 0, len 1), cwd (unset, off 1, len 0)
        assert_eq!(&w[12..18], &[1, 0, 1, 0, 1, 0]);
        // one colour
        assert_eq!(&w[18..21], &[1, 4, 0x00ff_0001]);
        // one style: fg default, bg rgb, no underline colour, bold, link 1; then the link table
        assert_eq!(
            &w[21..27],
            &[1, 0, 2 << 24 | 0x010203, 3 << 24, u32::from(FLAG_BOLD), 1]
        );
        assert_eq!(&w[27..32], &[1, 1, 1, 2, 11]); // links: 1; id off 1 len 1; uri off 2 len 11
        assert_eq!(
            blob,
            "tihttps://e.x"
                .to_owned()
                .into_bytes()
                .into_iter()
                .chain("e\u{301}".repeat(4).into_bytes())
                .collect::<Vec<u8>>()
        );
        // normal buffer: 2 lines, wrapped flags, then 3 cells x 2 words per line
        assert_eq!(&w[32..35], &[2, 1, 0]);
        assert_eq!(w.len(), 32 + 3 + 2 * 3 * 2 + 1 + 2 + 2 * 3 * 2);
        assert_eq!(&w[35..39], &['a' as u32, 1 << 16, 'b' as u32, 1 << 16]);
        // the combining cell is blob text: bit 31 + offset, length 3 above the width
        assert_eq!(w[39], GLYPH_BLOB | 13);
        assert_eq!(w[40], 1 << 16 | 3 << 18);
    }
    #[test]
    fn delta_carries_segments_and_only_what_changed() {
        let message = TerminalHostMessage::Delta(Delta {
            seq: 9,
            styles: vec![plain()],
            normal: Some(BufferDelta {
                drop_front: 1,
                lines: 4,
                rows: vec![RowDelta {
                    index: 3,
                    wrapped: false,
                    runs: vec![
                        Run::Text {
                            col: 2,
                            style: 0,
                            text: "hi".into(),
                        },
                        Run::Fill {
                            col: 10,
                            style: 0,
                            count: 3,
                            text: " ".into(),
                        },
                    ],
                }],
            }),
            alternate: None,
            state: Some(state()),
            title: Some(None),
            colors: None,
            cwd: None,
        });
        let (kind, w, _) = words(&decode(&message.encode().unwrap()).unwrap());
        assert_eq!(kind, KIND_DELTA);
        assert_eq!(&w[..3], &[9, 0, 0b10011]); // seq, present: state, title, normal
        let at = 3 + 8 + 3; // after the state words and the title (unset)
        assert_eq!(w[3 + 8], 0, "title cleared");
        let styles = at; // 1 style (5 words) + 1 link (4 words) + counts
        assert_eq!(w[styles], 1);
        let buffer = styles + 1 + 5 + 1 + 4;
        // dropFront, lines, rows, then index, wrapped, segments, (col, len, cells...) x 2
        assert_eq!(&w[buffer..buffer + 7], &[1, 4, 1, 3, 0, 2, 2]);
        assert_eq!(w[buffer + 7], 2);
        assert_eq!(w[buffer + 8 + 4], 10);
        assert_eq!(w[buffer + 8 + 5], 3);
        assert_eq!(w.len(), buffer + 8 + 6 + 6);
    }
    #[test]
    fn replies_and_errors() {
        let enc = |m: TerminalHostMessage| words(&decode(&m.encode().unwrap()).unwrap());
        let (k, w, _) = enc(TerminalHostMessage::Lease {
            version: 3,
            expires_in_ms: 5000,
            next_input_seq: 1 << 33,
            next_resize_seq: 2,
        });
        assert_eq!((k, w), (KIND_LEASE, vec![3, 0, 5000, 0, 2, 2, 0]));
        let (k, w, blob) = enc(TerminalHostMessage::Error {
            code: "CONTROL_REQUIRED".into(),
        });
        assert_eq!(
            (k, w, blob),
            (KIND_ERROR, vec![0, 16], b"CONTROL_REQUIRED".to_vec())
        );
        let (k, w, _) = enc(TerminalHostMessage::Resync {
            reason: ResyncReason::SubscriberOverflow,
        });
        assert_eq!((k, w), (KIND_RESYNC, vec![6]));
        assert!(decode(&[1, 2, 3]).is_err());
    }
    #[test]
    fn a_small_message_cannot_expand_beyond_the_model_size() {
        // 120 rows of one 512-cell fill each is a few hundred bytes of postcard and 61 440 cells.
        let rows = (0..120)
            .map(|i| RowDelta {
                index: i,
                wrapped: false,
                runs: vec![Run::Fill {
                    col: 0,
                    style: 0,
                    count: 512,
                    text: " ".into(),
                }],
            })
            .collect();
        let message = TerminalHostMessage::Delta(Delta {
            seq: 1,
            styles: vec![plain()],
            normal: Some(BufferDelta {
                drop_front: 0,
                lines: 120,
                rows,
            }),
            alternate: None,
            state: None,
            title: None,
            colors: None,
            cwd: None,
        });
        let bytes = message.encode().unwrap();
        assert!(bytes.len() < 2000);
        assert!(decode(&bytes).is_err());
    }
}
