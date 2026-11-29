//! P4.1: recorded PTY sessions replayed through the Host model. After every chunk the client
//! built from deltas must equal the Host snapshot, and at the end the visible grid must equal a
//! reference model that saw the same bytes unsplit. See `fixtures/README.md`.
use super::*;
use crate::tests::resolved;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags as CellFlags;
use lomi_remote_protocol::terminal_wire as w;
use w::Screen;

const SESSIONS: [(&str, &[u8]); 5] = [
    ("vim", include_bytes!("../fixtures/vim.bin")),
    ("less", include_bytes!("../fixtures/less.bin")),
    ("top", include_bytes!("../fixtures/top.bin")),
    ("tmux", include_bytes!("../fixtures/tmux.bin")),
    ("agent", include_bytes!("../fixtures/agent.bin")),
];
const START: (usize, usize) = (40, 120);
/// (fraction of the stream in 1/3, rows, cols)
const RESIZES: [(usize, usize, usize); 2] = [(1, 30, 100), (2, 45, 130)];

/// The visible grid of the reference model as plain text, trailing blanks trimmed.
fn reference_text(t: &TerminalState) -> Vec<String> {
    let grid = t.term.grid();
    (0..grid.screen_lines() as i32)
        .map(|y| {
            let row = &grid[Line(y)];
            let mut s = String::new();
            for x in 0..grid.columns() {
                let c = &row[Column(x)];
                if c.flags.contains(CellFlags::WIDE_CHAR_SPACER) {
                    continue;
                }
                s.push(c.c);
                for z in c.zerowidth().into_iter().flatten() {
                    s.push(*z);
                }
            }
            s.trim_end().to_string()
        })
        .collect()
}
fn client_text(c: &Screen) -> Vec<String> {
    let lines = if c.state.active == 1 {
        &c.alternate
    } else {
        &c.normal
    };
    lines[lines.len() - c.rows..]
        .iter()
        .map(|l| {
            let s: String = l
                .cells
                .iter()
                .filter(|c| c.width > 0)
                .map(|c| c.text.as_str())
                .collect();
            s.trim_end().to_string()
        })
        .collect()
}
/// Resolved screens minus the sequence number (the reference is fed unsplit).
fn same(a: &Screen, b: &Screen) -> bool {
    let (mut x, mut y) = (resolved(a), resolved(b));
    x.6 = 0;
    y.6 = 0;
    x == y
}
/// `same`, ignoring auto-generated hyperlink ids: alacritty numbers them with a process-wide
/// counter, so two models in one process never agree on them.
fn same_unsplit(a: &Screen, b: &Screen) -> bool {
    let strip = |s: &Screen| {
        let mut r = resolved(s);
        r.6 = 0;
        for line in r.0.iter_mut().chain(r.1.iter_mut()) {
            for cell in line {
                if let Some(l) = cell.2.link.as_mut() {
                    l.id.clear();
                }
            }
        }
        r
    };
    strip(a) == strip(b)
}
fn p50(v: &mut [usize]) -> usize {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}
/// Chunk ends: `Random` mixes 1..3000 byte pieces; `AfterEsc` cuts right after every ESC.
fn cuts(data: &[u8], after_esc: bool) -> Vec<usize> {
    let mut out = Vec::new();
    let (mut at, mut seed) = (0usize, 0x2545_f491u32);
    while at < data.len() {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut n = [1, 2, 3, 7, 64, 500, 3000][(seed >> 24) as usize % 7];
        if after_esc {
            n = data[at..]
                .iter()
                .position(|b| *b == 0x1b)
                .map_or(data.len() - at, |p| p + 1);
        }
        at = (at + n).min(data.len());
        out.push(at);
    }
    out
}

fn replay(name: &str, data: &[u8], after_esc: bool) -> (usize, Vec<usize>) {
    let mut term = TerminalState::new(START.0, START.1, 128).unwrap();
    let mut reference = TerminalState::new(START.0, START.1, 128).unwrap();
    let mut client = Screen::from_snapshot(&term.snapshot().unwrap()).unwrap();
    let (mut deltas, mut from, mut seen) = (Vec::new(), 0, 0);
    let mut resizes = RESIZES.iter().peekable();
    for end in cuts(data, after_esc) {
        term.feed(&data[from..end]).unwrap();
        // the reference sees each segment between resizes unsplit
        let at_resize = resizes.peek().is_some_and(|r| end * 3 >= data.len() * r.0);
        if at_resize || end == data.len() {
            reference.feed(&data[seen..end]).unwrap();
            seen = end;
        }
        match term.take_update().unwrap() {
            Update::Delta(d) => {
                deltas.push(
                    w::TerminalHostMessage::Delta((*d).clone())
                        .encode()
                        .unwrap()
                        .len(),
                );
                client.apply(&d).unwrap();
            }
            Update::Snapshot(s) => client = Screen::from_snapshot(&s).unwrap(),
        }
        // the ESC pass has thousands of tiny chunks: compare every 8th, the last one included
        if !after_esc || deltas.len() % 8 == 0 || end == data.len() {
            let fresh = Screen::from_snapshot(&term.snapshot().unwrap()).unwrap();
            assert!(
                same(&client, &fresh),
                "{name}: delta screen differs from snapshot at byte {end}"
            );
        }
        from = end;
        if at_resize {
            let (_, rows, cols) = *resizes.next().unwrap();
            term.resize(rows, cols).unwrap();
            reference.resize(rows, cols).unwrap();
            match term.take_update().unwrap() {
                Update::Snapshot(s) => client = Screen::from_snapshot(&s).unwrap(),
                Update::Delta(_) => panic!("{name}: resize must send a snapshot"),
            }
        }
    }
    assert_eq!(
        client_text(&client),
        reference_text(&reference),
        "{name}: visible grid"
    );
    let (r, f) = (
        Screen::from_snapshot(&reference.snapshot().unwrap()).unwrap(),
        Screen::from_snapshot(&term.snapshot().unwrap()).unwrap(),
    );
    assert!(
        same_unsplit(&f, &r),
        "{name} after_esc={after_esc}: chunked Host differs from the unsplit reference"
    );
    let snapshot = w::TerminalHostMessage::Snapshot(term.snapshot().unwrap())
        .encode()
        .unwrap()
        .len();
    (snapshot, deltas)
}
#[test]
fn recorded_sessions_replay_exactly_in_any_chunking() {
    for (name, data) in SESSIONS {
        for after_esc in [false, true] {
            let (snapshot, mut deltas) = replay(name, data, after_esc);
            let max = deltas.iter().max().copied().unwrap_or(0);
            eprintln!(
                "{name:6} {} input {:6} B  snapshot {snapshot:6} B  deltas {:5} p50 {:5} B max {max:6} B",
                if after_esc { "esc " } else { "rand" },
                data.len(),
                deltas.len(),
                p50(&mut deltas)
            );
        }
    }
}
