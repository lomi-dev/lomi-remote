use super::*;
use lomi_remote_protocol::terminal_wire as w;

use w::Screen;

pub(super) type Resolved = (
    Vec<Vec<(String, u8, w::Style, bool)>>,
    Vec<Vec<(String, u8, w::Style, bool)>>,
    w::State,
    Option<String>,
    Vec<w::ColorEntry>,
    Option<String>,
    u64,
);
/// The screen with styles resolved: the interning order differs between a screen built from
/// deltas and one built from a snapshot.
pub(super) fn resolved(s: &Screen) -> Resolved {
    let lines = |l: &[w::Line]| {
        l.iter()
            .map(|l| {
                l.cells
                    .iter()
                    .map(|c| (c.text.clone(), c.width, s.style(c).clone(), l.wrapped))
                    .collect()
            })
            .collect()
    };
    (
        lines(&s.normal),
        lines(&s.alternate),
        s.state,
        s.title.clone(),
        s.colors.clone(),
        s.cwd.clone(),
        s.seq,
    )
}

/// Feeds `chunks` and checks, after every one, that the client built from deltas equals a
/// client built from a fresh snapshot. Returns the encoded size of every delta.
fn drive(term: &mut TerminalState, client: &mut Screen, chunks: &[&[u8]]) -> Vec<usize> {
    let mut sizes = Vec::new();
    for chunk in chunks {
        term.feed(chunk).unwrap();
        match term.take_update().unwrap() {
            Update::Delta(d) => {
                sizes.push(
                    w::TerminalHostMessage::Delta((*d).clone())
                        .encode()
                        .unwrap()
                        .len(),
                );
                client.apply(&d).unwrap();
            }
            Update::Snapshot(s) => *client = Screen::from_snapshot(&s).unwrap(),
        }
        assert_eq!(
            resolved(client),
            resolved(&Screen::from_snapshot(&term.snapshot().unwrap()).unwrap())
        );
    }
    sizes
}
fn setup(rows: usize, cols: usize, history: usize) -> (TerminalState, Screen) {
    let term = TerminalState::new(rows, cols, history).unwrap();
    let client = Screen::from_snapshot(&term.snapshot().unwrap()).unwrap();
    (term, client)
}

#[test]
fn one_character_echo_is_a_small_delta() {
    let (mut term, mut client) = setup(24, 80, 100);
    drive(&mut term, &mut client, &[b"$ "]);
    let sizes = drive(&mut term, &mut client, &[b"a"]);
    eprintln!("echo delta: {} bytes", sizes[0]);
    assert!(sizes[0] < 60, "echo delta is {} bytes", sizes[0]);
}
#[test]
fn deltas_track_text_colour_wide_and_combining_cells() {
    let (mut term, mut client) = setup(10, 40, 20);
    drive(
        &mut term,
        &mut client,
        &[
            b"hello \x1b[1;31mred\x1b[0m world\r\n",
            "wide: \u{4f60}\u{597d} e\u{301}x\r\n".as_bytes(),
            b"\x1b[38;2;1;2;3mtrue\x1b[48;5;200mbg\x1b[4:3mcurl\x1b[0m\r\n",
            b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\r\n",
            b"\x1b[3;1H\x1b[2K\x1b[10;40Hz",
            b"\x1b]0;a title\x07\x1b]7;file:///tmp\x1b\\",
            b"\x1b[?2004h\x1b[?25l\x1b[5 q",
        ],
    );
    assert!(client.state.modes & w::MODE_BRACKETED_PASTE != 0);
}
#[test]
fn scrolling_with_a_full_history_stays_exact_and_small() {
    let (mut term, mut client) = setup(10, 40, 20);
    let lines: Vec<String> = (0..300).map(|i| format!("line {i}\r\n")).collect();
    let chunks: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
    let sizes = drive(&mut term, &mut client, &chunks);
    // One new line at the bottom, shifted history: not a screenful.
    eprintln!("scroll-by-one delta: {} bytes", sizes.last().unwrap());
    assert!(
        *sizes.last().unwrap() < 120,
        "scroll delta is {} bytes",
        sizes.last().unwrap()
    );
    // Many lines in one read, more than the history holds.
    let burst: String = (0..200).map(|i| format!("burst {i}\r\n")).collect();
    drive(&mut term, &mut client, &[burst.as_bytes()]);
}
#[test]
fn alternate_screen_and_regions() {
    let (mut term, mut client) = setup(12, 30, 10);
    let base: String = (0..30).map(|i| format!("row {i}\r\n")).collect();
    drive(
        &mut term,
        &mut client,
        &[
            base.as_bytes(),
            b"\x1b[?1049h\x1b[2J\x1b[1;1Hvim\x1b[5;1Hmore",
            b"\x1b[3;8r\x1b[8;1H\n\n\n",
            b"\x1b[?1049l",
            b"\x1b[1;12r\x1b[12;1H\n\nafter",
        ],
    );
}
#[test]
fn resize_sends_a_snapshot_and_deltas_continue() {
    let (mut term, mut client) = setup(10, 40, 10);
    drive(&mut term, &mut client, &[b"abc\r\ndef\r\n"]);
    term.resize(12, 50).unwrap();
    match term.take_update().unwrap() {
        Update::Snapshot(s) => {
            assert_eq!((s.cols, s.rows, s.through_seq), (50, 12, term.sequence()));
            client = Screen::from_snapshot(&s).unwrap();
        }
        Update::Delta(_) => panic!("resize must send a snapshot"),
    }
    drive(&mut term, &mut client, &[b"ghi\r\n"]);
}
#[test]
fn a_big_resize_trims_history_instead_of_failing() {
    // 171x37 with 1000 history rows is far over the cell budget; the screen wins.
    let (mut term, mut client) = setup(24, 80, 1000);
    drive(&mut term, &mut client, &[b"abc\r\n"]);
    term.resize(37, 171).unwrap();
    match term.take_update().unwrap() {
        Update::Snapshot(s) => {
            assert_eq!((s.cols, s.rows), (171, 37));
            client = Screen::from_snapshot(&s).unwrap();
        }
        Update::Delta(_) => panic!("resize must send a snapshot"),
    }
    drive(&mut term, &mut client, &[b"ghi\r\n"]);
    term.resize(24, 80).unwrap();
}
#[test]
fn full_screen_snapshot_sizes() {
    let (mut term, _) = setup(60, 200, 0);
    let empty = w::TerminalHostMessage::Snapshot(term.snapshot().unwrap())
        .encode()
        .unwrap()
        .len();
    eprintln!("snapshot 200x60: empty {empty}");
    assert!(empty < 2000, "empty 200x60 snapshot is {empty} bytes");
    let mut text = String::new();
    for r in 0..60 {
        text.push_str(&format!(
            "\x1b[3{}m{:>3}  fn main() {{ println!(\"hello world\"); }} // a typical line of code\x1b[0m\r\n",
            r % 8,
            r
        ));
    }
    term.feed(text.as_bytes()).unwrap();
    let busy = w::TerminalHostMessage::Snapshot(term.snapshot().unwrap())
        .encode()
        .unwrap()
        .len();
    eprintln!("snapshot 200x60: code-filled {busy}");
    assert!(
        busy < 8 * 1024,
        "code-filled 200x60 snapshot is {busy} bytes"
    );
}

/// Colourised source-like output: `lines` lines for a screen of `cols` columns.
pub(crate) fn code_lines(lines: usize) -> String {
    (0..lines)
        .map(|r| {
            format!(
                "\x1b[3{}m{r:>4}\x1b[0m  let value_{r} = compute(&state, {r}); // line {r} of the sample\r\n",
                1 + r % 6
            )
        })
        .collect()
}
#[test]
fn realistic_large_snapshot_with_history_stays_small() {
    // 120x40 with a full 128-line history: the largest geometry the cell budget allows here.
    let (mut term, _) = setup(40, 120, 128);
    term.feed(code_lines(400).as_bytes()).unwrap();
    let snapshot = term.snapshot().unwrap();
    assert_eq!(snapshot.normal.len(), 40 + 128);
    let bytes = w::TerminalHostMessage::Snapshot(snapshot)
        .encode()
        .unwrap()
        .len();
    eprintln!("snapshot 120x40 + 128 history, code-filled: {bytes} bytes");
    assert!(bytes < 48 * 1024, "{bytes} bytes");
}

#[test]
fn a_screen_too_heavy_for_one_message_switches_to_stripped_output() {
    let (mut term, mut client) = setup(60, 200, 0);
    let line = format!("{}\r\n", format!("a{}", "\u{301}".repeat(8)).repeat(200));
    let chunks: Vec<String> = (0..60).map(|_| line.clone()).collect();
    let mut switched = false;
    for chunk in &chunks {
        term.feed(chunk.as_bytes()).unwrap();
        match term.take_update().unwrap() {
            Update::Delta(d) => client.apply(&d).unwrap(),
            Update::Snapshot(s) => {
                switched = true;
                client = Screen::from_snapshot(&s).unwrap();
            }
        }
    }
    assert!(switched, "the heavy screen is announced with a snapshot");
    let snapshot = term.snapshot().unwrap();
    let size = w::TerminalHostMessage::Snapshot(snapshot.clone())
        .encode()
        .unwrap()
        .len();
    assert!(size < 1 << 20, "{size} bytes");
    assert_eq!(
        resolved(&client),
        resolved(&Screen::from_snapshot(&snapshot).unwrap())
    );
    // Stripped: base characters only, and deltas keep agreeing.
    assert!(client.visible()[0].cells.iter().all(|c| c.text == "a"));
    drive(&mut term, &mut client, &[b"x", b"\x1b[1;1Hy"]);
}
#[test]
fn a_changed_spacer_or_wide_cell_brings_its_other_half() {
    let (mut term, mut client) = setup(5, 20, 0);
    drive(
        &mut term,
        &mut client,
        &[
            "a\u{4f60}b".as_bytes(),
            b"\x1b[1;2H\x1b[7m",
            "\u{597d}".as_bytes(),
        ],
    );
}
#[test]
fn a_link_counts_once_per_run_and_a_fault_clears_on_resize() {
    let mut term = TerminalState::new(100, 100, 50).unwrap();
    let line = format!(
        "\x1b]8;;https://example.com/{}\x1b\\{}\x1b]8;;\x1b\\\r\n",
        "a".repeat(40),
        "x".repeat(99)
    );
    for _ in 0..150 {
        term.feed(line.as_bytes()).expect("one link per line fits");
    }
    term.faulted = true;
    assert!(term.feed(b"x").is_err());
    term.resize(100, 100).expect("a state that fits recovers");
    term.feed(b"x").expect("fed again");
}

#[test]
fn an_attended_terminal_with_long_history_still_fits_one_snapshot() {
    // The desktop asks for 1000 lines (its own scrollback is in xterm.js); remote viewers of a
    // shared terminal get what one snapshot can carry, newest lines first.
    let mut term = TerminalState::new_with_limits(
        24,
        80,
        1000,
        SessionEpoch::from_bytes([1; 16]).unwrap(),
        Limits::ATTENDED,
    )
    .unwrap();
    for _ in 0..10 {
        term.feed(code_lines(200).as_bytes()).unwrap();
    }
    let snapshot = term.snapshot().unwrap();
    assert!(snapshot.normal.len() > 24, "keeps some history");
    assert!(snapshot.normal.len() * 80 <= MAX_CELLS);
    // A big local window is still allowed; it just keeps no history for remote viewers.
    TerminalState::new_with_limits(
        300,
        900,
        1000,
        SessionEpoch::from_bytes([1; 16]).unwrap(),
        Limits::ATTENDED,
    )
    .unwrap();
}
