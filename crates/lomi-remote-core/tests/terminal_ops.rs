//! `terminal.decode` and `terminal.encode`: the bridge ops behind the binary terminal stream.

use lomi_remote_core::bridge;
use lomi_remote_protocol::terminal_wire::*;
use serde_json::json;

fn call(op: &str, args: serde_json::Value, payload: &[u8]) -> Vec<u8> {
    bridge::call(0, op, args.to_string().as_bytes(), payload)
}

#[test]
fn decode_result_words_are_aligned_behind_the_status_byte() {
    let message = TerminalHostMessage::Control {
        seq: 7,
        version: 2,
        controlled: true,
    };
    let out = call("terminal.decode", json!({}), &message.encode().unwrap());
    assert_eq!(out[0], 0);
    // status byte + three pad bytes: the words start at a 4-byte offset
    assert_eq!(&out[1..4], &[0, 0, 0]);
    let word = |i: usize| u32::from_le_bytes(out[4 + i * 4..8 + i * 4].try_into().unwrap());
    assert_eq!((word(0), word(1)), (4, 5)); // kind control, five words
    assert_eq!(
        (word(2), word(3), word(4), word(5), word(6)),
        (7, 0, 2, 0, 1)
    );
    assert_eq!(out.len(), 4 + 8 + 5 * 4);
}

#[test]
fn decode_refuses_garbage_and_encode_builds_client_messages() {
    let bad = call("terminal.decode", json!({}), &[0xff, 0xff]);
    assert_eq!(bad[0], 1);
    assert!(String::from_utf8_lossy(&bad[1..]).contains("malformed"));

    let input = call(
        "terminal.encode",
        json!({"kind": "input", "inputSeq": 5}),
        b"ls\r",
    );
    assert_eq!(input[0], 0);
    assert_eq!(
        TerminalClientMessage::decode(&input[1..]).unwrap(),
        TerminalClientMessage::Input {
            input_seq: 5,
            bytes: b"ls\r".to_vec()
        }
    );
    let resize = call(
        "terminal.encode",
        json!({"kind": "resize", "resizeSeq": 2, "cols": 120, "rows": 40}),
        &[],
    );
    assert_eq!(
        TerminalClientMessage::decode(&resize[1..]).unwrap(),
        TerminalClientMessage::Resize {
            resize_seq: 2,
            cols: 120,
            rows: 40
        }
    );
    for (kind, message) in [
        ("claim", TerminalClientMessage::Claim),
        ("renew", TerminalClientMessage::Renew),
        ("release", TerminalClientMessage::Release),
    ] {
        let out = call("terminal.encode", json!({"kind": kind}), &[]);
        assert_eq!(TerminalClientMessage::decode(&out[1..]).unwrap(), message);
    }
    assert_eq!(call("terminal.encode", json!({"kind": "nope"}), &[])[0], 1);
    // an empty or oversized input is refused before it reaches the Host
    let input = |len| {
        call(
            "terminal.encode",
            json!({"kind": "input", "inputSeq": 1}),
            &vec![b'a'; len],
        )[0]
    };
    assert_eq!(input(0), 1);
    assert_eq!(input(16384), 0);
    assert_eq!(input(16385), 1);
}
