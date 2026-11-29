use lomi_remote_protocol::terminal_wire::Screen;
use lomi_remote_protocol::{
    DecimalU64, PaneId, RuntimeId, SessionEpoch, TerminalContext, TerminalProfile,
    TerminalSessionId, WorkspaceContext, WorkspaceEpoch, WorkspaceId,
    ipc::LocalStreamEvent,
    rpc::{BoundedList, ChunkCount, ChunkIndex, SubscriptionId, TerminalDimension},
    streams::{
        TerminalSeq, TerminalSnapshotChunk, TerminalSnapshotComplete, TerminalSnapshotMetadata,
        TerminalStreamFrame, WorkingDirectoryValue,
    },
    terminal_wire::{Line, TerminalHostMessage},
};
use lomi_terminal_state::{TerminalState, Update};
use lomiremote::attach::View;

const SNAPSHOT_CHUNK_BYTES: usize = 16_384;

fn context() -> TerminalContext {
    TerminalContext {
        workspace: WorkspaceContext {
            workspace_id: WorkspaceId::from_bytes([1; 16]).unwrap(),
            workspace_epoch: WorkspaceEpoch::from_bytes([2; 16]).unwrap(),
            runtime_id: RuntimeId::from_bytes([3; 16]).unwrap(),
            runtime_generation: DecimalU64(4),
            host_access_epoch: DecimalU64(5),
            grant_revision: DecimalU64(6),
        },
        pane_id: PaneId::from_bytes([7; 16]).unwrap(),
        session_id: TerminalSessionId::from_bytes([8; 16]).unwrap(),
        session_epoch: SessionEpoch::from_bytes([9; 16]).unwrap(),
        profile: TerminalProfile::ExperimentalRustGridV1,
    }
}

fn buffer_text(lines: &[Line]) -> String {
    lines
        .iter()
        .flat_map(|line| line.cells.iter())
        .map(|cell| cell.text.as_str())
        .collect()
}

#[test]
fn cli_view_accepts_snapshot_serialized_from_terminal_state() {
    let mut terminal = TerminalState::new(24, 80, 0).expect("create 80x24 terminal model");
    terminal
        .feed(b"normal screen\r\n")
        .expect("write normal-screen fixture");
    terminal
        .feed(b"\x1b[?1049halternate screen")
        .expect("write alternate-screen fixture");
    let snapshot = terminal.snapshot().expect("capture terminal snapshot");
    assert_eq!((snapshot.rows, snapshot.cols), (24, 80));
    assert_eq!(snapshot.state.active, 1);
    assert!(
        buffer_text(&Screen::from_snapshot(&snapshot).unwrap().normal).contains("normal screen")
    );

    // Mirror ConnectionState::register_attachment: encode the captured snapshot once, and
    // derive metadata and all stream frames from those bytes and that same checkpoint.
    let bytes = TerminalHostMessage::Snapshot(snapshot.clone())
        .encode()
        .expect("encode terminal snapshot");
    let subscription_id =
        SubscriptionId::try_from("123e4567-e89b-42d3-a456-426614174000".to_owned())
            .expect("valid subscription id");
    let context = context();
    let metadata = TerminalSnapshotMetadata {
        terminal: context.clone(),
        subscription_id: subscription_id.clone(),
        through_seq: TerminalSeq(DecimalU64(snapshot.through_seq)),
        output_offset: DecimalU64(0),
        columns: TerminalDimension(snapshot.cols as u32),
        rows: TerminalDimension(snapshot.rows as u32),
        chunk_count: ChunkCount(bytes.len().div_ceil(SNAPSHOT_CHUNK_BYTES) as u32),
        total_bytes: DecimalU64(bytes.len() as u64),
        working_directory: WorkingDirectoryValue::from(None),
    };

    let mut view = View::new(context.clone());
    view.begin(metadata.clone())
        .expect("begin CLI snapshot assembly from attach metadata");
    for (index, chunk) in bytes.chunks(SNAPSHOT_CHUNK_BYTES).enumerate() {
        view.apply(LocalStreamEvent::Terminal(
            TerminalStreamFrame::SnapshotChunk(TerminalSnapshotChunk {
                terminal: context.clone(),
                subscription_id: subscription_id.clone(),
                index: ChunkIndex(index as u32),
                bytes: BoundedList(chunk.to_vec()),
            }),
        ))
        .expect("apply serialized snapshot chunk");
    }
    view.apply(LocalStreamEvent::Terminal(
        TerminalStreamFrame::SnapshotComplete(TerminalSnapshotComplete {
            terminal: context,
            subscription_id,
            through_seq: metadata.through_seq,
            output_offset: metadata.output_offset,
        }),
    ))
    .expect("complete CLI snapshot assembly");

    let model = view.model.as_ref().expect("the view holds the screen");
    assert_eq!(model.seq, snapshot.through_seq);
    assert!(buffer_text(model.visible()).contains("alternate screen"));
    assert_eq!(view.subscription, Some(metadata.subscription_id));
    assert_eq!(view.through, Some(metadata.through_seq));
}

#[test]
fn resize_checkpoint_fits_terminal_attachment_queue_budget() {
    let mut terminal = TerminalState::new(24, 80, 0).expect("create initial 80x24 model");
    terminal.resize(39, 120).expect("resize model to 120x39");
    let Update::Snapshot(checkpoint) = terminal.take_update().expect("build checkpoint") else {
        panic!("a resize is published as a snapshot");
    };
    let encoded = TerminalHostMessage::Snapshot(*checkpoint.clone())
        .encode()
        .expect("encode resize checkpoint");
    assert_eq!((checkpoint.rows, checkpoint.cols), (39, 120));
    assert!(terminal.working_directory().is_none());
    // The JSON checkpoint of this size was over 1 MiB.
    assert!(
        encoded.len() < 4 * 1024,
        "checkpoint is {} bytes",
        encoded.len()
    );
    assert!(
        checkpoint.approx_bytes() <= lomi_terminal::ATTACHMENT_BYTES,
        "checkpoint estimate {} bytes, attachment queue budget {} bytes",
        checkpoint.approx_bytes(),
        lomi_terminal::ATTACHMENT_BYTES,
    );
}
