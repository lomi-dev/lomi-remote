//! Error and lease mapping that the device tunnel shares with local terminal calls.
use lomi_remote_protocol::{rpc::*, streams::*, *};
use lomi_terminal::ControlLease;

pub(super) fn fault(code: ErrorCode) -> RemoteError {
    RemoteError::new(code, false, Effect::None, ErrorDetails::empty(), None).expect("static error")
}
pub(super) fn terminal(error: lomi_terminal::Error) -> RemoteError {
    if error == lomi_terminal::Error::OutcomeUnknown {
        return RemoteError::new(
            ErrorCode::OutcomeUnknown,
            false,
            Effect::Unknown,
            ErrorDetails::empty(),
            None,
        )
        .expect("uncertain input");
    }
    fault(match error {
        lomi_terminal::Error::StaleEpoch => ErrorCode::StaleEpoch,
        lomi_terminal::Error::SessionMissing | lomi_terminal::Error::SessionExited => {
            ErrorCode::SessionExited
        }
        lomi_terminal::Error::ControlRequired | lomi_terminal::Error::LeaseExpired => {
            ErrorCode::ControlRequired
        }
        lomi_terminal::Error::RenderAckRequired => ErrorCode::ResyncRequired,
        lomi_terminal::Error::SequenceConflict => ErrorCode::IdempotencyConflict,
        lomi_terminal::Error::InvalidArgument => ErrorCode::InvalidArgument,
        lomi_terminal::Error::ResourceExhausted => ErrorCode::ResourceExhausted,
        lomi_terminal::Error::FenceRejected => ErrorCode::ScopeDenied,
        _ => ErrorCode::ServiceUnavailable,
    })
}
pub(super) fn lease_result(context: TerminalContext, lease: &ControlLease) -> TerminalLeaseResult {
    TerminalLeaseResult {
        terminal: context,
        lease: lease.wire_binding(),
        expires_in_ms: TimeoutMs::new(5000).expect("TerminalService lease TTL"),
        next_input_id: DecimalU64(lease.next_input_id),
        next_input_seq: InputSeq(DecimalU64(lease.next_input_seq)),
        next_resize_seq: ResizeSeq(DecimalU64(lease.next_resize_seq)),
    }
}
