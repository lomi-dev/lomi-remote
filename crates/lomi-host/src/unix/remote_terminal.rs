//! Error mapping that the device tunnel shares with local terminal calls.
use lomi_remote_protocol::*;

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
