//! Raw output tap of an attended (owner-local) session.
use super::*;
use std::sync::Condvar;

/// The pump stops reading the PTY while more than this many bytes are unacknowledged.
pub const OWNER_HIGH_WATER: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerEvent {
    /// Raw PTY bytes, in order.
    Data(Vec<u8>),
    /// Final event: the child exited with this code (`None` if it is unknown or a signal).
    Exit(Option<i32>),
}

#[derive(Default)]
struct Tap {
    queue: VecDeque<Vec<u8>>,
    unacked: usize,
    exit: Option<Option<i32>>,
    exit_delivered: bool,
    taken: bool,
}

/// One per attended session; bytes are held from spawn, so none are lost before the
/// owner asks for the output.
#[derive(Default)]
pub(super) struct OwnerShared {
    tap: Mutex<Tap>,
    changed: Condvar,
}

impl OwnerShared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Tap> {
        self.tap.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub(super) fn push(&self, data: &[u8]) {
        let mut tap = self.lock();
        tap.unacked += data.len();
        tap.queue.push_back(data.to_vec());
        self.changed.notify_all();
    }
    pub(super) fn finish(&self, code: Option<i32>) {
        self.lock().exit.get_or_insert(code);
        self.changed.notify_all();
    }
    pub(super) fn ack(&self, bytes: usize) {
        let mut tap = self.lock();
        tap.unacked = tap.unacked.saturating_sub(bytes);
        self.changed.notify_all();
    }
    pub(super) fn take(self: &Arc<Self>) -> Result<OwnerOutput> {
        let mut tap = self.lock();
        if std::mem::replace(&mut tap.taken, true) {
            return Err(Error::InvalidArgument);
        }
        Ok(OwnerOutput(self.clone()))
    }
    /// Pump side: sleeps (no spinning) while the owner is behind. Wakes on ack or
    /// every 25 ms so the caller can notice a stop.
    pub(super) fn wait_below_high_water(&self, stopping: &AtomicBool) {
        let mut tap = self.lock();
        while tap.unacked > OWNER_HIGH_WATER && !stopping.load(Ordering::Acquire) {
            tap = self
                .changed
                .wait_timeout(tap, Duration::from_millis(25))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

/// Consumer end of the tap. Receive on any thread; call `TerminalService::owner_ack`
/// for the bytes you have processed or the PTY stops being read.
pub struct OwnerOutput(Arc<OwnerShared>);

impl OwnerOutput {
    /// Blocks until data or the exit arrives; `None` once the exit was delivered.
    pub fn recv(&self) -> Option<OwnerEvent> {
        self.recv_timeout(None)
    }
    /// Like `recv`, but also returns `None` after `timeout` with nothing to deliver.
    pub fn recv_timeout(&self, timeout: Option<Duration>) -> Option<OwnerEvent> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let shared = &self.0;
        let mut tap = shared.lock();
        loop {
            if let Some(data) = tap.queue.pop_front() {
                return Some(OwnerEvent::Data(data));
            }
            if let Some(code) = tap.exit {
                if std::mem::replace(&mut tap.exit_delivered, true) {
                    return None;
                }
                return Some(OwnerEvent::Exit(code));
            }
            tap = match deadline {
                None => shared.changed.wait(tap).unwrap_or_else(|p| p.into_inner()),
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    shared
                        .changed
                        .wait_timeout(tap, left)
                        .unwrap_or_else(|p| p.into_inner())
                        .0
                }
            };
        }
    }
}
