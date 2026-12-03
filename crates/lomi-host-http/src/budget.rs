//! Original-operation budget bridge. No owner, provider, credential or network
//! work runs on the scoped watcher. All socket I/O stays on the calling worker.
use super::{Error, Result};
use std::{
    cell::RefCell,
    fmt,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, RustlsConnector, Transport,
};

const QUANTUM: Duration = Duration::from_millis(10);
/// Pooled connections never keep a budget of their own: every resolve, connect,
/// read, write and liveness probe uses the operation bound on the calling thread.
static GENERATION: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static CURRENT: RefCell<Option<(u64, Arc<State>)>> = const { RefCell::new(None) };
}
struct Bound(Option<(u64, Arc<State>)>);
impl Drop for Bound {
    fn drop(&mut self) {
        let previous = self.0.take();
        CURRENT.with_borrow_mut(|current| *current = previous);
    }
}
fn bind(state: &Arc<State>) -> Bound {
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed);
    Bound(CURRENT.with_borrow_mut(|current| current.replace((generation, state.clone()))))
}
/// No bound operation means no I/O at all.
pub(crate) fn current() -> std::result::Result<(u64, Arc<State>), ureq::Error> {
    CURRENT.with_borrow(Clone::clone).ok_or_else(stopped)
}
/// Terminal result of the caller's actual, already-admitted operation check.
/// The callback must check that same operation; it must not admit or renew one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetStop {
    Cancelled,
    Deadline,
}
pub(crate) type Check<'a> = dyn Fn() -> std::result::Result<(), BudgetStop> + Sync + 'a;

#[derive(Debug)]
pub(crate) struct State {
    deadline: Instant,
    terminal: AtomicU8,
}
impl State {
    pub(crate) fn new(original_deadline: Instant) -> Self {
        Self {
            deadline: original_deadline.min(Instant::now() + Duration::from_secs(15)),
            terminal: AtomicU8::new(0),
        }
    }
    fn publish(&self, stop: BudgetStop) {
        let _ = self.terminal.compare_exchange(
            0,
            match stop {
                BudgetStop::Cancelled => 1,
                BudgetStop::Deadline => 2,
            },
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    pub(crate) fn check(&self) -> Result<Duration> {
        if Instant::now() >= self.deadline {
            self.publish(BudgetStop::Deadline);
        }
        match self.terminal.load(Ordering::Acquire) {
            1 => Err(Error::Cancelled),
            2 => Err(Error::Timeout),
            _ => Ok(self.deadline.saturating_duration_since(Instant::now())),
        }
    }
    pub(crate) fn io_check(&self, deadline: Instant) -> std::result::Result<(), ureq::Error> {
        self.check().map_err(|_| stopped())?;
        if Instant::now() >= deadline {
            return Err(stopped());
        }
        Ok(())
    }
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
}
fn stopped() -> ureq::Error {
    io::Error::new(io::ErrorKind::TimedOut, "HTTP budget stopped").into()
}

pub(crate) fn run<T>(
    deadline: Instant,
    check: &Check<'_>,
    request: impl FnOnce(Arc<State>) -> Result<T>,
) -> Result<T> {
    let state = Arc::new(State::new(deadline));
    if let Err(stop) = check() {
        state.publish(stop);
    }
    state.check()?;
    std::thread::scope(|scope| {
        // Dropping the sender wakes the watcher on every return and on unwind.
        // scope joins even when the request or callback panics.
        let (done, receiver) = mpsc::channel::<()>();
        let observed = state.clone();
        struct PanicStop(Arc<State>);
        impl Drop for PanicStop {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.0.publish(BudgetStop::Cancelled);
                }
            }
        }
        let watcher = std::thread::Builder::new()
            .name("lomi-http-budget".into())
            .spawn_scoped(scope, move || {
                let _panic_stop = PanicStop(observed.clone());
                loop {
                    if let Err(stop) = check() {
                        observed.publish(stop);
                        return;
                    }
                    if observed.check().is_err() {
                        return;
                    }
                    match receiver.recv_timeout(QUANTUM) {
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        _ => return,
                    }
                }
            })
            .map_err(|_| Error::Network)?;
        let bound = bind(&state);
        let result = request(state.clone());
        drop(bound);
        drop(done);
        // Explicit join before final authoritative check / result publication.
        if let Err(panic) = watcher.join() {
            std::panic::resume_unwind(panic);
        }
        if let Err(stop) = check() {
            state.publish(stop);
        }
        state.check()?;
        result
    })
}

pub(crate) fn remaining(state: Option<&State>) -> Result<Duration> {
    let duration = match state {
        Some(state) => state.check()?,
        None => Duration::from_secs(15),
    };
    // ureq normalizes zero to a second. Never hand it a zero budget.
    if duration.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(duration.min(Duration::from_secs(15)))
    }
}
/// One process-wide agent: most callers build a transport per request, so a
/// per-transport pool would always be empty. The pool holds idle TLS
/// connections only (no credentials) and each reuse is re-probed under the
/// operation bound on the calling thread.
pub(crate) fn pooled_agent() -> Result<ureq::Agent> {
    static POOLED: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    super::resolver::initialize().map_err(|_| {
        super::diagnostics::failure(
            lomi_remote_protocol::ipc::DiagnosticCode::DnsUnavailable,
            lomi_remote_protocol::ipc::DoctorHealth::TransportUnavailable,
            lomi_remote_protocol::ipc::DoctorHealth::Unknown,
        );
        Error::ResolverUnavailable
    })?;
    if let Some(agent) = POOLED.get() {
        return Ok(agent.clone());
    }
    let tls = super::tls_config()?;
    Ok(POOLED
        .get_or_init(|| {
            ureq::Agent::with_parts(
                super::agent_config(tls, true),
                BudgetConnector,
                super::resolver::BudgetResolver,
            )
        })
        .clone())
}
#[derive(Debug)]
struct BudgetConnector;
impl Connector<()> for BudgetConnector {
    type Out = Box<dyn Transport>;
    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        let (generation, state) = current()?;
        state.io_check(state.deadline())?;
        // Created once for all address attempts, TCP and the entire TLS handshake.
        let deadline =
            relative_deadline(details.timeout, Duration::from_secs(5)).min(state.deadline());
        let mut last = None;
        for address in &details.addrs {
            state.io_check(deadline)?;
            match connect_socket(*address, &state, deadline) {
                Ok(stream) => {
                    if details.config.no_delay() {
                        stream.set_nodelay(true)?;
                    }
                    let handshaking = Arc::new(AtomicBool::new(true));
                    let transport = BudgetTcp {
                        stream,
                        buffers: LazyBuffers::new(
                            details.config.input_buffer_size(),
                            details.config.output_buffer_size(),
                        ),
                        generation,
                        connect_deadline: deadline,
                        handshaking: handshaking.clone(),
                        stages: Vec::new(),
                    };
                    // Keep stock rustls chain/name/time/signature verification.
                    let tls = RustlsConnector::default().connect(details, Some(transport))?;
                    state.io_check(deadline)?;
                    handshaking.store(false, Ordering::Release);
                    return Ok(tls.map(|transport| Box::new(transport) as Box<dyn Transport>));
                }
                Err(error) => {
                    state.io_check(deadline)?;
                    match &error {
                        ureq::Error::Io(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::HostUnreachable
                                    | io::ErrorKind::NetworkUnreachable
                                    | io::ErrorKind::AddrNotAvailable
                            ) =>
                        {
                            last = Some(error.kind())
                        }
                        _ => return Err(error),
                    }
                }
            }
        }
        Err(io::Error::from(last.unwrap_or(io::ErrorKind::ConnectionRefused)).into())
    }
}
fn relative_deadline(timeout: NextTimeout, cap: Duration) -> Instant {
    Instant::now()
        + if timeout.after.is_not_happening() {
            cap
        } else {
            (*timeout.after).min(cap)
        }
}
fn pending_connect(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    // std has no portable InProgress ErrorKind on the supported compiler.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        return matches!(error.raw_os_error(), Some(36 | 37));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        return matches!(error.raw_os_error(), Some(115 | 114));
    }
    #[cfg(windows)]
    {
        return matches!(error.raw_os_error(), Some(10035..=10037));
    }
    #[allow(unreachable_code)]
    false
}
fn pause(
    state: &State,
    deadline: Instant,
    socket: &impl AsSocket,
    write: bool,
) -> std::result::Result<(), ureq::Error> {
    state.io_check(deadline)?;
    wait_ready(
        socket,
        write,
        QUANTUM.min(deadline.saturating_duration_since(Instant::now())),
    );
    state.io_check(deadline)
}
#[cfg(unix)]
pub(crate) use std::os::fd::AsRawFd as AsSocket;
#[cfg(windows)]
pub(crate) use std::os::windows::io::AsRawSocket as AsSocket;
/// Waits at most `limit`, returning early once `socket` is readable (or
/// writable). poll(2), not a sleep: at the Host daemon's utility QoS macOS
/// coalesces a 10 ms sleep to 50-80 ms, which every TLS/HTTP round trip paid;
/// a poll timeout stays precise and the wait ends when the bytes arrive.
#[cfg(unix)]
pub(crate) fn wait_ready(socket: &impl AsSocket, write: bool, limit: Duration) {
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: if write { libc::POLLOUT } else { libc::POLLIN },
        revents: 0,
    };
    let ms = limit.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int;
    // SAFETY: one live, correctly sized pollfd.
    unsafe { libc::poll(&mut poll, 1, ms) };
}
#[cfg(windows)]
pub(crate) fn wait_ready(_socket: &impl AsSocket, _write: bool, limit: Duration) {
    std::thread::sleep(limit);
}
pub(crate) fn connect_socket(
    address: SocketAddr,
    state: &State,
    deadline: Instant,
) -> std::result::Result<TcpStream, ureq::Error> {
    state.io_check(deadline)?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    let address = address.into();
    match socket.connect(&address) {
        Ok(()) => {}
        Err(error) if pending_connect(&error) => await_connected(state, deadline, &socket, || {
            if let Some(error) = socket.take_error()? {
                return Err(error);
            }
            connect_done(&socket, &address)
        })?,
        Err(error) => return Err(error.into()),
    }
    state.io_check(deadline)?;
    let stream: TcpStream = socket.into();
    state.io_check(deadline)?;
    stream.set_nodelay(true)?;
    state.io_check(deadline)?;
    Ok(stream)
}
/// Unix: a pending connect has a peer once it completes.
#[cfg(unix)]
fn connect_done(socket: &socket2::Socket, _: &socket2::SockAddr) -> io::Result<bool> {
    Ok(socket.peer_addr().is_ok())
}
/// Windows names the peer while the connect is still in progress, so the connect is
/// repeated instead: WSAEISCONN once it completed, WSAEINVAL, WSAEWOULDBLOCK or
/// WSAEALREADY while pending. A failed connect was already reported by `take_error`.
#[cfg(windows)]
fn connect_done(socket: &socket2::Socket, address: &socket2::SockAddr) -> io::Result<bool> {
    match socket.connect(address) {
        Ok(()) => Ok(true),
        Err(error) => match error.raw_os_error() {
            Some(10056) => Ok(true),
            Some(10022 | 10035 | 10037) => Ok(false),
            _ => Err(error),
        },
    }
}
fn await_connected(
    state: &State,
    deadline: Instant,
    socket: &impl AsSocket,
    mut ready: impl FnMut() -> io::Result<bool>,
) -> std::result::Result<(), ureq::Error> {
    loop {
        // A connect completes (or fails) by becoming writable.
        pause(state, deadline, socket, true)?;
        let connected = ready()?;
        state.io_check(deadline)?;
        if connected {
            return Ok(());
        }
    }
}
struct BudgetTcp {
    stream: TcpStream,
    buffers: LazyBuffers,
    generation: u64,
    connect_deadline: Instant,
    handshaking: Arc<AtomicBool>,
    stages: Vec<(ureq::Timeout, Instant)>,
}
impl fmt::Debug for BudgetTcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BudgetTcp")
    }
}
impl BudgetTcp {
    /// Stage deadlines belong to one operation; a reused connection starts fresh.
    fn bound(&mut self) -> std::result::Result<Arc<State>, ureq::Error> {
        let (generation, state) = current()?;
        if generation != self.generation {
            self.generation = generation;
            self.stages.clear();
        }
        Ok(state)
    }
    fn stage_deadline(&mut self, state: &State, timeout: NextTimeout) -> Instant {
        if self.handshaking.load(Ordering::Acquire) {
            return self.connect_deadline;
        }
        if let Some((_, deadline)) = self
            .stages
            .iter()
            .find(|(reason, _)| *reason == timeout.reason)
        {
            return *deadline;
        }
        let cap = match timeout.reason {
            ureq::Timeout::SendRequest | ureq::Timeout::SendBody => Duration::from_secs(2),
            ureq::Timeout::RecvResponse | ureq::Timeout::RecvBody => Duration::from_secs(5),
            _ => Duration::from_secs(15),
        };
        let deadline = relative_deadline(timeout, cap).min(state.deadline());
        self.stages.push((timeout.reason, deadline));
        deadline
    }
}
// Explicit partial-write cursor: a prefix accepted by the kernel is never sent
// again. The same absolute deadline is checked before and after every progress.
fn write_until(
    writer: &mut TcpStream,
    bytes: &[u8],
    state: &State,
    deadline: Instant,
) -> std::result::Result<(), ureq::Error> {
    let mut offset = 0;
    while offset < bytes.len() {
        state.io_check(deadline)?;
        match writer.write(&bytes[offset..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(amount) => offset += amount,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                pause(state, deadline, writer, true)?
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
        state.io_check(deadline)?;
    }
    Ok(())
}
impl Transport for BudgetTcp {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(
        &mut self,
        amount: usize,
        timeout: NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        let state = self.bound()?;
        let deadline = self.stage_deadline(&state, timeout);
        write_until(
            &mut self.stream,
            &self.buffers.output()[..amount],
            &state,
            deadline,
        )
    }
    fn await_input(&mut self, timeout: NextTimeout) -> std::result::Result<bool, ureq::Error> {
        let state = self.bound()?;
        let deadline = self.stage_deadline(&state, timeout);
        loop {
            state.io_check(deadline)?;
            match self.stream.read(self.buffers.input_append_buf()) {
                Ok(amount) => {
                    state.io_check(deadline)?;
                    self.buffers.input_appended(amount);
                    return Ok(amount > 0);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    pause(&state, deadline, &self.stream, false)?
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    fn is_open(&mut self) -> bool {
        // The socket is non-blocking: pending EOF or stray bytes both mean the
        // connection must not carry another request.
        let mut probe = [0];
        current().is_ok_and(|(_, state)| state.check().is_ok())
            && matches!(self.stream.read(&mut probe), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Host daemon runs at utility QoS. There macOS coalesces a 10 ms
    /// sleep to 50-80 ms; the socket wait must keep its bound and wake on data.
    #[cfg(unix)]
    #[test]
    fn socket_wait_stays_precise_at_utility_qos_and_wakes_on_data() {
        std::thread::spawn(|| {
            // Thread-level darwinbg coalesces timers like the daemon's
            // process clamp (a per-thread QoS class alone does not).
            #[cfg(target_os = "macos")]
            // SAFETY: changes only this test thread's scheduling tier.
            unsafe {
                libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG);
            }
            let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
            let started = Instant::now();
            for _ in 0..10 {
                wait_ready(&rx, false, QUANTUM);
            }
            let average = started.elapsed() / 10;
            assert!(average >= QUANTUM, "returned before the bound: {average:?}");
            assert!(average < Duration::from_millis(25), "stretched: {average:?}");
            let writer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(5));
                tx.write_all(b"x").unwrap();
                tx
            });
            let started = Instant::now();
            wait_ready(&rx, false, Duration::from_secs(5));
            assert!(started.elapsed() < Duration::from_secs(1));
            drop(writer.join().unwrap());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn pooled_io_sees_only_the_operation_bound_on_this_thread() {
        assert!(current().is_err(), "no operation, no I/O");
        let far = Instant::now() + Duration::from_secs(5);
        let outer = run(far, &|| Ok(()), |outer| {
            let (first, seen) = current().unwrap();
            assert!(Arc::ptr_eq(&seen, &outer));
            // Another thread never inherits this operation.
            std::thread::spawn(|| assert!(current().is_err()))
                .join()
                .unwrap();
            run(far, &|| Ok(()), |inner| {
                let (second, seen) = current().unwrap();
                assert!(Arc::ptr_eq(&seen, &inner) && second != first);
                Ok(())
            })?;
            let (restored, seen) = current().unwrap();
            assert!(Arc::ptr_eq(&seen, &outer) && restored == first);
            Ok(())
        });
        assert!(outer.is_ok());
        assert!(current().is_err(), "binding ends with the operation");
    }

    #[test]
    fn cancelled_operation_never_starts_its_request() {
        let result = run(
            Instant::now() + Duration::from_secs(5),
            &|| Err(BudgetStop::Cancelled),
            |_| Ok(()),
        );
        assert!(matches!(result, Err(Error::Cancelled)));
    }

    #[test]
    fn idle_probe_needs_a_bound_operation_and_a_quiet_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();
        let mut tcp = BudgetTcp {
            stream: client,
            buffers: LazyBuffers::new(1024, 1024),
            generation: 0,
            connect_deadline: Instant::now(),
            handshaking: Arc::new(AtomicBool::new(false)),
            stages: Vec::new(),
        };
        assert!(!tcp.is_open(), "unbound probe must refuse reuse");
        let far = Instant::now() + Duration::from_secs(5);
        run(far, &|| Ok(()), |_| {
            assert!(
                tcp.is_open(),
                "quiet socket under a live operation is reusable"
            );
            server.write_all(b"x").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            assert!(!tcp.is_open(), "stray bytes must refuse reuse");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_completed_connect_is_usable_at_once() {
        // Regression (Windows): a connect still in progress was taken as done, and the next
        // call on the socket failed with WSAEINVAL. A connected stream accepts nodelay and data.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let far = Instant::now() + Duration::from_secs(5);
        run(far, &|| Ok(()), |state| {
            let mut stream = connect_socket(address, &state, far).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            stream.set_nonblocking(false).unwrap();
            stream.write_all(b"ok").unwrap();
            let mut seen = [0; 2];
            server.read_exact(&mut seen).unwrap();
            assert_eq!(&seen, b"ok");
            Ok(())
        })
        .unwrap();
    }
}
