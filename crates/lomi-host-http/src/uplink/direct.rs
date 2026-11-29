//! The Host's direct listener (plan-1.0 P6.1, `03-protokol.md` section 11, `04-bezpieczenstwo.md`
//! Z6): the same device tunnel as through the relay, over plain TCP on private and Tailscale
//! interfaces.
//!
//! This is a framing adapter. The tunnel itself (Noise XX, device identity, consent, streams,
//! the `TunnelService`) is the [`Engine`] of the relay path; a connection only becomes a circuit
//! id the engine knows, and the engine's output for that circuit goes back to the socket.
//!
//! What the adapter decides, in the order a connection meets it:
//! 1. **Where it listens.** Only addresses that pass `lomi_remote_core::direct::allowed`
//!    (RFC 1918, ULA, IPv4 link-local, Tailscale), one listener per interface address, never a
//!    wildcard. A peer that is not itself on such an address is dropped.
//! 2. **How many.** 16 connections, 4 that are not yet live per peer address, 20 attempts per peer
//!    address per minute; over any of them the connection is closed without reading it.
//! 3. **How long.** The first frame has 5 s. After it the engine's own deadlines apply (10 s for
//!    the handshake, 120 s for an approval). A live connection is watched by TCP keepalive
//!    (a silent peer is gone after ~25 s), not by an idle timer: a quiet terminal is not idle.
//! 4. **How big.** 256 bytes for the first frame, one Noise message (65 518) afterwards, checked
//!    at the length header before the body is read.
//! 5. **Whether the Host may serve it.** Only while the relay confirmed the account's authority
//!    in the last 8 s (the engine closes the tunnels when that lapses, relay and direct alike) and
//!    only for a device on the Host's agreed device list with a valid authorization: the relay
//!    attests nothing here, so the list is the whole truth. Revoked, unknown or expired devices
//!    never reach the engine. The first frame carries a selector, not the fingerprint, so a
//!    bystander on the LAN reads no device identity.
//! 6. **Everything else** (consent, approval codes, stale epochs, limits per device) is the
//!    engine's and the policy's, unchanged. The prologue says `direct`, so a relay handshake does
//!    not verify here and the other way round.
use super::tunnels::{AttestedDevice, Engine, Id, Out};
use lomi_remote_core::direct::{self, FIRST_FRAME_MAX, First, FrameReader, MAX_FRAME};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
    time::{Duration, Instant},
};

pub const MAX_CONNECTIONS: usize = 16;
pub const MAX_UNAUTHENTICATED_PER_IP: usize = 4;
pub const MAX_ATTEMPTS_PER_IP: usize = 20;
pub const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);
pub const FIRST_FRAME_DEADLINE: Duration = Duration::from_secs(5);
/// Preferred port; another one is taken when it is busy.
pub const DEFAULT_PORT: u16 = 47_615;
/// Frames waiting for a slow peer; the tunnel windows keep legal traffic far below it.
const WRITE_QUEUE: usize = 256;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RESCAN: Duration = Duration::from_millis(500);
const REBIND: Duration = Duration::from_secs(5);

/// What the listener needs from the uplink. The uplink implements it; tests use a double.
pub trait Backend: Send + Sync + 'static {
    /// The relay confirmed the account's authority recently enough to serve (8 s).
    fn fresh(&self) -> bool;
    /// The Host's agreed device list (see `Roster::devices`).
    fn devices(&self) -> Vec<AttestedDevice>;
    /// Runs `f` on the engine, under its lock.
    fn with_engine(&self, f: &mut dyn FnMut(&mut Engine));
    /// The uplink thread has engine output to write.
    fn wake(&self);
    fn now_ms(&self) -> u64;
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Bind exactly these addresses instead of the machine's interfaces (tests).
    pub addresses: Option<Vec<IpAddr>>,
    /// Let loopback count as a private address (tests only).
    pub allow_loopback: bool,
    pub port: u16,
    /// How long a new connection has to send its first frame.
    pub first_frame: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            addresses: None,
            allow_loopback: false,
            port: DEFAULT_PORT,
            first_frame: FIRST_FRAME_DEADLINE,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub enabled: bool,
    /// The port of the listeners, `None` while nothing is bound.
    pub port: Option<u16>,
    pub addresses: Vec<IpAddr>,
    pub connections: usize,
}

struct Conn {
    ip: IpAddr,
    circuit: Option<[u8; 16]>,
    /// Dropped to end the connection after what is queued has been written.
    tx: Option<SyncSender<Vec<u8>>>,
    stream: TcpStream,
}

#[derive(Default)]
struct State {
    next: u64,
    conns: BTreeMap<u64, Conn>,
    attempts: BTreeMap<IpAddr, VecDeque<Instant>>,
    bound: Vec<SocketAddr>,
}

pub struct Direct {
    backend: Arc<dyn Backend>,
    cfg: Config,
    enabled: AtomicBool,
    stop: AtomicBool,
    started: AtomicBool,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Direct {
    pub fn new(backend: Arc<dyn Backend>, cfg: Config, enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            backend,
            cfg,
            enabled: AtomicBool::new(enabled),
            stop: AtomicBool::new(false),
            started: AtomicBool::new(false),
            state: Mutex::default(),
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Turning it off closes every direct tunnel now; the listeners follow within half a second.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
        if !on {
            self.close_all();
        }
    }

    /// Ends the supervisor and everything it holds (tests, shutdown).
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        self.close_all();
    }

    pub fn status(&self) -> Status {
        let st = lock(&self.state);
        Status {
            enabled: self.enabled(),
            port: st.bound.first().map(SocketAddr::port),
            addresses: advertised_order(st.bound.iter().map(SocketAddr::ip)),
            connections: st.conns.len(),
        }
    }

    /// Whether `ip` may be bound or dialled by a peer at all.
    fn permitted(&self, ip: IpAddr) -> bool {
        direct::allowed(ip) || (self.cfg.allow_loopback && ip.is_loopback())
    }

    /// Binds `ip:port`, or refuses an address that is not private or Tailscale.
    pub fn bind(&self, ip: IpAddr, port: u16) -> std::io::Result<TcpListener> {
        if !self.permitted(ip) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "not a private or Tailscale address",
            ));
        }
        let l = TcpListener::bind(SocketAddr::new(ip, port))?;
        l.set_nonblocking(true)?;
        Ok(l)
    }

    /// Starts the supervisor thread once.
    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        let _ = std::thread::Builder::new()
            .name("lomi-direct".into())
            .spawn(move || me.supervise());
    }

    fn wanted(&self) -> Vec<IpAddr> {
        let all = match &self.cfg.addresses {
            Some(a) => a.clone(),
            None => local_addresses(),
        };
        all.into_iter().filter(|a| self.permitted(*a)).collect()
    }

    /// Keeps one listener per allowed interface address and accepts on all of them.
    fn supervise(self: Arc<Self>) {
        let mut listeners: Vec<(TcpListener, SocketAddr)> = Vec::new();
        let mut scanned = None::<Instant>;
        let mut port = self.cfg.port;
        while !self.stop.load(Ordering::Acquire) {
            if !self.enabled() {
                listeners.clear();
                lock(&self.state).bound.clear();
                std::thread::sleep(RESCAN);
                continue;
            }
            if scanned.is_none_or(|t| t.elapsed() >= REBIND) {
                scanned = Some(Instant::now());
                let wanted = self.wanted();
                listeners.retain(|(_, a)| wanted.contains(&a.ip()));
                for ip in wanted {
                    if listeners.iter().any(|(_, a)| a.ip() == ip) {
                        continue;
                    }
                    // One port for all addresses: the first bind may fall back, the rest follow.
                    let l = self.bind(ip, port).or_else(|_| {
                        if listeners.is_empty() && port != 0 {
                            self.bind(ip, 0)
                        } else {
                            Err(std::io::ErrorKind::AddrInUse.into())
                        }
                    });
                    if let Ok(l) = l
                        && let Ok(a) = l.local_addr()
                    {
                        port = a.port();
                        listeners.push((l, a));
                    }
                }
                lock(&self.state).bound = listeners.iter().map(|(_, a)| *a).collect();
            }
            if listeners.is_empty() {
                std::thread::sleep(RESCAN);
                continue;
            }
            let ready = wait_readable(&listeners, RESCAN);
            for (l, _) in listeners
                .iter()
                .zip(ready)
                .filter(|(_, r)| *r)
                .map(|(l, _)| l)
            {
                while let Ok((stream, peer)) = l.accept() {
                    self.admit(stream, peer);
                }
            }
        }
        lock(&self.state).bound.clear();
    }

    /// The checks that need no bytes from the peer; a refusal just drops the socket.
    pub fn admit(self: &Arc<Self>, stream: TcpStream, peer: SocketAddr) {
        let ip = peer.ip().to_canonical();
        if !self.enabled() || !self.permitted(ip) {
            return;
        }
        // Which of this peer's connections are not live yet: asked before the state lock (the
        // engine lock is never taken inside it).
        let mut live = Vec::new();
        let circuits: Vec<[u8; 16]> = lock(&self.state)
            .conns
            .values()
            .filter_map(|c| c.circuit)
            .collect();
        self.backend.with_engine(&mut |e| {
            live = circuits.iter().filter(|c| e.is_live(c)).copied().collect();
        });
        let id = {
            let mut st = lock(&self.state);
            let window = st.attempts.entry(ip).or_default();
            while window
                .front()
                .is_some_and(|t| t.elapsed() >= ATTEMPT_WINDOW)
            {
                window.pop_front();
            }
            let too_many = window.len() >= MAX_ATTEMPTS_PER_IP;
            window.push_back(Instant::now());
            if st.attempts.len() > 1024 {
                st.attempts
                    .retain(|_, w| w.back().is_some_and(|t| t.elapsed() < ATTEMPT_WINDOW));
            }
            let unauthenticated = st
                .conns
                .values()
                .filter(|c| c.ip == ip && c.circuit.is_none_or(|x| !live.contains(&x)))
                .count();
            if too_many
                || st.conns.len() >= MAX_CONNECTIONS
                || unauthenticated >= MAX_UNAUTHENTICATED_PER_IP
            {
                return;
            }
            // A socket accepted from a non-blocking listener may inherit that (BSD, macOS).
            let Ok(clone) = stream
                .set_nonblocking(false)
                .and_then(|()| stream.try_clone())
            else {
                return;
            };
            st.next += 1;
            let id = st.next;
            st.conns.insert(
                id,
                Conn {
                    ip,
                    circuit: None,
                    tx: None,
                    stream: clone,
                },
            );
            id
        };
        let me = self.clone();
        if std::thread::Builder::new()
            .name("lomi-direct-conn".into())
            .spawn(move || {
                me.serve(id, stream);
                me.forget(id);
            })
            .is_err()
        {
            self.forget(id);
        }
    }

    fn forget(&self, id: u64) {
        if let Some(c) = lock(&self.state).conns.remove(&id) {
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    pub fn close_all(&self) {
        for c in lock(&self.state).conns.values_mut() {
            c.tx = None;
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    /// One connection, from the first byte to the end.
    fn serve(&self, id: u64, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(10))
            .with_interval(Duration::from_secs(5));
        let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);

        let mut reader = FrameReader::new(FIRST_FRAME_MAX);
        let deadline = Instant::now() + self.cfg.first_frame;
        let mut buf = [0u8; 4096];
        let first = loop {
            match reader.pop() {
                Ok(Some(f)) => break f,
                Ok(None) => {}
                Err(_) => return,
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
                return;
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => reader.push(&buf[..n]),
            }
        };
        let _ = stream.set_read_timeout(None);
        reader.set_limit(MAX_FRAME);
        let Some(first) = First::parse(&first) else {
            return;
        };

        let mut host_id: Id = [0; 16];
        self.backend.with_engine(&mut |e| host_id = e.host_id());
        if first.host_id != host_id || !self.backend.fresh() {
            return;
        }
        let Some(device) =
            self.backend.devices().into_iter().find(|d| {
                direct::selector(&first.nonce, &host_id, &d.fingerprint) == first.selector
            })
        else {
            return;
        };

        let (tx, rx) = sync_channel::<Vec<u8>>(WRITE_QUEUE);
        {
            let mut st = lock(&self.state);
            if st.conns.values().any(|c| c.circuit == Some(first.circuit)) {
                return;
            }
            let Some(c) = st.conns.get_mut(&id) else {
                return;
            };
            (c.circuit, c.tx) = (Some(first.circuit), Some(tx));
        }
        let Ok(mut out) = stream.try_clone() else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("lomi-direct-write".into())
            .spawn(move || {
                for bytes in rx {
                    if out.write_all(&direct::frame(&bytes)).is_err() {
                        break;
                    }
                }
                // What was queued is written; closing also wakes the reader below.
                let _ = out.shutdown(Shutdown::Both);
            });

        let (circuit, backend) = (first.circuit, &self.backend);
        let mut accepted = false;
        backend.with_engine(&mut |e| {
            let now = backend.now_ms();
            accepted = e.on_direct_open(circuit, first.nonce, device.clone(), now);
            if accepted {
                e.on_direct_data(circuit, &first.message1, now);
            }
        });
        backend.wake();
        if !accepted {
            return;
        }
        'read: loop {
            loop {
                match reader.pop() {
                    Ok(Some(frame)) => {
                        backend.with_engine(&mut |e| {
                            e.on_direct_data(circuit, &frame, backend.now_ms())
                        });
                        backend.wake();
                    }
                    Ok(None) => break,
                    Err(_) => break 'read, // an oversize or empty frame: not a peer to keep
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => reader.push(&buf[..n]),
            }
        }
        backend.with_engine(&mut |e| e.on_direct_closed(circuit));
        backend.wake();
    }

    /// Sends the engine's output for direct circuits to their sockets; returns the rest (the
    /// relay's) in order.
    pub fn route(&self, outs: Vec<Out>) -> Vec<Out> {
        let mut rest = Vec::new();
        let mut st = lock(&self.state);
        for out in outs {
            match out {
                Out::DirectData { circuit, bytes } => {
                    let Some(c) = st.conns.values_mut().find(|c| c.circuit == Some(circuit)) else {
                        continue;
                    };
                    if let Some(tx) = &c.tx
                        && let Err(TrySendError::Full(_)) = tx.try_send(bytes)
                    {
                        // A peer that does not read: its windows were exhausted long ago.
                        c.tx = None;
                        let _ = c.stream.shutdown(Shutdown::Both);
                    }
                }
                Out::DirectClose { circuit } => {
                    if let Some(c) = st.conns.values_mut().find(|c| c.circuit == Some(circuit)) {
                        c.tx = None; // the writer finishes its queue, then closes
                    }
                }
                other => rest.push(other),
            }
        }
        rest
    }
}

/// LAN addresses first, Tailscale after, IPv4 before IPv6 within each; at most what a directory
/// listing holds.
pub fn advertised_order(addresses: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = addresses.collect();
    v.sort_by_key(|a| {
        (
            direct::classify(*a) == Some(direct::Scope::Tailscale),
            a.is_ipv6(),
            *a,
        )
    });
    v.dedup();
    v.truncate(lomi_remote_protocol::tunnel::MAX_DIRECT_ADDRS);
    v
}

#[cfg(unix)]
fn wait_readable(listeners: &[(TcpListener, SocketAddr)], limit: Duration) -> Vec<bool> {
    use std::os::fd::AsRawFd;
    let mut fds: Vec<libc::pollfd> = listeners
        .iter()
        .map(|(l, _)| libc::pollfd {
            fd: l.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: a live, correctly sized pollfd array; the listeners outlive the call.
    unsafe {
        libc::poll(
            fds.as_mut_ptr(),
            fds.len() as libc::nfds_t,
            limit.as_millis() as i32,
        )
    };
    fds.iter().map(|f| f.revents & libc::POLLIN != 0).collect()
}

#[cfg(not(unix))]
fn wait_readable(listeners: &[(TcpListener, SocketAddr)], limit: Duration) -> Vec<bool> {
    std::thread::sleep(limit.min(Duration::from_millis(50)));
    vec![true; listeners.len()]
}

/// Addresses of the machine's interfaces that are up (all of them: the caller filters).
#[cfg(unix)]
fn local_addresses() -> Vec<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` fills `head` with a list that `freeifaddrs` releases; every pointer
    // read below belongs to that list and is checked for null first.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            let i = &*cur;
            cur = i.ifa_next;
            if i.ifa_addr.is_null() || i.ifa_flags & libc::IFF_UP as u32 == 0 {
                continue;
            }
            match i32::from((*i.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let a = &*(i.ifa_addr as *const libc::sockaddr_in);
                    out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))));
                }
                libc::AF_INET6 => {
                    let a = &*(i.ifa_addr as *const libc::sockaddr_in6);
                    out.push(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(head);
        out
    }
}

#[cfg(not(unix))]
fn local_addresses() -> Vec<IpAddr> {
    Vec::new() // shortcut: no interface scan off Unix yet; the listener stays off there
}
