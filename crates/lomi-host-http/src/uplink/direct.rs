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
/// Peers (addresses, IPv6 as /64) tracked for the attempt limit.
const MAX_RATE_PEERS: usize = 1024;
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
    /// Runs `f` on the engine, under its lock. Called from the listener's threads as well as the
    /// uplink thread, so what `f` triggers (the `TunnelService`) must not block.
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
    rates: Rates,
    seen: Vec<(Instant, [u8; 16])>,
    /// Bound addresses with their rank (see [`select`]).
    bound: Vec<(SocketAddr, u8)>,
}

/// Peers are counted per address, and per /64 for IPv6: one host owns a whole /64 and can rotate
/// through it at will.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let mut o = a.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

/// Attempts per peer in the last [`ATTEMPT_WINDOW`], with a bounded number of peers: when the map
/// is full a peer it does not know counts as over the limit (fail closed) until `prune` frees
/// room, which the supervisor does on a timer, never per connection.
#[derive(Default)]
struct Rates {
    map: BTreeMap<IpAddr, VecDeque<Instant>>,
}
impl Rates {
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = peer_key(ip);
        if !self.map.contains_key(&key) && self.map.len() >= MAX_RATE_PEERS {
            return false;
        }
        let w = self.map.entry(key).or_default();
        while w
            .front()
            .is_some_and(|t| now.duration_since(*t) >= ATTEMPT_WINDOW)
        {
            w.pop_front();
        }
        if w.len() >= MAX_ATTEMPTS_PER_IP {
            return false;
        }
        w.push_back(now);
        true
    }
    fn prune(&mut self, now: Instant) {
        self.map.retain(|_, w| {
            w.back()
                .is_some_and(|t| now.duration_since(*t) < ATTEMPT_WINDOW)
        });
    }
}

/// A first frame seen recently (by nonce) is not served again: a captured one is good once.
const NONCE_TTL: Duration = Duration::from_secs(600);
const MAX_NONCES: usize = 4096;
impl State {
    fn nonce_is_new(&mut self, nonce: [u8; 16], now: Instant) -> bool {
        self.seen
            .retain(|(t, _)| now.duration_since(*t) < NONCE_TTL);
        if self.seen.iter().any(|(_, n)| *n == nonce) {
            return false;
        }
        if self.seen.len() >= MAX_NONCES {
            self.seen.remove(0);
        }
        self.seen.push((now, nonce));
        true
    }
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
            port: st.bound.first().map(|(a, _)| a.port()),
            addresses: advertised_order(st.bound.iter().map(|(a, r)| (a.ip(), *r))),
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

    /// What to listen on, best first: the configured addresses (tests) or the machine's
    /// interfaces through [`select`].
    fn wanted(&self) -> Vec<(IpAddr, u8)> {
        let all = match &self.cfg.addresses {
            Some(a) => a.iter().map(|ip| (*ip, 0)).collect(),
            None => select(&local_interfaces()),
        };
        all.into_iter()
            .filter(|(a, _)| self.permitted(*a))
            .collect()
    }

    /// Keeps one listener per allowed interface address and accepts on all of them.
    fn supervise(self: Arc<Self>) {
        let mut listeners: Vec<(TcpListener, SocketAddr)> = Vec::new();
        let mut scanned = None::<Instant>;
        let mut port = self.cfg.port;
        let mut pruned = Instant::now();
        while !self.stop.load(Ordering::Acquire) {
            if pruned.elapsed() >= REBIND {
                pruned = Instant::now();
                lock(&self.state).rates.prune(pruned);
            }
            if !self.enabled() {
                listeners.clear();
                lock(&self.state).bound.clear();
                std::thread::sleep(RESCAN);
                continue;
            }
            if scanned.is_none_or(|t| t.elapsed() >= REBIND) {
                scanned = Some(Instant::now());
                let wanted = self.wanted();
                listeners.retain(|(_, a)| wanted.iter().any(|(w, _)| *w == a.ip()));
                for (ip, _) in &wanted {
                    let ip = *ip;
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
                lock(&self.state).bound = listeners
                    .iter()
                    .filter_map(|(_, a)| {
                        wanted
                            .iter()
                            .find(|(w, _)| *w == a.ip())
                            .map(|(_, r)| (*a, *r))
                    })
                    .collect();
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
            let key = peer_key(ip);
            let unauthenticated = st
                .conns
                .values()
                .filter(|c| c.ip == key && c.circuit.is_none_or(|x| !live.contains(&x)))
                .count();
            if st.conns.len() >= MAX_CONNECTIONS
                || unauthenticated >= MAX_UNAUTHENTICATED_PER_IP
                || !st.rates.allow(ip, Instant::now())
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
                    ip: key,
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
        let Some(device) = self.backend.devices().into_iter().find(|d| {
            direct::selector(&first.circuit, &first.nonce, &host_id, &d.fingerprint)
                == first.selector
        }) else {
            return;
        };

        let (tx, rx) = sync_channel::<Vec<u8>>(WRITE_QUEUE);
        {
            let mut st = lock(&self.state);
            // Only a first frame for a known device gets here, so the cache cannot be filled by
            // strangers; a nonce seen before is a replay, and refusing it before the circuit check
            // keeps a replayed frame from taking the circuit id of one in flight.
            if !st.nonce_is_new(first.nonce, Instant::now())
                || st.conns.values().any(|c| c.circuit == Some(first.circuit))
            {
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
                        // The uplink thread enforces the 8 s too, but if it is stuck this
                        // connection must not outlive the limit.
                        if !backend.fresh() {
                            break 'read;
                        }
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

/// Best first (see [`select`]), IPv4 before IPv6, at most what a directory listing holds. A
/// client dials the first few, so the LAN address must not be pushed out by a VPN's.
pub fn advertised_order(addresses: impl Iterator<Item = (IpAddr, u8)>) -> Vec<IpAddr> {
    let mut v: Vec<(IpAddr, u8)> = addresses.collect();
    v.sort_by_key(|(a, rank)| (*rank, a.is_ipv6(), *a));
    v.dedup();
    v.truncate(lomi_remote_protocol::tunnel::MAX_DIRECT_ADDRS);
    v.into_iter().map(|(a, _)| a).collect()
}

/// One address of one interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub ip: IpAddr,
}

/// Interfaces that carry other machines' traffic or a hypervisor's: nobody a user means by "my
/// network" lives behind them.
const VIRTUAL: [&str; 14] = [
    "docker", "br-", "veth", "virbr", "lxcbr", "lxdbr", "vboxnet", "vmnet", "cni", "flannel",
    "cali", "podman", "bridge", "lo",
];

/// Which interface addresses to listen on, best first, as `(address, rank)`: rank 0 is a private
/// address (RFC 1918, ULA, IPv4 link-local) on an ordinary interface, rank 1 is Tailscale.
///
/// 100.64.0.0/10 is also what carriers and some clouds hand out, so it counts as Tailscale only
/// on an interface that is one: a name starting with `tailscale` (Linux, Windows) or a `utun*` that
/// also carries an address in fd7a:115c:a1e0::/48 (macOS, iOS). Virtual interfaces (Docker
/// bridges, `veth`, hypervisors) are skipped.
///
/// Remaining risk: this is by name and address, not by asking the interface. A virtual interface
/// with another name, a VPN on RFC 1918 addresses, or a corporate or hotel network where strangers
/// share the subnet still gets a listener that those peers can reach. The Noise handshake and the
/// device list keep them out of the tunnel, but they can spend its connection budget.
pub fn select(ifaces: &[Iface]) -> Vec<(IpAddr, u8)> {
    let tailscale_v6 = |name: &str| {
        ifaces.iter().any(|i| {
            i.name == name
                && matches!(i.ip, IpAddr::V6(_))
                && direct::classify(i.ip) == Some(direct::Scope::Tailscale)
        })
    };
    let mut out: Vec<(IpAddr, u8)> = Vec::new();
    for i in ifaces {
        if VIRTUAL.iter().any(|p| i.name.starts_with(p)) {
            continue;
        }
        let rank = match direct::classify(i.ip) {
            None => continue,
            Some(direct::Scope::Private) => 0,
            Some(direct::Scope::Tailscale) => match i.ip {
                IpAddr::V6(_) => 1,
                IpAddr::V4(_) if i.name.starts_with("tailscale") => 1,
                IpAddr::V4(_) if i.name.starts_with("utun") && tailscale_v6(&i.name) => 1,
                IpAddr::V4(_) => continue,
            },
        };
        if !out.iter().any(|(a, _)| *a == i.ip) {
            out.push((i.ip, rank));
        }
    }
    out.sort_by_key(|(a, rank)| (*rank, a.is_ipv6(), *a));
    out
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
fn local_interfaces() -> Vec<Iface> {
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
            let ip = match i32::from((*i.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let a = &*(i.ifa_addr as *const libc::sockaddr_in);
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)))
                }
                libc::AF_INET6 => {
                    let a = &*(i.ifa_addr as *const libc::sockaddr_in6);
                    IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr))
                }
                _ => continue,
            };
            let name = std::ffi::CStr::from_ptr(i.ifa_name)
                .to_string_lossy()
                .into_owned();
            out.push(Iface { name, ip });
        }
        libc::freeifaddrs(head);
        out
    }
}

#[cfg(not(unix))]
fn local_interfaces() -> Vec<Iface> {
    Vec::new() // shortcut: no interface scan off Unix yet; the listener stays off there
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: &str) -> Iface {
        Iface {
            name: name.into(),
            ip: ip.parse().unwrap(),
        }
    }

    #[test]
    fn cgnat_counts_as_tailscale_only_on_a_tailscale_interface() {
        let list = [
            iface("en0", "192.168.1.5"),
            iface("pdp_ip0", "100.72.3.4"), // a carrier's CGNAT (tethering)
            iface("eth1", "100.100.1.1"),
            iface("tailscale0", "100.64.0.9"),
            iface("utun4", "100.64.0.10"),
            iface("utun4", "fd7a:115c:a1e0::10"),
            iface("utun5", "100.80.0.1"), // some other VPN, no Tailscale ULA
            iface("docker0", "172.17.0.1"),
            iface("br-1a2b", "172.18.0.1"),
            iface("veth9", "10.1.1.1"),
            iface("en1", "8.8.8.8"),
        ];
        let got = select(&list);
        let ips: Vec<String> = got.iter().map(|(a, _)| a.to_string()).collect();
        assert_eq!(
            ips,
            [
                "192.168.1.5",
                "100.64.0.9",
                "100.64.0.10",
                "fd7a:115c:a1e0::10"
            ]
        );
        assert_eq!(
            got.iter().map(|(_, r)| *r).collect::<Vec<_>>(),
            [0, 1, 1, 1]
        );
    }

    #[test]
    fn the_lan_address_is_not_pushed_out_of_the_listing() {
        let addrs = (1..=6).map(|n| (format!("100.64.0.{n}").parse().unwrap(), 1u8));
        let lan = std::iter::once(("192.168.1.5".parse().unwrap(), 0u8));
        let listed = advertised_order(addrs.chain(lan));
        assert_eq!(listed[0].to_string(), "192.168.1.5");
        assert_eq!(listed.len(), 4);
    }

    #[test]
    fn rotating_peers_cannot_grow_or_stall_the_attempt_map() {
        let now = Instant::now();
        let mut r = Rates::default();
        // an IPv6 /64 is one peer however the host part rotates
        for n in 0..MAX_ATTEMPTS_PER_IP {
            assert!(r.allow(format!("fd00:1:2:3::{n:x}").parse().unwrap(), now));
        }
        assert!(!r.allow("fd00:1:2:3:ffff::1".parse().unwrap(), now));
        assert_eq!(r.map.len(), 1);
        // many v4 peers fill the map; then an unknown one is over the limit, a known one is not
        for n in 0..MAX_RATE_PEERS {
            r.allow(IpAddr::from([10, (n >> 8) as u8, n as u8, 1]), now);
        }
        assert_eq!(r.map.len(), MAX_RATE_PEERS);
        assert!(
            !r.allow("172.16.0.1".parse().unwrap(), now),
            "full: fail closed"
        );
        assert!(
            r.allow("10.0.5.1".parse().unwrap(), now),
            "a known peer still has budget"
        );
        assert!(r.map.len() <= MAX_RATE_PEERS);
        // the timer's prune frees the room once the window has passed
        let later = now + ATTEMPT_WINDOW;
        r.prune(later);
        assert!(r.map.is_empty());
        assert!(r.allow("172.16.0.1".parse().unwrap(), later));
    }

    #[test]
    fn a_nonce_is_served_once_within_its_lifetime() {
        let now = Instant::now();
        let mut st = State::default();
        assert!(st.nonce_is_new([1; 16], now));
        assert!(!st.nonce_is_new([1; 16], now), "replay");
        assert!(st.nonce_is_new([2; 16], now));
        assert!(
            st.nonce_is_new([1; 16], now + NONCE_TTL),
            "forgotten after its time"
        );
        for n in 0..=MAX_NONCES as u32 {
            let mut x = [0u8; 16];
            x[..4].copy_from_slice(&(n + 100).to_be_bytes());
            st.nonce_is_new(x, now + NONCE_TTL);
        }
        assert!(st.seen.len() <= MAX_NONCES);
    }
}
