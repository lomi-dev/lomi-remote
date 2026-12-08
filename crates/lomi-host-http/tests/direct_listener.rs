//! The Host's direct listener (P6.1) over real TCP on loopback: the device core (race and direct
//! tunnel ops of `lomi-remote-core`) against the real tunnel engine behind the listener, and the
//! negative cases of `04-bezpieczenstwo.md` for the direct path.
//!
//! The listener serves loopback here (`allow_loopback`, a test-only switch); the core still
//! dials only private addresses, so the directory advertises one and this test, playing the
//! platform, connects to the listener's real address instead.

use lomi_host_http::uplink::direct::{self, Backend, Config, Direct};
use lomi_host_http::uplink::tunnels::{testing::*, *};
use lomi_remote_core::bridge;
use lomi_remote_core::direct as proto;
use lomi_remote_core::tunnel::{hex, uuid_text};
use lomi_remote_crypto::{
    Identity, Role, SignedBundle, TunnelHandshake, TunnelPath, TunnelPrologue,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const HASH: [u8; 32] = [0x01; 32];
const HASH_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const ACCOUNT: [u8; 16] = [0xa1; 16];
const HOST_ID: [u8; 16] = [0xb2; 16];
const DEVICE_ID: [u8; 16] = [0xc3; 16];
const NET: &str = "lab";

// ---- the Host side: a real engine behind the real listener ----

struct World {
    engine: Mutex<Engine>,
    devices: Mutex<Vec<AttestedDevice>>,
    fresh: AtomicBool,
    clock: AtomicU64,
    direct: OnceLock<Arc<Direct>>,
    stop: AtomicBool,
    log: Arc<Mutex<Vec<String>>>,
}
struct Wb(Arc<World>);
impl Backend for Wb {
    fn fresh(&self) -> bool {
        self.0.fresh.load(Ordering::Acquire)
    }
    fn devices(&self) -> Vec<AttestedDevice> {
        self.0.devices.lock().unwrap().clone()
    }
    fn with_engine(&self, f: &mut dyn FnMut(&mut Engine)) {
        f(&mut self.0.engine.lock().unwrap());
    }
    fn wake(&self) {}
    fn now_ms(&self) -> u64 {
        self.0.clock.load(Ordering::Acquire)
    }
}

impl World {
    fn new(cfg: Config, host: Identity, devices: Vec<AttestedDevice>) -> Arc<World> {
        let echo = Echo::default();
        let log = echo.log.clone();
        let engine = Engine::new(
            lomi_host_http::uplink::tunnels::Config {
                identity: host,
                host_id: HOST_ID,
                contract_hash: HASH,
            },
            Box::new(Scripted::default()),
            Box::new(echo),
            Handle::new(|| {}),
        )
        .unwrap();
        let w = Arc::new(World {
            engine: Mutex::new(engine),
            devices: Mutex::new(devices),
            fresh: AtomicBool::new(true),
            clock: AtomicU64::new(1),
            direct: OnceLock::new(),
            stop: AtomicBool::new(false),
            log,
        });
        let d = Direct::new(Arc::new(Wb(w.clone())), cfg, true);
        w.direct.set(d.clone()).ok();
        d.start();
        // The uplink thread's `flush_tunnels`, every few milliseconds.
        let pump = w.clone();
        std::thread::spawn(move || {
            while !pump.stop.load(Ordering::Acquire) {
                let outs = {
                    let mut e = pump.engine.lock().unwrap();
                    e.set_fresh(pump.fresh.load(Ordering::Acquire));
                    e.drain_commands();
                    e.tick(pump.clock.load(Ordering::Acquire));
                    e.take_out()
                };
                pump.direct.get().unwrap().route(outs);
                std::thread::sleep(Duration::from_millis(3));
            }
        });
        w
    }

    fn port(&self) -> u16 {
        let d = self.direct.get().unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(p) = d.status().port {
                return p;
            }
            assert!(Instant::now() < end, "listener did not come up");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(("127.0.0.1", self.port())).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        s
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}
impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(d) = self.direct.get() {
            d.shutdown();
        }
    }
}

fn loopback_cfg() -> Config {
    Config {
        addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
        allow_loopback: true,
        port: 0,
        first_frame: Duration::from_secs(5),
    }
}

fn attested(device: &Identity) -> AttestedDevice {
    let b = &device.public_bundle().bundle;
    AttestedDevice {
        account_id: ACCOUNT,
        device_id: b.subject_id,
        client_class: Some("mobile".into()),
        fingerprint: b.fingerprint().unwrap(),
        auth_epoch: 1,
        expires_at: u64::MAX / 2,
        pair_id: None,
    }
}

/// True when the peer closed (or reset) within the socket's read timeout.
fn closed(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 64];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}
fn wait_closed(s: &mut TcpStream, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if closed(s) {
            return true;
        }
    }
    false
}

// ---- a raw first frame, for the cases the core would never send ----

struct Raw {
    host: SignedBundle,
    pin: [u8; 32],
    device: Identity,
}
impl Raw {
    fn first_frame(
        &self,
        path: TunnelPath,
        circuit: [u8; 16],
        nonce: [u8; 16],
    ) -> (Vec<u8>, TunnelHandshake) {
        let fp = self.device.public_bundle().bundle.fingerprint().unwrap();
        let p = TunnelPrologue {
            contract_hash: HASH,
            path,
            circuit_id: circuit,
            nonce,
            host_id: HOST_ID,
            host_fingerprint: self.pin,
            device_fingerprint: fp,
            account_id: ACCOUNT,
        };
        let mut hs = TunnelHandshake::device(&self.device, &p, &self.host, &self.pin).unwrap();
        let m1 = hs.write_message(&[]).unwrap();
        let first = proto::First {
            circuit,
            nonce,
            host_id: HOST_ID,
            selector: proto::selector(&circuit, &nonce, &HOST_ID, &fp),
            message1: m1,
        };
        (proto::frame(&first.encode()), hs)
    }
}

struct Setup {
    world: Arc<World>,
    host: SignedBundle,
    device: Identity,
}
impl Setup {
    fn new() -> Self {
        Self::with(loopback_cfg())
    }
    fn with(cfg: Config) -> Self {
        let host = Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap();
        let device = Identity::generate(ACCOUNT, DEVICE_ID, Role::Device, 1).unwrap();
        let bundle = host.public_bundle();
        Setup {
            world: World::new(cfg, host, vec![attested(&device)]),
            host: bundle,
            device,
        }
    }
    fn pin(&self) -> [u8; 32] {
        self.host.bundle.fingerprint().unwrap()
    }
    fn raw(&self) -> Raw {
        Raw {
            host: self.host.clone(),
            pin: self.pin(),
            device: Identity::import_secret_seed_blob(
                &self.device.export_secret_seed_blob().unwrap(),
                &self.device.public_bundle(),
            )
            .unwrap(),
        }
    }
    fn client(&self) -> Client {
        Client::new(&self.device, &self.host, self.world.port())
    }
}

fn read_frame(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut r = proto::FrameReader::new(proto::MAX_FRAME);
    let mut b = [0u8; 4096];
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if let Ok(Some(f)) = r.pop() {
            return Some(f);
        }
        match s.read(&mut b) {
            Ok(0) => return None,
            Ok(n) => r.push(&b[..n]),
            Err(_) => {}
        }
    }
    None
}

// ---- the device core over TCP ----

fn call(h: u32, op: &str, args: Value, payload: &[u8]) -> Vec<u8> {
    let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), payload);
    assert_eq!(out[0], 0, "{op}: {}", String::from_utf8_lossy(&out[1..]));
    out[1..].to_vec()
}
#[derive(Debug)]
enum Rec {
    Ev(Value),
    Direct(Vec<u8>),
    Msg(Vec<u8>),
}
fn recs(mut b: &[u8]) -> Vec<Rec> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u32::from_be_bytes(b[1..5].try_into().unwrap()) as usize;
        let body = b[5..5 + n].to_vec();
        match b[0] {
            4 => out.push(Rec::Ev(serde_json::from_slice(&body).unwrap())),
            5 => out.push(Rec::Msg(body[8..].to_vec())),
            7 => out.push(Rec::Direct(body[4..].to_vec())),
            _ => {}
        }
        b = &b[5 + n..];
    }
    out
}

struct Client {
    link: u32,
    dir: u32,
    race: u32,
    tunnel: u32,
    sock: Option<TcpStream>,
    events: Vec<Value>,
    messages: Vec<Vec<u8>>,
}
impl Client {
    fn new(device: &Identity, host: &SignedBundle, port: u16) -> Client {
        let fp = host.bundle.fingerprint().unwrap();
        let link = serde_json::from_slice::<Value>(&call(
            0,
            "link.new",
            json!({"contractHash": HASH_HEX, "seed": 1}),
            &[],
        ))
        .unwrap()["handle"]
            .as_u64()
            .unwrap() as u32;
        let dir = serde_json::from_slice::<Value>(&call(
            0,
            "directory.new",
            json!({"accountId": "acc", "deviceId": "dev"}),
            &[],
        ))
        .unwrap()["handle"]
            .as_u64()
            .unwrap() as u32;
        let session = json!({
            "account": {"id": "acc"}, "sessionExpiresAt": 1u64 << 40,
            "relay": {"token": "t", "expiresAt": 1u64 << 40},
            "pair": {"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "you": 2,
                "partner": {"slot": 1, "kind": "host", "name": "host", "lastSeenAt": null}},
            "hosts": [{"hostId": uuid_text(&HOST_ID), "online": true, "accessEpoch": "1",
                "runtimeGeneration": "1", "workspaces": [], "hostFingerprint": hex(&fp)}],
            "device": {"state": "registered", "deviceId": "dev"},
        });
        // The device trusts the Host only through its pair (`tunnel.new` checks the pin).
        call(
            dir,
            "directory.trustPair",
            json!({"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "hostFingerprint": hex(&fp)}),
            &[],
        );
        call(
            dir,
            "directory.applySession",
            json!({}),
            session.to_string().as_bytes(),
        );
        // The Host's listing as it would arrive in the directory stream: a private address, here
        // only a label; the test dials the listener's real loopback address.
        let host_msg: lomi_remote_protocol::tunnel::DirectoryHost = serde_json::from_value(json!({
            "name": "h", "platform": "p", "version": "v",
            "direct": {"listener": proto::listener_id(&HOST_ID, &fp), "port": port, "addresses": ["192.168.50.7"]},
        })).unwrap();
        let msg = lomi_remote_protocol::tunnel::DirectoryMessage::Snapshot(
            lomi_remote_protocol::tunnel::DirectorySnapshot {
                seq: 0,
                host: host_msg,
                workspaces: vec![],
            },
        )
        .encode()
        .unwrap();
        call(
            dir,
            "directory.applyHostDirectory",
            json!({"hostId": uuid_text(&HOST_ID)}),
            &msg,
        );
        let args = json!({
            "link": link, "directory": dir, "network": NET,
            "deviceBundle": serde_json::to_value(device.public_bundle()).unwrap(),
            "hostBundle": serde_json::to_value(host).unwrap(),
            "hostFingerprint": hex(&fp), "contractHash": HASH_HEX,
            "accountId": hex(&ACCOUNT), "hostId": hex(&HOST_ID),
            "hello": {"deviceName": "Phone", "deviceKind": "mobile", "authEpoch": 1,
                "hostAccessEpoch": 2, "runtimeGeneration": 3, "resume": [], "sendDirectory": true},
        });
        let seed = device.export_secret_seed_blob().unwrap();
        let v: Value = serde_json::from_slice(&call(0, "race.new", args, &seed)).unwrap();
        assert_eq!(v["direct"].as_array().unwrap().len(), 1);
        Client {
            link,
            dir,
            race: v["handle"].as_u64().unwrap() as u32,
            tunnel: v["direct"][0]["tunnel"].as_u64().unwrap() as u32,
            sock: None,
            events: Vec::new(),
            messages: Vec::new(),
        }
    }

    fn at(&self, mut v: Value) -> Value {
        v["monoMs"] = json!(1_000);
        v["wallMs"] = json!(1_794_999_000_000u64);
        v
    }

    /// Does what the records ask of the platform: connect, write, close.
    fn exec(&mut self, records: Vec<Rec>, real_port: u16) {
        for r in records {
            match r {
                Rec::Ev(e) if e["type"] == "directConnect" => {
                    assert_eq!(e["addr"], "192.168.50.7");
                    let s = TcpStream::connect(("127.0.0.1", real_port)).unwrap();
                    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                    self.sock = Some(s);
                    let again = recs(&call(
                        self.tunnel,
                        "tunnel.directOpened",
                        self.at(json!({})),
                        &[],
                    ));
                    self.exec(again, real_port);
                }
                Rec::Ev(e) if e["type"] == "directClose" => {
                    if let Some(s) = &self.sock {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
                Rec::Ev(e) => self.events.push(e),
                Rec::Direct(bytes) => self.sock.as_mut().unwrap().write_all(&bytes).unwrap(),
                Rec::Msg(d) => self.messages.push(d),
            }
        }
    }

    fn pump_until(&mut self, real_port: u16, done: impl Fn(&Client) -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 8192];
        while !done(self) {
            assert!(Instant::now() < end, "timed out; events {:?}", self.events);
            let n = match self.sock.as_mut().unwrap().read(&mut buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                // A reset or a local shutdown reads as an error on Windows, not as EOF.
                Ok(0) | Err(_) => {
                    let r = recs(&call(
                        self.tunnel,
                        "tunnel.directClosed",
                        self.at(json!({"reason": "socketClosed"})),
                        &[],
                    ));
                    self.exec(r, real_port);
                    continue;
                }
                Ok(n) => n,
            };
            let r = recs(&call(
                self.tunnel,
                "tunnel.directData",
                self.at(json!({})),
                &buf[..n],
            ));
            self.exec(r, real_port);
        }
    }

    fn state_seen(&self, s: &str) -> bool {
        self.events
            .iter()
            .any(|e| e["type"] == "tunnelState" && e["state"] == s)
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        bridge::free(self.race);
        bridge::free(self.link);
        bridge::free(self.dir);
    }
}

// ---- scenarios ----

#[test]
fn a_device_opens_a_tunnel_over_tcp_and_the_service_answers() {
    let t = Setup::new();
    let port = t.world.port();
    let mut c = t.client();
    let r = recs(&call(
        c.race,
        "race.start",
        c.at(json!({"random": hex(&[5; 32])})),
        &[],
    ));
    c.exec(r, port);
    c.pump_until(port, |c| c.state_seen("open"));
    assert!(
        c.events
            .iter()
            .any(|e| e["type"] == "raceState" && e["state"] == "won" && e["path"] == "direct")
    );
    assert_eq!(t.world.log()[0], "open");
    // an rpc echo on stream 0, and the directory stream the Host opens on request
    let rpc = br#"{"requestId":"r1","timeoutMs":1000,"call":{"method":"x"}}"#;
    let r = recs(&call(
        c.tunnel,
        "tunnel.send",
        c.at(json!({"stream": 0})),
        rpc,
    ));
    c.exec(r, port);
    c.pump_until(port, |c| {
        c.messages.iter().any(|d| d == rpc) && c.messages.iter().any(|d| d == b"dir")
    });
    assert_eq!(t.world.direct.get().unwrap().status().connections, 1);
}

#[test]
fn a_public_address_is_never_bound() {
    let t = Setup::new();
    let d = t.world.direct.get().unwrap();
    for ip in [
        "0.0.0.0",
        "::",
        "8.8.8.8",
        "203.0.113.9",
        "fe80::1",
        "2001:db8::1",
    ] {
        let e = d.bind(ip.parse().unwrap(), 0).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{ip}");
    }
    // without the test switch even loopback is refused; a private address passes the check
    let strict = Direct::new(
        Arc::new(Wb(t.world.clone())),
        Config {
            addresses: Some(vec!["0.0.0.0".parse().unwrap(), "8.8.8.8".parse().unwrap()]),
            ..Config::default()
        },
        true,
    );
    assert!(strict.bind("127.0.0.1".parse().unwrap(), 0).is_err());
    strict.start();
    std::thread::sleep(Duration::from_millis(700));
    let s = strict.status();
    assert_eq!(
        (s.port, s.addresses.len()),
        (None, 0),
        "configured public addresses bind nothing"
    );
    strict.shutdown();
}

#[test]
fn no_service_while_the_uplink_is_not_fresh() {
    let t = Setup::new();
    let raw = t.raw();
    t.world.fresh.store(false, Ordering::Release);
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [1; 16], [2; 16]).0)
        .unwrap();
    assert!(
        wait_closed(&mut s, 3),
        "refused before any handshake message"
    );
    assert!(t.world.log().is_empty());
    t.world.fresh.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(20));
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [3; 16], [4; 16]).0)
        .unwrap();
    assert!(
        read_frame(&mut s).is_some(),
        "served again once the uplink is fresh"
    );
}

#[test]
fn an_uplink_that_goes_stale_closes_live_direct_tunnels() {
    let t = Setup::new();
    let port = t.world.port();
    let mut c = t.client();
    let r = recs(&call(
        c.race,
        "race.start",
        c.at(json!({"random": hex(&[5; 32])})),
        &[],
    ));
    c.exec(r, port);
    c.pump_until(port, |c| c.state_seen("open"));
    t.world.fresh.store(false, Ordering::Release);
    c.pump_until(port, |c| {
        c.state_seen("closed") || c.events.iter().any(|e| e["type"] == "pathLost")
    });
    // whichever sees it first: the engine, or the connection when the next frame arrives
    let last = t.world.log().last().cloned().unwrap();
    assert!(
        last == "close staleAuthority" || last == "close socketClosed",
        "{last}"
    );
}

#[test]
fn a_revoked_or_unknown_device_is_refused_and_a_revoked_live_one_is_closed() {
    let t = Setup::new();
    let raw = t.raw();
    let port = t.world.port();
    let mut c = t.client();
    let r = recs(&call(
        c.race,
        "race.start",
        c.at(json!({"random": hex(&[5; 32])})),
        &[],
    ));
    c.exec(r, port);
    c.pump_until(port, |c| c.state_seen("open"));
    // the account revokes the device: the roster loses it, the engine closes its tunnels
    t.world.devices.lock().unwrap().clear();
    let fp = t.device.public_bundle().bundle.fingerprint().unwrap();
    t.world
        .engine
        .lock()
        .unwrap()
        .close_where("revoked", |d| d.fingerprint == fp);
    c.pump_until(port, |c| c.events.iter().any(|e| e["type"] == "pathLost"));
    assert_eq!(t.world.log().last().unwrap(), "close revoked");
    // and it does not get back in
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [9; 16], [8; 16]).0)
        .unwrap();
    assert!(wait_closed(&mut s, 3));
}

#[test]
fn a_connection_that_never_speaks_or_stalls_is_closed() {
    let t = Setup::with(Config {
        first_frame: Duration::from_millis(300),
        ..loopback_cfg()
    });
    let raw = t.raw();
    let mut idle = t.world.connect();
    assert!(wait_closed(&mut idle, 3), "no first frame in time");
    // a first frame and then nothing: the engine's handshake deadline ends it (10 s, hand-driven)
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [5; 16], [6; 16]).0)
        .unwrap();
    assert!(read_frame(&mut s).is_some(), "message 2");
    t.world.clock.fetch_add(10_001, Ordering::AcqRel);
    assert!(wait_closed(&mut s, 3), "handshake deadline");
}

#[test]
fn oversize_and_empty_frames_close_the_connection() {
    let t = Setup::new();
    let raw = t.raw();
    // a first frame over its limit, refused at the header
    let mut s = t.world.connect();
    s.write_all(&(proto::FIRST_FRAME_MAX as u32 + 1).to_be_bytes()).unwrap();
    assert!(wait_closed(&mut s, 3));
    let mut s = t.world.connect();
    s.write_all(&0u32.to_be_bytes()).unwrap();
    assert!(wait_closed(&mut s, 3));
    // a frame over one Noise message after a good start
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [7; 16], [7; 16]).0)
        .unwrap();
    assert!(read_frame(&mut s).is_some());
    s.write_all(&(proto::MAX_FRAME as u32 + 1).to_be_bytes())
        .unwrap();
    assert!(wait_closed(&mut s, 3));
}

#[test]
fn a_relay_handshake_does_not_work_on_the_direct_path() {
    let t = Setup::new();
    let raw = t.raw();
    let mut s = t.world.connect();
    let (first, mut hs) = raw.first_frame(TunnelPath::Relay, [4; 16], [4; 16]);
    s.write_all(&first).unwrap();
    // the Host answers (it cannot tell yet) but its message 2 is bound to `direct`
    let m2 = read_frame(&mut s).expect("message 2");
    assert!(
        hs.read_message(&m2).is_err(),
        "prologues differ: the handshake cannot complete"
    );
}

#[test]
fn per_address_and_rate_limits_hold() {
    let t = Setup::new();
    let d = t.world.direct.get().unwrap();
    // Waits until the listener has registered (or forgotten) connections: what a limit counts is
    // what the listener has seen, not what the client has sent.
    let settle = |n: usize| {
        let end = Instant::now() + Duration::from_secs(5);
        while d.status().connections != n {
            assert!(Instant::now() < end, "connections never reached {n}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    // four silent connections fill the unauthenticated share of this address
    let mut held: Vec<TcpStream> = (0..direct::MAX_UNAUTHENTICATED_PER_IP)
        .map(|_| t.world.connect())
        .collect();
    settle(direct::MAX_UNAUTHENTICATED_PER_IP);
    let mut fifth = t.world.connect();
    assert!(wait_closed(&mut fifth, 3), "the fifth is dropped unread");
    assert!(
        held.iter_mut().all(|s| !closed(s)),
        "the others are untouched"
    );
    drop(held);
    settle(0);
    // short attempts, one at a time and each seen by the listener, use up the per-minute budget
    // (the four above counted too)
    for _ in 0..direct::MAX_ATTEMPTS_PER_IP {
        let mut s = TcpStream::connect(("127.0.0.1", t.world.port())).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        // the listener has dealt with it: registered it, or (over the budget) closed it
        let end = Instant::now() + Duration::from_secs(5);
        while d.status().connections != 1 && !closed(&mut s) {
            assert!(Instant::now() < end, "the listener never dealt with it");
        }
        drop(s);
        settle(0); // forgotten, so the next one is not held back by the cap
    }
    let mut over = t.world.connect();
    assert!(wait_closed(&mut over, 3), "over the rate");
    assert!(d.status().connections <= direct::MAX_CONNECTIONS);
}

#[allow(dead_code)]
fn unused(_: IpAddr, _: SocketAddr) {}

#[test]
fn a_replayed_first_frame_is_refused_and_takes_no_slot() {
    let t = Setup::new();
    let raw = t.raw();
    let (frame, _hs) = raw.first_frame(TunnelPath::Direct, [1; 16], [2; 16]);
    let mut first = t.world.connect();
    first.write_all(&frame).unwrap();
    assert!(read_frame(&mut first).is_some(), "the original is answered");
    // the same bytes again, as an attacker who captured them would send them
    let mut replay = t.world.connect();
    replay.write_all(&frame).unwrap();
    assert!(wait_closed(&mut replay, 3), "refused unanswered");
    // the in-flight circuit is not stolen: the original still gets its message 2 slot, and the
    // engine holds exactly one tunnel
    assert_eq!(t.world.engine.lock().unwrap().len(), 1);
    // a frame for another circuit id with the old selector does not pass either
    let mut bent = frame.clone();
    bent[4] ^= 1; // the circuit id is the first field after the length
    let mut s = t.world.connect();
    s.write_all(&bent).unwrap();
    assert!(wait_closed(&mut s, 3), "the selector covers the circuit id");
    assert!(!closed(&mut first));
}

#[test]
fn a_stuck_uplink_thread_does_not_keep_a_direct_tunnel_past_the_freshness_limit() {
    let t = Setup::new();
    let port = t.world.port();
    let mut c = t.client();
    let r = recs(&call(
        c.race,
        "race.start",
        c.at(json!({"random": hex(&[5; 32])})),
        &[],
    ));
    c.exec(r, port);
    c.pump_until(port, |c| c.state_seen("open"));
    // the uplink thread (the pump here) is stuck, and the relay's confirmation lapses
    t.world.stop.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(50));
    t.world.fresh.store(false, Ordering::Release);
    let rpc = br#"{"requestId":"r2","timeoutMs":1000,"call":{"method":"x"}}"#;
    let r = recs(&call(
        c.tunnel,
        "tunnel.send",
        c.at(json!({"stream": 0})),
        rpc,
    ));
    c.exec(r, port);
    c.pump_until(port, |c| c.events.iter().any(|e| e["type"] == "pathLost"));
    assert!(t.world.log().iter().any(|l| l.starts_with("close")));
}

#[test]
fn turning_the_listener_off_closes_every_connection_and_the_sockets() {
    let t = Setup::new();
    let raw = t.raw();
    let port = t.world.port();
    let mut s = t.world.connect();
    s.write_all(&raw.first_frame(TunnelPath::Direct, [1; 16], [2; 16]).0)
        .unwrap();
    assert!(read_frame(&mut s).is_some());
    let d = t.world.direct.get().unwrap();
    d.set_enabled(false);
    assert!(wait_closed(&mut s, 3), "open connections end at once");
    // the supervisor drops its listeners within a rescan
    let end = Instant::now() + Duration::from_secs(5);
    while d.status().port.is_some() {
        assert!(Instant::now() < end, "still listening");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    assert!(!d.status().enabled);
}
