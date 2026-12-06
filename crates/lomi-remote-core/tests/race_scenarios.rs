//! The race between the relay and the direct path (P6.3) through the bridge, against a fake Host
//! that speaks both transports. Bytes in, records out; no sockets, a hand-driven clock.

use lomi_remote_core::bridge;
use lomi_remote_core::direct::{self, First, FrameReader};
use lomi_remote_core::frame::{Direction, Frame, MAX_FRAME_BYTES, decode_frame, encode_frame};
use lomi_remote_core::tunnel::{hex, unhex, uuid_text};
use lomi_remote_crypto::{Identity, Role, SignedBundle, Tunnel as Noise, TunnelHandshake};
use lomi_remote_crypto::{TunnelPath, TunnelPrologue};
use lomi_remote_protocol::tunnel::{
    DirectoryHost, DirectoryMessage, DirectorySnapshot, HostGreeting, Welcome,
};
use serde_json::{Value, json};

const VECTORS: &str = include_str!("../test-vectors/relay-frames.json");
const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WALL0: u64 = 1_794_999_000_000;
const ACCOUNT: [u8; 16] = [0xa1; 16];
const HOST_ID: [u8; 16] = [0xb2; 16];
const DEVICE_ID: [u8; 16] = [0xc3; 16];
const PAIR_ID: &str = "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60";
const NET: &str = "home-wifi";

#[derive(Debug, Clone)]
enum Rec {
    Send(Vec<u8>),
    Ev(Value),
    Direct(u32, Vec<u8>),
}

fn call(h: u32, op: &str, args: Value, payload: &[u8]) -> Vec<u8> {
    let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), payload);
    assert_eq!(out[0], 0, "{op}: {}", String::from_utf8_lossy(&out[1..]));
    out[1..].to_vec()
}

fn fails(h: u32, op: &str, args: Value, payload: &[u8]) -> String {
    let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), payload);
    assert_eq!(out[0], 1, "{op} should fail");
    serde_json::from_slice::<Value>(&out[1..]).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn recs(mut b: &[u8]) -> Vec<Rec> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u32::from_be_bytes(b[1..5].try_into().unwrap()) as usize;
        let body = b[5..5 + n].to_vec();
        match b[0] {
            2 => out.push(Rec::Send(body)),
            4 => out.push(Rec::Ev(serde_json::from_slice(&body).unwrap())),
            7 => out.push(Rec::Direct(
                u32::from_be_bytes(body[..4].try_into().unwrap()),
                body[4..].to_vec(),
            )),
            1 | 3 | 5 => {}
            t => panic!("tag {t}"),
        }
        b = &b[5 + n..];
    }
    out
}

fn evs(r: &[Rec], ty: &str) -> Vec<Value> {
    r.iter()
        .filter_map(|x| match x {
            Rec::Ev(v) if v["type"] == ty => Some(v.clone()),
            _ => None,
        })
        .collect()
}

/// `tunnelState` values the platform sees, in order (`closed` as `closed:<reason>`).
fn states(r: &[Rec]) -> Vec<String> {
    evs(r, "tunnelState")
        .iter()
        .map(|e| match e["state"].as_str().unwrap() {
            "closed" => format!("closed:{}", e["reason"].as_str().unwrap()),
            s => s.to_owned(),
        })
        .collect()
}

fn race_states(r: &[Rec]) -> Vec<String> {
    evs(r, "raceState")
        .iter()
        .map(|e| match e.get("path") {
            Some(p) => format!("{}:{}", e["state"].as_str().unwrap(), p.as_str().unwrap()),
            None => e["state"].as_str().unwrap().to_owned(),
        })
        .collect()
}

/// What the relay sees: `(call id, name, args)` of CALLs and the DATA bodies.
type Call = (u32, String, serde_json::Map<String, Value>);
fn relay_sent(r: &[Rec]) -> (Vec<Call>, Vec<Vec<u8>>) {
    let (mut calls, mut data) = (Vec::new(), Vec::new());
    for x in r {
        let Rec::Send(b) = x else { continue };
        if b[0] == 0x10 {
            data.push(b[17..].to_vec());
        } else if let Frame::Call {
            call_id,
            name,
            args,
        } = decode_frame(b, Direction::Client, MAX_FRAME_BYTES).unwrap()
        {
            calls.push((call_id, name, args));
        }
    }
    (calls, data)
}

fn relay_vector(name: &str) -> Vec<u8> {
    let d: Value = serde_json::from_str(VECTORS).unwrap();
    let v = d["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    let s = v["hex"].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---- fake Host: one tunnel, relay or direct ----

struct FakeHost {
    hs: Option<TunnelHandshake>,
    noise: Option<Noise>,
    circuit: [u8; 16],
    direct: bool,
}

impl FakeHost {
    fn prologue(
        host: &Identity,
        device: &SignedBundle,
        path: TunnelPath,
        circuit: [u8; 16],
        nonce: [u8; 16],
    ) -> TunnelPrologue {
        TunnelPrologue {
            contract_hash: unhex(HASH).unwrap(),
            path,
            circuit_id: circuit,
            nonce,
            host_id: HOST_ID,
            host_fingerprint: host.public_bundle().bundle.fingerprint().unwrap(),
            device_fingerprint: device.bundle.fingerprint().unwrap(),
            account_id: ACCOUNT,
        }
    }

    /// Relay: `circuit.open` args and message 1. Returns the host and message 2 as a relay frame.
    fn relay(
        host: &Identity,
        device: &SignedBundle,
        args: &serde_json::Map<String, Value>,
        m1: &[u8],
    ) -> (Self, Vec<u8>) {
        let id = |k: &str| unhex::<16>(args[k].as_str().unwrap()).unwrap();
        let p = Self::prologue(
            host,
            device,
            TunnelPath::Relay,
            id("circuitId"),
            id("nonce"),
        );
        let mut hs = TunnelHandshake::host(host, &p).unwrap();
        hs.read_message(m1).unwrap();
        let m2 = hs.write_message(&[]).unwrap();
        let h = Self {
            hs: Some(hs),
            noise: None,
            circuit: p.circuit_id,
            direct: false,
        };
        let f = h.wrap(&m2);
        (h, f)
    }

    /// Direct: the first frame the core sent. Checks the selector like the listener does.
    fn direct(host: &Identity, device: &SignedBundle, wire: &[u8]) -> (Self, Vec<u8>) {
        let mut r = FrameReader::new(direct::MAX_FRAME);
        r.push(wire);
        let first = First::parse(&r.pop().unwrap().unwrap()).unwrap();
        assert_eq!(first.host_id, HOST_ID);
        assert_eq!(
            first.selector,
            direct::selector(
                &first.circuit,
                &first.nonce,
                &HOST_ID,
                &device.bundle.fingerprint().unwrap()
            )
        );
        let p = Self::prologue(host, device, TunnelPath::Direct, first.circuit, first.nonce);
        let mut hs = TunnelHandshake::host(host, &p).unwrap();
        hs.read_message(&first.message1).unwrap();
        let m2 = hs.write_message(&[]).unwrap();
        let h = Self {
            hs: Some(hs),
            noise: None,
            circuit: first.circuit,
            direct: true,
        };
        let f = h.wrap(&m2);
        (h, f)
    }

    fn wrap(&self, ct: &[u8]) -> Vec<u8> {
        if self.direct {
            direct::frame(ct)
        } else {
            [&[0x10][..], &self.circuit, ct].concat()
        }
    }

    fn on_m3(&mut self, m3: &[u8], device: &SignedBundle) {
        let mut hs = self.hs.take().unwrap();
        hs.read_message(m3).unwrap();
        hs.verify_device(device).unwrap();
        self.noise = Some(hs.into_transport().unwrap());
    }

    fn welcome(&mut self) -> Vec<u8> {
        self.greet(HostGreeting::Welcome(Welcome { directory: false }))
    }

    fn greet(&mut self, g: HostGreeting) -> Vec<u8> {
        let ct = self
            .noise
            .as_mut()
            .unwrap()
            .encrypt(&g.encode().unwrap())
            .unwrap();
        self.wrap(&ct)
    }
}

// ---- rig ----

struct Rig {
    dir: u32,
    link: u32,
    race: u32,
    relay: u32,
    directs: Vec<u32>,
    device: Identity,
    host: Identity,
    now: u64,
}

impl Drop for Rig {
    fn drop(&mut self) {
        bridge::free(self.race);
        bridge::free(self.link);
        bridge::free(self.dir);
    }
}

fn snapshot_with(direct: Value) -> Vec<u8> {
    let host: DirectoryHost = serde_json::from_value(
        json!({"name": "h", "platform": "p", "version": "v", "direct": direct}),
    )
    .unwrap();
    DirectoryMessage::Snapshot(DirectorySnapshot {
        seq: 0,
        host,
        workspaces: vec![],
    })
    .encode()
    .unwrap()
}

impl Rig {
    /// A ready link, a directory that trusts the pair's Host key, and (unless `addresses` is empty) the
    /// Host's direct listing applied the way a `directory` stream message does.
    fn new(addresses: &[&str]) -> Self {
        let device = Identity::generate(ACCOUNT, DEVICE_ID, Role::Device, 1).unwrap();
        let host = Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap();
        let fp = host.public_bundle().bundle.fingerprint().unwrap();
        let link = handle(&call(
            0,
            "link.new",
            json!({"contractHash": HASH, "seed": 1, "silenceMs": 0}),
            &[],
        ));
        let dir = handle(&call(
            0,
            "directory.new",
            json!({"accountId": "acc", "deviceId": "dev"}),
            &[],
        ));
        call(
            dir,
            "directory.trustPair",
            json!({"pairId": PAIR_ID, "epoch": "1", "hostFingerprint": hex(&fp)}),
            &[],
        );
        let body = json!({
            "account": {"id": "acc"}, "sessionExpiresAt": WALL0 + 1,
            "relay": {"token": "t", "expiresAt": WALL0 + 1},
            "pair": {"pairId": PAIR_ID, "epoch": "1", "you": 2,
                "partner": {"slot": 1, "kind": "host", "name": "woro-server", "lastSeenAt": null}},
            "hosts": [{"hostId": uuid_text(&HOST_ID), "online": true, "accessEpoch": "1",
                "runtimeGeneration": "1", "workspaces": [], "hostFingerprint": hex(&fp)}],
            "device": {"state": "registered", "deviceId": "dev"},
        });
        call(
            dir,
            "directory.applySession",
            json!({}),
            body.to_string().as_bytes(),
        );
        let rig = Rig {
            dir,
            link,
            race: 0,
            relay: 0,
            directs: Vec::new(),
            device,
            host,
            now: 0,
        };
        call(
            link,
            "link.start",
            rig.at(json!({"token": "T".repeat(24), "expiresAt": WALL0 + 1_000_000})),
            &[],
        );
        call(link, "link.onOpen", rig.at(json!({})), &[]);
        call(
            link,
            "link.onMessage",
            rig.at(json!({})),
            &relay_vector("ready-device"),
        );
        if !addresses.is_empty() {
            rig.advertise(addresses, direct::listener_id(&HOST_ID, &fp));
        }
        rig
    }

    fn advertise(&self, addresses: &[&str], listener: [u8; 16]) -> bool {
        let msg =
            snapshot_with(json!({"listener": listener, "port": 4000, "addresses": addresses}));
        let v: Value = serde_json::from_slice(&call(
            self.dir,
            "directory.applyHostDirectory",
            json!({"hostId": uuid_text(&HOST_ID)}),
            &msg,
        ))
        .unwrap();
        v["changed"].as_bool().unwrap()
    }

    fn at(&self, mut v: Value) -> Value {
        v["monoMs"] = json!(self.now);
        v["wallMs"] = json!(WALL0 + self.now);
        v
    }

    fn race_args(&self, fingerprint: &[u8; 32]) -> Value {
        json!({
            "link": self.link, "directory": self.dir, "network": NET,
            "deviceBundle": serde_json::to_value(self.device.public_bundle()).unwrap(),
            "hostBundle": serde_json::to_value(self.host.public_bundle()).unwrap(),
            "hostFingerprint": hex(fingerprint),
            "contractHash": HASH, "accountId": hex(&ACCOUNT), "hostId": hex(&HOST_ID),
            "hello": {"deviceName": "Phone", "deviceKind": "mobile", "authEpoch": 1,
                "hostAccessEpoch": 2, "runtimeGeneration": 3, "resume": [], "sendDirectory": true},
        })
    }

    /// Replaces the race with a new one (as the platform does for every connection).
    fn new_race(&mut self) {
        let seed = self.device.export_secret_seed_blob().unwrap();
        let fp = self.host.public_bundle().bundle.fingerprint().unwrap();
        let v: Value =
            serde_json::from_slice(&call(0, "race.new", self.race_args(&fp), &seed)).unwrap();
        bridge::free(self.race);
        self.race = v["handle"].as_u64().unwrap() as u32;
        self.relay = v["relay"].as_u64().unwrap() as u32;
        self.directs = v["direct"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["tunnel"].as_u64().unwrap() as u32)
            .collect();
    }

    fn start(&self) -> Vec<Rec> {
        recs(&call(
            self.race,
            "race.start",
            self.at(json!({"random": hex(&[7; 32])})),
            &[],
        ))
    }

    fn tick(&self) -> Vec<Rec> {
        recs(&call(self.link, "link.tick", self.at(json!({})), &[]))
    }

    fn deadline(&self) -> Option<u64> {
        let v: Value =
            serde_json::from_slice(&call(self.link, "link.nextDeadline", json!({}), &[])).unwrap();
        v["deadline"].as_u64()
    }

    fn relay_in(&self, bytes: &[u8]) -> Vec<Rec> {
        recs(&call(
            self.link,
            "link.onMessage",
            self.at(json!({})),
            bytes,
        ))
    }

    fn tun(&self, t: u32, op: &str, args: Value, payload: &[u8]) -> Vec<Rec> {
        recs(&call(t, op, self.at(args), payload))
    }

    fn memory(&self) -> Option<String> {
        let v: Value = serde_json::from_slice(&call(
            self.dir,
            "directory.pathMemory",
            json!({"hostId": uuid_text(&HOST_ID), "network": NET}),
            &[],
        ))
        .unwrap();
        v["path"].as_str().map(str::to_owned)
    }

    fn device_bundle(&self) -> SignedBundle {
        self.device.public_bundle()
    }

    /// The relay member's handshake up to the Host holding message 3.
    fn relay_handshake(&self, r: &[Rec]) -> (FakeHost, Vec<Rec>) {
        let (calls, data) = relay_sent(r);
        let (id, name, args) = &calls[0];
        assert_eq!(name, "circuit.open");
        let (mut host, m2) = FakeHost::relay(&self.host, &self.device_bundle(), args, &data[0]);
        self.relay_in(
            &encode_frame(
                &Frame::ReplyOk {
                    call_id: *id,
                    data: Default::default(),
                },
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        );
        let r = self.relay_in(&m2);
        host.on_m3(&relay_sent(&r).1[0], &self.device_bundle());
        (host, r)
    }

    /// The direct member's handshake up to the Host holding message 3.
    fn direct_handshake(&self, t: u32) -> (FakeHost, Vec<Rec>) {
        let r = self.tun(t, "tunnel.directOpened", json!({}), &[]);
        let wire = direct_sends(&r, t).remove(0);
        let (mut host, m2) = FakeHost::direct(&self.host, &self.device_bundle(), &wire);
        let r = self.tun(t, "tunnel.directData", json!({}), &m2);
        let m3 = direct_sends(&r, t).remove(0);
        let mut reader = FrameReader::new(direct::MAX_FRAME);
        reader.push(&m3);
        host.on_m3(&reader.pop().unwrap().unwrap(), &self.device_bundle());
        (host, r)
    }
}

fn direct_sends(r: &[Rec], t: u32) -> Vec<Vec<u8>> {
    r.iter()
        .filter_map(|x| match x {
            Rec::Direct(h, b) if *h == t => Some(b.clone()),
            _ => None,
        })
        .collect()
}

fn handle(b: &[u8]) -> u32 {
    serde_json::from_slice::<Value>(b).unwrap()["handle"]
        .as_u64()
        .unwrap() as u32
}

// ---- scenarios ----

#[test]
fn direct_wins_and_the_relay_attempt_is_dropped_quietly() {
    let mut rig = Rig::new(&["192.168.1.2", "fd7a:115c:a1e0::9"]);
    rig.new_race();
    assert_eq!(rig.directs.len(), 2, "one attempt per advertised address");
    let r = rig.start();
    assert_eq!(race_states(&r), ["racing"]);
    let connects = evs(&r, "directConnect");
    assert_eq!(connects.len(), 2);
    assert_eq!(connects[0]["addr"], "192.168.1.2");
    assert_eq!(connects[0]["port"], 4000);
    assert!(
        states(&r).is_empty(),
        "no member state reaches the platform while racing"
    );
    let (calls, _) = relay_sent(&r);
    assert_eq!(
        calls[0].1, "circuit.open",
        "the relay starts at once with nothing remembered"
    );
    let (mut relay_host, _) = rig.relay_handshake(&r);

    let (mut dhost, _) = rig.direct_handshake(rig.directs[0]);
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &dhost.welcome(),
    );
    assert_eq!(race_states(&r), ["won:direct"]);
    assert_eq!(states(&r), ["open"], "only the winner's state is shown");
    assert_eq!(evs(&r, "pathRemembered")[0]["path"], "direct");
    assert_eq!(rig.memory().as_deref(), Some("direct"));
    // the relay member and the second direct attempt were closed
    let (calls, _) = relay_sent(&r);
    assert_eq!(calls[0].1, "circuit.close");
    assert!(
        evs(&r, "directClose")
            .iter()
            .any(|e| e["tunnel"] == rig.directs[1])
    );
    // a late greeting of the relay Host changes nothing
    let late = rig.relay_in(&relay_host.welcome());
    assert!(states(&late).is_empty() && race_states(&late).is_empty());
}

#[test]
fn a_blocked_port_costs_nothing_visible_and_the_relay_wins() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let (mut host, _) = rig.relay_handshake(&r);
    // the connect fails (blocked port, no route): the platform reports it
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directClosed",
        json!({"reason": "connectFailed"}),
        &[],
    );
    assert_eq!(evs(&r, "pathFailed")[0]["reason"], "connectFailed");
    assert!(
        states(&r).is_empty(),
        "the failed attempt is not a closed tunnel to the platform"
    );
    assert!(race_states(&r).is_empty());
    let r = rig.relay_in(&host.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
    assert_eq!(states(&r), ["open"]);
    assert_eq!(rig.memory().as_deref(), Some("relay"));
}

#[test]
fn a_direct_tunnel_that_drops_reports_the_path_and_the_next_race_goes_to_the_relay() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let _ = rig.relay_handshake(&r);
    let (mut dhost, _) = rig.direct_handshake(rig.directs[0]);
    rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &dhost.welcome(),
    );
    assert_eq!(rig.memory().as_deref(), Some("direct"));
    // the platform opened a terminal stream and recorded its resume cursor
    let u = "11111111-1111-4111-8111-111111111111";
    let r = rig.tun(
        rig.directs[0],
        "tunnel.openStream",
        json!({"kind": "terminal", "params": {"workspaceId": u, "paneId": u, "sessionEpoch": u, "cols": 80, "rows": 24}}),
        &[],
    );
    let stream = evs(&r, "streamStarted")[0]["stream"].as_u64().unwrap();
    rig.tun(
        rig.directs[0],
        "tunnel.cursors",
        json!({"stream": stream, "cursor": 42}),
        &[],
    );

    let r = rig.tun(
        rig.directs[0],
        "tunnel.directClosed",
        json!({"reason": "socketClosed"}),
        &[],
    );
    let lost = evs(&r, "pathLost");
    assert_eq!(
        (lost[0]["path"].as_str(), lost[0]["reason"].as_str()),
        (Some("direct"), Some("socketClosed"))
    );
    assert_eq!(
        lost[0]["cursors"][0]["cursor"], 42,
        "what the next hello.resume is built from"
    );
    assert_eq!(
        states(&r),
        ["closed:socketClosed"],
        "the platform reconnects as after a relay loss"
    );

    // reconnect: the remembered path is direct, so the relay waits 300 ms and a dead LAN costs that
    rig.now = 1_000;
    rig.new_race();
    let r = rig.start();
    assert_eq!(evs(&r, "directConnect").len(), 1);
    assert!(
        relay_sent(&r).0.is_empty(),
        "relay is staggered behind a remembered direct path"
    );
    assert!(rig.deadline().is_some_and(|d| d <= 1_300));
    // the LAN is gone: nobody who runs is left, so the waiting relay starts at once, not at 1 300
    rig.now = 1_050;
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directClosed",
        json!({"reason": "connectFailed"}),
        &[],
    );
    assert_eq!(relay_sent(&r).0[0].1, "circuit.open");
    assert!(states(&r).is_empty(), "still no visible break");
    rig.now = 1_300;
    assert!(
        relay_sent(&rig.tick()).0.is_empty(),
        "started once, not twice"
    );
}

#[test]
fn the_remembered_path_orders_the_start() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    // a relay success on this network does not hold direct back: one failure must not pin the
    // client to the relay
    call(
        rig.dir,
        "directory.rememberPath",
        json!({"hostId": uuid_text(&HOST_ID), "network": NET, "path": "relay"}),
        &[],
    );
    assert_eq!(rig.memory().as_deref(), Some("relay"));
    rig.new_race();
    let r = rig.start();
    assert_eq!(relay_sent(&r).0[0].1, "circuit.open");
    assert_eq!(evs(&r, "directConnect").len(), 1);

    // after a direct success it is the other way round
    call(
        rig.dir,
        "directory.rememberPath",
        json!({"hostId": uuid_text(&HOST_ID), "network": NET, "path": "direct"}),
        &[],
    );
    rig.now = 10_000;
    rig.new_race();
    let r = rig.start();
    assert_eq!(evs(&r, "directConnect").len(), 1);
    assert!(relay_sent(&r).0.is_empty());
    rig.now = 10_300;
    let r = rig.tick();
    assert_eq!(
        relay_sent(&r).0[0].1,
        "circuit.open",
        "the relay joins after 300 ms"
    );
    // another network has its own memory
    let v: Value = serde_json::from_slice(&call(
        rig.dir,
        "directory.pathMemory",
        json!({"hostId": uuid_text(&HOST_ID), "network": "office"}),
        &[],
    ))
    .unwrap();
    assert!(v["path"].is_null());
}

#[test]
fn a_host_that_shows_another_key_on_the_direct_path_loses_and_the_relay_goes_on() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let (mut rhost, _) = rig.relay_handshake(&r);
    let r = rig.tun(rig.directs[0], "tunnel.directOpened", json!({}), &[]);
    let wire = direct_sends(&r, rig.directs[0]).remove(0);
    // an impostor answers with its own key
    let other = Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap();
    let (_, m2) = FakeHost::direct(&other, &rig.device_bundle(), &wire);
    let r = rig.tun(rig.directs[0], "tunnel.directData", json!({}), &m2);
    assert_eq!(evs(&r, "pathFailed")[0]["reason"], "handshake");
    assert!(race_states(&r).is_empty() && states(&r).is_empty());
    let r = rig.relay_in(&rhost.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
}

#[test]
fn a_wrong_pin_is_refused_before_anything_is_created() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    let seed = rig.device.export_secret_seed_blob().unwrap();
    let wrong = [0x55u8; 32];
    assert_eq!(
        fails(0, "race.new", rig.race_args(&wrong), &seed),
        "pinMismatch"
    );
    // a listing bound to another key is not taken, and clears nothing it should not
    let fp = rig.host.public_bundle().bundle.fingerprint().unwrap();
    assert!(
        rig.advertise(&["10.0.0.5"], direct::listener_id(&HOST_ID, &wrong)),
        "clears the old listing"
    );
    let snap: Value =
        serde_json::from_slice(&call(rig.dir, "directory.snapshot", json!({}), &[])).unwrap();
    assert!(
        snap["hosts"][0].get("direct").is_none(),
        "a listing for another key is dropped"
    );
    // public addresses in a listing are filtered out, not dialled
    rig.advertise(
        &["8.8.8.8", "127.0.0.1", "10.0.0.5"],
        direct::listener_id(&HOST_ID, &fp),
    );
    rig.new_race();
    assert_eq!(rig.directs.len(), 1);
    let r = rig.start();
    assert_eq!(evs(&r, "directConnect")[0]["addr"], "10.0.0.5");
}

#[test]
fn without_a_listing_the_race_is_just_the_relay_and_close_ends_it() {
    let mut rig = Rig::new(&[]);
    rig.new_race();
    assert!(rig.directs.is_empty());
    let r = rig.start();
    let (mut host, _) = rig.relay_handshake(&r);
    let r = rig.relay_in(&host.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
    let r = recs(&call(rig.race, "race.close", rig.at(json!({})), &[]));
    assert_eq!(states(&r), ["closed:requested"]);
    assert!(
        evs(&r, "pathLost").is_empty(),
        "closing it yourself is not a lost path"
    );
}

#[test]
fn a_direct_tunnel_survives_the_loss_of_the_relay_link() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let _ = rig.relay_handshake(&r);
    let (mut dhost, _) = rig.direct_handshake(rig.directs[0]);
    rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &dhost.welcome(),
    );
    let r = recs(&call(rig.link, "link.onClose", rig.at(json!({})), &[]));
    assert!(
        states(&r).is_empty(),
        "the winner does not depend on the relay"
    );
}

#[test]
fn an_oversize_frame_from_the_host_closes_the_direct_tunnel() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let (mut host, _) = rig.relay_handshake(&r);
    rig.tun(rig.directs[0], "tunnel.directOpened", json!({}), &[]);
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &(70_000u32).to_be_bytes(),
    );
    assert_eq!(evs(&r, "pathFailed")[0]["reason"], "frame");
    let r = rig.relay_in(&host.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
}

#[test]
fn a_connect_that_never_finishes_times_out_without_a_visible_break() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let (mut host, _) = rig.relay_handshake(&r);
    rig.now = direct::CONNECT_MS;
    let r = rig.tick();
    assert_eq!(evs(&r, "pathFailed")[0]["reason"], "connectTimeout");
    assert!(states(&r).is_empty());
    let r = rig.relay_in(&host.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
}

#[test]
fn the_listing_and_the_remembered_path_survive_sealing() {
    let rig = Rig::new(&["192.168.1.2"]);
    call(
        rig.dir,
        "directory.rememberPath",
        json!({"hostId": uuid_text(&HOST_ID), "network": NET, "path": "direct"}),
        &[],
    );
    let key = [9u8; 32];
    let payload = [&1u32.to_be_bytes()[..], &key, &[3u8; 24]].concat();
    let blob = call(rig.dir, "directory.seal", json!({}), &payload);
    let keys = [&[1u8][..], &1u32.to_be_bytes(), &key, &blob].concat();
    let reopened = handle(&call(
        0,
        "directory.open",
        json!({"accountId": "acc", "deviceId": "dev", "minKeyId": 0}),
        &keys,
    ));
    let snap: Value =
        serde_json::from_slice(&call(reopened, "directory.snapshot", json!({}), &[])).unwrap();
    assert_eq!(
        snap["hosts"][0]["direct"],
        json!({"port": 4000, "addresses": ["192.168.1.2"]})
    );
    let v: Value = serde_json::from_slice(&call(
        reopened,
        "directory.pathMemory",
        json!({"hostId": uuid_text(&HOST_ID), "network": NET}),
        &[],
    ))
    .unwrap();
    assert_eq!(v["path"], "direct");
    bridge::free(reopened);
}

#[test]
fn a_direct_win_after_a_relay_win_puts_direct_back_in_the_memory() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    // one forged reset: the relay wins and is remembered
    rig.new_race();
    let r = rig.start();
    let (mut host, _) = rig.relay_handshake(&r);
    rig.tun(
        rig.directs[0],
        "tunnel.directClosed",
        json!({"reason": "socketClosed"}),
        &[],
    );
    rig.relay_in(&host.welcome());
    assert_eq!(rig.memory().as_deref(), Some("relay"));
    // the next race still dials direct at once, and a direct win restores it
    rig.now = 5_000;
    rig.new_race();
    let r = rig.start();
    assert_eq!(evs(&r, "directConnect").len(), 1);
    let (mut dhost, _) = rig.direct_handshake(rig.directs[0]);
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &dhost.welcome(),
    );
    assert_eq!(race_states(&r), ["won:direct"]);
    assert_eq!(rig.memory().as_deref(), Some("direct"));
}

#[test]
fn a_direct_members_stale_epoch_is_not_shown_before_there_is_a_winner() {
    let mut rig = Rig::new(&["192.168.1.2"]);
    rig.new_race();
    let r = rig.start();
    let (mut rhost, _) = rig.relay_handshake(&r);
    let (mut dhost, _) = rig.direct_handshake(rig.directs[0]);
    let stale = HostGreeting::StaleEpoch(lomi_remote_protocol::tunnel::StaleEpoch {
        auth_epoch: 9,
        host_access_epoch: 9,
        runtime_generation: 9,
    });
    let r = rig.tun(
        rig.directs[0],
        "tunnel.directData",
        json!({}),
        &dhost.greet(stale),
    );
    assert!(evs(&r, "staleEpoch").is_empty(), "{r:?}");
    assert_eq!(evs(&r, "pathFailed")[0]["reason"], "staleEpoch");
    let r = rig.relay_in(&rhost.welcome());
    assert_eq!(race_states(&r), ["won:relay"]);
}
