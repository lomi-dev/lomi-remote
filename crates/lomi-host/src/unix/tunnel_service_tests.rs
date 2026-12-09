//! The tunnel service against a real coordinator (store, terminal service, files, chat) and the
//! real device core. The test plays the uplink thread: it feeds the engine, applies what the
//! service workers pushed through the `Handle`, and relays bytes to the device core.
use super::*;
use lomi_host_http::uplink::tunnels::{DeviceEvent, Engine, Out, Policy, testing::Scripted};
use lomi_host_store::{HostStore, Limits, OperationBinding, PairState, ProjectRecord};
use lomi_remote_core::{
    bridge,
    frame::{Direction, Frame, MAX_FRAME_BYTES, decode_frame, encode_frame},
    tunnel::{hex, unhex},
};
use lomi_remote_crypto::{
    Identity, Role,
    pairing::{NONE, ViewerExchange},
};
use lomi_remote_protocol::{
    ipc::{ChatLevel, LocalAuthConfiguration, LocalAuthProvider, LocalFileAcknowledgement},
    rpc::{PaneState, TerminalLayout, TerminalPane, TerminalTab},
    terminal_wire::{self, TerminalClientMessage, TerminalHostMessage},
    tunnel::DirectoryMessage,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};

const VECTORS: &str = include_str!("../../../lomi-remote-core/test-vectors/relay-frames.json");
const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WALL0: u64 = 1_794_999_000_000;
const ACCOUNT: [u8; 16] = [0xa1; 16];
const HOST_ID: [u8; 16] = [0xb2; 16];
const WAIT: Duration = Duration::from_secs(120);
const PAIR_ID: [u8; 16] = [0x61; 16];
/// The partner device's id; its key is the fixture's `partner`.
const DEVICE_ID: [u8; 16] = [0xc4; 16];

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        #[cfg(target_os = "macos")]
        let temp_root = PathBuf::from("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let temp_root = std::env::temp_dir().canonicalize().unwrap();
        let path = temp_root.join(format!(
            "lomi-tunnel-svc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---- device side: the in-memory relay between the device core and the engine -----------------

#[derive(Debug, Clone)]
enum Rec {
    Send(Vec<u8>),
    Ev(Value),
    Msg(u32, Vec<u8>),
}
fn call(h: u32, op: &str, args: Value, payload: &[u8]) -> Vec<u8> {
    let out = bridge::call(h, op, &serde_json::to_vec(&args).unwrap(), payload);
    assert_eq!(out[0], 0, "{op}: {}", String::from_utf8_lossy(&out[1..]));
    out[1..].to_vec()
}
fn recs(mut b: &[u8]) -> Vec<Rec> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u32::from_be_bytes(b[1..5].try_into().unwrap()) as usize;
        let body = b[5..5 + n].to_vec();
        match b[0] {
            2 => out.push(Rec::Send(body)),
            4 => out.push(Rec::Ev(serde_json::from_slice(&body).unwrap())),
            5 => out.push(Rec::Msg(
                u32::from_be_bytes(body[4..8].try_into().unwrap()),
                body[8..].to_vec(),
            )),
            _ => {}
        }
        b = &b[5 + n..];
    }
    out
}
fn dashed(id: &[u8; 16]) -> String {
    let h = hex(id);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
fn vector(name: &str) -> Vec<u8> {
    let d: Value = serde_json::from_str(VECTORS).unwrap();
    let h = d["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()["hex"]
        .as_str()
        .unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// One device with its own tunnel and engine; engines share the coordinator.
struct Rig {
    link: u32,
    directory: u32,
    tunnel: u32,
    device: Identity,
    device_id: [u8; 16],
    /// The pair the relay attests for this device's circuits.
    pair: Option<[u8; 16]>,
    engine: Engine,
    log: Vec<Rec>,
    /// The stream whose credit the Host never sees again (0: none).
    stalled: Arc<std::sync::atomic::AtomicU32>,
}
impl Drop for Rig {
    fn drop(&mut self) {
        bridge::free(self.tunnel);
        bridge::free(self.directory);
        bridge::free(self.link);
    }
}
fn handle_of(b: &[u8]) -> u32 {
    serde_json::from_slice::<Value>(b).unwrap()["handle"]
        .as_u64()
        .unwrap() as u32
}
fn at(mut v: Value) -> Value {
    v["monoMs"] = json!(0);
    v["wallMs"] = json!(WALL0);
    v
}
impl Rig {
    fn new(fx: &Fx, device: Identity, device_id: [u8; 16]) -> Self {
        Self::build(fx, device, device_id, Some(PAIR_ID), None)
    }
    /// With a `Pairing`, it is the engine's policy (and gets the engine's inbox for its
    /// commands); without, every circuit is welcomed and the service's own checks decide.
    fn build(
        fx: &Fx,
        device: Identity,
        device_id: [u8; 16],
        pair: Option<[u8; 16]>,
        pairing: Option<&Pairing>,
    ) -> Self {
        let host = Identity::import_secret_seed_blob(
            &fx.host.export_secret_seed_blob().unwrap(),
            &fx.host.public_bundle(),
        )
        .unwrap();
        let link = handle_of(&call(
            0,
            "link.new",
            json!({"contractHash": HASH, "seed": 1, "silenceMs": 0}),
            &[],
        ));
        call(
            link,
            "link.start",
            at(json!({"token": "T".repeat(24), "expiresAt": WALL0 + 1_000_000})),
            &[],
        );
        call(link, "link.onOpen", at(json!({})), &[]);
        call(
            link,
            "link.onMessage",
            at(json!({})),
            &vector("ready-device"),
        );
        let inbox = Handle::new(|| {});
        let policy: Box<dyn Policy> = match pairing {
            Some(p) => {
                p.set_handle(inbox.clone());
                p.policy()
            }
            None => Box::new(Scripted::default()),
        };
        let stalled = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let engine = Engine::new(
            Config {
                identity: host,
                host_id: HOST_ID,
                contract_hash: unhex(HASH).unwrap(),
            },
            policy,
            service_for_test(
                Arc::downgrade(&fx.coordinator),
                inbox.clone(),
                stalled.clone(),
            ),
            inbox,
        )
        .unwrap();
        // The directory pins the Host's key on its first session (`tunnel.new` checks it).
        let directory = handle_of(&call(
            0,
            "directory.new",
            json!({"accountId": "acc", "deviceId": "dev"}),
            &[],
        ));
        let fingerprint = hex(&fx.host.public_bundle().bundle.fingerprint().unwrap());
        let session = json!({
            "account": {"id": "acc"}, "sessionExpiresAt": WALL0 + 1,
            "relay": {"token": "t", "expiresAt": WALL0 + 1},
            "pair": {"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "you": 2,
                "partner": {"slot": 1, "kind": "host", "name": "host", "lastSeenAt": null}},
            "hosts": [{"hostId": uuid::Uuid::from_bytes(HOST_ID).to_string(), "online": true,
                "accessEpoch": "1", "runtimeGeneration": "1", "workspaces": [],
                "hostFingerprint": fingerprint}],
            "device": {"state": "registered", "deviceId": "dev"},
        });
        // The device trusts the Host only through its pair (`tunnel.new` checks the pin).
        call(
            directory,
            "directory.trustPair",
            json!({"pairId": "5b0e6c1a-8f2d-4c3b-9a7e-1d2c3b4a5f60", "epoch": "1", "hostFingerprint": fingerprint}),
            &[],
        );
        call(
            directory,
            "directory.applySession",
            json!({}),
            session.to_string().as_bytes(),
        );
        let args = json!({
            "link": link,
            "directory": directory,
            "deviceBundle": serde_json::to_value(device.public_bundle()).unwrap(),
            "hostBundle": serde_json::to_value(fx.host.public_bundle()).unwrap(),
            "hostFingerprint": hex(&fx.host.public_bundle().bundle.fingerprint().unwrap()),
            "contractHash": HASH,
            "accountId": hex(&ACCOUNT),
            "hostId": hex(&HOST_ID),
            "hello": {
                "deviceName": "Phone", "deviceKind": "mobile", "authEpoch": 1,
                "hostAccessEpoch": 2, "runtimeGeneration": 3, "resume": [], "sendDirectory": true,
            },
        });
        let tunnel = handle_of(&call(
            0,
            "tunnel.new",
            args,
            &device.export_secret_seed_blob().unwrap(),
        ));
        Self {
            link,
            directory,
            tunnel,
            device,
            device_id,
            pair,
            engine,
            log: Vec::new(),
            stalled,
        }
    }

    fn to_device(&self, bytes: &[u8]) -> Vec<Rec> {
        recs(&call(self.link, "link.onMessage", at(json!({})), bytes))
    }
    fn deliver(&mut self, o: Out) -> Vec<Rec> {
        match o {
            Out::Data { circuit, bytes } => {
                self.to_device(&[&[DATA_BYTE][..], &circuit, &bytes].concat())
            }
            Out::Close { circuit } => {
                let mut data = serde_json::Map::new();
                data.insert("circuitId".into(), hex(&circuit).into());
                data.insert("reason".into(), "peer_closed".into());
                let frame = encode_frame(
                    &Frame::Event {
                        name: "circuit.closed".into(),
                        data,
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap();
                self.to_device(&frame)
            }
            Out::DirectData { .. } | Out::DirectClose { .. } => unreachable!("relay-only rig"),
        }
    }
    /// Runs both sides until neither has anything left to say right now.
    fn settle(&mut self, first: Vec<Rec>) {
        let mut work = VecDeque::from([first]);
        while let Some(batch) = work.pop_front() {
            for r in &batch {
                let Rec::Send(b) = r else { continue };
                if b[0] == DATA_BYTE {
                    let circuit: [u8; 16] = b[1..17].try_into().unwrap();
                    self.engine.on_data(&[&circuit[..], &b[17..]].concat(), 0);
                    continue;
                }
                let Frame::Call {
                    call_id,
                    name,
                    args,
                } = decode_frame(b, Direction::Client, MAX_FRAME_BYTES).unwrap()
                else {
                    panic!("unexpected frame");
                };
                assert_eq!(name, "circuit.open");
                let ev = json!({
                    "circuitId": args["circuitId"], "nonce": args["nonce"],
                    "device": {
                        "accountId": dashed(&ACCOUNT), "deviceId": dashed(&self.device_id),
                        "clientClass": "native",
                        "attestation": {
                            "fingerprint": hex(&self.device.public_bundle().bundle.fingerprint().unwrap()),
                            "authEpoch": "1", "expiresAt": now() + 3_600_000,
                            "pairId": self.pair.as_ref().map(dashed),
                        },
                    },
                });
                let Value::Object(ev) = ev else {
                    unreachable!()
                };
                self.engine.on_circuit_open(&ev, 0);
                let reply = encode_frame(
                    &Frame::ReplyOk {
                        call_id,
                        data: Default::default(),
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap();
                work.push_back(self.to_device(&reply));
            }
            self.log.extend(batch);
            self.engine.drain_commands();
            for o in self.engine.take_out() {
                let r = self.deliver(o);
                work.push_back(r);
            }
        }
    }
    fn op(&mut self, op: &str, args: Value, payload: &[u8]) -> Vec<Rec> {
        let r = recs(&call(self.tunnel, op, at(args), payload));
        let copy = r.clone();
        self.settle(r);
        copy
    }
    fn start(&mut self) {
        self.op("tunnel.start", json!({"random": hex(&[1; 32])}), &[]);
    }
    fn open(&mut self, kind: &str, params: Value) -> u32 {
        let r = self.op(
            "tunnel.openStream",
            json!({"kind": kind, "params": params}),
            &[],
        );
        self.events("streamStarted")
            .last()
            .and_then(|e| e["stream"].as_u64())
            .unwrap_or_else(|| panic!("no stream started: {r:?}")) as u32
    }
    fn send(&mut self, stream: u32, bytes: &[u8]) {
        self.op("tunnel.send", json!({"stream": stream}), bytes);
    }
    fn events(&self, ty: &str) -> Vec<Value> {
        self.log
            .iter()
            .filter_map(|r| match r {
                Rec::Ev(v) if v["type"] == ty => Some(v.clone()),
                _ => None,
            })
            .collect()
    }
    fn messages(&self, stream: u32) -> Vec<Vec<u8>> {
        self.log
            .iter()
            .filter_map(|r| match r {
                Rec::Msg(s, d) if *s == stream => Some(d.clone()),
                _ => None,
            })
            .collect()
    }
    /// JSON messages on `stream` whose `type` is `ty`.
    fn json_of(&self, stream: u32, ty: &str) -> Vec<Value> {
        self.messages(stream)
            .iter()
            .filter_map(|m| serde_json::from_slice::<Value>(m).ok())
            .filter(|v| v["type"] == ty)
            .collect()
    }
    /// Binary `terminal` messages from the Host on `stream`.
    fn host(&self, stream: u32) -> Vec<TerminalHostMessage> {
        self.messages(stream)
            .iter()
            .filter_map(|m| TerminalHostMessage::decode(m).ok())
            .collect()
    }
    fn client(&mut self, stream: u32, message: &TerminalClientMessage) {
        self.send(stream, &message.encode().unwrap());
    }
    /// Sends one client message and waits for its reply (replies come in request order).
    fn ask(&mut self, stream: u32, message: TerminalClientMessage) -> TerminalHostMessage {
        let replies = |r: &Rig| r.host(stream).into_iter().filter(is_reply).count();
        let before = replies(self);
        self.client(stream, &message);
        self.wait("a terminal reply", |r| replies(r) > before);
        self.host(stream)
            .into_iter()
            .filter(is_reply)
            .nth(before)
            .unwrap()
    }
    fn reset_code(&self, stream: u32) -> Option<u64> {
        self.events("streamReset")
            .iter()
            .find(|e| e["stream"].as_u64() == Some(stream as u64))
            .and_then(|e| e["code"].as_u64())
    }
    /// Plays the uplink until `done` holds.
    fn wait(&mut self, what: &str, done: impl Fn(&Rig) -> bool) {
        let start = Instant::now();
        while !done(self) {
            assert!(
                start.elapsed() < WAIT,
                "timed out waiting for {what}: {:#?}",
                self.log
                    .iter()
                    .map(|r| match r {
                        Rec::Msg(s, d) => format!("msg {s}: {}", String::from_utf8_lossy(d)),
                        Rec::Ev(v) => format!("ev {v}"),
                        Rec::Send(_) => String::new(),
                    })
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
            );
            self.settle(Vec::new());
            std::thread::sleep(Duration::from_millis(4));
        }
    }
    /// Sends one rpc envelope on `stream` and waits for the response with its request id.
    fn request(
        &mut self,
        stream: u32,
        id: &str,
        workspace: Option<&WorkspaceId>,
        call: Value,
    ) -> Value {
        let mut body = json!({"requestId": id, "timeoutMs": 100000, "call": call});
        if let Some(w) = workspace {
            body["workspaceId"] = json!(String::from(*w));
        }
        self.send(stream, body.to_string().as_bytes());
        let find = |rig: &Rig| -> Option<Value> {
            rig.messages(stream)
                .iter()
                .filter_map(|m| serde_json::from_slice::<Value>(m).ok())
                .find(|v| v["requestId"] == id)
        };
        self.wait(&format!("response {id}"), |r| find(r).is_some());
        find(self).unwrap()
    }
}
const DATA_BYTE: u8 = 0x10;

// ---- Host side fixture ----------------------------------------------------------------------

struct Fx {
    _dir: TestDirectory,
    coordinator: Arc<Coordinator>,
    host: Identity,
    /// The paired device; its access is the store's pair record (`set_access`).
    partner: Identity,
    a: ProjectRecord,
    b: ProjectRecord,
    terminal: Option<TerminalContext>,
    root: PathBuf,
}

fn now() -> u64 {
    now_ms()
}

fn seed_terminal(
    store: &mut HostStore,
    project: &ProjectRecord,
    service: &lomi_terminal::TerminalService,
) -> TerminalContext {
    let pane_id = PaneId::from_bytes([0x93; 16]).unwrap();
    let session_id = TerminalSessionId::from_bytes([0x91; 16]).unwrap();
    let session_epoch = SessionEpoch::from_bytes([0x92; 16]).unwrap();
    let operation_id = OperationId::from_bytes([0x94; 16]).unwrap();
    let mut next = project.state.clone();
    next.domain_revision = DecimalU64(next.domain_revision.0 + 1);
    let terminal = TerminalContext {
        workspace: next.context.clone(),
        pane_id,
        session_id,
        session_epoch,
        profile: TerminalProfile::ExperimentalRustGridV1,
    };
    next.tabs.0.push(TerminalTab {
        tab_id: TabId::from_bytes([0x95; 16]).unwrap(),
        name: "main".to_owned().try_into().unwrap(),
        layout: TerminalLayout::Pane {
            pane: TerminalPane {
                pane_id,
                session: Some(terminal.clone()),
                state: PaneState::Running,
            },
        },
    });
    let rights = StoredOperationRights::new(
        operation_id,
        ConsumerAuthorizationId::from_bytes([5; 16]).unwrap(),
        project.state.context.workspace_id,
        Method::TerminalCreate,
        CapabilitySet::try_from(vec![
            Capability::WorkspaceRead,
            Capability::TerminalObserve,
            Capability::TerminalManage,
        ])
        .unwrap(),
        false,
    )
    .unwrap();
    let call = RpcCall::TerminalCreate(TerminalCreateParams {
        mutation: MutationContext {
            operation_id,
            context: project.state.context.clone(),
            expected_revision: project.state.domain_revision,
        },
        tab_name: "main".to_owned().try_into().unwrap(),
        profile_id: "default".to_owned().try_into().unwrap(),
    });
    let binding = OperationBinding {
        rights,
        parameter_hash: lomi_host_store::parameter_hash(&call).unwrap(),
    };
    let (_, permit) = store
        .admit_start_external(&binding, project.state.domain_revision)
        .unwrap();
    let permit = permit.expect("new terminal effect has its permit");
    // Chat tests run tokio::process in this binary, which leaves a SIGCHLD
    // handler behind; the in-process PTY spawn requires the default action.
    lomi_platform::process::initialize_child_ownership().unwrap();
    service
        .spawn(
            session_id,
            session_epoch,
            &lomi_terminal::SpawnProfile {
                executable: PathBuf::from("/bin/sh"),
                args: vec!["-c".into(), "exec /bin/cat".into()],
                cwd: project.local_root.clone(),
                environment: Vec::new(),
                shell_integration: None,
                rows: 24,
                cols: 80,
                history: 0,
            },
        )
        .unwrap();
    store
        .complete_external(
            &permit,
            OperationState::Succeeded,
            Effect::Committed,
            Some(OperationResult::Terminal {
                domain_revision: next.domain_revision,
                pane_id,
                session_id,
                session_epoch,
            }),
            Some(next),
        )
        .unwrap();
    terminal
}

fn peer(slot: PairSlot, kind: PairMemberKind, name: &str) -> PairPeer {
    PairPeer {
        slot,
        kind,
        name: DeviceDisplayName::try_from(name.to_owned()).unwrap(),
        last_seen_at: None,
    }
}
fn access(preset: AccessPreset) -> PairAccess {
    PairAccess::preset(preset).unwrap()
}
/// The pair record of a verified pairing: this Host shares with `partner` at `preset`.
fn pair_state(partner: &Identity, preset: Option<AccessPreset>) -> PairState {
    PairState {
        pair_id: PairId::from_bytes(PAIR_ID).unwrap(),
        account_id: ACCOUNT,
        epoch: 1,
        created_at: now(),
        me: peer(PairSlot::SHARER, PairMemberKind::Desktop, "Mac"),
        partner: peer(PairSlot::VIEWER, PairMemberKind::Mobile, "Phone"),
        partner_device_id: Some(DeviceId::from_bytes(DEVICE_ID).unwrap()),
        partner_device_fingerprint: Some(partner.public_bundle().bundle.fingerprint().unwrap()),
        partner_host_fingerprint: None,
        own_device_fingerprint: None,
        expected_device_confirm: None,
        outgoing: preset.map(access),
        pending_access: None,
        incoming: None,
        version: 1,
        mirror_pending: false,
    }
}

impl Fx {
    /// `pty`: also run a terminal session (needs the native PTY, so Linux only).
    fn new(pty: bool) -> Self {
        Self::build(pty, false)
    }
    /// `embedded`: the Host runs inside the desktop (its `workspace.open` asks the app).
    fn build(pty: bool, embedded: bool) -> Self {
        let dir = TestDirectory::new();
        let mut store = HostStore::open(&dir.0.join("host.sqlite3"), Limits::default()).unwrap();
        store
            .configure_auth(&LocalAuthConfiguration {
                version: 1,
                origin: "https://identity.example".to_owned().try_into().unwrap(),
                remote_api_origin: Some("https://remote.example".to_owned().try_into().unwrap()),
                relay_endpoint: None,
                client_id: "host".to_owned().try_into().unwrap(),
                provider: LocalAuthProvider::ProtectedFile,
                keychain_path: None,
                protected_file_acknowledgement: Some(LocalFileAcknowledgement::OsPermissionsOnly),
            })
            .unwrap();
        store.enable_authorization(0).unwrap();
        let root = dir.0.join("app");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("hello.txt"), b"hello from the host").unwrap();
        let other_root = dir.0.join("secret");
        fs::create_dir(&other_root).unwrap();
        let service = lomi_terminal::TerminalService::new();
        let a = store
            .add_project(&root, "app".to_owned().try_into().unwrap())
            .unwrap();
        let terminal = pty.then(|| seed_terminal(&mut store, &a, &service));
        let a = store.workspace(a.state.context.workspace_id).unwrap();
        store.share(a.state.context.workspace_id, a.fence).unwrap();
        store
            .set_chat_level(a.state.context.workspace_id, ChatLevel::Edit)
            .unwrap();
        let b = store
            .add_project(&other_root, "secret".to_owned().try_into().unwrap())
            .unwrap();
        let partner = Identity::generate(ACCOUNT, DEVICE_ID, Role::Device, 1).unwrap();
        store
            .save_pair_state(&pair_state(&partner, Some(AccessPreset::Full)))
            .unwrap();
        let a = store.workspace(a.state.context.workspace_id).unwrap();
        // Sharing and the chat level moved the workspace epoch after the session was seeded; a
        // client's context must be the current one or the Host (rightly) calls it stale.
        let terminal = terminal.map(|mut t| {
            t.workspace = a.state.context.clone();
            t
        });

        let bin = dir.0.join("bin");
        fs::create_dir(&bin).unwrap();
        let claude = bin.join("claude");
        fs::write(
            &claude,
            "#!/bin/sh\nread -r init\nwhile read -r line; do case \"$line\" in *'\"type\":\"user\"'*) printf '%s\\n' '{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}}' '{\"type\":\"result\",\"result\":\"hello\"}' ;; esac; done\n",
        )
        .unwrap();
        fs::set_permissions(&claude, fs::Permissions::from_mode(0o755)).unwrap();
        let mut coordinator =
            Coordinator::with_terminals(store, Arc::new(AtomicBool::new(false)), Arc::new(service))
                .unwrap();
        coordinator.embedded = embedded;
        coordinator.chat = remote_chat::Chat::with_resolver(dir.0.join("chat"), move |cli| {
            (cli == "claude").then(|| claude.clone())
        });
        Self {
            _dir: dir,
            coordinator: Arc::new(coordinator),
            host: Identity::generate(ACCOUNT, HOST_ID, Role::Host, 1).unwrap(),
            partner,
            a,
            b,
            terminal,
            root,
        }
    }
    /// The pair's one access (all of the partner's tunnels follow it at once); `None`: off.
    fn set_access(&self, preset: Option<AccessPreset>) {
        self.set_pair_access(preset.map(access));
    }
    fn set_pair_access(&self, outgoing: Option<PairAccess>) {
        self.store(|s| {
            let mut pair = s.pair_state().unwrap().expect("the fixture is paired");
            pair.outgoing = outgoing;
            pair.version += 1;
            s.save_pair_state(&pair).unwrap();
        });
        pairing::REVISION.fetch_add(1, Ordering::AcqRel);
    }
    fn partner_identity(&self) -> Identity {
        Identity::import_secret_seed_blob(
            &self.partner.export_secret_seed_blob().unwrap(),
            &self.partner.public_bundle(),
        )
        .unwrap()
    }
    fn partner_rig(&self, preset: AccessPreset) -> Rig {
        self.set_access(Some(preset));
        let mut rig = Rig::new(self, self.partner_identity(), DEVICE_ID);
        rig.start();
        rig
    }
    /// The partner at `view`. The pair has one access, so a rig made later at another preset
    /// changes it for the rigs made before.
    fn observer(&mut self) -> Rig {
        self.partner_rig(AccessPreset::View)
    }
    /// The partner at `full`.
    fn controller(&mut self) -> Rig {
        self.partner_rig(AccessPreset::Full)
    }
    /// A `Pairing` on the coordinator whose server is the returned fake.
    fn install_pairing(&self) -> (Pairing, Arc<FakeApi>) {
        let api = Arc::new(FakeApi::default());
        let host_fp = self.host.public_bundle().bundle.fingerprint().unwrap();
        let pairing = Pairing::new(
            self.coordinator.owner.store_handle(),
            ACCOUNT,
            [0x44; 16],
            host_fp,
            api.clone(),
            Arc::new(now),
        );
        *self.coordinator.pairing.lock().unwrap() = Some(pairing.clone());
        (pairing, api)
    }
    fn ws(&self) -> WorkspaceId {
        self.a.state.context.workspace_id
    }
    fn terminal(&self) -> &TerminalContext {
        self.terminal.as_ref().expect("fixture without a terminal")
    }
    fn terminal_open(&self) -> Value {
        json!({
            "workspaceId": String::from(self.ws()),
            "paneId": String::from(self.terminal().pane_id),
            "sessionEpoch": String::from(self.terminal().session_epoch),
            "cols": 80, "rows": 24,
        })
    }
    fn store<R>(&self, f: impl FnOnce(&mut HostStore) -> R) -> R {
        self.coordinator.owner.with_store_for_test(f)
    }
}

fn is_reply(m: &TerminalHostMessage) -> bool {
    use TerminalHostMessage::*;
    matches!(
        m,
        Lease { .. } | Released | InputAck { .. } | ResizeAck { .. } | Error { .. }
    )
}
fn snapshots(rig: &Rig, stream: u32) -> Vec<terminal_wire::Snapshot> {
    rig.host(stream)
        .into_iter()
        .filter_map(|m| match m {
            TerminalHostMessage::Snapshot(s) => Some(s),
            _ => None,
        })
        .collect()
}
fn deltas(rig: &Rig, stream: u32) -> Vec<terminal_wire::Delta> {
    rig.host(stream)
        .into_iter()
        .filter_map(|m| match m {
            TerminalHostMessage::Delta(d) => Some(d),
            _ => None,
        })
        .collect()
}
fn error_name(m: &TerminalHostMessage) -> &str {
    match m {
        TerminalHostMessage::Error { code } => code,
        other => panic!("not an error: {other:?}"),
    }
}
fn error_code(v: &Value) -> String {
    assert_eq!(v["type"], "error", "{v}");
    v["error"]["code"].as_str().unwrap_or_default().to_owned()
}

// ---- tests ----------------------------------------------------------------------------------

#[test]
fn directory_is_the_first_message_lists_only_shared_workspaces_and_follows_changes() {
    let pty = cfg!(target_os = "linux");
    let mut fx = Fx::new(pty);
    let mut rig = fx.observer();
    // the Host-opened directory stream is stream 2 and its first message is the snapshot
    // built by the streams worker, not on the uplink thread, so it follows the welcome
    rig.wait("directory snapshot", |r| !r.messages(2).is_empty());
    let first = rig.messages(2).into_iter().next().expect("directory first");
    let DirectoryMessage::Snapshot(snapshot) = DirectoryMessage::decode(&first).unwrap() else {
        panic!("first directory message is not a snapshot");
    };
    assert_eq!(snapshot.seq, 0);
    assert_eq!(snapshot.host.platform.as_str(), std::env::consts::OS);
    assert_eq!(
        snapshot.workspaces.len(),
        1,
        "the unshared workspace is not listed"
    );
    let ws = &snapshot.workspaces[0];
    assert_eq!(ws.id, fx.ws());
    assert_eq!(ws.name.as_str(), "app");
    assert_eq!(
        ws.context.runtime_generation,
        fx.a.state.context.runtime_generation
    );
    assert_eq!(ws.context.grant_revision, fx.a.state.context.grant_revision);
    // a device at `view` does not get the control capabilities
    assert!(ws.capabilities.contains(Capability::TerminalObserve));
    assert!(!ws.capabilities.contains(Capability::TerminalControl));
    assert_eq!(ws.terminals.len(), usize::from(pty));
    assert_eq!(ws.tabs.len(), usize::from(pty));
    if pty {
        assert_eq!(ws.terminals[0].state, PaneState::Running);
        assert_eq!(
            ws.terminals[0].session_epoch,
            Some(fx.terminal().session_epoch)
        );
        // a live session carries its last activity (whole seconds, never 0)
        assert!(
            ws.terminals[0].last_activity_at > 0 && ws.terminals[0].last_activity_at % 1000 == 0
        );
    }

    // sharing the second workspace shows up as a change; unsharing the first removes it
    let b = fx.b.state.context.workspace_id;
    fx.store(|s| {
        let fence = s.workspace(b).unwrap().fence;
        s.share(b, fence).unwrap();
        s.unshare(fx.ws()).unwrap();
    });
    rig.wait("directory changes", |r| r.messages(2).len() >= 4);
    // snapshot, then the access, then the changes
    let changes: Vec<_> = rig
        .messages(2)
        .iter()
        .skip(2)
        .map(|m| match DirectoryMessage::decode(m).unwrap() {
            DirectoryMessage::Change(c) => c,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(changes.iter().map(|c| c.seq).collect::<Vec<_>>(), [2, 3]);
    assert!(
        changes
            .iter()
            .any(|c| matches!(&c.change, DirectoryChange::Workspace(w) if w.id == b))
    );
    assert!(
        changes
            .iter()
            .any(|c| c.change == DirectoryChange::Removed(fx.ws()))
    );
}

/// The directory announces the workspace logo (favicon, then the image the desktop picked) and
/// `workspace.logo` serves exactly the bytes whose hash it announced.
#[test]
fn workspace_logo_rpc_serves_the_bytes_the_directory_announced() {
    use lomi_remote_protocol::rpc::{LogoBase64, LogoMime};
    use lomi_remote_protocol::tunnel::DirectoryLogo;
    use sha2::{Digest, Sha256};
    const PNG: &[u8] = b"\x89PNG-favicon";
    let mut fx = Fx::new(false);
    fs::write(fx.root.join("favicon.png"), PNG).unwrap();
    let mut ctl = fx.controller();
    ctl.wait("directory snapshot", |r| !r.messages(2).is_empty());
    let announced = |ctl: &Rig| {
        let DirectoryMessage::Snapshot(s) = DirectoryMessage::decode(&ctl.messages(2)[0]).unwrap()
        else {
            panic!("first directory message is not a snapshot");
        };
        s.workspaces[0].logo.clone()
    };
    let fetch = |ctl: &mut Rig, id: &str| {
        ctl.request(
            0,
            id,
            None,
            json!({"method": "workspace.logo", "params": {"context": ctx_of(&fx)}}),
        )
    };
    let Some(DirectoryLogo::Image { sha256, mime, size }) = announced(&ctl) else {
        panic!("favicon is announced");
    };
    assert_eq!(mime, LogoMime::Png);
    assert_eq!(size.get(), PNG.len() as u64);
    let got = fetch(&mut ctl, "logo");
    let result = result_of(&got);
    assert_eq!(result["sha256"], json!(sha256.as_str()));
    assert_eq!(result["mime"], "image/png");
    let bytes = LogoBase64::try_from(result["data"].as_str().unwrap().to_owned())
        .unwrap()
        .decode();
    assert_eq!(bytes, PNG);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), sha256.as_str());

    // The picked image replaces it and the directory follows without a rebuild by hand.
    fx.coordinator
        .logos
        .set(
            fx.ws(),
            Some((LogoMime::Webp, b"RIFF\0\0\0\0WEBPx".to_vec())),
        )
        .unwrap();
    ctl.wait("logo change", |r| {
        r.messages(2).iter().skip(2).any(|m| {
            matches!(DirectoryMessage::decode(m), Ok(DirectoryMessage::Change(c))
                if matches!(&c.change, DirectoryChange::Workspace(w)
                    if matches!(&w.logo, Some(DirectoryLogo::Image { mime: LogoMime::Webp, .. }))))
        })
    });
    let got = fetch(&mut ctl, "logo2");
    assert_eq!(result_of(&got)["mime"], "image/webp");
}

#[test]
fn workspace_logo_rpc_without_an_image_is_not_found() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let got = ctl.request(
        0,
        "logo",
        None,
        json!({"method": "workspace.logo", "params": {"context": ctx_of(&fx)}}),
    );
    assert_eq!(error_code(&got), "RESOURCE_NOT_FOUND", "{got}");
}

/// The directory lists chat threads next to terminals for a device that only reads, follows
/// create, run state and delete, and never carries a prompt.
#[test]
fn directory_lists_chat_sessions_and_follows_their_state_without_content() {
    use lomi_remote_protocol::tunnel::{DirectoryChat, DirectoryChatState};
    let mut fx = Fx::new(false);
    // a slow CLI keeps the run "generating" long enough to see it
    fs::write(
        fx._dir.0.join("bin/claude"),
        "#!/bin/sh\nread -r init\nwhile read -r line; do case \"$line\" in *'\"type\":\"user\"'*) [ -f \"$(dirname \"$0\")/fail\" ] && exit 3; sleep 2; printf '%s\\n' '{\"type\":\"result\",\"result\":\"done\"}' ;; esac; done\n",
    )
    .unwrap();
    let mut obs = fx.controller();
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let chats =
        |rig: &Rig| -> Vec<DirectoryChat> {
            let last = rig.messages(2).iter().rev().find_map(|m| {
                match DirectoryMessage::decode(m).unwrap() {
                    DirectoryMessage::Snapshot(s) => s.workspaces.into_iter().find(|w| w.id == ws),
                    DirectoryMessage::Change(c) => match c.change {
                        DirectoryChange::Workspace(w) if w.id == ws => Some(w),
                        _ => None,
                    },
                    DirectoryMessage::AccessChanged(_) => None,
                }
            });
            last.map(|w| w.chats).unwrap_or_default()
        };
    obs.wait("directory snapshot", |r| !r.messages(2).is_empty());
    assert!(chats(&obs).is_empty());

    let created = ctl.request(
        0,
        "create",
        Some(&ws),
        json!({"method": "chat.thread.create", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "providerId": "claude", "model": "m",
            "effort": null, "permissions": "read-only", "workspaceMode": "project", "title": "plan"}}),
    );
    assert_eq!(created["type"], "result", "{created}");
    let thread = created["result"]["params"]["thread"].clone();
    // An idle thread in no tab is not an open session.
    std::thread::sleep(Duration::from_millis(200));
    ctl.settle(Vec::new());
    obs.settle(Vec::new());
    assert!(chats(&obs).is_empty());
    let tab = uuid::Uuid::new_v4().to_string();
    tab_call(
        &mut ctl,
        &ws,
        "chat.tab.open",
        json!({"tabId": tab, "threadId": thread["threadId"]}),
    );
    obs.wait("the new thread", |r| chats(r).len() == 1);
    let c = chats(&obs).remove(0);
    assert_eq!(c.title.as_str(), "plan");
    assert_eq!(c.provider.as_str(), "claude");
    assert_eq!(c.model.as_str(), "m");
    assert_eq!(c.mode, lomi_remote_protocol::ChatPermissions::ReadOnly);
    assert_eq!(c.state, DirectoryChatState::Idle);
    assert!(c.last_activity_at > 0);

    let prompt = "needle-prompt-4711";
    let sent = ctl.request(
        0,
        "send",
        Some(&ws),
        json!({"method": "chat.send", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "threadId": thread["threadId"],
            "expectedRevision": thread["revision"], "text": prompt, "attachments": []}}),
    );
    assert_eq!(sent["type"], "result", "{sent}");
    obs.wait("generating", |r| {
        chats(r)
            .first()
            .is_some_and(|c| c.state == DirectoryChatState::Generating)
    });
    obs.wait("idle again", |r| {
        chats(r)
            .first()
            .is_some_and(|c| c.state == DirectoryChatState::Idle)
    });
    // metadata only: neither the prompt nor the answer is in any directory message
    for m in obs.messages(2) {
        assert!(!String::from_utf8_lossy(&m).contains(prompt));
        assert!(!String::from_utf8_lossy(&m).contains("done"));
    }

    // a reply that fails shows as `Error` until the next one starts
    let list = |ctl: &mut Rig, id: &str| {
        ctl.request(
            0,
            id,
            Some(&ws),
            json!({"method": "chat.threads.list", "params": {"cursor": null, "limit": 50}}),
        )
    };
    // The warm CLI process fails its next turn.
    fs::write(fx._dir.0.join("bin/fail"), "").unwrap();
    let revision = list(&mut ctl, "list")["result"]["params"]["threads"][0]["revision"].clone();
    let sent = ctl.request(
        0,
        "send",
        Some(&ws),
        json!({"method": "chat.send", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "threadId": thread["threadId"],
            "expectedRevision": revision, "text": "again", "attachments": []}}),
    );
    assert_eq!(sent["type"], "result", "{sent}");
    obs.wait("error", |r| {
        chats(r)
            .first()
            .is_some_and(|c| c.state == DirectoryChatState::Error)
    });

    // Closing the tab drops the idle (failed) thread from the directory.
    tab_call(&mut ctl, &ws, "chat.tab.close", json!({"tabId": tab}));
    obs.wait("the closed tab's thread is gone", |r| chats(r).is_empty());
    let listed = list(&mut ctl, "list-2");
    let revision = listed["result"]["params"]["threads"][0]["revision"].clone();
    let deleted = ctl.request(
        0,
        "delete",
        Some(&ws),
        json!({"method": "chat.thread.delete", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "threadId": thread["threadId"],
            "expectedRevision": revision}}),
    );
    assert_eq!(deleted["type"], "result", "{deleted}");
    obs.wait("the thread is gone", |r| chats(r).is_empty());
}

/// Without `chat.read` in the access the directory lists no chat session.
#[test]
fn directory_lists_no_chats_without_the_chat_read_capability() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    tab_call(
        &mut ctl,
        &ws,
        "chat.tab.open",
        json!({"tabId": uuid::Uuid::new_v4().to_string(), "threadId": thread["threadId"]}),
    );
    let files_only =
        CapabilitySet::try_from(vec![Capability::WorkspaceRead, Capability::FilesRead]).unwrap();
    fx.set_pair_access(Some(PairAccess::custom(files_only).unwrap()));
    let mut obs = Rig::new(&fx, fx.partner_identity(), DEVICE_ID);
    obs.start();
    obs.wait("directory snapshot", |r| !r.messages(2).is_empty());
    let first = obs.messages(2).remove(0);
    let DirectoryMessage::Snapshot(snapshot) = DirectoryMessage::decode(&first).unwrap() else {
        panic!("not a snapshot");
    };
    assert_eq!(snapshot.workspaces.len(), 1);
    assert!(snapshot.workspaces.iter().all(|w| w.chats.is_empty()));
    // with `chat.read` (the view preset) the thread is listed
    fx.set_access(Some(AccessPreset::View));
    obs.wait("the thread", |r| {
        directory(r).iter().any(|m| match m {
            DirectoryMessage::Change(c) => matches!(&c.change,
                DirectoryChange::Workspace(w) if w.id == ws && w.chats.len() == 1),
            _ => false,
        })
    });
}

/// A viewer that only reads the metadata and closes the stream (the mobile app does) must not
/// take the tunnel down, whether it closes at once or after the whole snapshot, and also when the
/// snapshot is far larger than the stream window.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn closing_a_terminal_stream_early_keeps_the_tunnel() {
    let mut fx = Fx::new(true);
    let open = fx.terminal_open();
    let ws = fx.ws();
    // fill the scrollback so the snapshot is large
    let mut ctl = fx.controller();
    let s = ctl.open("terminal", open.clone());
    assert!(matches!(
        ctl.ask(s, TerminalClientMessage::Claim),
        TerminalHostMessage::Lease { .. }
    ));
    ctl.ask(
        s,
        TerminalClientMessage::Input {
            input_seq: 1,
            bytes: b"seq 1 30000\n".to_vec(),
        },
    );
    std::thread::sleep(Duration::from_secs(2));
    ctl.op("tunnel.closeStream", json!({"stream": s}), &[]);
    let mut observer = fx.controller();
    for (n, full) in [false, true].into_iter().enumerate() {
        let rig = if full { &mut ctl } else { &mut observer };
        let s = rig.open("terminal", open.clone());
        let _ = full;
        rig.wait("snapshot", |r| !snapshots(r, s).is_empty());
        rig.op("tunnel.closeStream", json!({"stream": s}), &[]);
        // the report saw the tunnel close within 2.2 s of the stream
        let start = Instant::now();
        rig.wait("quiet", |_| start.elapsed() > Duration::from_millis(2500));
        let closed = rig
            .events("tunnelState")
            .iter()
            .any(|e| e["state"] == "closed");
        assert!(
            !closed,
            "case {n}: the tunnel closed: {:?}",
            rig.events("tunnelState")
        );
        let reply = rig.request(
            0,
            "after-close",
            Some(&ws),
            json!({"method": "chat.providers", "params": {}}),
        );
        assert!(reply["requestId"] == "after-close", "case {n}: {reply}");
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn terminal_stream_snapshot_input_echo_resize_and_claim_levels() {
    let mut fx = Fx::new(true);
    let open = fx.terminal_open();
    let ws = fx.ws();

    // Read level: attach works, the claim is refused with SCOPE_DENIED
    let mut reader = fx.observer();
    let s = reader.open("terminal", open.clone());
    reader.wait("snapshot", |r| !snapshots(r, s).is_empty());
    let refused = reader.ask(s, TerminalClientMessage::Claim);
    assert_eq!(error_name(&refused), "SCOPE_DENIED", "{refused:?}");

    // Control level: OPEN and claim in one go (the claim does not wait for the snapshot)
    let mut ctl = fx.controller();
    let s = ctl.open("terminal", open);
    let granted = ctl.ask(s, TerminalClientMessage::Claim);
    let TerminalHostMessage::Lease {
        next_input_seq,
        next_resize_seq,
        ..
    } = granted
    else {
        panic!("{granted:?}")
    };
    assert!(
        matches!(ctl.host(s)[0], TerminalHostMessage::Snapshot(_)),
        "the snapshot comes first: {:?}",
        ctl.host(s)
    );

    // input is echoed by the PTY and arrives as a delta
    let before = deltas(&ctl, s).len();
    let receipt = ctl.ask(
        s,
        TerminalClientMessage::Input {
            input_seq: next_input_seq,
            bytes: vec![104, 105, 10],
        },
    );
    assert!(
        matches!(receipt, TerminalHostMessage::InputAck { accepted: 3, .. }),
        "{receipt:?}"
    );
    ctl.wait("echo delta", |r| deltas(r, s).len() > before);
    // sequence numbers are contiguous from the snapshot on (control changes take one too)
    let mut seq = None;
    for m in ctl.host(s) {
        let next = match m {
            TerminalHostMessage::Snapshot(x) => x.through_seq,
            TerminalHostMessage::Delta(d) => {
                assert_eq!(
                    Some(d.seq),
                    seq.map(|n| n + 1),
                    "delta follows its predecessor"
                );
                d.seq
            }
            TerminalHostMessage::Control { seq: n, .. }
            | TerminalHostMessage::Exit { seq: n, .. } => {
                assert_eq!(
                    Some(n),
                    seq.map(|n| n + 1),
                    "control follows its predecessor"
                );
                n
            }
            _ => continue,
        };
        seq = Some(next);
    }

    // resize
    let resized = ctl.ask(
        s,
        TerminalClientMessage::Resize {
            resize_seq: next_resize_seq,
            cols: 100,
            rows: 30,
        },
    );
    assert!(
        matches!(
            resized,
            TerminalHostMessage::ResizeAck {
                cols: 100,
                rows: 30,
                ..
            }
        ),
        "{resized:?}"
    );

    // a terminal stream for another workspace is refused
    let b = fx.b.state.context.workspace_id;
    let mut other = fx.terminal_open();
    other["workspaceId"] = json!(String::from(b));
    let refused = ctl.open("terminal", other);
    ctl.wait("reset", |r| r.reset_code(refused).is_some());
    assert_eq!(ctl.reset_code(refused), Some(u64::from(RESET_UNSHARED)));
    let _ = ws;
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn unsharing_a_workspace_resets_its_live_terminal_stream() {
    let mut fx = Fx::new(true);
    let mut ctl = fx.controller();
    let s = ctl.open("terminal", fx.terminal_open());
    ctl.wait("snapshot", |r| !snapshots(r, s).is_empty());
    assert_eq!(ctl.reset_code(s), None);
    fx.store(|st| st.unshare(fx.ws()).unwrap());
    ctl.wait("reset after unshare", |r| r.reset_code(s).is_some());
    assert_eq!(ctl.reset_code(s), Some(u64::from(RESET_UNSHARED)));
}

/// Audit A1: a request that fails validation is answered, not left to time out.
#[test]
fn rpc_request_failing_validation_gets_invalid_argument() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let context = serde_json::to_value(&fx.a.state.context).unwrap();
    let reply = ctl.request(
        0,
        "bad-shape",
        None,
        json!({"method": "files.stat", "params": {
            "context": context, "entryId": "", "fileRevision": null}}),
    );
    assert_eq!(reply["type"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], "INVALID_ARGUMENT", "{reply}");
}

/// Audit A3: `workspace.capabilities` reports what the device may do, not the owner's rights.
#[test]
fn workspace_capabilities_show_the_devices_own_rights() {
    let mut fx = Fx::new(false);
    let context = serde_json::to_value(&fx.a.state.context).unwrap();
    let call = json!({"method": "workspace.capabilities", "params": {"context": context}});
    let capabilities = |rig: &mut Rig, id: &str| -> Vec<String> {
        let reply = rig.request(0, id, None, call.clone());
        assert_eq!(reply["type"], "result", "{reply}");
        reply["result"]["params"]["capabilities"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"))
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect()
    };
    let mut observer = fx.observer();
    let seen = capabilities(&mut observer, "observer");
    assert!(seen.contains(&"files.read".to_owned()), "{seen:?}");
    for denied in [
        "files.write",
        "terminal.control",
        "terminal.manage",
        "git.write",
    ] {
        assert!(!seen.contains(&denied.to_owned()), "{denied} in {seen:?}");
    }
    let mut controller = fx.controller();
    let seen = capabilities(&mut controller, "controller");
    assert!(seen.contains(&"files.write".to_owned()), "{seen:?}");
}

#[test]
fn rpc_files_read_ok_and_unshared_workspace_refused() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let context = serde_json::to_value(&fx.a.state.context).unwrap();
    let root = String::from(EntryId::from_bytes(fx.ws().to_bytes()).unwrap());
    let list = ctl.request(
        0,
        "list",
        None,
        json!({"method": "files.list", "params": {
            "context": context, "parentEntryId": root, "cursor": null, "limit": 50}}),
    );
    assert_eq!(list["type"], "result", "{list}");
    let entry = list["result"]["params"]["entries"][0]["entryId"].clone();
    let read = ctl.request(
        0,
        "read",
        None,
        json!({"method": "files.read", "params": {
            "context": context, "entryId": entry, "fileRevision": null,
            "offset": "0", "maxBytes": 1024}}),
    );
    assert_eq!(read["type"], "transfer", "{read}");
    assert_eq!(read["transferBytes"], "19");
    assert!(read["result"]["params"].get("bytes").is_none());
    assert_eq!(ctl.payload(&read), b"hello from the host");

    // the other workspace is not shared
    let other = serde_json::to_value(&fx.b.state.context).unwrap();
    let refused = ctl.request(
        0,
        "unshared",
        None,
        json!({"method": "files.list", "params": {
            "context": other, "parentEntryId": root, "cursor": null, "limit": 50}}),
    );
    assert_eq!(error_code(&refused), "WORKSPACE_UNSHARED", "{refused}");
    // a call may not name a workspace other than its envelope's
    let mismatch = ctl.request(
        0,
        "mismatch",
        Some(&fx.ws()),
        json!({"method": "files.list", "params": {
            "context": other, "parentEntryId": root, "cursor": null, "limit": 50}}),
    );
    assert_eq!(error_code(&mismatch), "WORKSPACE_UNSHARED", "{mismatch}");
}

#[test]
fn files_watch_stream_reports_an_invalidation() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let root = String::from(EntryId::from_bytes(fx.ws().to_bytes()).unwrap());
    let s = ctl.open(
        "files.watch",
        json!({"workspaceId": String::from(fx.ws()), "path": root}),
    );
    // give the Host a moment to start the watch, then change the directory
    std::thread::sleep(Duration::from_millis(300));
    fs::write(fx.root.join("new.txt"), b"x").unwrap();
    ctl.wait("invalidation", |r| !r.json_of(s, "invalidated").is_empty());
    assert_eq!(ctl.reset_code(s), None);
    // the first message names the subscription
    let ack = ctl.json_of(s, "ack");
    assert_eq!(ack[0]["data"]["throughSeq"], "0", "{ack:?}");
    assert!(ack[0]["data"]["subscriptionId"].is_string(), "{ack:?}");

    // unsharing the workspace resets the live stream (same recheck as for terminals)
    fx.store(|st| st.unshare(fx.ws()).unwrap());
    ctl.wait("reset after unshare", |r| r.reset_code(s).is_some());
    assert_eq!(ctl.reset_code(s), Some(u64::from(RESET_UNSHARED)));
}

#[test]
fn files_watch_streams_are_limited_per_tunnel() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let root = String::from(EntryId::from_bytes(fx.ws().to_bytes()).unwrap());
    let params = json!({"workspaceId": String::from(fx.ws()), "path": root});
    let streams: Vec<u32> = (0..=MAX_WATCHES_PER_TUNNEL)
        .map(|_| ctl.open("files.watch", params.clone()))
        .collect();
    let last = streams[MAX_WATCHES_PER_TUNNEL];
    ctl.wait("refusal", |r| r.reset_code(last).is_some());
    assert_eq!(ctl.reset_code(last), Some(u64::from(RESET_BUSY)));
    assert!(
        streams[..MAX_WATCHES_PER_TUNNEL]
            .iter()
            .all(|s| ctl.reset_code(*s).is_none())
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn terminal_attachments_are_limited_per_connection() {
    let mut fx = Fx::new(true);
    let open = fx.terminal_open();
    let mut observer = fx.observer();
    let streams: Vec<u32> = (0..=lomi_terminal::MAX_ATTACHMENTS_PER_CONNECTION)
        .map(|_| observer.open("terminal", open.clone()))
        .collect();
    let last = *streams.last().unwrap();
    observer.wait("refusal", |r| r.reset_code(last).is_some());
    assert!(observer.reset_code(last).is_some());
    assert!(observer.reset_code(streams[0]).is_none());
}

#[test]
fn chat_stream_delivers_frames_for_a_thread() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let created = ctl.request(
        0,
        "create",
        Some(&ws),
        json!({"method": "chat.thread.create", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "providerId": "claude", "model": "m",
            "effort": null, "permissions": "read-only", "workspaceMode": "project", "title": null}}),
    );
    assert_eq!(created["type"], "result", "{created}");
    let thread = created["result"]["params"]["thread"].clone();
    let thread_id = thread["threadId"].clone();
    let s = ctl.open(
        "chat",
        json!({"workspaceId": String::from(ws), "threadId": thread_id, "after": null}),
    );
    std::thread::sleep(Duration::from_millis(200));
    let sent = ctl.request(
        0,
        "send",
        Some(&ws),
        json!({"method": "chat.send", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "threadId": thread_id,
            "expectedRevision": thread["revision"], "text": "hi", "attachments": []}}),
    );
    assert_eq!(sent["type"], "result", "{sent}");
    ctl.wait("chat frames", |r| !r.json_of(s, "message").is_empty());
    // the generation streamed its text before the final message
    assert!(!ctl.json_of(s, "delta").is_empty() || !ctl.json_of(s, "snapshot").is_empty());
    assert_eq!(ctl.reset_code(s), None);
}

// ---- chat attachments over a client-opened transfer stream ----------------------------------

fn png(len: usize) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend((0..len - 8).map(|i| i as u8));
    bytes
}
fn new_thread(rig: &mut Rig, ws: &WorkspaceId) -> Value {
    let created = rig.request(
        0,
        "create",
        Some(ws),
        json!({"method": "chat.thread.create", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "providerId": "claude", "model": "m",
            "effort": null, "permissions": "read-only", "workspaceMode": "project", "title": null}}),
    );
    assert_eq!(created["type"], "result", "{created}");
    created["result"]["params"]["thread"].clone()
}
fn tab_call(rig: &mut Rig, ws: &WorkspaceId, method: &str, mut params: Value) {
    params["operationId"] = json!(uuid::Uuid::new_v4().to_string());
    let r = rig.request(
        0,
        "tab",
        Some(ws),
        json!({"method": method, "params": params}),
    );
    assert_eq!(r["type"], "result", "{r}");
}
impl Rig {
    /// Announces an upload under request `id`.
    fn begin_upload(&mut self, ws: &WorkspaceId, id: &str, thread: &Value, size: u64) -> Value {
        self.request(
            0,
            id,
            Some(ws),
            json!({"method": "chat.attachment.begin", "params": {
                "threadId": thread["threadId"], "name": "pic.png", "size": size.to_string()}}),
        )
    }
    /// Opens the upload's stream and sends `bytes` in messages of at most `TRANSFER_CHUNK`.
    fn send_upload(&mut self, id: &str, bytes: &[u8]) -> u32 {
        let stream = self.open("transfer", json!({"requestId": id}));
        for chunk in bytes.chunks(TRANSFER_CHUNK) {
            self.send(stream, chunk);
        }
        stream
    }
}

#[test]
fn a_client_uploads_an_attachment_and_it_reaches_the_thread() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    // several chunks, so the Host reassembles across messages
    let bytes = png(3 * TRANSFER_CHUNK + 100);
    let begin = ctl.begin_upload(&ws, "up1", &thread, bytes.len() as u64);
    assert_eq!(begin["type"], "result", "{begin}");
    let stream = ctl.send_upload("up1", &bytes);
    ctl.wait("the upload answer", |r| {
        !r.json_of(stream, "done").is_empty()
    });
    let done = &ctl.json_of(stream, "done")[0]["attachment"];
    assert_eq!(done["kind"], "image");
    assert_eq!(done["mime"], "image/png");
    assert_eq!(done["size"], bytes.len().to_string());
    assert_eq!(ctl.reset_code(stream), None);
    let sent = ctl.request(
        0,
        "send",
        Some(&ws),
        json!({"method": "chat.send", "params": {
            "operationId": uuid::Uuid::new_v4().to_string(), "threadId": thread["threadId"],
            "expectedRevision": thread["revision"], "text": "look",
            "attachments": [done["attachmentId"]]}}),
    );
    let user = &result_of(&sent)["user"];
    assert_eq!(user["attachments"][0]["attachmentId"], done["attachmentId"]);
    // the stored file is the uploaded bytes, in the Host's own storage
    let id = done["attachmentId"].as_str().unwrap();
    let stored = fx._dir.0.join("chat/attachments").join(format!("{id}.png"));
    assert_eq!(fs::read(stored).unwrap(), bytes);
    // the announcement was single use
    let again = ctl.open("transfer", json!({"requestId": "up1"}));
    ctl.wait("reset of a reused announcement", |r| {
        r.reset_code(again).is_some()
    });
    assert_eq!(ctl.reset_code(again), Some(u64::from(RESET_GONE)));
}

#[test]
fn a_read_only_device_cannot_upload() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    let mut observer = fx.observer();
    let refused = observer.begin_upload(&ws, "up1", &thread, 100);
    assert_eq!(error_code(&refused), "SCOPE_DENIED", "{refused}");
    // nothing was announced, so a stream for that id finds nothing either
    let stream = observer.open("transfer", json!({"requestId": "up1"}));
    observer.wait("reset", |r| r.reset_code(stream).is_some());
    assert_eq!(observer.reset_code(stream), Some(u64::from(RESET_GONE)));
}

#[test]
fn an_upload_of_the_wrong_type_or_size_is_refused() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    // too large to announce, and nothing to announce
    let big = ctl.begin_upload(&ws, "big", &thread, TRANSFER_MAX as u64 + 1);
    assert_eq!(error_code(&big), "INVALID_ARGUMENT", "{big}");
    let empty = ctl.begin_upload(&ws, "empty", &thread, 0);
    assert_eq!(error_code(&empty), "INVALID_ARGUMENT", "{empty}");
    // bytes that are not an image, a PDF or text, whatever the name says
    assert_eq!(ctl.begin_upload(&ws, "bin", &thread, 16)["type"], "result");
    let stream = ctl.send_upload("bin", &[0u8; 16]);
    ctl.wait("a refusal", |r| !r.json_of(stream, "failed").is_empty());
    assert_eq!(ctl.json_of(stream, "failed")[0]["code"], "INVALID_ARGUMENT");
    // more bytes than announced end the stream
    assert_eq!(ctl.begin_upload(&ws, "more", &thread, 16)["type"], "result");
    let stream = ctl.send_upload("more", &png(17));
    ctl.wait("a reset", |r| r.reset_code(stream).is_some());
    assert_eq!(ctl.reset_code(stream), Some(u64::from(RESET_INVALID)));
    // an announcement for a thread of another workspace is not found
    let other = fx.b.state.context.workspace_id;
    let stranger = ctl.begin_upload(&other, "x", &thread, 10);
    assert_eq!(error_code(&stranger), "WORKSPACE_UNSHARED", "{stranger}");
}

#[test]
fn an_upload_that_stops_sending_is_reset_after_the_idle_deadline() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    assert_eq!(
        ctl.begin_upload(&ws, "up1", &thread, 1000)["type"],
        "result"
    );
    let stream = ctl.send_upload("up1", &png(500));
    assert_eq!(ctl.reset_code(stream), None);
    // nothing more comes: the stream goes, and its slot is free for another upload
    ctl.wait("the idle reset", |r| r.reset_code(stream).is_some());
    assert_eq!(ctl.reset_code(stream), Some(u64::from(RESET_TIMEOUT)));
    assert_eq!(ctl.begin_upload(&ws, "up2", &thread, 10)["type"], "result");
}

#[test]
fn an_upload_in_flight_is_reset_when_its_workspace_is_unshared() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let thread = new_thread(&mut ctl, &ws);
    assert_eq!(
        ctl.begin_upload(&ws, "up1", &thread, 1000)["type"],
        "result"
    );
    let stream = ctl.send_upload("up1", &png(500));
    assert_eq!(ctl.reset_code(stream), None);
    fx.store(|st| st.unshare(fx.ws()).unwrap());
    ctl.wait("reset after unshare", |r| r.reset_code(stream).is_some());
    assert_eq!(ctl.reset_code(stream), Some(u64::from(RESET_UNSHARED)));
}

#[test]
fn a_stream_for_an_unshared_workspace_is_refused_for_every_kind() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let b = String::from(fx.b.state.context.workspace_id);
    let id = String::from(EntryId::from_bytes(fx.b.state.context.workspace_id.to_bytes()).unwrap());
    let watch = ctl.open("files.watch", json!({"workspaceId": b, "path": id}));
    let chat = ctl.open(
        "chat",
        json!({"workspaceId": b, "threadId": "0".repeat(32), "after": null}),
    );
    ctl.wait("resets", |r| {
        r.reset_code(watch).is_some() && r.reset_code(chat).is_some()
    });
    assert_eq!(ctl.reset_code(watch), Some(u64::from(RESET_UNSHARED)));
    assert_eq!(ctl.reset_code(chat), Some(u64::from(RESET_UNSHARED)));
}

// ---- device pairing: access, admission, `workspace.recent/open`, the pairing flow -------------

use lomi_remote_protocol::{
    DecimalU64, LocalHostEvent, LocalPairAccessSet, LocalPairRedeem, PairAccessPutParams,
    PairAccessPutResult, PairCode, PairCodeOpenResult, PairDeleteResult, PairGetResult,
    PairRedeemParams, PairRedeemResult,
    ipc::{LocalCall, LocalError, LocalResult},
};

/// The pairing server: records the calls the Host makes and answers them.
#[derive(Default)]
struct FakeApi {
    calls: Mutex<Vec<&'static str>>,
    redeemed: Mutex<Option<PairRedeemParams>>,
    /// The answer of `open`.
    open_result: Mutex<Option<PairCodeOpenResult>>,
    /// The answer of `redeem`.
    redeem_result: Mutex<Option<PairRedeemResult>>,
    puts: Mutex<Vec<PairAccessPutParams>>,
}
impl FakeApi {
    fn note(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
    fn count(&self, call: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| **c == call)
            .count()
    }
}
impl pairing::PairApi for FakeApi {
    fn open(&self) -> Result<PairCodeOpenResult, pairing::ApiError> {
        self.note("open");
        Ok(self.open_result.lock().unwrap().clone().unwrap())
    }
    fn redeem(&self, p: &PairRedeemParams) -> Result<PairRedeemResult, pairing::ApiError> {
        self.note("redeem");
        *self.redeemed.lock().unwrap() = Some(p.clone());
        Ok(self.redeem_result.lock().unwrap().clone().unwrap())
    }
    fn get(&self) -> Result<PairGetResult, pairing::ApiError> {
        self.note("get");
        Err(pairing::ApiError::Unavailable)
    }
    fn access_put(
        &self,
        p: &PairAccessPutParams,
    ) -> Result<PairAccessPutResult, pairing::ApiError> {
        self.note("access_put");
        self.puts.lock().unwrap().push(p.clone());
        Ok(PairAccessPutResult {
            epoch: DecimalU64(2),
            access: None,
        })
    }
    fn delete(&self) -> Result<PairDeleteResult, pairing::ApiError> {
        self.note("delete");
        Ok(PairDeleteResult { revoked: true })
    }
}

/// The server's answers for the phone `device_fp` that shows `code` (`viewer`'s exchange).
fn phone_exchange(
    api: &FakeApi,
    viewer: &ViewerExchange,
    host_fp: &[u8; 32],
    device_fp: &[u8; 32],
) {
    let viewer_json = json!({"kind": "mobile", "name": "Phone",
        "deviceId": dashed(&DEVICE_ID), "hostId": null,
        "deviceFingerprint": hex(device_fp), "hostFingerprint": null});
    let open = json!({"sid": hex(viewer.sid()), "ya": hex(viewer.ya()),
        "pairId": dashed(&PAIR_ID), "exchange": 1, "viewer": viewer_json});
    let result = json!({"pair": {
        "pairId": dashed(&PAIR_ID), "epoch": "1", "createdAt": "1", "you": 1,
        "members": [
            {"slot": 1, "kind": "host", "name": "Host", "deviceId": null,
             "hostId": dashed(&HOST_ID), "deviceFingerprint": null,
             "hostFingerprint": hex(host_fp), "lastSeenAt": null},
            {"slot": 2, "kind": "mobile", "name": "Phone",
             "deviceId": dashed(&DEVICE_ID), "hostId": null,
             "deviceFingerprint": hex(device_fp), "hostFingerprint": null,
             "lastSeenAt": null}],
        "access": []}});
    *api.open_result.lock().unwrap() = Some(serde_json::from_value(open).unwrap());
    *api.redeem_result.lock().unwrap() = Some(serde_json::from_value(result).unwrap());
}
/// The `pair.confirmed` feed event the phone sends once it verified the Host's `hostConfirm`;
/// `tamper` sends a wrong `deviceConfirm`.
fn phone_confirmed(
    api: &FakeApi,
    viewer: ViewerExchange,
    host_fp: &[u8; 32],
    device_fp: &[u8; 32],
    tamper: bool,
) -> DeviceEvent {
    let params = api.redeemed.lock().unwrap().clone().unwrap();
    let confirm = if tamper {
        [0xab; 32]
    } else {
        viewer
            .finish(
                &unhex::<32>(params.yb.expose_wire()).unwrap(),
                &unhex::<32>(params.host_confirm.expose_wire()).unwrap(),
                host_fp,
                &NONE,
                device_fp,
                &NONE,
                &PAIR_ID,
            )
            .expect("the Host's confirmation verifies")
    };
    feed(
        "pair.confirmed",
        json!({"seq": "3", "pairId": dashed(&PAIR_ID), "deviceConfirm": hex(&confirm)}),
    )
}

/// Polls `done` for up to 10 seconds.
fn eventually(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
/// A relay feed event, decoded as the uplink does.
fn feed(name: &str, data: Value) -> DeviceEvent {
    let Value::Object(data) = data else {
        panic!("event data")
    };
    DeviceEvent::from_event(name, &data).unwrap_or_else(|| panic!("{name} does not decode"))
}
/// READY of the relay link the rig's tunnels are bound to (`hostAccessEpoch` 2, generation 3).
fn ready() -> DeviceEvent {
    DeviceEvent::Ready {
        host_access_epoch: 2,
        runtime_generation: 3,
        devices: None,
    }
}
fn outcome(answer: &Value) -> String {
    match answer["type"].as_str() {
        Some("error") => error_code(answer),
        _ => "OK".to_owned(),
    }
}
fn directory(rig: &Rig) -> Vec<DirectoryMessage> {
    rig.messages(2)
        .iter()
        .map(|m| DirectoryMessage::decode(m).unwrap())
        .collect()
}

#[test]
fn only_the_partner_attested_for_the_pair_is_admitted_and_access_off_closes_it() {
    let fx = Fx::new(false);
    let (pairing, api) = fx.install_pairing();
    pairing.roster().apply(&ready());
    let stranger = Identity::generate(ACCOUNT, [0xd5; 16], Role::Device, 1).unwrap();
    let cases = [
        (
            "a device that is not the partner",
            Some(stranger),
            Some(PAIR_ID),
        ),
        ("a circuit attested for no pair", None, None),
        (
            "a circuit attested for another pair",
            None,
            Some([0x62; 16]),
        ),
    ];
    for (what, device, pair) in cases {
        let id = if device.is_some() {
            [0xd5; 16]
        } else {
            DEVICE_ID
        };
        let device = device.unwrap_or_else(|| fx.partner_identity());
        let mut rig = Rig::build(&fx, device, id, pair, Some(&pairing));
        rig.start();
        assert_eq!(rig.engine.len(), 0, "{what} is refused");
    }
    let mut rig = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    rig.start();
    assert_eq!(rig.engine.len(), 1, "the partner is admitted");

    // access off: the Host closes the partner's tunnel at once (`Command::CloseDevice`), keeps
    // the pair, and mirrors the change to the server
    pairing
        .access_set(LocalPairAccessSet {
            access: None,
            operator_intent: Confirmed::Confirmed,
        })
        .unwrap();
    rig.settle(Vec::new());
    assert_eq!(rig.engine.len(), 0, "access off closes the tunnel");
    let pair = fx
        .store(|s| s.pair_state().unwrap())
        .expect("the pair stays");
    assert!(pair.outgoing.is_none());
    eventually("the mirror", || api.count("access_put") == 1);
    assert!(api.puts.lock().unwrap()[0].access.is_none());
    let mut again = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    again.start();
    assert_eq!(again.engine.len(), 0, "no access, no admission");

    // access back on: admitted again
    pairing
        .access_set(LocalPairAccessSet {
            access: Some(access(AccessPreset::View)),
            operator_intent: Confirmed::Confirmed,
        })
        .unwrap();
    let mut back = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    back.start();
    assert_eq!(back.engine.len(), 1);
}

#[test]
fn the_service_refuses_a_device_the_pair_does_not_name() {
    let fx = Fx::new(false);
    let stranger = Identity::generate(ACCOUNT, [0xd5; 16], Role::Device, 1).unwrap();
    let cases = [
        ("not the partner", Some(stranger), Some(PAIR_ID)),
        ("no pair attested", None, None),
        ("another pair attested", None, Some([0x62; 16])),
    ];
    for (what, device, pair) in cases {
        let id = if device.is_some() {
            [0xd5; 16]
        } else {
            DEVICE_ID
        };
        let device = device.unwrap_or_else(|| fx.partner_identity());
        let mut rig = Rig::build(&fx, device, id, pair, None);
        rig.start();
        let reply = rig.request(
            0,
            "providers",
            Some(&fx.ws()),
            json!({"method": "chat.providers", "params": {}}),
        );
        assert_eq!(error_code(&reply), "AUTH_REQUIRED", "{what}: {reply}");
    }
    // access off and the pair gone are refused the same way
    let mut rig = Rig::new(&fx, fx.partner_identity(), DEVICE_ID);
    rig.start();
    let providers = json!({"method": "chat.providers", "params": {}});
    assert_eq!(
        rig.request(0, "on", Some(&fx.ws()), providers.clone())["type"],
        "result"
    );
    fx.set_access(None);
    let off = rig.request(0, "off", Some(&fx.ws()), providers.clone());
    assert_eq!(error_code(&off), "AUTH_REQUIRED", "{off}");
    fx.set_access(Some(AccessPreset::Work));
    assert_eq!(
        rig.request(0, "on-again", Some(&fx.ws()), providers.clone())["type"],
        "result"
    );
    fx.store(|s| s.clear_pair_state().unwrap());
    pairing::REVISION.fetch_add(1, Ordering::AcqRel);
    let gone = rig.request(0, "gone", Some(&fx.ws()), providers);
    assert_eq!(error_code(&gone), "AUTH_REQUIRED", "{gone}");
}

#[test]
fn an_open_stream_is_reset_when_the_access_goes_off() {
    let mut fx = Fx::new(false);
    let mut rig = fx.controller();
    let root = String::from(EntryId::from_bytes(fx.ws().to_bytes()).unwrap());
    let s = rig.open(
        "files.watch",
        json!({"workspaceId": String::from(fx.ws()), "path": root}),
    );
    rig.wait("the watch", |r| !r.json_of(s, "ack").is_empty());
    fx.set_access(None);
    rig.wait("reset", |r| r.reset_code(s).is_some());
    assert_eq!(rig.reset_code(s), Some(u64::from(RESET_REVOKED)));
}

#[test]
fn the_view_preset_reads_work_writes_and_full_reaches_the_network() {
    let mut fx = Fx::new(false);
    git_fixture(&fx);
    let (ws, ctx) = (fx.ws(), ctx_of(&fx));
    let mut rig = fx.controller();
    // what the calls below need, read at the full preset
    let thread = new_thread(&mut rig, &ws);
    let repos = rig.request(
        0,
        "repos",
        None,
        json!({"method": "git.repositories", "params": {"context": ctx}}),
    );
    let repo = result_of(&repos)["repositories"][0]["repositoryId"].clone();
    let status = rig.request(
        0,
        "status",
        None,
        json!({"method": "git.status", "params": {
            "context": ctx, "repositoryId": repo, "stateToken": null, "cursor": null, "limit": 50}}),
    );
    let state = result_of(&status).clone();
    let stat = rig.request(
        0,
        "stat",
        None,
        json!({"method": "files.stat", "params": {
            "context": ctx, "entryId": root_id(&fx), "fileRevision": null}}),
    );
    let revision = result_of(&stat)["fileRevision"].clone();
    let domain = fx.a.state.domain_revision.0.to_string();
    let mutation = || json!({"operationId": op_id(), "context": ctx});
    let write = |what: &str| -> Value {
        match what {
            "files.create" => json!({"method": what, "params": {
                "mutation": mutation(), "parentEntryId": root_id(&fx),
                "parentRevision": revision, "name": "made.txt", "destination": "absent"}}),
            "git.commit" => json!({"method": what, "params": {
                "mutation": mutation(), "repositoryId": repo,
                "expected": {"head": state["head"], "index": state["index"]}, "message": "msg"}}),
            "chat.send" => json!({"method": what, "params": {
                "operationId": op_id(), "threadId": thread["threadId"],
                "expectedRevision": thread["revision"], "text": "hi", "attachments": []}}),
            "terminal.create" => json!({"method": what, "params": {
                "mutation": {"operationId": op_id(), "context": ctx, "expectedRevision": domain},
                "tabName": "second", "profileId": "default"}}),
            "git.push" | "git.fetch" => json!({"method": what, "params": {
                "mutation": mutation(), "repositoryId": repo, "remoteId": "origin",
                "refId": "main", "expectedRefs": state["stateToken"]}}),
            other => panic!("{other}"),
        }
    };
    let ask =
        |rig: &mut Rig, what: &str| outcome(&rig.request(0, &op_id(), Some(&ws), write(what)));
    let writes = [
        "files.create",
        "git.commit",
        "chat.send",
        "terminal.create",
        "git.push",
        "git.fetch",
    ];

    // view: reads work, every write is SCOPE_DENIED
    fx.set_access(Some(AccessPreset::View));
    entry_named(&mut rig, &fx, "hello.txt");
    for what in writes {
        assert_eq!(ask(&mut rig, what), "SCOPE_DENIED", "{what} at view");
    }
    assert!(!fx.root.join("made.txt").exists());

    // work: local writes pass, the network does not
    fx.set_access(Some(AccessPreset::Work));
    assert_eq!(ask(&mut rig, "files.create"), "OK");
    assert!(fx.root.join("made.txt").exists());
    assert_eq!(ask(&mut rig, "chat.send"), "OK");
    let committed = ask(&mut rig, "git.commit");
    assert!(
        !["SCOPE_DENIED", "INVALID_ARGUMENT"].contains(&committed.as_str()),
        "git.commit at work: {committed}"
    );
    for what in ["git.push", "git.fetch"] {
        assert_eq!(ask(&mut rig, what), "SCOPE_DENIED", "{what} at work");
    }

    // full: push and fetch reach the repository code (which has no remote to talk to)
    fx.set_access(Some(AccessPreset::Full));
    for what in ["git.push", "git.fetch"] {
        let got = ask(&mut rig, what);
        assert!(
            !["SCOPE_DENIED", "INVALID_ARGUMENT"].contains(&got.as_str()),
            "{what} at full: {got}"
        );
    }
}

#[test]
fn the_directory_sends_the_access_after_the_snapshot_and_follows_its_changes() {
    let mut fx = Fx::new(false);
    let mut rig = fx.observer();
    rig.wait("snapshot and access", |r| r.messages(2).len() >= 2);
    let first = directory(&rig);
    assert!(
        matches!(first[0], DirectoryMessage::Snapshot(_)),
        "{first:?}"
    );
    let DirectoryMessage::AccessChanged(view) = &first[1] else {
        panic!("access.changed follows the snapshot: {first:?}")
    };
    assert_eq!((view.seq, &view.access), (1, &access(AccessPreset::View)));

    // the access changes in the store: a new access.changed, then the workspace with the
    // capabilities it now has
    fx.set_access(Some(AccessPreset::Work));
    let index_of =
        |rig: &Rig, f: &dyn Fn(&DirectoryMessage) -> bool| directory(rig).iter().position(f);
    let is_work = |m: &DirectoryMessage| matches!(m, DirectoryMessage::AccessChanged(a) if a.access == access(AccessPreset::Work));
    let writable = |m: &DirectoryMessage| {
        matches!(m, DirectoryMessage::Change(c) if matches!(&c.change,
            DirectoryChange::Workspace(w) if w.id == fx.ws()
                && w.capabilities.contains(Capability::FilesWrite)))
    };
    rig.wait("the work access and workspace", |r| {
        index_of(r, &is_work).is_some() && index_of(r, &writable).is_some()
    });
    assert!(
        index_of(&rig, &is_work) < index_of(&rig, &writable),
        "the access comes first"
    );
    // the same access is not sent twice
    let count = |rig: &Rig| directory(rig).iter().filter(|m| is_work(m)).count();
    assert_eq!(count(&rig), 1);
    let seqs: Vec<u64> = directory(&rig)
        .iter()
        .map(|m| match m {
            DirectoryMessage::Snapshot(s) => s.seq,
            DirectoryMessage::Change(c) => c.seq,
            DirectoryMessage::AccessChanged(a) => a.seq,
        })
        .collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");
}

fn recent_ids(fx: &Fx) -> Vec<(String, [u8; 16])> {
    fx.store(|s| s.list_recent().unwrap())
        .into_iter()
        .map(|e| (e.name, e.recent_id))
        .collect()
}
fn recent_id(fx: &Fx, name: &str) -> String {
    let (_, id) = recent_ids(fx)
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no recent {name}"));
    dashed(&id)
}
fn recent_open(rig: &mut Rig, id: &str, recent_id: &str) -> Value {
    rig.request(
        0,
        id,
        None,
        json!({"method": "workspace.open", "params": {"recentId": recent_id}}),
    )
}
fn new_folder(fx: &Fx, name: &str) -> PathBuf {
    let path = fx._dir.0.join(name);
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn workspace_recent_and_open_need_the_open_capability() {
    let mut fx = Fx::new(false);
    fx.install_pairing();
    fx.coordinator.record_recent(&fx.root, "app");
    let mut rig = fx.observer();
    let list = rig.request(
        0,
        "recent",
        None,
        json!({"method": "workspace.recent", "params": {}}),
    );
    assert_eq!(error_code(&list), "SCOPE_DENIED", "{list}");
    let id = recent_id(&fx, "app");
    assert_eq!(
        error_code(&recent_open(&mut rig, "open", &id)),
        "SCOPE_DENIED"
    );
    fx.set_access(Some(AccessPreset::Work));
    let list = rig.request(
        0,
        "recent-2",
        None,
        json!({"method": "workspace.recent", "params": {}}),
    );
    assert_eq!(list["type"], "result", "{list}");
}

#[test]
fn workspace_recent_lists_names_without_paths_and_open_validates_its_input() {
    let mut fx = Fx::new(false);
    fx.install_pairing();
    let fresh = new_folder(&fx, "fresh");
    fx.coordinator.record_recent(&fx.root, "app");
    fx.coordinator.record_recent(&fresh, "fresh");
    let mut rig = fx.controller();
    let list = rig.request(
        0,
        "recent",
        None,
        json!({"method": "workspace.recent", "params": {}}),
    );
    let entries = result_of(&list)["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 2, "{list}");
    let named = |name: &str| entries.iter().find(|e| e["name"] == name).unwrap().clone();
    assert_eq!(
        named("app")["workspaceId"],
        json!(String::from(fx.ws())),
        "open"
    );
    assert!(named("fresh")["workspaceId"].is_null(), "not open");
    assert!(named("app")["lastOpenedAt"].is_string());
    let text = list.to_string();
    assert!(
        !text.contains(fx._dir.0.to_str().unwrap()),
        "no path: {text}"
    );
    assert!(
        !text.contains("rootPath") && !text.contains("root_path"),
        "{text}"
    );

    let unknown = recent_open(&mut rig, "unknown", &uuid::Uuid::new_v4().to_string());
    assert_eq!(error_code(&unknown), "RESOURCE_NOT_FOUND", "{unknown}");
    // Host-level calls carry no workspace in the envelope
    let id = recent_id(&fx, "fresh");
    let with_workspace = rig.request(
        0,
        "named",
        Some(&fx.ws()),
        json!({"method": "workspace.open", "params": {"recentId": id}}),
    );
    assert_eq!(
        error_code(&with_workspace),
        "INVALID_ARGUMENT",
        "{with_workspace}"
    );
    let listed_with = rig.request(
        0,
        "named-list",
        Some(&fx.ws()),
        json!({"method": "workspace.recent", "params": {}}),
    );
    assert_eq!(
        error_code(&listed_with),
        "INVALID_ARGUMENT",
        "{listed_with}"
    );
    assert!(
        fx.store(|s| s.list_projects().unwrap())
            .iter()
            .all(|p| p.local_root != fresh),
        "a refused open adds nothing"
    );
}

#[test]
fn a_cli_host_opens_a_recent_folder_by_adding_and_sharing_it() {
    let mut fx = Fx::new(false);
    fx.install_pairing();
    let fresh = new_folder(&fx, "fresh");
    fx.coordinator.record_recent(&fx.root, "app");
    fx.coordinator.record_recent(&fresh, "fresh");
    let mut rig = fx.controller();

    let id = recent_id(&fx, "fresh");
    let opened = recent_open(&mut rig, "open", &id);
    assert_eq!(opened["type"], "result", "{opened}");
    assert_eq!(result_of(&opened)["recentId"], json!(id));
    let workspace = result_of(&opened)["workspaceId"]
        .as_str()
        .expect("an id")
        .to_owned();
    let project = fx
        .store(|s| s.list_projects().unwrap())
        .into_iter()
        .find(|p| p.local_root == fresh)
        .expect("the folder was added");
    assert!(project.consent, "and shared");
    assert_eq!(String::from(project.state.context.workspace_id), workspace);

    // opening it again, and a folder that is open already, answer with the same ids
    let again = recent_open(&mut rig, "again", &id);
    assert_eq!(
        result_of(&again)["workspaceId"],
        json!(workspace),
        "{again}"
    );
    let app = recent_open(&mut rig, "app", &recent_id(&fx, "app"));
    assert_eq!(
        result_of(&app)["workspaceId"],
        json!(String::from(fx.ws())),
        "{app}"
    );
    assert_eq!(
        fx.store(|s| s.list_projects().unwrap())
            .iter()
            .filter(|p| p.local_root == fresh)
            .count(),
        1
    );
    // the directory shows it to the partner
    rig.wait("the new workspace in the directory", |r| {
        directory(r).iter().any(|m| match m {
            DirectoryMessage::Change(c) => {
                matches!(&c.change, DirectoryChange::Workspace(w) if String::from(w.id) == workspace)
            }
            _ => false,
        })
    });
}

#[test]
fn a_recent_folder_that_is_gone_is_not_found_and_dropped() {
    let mut fx = Fx::new(false);
    fx.install_pairing();
    let gone = new_folder(&fx, "gone");
    fx.coordinator.record_recent(&gone, "gone");
    let id = recent_id(&fx, "gone");
    fs::remove_dir(&gone).unwrap();
    let mut rig = fx.controller();
    let answer = recent_open(&mut rig, "open", &id);
    assert_eq!(error_code(&answer), "RESOURCE_NOT_FOUND", "{answer}");
    assert!(
        recent_ids(&fx).iter().all(|(n, _)| n != "gone"),
        "the entry is dropped"
    );
    let again = recent_open(&mut rig, "again", &id);
    assert_eq!(error_code(&again), "RESOURCE_NOT_FOUND", "{again}");
}

#[test]
fn an_embedded_host_asks_the_desktop_to_open_a_recent_folder() {
    let mut fx = Fx::build(false, true);
    let (pairing, _api) = fx.install_pairing();
    let fresh = new_folder(&fx, "fresh");
    fx.coordinator.record_recent(&fresh, "fresh");
    let mut rig = fx.controller();
    let id = recent_id(&fx, "fresh");

    // no app listens on `host.events`
    let nobody = recent_open(&mut rig, "nobody", &id);
    assert_eq!(error_code(&nobody), "SERVICE_UNAVAILABLE", "{nobody}");
    assert!(
        fx.store(|s| s.list_projects().unwrap())
            .iter()
            .all(|p| p.local_root != fresh),
        "the embedded Host does not add it itself"
    );

    let (_status, events) = pairing.subscribe();
    let asked = recent_open(&mut rig, "asked", &id);
    assert_eq!(asked["type"], "result", "{asked}");
    assert_eq!(result_of(&asked)["recentId"], json!(id));
    assert!(result_of(&asked)["workspaceId"].is_null(), "{asked}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let request = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_timeout(left).expect("a workspace.open event") {
            LocalHostEvent::WorkspaceOpen(request) => break request,
            LocalHostEvent::PairChanged(_) => {}
        }
    };
    assert_eq!(String::from(request.recent_id), id);
    assert_eq!(String::from(request.by.clone()), "Phone");
    assert_eq!(request.name.as_str(), "fresh");
}

#[test]
fn pairing_end_to_end_redeem_proof_access_admission_and_revocation() {
    let fx = Fx::new(false);
    // the fixture starts paired; this test makes the pair
    fx.store(|s| s.clear_pair_state().unwrap());
    pairing::REVISION.fetch_add(1, Ordering::AcqRel);
    let (pairing, api) = fx.install_pairing();
    let mut roster = pairing.roster();
    roster.apply(&ready());
    let host_fp = fx.host.public_bundle().bundle.fingerprint().unwrap();
    let device = fx.partner_identity();
    let device_fp = device.public_bundle().bundle.fingerprint().unwrap();

    // before the pairing the partner is refused
    let mut early = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    early.start();
    assert_eq!(early.engine.len(), 0, "no pair, no admission");
    drop(early);

    // the phone shows a code; the CLI redeems it: the server gets the CPace answer and
    // hostConfirm, never the code; the phone's key confirmation arrives as `pair.confirmed`
    let code = PairCode::try_from("K7Q4M2XD".to_owned()).unwrap();
    let viewer = ViewerExchange::start_with(&code, &ACCOUNT, [7; 16], &[9; 64]).unwrap();
    phone_exchange(&api, &viewer, &host_fp, &device_fp);
    let redeem = {
        let pairing = pairing.clone();
        std::thread::spawn(move || {
            pairing.redeem(LocalPairRedeem {
                code,
                access: access(AccessPreset::Work),
                name: DeviceDisplayName::try_from("Host".to_owned()).unwrap(),
                device: None,
                operator_intent: Confirmed::Confirmed,
            })
        })
    };
    eventually("the pending pair", || {
        fx.store(|s| s.pair_state().unwrap())
            .is_some_and(|p| p.pending_access.is_some())
    });
    assert_eq!(api.count("open"), 1);
    assert_eq!(api.count("redeem"), 1);
    let params = api.redeemed.lock().unwrap().clone().unwrap();
    assert_eq!(String::from(params.name.clone()), "Host");
    assert_eq!(
        api.count("access_put"),
        0,
        "nothing is published before the viewer confirms"
    );
    let event = phone_confirmed(&api, viewer, &host_fp, &device_fp, false);
    roster.apply(&event);
    assert!(
        !redeem
            .join()
            .unwrap()
            .unwrap()
            .pair
            .unwrap()
            .awaiting_confirm
    );
    eventually("the pair and its mirror", || {
        api.count("access_put") == 1
            && fx
                .store(|s| s.pair_state().unwrap())
                .is_some_and(|p| p.outgoing.is_some() && !p.mirror_pending)
    });
    let pair = fx.store(|s| s.pair_state().unwrap()).unwrap();
    assert_eq!(pair.pair_id.to_bytes(), PAIR_ID);
    assert_eq!(pair.partner_device_fingerprint, Some(device_fp));
    assert_eq!(pair.outgoing, Some(access(AccessPreset::Work)));
    assert_eq!(
        api.puts.lock().unwrap()[0].access,
        Some(access(AccessPreset::Work))
    );
    assert_eq!(api.count("delete"), 0);

    // the partner is admitted and sees its workspaces with its access
    let mut rig = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    rig.start();
    assert_eq!(rig.engine.len(), 1, "the partner is admitted");
    rig.wait("snapshot and access", |r| r.messages(2).len() >= 2);
    let messages = directory(&rig);
    let DirectoryMessage::Snapshot(snapshot) = &messages[0] else {
        panic!("{messages:?}")
    };
    assert_eq!(snapshot.workspaces.len(), 1);
    assert_eq!(snapshot.workspaces[0].id, fx.ws());
    assert!(
        snapshot.workspaces[0]
            .capabilities
            .contains(Capability::FilesWrite)
    );
    assert!(matches!(&messages[1], DirectoryMessage::AccessChanged(a)
        if a.access == access(AccessPreset::Work)));
    let providers = rig.request(
        0,
        "providers",
        Some(&fx.ws()),
        json!({"method": "chat.providers", "params": {}}),
    );
    assert_eq!(providers["type"], "result", "{providers}");

    // `pair.revoked`: the record is gone and the tunnel closed
    roster.apply(&feed(
        "pair.revoked",
        json!({"seq": "2", "pairId": dashed(&PAIR_ID), "epoch": "2", "revokedBy": "account"}),
    ));
    assert!(
        fx.store(|s| s.pair_state().unwrap()).is_none(),
        "the record is gone"
    );
    rig.settle(Vec::new());
    assert_eq!(rig.engine.len(), 0, "the tunnel is closed");
    assert!(
        rig.events("tunnelState")
            .iter()
            .any(|e| e["state"] == "closed"),
        "the device sees it closed: {:?}",
        rig.events("tunnelState")
    );
}

#[test]
fn a_wrong_device_confirm_dissolves_the_pair_and_stores_nothing() {
    let fx = Fx::new(false);
    fx.store(|s| s.clear_pair_state().unwrap());
    pairing::REVISION.fetch_add(1, Ordering::AcqRel);
    let (pairing, api) = fx.install_pairing();
    let mut roster = pairing.roster();
    roster.apply(&ready());
    let device_fp = fx
        .partner_identity()
        .public_bundle()
        .bundle
        .fingerprint()
        .unwrap();
    let host_fp = fx.host.public_bundle().bundle.fingerprint().unwrap();
    let code = PairCode::try_from("K7Q4M2XD".to_owned()).unwrap();
    let viewer = ViewerExchange::start_with(&code, &ACCOUNT, [7; 16], &[9; 64]).unwrap();
    phone_exchange(&api, &viewer, &host_fp, &device_fp);
    let redeem = {
        let pairing = pairing.clone();
        std::thread::spawn(move || {
            pairing.redeem(LocalPairRedeem {
                code,
                access: access(AccessPreset::View),
                name: DeviceDisplayName::try_from("Host".to_owned()).unwrap(),
                device: None,
                operator_intent: Confirmed::Confirmed,
            })
        })
    };
    eventually("the pending pair", || {
        fx.store(|s| s.pair_state().unwrap()).is_some()
    });
    let event = phone_confirmed(&api, viewer, &host_fp, &device_fp, true);
    roster.apply(&event);
    assert_eq!(
        redeem.join().unwrap().map(|_| ()),
        Err(LocalError::InvalidArgument)
    );
    eventually("the Host dissolves the pair", || api.count("delete") == 1);
    assert!(
        fx.store(|s| s.pair_state().unwrap()).is_none(),
        "nothing stored"
    );
    assert_eq!(api.count("access_put"), 0);
    let mut rig = Rig::build(
        &fx,
        fx.partner_identity(),
        DEVICE_ID,
        Some(PAIR_ID),
        Some(&pairing),
    );
    rig.start();
    assert_eq!(rig.engine.len(), 0, "the device is not admitted");
}

// ---- owner-local IPC ----------------------------------------------------------------------

fn local(fx: &Fx, call: LocalCall) -> Result<LocalResult, LocalError> {
    let cancelled = AtomicBool::new(false);
    let operation = Operation::new(Instant::now() + Duration::from_secs(5), &cancelled);
    fx.coordinator.dispatch_with_connection(
        &operation,
        call,
        None,
        #[cfg(target_os = "macos")]
        None,
    )
}

#[test]
fn pair_status_follows_the_installed_pairing() {
    let fx = Fx::new(false);
    assert_eq!(
        local(&fx, LocalCall::PairStatus {}),
        Err(LocalError::Unavailable),
        "before pairing is installed"
    );
    fx.install_pairing();
    let Ok(LocalResult::PairStatus(status)) = local(&fx, LocalCall::PairStatus {}) else {
        panic!("pair.status")
    };
    let host = status.host.expect("own identity");
    assert_eq!(host.host_id.to_bytes(), [0x44; 16]);
    let pair = status.pair.expect("the fixture is paired");
    assert_eq!(pair.pair_id.to_bytes(), PAIR_ID);
    assert_eq!(pair.outgoing, Some(access(AccessPreset::Full)));
}

// ---- the full rpc catalog, transfers, terminal OPEN, wake-ups (P3a streams) --------------------

fn op_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
fn ctx_of(fx: &Fx) -> Value {
    serde_json::to_value(&fx.a.state.context).unwrap()
}
fn root_id(fx: &Fx) -> String {
    String::from(EntryId::from_bytes(fx.ws().to_bytes()).unwrap())
}
fn result_of(v: &Value) -> &Value {
    assert_eq!(v["type"], "result", "{v}");
    &v["result"]["params"]
}
/// `files.list` of the root: the entry named `name`.
fn entry_named(rig: &mut Rig, fx: &Fx, name: &str) -> Value {
    let list = rig.request(
        0,
        "list",
        None,
        json!({"method": "files.list", "params": {
            "context": ctx_of(fx), "parentEntryId": root_id(fx), "cursor": null, "limit": 50}}),
    );
    result_of(&list)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["displayName"] == name)
        .unwrap_or_else(|| panic!("{name} not listed: {list}"))
        .clone()
}
fn read_call(fx: &Fx, entry: &Value, max: u64) -> Value {
    json!({"method": "files.read", "params": {
        "context": ctx_of(fx), "entryId": entry["entryId"], "fileRevision": null,
        "offset": "0", "maxBytes": max}})
}
impl Rig {
    /// The payload of the transfer stream a `transfer` answer names, once it is closed.
    fn payload(&mut self, answer: &Value) -> Vec<u8> {
        let stream = answer["transferStream"].as_u64().expect("transferStream") as u32;
        self.wait("transfer closed", |r| {
            r.events("streamClosed")
                .iter()
                .any(|e| e["stream"].as_u64() == Some(stream as u64))
        });
        // the Host opened it for this very request
        let opened = self
            .events("streamOpened")
            .into_iter()
            .find(|e| e["stream"].as_u64() == Some(stream as u64))
            .expect("transfer stream opened");
        assert_eq!(opened["kind"], "transfer");
        assert_eq!(opened["requestId"], answer["requestId"]);
        self.messages(stream).concat()
    }
}

#[test]
fn files_read_always_goes_over_a_transfer_stream() {
    let mut fx = Fx::new(false);
    let big: Vec<u8> = (0..30_000)
        .flat_map(|i| format!("line {i:05}\n").into_bytes())
        .collect();
    assert!(big.len() > 300_000);
    fs::write(fx.root.join("big.txt"), &big).unwrap();
    let mut ctl = fx.controller();

    let entry = entry_named(&mut ctl, &fx, "big.txt");
    let answer = ctl.request(0, "big", None, read_call(&fx, &entry, 1_048_576));
    assert_eq!(answer["type"], "transfer", "{answer}");
    assert_eq!(answer["transferBytes"], big.len().to_string());
    let meta = &answer["result"]["params"];
    assert!(meta.get("bytes").is_none());
    assert_eq!(meta["metadata"]["size"], big.len().to_string());
    assert_eq!(ctl.payload(&answer), big);

    // so does a small file
    let entry = entry_named(&mut ctl, &fx, "hello.txt");
    let small = ctl.request(0, "small", None, read_call(&fx, &entry, 1024));
    assert_eq!(small["type"], "transfer", "{small}");
    assert_eq!(ctl.payload(&small), b"hello from the host");
}

#[test]
fn a_transfer_in_flight_is_reset_when_its_workspace_is_unshared() {
    let mut fx = Fx::new(false);
    let big = vec![b'x'; 2_000_000];
    fs::write(fx.root.join("big.bin"), &big).unwrap();
    let mut ctl = fx.controller();
    let entry = entry_named(&mut ctl, &fx, "big.bin");
    // the device stops granting credit on the first Host-opened stream: the transfer stays open
    ctl.stalled.store(4, std::sync::atomic::Ordering::Release);
    let answer = ctl.request(0, "big", None, read_call(&fx, &entry, 1_048_576));
    assert_eq!(answer["type"], "transfer", "{answer}");
    let stream = answer["transferStream"].as_u64().unwrap() as u32;
    assert_eq!(stream, 4);
    assert_eq!(ctl.reset_code(stream), None);
    fx.store(|st| st.unshare(fx.ws()).unwrap());
    ctl.wait("reset after unshare", |r| r.reset_code(stream).is_some());
    assert_eq!(ctl.reset_code(stream), Some(u64::from(RESET_UNSHARED)));
}

#[test]
fn rpc_serves_workspace_files_mutations_and_operation_status() {
    let mut fx = Fx::new(false);
    let mut ctl = fx.controller();
    let ctx = ctx_of(&fx);

    let got = ctl.request(
        0,
        "ws",
        None,
        json!({"method": "workspace.get", "params": {"context": ctx}}),
    );
    assert_eq!(
        result_of(&got)["context"]["workspaceId"],
        json!(String::from(fx.ws()))
    );
    let caps = ctl.request(
        0,
        "caps",
        None,
        json!({"method": "workspace.capabilities", "params": {"context": ctx}}),
    );
    assert!(result_of(&caps)["capabilities"].is_array() || result_of(&caps).is_object());

    // files.create: a mutation at the Control level, then operation.status finds it
    let root = json!({"method": "files.stat", "params": {
        "context": ctx, "entryId": root_id(&fx), "fileRevision": null}});
    let stat = ctl.request(0, "stat", None, root);
    let revision = result_of(&stat)["fileRevision"].clone();
    let operation = op_id();
    let create = json!({"method": "files.create", "params": {
        "mutation": {"operationId": operation, "context": ctx},
        "parentEntryId": root_id(&fx), "parentRevision": revision,
        "name": "made.txt", "destination": "absent"}});
    let made = ctl.request(0, "create", None, create.clone());
    assert_eq!(made["type"], "result", "{made}");
    assert!(fx.root.join("made.txt").exists());
    let status = ctl.request(
        0,
        "status",
        None,
        json!({"method": "operation.status", "params": {"context": ctx, "operationId": operation}}),
    );
    assert_eq!(status["type"], "result", "{status}");

    // the observe-only device is refused the mutation
    let mut reader = fx.observer();
    let refused = reader.request(0, "create-read", None, create);
    assert_eq!(error_code(&refused), "SCOPE_DENIED", "{refused}");
}

/// A repository in the app workspace with one commit and one modified file.
fn git_fixture(fx: &Fx) {
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(&fx.root)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "hello.txt"]);
    git(&["commit", "-q", "-m", "first"]);
    fs::write(fx.root.join("hello.txt"), b"changed by the test").unwrap();
}

#[test]
fn rpc_git_reads_and_a_stage_at_the_control_level() {
    let mut fx = Fx::new(false);
    git_fixture(&fx);
    let mut ctl = fx.controller();
    let ctx = ctx_of(&fx);

    let repos = ctl.request(
        0,
        "repos",
        None,
        json!({"method": "git.repositories", "params": {"context": ctx}}),
    );
    let repo = result_of(&repos)["repositories"][0]["repositoryId"].clone();
    assert!(repo.is_string(), "{repos}");
    let status = |ctl: &mut Rig, id: &str| {
        ctl.request(
            0,
            id,
            None,
            json!({"method": "git.status", "params": {
                "context": ctx, "repositoryId": repo, "stateToken": null, "cursor": null, "limit": 50}}),
        )
    };
    let before = status(&mut ctl, "status-1");
    let p = result_of(&before);
    let entry = p["entries"][0].clone();
    assert_eq!(entry["displayName"], "hello.txt", "{before}");

    let stage = json!({"method": "git.stage", "params": {
        "mutation": {"operationId": op_id(), "context": ctx}, "repositoryId": repo,
        "expected": {"head": p["head"], "index": p["index"]},
        "paths": [{"entryId": entry["entryId"], "fileRevision": entry["fileRevision"]}]}});
    // read level: refused
    let mut reader = fx.observer();
    let refused = reader.request(0, "stage-read", None, stage.clone());
    assert_eq!(error_code(&refused), "SCOPE_DENIED", "{refused}");
    // control level: staged (the pair has one access, so raise it for the rig that was first)
    fx.set_access(Some(AccessPreset::Full));
    let staged = ctl.request(0, "stage", None, stage);
    assert_eq!(staged["type"], "result", "{staged}");
    let after = status(&mut ctl, "status-2");
    assert_ne!(result_of(&after)["index"], p["index"], "{after}");

    // a diff that fits stays inline
    let diff = ctl.request(
        0,
        "diff",
        None,
        json!({"method": "git.diff", "params": {
            "context": ctx, "repositoryId": repo, "stateToken": result_of(&after)["stateToken"],
            "entryId": null, "view": "index", "cursor": null, "limit": 50}}),
    );
    assert_eq!(diff["type"], "result", "{diff}");
}

#[test]
fn a_large_git_diff_goes_over_a_transfer_stream() {
    let mut fx = Fx::new(false);
    let lines = |tag: &str| -> String {
        (0..400)
            .map(|i| format!("{tag} line number {i} {}\n", "x".repeat(150)))
            .collect()
    };
    fs::write(fx.root.join("hello.txt"), lines("old")).unwrap();
    git_fixture(&fx);
    fs::write(fx.root.join("hello.txt"), lines("new")).unwrap();
    let mut ctl = fx.controller();
    let ctx = ctx_of(&fx);
    let repos = ctl.request(
        0,
        "repos",
        None,
        json!({"method": "git.repositories", "params": {"context": ctx}}),
    );
    let repo = result_of(&repos)["repositories"][0]["repositoryId"].clone();
    let status = ctl.request(
        0,
        "status",
        None,
        json!({"method": "git.status", "params": {
            "context": ctx, "repositoryId": repo, "stateToken": null, "cursor": null, "limit": 50}}),
    );
    let answer = ctl.request(
        0,
        "diff",
        None,
        json!({"method": "git.diff", "params": {
            "context": ctx, "repositoryId": repo, "stateToken": result_of(&status)["stateToken"],
            "entryId": null, "view": "worktree", "cursor": null, "limit": 50}}),
    );
    assert_eq!(answer["type"], "transfer", "{answer}");
    assert_eq!(answer["result"]["params"]["files"], json!([]));
    let payload = ctl.payload(&answer);
    assert_eq!(answer["transferBytes"], payload.len().to_string());
    let files: Vec<Value> = serde_json::from_slice(&payload).unwrap();
    assert_eq!(files[0]["displayName"], "hello.txt");
    assert!(!files[0]["hunks"].as_array().unwrap().is_empty());
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn rpc_terminal_create_runs_the_lifecycle_executor() {
    let mut fx = Fx::new(false);
    fx.store(|s| crate::unix::rpc::initialize_default_shell(s).unwrap());
    let mut ctl = fx.controller();
    let ctx = ctx_of(&fx);
    let revision = fx.a.state.domain_revision.0.to_string();
    let created = ctl.request(
        0,
        "term",
        None,
        json!({"method": "terminal.create", "params": {
            "mutation": {"operationId": op_id(), "context": ctx, "expectedRevision": revision},
            "tabName": "second", "profileId": "default"}}),
    );
    assert_eq!(created["type"], "result", "{created}");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn a_claim_keeps_the_size_another_device_set() {
    let mut fx = Fx::new(true);
    let mut open = fx.terminal_open();
    open["cols"] = json!(100);
    open["rows"] = json!(30);
    let (session, epoch) = (fx.terminal().session_id, fx.terminal().session_epoch);
    let mut ctl = fx.controller();
    let s = ctl.open("terminal", open);
    let granted = ctl.ask(s, TerminalClientMessage::Claim);
    let TerminalHostMessage::Lease {
        next_resize_seq, ..
    } = granted
    else {
        panic!("{granted:?}")
    };
    // OPEN's size is a placeholder: claiming (as a reconnect does) never resizes.
    let state = fx.coordinator.terminals.state(session, epoch).unwrap();
    assert_eq!((state.cols, state.rows), (80, 24));
    // a device that wants its size sends it under the lease
    let resized = ctl.ask(
        s,
        TerminalClientMessage::Resize {
            resize_seq: next_resize_seq,
            cols: 90,
            rows: 25,
        },
    );
    assert!(
        matches!(resized, TerminalHostMessage::ResizeAck { .. }),
        "{resized:?}"
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn terminal_open_after_seq_resumes_without_a_snapshot_only_when_current() {
    let mut fx = Fx::new(true);
    let open = fx.terminal_open();
    let mut ctl = fx.controller();
    let first = ctl.open("terminal", open.clone());
    ctl.wait("snapshot", |r| !snapshots(r, first).is_empty());
    let seq = snapshots(&ctl, first)[0].through_seq;

    // current: no snapshot, the deltas follow
    let mut resume = open.clone();
    resume["afterSeq"] = json!(seq);
    let second = ctl.open("terminal", resume);
    let granted = ctl.ask(second, TerminalClientMessage::Claim);
    let TerminalHostMessage::Lease { next_input_seq, .. } = granted else {
        panic!("{granted:?}")
    };
    let receipt = ctl.ask(
        second,
        TerminalClientMessage::Input {
            input_seq: next_input_seq,
            bytes: vec![104, 105, 10],
        },
    );
    assert!(
        matches!(receipt, TerminalHostMessage::InputAck { .. }),
        "{receipt:?}"
    );
    ctl.wait("delta", |r| !deltas(r, second).is_empty());
    assert!(snapshots(&ctl, second).is_empty());

    // behind (or ahead of) the model: a snapshot
    let mut stale = open;
    stale["afterSeq"] = json!(0);
    let third = ctl.open("terminal", stale);
    ctl.wait("snapshot", |r| !snapshots(r, third).is_empty());
}

/// CPU ticks (10 ms) per thread name, Linux only: where an idle process spends its time.
fn thread_ticks() -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Ok(tasks) = fs::read_dir("/proc/self/task") else {
        return out;
    };
    for task in tasks.flatten() {
        let Ok(stat) = fs::read_to_string(task.path().join("stat")) else {
            continue;
        };
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
            continue;
        };
        let fields: Vec<&str> = stat[close + 2..].split(' ').collect();
        let ticks: u64 = [11, 12]
            .iter()
            .filter_map(|i| fields[*i].parse::<u64>().ok())
            .sum();
        *out.entry(stat[open + 1..close].to_owned()).or_default() += ticks;
    }
    out
}

fn cpu_ms() -> u64 {
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
    ms(usage.ru_utime) + ms(usage.ru_stime)
}

/// Runs `idle_child` alone in its own process: other tests' threads would count as CPU here.
#[test]
fn an_idle_tunnel_with_open_streams_uses_no_cpu() {
    let name = format!("{}::idle_child", module_path!().split_once("::").unwrap().1);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            &name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("IDLE_CPU_MS="), "{text}");
}

#[test]
#[ignore = "run by an_idle_tunnel_with_open_streams_uses_no_cpu, alone in its process"]
fn idle_child() {
    let mut fx = Fx::new(cfg!(target_os = "linux"));
    let mut ctl = fx.controller();
    let ws = fx.ws();
    let created = ctl.request(
        0,
        "create",
        Some(&ws),
        json!({"method": "chat.thread.create", "params": {
            "operationId": op_id(), "providerId": "claude", "model": "m",
            "effort": null, "permissions": "read-only", "workspaceMode": "project", "title": null}}),
    );
    let thread_id = created["result"]["params"]["thread"]["threadId"].clone();
    let chat = ctl.open(
        "chat",
        json!({"workspaceId": String::from(ws), "threadId": thread_id, "after": null}),
    );
    let watch = ctl.open(
        "files.watch",
        json!({"workspaceId": String::from(ws), "path": root_id(&fx)}),
    );
    let mut streams = vec![chat, watch];
    if fx.terminal.is_some() {
        let term = ctl.open("terminal", fx.terminal_open());
        ctl.wait("snapshot", |r| !snapshots(r, term).is_empty());
        streams.push(term);
    }
    // let the opening traffic drain (the test plays the uplink, so this is its own work)
    for _ in 0..40 {
        ctl.settle(Vec::new());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(streams.iter().all(|s| ctl.reset_code(*s).is_none()));
    let before = cpu_ms();
    let threads = thread_ticks();
    std::thread::sleep(Duration::from_secs(10));
    let used = cpu_ms() - before;
    let mut tunnel = 0;
    for (name, ticks) in thread_ticks() {
        let spent = (ticks - threads.get(&name).copied().unwrap_or(0)) * 10;
        println!("thread {name}: {spent} ms");
        if name.starts_with("lomi-tunnel") {
            tunnel += spent;
        }
    }
    println!(
        "IDLE_CPU_MS={used} tunnel_threads_ms={tunnel} streams={}",
        streams.len()
    );
    // Linux names the threads: the tunnel's own are counted, because the terminal session's PTY
    // reader runs with or without a tunnel (it polls its master). Elsewhere the whole process.
    let measured = if threads.is_empty() { used } else { tunnel };
    assert!(
        measured < 50,
        "an idle tunnel used {measured} ms of CPU in 10 s"
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux native PTY")]
fn a_stalled_terminal_stream_does_not_block_the_watch_stream() {
    let mut fx = Fx::new(true);
    let mut ctl = fx.controller();
    // The first stream the device opens is 1. From its OPEN on, the Host never sees credit come
    // back for it (the device would not return it); heavy output fills the stream window.
    ctl.stalled.store(1, std::sync::atomic::Ordering::Release);
    let term = ctl.open("terminal", fx.terminal_open());
    assert_eq!(term, 1);
    // The fixture's shell is `cat`: it echoes what it is given, so feed it enough lines to keep
    // the screen busy and fill the stream window with deltas.
    let watch = ctl.open(
        "files.watch",
        json!({"workspaceId": String::from(fx.ws()), "path": root_id(&fx)}),
    );
    // the watch is set up before the shell is kept busy: its first poll is its baseline
    ctl.wait("the watch ack", |r| !r.messages(watch).is_empty());
    let granted = ctl.ask(term, TerminalClientMessage::Claim);
    let TerminalHostMessage::Lease { next_input_seq, .. } = granted else {
        panic!("{granted:?}")
    };
    let line = format!("{}\n", "x".repeat(78)).repeat(200);
    for n in 0..24 {
        ctl.client(
            term,
            &TerminalClientMessage::Input {
                input_seq: next_input_seq + n,
                bytes: line.as_bytes().to_vec(),
            },
        );
    }
    let delivered = |r: &Rig| r.messages(term).iter().map(Vec::len).sum::<usize>();
    // Deltas flow until the stream window is used up; then the stream stands still while the
    // shell keeps echoing.
    ctl.wait("deltas", |r| !deltas(r, term).is_empty());
    let (mut last, mut steady) = (0, 0);
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(500));
        ctl.settle(Vec::new());
        let now = delivered(&ctl);
        steady = if now == last { steady + 1 } else { 0 };
        last = now;
        if steady >= 6 {
            break;
        }
    }
    assert!(steady >= 6, "the stalled stream kept sending");
    let stalled_at = last;
    assert!(stalled_at <= FLIGHT, "{stalled_at} bytes went out");

    // another stream on the same tunnel is not held up
    fs::write(fx.root.join("while-stalled.txt"), b"x").unwrap();
    ctl.wait("a watch frame while the terminal is stalled", |r| {
        !r.json_of(watch, "invalidated").is_empty()
    });
    // and neither is rpc
    let read = ctl.request(
        0,
        "alive",
        None,
        json!({"method": "workspace.get", "params": {"context": ctx_of(&fx)}}),
    );
    assert_eq!(read["type"], "result", "{read}");
    // the stalled stream stayed where it was
    assert_eq!(delivered(&ctl), stalled_at);
    assert_eq!(ctl.reset_code(term), None);
}

#[test]
fn recheck_without_streams_forgets_a_stale_blind_window() {
    let (jobs, _rx) = sync_channel(1);
    let device = AttestedDevice {
        account_id: [1; 16],
        device_id: [2; 16],
        client_class: None,
        fingerprint: [3; 32],
        auth_epoch: 1,
        expires_at: 0,
        pair_id: None,
    };
    let ctx = Arc::new(Ctx {
        coordinator: Weak::new(),
        handle: Handle::new(|| {}),
        circuit: [1; 16],
        principal: AuthenticatedConnection::new(
            ConsumerAuthorizationId::from_bytes(device.device_id).unwrap(),
        ),
        device,
        view: Mutex::new(None),
        jobs: jobs.clone(),
        life: Mutex::new(VecDeque::new()),
        closed: AtomicBool::new(false),
        busy: Mutex::new(HashMap::new()),
        transfers: AtomicUsize::new(0),
        uploads: Mutex::new(HashMap::new()),
        uploading: Arc::new(AtomicUsize::new(0)),
    });
    let wake = Arc::new(Wake {
        pending: AtomicBool::new(false),
        jobs,
    });
    let mut hub = Hub {
        ctx,
        subs: BTreeMap::new(),
        pipes: HashMap::new(),
        resets: VecDeque::new(),
        blocked: false,
        wake,
        watches: 0,
        dir: None,
        checked: None,
        blind: Some(Instant::now()),
        gone: VecDeque::new(),
    };
    hub.recheck();
    assert!(hub.blind.is_none());
}

#[test]
fn cli_usage_serves_a_read_level_device_without_credentials() {
    let mut fx = Fx::new(false);
    let mut reader = fx.observer();
    let ctx = ctx_of(&fx);
    // No terminal runs a CLI: only the requested chat CLIs are checked. Gemini reports no
    // usage, so the answer needs no credential and no network.
    let got = reader.request(
        0,
        "usage",
        None,
        json!({"method": "cli.usage", "params": {"context": ctx, "clis": ["gemini", "gemini"]}}),
    );
    let reports = result_of(&got)["reports"].as_array().unwrap().clone();
    assert_eq!(reports.len(), 1, "{got}");
    assert_eq!(reports[0]["cli"], "gemini");
    assert_eq!(reports[0]["status"], "unsupported");
    assert_eq!(reports[0]["windows"], json!([]));
}

#[test]
fn secret_files_exist_only_for_a_full_viewer_and_follow_access_changes() {
    let mut fx = Fx::new(false);
    fs::write(fx.root.join(".env"), b"TOKEN=1").unwrap();
    fs::create_dir(fx.root.join(".git")).unwrap();
    fs::write(fx.root.join(".git").join("config"), b"url = x").unwrap();
    let mut rig = fx.controller();
    let env = entry_named(&mut rig, &fx, ".env");
    let git = entry_named(&mut rig, &fx, ".git");
    let ctx = ctx_of(&fx);
    let list = |rig: &mut Rig, parent: &Value| {
        rig.request(
            0,
            &op_id(),
            None,
            json!({"method": "files.list", "params": {
                "context": ctx, "parentEntryId": parent, "cursor": null, "limit": 50}}),
        )
    };
    let stat = rig.request(
        0,
        "stat",
        None,
        json!({"method": "files.stat", "params": {
            "context": ctx, "entryId": root_id(&fx), "fileRevision": null}}),
    );
    let revision = result_of(&stat)["fileRevision"].clone();
    let create = |name: &str| {
        json!({"method": "files.create", "params": {
            "mutation": {"operationId": op_id(), "context": ctx},
            "parentEntryId": root_id(&fx), "parentRevision": revision,
            "name": name, "destination": "absent"}})
    };
    let names = |answer: &Value| -> Vec<String> {
        result_of(answer)["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["displayName"].as_str().unwrap().to_owned())
            .collect()
    };

    // full: nothing is hidden
    let seen = names(&list(&mut rig, &json!(root_id(&fx))));
    assert!(seen.contains(&".env".to_owned()) && seen.contains(&".git".to_owned()));
    let read = rig.request(0, &op_id(), None, read_call(&fx, &env, 64));
    assert_eq!(rig.payload(&read), b"TOKEN=1");
    assert_eq!(list(&mut rig, &git["entryId"])["type"], "result");

    // work and view (the one pair access moves under the open tunnel): the entries are gone,
    // by id too, and a secret name cannot be made
    for preset in [AccessPreset::Work, AccessPreset::View] {
        fx.set_access(Some(preset));
        let seen = names(&list(&mut rig, &json!(root_id(&fx))));
        assert!(seen.contains(&"hello.txt".to_owned()), "{preset:?}");
        assert!(!seen.contains(&".env".to_owned()), "{preset:?}");
        assert!(!seen.contains(&".git".to_owned()), "{preset:?}");
        let read = rig.request(0, &op_id(), None, read_call(&fx, &env, 64));
        assert_eq!(error_code(&read), "RESOURCE_NOT_FOUND", "{preset:?} {read}");
        let inside = list(&mut rig, &git["entryId"]);
        assert_eq!(
            error_code(&inside),
            "RESOURCE_NOT_FOUND",
            "{preset:?} {inside}"
        );
        let stat = rig.request(
            0,
            &op_id(),
            None,
            json!({"method": "files.stat", "params": {
                "context": ctx, "entryId": env["entryId"], "fileRevision": null}}),
        );
        assert_eq!(error_code(&stat), "RESOURCE_NOT_FOUND", "{preset:?} {stat}");
    }
    fx.set_access(Some(AccessPreset::Work));
    let made = rig.request(0, &op_id(), None, create(".env.local"));
    assert_eq!(error_code(&made), "PROTECTED_PATH", "{made}");
    assert!(!fx.root.join(".env.local").exists());
    assert_eq!(
        rig.request(0, &op_id(), None, create("made.txt"))["type"],
        "result"
    );

    // back at full the same ids read again
    fx.set_access(Some(AccessPreset::Full));
    let read = rig.request(0, &op_id(), None, read_call(&fx, &env, 64));
    assert_eq!(rig.payload(&read), b"TOKEN=1");
}
