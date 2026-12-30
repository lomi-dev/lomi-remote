//! Chat send lifecycle without any UI framework: storage handle, the registry of
//! running generations, and the send pipeline (validate, commit the dispatch
//! intent, stream, commit the outcome). Hosts inject event delivery, change
//! notification, API key lookup and CLI resolution through [`Hooks`].
use crate::{
    acp::{self, AcpSession},
    attachments::{self, Attachment, Kind},
    checkpoint::{self, UndoReport},
    cli,
    codex_server::{self, CodexSession},
    http, pi,
    session::{self, ClaudeSession},
    settings::{self, *},
    storage::Owner,
    store::{self, *},
};
use lomi_cli_usage::catalog::{Acp, Chat};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    sync::{
        Notify,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
        oneshot,
    },
};
use zeroize::Zeroizing;

const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(750);
const FLUSH_BYTES: usize = 16 * 1024;
/// Stored assistant output never exceeds what a later request could carry.
const CONTENT_CAP: usize = store::MAX_CONTEXT;
const NOTE_LIMIT: &str = "Response hit the output limit.";
const NOTE_SIZE: &str = "Response exceeded the size limit and was truncated.";
/// Idle persistent Claude sessions are killed after this long.
const SESSION_IDLE: Duration = Duration::from_secs(600);
const REAP_EVERY: Duration = Duration::from_secs(30);
/// How long a stopped turn waits for the CLI's `result` before the process is killed.
pub const INTERRUPT_WAIT: Duration = Duration::from_secs(5);
/// Most warm CLI processes (running or idle) a remote Host keeps; the desktop has no bound.
/// A new one replaces the longest-idle process without a running turn.
pub const HOST_MAX_LIVE: usize = 8;
/// Error of a send that needs a new CLI process while [`HOST_MAX_LIVE`] turns are running.
pub const TOO_MANY_LIVE: &str =
    "Too many chats are running on this Host. Wait for one to finish or stop it.";

/// Receives the events of one send. Delivery failures are the sink's to ignore.
pub trait EventSink: Send + Sync {
    fn send(&self, event: ThreadStreamEvent);

    /// Like [`EventSink::send`], false when the receiver is gone. Attached sinks
    /// that fail are dropped; the default never fails.
    fn try_send(&self, event: ThreadStreamEvent) -> bool {
        self.send(event);
        true
    }
}

/// Stable error code of [`Engine::steer`] when the message cannot join the running turn.
pub const STEER_UNSUPPORTED: &str = "steer_unsupported";
/// Stable error code of [`Engine::steer`] when the line may have reached the CLI; the caller must not queue it again.
pub const STEER_UNKNOWN: &str = "steer_unknown";
/// How long a steer waits for the turn loop to deliver it.
const STEER_WAIT: Duration = Duration::from_secs(10);
/// After a Claude `result` with a steer not yet replayed, how long the turn waits for the
/// queued turn's `init` before giving up on the process.
const STEER_GRACE: Duration = Duration::from_secs(5);

/// A message for the running turn, delivered by the turn loop.
struct SteerReq {
    text: String,
    reply: oneshot::Sender<Result<(), String>>,
    /// Set by the turn loop once the line was written to the CLI.
    sent: Arc<AtomicBool>,
}

type ApiKeyFn = dyn Fn(&str) -> Result<Option<Zeroizing<String>>, String> + Send + Sync;
type ChangedFn = dyn Fn(u64, &str) + Send + Sync;
type ResolveFn = dyn Fn(&str) -> Option<PathBuf> + Send + Sync;
type StatusFn = dyn Fn(&str, RunState) + Send + Sync;

/// Host-provided pieces; the engine never touches a keyring or a UI.
pub struct Hooks {
    /// Reads the stored API key of a provider instance.
    pub api_key: Box<ApiKeyFn>,
    /// A thread changed: new revision (0 when deleted) and thread id.
    pub threads_changed: Box<ChangedFn>,
    /// Locates an installed CLI binary by id.
    pub resolve_cli: Box<ResolveFn>,
}

/// Registration of an [`Engine::watch`] listener; dropping it removes the listener.
pub struct Watch(std::sync::Weak<Shared>, u64);

impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(shared) = self.0.upgrade()
            && let Ok(mut w) = shared.watchers.lock()
        {
            w.retain(|(id, _)| *id != self.1);
        }
    }
}

/// Opened Chat storage, guarded by [`Engine::with`].
pub struct Inner {
    _owner: Owner,
    pub dir: PathBuf,
    pub settings: ChatSettings,
    pub store: Store,
    invalid: Option<String>,
}

struct Shared {
    root: PathBuf,
    /// Remote Host mode: read-only CLI sends get the hardened argv.
    restricted: bool,
    /// Bound on warm CLI processes; `usize::MAX` on the desktop.
    max_live: usize,
    /// Serializes spawning a warm process with making room for it.
    admit: Mutex<()>,
    hooks: Hooks,
    inner: Mutex<Option<Inner>>,
    /// Stop tokens of running streams by thread. Never held across `.await`.
    active: Mutex<HashMap<String, Arc<Notify>>>,
    client: OnceLock<Result<reqwest::Client, String>>,
    /// Process-group ids of running CLIs, killed on app exit. Never held across `.await`.
    groups: Mutex<HashSet<u32>>,
    /// Persistent Claude processes by thread. Never held across `.await`.
    sessions: Mutex<HashMap<String, Arc<ClaudeSession>>>,
    /// Persistent Codex app-servers by thread. Never held across `.await`.
    codex: Mutex<HashMap<String, Arc<CodexSession>>>,
    /// Persistent ACP agents (`agy acp`, `kimi acp`) by thread. Never held across `.await`.
    acp: Mutex<HashMap<String, Arc<AcpSession>>>,
    reaper: AtomicBool,
    /// In-memory state of each running turn by thread. Never held across `.await`.
    live: Mutex<HashMap<String, Arc<Mutex<LiveTurn>>>>,
    /// Receives every change of a thread's [`RunState`]; set once by the host.
    status: OnceLock<Box<StatusFn>>,
    /// Extra listeners (an embedded Host serving this engine remotely), by id.
    watchers: Mutex<Vec<(u64, Arc<(Box<ChangedFn>, Box<StatusFn>)>)>>,
    /// When each agent was last asked for its models in this run; held while it is asked.
    asked: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<Instant>>>>>,
    /// Slash commands each thread's CLI last reported. Never held across `.await`.
    commands: Mutex<HashMap<String, Vec<ThreadCommand>>>,
}

/// What a client attaching mid-turn needs: the text and activities emitted so far.
/// Events are sent while this is locked, so a read sees exactly the events up to `seq`.
struct LiveTurn {
    message_id: String,
    seq: u64,
    content: String,
    activity: Vec<Activity>,
    waiting: bool,
    /// Extra subscribers of the turn ([`Engine::attach`]); they get every event after `seq`.
    sinks: Vec<Arc<dyn EventSink>>,
    /// The final event went out: nothing can attach any more.
    done: bool,
    /// Delivers a steering message to the turn loop; only Claude and Codex turns take one.
    steer: Option<UnboundedSender<SteerReq>>,
}

/// Cheap to clone; clones share all state.
#[derive(Clone)]
pub struct Engine(Arc<Shared>);

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| "The chat worker failed.".to_string())?
}

pub fn valid_operation(op: &str) -> Result<(), String> {
    if op.len() > 120 {
        return Err("Invalid operation identity.".into());
    }
    if op.is_empty()
        || !op
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b':'))
    {
        return Err("Invalid operation identity.".into());
    }
    Ok(())
}

impl Engine {
    /// `root` is the data directory (`ai-chat`); storage opens lazily on first use.
    pub fn new(root: PathBuf, hooks: Hooks) -> Self {
        Self::build(root, hooks, false)
    }

    /// Like [`Engine::new`] for the remote Host: read-only CLI threads get hardened flags
    /// and at most [`HOST_MAX_LIVE`] CLI processes stay warm.
    pub fn restricted(root: PathBuf, hooks: Hooks) -> Self {
        Self::build(root, hooks, true)
    }

    fn build(root: PathBuf, hooks: Hooks, restricted: bool) -> Self {
        checkpoint::prune_shadows_in_background(root.clone());
        Self(Arc::new(Shared {
            root,
            restricted,
            max_live: if restricted {
                HOST_MAX_LIVE
            } else {
                usize::MAX
            },
            admit: Mutex::new(()),
            hooks,
            inner: Mutex::new(None),
            active: Mutex::new(HashMap::new()),
            client: OnceLock::new(),
            groups: Mutex::new(HashSet::new()),
            sessions: Mutex::new(HashMap::new()),
            codex: Mutex::new(HashMap::new()),
            acp: Mutex::new(HashMap::new()),
            reaper: AtomicBool::new(false),
            live: Mutex::new(HashMap::new()),
            status: OnceLock::new(),
            watchers: Mutex::new(Vec::new()),
            asked: Mutex::new(HashMap::new()),
            commands: Mutex::new(HashMap::new()),
        }))
    }

    /// Adds a listener of thread changes and run states next to the host's own hooks; it stops
    /// when the returned [`Watch`] is dropped. Called under engine locks, so it only queues.
    pub fn watch(
        &self,
        changed: impl Fn(u64, &str) + Send + Sync + 'static,
        status: impl Fn(&str, RunState) + Send + Sync + 'static,
    ) -> Watch {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut w) = self.0.watchers.lock() {
            w.push((id, Arc::new((Box::new(changed), Box::new(status)))));
        }
        Watch(Arc::downgrade(&self.0), id)
    }

    fn watchers(&self) -> Vec<Arc<(Box<ChangedFn>, Box<StatusFn>)>> {
        self.0
            .watchers
            .lock()
            .map(|w| w.iter().map(|(_, f)| f.clone()).collect())
            .unwrap_or_default()
    }

    /// Registers the listener of thread run-state changes (first call wins).
    pub fn on_status(&self, f: impl Fn(&str, RunState) + Send + Sync + 'static) {
        let _ = self.0.status.set(Box::new(f));
    }

    fn emit_status(&self, thread_id: &str, state: RunState) {
        if let Some(f) = self.0.status.get() {
            f(thread_id, state);
        }
        for w in self.watchers() {
            (w.1)(thread_id, state);
        }
    }

    /// Run state of one thread: idle, running, or waiting for a permission answer.
    pub fn run_state(&self, thread_id: &str) -> RunState {
        if !self.is_active(thread_id).unwrap_or(false) {
            return RunState::Idle;
        }
        let turn = self
            .0
            .live
            .lock()
            .ok()
            .and_then(|m| m.get(thread_id).cloned());
        match turn.and_then(|t| t.lock().ok().map(|t| t.waiting)) {
            Some(true) => RunState::Waiting,
            _ => RunState::Running,
        }
    }

    /// The streaming assistant message of `thread_id` as held in memory, or `None`.
    /// A client that subscribed to the stream first drops deltas with `seq <= live.seq`.
    pub fn live(&self, thread_id: &str) -> Option<ThreadLive> {
        let turn = self.0.live.lock().ok()?.get(thread_id).cloned()?;
        let t = turn.lock().ok()?;
        Some(ThreadLive {
            message_id: t.message_id.clone(),
            seq: t.seq,
            content: t.content.clone(),
            activity: t.activity.clone(),
        })
    }

    /// [`Engine::live`] plus a subscription: `sink` gets every later event of the
    /// running turn, up to and including its final one. `None` when no turn runs.
    pub fn attach(&self, thread_id: &str, sink: Arc<dyn EventSink>) -> Option<ThreadLive> {
        let turn = self.0.live.lock().ok()?.get(thread_id).cloned()?;
        let mut t = turn.lock().ok()?;
        if t.done {
            return None;
        }
        t.sinks.push(sink);
        Some(ThreadLive {
            message_id: t.message_id.clone(),
            seq: t.seq,
            content: t.content.clone(),
            activity: t.activity.clone(),
        })
    }

    /// Adds `text` to the running turn. Fails with [`STEER_UNSUPPORTED`] when the CLI
    /// cannot take it (API, one-shot, ACP) or no turn runs; the caller then queues it.
    pub async fn steer(&self, thread_id: &str, text: String) -> Result<(), String> {
        let text = text.trim().to_string();
        if text.is_empty() || text.len() > MAX_TEXT {
            return Err("Invalid message.".into());
        }
        let tx = {
            let turn = self
                .0
                .live
                .lock()
                .ok()
                .and_then(|m| m.get(thread_id).cloned());
            turn.and_then(|t| t.lock().ok().and_then(|t| t.steer.clone()))
        };
        let unsupported = || STEER_UNSUPPORTED.to_string();
        let (reply, done) = oneshot::channel();
        let sent = Arc::new(AtomicBool::new(false));
        tx.ok_or_else(unsupported)?
            .send(SteerReq {
                text,
                reply,
                sent: sent.clone(),
            })
            .map_err(|_| unsupported())?;
        // The loop skips a request whose `done` is gone, so an unsent one never goes out later.
        match tokio::time::timeout(STEER_WAIT, done).await {
            Ok(Ok(r)) => r,
            _ if sent.load(Ordering::SeqCst) => Err(STEER_UNKNOWN.into()),
            _ => Err(unsupported()),
        }
    }

    /// Slash commands the thread's CLI reported; before its session started (or before
    /// the thread exists), the ones last reported for the agent `instance_id` in `project`.
    /// Blocking: call from `spawn_blocking`.
    pub fn commands(
        &self,
        thread_id: Option<&str>,
        instance_id: &str,
        project: &str,
    ) -> Vec<ThreadCommand> {
        let live =
            thread_id.and_then(|id| self.0.commands.lock().ok().and_then(|m| m.get(id).cloned()));
        live.unwrap_or_else(|| {
            self.with(|i| i.store.cached_commands(instance_id, project))
                .unwrap_or_default()
        })
    }

    fn keep_commands(&self, thread_id: &str, list: Vec<ThreadCommand>) {
        let changed = self.0.commands.lock().is_ok_and(|mut m| {
            let changed = m.get(thread_id) != Some(&list);
            m.insert(thread_id.into(), list.clone());
            changed
        });
        if changed && !list.is_empty() {
            // Off the caller's thread: turn loops and stream readers must not wait on storage.
            let (chat, id) = (self.clone(), thread_id.to_string());
            std::thread::spawn(move || chat.with(|i| i.store.cache_commands(&id, &list)));
        }
    }

    /// The CLI's models with the efforts of each. Agents name them only inside a session, so
    /// they are asked in one of their own: right away when nothing is known yet or `refresh`
    /// is set, otherwise in the background, once per run, for the next start.
    pub async fn cli_models(
        &self,
        cli: &str,
        refresh: bool,
        token: cli::AccessToken,
    ) -> Vec<cli::CliModel> {
        let mut list = cli::models(cli, token).await;
        if let (true, Chat::Acp(agent)) = (list.is_empty(), cli::protocol(cli)) {
            list = self.known_models(cli).await;
            let (chat, id) = (self.clone(), cli.to_string());
            let ask = tokio::spawn(async move { chat.ask_models(&id, &agent, refresh).await });
            if list.is_empty() || refresh {
                // A slower answer is there the next time.
                if let Ok(Ok(asked)) = tokio::time::timeout(MODELS_WAIT, ask).await {
                    list = asked;
                }
            }
        }
        cli::with_default_model(list)
    }

    async fn known_models(&self, cli: &str) -> Vec<cli::CliModel> {
        let (chat, cli) = (self.clone(), cli.to_string());
        let known = tokio::task::spawn_blocking(move || chat.with(|i| i.store.cached_models(&cli)));
        known.await.ok().and_then(Result::ok).unwrap_or_default()
    }

    /// Asks the agent for its models and keeps the answer; one process per CLI at a time.
    async fn ask_models(&self, cli: &str, agent: &Acp, again: bool) -> Vec<cli::CliModel> {
        let Some(asked) = self.0.asked.lock().ok().map(|mut m| {
            let slot = m.entry(cli.to_string()).or_default();
            slot.clone()
        }) else {
            return vec![];
        };
        let mut asked = asked.lock().await;
        let known = self.known_models(cli).await;
        // An agent that named none (not signed in, broken) is not started for every caller.
        if !again && asked.is_some_and(|at| !known.is_empty() || at.elapsed() < MODELS_RETRY) {
            return known;
        }
        let list = self.list_models(cli, agent).await.unwrap_or_default();
        *asked = Some(Instant::now());
        if list.is_empty() {
            return known;
        }
        let (chat, cli, kept) = (self.clone(), cli.to_string(), list.clone());
        let keep = move || chat.with(|i| i.store.cache_models(&cli, &kept));
        let _ = tokio::task::spawn_blocking(keep).await;
        list
    }

    async fn list_models(&self, cli: &str, agent: &Acp) -> Result<Vec<cli::CliModel>, String> {
        let bin = (self.0.hooks.resolve_cli)(cli).ok_or("The CLI is not installed.")?;
        // A folder of its own: the user's projects and home folder may hold their own settings.
        let cwd = self.0.root.join("agent-models");
        tokio::fs::create_dir_all(&cwd)
            .await
            .map_err(|e| e.to_string())?;
        // An agent that knows no read-only access gets no prompt here either.
        let mut spec = agent_spec(agent, bin, Permissions::ReadOnly, cwd.clone());
        if agent.pi_rpc {
            let own = pi::args(&self.0.root, Permissions::ReadOnly, None);
            spec.args.extend(own);
        }
        let p = acp::Params {
            cwd: cwd.to_string_lossy().into_owned(),
            model: cli::DEFAULT_MODEL.into(),
            effort: None,
            permissions: Permissions::ReadOnly,
            agent: *agent,
            prompt: String::new(),
            images: vec![],
            attach_dir: String::new(),
        };
        let session = AcpSession::spawn(&spec, &p, |pid| self.track_group(pid))?;
        let mut rx = session.rx().await;
        let list = acp::models(&session, &mut rx, &p, &cwd.join(format!("{cli}.session"))).await;
        session.kill();
        list
    }

    /// Records the commands a protocol line carries, if any.
    fn tap_commands(
        &self,
        thread_id: &str,
        parse: fn(&serde_json::Value) -> Option<Vec<ThreadCommand>>,
        line: &str,
    ) {
        if line.contains("ommands")
            && let Some(list) = serde_json::from_str(line).ok().and_then(|v| parse(&v))
        {
            self.keep_commands(thread_id, list);
        }
    }

    /// Runs `f` against the opened storage. Blocking: call from `spawn_blocking`.
    pub fn with<T>(&self, f: impl FnOnce(&mut Inner) -> Result<T, String>) -> Result<T, String> {
        let mut guard = self
            .0
            .inner
            .lock()
            .map_err(|_| "Chat storage is unavailable.")?;
        if guard.is_none() {
            let owner = Owner::acquire(self.0.root.clone())?;
            let dir = owner.root.clone();
            let (settings, invalid) = match settings::load(&dir) {
                Loaded::Valid(s) => (s, None),
                Loaded::Invalid(message) => (ChatSettings::default(), Some(message)),
            };
            let store = Store::open(&dir)?;
            *guard = Some(Inner {
                _owner: owner,
                dir,
                settings,
                store,
                invalid,
            });
        }
        let inner = guard.as_mut().expect("initialized above");
        if let Some(message) = &inner.invalid {
            return Err(message.clone());
        }
        f(inner)
    }

    pub fn client(&self) -> Result<reqwest::Client, String> {
        self.0.client.get_or_init(http::client).clone()
    }

    fn active(&self) -> Result<MutexGuard<'_, HashMap<String, Arc<Notify>>>, String> {
        self.0
            .active
            .lock()
            .map_err(|_| "Chat state is unavailable.".into())
    }

    /// Whether a stream of `thread_id` is running.
    pub fn is_active(&self, thread_id: &str) -> Result<bool, String> {
        Ok(self.active()?.contains_key(thread_id))
    }

    /// Tracks a CLI process group until the guard drops.
    fn track_group(&self, pid: Option<u32>) -> GroupGuard {
        if let (Some(pid), Ok(mut g)) = (pid, self.0.groups.lock()) {
            g.insert(pid);
        }
        GroupGuard(self.clone(), pid)
    }

    /// Kills every running CLI group; the host is exiting and tasks will not be dropped.
    pub fn kill_cli_groups(&self) {
        if let Ok(mut g) = self.0.groups.lock() {
            for pid in g.drain() {
                cli::kill_group(Some(pid));
            }
        }
    }

    fn sessions(&self) -> Result<MutexGuard<'_, HashMap<String, Arc<ClaudeSession>>>, String> {
        self.0
            .sessions
            .lock()
            .map_err(|_| "Chat state is unavailable.".into())
    }

    fn codex_sessions(&self) -> Result<MutexGuard<'_, HashMap<String, Arc<CodexSession>>>, String> {
        self.0
            .codex
            .lock()
            .map_err(|_| "Chat state is unavailable.".into())
    }

    fn acp_sessions(&self) -> Result<MutexGuard<'_, HashMap<String, Arc<AcpSession>>>, String> {
        self.0
            .acp
            .lock()
            .map_err(|_| "Chat state is unavailable.".into())
    }

    /// The thread's warm ACP agent, or a new one when it is missing, dead or its settings changed.
    fn live_acp(
        &self,
        thread_id: &str,
        run: &CliJob,
        p: &acp::Params,
    ) -> Result<Arc<AcpSession>, String> {
        let key = session::Key::with(&run.spec, p.key_args());
        let _admit = self.make_room(thread_id)?;
        let mut map = self.acp_sessions()?;
        if let Some(s) = map.get(thread_id) {
            if s.alive() && s.key == key {
                return Ok(s.clone());
            }
            s.kill();
        }
        let s = AcpSession::spawn(&run.spec, p, |pid| self.track_group(pid))?;
        map.insert(thread_id.into(), s.clone());
        drop(map);
        self.start_reaper();
        Ok(s)
    }

    /// Kills an ACP session and forgets it unless a newer one replaced it.
    fn drop_acp(&self, thread_id: &str, s: &Arc<AcpSession>) {
        s.kill();
        if let Ok(mut map) = self.acp_sessions()
            && map.get(thread_id).is_some_and(|c| Arc::ptr_eq(c, s))
        {
            map.remove(thread_id);
        }
    }

    /// The thread's warm Codex app-server, or a new one when it is missing, dead or its settings changed.
    fn live_codex(
        &self,
        thread_id: &str,
        run: &CliJob,
        p: &codex_server::Params,
    ) -> Result<Arc<CodexSession>, String> {
        let key = session::Key::with(&run.spec, p.key_args());
        let _admit = self.make_room(thread_id)?;
        let mut map = self.codex_sessions()?;
        if let Some(s) = map.get(thread_id) {
            if s.alive() && s.key == key {
                return Ok(s.clone());
            }
            s.kill();
        }
        let s = CodexSession::spawn(&run.spec, p, |pid| self.track_group(pid))?;
        map.insert(thread_id.into(), s.clone());
        drop(map);
        self.start_reaper();
        Ok(s)
    }

    /// Kills a Codex session and forgets it unless a newer one replaced it.
    fn drop_codex(&self, thread_id: &str, s: &Arc<CodexSession>) {
        s.kill();
        if let Ok(mut map) = self.codex_sessions()
            && map.get(thread_id).is_some_and(|c| Arc::ptr_eq(c, s))
        {
            map.remove(thread_id);
        }
    }

    /// The thread's warm Claude process, or a new one when it is missing, dead or its settings changed.
    fn live_session(&self, thread_id: &str, run: &CliJob) -> Result<Arc<ClaudeSession>, String> {
        let key = session::Key::new(&run.spec);
        let _admit = self.make_room(thread_id)?;
        let mut map = self.sessions()?;
        if let Some(s) = map.get(thread_id) {
            if s.alive() && s.key == key {
                return Ok(s.clone());
            }
            s.kill();
        }
        let s = ClaudeSession::spawn(
            &run.spec,
            run.session.as_deref(),
            run.resume_at.as_deref(),
            |pid| self.track_group(pid),
        )?;
        map.insert(thread_id.into(), s.clone());
        drop(map);
        self.start_reaper();
        Ok(s)
    }

    /// Kills a session and forgets it unless a newer one replaced it.
    fn drop_session(&self, thread_id: &str, s: &Arc<ClaudeSession>) {
        s.kill();
        if let Ok(mut map) = self.sessions()
            && map.get(thread_id).is_some_and(|c| Arc::ptr_eq(c, s))
        {
            map.remove(thread_id);
        }
    }

    /// Keeps the warm processes of other threads below `max_live`, killing the longest-idle
    /// (or dead) one without a running turn; [`TOO_MANY_LIVE`] when every one is running.
    /// The returned guard must be held until the new process is in its map.
    fn make_room(&self, thread_id: &str) -> Result<MutexGuard<'_, ()>, String> {
        let admit = self
            .0
            .admit
            .lock()
            .map_err(|_| "Chat state is unavailable.")?;
        if self.0.max_live == usize::MAX {
            return Ok(admit);
        }
        // Same order as `reap_idle`.
        let (mut claude, mut codex, mut acp, active) = (
            self.sessions()?,
            self.codex_sessions()?,
            self.acp_sessions()?,
            self.active()?,
        );
        loop {
            let (mut count, mut oldest) = (0, None::<(Duration, u8, String)>);
            let mut see = |kind: u8, id: &String, w: &session::Wire| {
                // This thread's own process is reused or replaced, so it does not count.
                if id == thread_id {
                    return;
                }
                count += 1;
                let idle = if w.alive() { w.idle() } else { Duration::MAX };
                if !active.contains_key(id) && oldest.as_ref().is_none_or(|o| idle > o.0) {
                    oldest = Some((idle, kind, id.clone()));
                }
            };
            claude.iter().for_each(|(id, s)| see(0, id, s));
            codex.iter().for_each(|(id, s)| see(1, id, s));
            acp.iter().for_each(|(id, s)| see(2, id, s));
            if count < self.0.max_live {
                return Ok(admit);
            }
            let (_, kind, id) = oldest.ok_or(TOO_MANY_LIVE)?;
            match kind {
                0 => claude.remove(&id).map(|s| s.kill()),
                1 => codex.remove(&id).map(|s| s.kill()),
                _ => acp.remove(&id).map(|s| s.kill()),
            };
        }
    }

    /// Threads with a warm CLI process, running or idle.
    pub fn warm_threads(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        if let (Ok(c), Ok(x), Ok(a)) = (self.sessions(), self.codex_sessions(), self.acp_sessions())
        {
            ids.extend(c.keys().chain(x.keys()).chain(a.keys()).cloned());
        }
        ids
    }

    /// Kills the thread's warm session, e.g. after the thread was deleted.
    pub fn forget_session(&self, thread_id: &str) {
        if let Ok(mut m) = self.0.commands.lock() {
            m.remove(thread_id);
        }
        if let Some(s) = self.sessions().ok().and_then(|mut m| m.remove(thread_id)) {
            s.kill();
        }
        if let Some(s) = self
            .codex_sessions()
            .ok()
            .and_then(|mut m| m.remove(thread_id))
        {
            s.kill();
        }
        if let Some(s) = self
            .acp_sessions()
            .ok()
            .and_then(|mut m| m.remove(thread_id))
        {
            s.kill();
        }
    }

    /// Unified diff of one file of a turn. Only files recorded for the turn are allowed.
    /// Blocking: call from `spawn_blocking`.
    pub fn turn_diff(
        &self,
        thread_id: &str,
        message_id: &str,
        path: &str,
    ) -> Result<String, String> {
        let (cwd, cp) = self.turn_context(thread_id, message_id)?;
        if !cp.changes.files.iter().any(|f| f.path == path) {
            return Err("That file is not part of this turn.".into());
        }
        checkpoint::file_diff(Some(&self.0.root), &cwd, &cp.before, &cp.after, path)
    }

    /// Restores the files a turn changed and marks it undone; returns the report
    /// and the new thread revision. Blocking: call from `spawn_blocking`.
    pub fn turn_undo(
        &self,
        thread_id: &str,
        message_id: &str,
        paths: Option<Vec<String>>,
    ) -> Result<(UndoReport, u64), String> {
        // Registered as active for the whole undo, so a send is refused meanwhile.
        let _guard = {
            let mut active = self.active()?;
            if active.contains_key(thread_id) {
                return Err("Stop the reply before undoing.".into());
            }
            let stop = Arc::new(Notify::new());
            active.insert(thread_id.into(), stop.clone());
            ActiveGuard {
                chat: self.clone(),
                thread_id: thread_id.into(),
                stop,
            }
        };
        let (cwd, cp) = self.turn_context(thread_id, message_id)?;
        if cp.changes.undone {
            return Err("This turn was already undone.".into());
        }
        if let Some(paths) = &paths
            && let Some(bad) = paths
                .iter()
                .find(|p| !cp.changes.files.iter().any(|f| f.path == **p))
        {
            return Err(format!("{bad} is not part of this turn."));
        }
        let report = checkpoint::undo(
            Some(&self.0.root),
            &cwd,
            &cp.before,
            &cp.after,
            paths.as_deref(),
        )?;
        let revision = if report.restored.is_empty() {
            self.with(|i| Ok(i.store.thread(thread_id)?.revision))?
        } else {
            self.with(|i| {
                i.store
                    .mark_undone(thread_id, message_id, &report.restored, paths.is_none())
            })?
        };
        Ok((report, revision))
    }

    /// Rewinds a thread to just before one of its user messages: optionally
    /// restores the files later replies changed (newest first), deletes the
    /// message and everything after it, and kills the warm session so the next
    /// send resumes the agent at that point. Blocking: call from `spawn_blocking`.
    pub fn rewind(&self, req: &ThreadRewind) -> Result<RewindReport, String> {
        // Registered as active for the whole rewind, so a send is refused meanwhile.
        let _guard = {
            let mut active = self.active()?;
            if active.contains_key(&req.thread_id) {
                return Err("Stop the reply before editing a message.".into());
            }
            let stop = Arc::new(Notify::new());
            active.insert(req.thread_id.clone(), stop.clone());
            ActiveGuard {
                chat: self.clone(),
                thread_id: req.thread_id.clone(),
                stop,
            }
        };
        let (thread, cli, later) = self.with(|i| {
            let thread = i.store.thread(&req.thread_id)?;
            if thread.revision != req.expected_revision {
                return Err("This thread changed in another view. Reload and try again.".into());
            }
            let cli = i
                .settings
                .cli_providers
                .iter()
                .find(|p| p.instance_id == thread.instance_id)
                .map(|p| p.cli.clone());
            let later = if req.restore_files {
                i.store.later_checkpoints(&req.thread_id, &req.message_id)?
            } else {
                Vec::new()
            };
            Ok((thread, cli, later))
        })?;
        let mut report = UndoReport::default();
        if let Some(cwd) = thread.cwd.as_deref().filter(|_| !later.is_empty()) {
            let cwd = std::path::Path::new(cwd);
            for (_, cp) in &later {
                match checkpoint::undo(Some(&self.0.root), cwd, &cp.before, &cp.after, None) {
                    Ok(r) => {
                        report.restored.extend(r.restored);
                        report.skipped.extend(r.skipped);
                    }
                    Err(_) => report
                        .skipped
                        .extend(cp.changes.files.iter().map(|f| f.path.clone())),
                }
            }
        }
        let rewound = self.with(|i| i.store.rewind(req, cli.as_deref()))?;
        self.forget_session(&req.thread_id);
        if let Some(cwd) = thread.cwd.as_deref() {
            for id in &rewound.removed {
                let _ = checkpoint::remove_refs(
                    Some(&self.0.root),
                    std::path::Path::new(cwd),
                    &format!("refs/lomi/chat/{}/{id}/", req.thread_id),
                );
            }
        }
        report.restored.sort();
        report.restored.dedup();
        report.skipped.sort();
        report.skipped.dedup();
        report.skipped.retain(|p| !report.restored.contains(p));
        Ok(RewindReport {
            thread: rewound.thread,
            restored: report.restored,
            skipped: report.skipped,
            context: rewound.context,
        })
    }

    fn turn_context(
        &self,
        thread_id: &str,
        message_id: &str,
    ) -> Result<(std::path::PathBuf, Checkpoint), String> {
        self.with(|i| {
            let cwd = i
                .store
                .thread(thread_id)?
                .cwd
                .ok_or("This thread has no folder.")?;
            Ok((cwd.into(), i.store.turn_checkpoint(thread_id, message_id)?))
        })
    }

    /// Deletes the checkpoint refs of a deleted thread; best effort.
    /// Blocking: call from `spawn_blocking`.
    pub fn remove_checkpoints(&self, thread_id: &str, cwd: Option<&str>) {
        if let Some(cwd) = cwd {
            let _ = checkpoint::remove_refs(
                Some(&self.0.root),
                std::path::Path::new(cwd),
                &format!("refs/lomi/chat/{thread_id}/"),
            );
        }
    }

    /// Kills idle or dead sessions of threads without a running turn; the reaper calls it
    /// every 30 s with the 10-minute idle limit.
    pub fn reap_idle(&self, max: Duration) {
        let (Ok(mut map), Ok(mut codex), Ok(mut acp), Ok(active)) = (
            self.sessions(),
            self.codex_sessions(),
            self.acp_sessions(),
            self.active(),
        ) else {
            return;
        };
        let keep = |id: &String, w: &session::Wire| {
            let keep = active.contains_key(id) || (w.alive() && w.idle() < max);
            if !keep {
                w.kill();
            }
            keep
        };
        map.retain(|id, s| keep(id, s));
        codex.retain(|id, s| keep(id, s));
        acp.retain(|id, s| keep(id, s));
    }

    /// Kills sessions of deleted threads. Blocking: reads the store.
    fn reap_deleted(&self) {
        let ids: Vec<String> = match (
            self.sessions(),
            self.codex_sessions(),
            self.acp_sessions(),
            self.active(),
        ) {
            (Ok(map), Ok(codex), Ok(acp), Ok(active)) => map
                .keys()
                .chain(codex.keys())
                .chain(acp.keys())
                .filter(|id| !active.contains_key(*id))
                .cloned()
                .collect(),
            _ => return,
        };
        let gone = self.with(|i| {
            Ok(ids
                .into_iter()
                .filter(|id| i.store.thread(id).is_err_and(|e| e == GONE))
                .collect::<Vec<_>>())
        });
        if let Ok(gone) = gone {
            for id in gone {
                self.forget_session(&id);
            }
        }
    }

    /// Starts the single background reaper on first use. Needs a Tokio runtime.
    fn start_reaper(&self) {
        if self.0.reaper.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(REAP_EVERY).await;
                let Some(shared) = weak.upgrade() else { break };
                let engine = Engine(shared);
                engine.reap_idle(SESSION_IDLE);
                let _ = blocking(move || {
                    engine.reap_deleted();
                    Ok(())
                })
                .await;
            }
        });
    }

    /// Answers a pending question of a running turn; `None` declines it.
    pub fn answer(
        &self,
        thread_id: &str,
        request_id: &str,
        answers: Option<HashMap<String, Vec<String>>>,
    ) -> Result<(), String> {
        let claude = self.sessions()?.get(thread_id).cloned();
        if let Some(s) = claude {
            return s.answer(request_id, answers);
        }
        let codex = self
            .codex_sessions()?
            .get(thread_id)
            .cloned()
            .ok_or(session::NOT_PENDING)?;
        codex.answer(request_id, answers)
    }

    /// Answers a pending tool-permission prompt of a running turn.
    pub fn respond(
        &self,
        thread_id: &str,
        request_id: &str,
        decision: Decision,
    ) -> Result<(), String> {
        let claude = self.sessions()?.get(thread_id).cloned();
        if let Some(s) = claude {
            return s.respond(request_id, decision);
        }
        let codex = self.codex_sessions()?.get(thread_id).cloned();
        if let Some(s) = codex {
            return s.respond(request_id, decision);
        }
        let s = self
            .acp_sessions()?
            .get(thread_id)
            .cloned()
            .ok_or(session::NOT_PENDING)?;
        s.respond(request_id, decision)
    }

    fn notify(&self, revision: u64, thread_id: &str) {
        (self.0.hooks.threads_changed)(revision, thread_id);
        for w in self.watchers() {
            (w.0)(revision, thread_id);
        }
    }

    /// Stops a running stream, or marks leftover in-flight rows interrupted.
    /// Blocking: call from `spawn_blocking`.
    pub fn stop(&self, thread_id: &str) -> Result<(), String> {
        let changed = self.with(|i| {
            if let Some(token) = self.active()?.get(thread_id) {
                token.notify_one();
                return Ok(false);
            }
            i.store.interrupt_inflight(thread_id, true)
        })?;
        if changed {
            self.notify(0, thread_id);
        }
        Ok(())
    }

    /// Validates and commits a send; a new one then streams in the background into
    /// `sink`. Must run inside a Tokio runtime.
    pub async fn send(
        &self,
        request: ThreadSend,
        sink: Arc<dyn EventSink>,
    ) -> Result<ThreadSendAccepted, String> {
        let engine = self.clone();
        let (accepted, job) = blocking(move || {
            valid_operation(&request.operation_id)?;
            settings::valid_model_id(&request.model)?;
            engine.with(|i| engine.begin(i, &request))
        })
        .await?;
        if let Some(job) = job {
            if job.switched {
                // The previous agent's warm process belongs to the old session.
                self.forget_session(&accepted.thread.thread_id);
            }
            self.notify(accepted.thread.revision, &accepted.thread.thread_id);
            tokio::spawn(run_stream(self.clone(), job, sink));
        }
        Ok(accepted)
    }

    fn begin(
        &self,
        i: &mut Inner,
        request: &ThreadSend,
    ) -> Result<(ThreadSendAccepted, Option<Job>), String> {
        let Inner {
            settings, store, ..
        } = i;
        let mut provider = None;
        let mut switched = false;
        let begin =
            store.send_begin(request, settings.behavior.system_instructions.len(), |t| {
                // An undo holds the thread's active entry.
                if self.is_active(&t.thread_id)? {
                    return Err("This thread is already waiting for a response.".into());
                }
                provider = Some(match t.kind {
                    ThreadKind::Api => {
                        let p = settings
                            .api_providers
                            .iter()
                            .find(|p| p.instance_id == request.instance_id)
                            .ok_or("Unknown API provider.")?;
                        if !p.enabled {
                            return Err("This provider is disabled.".into());
                        }
                        if !p.api_key_set && p.kind != ApiKind::OpenaiCompatible {
                            return Err("This provider has no API key.".into());
                        }
                        Provider::Api(p.clone())
                    }
                    ThreadKind::Cli => {
                        let p = settings
                            .cli_providers
                            .iter()
                            .find(|p| p.instance_id == request.instance_id)
                            .ok_or("Unknown CLI provider.")?;
                        switched = p.instance_id != t.instance_id;
                        if !p.enabled {
                            return Err("This provider is disabled.".into());
                        }
                        cli::valid_model(&request.model)?;
                        cli::check_access(&p.cli, t.permissions)?;
                        if t.cwd
                            .as_deref()
                            .is_some_and(|c| !std::path::Path::new(c).is_dir())
                        {
                            return Err("The project folder no longer exists.".into());
                        }
                        let bin = (self.0.hooks.resolve_cli)(&p.cli).ok_or(
                            "This CLI is not installed. Install it or remove the provider.",
                        )?;
                        Provider::Cli(p.cli.clone(), bin)
                    }
                });
                Ok(())
            })?;
        Ok(match begin {
            SendBegin::Replay(a) => (a, None),
            SendBegin::New(a, context) => {
                let target = match provider.expect("checked during begin") {
                    Provider::Api(provider) => Target::Api(ApiJob {
                        provider,
                        max_tokens: settings.behavior.max_output_tokens,
                        context,
                        attachments_dir: store.attachments_dir(),
                    }),
                    Provider::Cli(id, bin) => {
                        if switched {
                            // Another CLI takes the chat over: it starts its own session and
                            // receives the conversation so far as text.
                            store.set_native_session(&a.thread.thread_id, None)?;
                            store.set_pending_rewind(
                                &a.thread.thread_id,
                                Some(&PendingRewind::Replay),
                            )?;
                        }
                        let session = store
                            .native_session(&a.thread.thread_id)?
                            .filter(|s| cli::valid_session(s));
                        let rewind = match store.pending_rewind(&a.thread.thread_id)? {
                            Some(p) => Some((
                                p,
                                replay_text(&store.transcript(&a.thread.thread_id, a.user.seq)?),
                            )),
                            None => None,
                        };
                        // The CLI may read this thread's files only, not the shared folder of
                        // every thread and workspace.
                        let attach_dir =
                            store.link_for_thread(&a.thread.thread_id, &a.user.attachments)?;
                        Target::Cli(Box::new(cli_job(
                            &id,
                            bin,
                            &a,
                            &attach_dir,
                            session,
                            &settings.behavior.system_instructions,
                            self.0.restricted,
                            rewind,
                        )))
                    }
                };
                // Registered under the storage lock so stop/delete never see a started send as stuck.
                let guard = ActiveGuard::new(self, a.thread.thread_id.clone())?;
                let steerable =
                    matches!(&target, Target::Cli(c) if c.live.is_some() || c.codex.is_some());
                let (steer_tx, steer_rx) = unbounded_channel();
                let live = Arc::new(Mutex::new(LiveTurn {
                    message_id: a.assistant.message_id.clone(),
                    seq: 0,
                    content: String::new(),
                    activity: Vec::new(),
                    waiting: false,
                    sinks: Vec::new(),
                    done: false,
                    steer: steerable.then_some(steer_tx),
                }));
                self.0
                    .live
                    .lock()
                    .map_err(|_| "Chat state is unavailable.")?
                    .insert(a.thread.thread_id.clone(), live.clone());
                let checkpoint_cwd = (matches!(target, Target::Cli(_))
                    && a.thread.permissions != Permissions::ReadOnly)
                    .then(|| a.thread.cwd.as_deref().map(std::path::PathBuf::from))
                    .flatten();
                let job = Job {
                    thread_id: a.thread.thread_id.clone(),
                    message_id: a.assistant.message_id.clone(),
                    model: request.model.clone(),
                    system: settings.behavior.system_instructions.clone(),
                    target,
                    guard,
                    checkpoint_cwd,
                    live,
                    steer_rx: Mutex::new(Some(steer_rx)),
                    notices: Mutex::new(Vec::new()),
                    switched,
                };
                (a, Some(job))
            }
        })
    }
}

/// Result of [`Engine::rewind`].
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RewindReport {
    pub thread: ThreadSummary,
    pub restored: Vec<String>,
    pub skipped: Vec<String>,
    pub context: RewindContext,
}

struct GroupGuard(Engine, Option<u32>);

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let (Some(pid), Ok(mut g)) = (self.1, self.0.0.groups.lock()) {
            g.remove(&pid);
        }
    }
}

/// Registers a running stream's stop token; dropping it (also on panic) removes the entry.
struct ActiveGuard {
    chat: Engine,
    thread_id: String,
    stop: Arc<Notify>,
}

impl ActiveGuard {
    fn new(chat: &Engine, thread_id: String) -> Result<Self, String> {
        let stop = Arc::new(Notify::new());
        chat.active()?.insert(thread_id.clone(), stop.clone());
        chat.emit_status(&thread_id, RunState::Running);
        Ok(Self {
            chat: chat.clone(),
            thread_id,
            stop,
        })
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.chat.active() {
            // A newer stream of the same thread may have replaced the entry.
            if active
                .get(&self.thread_id)
                .is_some_and(|s| Arc::ptr_eq(s, &self.stop))
            {
                active.remove(&self.thread_id);
                if let Ok(mut live) = self.chat.0.live.lock() {
                    live.remove(&self.thread_id);
                }
                drop(active);
                self.chat.emit_status(&self.thread_id, RunState::Idle);
            }
        }
    }
}

struct ApiJob {
    provider: ApiProvider,
    max_tokens: Option<u32>,
    context: Vec<Turn>,
    attachments_dir: std::path::PathBuf,
}

struct CliJob {
    cli: String,
    spec: cli::Spec,
    /// Session the CLI was resumed from, if any.
    session: Option<String>,
    /// Prompt of a turn run on the thread's persistent process (`spec` is then its argv).
    live: Option<String>,
    permissions: Permissions,
    /// Turn of a thread on the persistent Codex app-server (`spec` is then `app-server`).
    codex: Option<codex_server::Params>,
    /// Turn of a thread on the persistent ACP agent (`spec` is then `acp`).
    acp: Option<Box<acp::Params>>,
    /// Claude: resume only up to this assistant message (a pending rewind).
    resume_at: Option<String>,
    /// Codex: `thread/revert` before this turn after resuming (a pending rewind).
    revert_before: Option<String>,
    /// Codex: the prompt with the kept conversation, sent when the revert fails.
    replay: Option<String>,
    /// A rewind is pending; a turn that produced output settles it.
    rewinding: bool,
}

enum Target {
    Api(ApiJob),
    Cli(Box<CliJob>),
}

struct Job {
    thread_id: String,
    message_id: String,
    model: String,
    system: String,
    target: Target,
    guard: ActiveGuard,
    /// Folder to checkpoint around the turn: CLI threads that may edit files.
    checkpoint_cwd: Option<std::path::PathBuf>,
    /// Memory mirror of the turn served by [`Engine::live`].
    live: Arc<Mutex<LiveTurn>>,
    /// Steering messages for the turn loop, which takes the receiver once.
    steer_rx: Mutex<Option<UnboundedReceiver<SteerReq>>>,
    /// The send moved a CLI thread to another CLI.
    switched: bool,
    /// Notices raised before the stream starts; the first `Acc` of the turn emits them.
    notices: Mutex<Vec<Activity>>,
}

/// Provider state a send needs, captured under the storage lock.
enum Provider {
    Api(ApiProvider),
    Cli(String, std::path::PathBuf),
}

/// How long a caller waits for an agent to name its models.
const MODELS_WAIT: Duration = Duration::from_secs(30);
/// How soon an agent that named no models is asked again on its own.
const MODELS_RETRY: Duration = Duration::from_secs(60);

/// The process of an ACP agent held to `permissions`.
fn agent_spec(agent: &Acp, bin: PathBuf, permissions: Permissions, cwd: PathBuf) -> cli::Spec {
    let held = match permissions {
        Permissions::ReadOnly => agent.read_only_args,
        Permissions::Edit => agent.edit_args,
        Permissions::Full => &[],
    };
    cli::Spec {
        // The agent of some CLIs is a second program next to the command.
        bin: match agent.program {
            Some(program) => bin.with_file_name(program),
            None => bin,
        },
        args: held
            .iter()
            .chain(agent.args)
            .map(|a| a.to_string())
            .collect(),
        stdin: None,
        interactive: true,
        cwd,
        env: agent.ask_env.filter(|_| permissions != Permissions::Full),
    }
}

#[allow(clippy::too_many_arguments)]
/// Builds the argv and working directory of a CLI send; a thread without a directory uses home.
fn cli_job(
    cli_id: &str,
    bin: std::path::PathBuf,
    accepted: &ThreadSendAccepted,
    files_dir: &std::path::Path,
    session: Option<String>,
    system: &str,
    restricted: bool,
    rewind: Option<(PendingRewind, String)>,
) -> CliJob {
    let (thread, files) = (&accepted.thread, &accepted.user.attachments);
    // `--restricted` skips the user's own CLAUDE.md, so it travels with the instructions
    // (owner decision, audit 2026-12 D3-2).
    let with_user;
    let user_md = (cli_id == "claude" && restricted && thread.permissions == Permissions::ReadOnly)
        .then(cli::user_claude_md)
        .flatten();
    let system = match user_md {
        Some(md) if system.trim().is_empty() => {
            with_user = md;
            with_user.as_str()
        }
        Some(md) => {
            with_user = format!("{system}\n\n{md}");
            with_user.as_str()
        }
        None => system,
    };
    let cwd = thread
        .cwd
        .as_deref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(crate::home);
    let path = |a: &Attachment| {
        attachments::path(files_dir, a)
            .to_string_lossy()
            .into_owned()
    };
    let listed: Vec<(String, String)> = files.iter().map(|a| (path(a), a.name.clone())).collect();
    let images: Vec<String> = files
        .iter()
        .filter(|a| a.kind == Kind::Image)
        .map(path)
        .collect();
    let mut prompt = cli::attach_prompt(&accepted.user.content, &listed);
    let attach_dir = files_dir.to_string_lossy();
    let protocol = cli::protocol(cli_id);
    let live = protocol == Chat::Claude;
    let server = protocol == Chat::Codex;
    let agent = match protocol {
        Chat::Acp(agent) => Some(agent),
        _ => None,
    };
    let rewinding = rewind.is_some();
    let (mut resume_at, mut revert_before, mut replay) = (None, None, None);
    let mut session = session;
    match rewind {
        Some((PendingRewind::ClaudeAt(at), _)) if live && session.is_some() => resume_at = Some(at),
        Some((PendingRewind::CodexBefore(turn), history)) if server && session.is_some() => {
            revert_before = Some(turn);
            replay = Some(format!("{history}{prompt}"));
        }
        // Other paths cannot rewind a native session: a new one gets the history as text.
        Some((_, history)) => {
            session = None;
            prompt = format!("{history}{prompt}");
        }
        None => {}
    }
    let inv = cli::Invocation {
        cli: cli_id,
        model: &accepted.user.model,
        cwd: &cwd.to_string_lossy(),
        session: session.as_deref(),
        system,
        prompt: &prompt,
        agent_file: None,
        permissions: thread.permissions,
        effort: thread.effort.as_deref(),
        // A persistent process always gets the folder so later attachments need no restart.
        attach_dir: (live || !files.is_empty()).then_some(&*attach_dir),
        images: &images,
        restricted,
    };
    let (args, stdin) = if live {
        (cli::claude_session_argv(&inv), None)
    } else if server {
        (cli::codex_server_argv(inv.permissions), None)
    } else if agent.is_some() {
        (vec![], None)
    } else {
        cli::argv(&inv)
    };
    let codex = server.then(|| codex_server::Params {
        cwd: inv.cwd.into(),
        model: (inv.model != cli::DEFAULT_MODEL).then(|| inv.model.into()),
        effort: inv.effort.map(Into::into),
        permissions: inv.permissions,
        system: system.into(),
        prompt: prompt.clone(),
        images: images.clone(),
        compact: !rewinding && files.is_empty() && accepted.user.content.trim() == "/compact",
    });
    let acp = agent.map(|agent| {
        Box::new(acp::Params {
            cwd: inv.cwd.into(),
            model: inv.model.into(),
            effort: inv.effort.map(Into::into).or_else(|| {
                let config = (cli_id == "kimi").then(cli::kimi_config).flatten()?;
                cli::kimi_default_effort(&config, inv.model)
            }),
            permissions: inv.permissions,
            agent,
            prompt: prompt.clone(),
            images: images.clone(),
            attach_dir: attach_dir.clone().into_owned(),
        })
    });
    CliJob {
        cli: cli_id.into(),
        spec: match &agent {
            Some(agent) => {
                let mut spec = agent_spec(agent, bin, thread.permissions, cwd);
                if agent.pi_rpc {
                    // Named from the first turn on, so the next one finds the same process.
                    let id = session.clone().or_else(|| store::new_id().ok());
                    let root = files_dir.parent().unwrap_or(files_dir);
                    spec.args
                        .extend(pi::args(root, thread.permissions, id.as_deref()));
                }
                spec
            }
            None => cli::Spec {
                bin,
                args,
                stdin,
                interactive: live || server,
                cwd,
                env: None,
            },
        },
        session,
        codex,
        acp,
        live: live.then_some(prompt),
        permissions: thread.permissions,
        resume_at,
        revert_before,
        replay,
        rewinding,
    }
}

/// What a CLI turn learned about its native session.
#[derive(Default)]
struct Seen {
    /// Session or thread id to resume next time.
    session: Option<String>,
    /// End of this reply in the agent's history (Claude message uuid, Codex turn id).
    turn: Option<String>,
}

/// Text that gives a new agent session the kept conversation of a rewound thread.
/// Bounded: the newest messages are kept and each is cut at `PER_MESSAGE` chars.
fn replay_text(messages: &[(Role, String)]) -> String {
    const TOTAL: usize = 60_000;
    const PER_MESSAGE: usize = 8_000;
    let mut parts = Vec::new();
    let mut used = 0;
    for (role, content) in messages.iter().rev() {
        let mut text: String = content.chars().take(PER_MESSAGE).collect();
        if text.len() < content.len() {
            text.push_str(" […]");
        }
        let who = if *role == Role::User {
            "User"
        } else {
            "Assistant"
        };
        let part = format!("{who}: {text}\n\n");
        if used + part.len() > TOTAL {
            break;
        }
        used += part.len();
        parts.push(part);
    }
    if parts.is_empty() {
        return String::new();
    }
    parts.reverse();
    format!(
        "<earlier-conversation>\nThis chat was rewound and continues in a new session. The conversation so far, for context:\n\n{}</earlier-conversation>\n\n",
        parts.concat()
    )
}

#[derive(Clone)]
struct Outcome {
    state: MessageState,
    content: String,
    stream_seq: u64,
    stop_reason: Option<String>,
    error: Option<String>,
    activity: Vec<Activity>,
    usage: Option<Usage>,
    /// The native session could not be spawned, resumed or handshaken (its stored id is stale).
    start_failed: bool,
}

impl Outcome {
    /// Failure before any stream state exists.
    fn failed(message: String, content: String, stream_seq: u64) -> Self {
        Self {
            start_failed: true,
            state: MessageState::Failed,
            content,
            stream_seq,
            stop_reason: None,
            error: Some(message),
            activity: Vec::new(),
            usage: None,
        }
    }
}

/// Visible note for a response the provider cut off at its output limit.
fn truncation_note(reason: Option<&str>) -> Option<&'static str> {
    matches!(reason, Some("length" | "max_tokens")).then_some(NOTE_LIMIT)
}

/// Retries the final commit, then falls back to a minimal state update so the
/// row can never stay in flight.
async fn commit_outcome(
    chat: &Engine,
    job: &Job,
    outcome: &Outcome,
    checkpoint: Option<&Checkpoint>,
) -> Result<(ThreadSummary, ThreadMessage), String> {
    for attempt in 0..3u64 {
        let (chat, o) = (chat.clone(), outcome.clone());
        let checkpoint = checkpoint.cloned();
        let (thread_id, message_id) = (job.thread_id.clone(), job.message_id.clone());
        let result = blocking(move || {
            chat.with(|i| {
                i.store.finish(
                    &thread_id,
                    &message_id,
                    &Finish {
                        state: o.state,
                        content: &o.content,
                        stream_seq: o.stream_seq,
                        stop_reason: o.stop_reason.as_deref(),
                        error: o.error.as_deref(),
                        activity: &o.activity,
                        usage: o.usage.as_ref(),
                        checkpoint: checkpoint.as_ref(),
                    },
                )
            })
        })
        .await;
        if let Ok(done) = result {
            return Ok(done);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200 * (attempt + 1))).await;
    }
    let chat = chat.clone();
    let (thread_id, message_id) = (job.thread_id.clone(), job.message_id.clone());
    blocking(move || chat.with(|i| i.store.finish_minimal(&thread_id, &message_id))).await
}

async fn run_stream(chat: Engine, job: Job, sink: Arc<dyn EventSink>) {
    let stop = job.guard.stop.clone();
    // A stop during the checkpoint ends the turn before the CLI is started.
    let early = tokio::select! {
        p = capture_before(&chat, &job) => Some(p),
        _ = stop.notified() => None,
    };
    let (outcome, checkpoint) = match early {
        None => (stopped_outcome(Acc::new()), None),
        Some(pending) => {
            let pending = match pending {
                Ok(p) => p,
                Err(reason) => {
                    if let Ok(mut n) = job.notices.lock() {
                        n.push(notice("checkpoint_unavailable", Some(reason)));
                    }
                    None
                }
            };
            let mut outcome = stream(&chat, &job, &*sink, &stop).await;
            // A failure before the first `Acc` leaves the notices unsent; keep them in the stored reply.
            let unsent = job.notices.lock().map(|mut n| std::mem::take(&mut *n));
            outcome.activity.splice(0..0, unsent.unwrap_or_default());
            close_activities(&mut outcome.activity);
            let checkpoint = match pending {
                Some(p) => capture_after(p, edited_paths(&outcome.activity)).await,
                None => None,
            };
            (outcome, checkpoint)
        }
    };
    let finished = commit_outcome(&chat, &job, &outcome, checkpoint.as_ref()).await;
    // The entry is removed on every path, including panics, when `job` drops.
    drop(job.guard);
    // Attached sinks get the final event under the live lock, so none attaches after it.
    let mut last = job.live.lock().unwrap_or_else(|e| e.into_inner());
    last.done = true;
    let attached = std::mem::take(&mut last.sinks);
    drop(last);
    // A failed commit still ends the stream: report what the store can still tell.
    let finished = finished.or_else(|_| {
        let thread = chat.with(|i| i.store.thread(&job.thread_id))?;
        let mut message = chat
            .with(|i| i.store.last_message(&job.thread_id))?
            .filter(|l| l.message_id == job.message_id)
            .ok_or_else(|| "gone".to_string())?;
        message.state = MessageState::Interrupted;
        message.content = outcome.content.clone();
        message.error = Some("The response could not be saved.".into());
        Ok::<_, String>((thread, message))
    });
    if let Ok((thread, message)) = finished {
        let event = ThreadStreamEvent::Final {
            thread: thread.clone(),
            message,
        };
        for s in attached {
            s.try_send(event.clone());
        }
        sink.send(event);
        chat.notify(thread.revision, &thread.thread_id);
    }
}

/// A turn's "before" checkpoint, taken when the turn starts.
struct PendingCheckpoint {
    /// The engine's data directory; checkpoint shadows live below it.
    root: std::path::PathBuf,
    cwd: std::path::PathBuf,
    /// `refs/lomi/chat/<thread>/<message>`; holds the `before` and `after` refs.
    prefix: String,
    before: String,
}

/// Upper bound of one checkpoint operation; a slower repository gets no checkpoint this turn.
const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(20);

/// Runs blocking `work` for at most `limit`. A result that arrives after the
/// deadline (or after the caller gave up) is handed to `discard` instead.
async fn bounded<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
    discard: impl FnOnce(T) + Send + 'static,
) -> Option<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        if let Err(late) = tx.send(work()) {
            discard(late);
        }
    });
    tokio::time::timeout(limit, rx).await.ok()?.ok()
}

/// Records the folder state before a turn. Any failure only skips checkpoints.
/// The folder may also be edited by the user or other chats during the turn;
/// that is accepted (the diff can include those edits) and `undo` skips files
/// changed after the turn.
/// `Ok(None)` when no checkpoint applies; `Err(reason)` when one failed or timed out.
async fn capture_before(chat: &Engine, job: &Job) -> Result<Option<PendingCheckpoint>, String> {
    let Some(cwd) = job.checkpoint_cwd.clone() else {
        return Ok(None);
    };
    let prefix = format!("refs/lomi/chat/{}/{}", job.thread_id, job.message_id);
    let reference = format!("{prefix}/before");
    let (dir, late_dir, late_prefix) = (cwd.clone(), cwd.clone(), prefix.clone());
    let (root, late_root) = (chat.0.root.clone(), chat.0.root.clone());
    let before = bounded(
        CHECKPOINT_TIMEOUT,
        move || checkpoint::capture(Some(&root), &dir, &reference),
        // The turn went on without it: drop the ref the late capture just wrote.
        move |late| {
            if matches!(late, Ok(Some(_))) {
                let _ = checkpoint::remove_refs(Some(&late_root), &late_dir, &late_prefix);
            }
        },
    )
    .await
    .ok_or("The snapshot timed out.")?;
    match before? {
        Some(before) => Ok(Some(PendingCheckpoint {
            root: chat.0.root.clone(),
            cwd,
            prefix,
            before,
        })),
        // Not a Git work tree (or one with content filters): the normal case, not worth a notice.
        None => Ok(None),
    }
}

/// System note shown in the reply; `title` is a stable key the UI translates.
fn notice(title: &str, detail: Option<String>) -> Activity {
    let mut a = Activity {
        id: format!("notice:{title}"),
        kind: ActivityKind::Notice,
        title: title.into(),
        status: ActivityStatus::Completed,
        at: 0,
        detail,
        diff: None,
        approval: None,
        question: None,
    };
    a.clamp();
    a
}

/// Tells the user the native session could not be resumed and a new one began.
fn context_reset(acc: &mut Acc, job: &Job, sink: &dyn EventSink, error: Option<String>) {
    if let Some(e) = error {
        let detail = http::redact(&e, None);
        acc.upsert(&job.message_id, sink, notice("context_reset", Some(detail)));
    }
}

/// Paths the turn's edit activities name: diff paths plus the titles of edit
/// activities (Codex lists its changed files there, comma separated).
fn edited_paths(activity: &[Activity]) -> Vec<String> {
    let mut out = Vec::new();
    for a in activity {
        if let Some(d) = &a.diff {
            out.push(d.path.clone());
        }
        if a.kind == ActivityKind::Edit {
            out.extend(a.title.split(", ").map(str::to_string));
        }
    }
    out
}

/// Records the state after the turn and its changed files; `None` (refs
/// removed) when nothing changed, git failed or it took too long.
async fn capture_after(p: PendingCheckpoint, edited: Vec<String>) -> Option<Checkpoint> {
    let (late_cwd, late_prefix, late_root) = (p.cwd.clone(), p.prefix.clone(), p.root.clone());
    bounded(
        CHECKPOINT_TIMEOUT,
        move || {
            let done = checkpoint::capture(Some(&p.root), &p.cwd, &format!("{}/after", p.prefix))
                .and_then(|after| match after {
                    Some(after) => checkpoint::changes(Some(&p.root), &p.cwd, &p.before, &after)
                        .map(|f| (after, f)),
                    None => Ok((String::new(), Vec::new())),
                });
            match done {
                Ok((after, mut files)) if !files.is_empty() => {
                    checkpoint::mark_agent(Some(&p.root), &p.cwd, &mut files, &edited);
                    Some(Checkpoint {
                        before: p.before,
                        after,
                        changes: TurnChanges {
                            files,
                            undone: false,
                        },
                    })
                }
                _ => {
                    let _ = checkpoint::remove_refs(Some(&p.root), &p.cwd, &p.prefix);
                    None
                }
            }
        },
        // Too late to be used: remove the refs, `before` included.
        move |_| {
            let _ = checkpoint::remove_refs(Some(&late_root), &late_cwd, &late_prefix);
        },
    )
    .await
    .flatten()
}

/// A finished turn has nothing still running or awaiting an answer.
fn close_activities(activity: &mut [Activity]) {
    for a in activity {
        if let Some(p) = a
            .approval
            .as_mut()
            .filter(|p| p.state == ApprovalState::Pending)
        {
            p.state = ApprovalState::Expired;
        }
        if let Some(q) = a
            .question
            .as_mut()
            .filter(|q| q.state == QuestionState::Pending)
        {
            q.state = QuestionState::Expired;
        }
        if a.status == ActivityStatus::Running {
            a.status = ActivityStatus::Failed;
        }
    }
}

fn stopped_outcome(acc: Acc) -> Outcome {
    Outcome {
        start_failed: false,
        state: MessageState::Stopped,
        content: acc.content,
        stream_seq: acc.seq,
        stop_reason: Some("stopped".into()),
        error: None,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// Streamed assistant text: delta events to the webview plus periodic persistence.
struct Acc {
    content: String,
    /// UTF-16 length of `content`: the JS string index activities are anchored to.
    utf16: u64,
    seq: u64,
    pending: usize,
    last_flush: Instant,
    activity: Vec<Activity>,
    usage: Option<Usage>,
    /// Engine, thread and memory mirror served by [`Engine::live`]; `None` outside a job.
    live: Option<(Engine, String, Arc<Mutex<LiveTurn>>)>,
}

impl Acc {
    fn new() -> Self {
        Self {
            content: String::new(),
            utf16: 0,
            seq: 0,
            pending: 0,
            last_flush: Instant::now(),
            activity: Vec::new(),
            usage: None,
            live: None,
        }
    }

    /// An accumulator mirrored to the job's live state; emits the notices raised before the stream.
    fn for_job(chat: &Engine, job: &Job, sink: &dyn EventSink) -> Self {
        let mut acc = Self::new();
        acc.live = Some((chat.clone(), job.thread_id.clone(), job.live.clone()));
        let notices = job.notices.lock().map(|mut n| std::mem::take(&mut *n));
        for n in notices.unwrap_or_default() {
            acc.upsert(&job.message_id, sink, n);
        }
        acc
    }

    /// Sends `event` and mirrors it into the live state under one lock, so
    /// [`Engine::live`] never observes a state out of step with the events.
    fn emit(&self, sink: &dyn EventSink, event: ThreadStreamEvent) {
        let Some((chat, thread_id, live)) = &self.live else {
            return sink.send(event);
        };
        let mut t = live.lock().unwrap_or_else(|e| e.into_inner());
        // Only activity events can change what the turn waits for.
        let mut waiting = t.waiting;
        match &event {
            ThreadStreamEvent::Delta { seq, text, .. } => {
                t.seq = *seq;
                t.content.push_str(text);
            }
            ThreadStreamEvent::Activity { activity, .. } => {
                match t.activity.iter().position(|e| e.id == activity.id) {
                    Some(i) => t.activity[i] = activity.clone(),
                    None => t.activity.push(activity.clone()),
                }
                waiting = t.activity.iter().any(|a| {
                    a.approval
                        .as_ref()
                        .is_some_and(|p| p.state == ApprovalState::Pending)
                        || a.question
                            .as_ref()
                            .is_some_and(|q| q.state == QuestionState::Pending)
                });
            }
            ThreadStreamEvent::Final { .. } => {}
        }
        sink.send(event.clone());
        t.sinks.retain(|s| s.try_send(event.clone()));
        let changed = std::mem::replace(&mut t.waiting, waiting) != waiting;
        drop(t);
        if changed {
            chat.emit_status(
                thread_id,
                if waiting {
                    RunState::Waiting
                } else {
                    RunState::Running
                },
            );
        }
    }

    /// Inserts or replaces an activity by id and emits its full state. A new id is
    /// anchored at the current text length; an update keeps its first position.
    fn upsert(&mut self, message_id: &str, sink: &dyn EventSink, mut a: Activity) {
        a.clamp();
        if let Some(i) = self.activity.iter().position(|e| e.id == a.id) {
            a.at = self.activity[i].at;
            // The CLI's own tool events know nothing about the permission prompt.
            if a.approval.is_none() {
                a.approval = self.activity[i].approval.clone();
            }
            // Likewise for a question: its tool events keep the question and its state.
            if a.question.is_none() && self.activity[i].question.is_some() {
                a.question = self.activity[i].question.clone();
                a.kind = ActivityKind::Question;
            }
            self.activity[i] = a.clone();
        // An activity with an approval is never dropped: the turn would wait for it forever.
        } else if self.activity.len() < MAX_ACTIVITIES
            || a.approval.is_some()
            || a.question.is_some()
        {
            a.at = self.utf16;
            self.activity.push(a.clone());
        } else {
            return;
        }
        self.pending += 1 + a.title.len() + a.detail.as_ref().map_or(0, String::len);
        self.emit(
            sink,
            ThreadStreamEvent::Activity {
                message_id: message_id.into(),
                activity: a,
            },
        );
    }

    /// Moves matching pending approvals to `to` and emits the changed activities.
    /// Pending questions are expired the same way; `pick` sees the request id.
    fn settle(
        &mut self,
        message_id: &str,
        sink: &dyn EventSink,
        pick: impl Fn(&str) -> bool,
        to: ApprovalState,
    ) {
        let expire = to == ApprovalState::Expired;
        let mut changed = Vec::new();
        for a in &self.activity {
            let mut a = a.clone();
            let mut hit = false;
            if let Some(p) = a
                .approval
                .as_mut()
                .filter(|p| p.state == ApprovalState::Pending && pick(&p.request_id))
            {
                p.state = to;
                hit = true;
            }
            if let Some(q) = a
                .question
                .as_mut()
                .filter(|q| expire && q.state == QuestionState::Pending && pick(&q.request_id))
            {
                q.state = QuestionState::Expired;
                hit = true;
            }
            if hit {
                // An expired prompt means the tool never ran.
                if expire && a.status == ActivityStatus::Running {
                    a.status = ActivityStatus::Failed;
                }
                changed.push(a);
            }
        }
        for a in changed {
            self.upsert(message_id, sink, a);
        }
    }

    /// Records the user's answer (or decline) of a pending question.
    fn settle_question(
        &mut self,
        message_id: &str,
        sink: &dyn EventSink,
        request_id: &str,
        answers: Option<HashMap<String, Vec<String>>>,
    ) {
        let Some(mut a) = self
            .activity
            .iter()
            .find(|a| {
                a.question.as_ref().is_some_and(|q| {
                    q.state == QuestionState::Pending && q.request_id == request_id
                })
            })
            .cloned()
        else {
            return;
        };
        let q = a.question.as_mut().expect("filtered");
        (q.state, a.status) = match answers {
            Some(_) => (QuestionState::Answered, ActivityStatus::Completed),
            None => (QuestionState::Declined, ActivityStatus::Failed),
        };
        q.answers = answers;
        self.upsert(message_id, sink, a);
    }

    /// Shows a steering message in the reply, anchored at the current text offset.
    fn steered(&mut self, message_id: &str, sink: &dyn EventSink, text: &str) {
        let n = self
            .activity
            .iter()
            .filter(|a| a.kind == ActivityKind::Notice && a.title == "steer")
            .count();
        let mut a = notice("steer", Some(text.into()));
        a.id = format!("steer:{n}");
        self.upsert(message_id, sink, a);
    }

    /// Failed outcome that keeps what streamed so far.
    fn failed(self, message: String) -> Outcome {
        Outcome {
            start_failed: false,
            state: MessageState::Failed,
            content: self.content,
            stream_seq: self.seq,
            stop_reason: None,
            error: Some(message),
            activity: self.activity,
            usage: self.usage,
        }
    }

    /// Appends and emits `text`; false when it would exceed the stored-content cap.
    fn push(&mut self, message_id: &str, sink: &dyn EventSink, mut text: String) -> bool {
        // Text resuming after an activity must not glue onto the previous block.
        if !text.is_empty()
            && !self.content.is_empty()
            && !self.content.ends_with('\n')
            && self.activity.last().is_some_and(|a| a.at == self.utf16)
        {
            text.insert_str(0, "\n\n");
        }
        if self.content.len() + text.len() > CONTENT_CAP {
            return false;
        }
        self.content.push_str(&text);
        self.utf16 += text.encode_utf16().count() as u64;
        self.seq += 1;
        self.pending += text.len();
        self.emit(
            sink,
            ThreadStreamEvent::Delta {
                message_id: message_id.into(),
                seq: self.seq,
                text,
            },
        );
        true
    }

    async fn flush_due(&mut self, chat: &Engine, job: &Job) {
        if self.pending < FLUSH_BYTES && self.last_flush.elapsed() < FLUSH_INTERVAL {
            return;
        }
        let (chat, id, text, seq) = (
            chat.clone(),
            job.message_id.clone(),
            self.content.clone(),
            self.seq,
        );
        let (activity, usage) = (self.activity.clone(), self.usage.clone());
        let _ = blocking(move || {
            chat.with(|i| i.store.flush(&id, &text, seq, &activity, usage.as_ref()))
        })
        .await;
        self.pending = 0;
        self.last_flush = Instant::now();
    }

    fn oversized(self) -> Outcome {
        Outcome {
            start_failed: false,
            state: MessageState::Completed,
            content: self.content,
            stream_seq: self.seq,
            stop_reason: Some("size_limit".into()),
            error: Some(NOTE_SIZE.into()),
            activity: self.activity,
            usage: self.usage,
        }
    }
}

async fn mark_streaming(chat: &Engine, job: &Job) -> Result<(), String> {
    let (chat, id) = (chat.clone(), job.message_id.clone());
    blocking(move || chat.with(|i| i.store.mark_streaming(&id))).await
}

async fn stream(chat: &Engine, job: &Job, sink: &dyn EventSink, stop: &Notify) -> Outcome {
    match &job.target {
        Target::Api(api) => stream_api(chat, job, api, sink, stop).await,
        Target::Cli(cli) => stream_cli(chat, job, cli, sink, stop).await,
    }
}

async fn stream_api(
    chat: &Engine,
    job: &Job,
    api: &ApiJob,
    sink: &dyn EventSink,
    stop: &Notify,
) -> Outcome {
    let stopped = stop.notified();
    tokio::pin!(stopped);

    let key = if api.provider.api_key_set {
        let (chat, id) = (chat.clone(), api.provider.instance_id.clone());
        match blocking(move || (chat.0.hooks.api_key)(&id)).await {
            Ok(Some(key)) => Some(key),
            Ok(None) if api.provider.kind != ApiKind::OpenaiCompatible => {
                return Outcome::failed(
                    "The API key is missing from the system key store. Re-enter the API key."
                        .into(),
                    String::new(),
                    0,
                );
            }
            Ok(None) => None,
            Err(message) => return Outcome::failed(message, String::new(), 0),
        }
    } else {
        None
    };
    let key_text = key.as_ref().map(|k| k.as_str());
    let client = match chat.client() {
        Ok(c) => c,
        Err(m) => return Outcome::failed(m, String::new(), 0),
    };
    let request = http::ChatRequest {
        kind: api.provider.kind,
        base_url: &api.provider.base_url,
        headers: &api.provider.headers,
        key: key_text,
        model: &job.model,
        system: &job.system,
        max_tokens: api.max_tokens,
        messages: &api.context,
        attachments_dir: &api.attachments_dir,
    };
    let mut response = tokio::select! {
        _ = &mut stopped => return stopped_outcome(Acc::new()),
        r = http::open_stream(&client, &request) => match r {
            Ok(r) => r,
            Err(m) => return Outcome::failed(http::redact(&m, key_text), String::new(), 0),
        },
    };
    if let Err(m) = mark_streaming(chat, job).await {
        return Outcome::failed(m, String::new(), 0);
    }

    let mut parser = http::SseParser::default();
    let mut acc = Acc::for_job(chat, job, sink);
    let (mut done, mut stop_reason): (bool, Option<String>) = (false, None);
    let mut failure: Option<String> = None;
    let mut oversized = false;

    'read: loop {
        let chunk = tokio::select! {
            _ = &mut stopped => return stopped_outcome(acc),
            c = response.chunk() => c,
        };
        let eof = matches!(chunk, Ok(None));
        let events = match chunk {
            Ok(Some(bytes)) => parser.push(&bytes),
            Ok(None) => Ok(parser.finish().into_iter().collect()),
            Err(e) if e.is_timeout() => {
                failure = Some("The provider did not respond for 120 seconds.".into());
                break;
            }
            Err(_) => break,
        };
        let events = match events {
            Ok(e) => e,
            Err(m) => {
                failure = Some(m);
                break;
            }
        };
        for event in events {
            for mapped in http::map_event(api.provider.kind, &event) {
                match mapped {
                    http::Mapped::Text(text) => {
                        if !acc.push(&job.message_id, sink, text) {
                            oversized = true;
                            break 'read;
                        }
                    }
                    http::Mapped::Stop(reason) => stop_reason = Some(reason),
                    http::Mapped::Done => done = true,
                    http::Mapped::Error(m) => {
                        failure = Some(http::redact(&m, key_text));
                        break 'read;
                    }
                }
            }
        }
        if done || eof {
            break;
        }
        acc.flush_due(chat, job).await;
    }

    if let Some(message) = failure {
        return acc.failed(message);
    }
    if oversized {
        return acc.oversized();
    }
    if !done && stop_reason.is_none() {
        return acc.failed(
            "The connection closed before the response finished; the partial response was kept."
                .into(),
        );
    }
    Outcome {
        start_failed: false,
        state: MessageState::Completed,
        content: acc.content,
        stream_seq: acc.seq,
        error: truncation_note(stop_reason.as_deref()).map(Into::into),
        stop_reason,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// How long the pipes may stay open after the CLI exits or reports its final event.
const DRAIN: Duration = session::DRAIN;

/// Runs the CLI, then settles the stored session id. A session id is kept only
/// once the turn produced text or exited successfully (it may not exist
/// otherwise). A resumed send whose session could not be started clears it, so
/// the next send starts fresh instead of resuming a session the CLI cannot find;
/// a failure of the turn itself (rate limit, ...) keeps it.
async fn stream_cli(
    chat: &Engine,
    job: &Job,
    run: &CliJob,
    sink: &dyn EventSink,
    stop: &Notify,
) -> Outcome {
    let mut seen = Seen::default();
    let mut outcome = run_cli(chat, job, run, sink, stop, &mut seen).await;
    // The stored session is cleared below, so the next send starts a new one.
    if outcome.start_failed && run.session.is_some() && run.cli == "claude" {
        let detail = outcome.error.as_deref().map(|e| http::redact(e, None));
        outcome.activity.push(notice("resume_failed", detail));
    }
    let next = if !outcome.content.is_empty() || outcome.state == MessageState::Completed {
        seen.session
            .filter(|s| run.session.as_deref() != Some(s.as_str()))
            .map(Some)
    } else if run.session.is_some() && outcome.start_failed {
        Some(None)
    } else {
        None
    };
    let produced = !outcome.content.is_empty() || outcome.state == MessageState::Completed;
    // A refused resume-at leaves no session; the next send replays the history instead.
    let rewind = if produced && run.rewinding {
        Some(None)
    } else if outcome.start_failed && run.resume_at.is_some() {
        Some(Some(PendingRewind::Replay))
    } else {
        None
    };
    let cursor = seen.turn.filter(|_| produced);
    if next.is_some() || rewind.is_some() || cursor.is_some() {
        let (chat, thread, message) = (chat.clone(), job.thread_id.clone(), job.message_id.clone());
        let _ = blocking(move || {
            chat.with(|i| {
                if let Some(next) = next {
                    i.store.set_native_session(&thread, next.as_deref())?;
                }
                if let Some(rewind) = rewind {
                    i.store.set_pending_rewind(&thread, rewind.as_ref())?;
                }
                if let Some(cursor) = cursor {
                    i.store.set_native_turn(&message, &cursor)?;
                }
                Ok(())
            })
        })
        .await;
    }
    outcome
}

/// Runs the CLI and maps its JSONL stdout onto the same deltas as an API stream.
/// The process group dies with `proc` on every return path (stop included).
async fn run_cli(
    chat: &Engine,
    job: &Job,
    run: &CliJob,
    sink: &dyn EventSink,
    stop: &Notify,
    seen: &mut Seen,
) -> Outcome {
    if let Some(prompt) = &run.live {
        return run_live(chat, job, run, prompt, sink, stop, seen).await;
    }
    if let Some(p) = &run.codex {
        return run_codex(chat, job, run, p, sink, stop, seen).await;
    }
    if let Some(p) = &run.acp {
        return run_acp(chat, job, run, p, sink, stop, seen).await;
    }
    let stopped = stop.notified();
    tokio::pin!(stopped);
    let mut proc = match cli::Proc::spawn(&run.spec) {
        Ok(p) => p,
        Err(m) => return Outcome::failed(m, String::new(), 0),
    };
    let _group = chat.track_group(proc.pgid());
    if let Err(m) = mark_streaming(chat, job).await {
        return Outcome::failed(m, String::new(), 0);
    }

    let mut parser = cli::Parser::new(&run.cli);
    let mut splitter = cli::LineSplitter::default();
    let mut acc = Acc::for_job(chat, job, sink);
    let mut fallback: Option<String> = None;
    let (mut failure, mut oversized) = (None::<String>, false);
    let mut buf = [0u8; 8192];
    // No inactivity limit: a generation runs until it ends or is stopped explicitly.
    let mut exited = false;
    // Set once the CLI exited or sent its final event; the pipes then get `DRAIN` to close.
    let mut drain_until: Option<tokio::time::Instant> = None;
    // Any stdout at all: without it a failed exit is a failed start (e.g. an unknown `--resume`).
    let mut heard = false;

    'read: loop {
        let read = tokio::select! {
            _ = &mut stopped => return stopped_outcome(acc),
            r = proc.stdout.read(&mut buf) => r,
            _ = proc.child.wait(), if !exited => {
                exited = true;
                drain_until.get_or_insert(tokio::time::Instant::now() + DRAIN);
                continue;
            }
            _ = tokio::time::sleep_until(drain_until.unwrap_or_else(tokio::time::Instant::now)), if drain_until.is_some() => {
                proc.kill();
                break;
            }
        };
        let n = read.unwrap_or(0);
        heard |= n > 0;
        let lines = if n == 0 {
            splitter.finish()
        } else {
            splitter.push(&buf[..n])
        };
        for line in lines {
            // The Host's one-shot Claude reports its `/` commands only in the init line.
            if run.cli == "claude" {
                chat.tap_commands(&job.thread_id, session::parse_init_commands, &line);
            }
            for event in parser.line(&line) {
                match event {
                    cli::Ev::Text(text) => {
                        if !acc.push(&job.message_id, sink, text) {
                            oversized = true;
                            break 'read;
                        }
                    }
                    cli::Ev::Activity(a) => acc.upsert(&job.message_id, sink, a),
                    cli::Ev::Usage(u) => acc.usage = Some(u),
                    cli::Ev::Final(text) => {
                        fallback = Some(text);
                        drain_until.get_or_insert(tokio::time::Instant::now() + DRAIN);
                    }
                    cli::Ev::Error(m) => {
                        failure = Some(http::redact(&m, None));
                        break 'read;
                    }
                    cli::Ev::Session(id) => {
                        if cli::valid_session(&id) {
                            seen.session = Some(id);
                        }
                    }
                    cli::Ev::Cursor(id) => seen.turn = Some(id),
                }
            }
        }
        if n == 0 {
            break;
        }
        acc.flush_due(chat, job).await;
    }

    if let Some(message) = failure {
        return acc.failed(message);
    }
    if oversized {
        return acc.oversized();
    }
    let (success, status, stderr) = tokio::select! {
        _ = &mut stopped => return stopped_outcome(acc),
        r = proc.finish() => r,
    };
    if !success {
        let detail = if stderr.is_empty() {
            String::new()
        } else {
            format!(": {stderr}")
        };
        let mut outcome = acc.failed(format!("The CLI exited ({status}){detail}"));
        outcome.start_failed = !heard;
        return outcome;
    }
    if acc.content.is_empty() {
        // Some CLIs only report the complete answer at the end.
        let text = fallback.unwrap_or_default();
        if text.is_empty() || !acc.push(&job.message_id, sink, text) {
            return acc.failed("The CLI returned no response.".into());
        }
    }
    Outcome {
        start_failed: false,
        state: MessageState::Completed,
        content: acc.content.trim_end().to_string(),
        stream_seq: acc.seq,
        stop_reason: Some("stop".into()),
        error: None,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// Runs one turn on the thread's persistent Claude process. Tool-permission
/// prompts become activities with a pending approval; the turn ends at the
/// CLI's `result` line and the process stays warm for the next one.
async fn run_live(
    chat: &Engine,
    job: &Job,
    run: &CliJob,
    prompt: &str,
    sink: &dyn EventSink,
    stop: &Notify,
    seen: &mut Seen,
) -> Outcome {
    let stopped = stop.notified();
    tokio::pin!(stopped);
    let session = match chat.live_session(&job.thread_id, run) {
        Ok(s) => s,
        Err(m) => return Outcome::failed(m, String::new(), 0),
    };
    if let Err(m) = mark_streaming(chat, job).await {
        return Outcome::failed(m, String::new(), 0);
    }
    let mut guard = session.rx().await;
    let rx = &mut *guard; // split borrow of the two receivers
    rx.drain_with(|l| chat.tap_commands(&job.thread_id, session::parse_commands, l));
    if session.send_user(prompt).is_err() {
        chat.drop_session(&job.thread_id, &session);
        return Outcome::failed(session.exit_detail(), String::new(), 0);
    }
    let mut parser = cli::Parser::new(&run.cli);
    let mut acc = Acc::for_job(chat, job, sink);
    let mut fallback = None::<String>;
    let (mut failure, mut oversized) = (None::<String>, false);
    // Set once a stop sent the interrupt: the CLI then gets `INTERRUPT_WAIT` to end the turn.
    let mut deadline: Option<tokio::time::Instant> = None;
    // The process produced no output at all: it never started (e.g. `--resume` was refused).
    let mut heard = false;
    let mut steers = steer_rx(job);
    // Steering lines sent but not yet replayed (`--replay-user-messages`). The CLI replays a
    // line when it takes it in: before the `result` when folded into the running turn,
    // after it when queued as a turn of its own, which then starts with an `init`.
    let mut unreplayed: Vec<String> = Vec::new();
    // Set at a `result` with unreplayed steers: the wait for that queued turn's `init`.
    let mut grace: Option<tokio::time::Instant> = None;
    loop {
        let line = tokio::select! {
            _ = &mut stopped, if deadline.is_none() => {
                (unreplayed, grace) = (Vec::new(), None);
                session.deny_pending();
                acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
                session.interrupt();
                deadline = Some(tokio::time::Instant::now() + INTERRUPT_WAIT);
                continue;
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                chat.drop_session(&job.thread_id, &session);
                return stopped_outcome(acc);
            }
            Some(a) = rx.answers.recv() => {
                settle_answer(&mut acc, &job.message_id, sink, &a);
                continue;
            }
            Some(req) = next_steer(&mut steers), if deadline.is_none() => {
                if req.reply.is_closed() {
                    continue;
                }
                let sent = session.send_user(&req.text).map_err(|_| STEER_UNSUPPORTED.to_string());
                if sent.is_ok() {
                    req.sent.store(true, Ordering::SeqCst);
                    unreplayed.push(req.text.clone());
                    acc.steered(&job.message_id, sink, &req.text);
                }
                let _ = req.reply.send(sent);
                continue;
            }
            _ = tokio::time::sleep_until(grace.unwrap_or_else(tokio::time::Instant::now)), if grace.is_some() => {
                // A steer was neither replayed nor started a turn: a late turn would leak into
                // the next reply. Not reusing the process costs a resume on the next send.
                chat.drop_session(&job.thread_id, &session);
                break;
            }
            l = rx.lines.recv() => l,
        };
        let Some(line) = line else {
            chat.drop_session(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            if deadline.is_some() {
                return stopped_outcome(acc);
            }
            let start_failed = !heard;
            let mut outcome = acc.failed(session.exit_detail());
            outcome.start_failed = start_failed;
            return outcome;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if let Some(list) = session::parse_commands(&v) {
            chat.keep_commands(&job.thread_id, list);
        }
        heard |= v["type"] != "control_response";
        match v["type"].as_str() {
            Some("control_response") => continue,
            Some("control_cancel_request") => {
                if let Some(id) = v["request_id"].as_str() {
                    session.cancel_pending(id);
                    acc.settle(&job.message_id, sink, |r| r == id, ApprovalState::Expired);
                }
                continue;
            }
            Some("control_request") => {
                on_control(
                    &session,
                    run.permissions,
                    &v,
                    &mut acc,
                    &job.message_id,
                    sink,
                );
                continue;
            }
            _ => {}
        }
        if v["type"] == "user" && v["isReplay"] == true {
            if let Some(i) = v["message"]["content"]
                .as_str()
                .and_then(|t| unreplayed.iter().position(|s| s == t))
            {
                unreplayed.remove(i);
            }
            continue;
        }
        if grace.is_some() && v["type"] == "system" && v["subtype"] == "init" {
            // The queued steering turn started; its text continues the reply.
            grace = None;
            // `push` already separates text that follows an activity at the end.
            if !acc.content.is_empty() && acc.activity.last().is_none_or(|a| a.at != acc.utf16) {
                oversized |= !acc.push(&job.message_id, sink, "\n\n".into());
            }
        }
        for event in parser.line(&line) {
            match event {
                cli::Ev::Text(text) => oversized |= !acc.push(&job.message_id, sink, text),
                cli::Ev::Activity(a) => acc.upsert(&job.message_id, sink, a),
                cli::Ev::Usage(u) => acc.usage = Some(u),
                cli::Ev::Final(text) => fallback = Some(text),
                cli::Ev::Error(m) => failure = Some(http::redact(&m, None)),
                cli::Ev::Session(id) => {
                    if cli::valid_session(&id) {
                        seen.session = Some(id);
                    }
                }
                cli::Ev::Cursor(id) => seen.turn = Some(id),
            }
        }
        if oversized {
            // The rest of the answer cannot be kept; end the process rather than consume it.
            chat.drop_session(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            return acc.oversized();
        }
        if v["type"] == "result" {
            if unreplayed.is_empty() {
                break;
            }
            grace = Some(tokio::time::Instant::now() + STEER_GRACE);
        }
        acc.flush_due(chat, job).await;
    }
    // Answers already given but not yet applied win over expiry.
    while let Ok(a) = rx.answers.try_recv() {
        settle_answer(&mut acc, &job.message_id, sink, &a);
    }
    session.deny_pending();
    acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
    session.touch();
    if deadline.is_some() {
        return stopped_outcome(acc);
    }
    if let Some(message) = failure {
        return acc.failed(message);
    }
    if acc.content.is_empty() {
        let text = fallback.unwrap_or_default();
        if text.is_empty() || !acc.push(&job.message_id, sink, text) {
            return acc.failed("The CLI returned no response.".into());
        }
    }
    Outcome {
        start_failed: false,
        state: MessageState::Completed,
        content: acc.content.trim_end().to_string(),
        stream_seq: acc.seq,
        stop_reason: Some("stop".into()),
        error: None,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// The next steering message of the turn; pends forever when the loop has no receiver.
async fn next_steer(rx: &mut Option<UnboundedReceiver<SteerReq>>) -> Option<SteerReq> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// Takes the steering receiver of the job (once per turn).
fn steer_rx(job: &Job) -> Option<UnboundedReceiver<SteerReq>> {
    job.steer_rx.lock().ok().and_then(|mut r| r.take())
}

/// Applies the user's answer to the matching pending approval.
fn settle_answer(acc: &mut Acc, message_id: &str, sink: &dyn EventSink, a: &session::Answer) {
    let asked = acc.activity.iter().any(|x| {
        x.question
            .as_ref()
            .is_some_and(|q| q.request_id == a.request_id)
    });
    if asked {
        return acc.settle_question(message_id, sink, &a.request_id, a.answers.clone());
    }
    let state = if a.allowed {
        ApprovalState::Allowed
    } else {
        ApprovalState::Denied
    };
    acc.settle(message_id, sink, |r| r == a.request_id, state);
}

/// Runs one turn on the thread's persistent `codex app-server`. Approval
/// requests become activities with a pending approval; the turn ends at
/// `turn/completed` and the process stays warm for the next one.
async fn run_codex(
    chat: &Engine,
    job: &Job,
    run: &CliJob,
    p: &codex_server::Params,
    sink: &dyn EventSink,
    stop: &Notify,
    seen: &mut Seen,
) -> Outcome {
    let stopped = stop.notified();
    tokio::pin!(stopped);
    let session = match chat.live_codex(&job.thread_id, run, p) {
        Ok(s) => s,
        Err(m) => return Outcome::failed(m, String::new(), 0),
    };
    if let Err(m) = mark_streaming(chat, job).await {
        return Outcome::failed(m, String::new(), 0);
    }
    let mut guard = session.rx().await;
    let rx = &mut *guard; // split borrow of the two receivers
    rx.drain();
    let (thread, reset) = match session.thread() {
        Some(t) => (t, None),
        None => {
            let started = tokio::select! {
                _ = &mut stopped => None,
                r = codex_server::start(&session, rx, p, run.session.as_deref(), run.revert_before.as_deref()) => Some(r),
            };
            match started {
                Some(Ok(started)) => started,
                Some(Err(m)) => {
                    chat.drop_codex(&job.thread_id, &session);
                    return Outcome::failed(http::redact(&m, None), String::new(), 0);
                }
                None => {
                    chat.drop_codex(&job.thread_id, &session);
                    return stopped_outcome(Acc::new());
                }
            }
        }
    };
    if cli::valid_session(&thread) {
        seen.session = Some(thread.clone());
    }
    chat.keep_commands(&job.thread_id, codex_server::commands());
    // A failed rewind left a new native thread: it gets the kept conversation as text.
    let (replayed, reset) = match (&reset, &run.replay) {
        (Some(_), Some(text)) => (Some(text), None),
        _ => (None, reset),
    };
    let started = if p.compact {
        session.request("thread/compact/start", json!({"threadId": thread}))
    } else {
        let mut params = p.turn_params(&thread, session.model().as_deref());
        if let Some(text) = replayed {
            params["input"][0]["text"] = json!(text);
        }
        session.request("turn/start", params)
    };
    let turn_req = match started {
        Ok(id) => id,
        Err(_) => {
            chat.drop_codex(&job.thread_id, &session);
            return Outcome::failed(session.exit_detail(), String::new(), 0);
        }
    };
    let mut mapper = codex_server::Mapper::default();
    let mut acc = Acc::for_job(chat, job, sink);
    context_reset(&mut acc, job, sink, reset);
    let mut steers = steer_rx(job);
    // `turn/steer` requests awaiting their response, by request id.
    let mut steer_calls: HashMap<u64, SteerReq> = HashMap::new();
    // Pending `request_user_input_async` questions, by scoped request id.
    let mut asked: HashMap<String, Vec<QuestionItem>> = HashMap::new();
    let (mut turn, mut end) = (None::<String>, None);
    let (mut failure, mut oversized, mut interrupted) = (None::<String>, false, false);
    // Set once a stop was requested: the server then gets `INTERRUPT_WAIT` to end the turn.
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        // The turn id may arrive after the stop; the interrupt needs it.
        if deadline.is_some()
            && !interrupted
            && let Some(t) = &turn
        {
            session.interrupt(&thread, t);
            interrupted = true;
        }
        let line = tokio::select! {
            _ = &mut stopped, if deadline.is_none() => {
                session.decline_pending();
                acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
                deadline = Some(tokio::time::Instant::now() + INTERRUPT_WAIT);
                continue;
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                chat.drop_codex(&job.thread_id, &session);
                return stopped_outcome(acc);
            }
            Some(a) = rx.answers.recv() => {
                // An async question's tool call already returned: the answer is a steer.
                if let (Some(items), Some(t)) = (asked.remove(&a.request_id), &turn) {
                    let text = codex_server::async_answer_text(&items, a.answers.as_ref());
                    let _ = session.request("turn/steer", codex_server::steer_params(&thread, t, &text));
                }
                settle_answer(&mut acc, &job.message_id, sink, &a);
                continue;
            }
            Some(req) = next_steer(&mut steers), if deadline.is_none() => {
                if req.reply.is_closed() {
                    continue;
                }
                let sent = match &turn {
                    Some(t) if !p.compact => {
                        session.request("turn/steer", codex_server::steer_params(&thread, t, &req.text))
                    }
                    _ => Err(String::new()),
                };
                match sent {
                    Ok(id) => {
                        req.sent.store(true, Ordering::SeqCst);
                        steer_calls.insert(id, req);
                    }
                    Err(_) => {
                        let _ = req.reply.send(Err(STEER_UNSUPPORTED.into()));
                    }
                }
                continue;
            }
            l = rx.lines.recv() => l,
        };
        let Some(line) = line else {
            chat.drop_codex(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            if deadline.is_some() {
                return stopped_outcome(acc);
            }
            return acc.failed(session.exit_detail());
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        match (v["method"].is_string(), v.get("id")) {
            // A server request: approvals wait for the user, the rest is refused.
            (true, Some(id)) => {
                match codex_server::parse_prompt(&v) {
                    Some(prompt) => {
                        on_prompt(
                            &session,
                            p.permissions,
                            prompt,
                            &mut acc,
                            &job.message_id,
                            sink,
                        );
                    }
                    None => match codex_server::parse_question(&v) {
                        Some(q) => {
                            on_question(&session, q, &mut acc, &job.message_id, sink);
                        }
                        None => {
                            let _ = session.write(codex_server::unsupported_line(id));
                        }
                    },
                }
                continue;
            }
            // A response; only the `turn/start` and `turn/steer` ones matter.
            (false, Some(id)) => {
                if let Some(req) = id.as_u64().and_then(|n| steer_calls.remove(&n)) {
                    let sent = if v.get("error").is_some() {
                        Err(STEER_UNSUPPORTED.to_string())
                    } else {
                        acc.steered(&job.message_id, sink, &req.text);
                        Ok(())
                    };
                    let _ = req.reply.send(sent);
                    continue;
                }
                if *id == turn_req {
                    if let Some(e) = v.get("error") {
                        let m = e["message"].as_str().unwrap_or("Codex refused the turn.");
                        failure = Some(http::redact(m, None));
                        break;
                    }
                    turn = codex_server::started_turn(&v).map(String::from).or(turn);
                }
                continue;
            }
            _ => {}
        }
        if v["method"] == "turn/started" {
            turn = codex_server::started_turn(&v).map(String::from).or(turn);
        }
        if let Some(q) = codex_server::parse_async_question(&v) {
            let items = q.items.clone();
            asked.insert(
                on_question(&session, q, &mut acc, &job.message_id, sink),
                items,
            );
            continue;
        }
        if p.compact && codex_server::compaction_done(&v) {
            acc.upsert(&job.message_id, sink, notice("context_compacted", None));
        }
        if let Some((id, e)) = codex_server::turn_end(&v) {
            // A late completion of an earlier, interrupted turn is not ours.
            if turn.as_deref().is_none_or(|t| t == id) {
                end = Some(e);
                break;
            }
            continue;
        }
        for event in mapper.notification(&v) {
            match event {
                cli::Ev::Text(text) => oversized |= !acc.push(&job.message_id, sink, text),
                cli::Ev::Activity(a) => acc.upsert(&job.message_id, sink, a),
                cli::Ev::Usage(u) => acc.usage = Some(u),
                _ => {}
            }
        }
        if oversized {
            // The rest of the answer cannot be kept; end the process rather than consume it.
            chat.drop_codex(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            return acc.oversized();
        }
        acc.flush_due(chat, job).await;
    }
    // The turn a later rewind reverts from (`thread/revert` before it).
    seen.turn.clone_from(&turn);
    // Answers already given but not yet applied win over expiry.
    while let Ok(a) = rx.answers.try_recv() {
        settle_answer(&mut acc, &job.message_id, sink, &a);
    }
    session.decline_pending();
    acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
    session.touch();
    if deadline.is_some() || end == Some(codex_server::End::Interrupted) {
        return stopped_outcome(acc);
    }
    if let Some(codex_server::End::Failed(m)) = end {
        failure = Some(http::redact(&m, None));
    }
    if let Some(message) = failure {
        return acc.failed(message);
    }
    if acc.content.is_empty() && acc.activity.is_empty() {
        return acc.failed("The CLI returned no response.".into());
    }
    Outcome {
        start_failed: false,
        state: MessageState::Completed,
        content: acc.content.trim_end().to_string(),
        stream_seq: acc.seq,
        stop_reason: Some("stop".into()),
        error: None,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// Runs one turn on the thread's persistent ACP agent. Permission requests
/// become activities with a pending approval; the turn ends with the
/// `session/prompt` response and the process stays warm for the next one.
async fn run_acp(
    chat: &Engine,
    job: &Job,
    run: &CliJob,
    p: &acp::Params,
    sink: &dyn EventSink,
    stop: &Notify,
    seen: &mut Seen,
) -> Outcome {
    let stopped = stop.notified();
    tokio::pin!(stopped);
    let session = match chat.live_acp(&job.thread_id, run, p) {
        Ok(s) => s,
        Err(m) => return Outcome::failed(m, String::new(), 0),
    };
    if let Err(m) = mark_streaming(chat, job).await {
        return Outcome::failed(m, String::new(), 0);
    }
    let mut guard = session.rx().await;
    let rx = &mut *guard; // split borrow of the two receivers
    rx.drain_with(|l| chat.tap_commands(&job.thread_id, acp::parse_commands, l));
    let (native, reset) = match session.native() {
        Some(n) => (n, None),
        None => {
            let started = tokio::select! {
                _ = &mut stopped => None,
                r = acp::start(&session, rx, p, run.session.as_deref()) => Some(r),
            };
            match started {
                Some(Ok(started)) => started,
                Some(Err(m)) => {
                    chat.drop_acp(&job.thread_id, &session);
                    return Outcome::failed(http::redact(&m, None), String::new(), 0);
                }
                None => {
                    chat.drop_acp(&job.thread_id, &session);
                    return stopped_outcome(Acc::new());
                }
            }
        }
    };
    if cli::valid_session(&native) {
        seen.session = Some(native.clone());
    }
    let known = session.commands();
    if !known.is_empty() {
        chat.keep_commands(&job.thread_id, known);
    }
    let images = if session.accepts_images() {
        acp::image_blocks(&p.images).await
    } else {
        Vec::new()
    };
    let Ok(prompt_req) = session.request("session/prompt", p.prompt_params(&native, images)) else {
        chat.drop_acp(&job.thread_id, &session);
        return Outcome::failed(session.exit_detail(), String::new(), 0);
    };
    let mut mapper = acp::Mapper::default();
    let mut acc = Acc::for_job(chat, job, sink);
    context_reset(&mut acc, job, sink, reset);
    let (mut end, mut failure, mut oversized) = (None::<acp::End>, None::<String>, false);
    // Set once a stop was requested: the agent then gets `INTERRUPT_WAIT` to end the turn.
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let line = tokio::select! {
            _ = &mut stopped, if deadline.is_none() => {
                session.cancel(&native);
                session.cancel_pending();
                acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
                deadline = Some(tokio::time::Instant::now() + INTERRUPT_WAIT);
                continue;
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                chat.drop_acp(&job.thread_id, &session);
                return stopped_outcome(acc);
            }
            Some(a) = rx.answers.recv() => {
                settle_answer(&mut acc, &job.message_id, sink, &a);
                continue;
            }
            l = rx.lines.recv() => l,
        };
        let Some(line) = line else {
            chat.drop_acp(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            if deadline.is_some() {
                return stopped_outcome(acc);
            }
            return acc.failed(session.exit_detail());
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        match (v["method"].is_string(), v.get("id")) {
            // An agent request: permissions wait for the user, the rest is refused.
            (true, Some(id)) => {
                match acp::parse_prompt(&v) {
                    Some(prompt) => {
                        on_acp_prompt(
                            &session,
                            &mut mapper,
                            prompt,
                            &mut acc,
                            &job.message_id,
                            sink,
                        );
                    }
                    None => {
                        let _ = session.write(acp::unsupported_line(id));
                    }
                }
                continue;
            }
            // A response; only the `session/prompt` one matters.
            (false, Some(id)) => {
                if *id == prompt_req {
                    if let Some(e) = v.get("error") {
                        let m = e["message"].as_str().unwrap_or("The CLI refused the turn.");
                        failure = Some(http::redact(m, None));
                    } else {
                        acc.usage = acp::usage(&v["result"]).or(acc.usage.take());
                        end = Some(acp::turn_end(&v["result"]));
                    }
                    break;
                }
                continue;
            }
            _ => {}
        }
        if let Some(list) = acp::parse_commands(&v) {
            chat.keep_commands(&job.thread_id, list);
        }
        for event in mapper.update(&v) {
            match event {
                cli::Ev::Text(text) => oversized |= !acc.push(&job.message_id, sink, text),
                cli::Ev::Activity(a) => acc.upsert(&job.message_id, sink, a),
                _ => {}
            }
        }
        if oversized {
            // The rest of the answer cannot be kept; end the process rather than consume it.
            chat.drop_acp(&job.thread_id, &session);
            acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
            return acc.oversized();
        }
        acc.flush_due(chat, job).await;
    }
    for event in mapper.finish() {
        if let cli::Ev::Activity(a) = event {
            acc.upsert(&job.message_id, sink, a);
        }
    }
    // Answers already given but not yet applied win over expiry.
    while let Ok(a) = rx.answers.try_recv() {
        settle_answer(&mut acc, &job.message_id, sink, &a);
    }
    session.cancel_pending();
    acc.settle(&job.message_id, sink, |_| true, ApprovalState::Expired);
    session.touch();
    if deadline.is_some() || end == Some(acp::End::Cancelled) {
        return stopped_outcome(acc);
    }
    if let Some(acp::End::Failed(m)) = &end {
        failure = Some(http::redact(m, None));
    }
    if let Some(message) = failure {
        return acc.failed(message);
    }
    // Several agents end the turn without a word after a denied tool call.
    if acc.content.is_empty() && acc.activity.is_empty() {
        return acc.failed("The CLI returned no response.".into());
    }
    let stop_reason = match end {
        Some(acp::End::Done(r)) => Some(r.to_string()),
        _ => Some("stop".into()),
    };
    Outcome {
        start_failed: false,
        state: MessageState::Completed,
        content: acc.content.trim_end().to_string(),
        stream_seq: acc.seq,
        error: truncation_note(stop_reason.as_deref()).map(Into::into),
        stop_reason,
        activity: acc.activity,
        usage: acc.usage,
    }
}

/// Turns a permission request into a pending approval on its activity. A
/// read-only thread never sees requests for anything that may change things:
/// those are rejected here and the activity shows as denied.
fn on_acp_prompt(
    session: &AcpSession,
    mapper: &mut acp::Mapper,
    prompt: acp::Prompt,
    acc: &mut Acc,
    message_id: &str,
    sink: &dyn EventSink,
) {
    let Some(mut a) = mapper.tool(&prompt.tool) else {
        let _ = session.write(acp::unsupported_line(&prompt.id));
        return;
    };
    let denied = session.permissions == Permissions::ReadOnly && acp::mutating(a.kind);
    // Registered before the UI sees it, so an immediate answer finds it.
    let request_id = if denied {
        session.scoped(&prompt)
    } else {
        session.add_pending(&prompt)
    };
    a.approval = Some(Approval {
        request_id,
        state: if denied {
            ApprovalState::Denied
        } else {
            ApprovalState::Pending
        },
        can_remember: prompt.remember && !denied,
    });
    if denied {
        a.status = ActivityStatus::Failed;
        session.reject(&prompt);
    } else {
        a.status = ActivityStatus::Running;
    }
    acc.upsert(message_id, sink, a);
}

/// Turns an approval request into a pending approval on its activity. A
/// read-only thread is never asked: Lomi declines on its own authority.
fn on_prompt(
    session: &CodexSession,
    permissions: Permissions,
    prompt: codex_server::Prompt,
    acc: &mut Acc,
    message_id: &str,
    sink: &dyn EventSink,
) {
    let mut a = acc
        .activity
        .iter()
        .find(|a| a.id == prompt.item_id)
        .cloned()
        .unwrap_or_else(|| prompt.activity());
    let denied = permissions == Permissions::ReadOnly;
    let request_id = if denied {
        let _ = session.write(codex_server::decision_line(
            &prompt.id,
            Decision::Deny,
            false,
        ));
        session.scoped(&prompt)
    } else {
        session.add_pending(&prompt)
    };
    a.status = if denied {
        ActivityStatus::Failed
    } else {
        ActivityStatus::Running
    };
    a.approval = Some(Approval {
        request_id,
        state: if denied {
            ApprovalState::Denied
        } else {
            ApprovalState::Pending
        },
        can_remember: prompt.remember && !denied,
    });
    acc.upsert(message_id, sink, a);
}

/// Shows a `requestUserInput` request as a pending question on its item's
/// activity; returns its scoped request id.
fn on_question(
    session: &CodexSession,
    q: codex_server::QuestionPrompt,
    acc: &mut Acc,
    message_id: &str,
    sink: &dyn EventSink,
) -> String {
    // Registered before the UI sees it, so an immediate answer finds it.
    let scoped = session.add_question(&q);
    let mut a = q.activity(&scoped);
    if let Some(known) = acc.activity.iter().find(|a| a.id == q.item_id) {
        a.title.clone_from(&known.title);
    }
    acc.upsert(message_id, sink, a);
    scoped
}

/// Handles a `control_request` line: permission prompts become pending approvals, the rest is refused.
/// A read-only thread is not asked about tools that may change things; they are denied here.
fn on_control(
    session: &ClaudeSession,
    permissions: Permissions,
    v: &serde_json::Value,
    acc: &mut Acc,
    message_id: &str,
    sink: &dyn EventSink,
) {
    let Some(t) = session::parse_tool_request(v) else {
        if let Some(id) = v["request_id"].as_str() {
            let _ = session.write(session::unsupported_line(id));
        }
        return;
    };
    let mut a = acc
        .activity
        .iter()
        .find(|a| a.id == t.tool_use_id)
        .cloned()
        .unwrap_or_else(|| cli::claude_activity(&t.tool_use_id, &t.tool_name, &t.input));
    let items = session::question_items(&t.input);
    if t.tool_name == session::ASK_TOOL && !items.is_empty() {
        a.kind = ActivityKind::Question;
        a.status = ActivityStatus::Running;
        a.question = Some(Box::new(Question {
            request_id: t.request_id.clone(),
            items,
            state: QuestionState::Pending,
            answers: None,
        }));
        // Registered before the UI sees it, so an immediate answer finds it.
        session.add_pending(t);
        return acc.upsert(message_id, sink, a);
    }
    let denied = permissions == Permissions::ReadOnly && !session::read_only_tool(&t.tool_name);
    a.status = if denied {
        ActivityStatus::Failed
    } else {
        ActivityStatus::Running
    };
    a.approval = Some(Approval {
        request_id: t.request_id.clone(),
        state: if denied {
            ApprovalState::Denied
        } else {
            ApprovalState::Pending
        },
        can_remember: t.suggestions.is_some() && !denied,
    });
    if denied {
        let _ = session.write(session::reply_line(&t, Decision::Deny, false));
    } else {
        // Registered before the UI sees it, so an immediate answer finds it.
        session.add_pending(t);
    }
    acc.upsert(message_id, sink, a);
}

#[cfg(all(test, unix))]
mod tests {
    use super::real_cli::{Recorder, final_of, pending_question};
    use super::*;
    use std::{os::unix::fs::PermissionsExt, path::Path};

    #[test]
    fn replay_text_keeps_the_newest_messages_in_order() {
        assert_eq!(replay_text(&[]), "");
        let text = replay_text(&[
            (Role::User, "first".into()),
            (Role::Assistant, "x".repeat(9_000)),
            (Role::User, "last".into()),
        ]);
        assert!(text.starts_with("<earlier-conversation>"));
        assert!(text.contains(" […]"));
        assert!(text.find("User: first").unwrap() < text.find("User: last").unwrap());
        let many: Vec<_> = (0..100)
            .map(|n| (Role::User, format!("m{n:03} {}", "y".repeat(1_000))))
            .collect();
        let text = replay_text(&many);
        assert!(text.len() < 62_000 && text.contains("m099") && !text.contains("m000"));
    }
    #[test]
    fn watchers_see_changes_and_states_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::restricted(
            dir.path().to_path_buf(),
            Hooks {
                api_key: Box::new(|_| Ok(None)),
                threads_changed: Box::new(|_, _| {}),
                resolve_cli: Box::new(|_| None),
            },
        );
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let (a, b) = (seen.clone(), seen.clone());
        let watch = engine.watch(
            move |rev, id| a.lock().unwrap().push(format!("{id}@{rev}")),
            move |id, state| b.lock().unwrap().push(format!("{id}:{state:?}")),
        );
        engine.notify(3, "t1");
        engine.emit_status("t1", RunState::Running);
        drop(watch);
        engine.notify(4, "t1");
        assert_eq!(*seen.lock().unwrap(), ["t1@3", "t1:Running"]);
    }
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    /// An engine whose "claude" is the shell script `body`, plus a CLI thread.
    /// The script is a persistent session; `restricted` builds a Host engine (hardened
    /// read-only argv, bounded warm processes).
    fn setup(body: &str, dir: &Path, restricted: bool) -> (Engine, ThreadSummary) {
        setup_cli("claude", body, dir, restricted)
    }

    /// Like [`setup`] for any CLI; the provider instance id is the CLI id.
    fn setup_cli(
        cli_id: &str,
        body: &str,
        dir: &Path,
        restricted: bool,
    ) -> (Engine, ThreadSummary) {
        setup_with(cli_id, body, dir, restricted, Permissions::default(), dir)
    }

    /// Like [`setup_cli`] with explicit thread permissions and working folder.
    fn setup_with(
        cli_id: &str,
        body: &str,
        dir: &Path,
        restricted: bool,
        permissions: Permissions,
        cwd: &Path,
    ) -> (Engine, ThreadSummary) {
        let bin = dir.join(cli_id);
        // Lines a persistent Claude prints before its turn is sent are stale by design
        // (`drain_with`): a stub that answers early races with the engine under load. Scripts
        // that read stdin themselves are left alone.
        let wait = if cli_id == "claude" && !body.contains("read ") {
            "read -r init\nread -r first\n"
        } else {
            ""
        };
        std::fs::write(&bin, format!("#!/bin/sh\n{wait}{body}")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let root = dir.join("data");
        let engine = if restricted {
            Engine::restricted(root, hooks)
        } else {
            Engine::new(root, hooks)
        };
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: cli_id.into(),
                        cli: cli_id.into(),
                        label: cli_id.into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.to_string_lossy().into_owned(),
                        instance_id: cli_id.into(),
                        model: "m".into(),
                        title: "T".into(),
                        cwd: Some(cwd.to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        (engine, thread)
    }

    /// A persistent-session thread that may edit, so approval prompts reach the user.
    fn setup_edit(cli_id: &str, body: &str, dir: &Path) -> (Engine, ThreadSummary) {
        setup_with(cli_id, body, dir, false, Permissions::Edit, dir)
    }

    async fn send(
        engine: &Engine,
        thread: &ThreadSummary,
    ) -> (ThreadSendAccepted, UnboundedReceiver<ThreadStreamEvent>) {
        send_op(engine, &thread.thread_id, thread.revision, "s1").await
    }

    async fn send_op(
        engine: &Engine,
        thread_id: &str,
        revision: u64,
        operation: &str,
    ) -> (ThreadSendAccepted, UnboundedReceiver<ThreadStreamEvent>) {
        send_as("claude", engine, thread_id, revision, operation).await
    }

    async fn send_as(
        instance: &str,
        engine: &Engine,
        thread_id: &str,
        revision: u64,
        operation: &str,
    ) -> (ThreadSendAccepted, UnboundedReceiver<ThreadStreamEvent>) {
        send_text(instance, engine, thread_id, revision, operation, "hi").await
    }

    async fn send_text(
        instance: &str,
        engine: &Engine,
        thread_id: &str,
        revision: u64,
        operation: &str,
        text: &str,
    ) -> (ThreadSendAccepted, UnboundedReceiver<ThreadStreamEvent>) {
        let (tx, rx) = unbounded_channel();
        let accepted = engine
            .send(
                ThreadSend {
                    operation_id: operation.into(),
                    thread_id: thread_id.into(),
                    expected_revision: revision,
                    instance_id: instance.into(),
                    model: "m".into(),
                    text: text.into(),
                    attachments: vec![],
                },
                Arc::new(Recorder(tx)),
            )
            .await
            .unwrap();
        (accepted, rx)
    }

    fn assistant(engine: &Engine, thread_id: &str) -> ThreadMessage {
        let snap = engine.with(|i| i.store.snapshot(thread_id)).unwrap();
        snap.messages.into_iter().last().unwrap()
    }

    #[tokio::test]
    async fn cli_send_streams_and_persists_without_a_host_ui() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(
            r#"printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}}' '{"type":"result","result":"hello"}'"#,
            dir.path(),
            true,
        );
        let (accepted, mut rx) = send(&engine, &thread).await;
        let mut deltas = String::new();
        let message = loop {
            match rx.recv().await.expect("final event") {
                ThreadStreamEvent::Delta { text, .. } => deltas.push_str(&text),
                ThreadStreamEvent::Final { message, .. } => break message,
                ThreadStreamEvent::Activity { .. } => {}
            }
        };
        assert_eq!(deltas, "hello");
        assert_eq!(message.message_id, accepted.assistant.message_id);
        assert_eq!(message.state, MessageState::Completed);
        let stored = assistant(&engine, &thread.thread_id);
        assert_eq!(
            (stored.state, stored.content.as_str()),
            (MessageState::Completed, "hello")
        );
        assert!(!engine.is_active(&thread.thread_id).unwrap());
    }

    #[tokio::test]
    async fn stop_kills_the_cli_and_persists_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(
            r#"printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"part"}}}'
exec sleep 60"#,
            dir.path(),
            true,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        assert!(matches!(
            rx.recv().await,
            Some(ThreadStreamEvent::Delta { .. })
        ));
        let stopper = engine.clone();
        let id = thread.thread_id.clone();
        blocking(move || stopper.stop(&id)).await.unwrap();
        let Some(ThreadStreamEvent::Final { message, .. }) = rx.recv().await else {
            panic!("expected a final event");
        };
        assert_eq!(message.state, MessageState::Stopped);
        assert_eq!(assistant(&engine, &thread.thread_id).content, "part");
        assert!(engine.0.groups.lock().unwrap().is_empty());
    }

    /// Persistent-session fake: one prompt, a permission request, then an answer-dependent reply.
    const LIVE: &str = r#"
turn() {
  printf '%s\n' '{"type":"system","subtype":"init","session_id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}'
}
reply() {
  printf '%s\n' "{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"$1 $$\"}}}" '{"type":"result","result":"x"}'
}
read -r init
read -r first
turn
printf '%s\n' '{"type":"control_request","request_id":"R1","request":{"subtype":"can_use_tool","tool_name":"Write","input":{"file_path":"b.txt","content":"x"},"permission_suggestions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}],"tool_use_id":"toolu_1"}}'
read -r answer
case "$answer" in *'"behavior":"allow"'*) reply allowed;; *) reply denied;; esac
read -r second
turn
reply again
read -r third
"#;

    #[tokio::test]
    async fn live_session_asks_permission_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_edit("claude", LIVE, dir.path());
        let (_, mut rx) = send(&engine, &thread).await;
        let pending = loop {
            if let Some(ThreadStreamEvent::Activity { activity, .. }) = rx.recv().await {
                break activity;
            }
        };
        assert_eq!(pending.id, "toolu_1");
        assert_eq!(pending.kind, ActivityKind::Edit);
        assert_eq!(pending.status, ActivityStatus::Running);
        assert_eq!(
            pending.approval,
            Some(Approval {
                request_id: "R1".into(),
                state: ApprovalState::Pending,
                can_remember: true
            })
        );
        let tid = thread.thread_id.clone();
        assert!(engine.respond(&tid, "nope", Decision::Allow).is_err());
        engine.respond(&tid, "R1", Decision::AllowSession).unwrap();
        assert_eq!(
            engine.respond(&tid, "R1", Decision::Allow).unwrap_err(),
            "This request is no longer pending."
        );
        let (summary, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Completed);
        let first_pid = message
            .content
            .strip_prefix("allowed ")
            .expect("allowed")
            .to_string();
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Allowed);
        // The native session id was stored from the init line.
        let stored = engine.with(|i| i.store.native_session(&tid)).unwrap();
        assert_eq!(
            stored.as_deref(),
            Some("0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d")
        );
        assert_eq!(engine.0.sessions.lock().unwrap().len(), 1);
        // The second turn runs in the same process.
        let (_, mut rx) = send_op(&engine, &tid, summary.revision, "s2").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.content, format!("again {first_pid}"));
        engine.reap_idle(Duration::ZERO);
        assert!(engine.0.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stop_interrupts_a_pending_prompt_and_expires_it() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
read -r first
printf '%s\n' '{"type":"control_request","request_id":"R1","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"tool_use_id":"toolu_1"}}'
read -r deny
printf '%s\n' "$deny" > denied.txt
read -r interrupt
printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true}'
read -r never"#;
        let (engine, thread) = setup_edit("claude", body, dir.path());
        let (_, mut rx) = send(&engine, &thread).await;
        let ThreadStreamEvent::Activity { activity, .. } = rx.recv().await.unwrap() else {
            panic!("expected the prompt");
        };
        assert!(!activity.approval.unwrap().can_remember);
        let (stopper, id) = (engine.clone(), thread.thread_id.clone());
        blocking(move || stopper.stop(&id)).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Stopped);
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Expired);
        assert_eq!(a.status, ActivityStatus::Failed);
        let denied = std::fs::read_to_string(dir.path().join("denied.txt")).unwrap();
        assert!(denied.contains(r#""behavior":"deny""#) && denied.contains(r#""interrupt":true"#));
        // The process answered the interrupt, so it was kept.
        assert_eq!(engine.0.sessions.lock().unwrap().len(), 1);
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn live_session_death_fails_the_turn_and_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(
            "read -r a\nread -r b\necho oops >&2\nexit 3",
            dir.path(),
            false,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Failed);
        let error = message.error.unwrap();
        assert!(
            error.contains("The CLI exited") && error.contains("oops"),
            "{error}"
        );
        assert!(engine.0.sessions.lock().unwrap().is_empty());
    }

    /// Persistent app-server fake: handshake, one approval round trip, then a second turn.
    /// The client's request ids are deterministic: initialize 1, thread/start 2, turns 3 and 4.
    const SERVER: &str = r#"
read -r init
printf '%s\n' '{"id":1,"result":{"userAgent":"x"}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}'
read -r first
printf '%s\n' '{"id":3,"result":{"turn":{"id":"T1","status":"inProgress"}}}' '{"method":"turn/started","params":{"turn":{"id":"T1"}}}' '{"method":"item/started","params":{"item":{"type":"commandExecution","id":"I1","command":"/bin/zsh -lc ls","status":"inProgress"}}}'
printf '%s\n' '{"id":8,"method":"item/tool/requestUserInput","params":{}}'
printf '%s\n' '{"id":7,"method":"item/commandExecution/requestApproval","params":{"itemId":"I1","command":"/bin/zsh -lc ls","availableDecisions":["accept","acceptForSession","cancel"]}}'
read -r refused
printf '%s\n' "$refused" > refused.txt
read -r answer
reply() {
  printf '%s\n' '{"method":"item/completed","params":{"item":{"type":"commandExecution","id":"I1","command":"/bin/zsh -lc ls","status":"completed","exitCode":0}}}' "{\"method\":\"item/agentMessage/delta\",\"params\":{\"itemId\":\"M$2\",\"delta\":\"$1 $$\"}}" "{\"method\":\"turn/completed\",\"params\":{\"turn\":{\"id\":\"$3\",\"status\":\"completed\"}}}"
}
case "$answer" in *'"decision":"acceptForSession"'*) reply session 1 T1;; *) reply other 1 T1;; esac
read -r second
printf '%s\n' '{"id":4,"result":{"turn":{"id":"T2"}}}'
reply again 2 T2
read -r third
"#;

    #[tokio::test]
    async fn codex_server_asks_approval_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_edit("codex", SERVER, dir.path());
        let (_, mut rx) = send_as("codex", &engine, &thread.thread_id, thread.revision, "s1").await;
        let pending = loop {
            if let Some(ThreadStreamEvent::Activity { activity, .. }) = rx.recv().await
                && activity.approval.is_some()
            {
                break activity;
            }
        };
        assert_eq!(engine.run_state(&thread.thread_id), RunState::Waiting);
        assert_eq!(pending.id, "I1");
        assert_eq!(pending.kind, ActivityKind::Execute);
        assert_eq!(pending.title, "ls");
        assert_eq!(pending.status, ActivityStatus::Running);
        let rid = pending.approval.as_ref().unwrap().request_id.clone();
        assert!(rid.ends_with(":7"), "{rid}");
        assert_eq!(
            pending.approval,
            Some(Approval {
                request_id: rid.clone(),
                state: ApprovalState::Pending,
                can_remember: true
            })
        );
        let tid = thread.thread_id.clone();
        assert!(engine.respond(&tid, "nope", Decision::Allow).is_err());
        // The bare JSON-RPC id of a (possibly earlier) process never matches.
        assert!(engine.respond(&tid, "7", Decision::Allow).is_err());
        engine.respond(&tid, &rid, Decision::AllowSession).unwrap();
        assert_eq!(
            engine.respond(&tid, &rid, Decision::Allow).unwrap_err(),
            "This request is no longer pending."
        );
        let (summary, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let pid = message
            .content
            .strip_prefix("session ")
            .expect("accepted for the session")
            .to_string();
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Allowed);
        assert_eq!(a.status, ActivityStatus::Completed);
        // Unsupported server requests were refused with a JSON-RPC error.
        let refused = std::fs::read_to_string(dir.path().join("refused.txt")).unwrap();
        assert!(
            refused.contains(r#""id":8"#) && refused.contains("-32601"),
            "{refused}"
        );
        let stored = engine.with(|i| i.store.native_session(&tid)).unwrap();
        assert_eq!(
            stored.as_deref(),
            Some("0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d")
        );
        // The second turn runs in the same process without a new handshake.
        let (_, mut rx) = send_as("codex", &engine, &tid, summary.revision, "s2").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.content, format!("again {pid}"));
        assert_eq!(engine.0.codex.lock().unwrap().len(), 1);
        assert!(engine.0.sessions.lock().unwrap().is_empty());
        engine.reap_idle(Duration::ZERO);
        assert!(engine.0.codex.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stop_interrupts_the_codex_turn_and_expires_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
printf '%s\n' '{"id":1,"result":{}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"th-1"}}}'
read -r first
printf '%s\n' '{"id":3,"result":{"turn":{"id":"T1"}}}' '{"id":5,"method":"item/fileChange/requestApproval","params":{"itemId":"F1","reason":"write"}}'
read -r declined
printf '%s\n' "$declined" > declined.txt
read -r interrupt
printf '%s\n' "$interrupt" > interrupt.txt
printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"interrupted"}}}'
read -r never"#;
        let (engine, thread) = setup_edit("codex", body, dir.path());
        let (_, mut rx) = send_as("codex", &engine, &thread.thread_id, thread.revision, "s1").await;
        let ThreadStreamEvent::Activity { activity, .. } = rx.recv().await.unwrap() else {
            panic!("expected the prompt");
        };
        assert_eq!(activity.kind, ActivityKind::Edit);
        let (stopper, id) = (engine.clone(), thread.thread_id.clone());
        blocking(move || stopper.stop(&id)).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Stopped);
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Expired);
        assert_eq!(a.status, ActivityStatus::Failed);
        let declined = std::fs::read_to_string(dir.path().join("declined.txt")).unwrap();
        assert!(declined.contains(r#""decision":"decline""#), "{declined}");
        let interrupt = std::fs::read_to_string(dir.path().join("interrupt.txt")).unwrap();
        assert!(
            interrupt.contains(r#""method":"turn/interrupt""#)
                && interrupt.contains(r#""turnId":"T1""#)
                && interrupt.contains(r#""threadId":"th-1""#),
            "{interrupt}"
        );
        // The server answered the interrupt, so it was kept.
        assert_eq!(engine.0.codex.lock().unwrap().len(), 1);
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn codex_server_death_fails_the_turn_and_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_cli(
            "codex",
            "read -r a\necho oops >&2\nexit 3",
            dir.path(),
            false,
        );
        let (_, mut rx) = send_as("codex", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Failed);
        let error = message.error.unwrap();
        assert!(error.contains("oops"), "{error}");
        assert!(engine.0.codex.lock().unwrap().is_empty());
    }

    /// Handshake of the fake ACP agents below. The client's request ids are deterministic:
    /// initialize 1, session/new 2, session/set_mode 3 (read-only threads), turns 4 and 5.
    const ACP_HANDSHAKE: &str = r#"
read -r init
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"promptCapabilities":{"image":false},"sessionCapabilities":{"resume":{}}}}}'
read -r new
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d","models":{"currentModelId":"m"}}}'
read -r mode
printf '%s\n' "$mode" > mode.txt
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{}}'
read -r first
"#;

    fn acp_script(rest: &str) -> String {
        format!("{ACP_HANDSHAKE}{rest}")
    }

    #[tokio::test]
    async fn acp_agent_asks_permission_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let body = acp_script(
            r#"
printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"T1","title":"Read a.txt","kind":"read","status":"in_progress"}}}'
printf '%s\n' '{"jsonrpc":"2.0","id":8,"method":"fs/read_text_file","params":{}}'
printf '%s\n' '{"jsonrpc":"2.0","id":"p7","method":"session/request_permission","params":{"toolCall":{"toolCallId":"T1"},"options":[{"optionId":"a1","name":"Allow","kind":"allow_once"},{"optionId":"a2","name":"Always","kind":"allow_always"},{"optionId":"r1","name":"Deny","kind":"reject_once"}]}}'
read -r refused
printf '%s\n' "$refused" > refused.txt
read -r answer
reply() {
  printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"T1","status":"completed"}}}' "{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"$1 $$\"}}}}" "{\"jsonrpc\":\"2.0\",\"id\":$2,\"result\":{\"stopReason\":\"end_turn\",\"usage\":{\"inputTokens\":3,\"outputTokens\":1}}}"
}
case "$answer" in *'"optionId":"a2"'*) reply session 4;; *) reply other 4;; esac
read -r second
reply again 5
read -r third
"#,
        );
        let (engine, thread) = setup_cli("agy", &body, dir.path(), false);
        let (_, mut rx) = send_as("agy", &engine, &thread.thread_id, thread.revision, "s1").await;
        let pending = loop {
            if let Some(ThreadStreamEvent::Activity { activity, .. }) = rx.recv().await
                && activity.approval.is_some()
            {
                break activity;
            }
        };
        assert_eq!(pending.id, "T1");
        assert_eq!(pending.kind, ActivityKind::Read);
        assert_eq!(pending.title, "Read a.txt");
        assert_eq!(pending.status, ActivityStatus::Running);
        let rid = pending.approval.as_ref().unwrap().request_id.clone();
        assert!(rid.ends_with(":p7"), "{rid}");
        assert_eq!(
            pending.approval,
            Some(Approval {
                request_id: rid.clone(),
                state: ApprovalState::Pending,
                can_remember: true
            })
        );
        let tid = thread.thread_id.clone();
        assert!(engine.respond(&tid, "nope", Decision::Allow).is_err());
        // The bare JSON-RPC id of a (possibly earlier) process never matches.
        assert!(engine.respond(&tid, "p7", Decision::Allow).is_err());
        engine.respond(&tid, &rid, Decision::AllowSession).unwrap();
        assert_eq!(
            engine.respond(&tid, &rid, Decision::Allow).unwrap_err(),
            "This request is no longer pending."
        );
        let (summary, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let pid = message
            .content
            .strip_prefix("session ")
            .expect("allowed for the session")
            .to_string();
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Allowed);
        assert_eq!(a.status, ActivityStatus::Completed);
        assert_eq!(message.usage.as_ref().unwrap().input_tokens, 3);
        let refused = std::fs::read_to_string(dir.path().join("refused.txt")).unwrap();
        assert!(
            refused.contains(r#""id":8"#) && refused.contains("-32601"),
            "{refused}"
        );
        // A read-only thread runs in the agent's plan mode.
        let mode = std::fs::read_to_string(dir.path().join("mode.txt")).unwrap();
        assert!(
            mode.contains(r#""method":"session/set_mode""#) && mode.contains(r#""modeId":"plan""#),
            "{mode}"
        );
        let stored = engine.with(|i| i.store.native_session(&tid)).unwrap();
        assert_eq!(
            stored.as_deref(),
            Some("0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d")
        );
        // The second turn runs in the same process without a new handshake.
        let (_, mut rx) = send_as("agy", &engine, &tid, summary.revision, "s2").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.content, format!("again {pid}"));
        assert_eq!(engine.0.acp.lock().unwrap().len(), 1);
        assert!(engine.0.codex.lock().unwrap().is_empty());
        engine.reap_idle(Duration::ZERO);
        assert!(engine.0.acp.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn acp_read_only_thread_rejects_changes_itself() {
        let dir = tempfile::tempdir().unwrap();
        let body = acp_script(
            r#"
printf '%s\n' '{"jsonrpc":"2.0","id":9,"method":"session/request_permission","params":{"toolCall":{"toolCallId":"E1","title":"Edit a.txt","kind":"edit","status":"pending"},"options":[{"optionId":"a1","name":"Allow","kind":"allow_once"},{"optionId":"r1","name":"Deny","kind":"reject_once"}]}}'
read -r rejected
printf '%s\n' "$rejected" > rejected.txt
printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"no"}}}}' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
read -r never
"#,
        );
        let (engine, thread) = setup_cli("kimi", &body, dir.path(), false);
        let (_, mut rx) = send_as("kimi", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Denied);
        assert_eq!(a.status, ActivityStatus::Failed);
        let rejected = std::fs::read_to_string(dir.path().join("rejected.txt")).unwrap();
        assert!(
            rejected.contains(r#""id":9"#) && rejected.contains(r#""optionId":"r1""#),
            "{rejected}"
        );
        engine.kill_cli_groups();
    }

    /// Reasonix refuses a folder it cannot add; Crush, Kilo and Qwen say nothing after a denial.
    #[tokio::test]
    async fn acp_refused_folder_and_silent_denial_are_not_failures() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"
read -r init
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"agentCapabilities":{"sessionCapabilities":{"additionalDirectories":{}}}}}'
read -r with
printf '%s\n' '{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"this folder cannot be added"}}'
read -r without
printf '%s\n' "$with" "$without" > opened.txt
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"sessionId":"S1","models":{"currentModelId":"m"}}}'
read -r mode
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{}}'
read -r prompt
printf '%s\n' '{"jsonrpc":"2.0","id":9,"method":"session/request_permission","params":{"toolCall":{"toolCallId":"E1","title":"Edit a.txt","kind":"edit"},"options":[{"optionId":"r1","name":"Deny","kind":"reject_once"}]}}'
read -r rejected
printf '%s\n' '{"jsonrpc":"2.0","id":5,"result":{"stopReason":"end_turn"}}'
read -r never
"#;
        let (engine, thread) = setup_cli("reasonix", body, dir.path(), false);
        let (_, mut rx) = send_as(
            "reasonix",
            &engine,
            &thread.thread_id,
            thread.revision,
            "s1",
        )
        .await;
        let (_, message) = final_of(&mut rx).await;
        let opened = std::fs::read_to_string(dir.path().join("opened.txt")).unwrap();
        let sent: Vec<bool> = opened
            .lines()
            .map(|l| l.contains("additionalDirectories"))
            .collect();
        assert_eq!(sent, [true, false], "{opened}");
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.is_empty());
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn stop_cancels_the_acp_turn_and_expires_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let body = acp_script(
            r#"
printf '%s\n' '{"jsonrpc":"2.0","id":5,"method":"session/request_permission","params":{"toolCall":{"toolCallId":"F1","title":"Fetch","kind":"fetch"},"options":[{"optionId":"a1","name":"Allow","kind":"allow_once"}]}}'
read -r cancel
printf '%s\n' "$cancel" > cancel.txt
read -r declined
printf '%s\n' "$declined" > declined.txt
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"cancelled"}}'
read -r never
"#,
        );
        let (engine, thread) = setup_cli("agy", &body, dir.path(), false);
        let (_, mut rx) = send_as("agy", &engine, &thread.thread_id, thread.revision, "s1").await;
        let ThreadStreamEvent::Activity { activity, .. } = rx.recv().await.unwrap() else {
            panic!("expected the prompt");
        };
        assert_eq!(activity.kind, ActivityKind::Fetch);
        let (stopper, id) = (engine.clone(), thread.thread_id.clone());
        blocking(move || stopper.stop(&id)).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Stopped);
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Expired);
        assert_eq!(a.status, ActivityStatus::Failed);
        let cancel = std::fs::read_to_string(dir.path().join("cancel.txt")).unwrap();
        assert!(
            cancel.contains(r#""method":"session/cancel""#) && !cancel.contains(r#""id""#),
            "{cancel}"
        );
        let declined = std::fs::read_to_string(dir.path().join("declined.txt")).unwrap();
        assert!(declined.contains(r#""outcome":"cancelled""#), "{declined}");
        // The agent ended the turn itself, so the process was kept.
        assert_eq!(engine.0.acp.lock().unwrap().len(), 1);
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn acp_agent_death_fails_the_turn_and_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_cli(
            "kimi",
            "read -r a\necho oops >&2\nexit 3",
            dir.path(),
            false,
        );
        let (_, mut rx) = send_as("kimi", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Failed);
        let error = message.error.unwrap();
        assert!(error.contains("oops"), "{error}");
        assert!(engine.0.acp.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn claude_read_only_thread_denies_changing_tools_itself() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
read -r first
printf '%s\n' '{"type":"control_request","request_id":"R1","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"rm x"},"tool_use_id":"toolu_1"}}'
read -r deny
printf '%s\n' "$deny" > denied.txt
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"no"}}}' '{"type":"result","result":"x"}'
read -r never"#;
        let (engine, thread) = setup(body, dir.path(), false);
        let (_, mut rx) = send(&engine, &thread).await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Completed);
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Denied);
        assert_eq!(a.status, ActivityStatus::Failed);
        let denied = std::fs::read_to_string(dir.path().join("denied.txt")).unwrap();
        assert!(denied.contains(r#""behavior":"deny""#), "{denied}");
        let tid = thread.thread_id.clone();
        assert!(engine.respond(&tid, "R1", Decision::Allow).is_err());
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn codex_read_only_thread_declines_approvals_itself() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
printf '%s\n' '{"id":1,"result":{}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"th-1"}}}'
read -r first
printf '%s\n' '{"id":3,"result":{"turn":{"id":"T1"}}}' '{"id":5,"method":"item/fileChange/requestApproval","params":{"itemId":"F1","reason":"write"}}'
read -r declined
printf '%s\n' "$declined" > declined.txt
printf '%s\n' '{"method":"item/agentMessage/delta","params":{"itemId":"M","delta":"no"}}' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"completed"}}}'
read -r never"#;
        let (engine, thread) = setup_cli("codex", body, dir.path(), false);
        let (_, mut rx) = send_as("codex", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let a = &message.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Denied);
        assert_eq!(a.status, ActivityStatus::Failed);
        let declined = std::fs::read_to_string(dir.path().join("declined.txt")).unwrap();
        assert!(declined.contains(r#""decision":"decline""#), "{declined}");
        engine.kill_cli_groups();
    }

    /// A fake ACP agent whose `session/new` result carries `modes`; `mode_reply` answers
    /// `session/set_mode` (None: the client must not send it, so the prompt is request 3).
    fn acp_modes_script(modes: &str, mode_reply: Option<&str>) -> String {
        let (set_mode, prompt) = match mode_reply {
            Some(r) => (format!("read -r mode\nprintf '%s\\n' '{r}'\n"), 4),
            None => (String::new(), 3),
        };
        format!(
            r#"
read -r init
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{}}}}}}'
read -r new
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d","models":{{"currentModelId":"m"}},{modes}}}}}'
{set_mode}read -r first
printf '%s\n' "$first" > first.txt
printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"ok"}}}}}}}}' '{{"jsonrpc":"2.0","id":{prompt},"result":{{"stopReason":"end_turn"}}}}'
read -r never
"#
        )
    }

    /// A fake ACP agent with other efforts for each model; it logs what the client sets.
    /// `b` is the user's own model and has no effort.
    const ACP_EFFORTS: &str = r#"
model=b effort=default
while read -r line; do
  id=${line#*'"id":'}; id=${id%%[,\}]*}
  value=${line#*'"value":"'}; value=${value%%'"'*}
  case "$line" in
    *'"initialize"'*) result='{"agentCapabilities":{"sessionCapabilities":{"resume":{},"delete":{}}}}' ;;
    *'"session/prompt"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}}}}'
      result='{"stopReason":"end_turn"}' ;;
    *'"session/delete"'*) echo delete >> sets.txt; result='{}' ;;
    *)
      case "$line" in
        *'"configId":"model"'*) model=$value effort=default; echo "model $value" >> sets.txt ;;
        *'"configId":"effort"'*) effort=$value; echo "effort $value" >> sets.txt ;;
        *'"session/resume"'*) model=a effort=low; echo resume >> sets.txt ;;
      esac
      case "$model" in
        a) list='{"value":"low"},{"value":"high"},{"value":"default"}' ;;
        b) list= ;;
        c) list='{"value":"max"},{"value":"default"}' ;;
      esac
      efforts=
      [ -n "$list" ] && efforts=",{\"id\":\"effort\",\"category\":\"thought_level\",\"currentValue\":\"$effort\",\"options\":[$list]}"
      result="{\"sessionId\":\"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d\",\"modes\":{\"availableModes\":[{\"id\":\"plan\"}],\"currentModeId\":\"plan\"},\"configOptions\":[{\"id\":\"model\",\"category\":\"model\",\"currentValue\":\"$model\",\"options\":[{\"value\":\"a\",\"name\":\"A\"},{\"value\":\"b\"},{\"value\":\"c\"}]}$efforts]}" ;;
  esac
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":$result}"
done
"#;

    #[tokio::test]
    async fn acp_models_come_with_their_own_efforts_before_any_chat() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _) = setup_cli("opencode", ACP_EFFORTS, dir.path(), false);
        let list = engine.cli_models("opencode", false, || None).await;
        let list: Vec<(&str, &str, String)> = list
            .iter()
            .map(|m| (m.id.as_str(), m.label.as_str(), m.efforts.join(" ")))
            .collect();
        assert_eq!(
            list,
            [
                ("b", "b", String::new()),
                ("a", "A", "low high".into()),
                ("c", "c", "max".into())
            ]
        );
        // The user's own model is put back and the session removed.
        let sets = dir.path().join("data/agent-models/sets.txt");
        let asked = "model a\nmodel c\nmodel b\ndelete\n";
        assert_eq!(std::fs::read_to_string(&sets).unwrap(), asked);
        // Known from now on; only a refresh asks again.
        engine.cli_models("opencode", false, || None).await;
        assert_eq!(std::fs::read_to_string(&sets).unwrap(), asked);
        engine.cli_models("opencode", true, || None).await;
        assert_eq!(std::fs::read_to_string(&sets).unwrap(), asked.repeat(2));
        // An agent that cannot remove its session is asked in the same one again.
        let dir = tempfile::tempdir().unwrap();
        let keeps = ACP_EFFORTS.replace(r#","delete":{}"#, "");
        let (engine, _) = setup_cli("opencode", &keeps, dir.path(), false);
        let sets = dir.path().join("data/agent-models/sets.txt");
        for resumed in [false, true] {
            assert_eq!(engine.cli_models("opencode", true, || None).await.len(), 3);
            let log = std::fs::read_to_string(&sets).unwrap();
            assert_eq!(log.contains("resume"), resumed, "{log}");
        }
        // An agent that does not start leaves only the CLI's default.
        let dir = tempfile::tempdir().unwrap();
        let (engine, _) = setup_cli("opencode", "exit 1", dir.path(), false);
        let list = engine.cli_models("opencode", false, || None).await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, cli::DEFAULT_MODEL);
    }

    #[tokio::test]
    async fn acp_turn_sets_the_effort_the_model_has() {
        for (model, effort, resume, sets) in [
            ("a", Some("high"), false, "model a\neffort high\n"),
            // Not one of this model's: its default, not what the session ran with.
            ("a", Some("max"), false, "model a\n"),
            ("a", Some("max"), true, "resume\neffort default\n"),
            ("b", Some("high"), false, ""),
            (cli::DEFAULT_MODEL, None, false, ""),
            // A resumed session goes back to the default by name.
            ("a", None, true, "resume\neffort default\n"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (engine, thread) = setup_cli("opencode", ACP_EFFORTS, dir.path(), false);
            let tid = thread.thread_id.clone();
            let thread = engine
                .with(|i| {
                    if resume {
                        let id = "0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d";
                        i.store.set_native_session(&tid, Some(id))?;
                    }
                    let change = ThreadUpdate {
                        thread_id: tid.clone(),
                        expected_revision: thread.revision,
                        instance_id: None,
                        model: Some(model.into()),
                        title: None,
                        effort: Some(effort.map(Into::into)),
                        permissions: None,
                    };
                    i.store.update(&change, |_| Ok(()))
                })
                .unwrap();
            let (tx, mut rx) = unbounded_channel();
            let request = ThreadSend {
                operation_id: "s1".into(),
                thread_id: tid,
                expected_revision: thread.revision,
                instance_id: "opencode".into(),
                model: model.into(),
                text: "hi".into(),
                attachments: vec![],
            };
            engine.send(request, Arc::new(Recorder(tx))).await.unwrap();
            let (_, message) = final_of(&mut rx).await;
            assert_eq!(message.content, "ok", "{:?}", message.error);
            let log = std::fs::read_to_string(dir.path().join("sets.txt")).unwrap_or_default();
            assert_eq!(log, sets, "{model} {effort:?}");
            engine.kill_cli_groups();
        }
    }

    const MODE_REFUSED: &str =
        r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"nope"}}"#;

    async fn acp_turn(body: &str, permissions: Permissions, dir: &Path) -> (Engine, ThreadMessage) {
        let (engine, thread) = setup_with("kimi", body, dir, false, permissions, dir);
        let (_, mut rx) = send_as("kimi", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        (engine, message)
    }

    #[tokio::test]
    async fn acp_read_only_and_edit_need_their_mode() {
        let plan_listed = r#""modes":{"availableModes":[{"id":"plan"},{"id":"default"}]}"#;
        for (permissions, name, modes, reply) in [
            // set_mode refused
            (
                Permissions::ReadOnly,
                "read-only",
                plan_listed,
                Some(MODE_REFUSED),
            ),
            (Permissions::Edit, "edit", plan_listed, Some(MODE_REFUSED)),
            // no matching mode listed
            (
                Permissions::ReadOnly,
                "read-only",
                r#""modes":{"availableModes":[{"id":"default"}]}"#,
                None,
            ),
            (
                Permissions::Edit,
                "edit",
                r#""modes":{"availableModes":[{"id":"plan"}]}"#,
                None,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (engine, message) =
                acp_turn(&acp_modes_script(modes, reply), permissions, dir.path()).await;
            assert_eq!(message.state, MessageState::Failed, "{name}");
            assert_eq!(
                message.error.as_deref(),
                Some(format!("This agent did not accept the {name} mode.").as_str())
            );
            assert!(engine.0.acp.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn acp_full_access_ignores_a_refused_mode_and_a_current_mode_is_not_set_again() {
        let dir = tempfile::tempdir().unwrap();
        let body = acp_modes_script(
            r#""modes":{"availableModes":[{"id":"yolo"}]}"#,
            Some(MODE_REFUSED),
        );
        let (engine, message) = acp_turn(&body, Permissions::Full, dir.path()).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        engine.kill_cli_groups();

        let dir = tempfile::tempdir().unwrap();
        let current = r#""modes":{"currentModeId":"plan","availableModes":[{"id":"plan"}]}"#;
        let (engine, message) = acp_turn(
            &acp_modes_script(current, None),
            Permissions::ReadOnly,
            dir.path(),
        )
        .await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let first = std::fs::read_to_string(dir.path().join("first.txt")).unwrap();
        assert!(first.contains(r#""method":"session/prompt""#), "{first}");
        engine.kill_cli_groups();
    }

    /// Stored native session after one send of `body` on a thread that had one.
    async fn session_after(body: &str, restricted: bool) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(body, dir.path(), restricted);
        let id = "0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d";
        let tid = thread.thread_id.clone();
        engine
            .with(|i| i.store.set_native_session(&tid, Some(id)))
            .unwrap();
        let (_, mut rx) = send(&engine, &thread).await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Failed);
        engine.kill_cli_groups();
        engine.with(|i| i.store.native_session(&tid)).unwrap()
    }

    #[tokio::test]
    async fn only_a_failed_start_clears_the_stored_session() {
        let id = Some("0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d".to_string());
        let limited = r#"{"type":"result","is_error":true,"result":"Rate limited"}"#;
        // One-shot CLI: dies without output (unknown --resume) vs. fails after speaking.
        assert_eq!(session_after("exit 1", true).await, None);
        assert_eq!(
            session_after(&format!("echo '{limited}'\nexit 1"), true).await,
            id
        );
        // Persistent CLI: dies before any output vs. a failed turn.
        assert_eq!(session_after("read -r init\nexit 1", false).await, None);
        let turn = format!("read -r init\nread -r first\necho '{limited}'\nread -r never");
        assert_eq!(session_after(&turn, false).await, id);
    }

    #[tokio::test]
    async fn bounded_discards_a_late_result() {
        let (tx, rx) = std::sync::mpsc::channel();
        let slow = bounded(
            Duration::from_millis(50),
            || {
                std::thread::sleep(Duration::from_millis(300));
                7
            },
            move |late| tx.send(late).unwrap(),
        )
        .await;
        assert_eq!(slow, None);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 7);
        assert_eq!(bounded(Duration::from_secs(5), || 1, |_| ()).await, Some(1));
    }

    #[tokio::test]
    async fn stop_during_the_checkpoint_ends_the_turn_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        // Hashing a GiB of zeros keeps `git add` busy for seconds.
        let big = std::fs::File::create(repo.join("big.bin")).unwrap();
        big.set_len(1 << 30).unwrap();
        let marker = dir.path().join("started");
        let body = format!("touch {}\n{EDITING_CLI}", marker.display());
        let (engine, thread) =
            setup_with("claude", &body, dir.path(), true, Permissions::Edit, &repo);
        let (_, mut rx) = send(&engine, &thread).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (stopper, id) = (engine.clone(), thread.thread_id.clone());
        blocking(move || stopper.stop(&id)).await.unwrap();
        let message = tokio::time::timeout(Duration::from_secs(2), final_message(&mut rx))
            .await
            .expect("the stop must not wait for the checkpoint");
        assert_eq!(message.state, MessageState::Stopped);
        assert!(!marker.exists(), "the CLI must not start after a stop");
    }

    #[test]
    fn approvals_settle_once_and_survive_tool_events() {
        let (tx, mut rx) = unbounded_channel();
        let sink = Recorder(tx);
        let mut acc = Acc::new();
        let mut a = act("t");
        a.approval = Some(Approval {
            request_id: "R".into(),
            state: ApprovalState::Pending,
            can_remember: false,
        });
        acc.upsert("m", &sink, a);
        // A later tool event without approval keeps the prompt.
        acc.upsert("m", &sink, act("t"));
        assert_eq!(
            acc.activity[0].approval.as_ref().unwrap().state,
            ApprovalState::Pending
        );
        acc.settle("m", &sink, |r| r == "other", ApprovalState::Allowed);
        assert_eq!(
            acc.activity[0].approval.as_ref().unwrap().state,
            ApprovalState::Pending
        );
        acc.settle("m", &sink, |r| r == "R", ApprovalState::Denied);
        // Only pending prompts move: expiry leaves an answered one alone.
        acc.settle("m", &sink, |_| true, ApprovalState::Expired);
        let a = &acc.activity[0];
        assert_eq!(a.approval.as_ref().unwrap().state, ApprovalState::Denied);
        assert_eq!(a.status, ActivityStatus::Running);
        let mut events = 0;
        while rx.try_recv().is_ok() {
            events += 1;
        }
        assert_eq!(events, 3); // insert, tool event, denied
    }

    #[test]
    fn group_guard_untracks_and_exit_drains() {
        let engine = Engine::new(
            PathBuf::new(),
            Hooks {
                api_key: Box::new(|_| Ok(None)),
                threads_changed: Box::new(|_, _| {}),
                resolve_cli: Box::new(|_| None),
            },
        );
        let guard = engine.track_group(Some(4_000_000_000)); // not a real group
        assert_eq!(engine.0.groups.lock().unwrap().len(), 1);
        drop(guard);
        assert!(engine.0.groups.lock().unwrap().is_empty());
        let _held = engine.track_group(Some(4_000_000_000));
        engine.kill_cli_groups();
        assert!(engine.0.groups.lock().unwrap().is_empty());
    }

    #[test]
    fn active_guard_removes_its_own_entry_only() {
        let engine = Engine::new(
            PathBuf::new(),
            Hooks {
                api_key: Box::new(|_| Ok(None)),
                threads_changed: Box::new(|_, _| {}),
                resolve_cli: Box::new(|_| None),
            },
        );
        let first = ActiveGuard::new(&engine, "t".into()).unwrap();
        let second = ActiveGuard::new(&engine, "t".into()).unwrap();
        drop(first);
        assert!(engine.active().unwrap().contains_key("t"));
        let handle = std::thread::spawn(move || {
            let _guard = second;
            panic!("stream failed");
        });
        assert!(handle.join().is_err());
        assert!(engine.active().unwrap().is_empty());
    }

    #[test]
    fn truncation_notes() {
        assert_eq!(truncation_note(Some("length")), Some(NOTE_LIMIT));
        assert_eq!(truncation_note(Some("max_tokens")), Some(NOTE_LIMIT));
        assert_eq!(truncation_note(Some("stop")), None);
        assert_eq!(truncation_note(None), None);
    }

    fn act(id: &str) -> Activity {
        Activity {
            id: id.into(),
            kind: ActivityKind::Other,
            title: "t".into(),
            status: ActivityStatus::Running,
            at: 0,
            detail: None,
            diff: None,
            approval: None,
            question: None,
        }
    }

    #[test]
    fn activities_anchor_at_utf16_offsets_and_stay_bounded() {
        let (tx, mut rx) = unbounded_channel();
        let sink = Recorder(tx);
        let mut acc = Acc::new();
        assert!(acc.push("m", &sink, "zażółć \u{1F600}".into()));
        acc.upsert("m", &sink, act("a"));
        assert_eq!(acc.activity[0].at, 9); // 7 BMP units + one surrogate pair
        assert!(acc.push("m", &sink, "!".into()));
        let mut update = act("a");
        update.status = ActivityStatus::Completed;
        update.detail = Some("é".repeat(DETAIL_CAP));
        update.diff = Some(ActivityDiff {
            path: "p".into(),
            before: Some("x".repeat(DIFF_CAP + 1)),
            after: "é".repeat(DIFF_CAP),
        });
        acc.upsert("m", &sink, update);
        let a = &acc.activity[0];
        assert_eq!((a.at, a.status), (9, ActivityStatus::Completed));
        assert_eq!(a.detail.as_ref().unwrap().len(), DETAIL_CAP);
        let d = a.diff.as_ref().unwrap();
        assert_eq!(
            (d.before.as_ref().unwrap().len(), d.after.len()),
            (DIFF_CAP, DIFF_CAP)
        );
        for i in 0..MAX_ACTIVITIES + 5 {
            acc.upsert("m", &sink, act(&format!("n{i}")));
        }
        assert_eq!(acc.activity.len(), MAX_ACTIVITIES);
        let mut events = 0;
        while let Ok(e) = rx.try_recv() {
            events += matches!(e, ThreadStreamEvent::Activity { .. }) as usize;
        }
        // 1 first insert + 1 update + the capped inserts; overflow ids emit nothing.
        assert_eq!(events, 2 + MAX_ACTIVITIES - 1);
    }

    #[test]
    fn text_after_an_activity_is_separated_and_approvals_bypass_the_cap() {
        let (tx, _rx) = unbounded_channel();
        let sink = Recorder(tx);
        let mut acc = Acc::new();
        assert!(acc.push("m", &sink, "starts.".into()));
        acc.upsert("m", &sink, act("a"));
        assert!(acc.push("m", &sink, "The port".into()));
        assert!(acc.push("m", &sink, " ok".into()));
        assert_eq!(acc.content, "starts.\n\nThe port ok");
        assert_eq!(acc.activity[0].at, 7);
        assert_eq!(acc.utf16, acc.content.encode_utf16().count() as u64);
        for i in 0..MAX_ACTIVITIES {
            acc.upsert("m", &sink, act(&format!("n{i}")));
        }
        let mut asked = act("ask");
        asked.approval = Some(Approval {
            request_id: "r".into(),
            state: ApprovalState::Pending,
            can_remember: false,
        });
        acc.upsert("m", &sink, asked);
        assert!(acc.activity.iter().any(|a| a.id == "ask"));
        close_activities(&mut acc.activity);
        let last = acc.activity.last().unwrap();
        assert_eq!(
            (last.status, last.approval.as_ref().unwrap().state),
            (ActivityStatus::Failed, ApprovalState::Expired)
        );
        assert!(
            acc.activity
                .iter()
                .all(|a| a.status != ActivityStatus::Running)
        );
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A git work tree `repo` holding a committed `a.txt`.
    fn repo(dir: &Path) -> std::path::PathBuf {
        let repo = dir.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "init"]);
        repo
    }

    const EDITING_CLI: &str = r#"echo two > a.txt
printf '%s\n' '{"type":"result","result":"done"}'"#;

    async fn final_message(rx: &mut UnboundedReceiver<ThreadStreamEvent>) -> ThreadMessage {
        loop {
            if let ThreadStreamEvent::Final { message, .. } = rx.recv().await.expect("final") {
                return message;
            }
        }
    }

    fn refs(repo: &Path) -> String {
        git(repo, &["for-each-ref", "refs/lomi/chat/"])
    }

    #[tokio::test]
    async fn editing_turn_records_changes_and_can_be_undone() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let (engine, thread) = setup_with(
            "claude",
            EDITING_CLI,
            dir.path(),
            true,
            Permissions::Edit,
            &repo,
        );
        let (accepted, mut rx) = send(&engine, &thread).await;
        let message = final_message(&mut rx).await;
        let changes = message.changes.clone().expect("changes");
        assert!(!changes.undone);
        assert_eq!(changes.files.len(), 1);
        assert_eq!(changes.files[0].path, "a.txt");
        assert_eq!(refs(&repo).lines().count(), 2);
        assert_eq!(assistant(&engine, &thread.thread_id).changes, Some(changes));

        let (e, t, m) = (
            engine.clone(),
            thread.thread_id.clone(),
            accepted.assistant.message_id.clone(),
        );
        let diff = blocking(move || {
            assert!(e.turn_diff(&t, &m, "other.txt").is_err());
            e.turn_diff(&t, &m, "a.txt")
        })
        .await
        .unwrap();
        assert!(diff.contains("+two"), "{diff}");

        let (e, t, m) = (
            engine.clone(),
            thread.thread_id.clone(),
            accepted.assistant.message_id.clone(),
        );
        let (report, revision) = blocking(move || e.turn_undo(&t, &m, None)).await.unwrap();
        assert_eq!(report.restored, vec!["a.txt".to_string()]);
        assert_eq!(
            std::fs::read_to_string(repo.join("a.txt")).unwrap(),
            "one\n"
        );
        assert!(
            assistant(&engine, &thread.thread_id)
                .changes
                .unwrap()
                .undone
        );
        assert!(
            engine
                .with(|i| i.store.thread(&thread.thread_id))
                .unwrap()
                .revision
                >= revision
        );

        let (e, t, m) = (
            engine.clone(),
            thread.thread_id.clone(),
            accepted.assistant.message_id.clone(),
        );
        assert!(blocking(move || e.turn_undo(&t, &m, None)).await.is_err());

        engine.remove_checkpoints(&thread.thread_id, repo.to_str());
        assert!(refs(&repo).is_empty());
    }

    #[tokio::test]
    async fn turn_without_edits_leaves_no_refs() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let (engine, thread) = setup_with(
            "claude",
            r#"printf '%s\n' '{"type":"result","result":"done"}'"#,
            dir.path(),
            true,
            Permissions::Full,
            &repo,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        assert!(final_message(&mut rx).await.changes.is_none());
        assert!(refs(&repo).is_empty());
    }

    #[tokio::test]
    async fn read_only_thread_captures_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let (engine, thread) = setup_with(
            "claude",
            EDITING_CLI,
            dir.path(),
            true,
            Permissions::ReadOnly,
            &repo,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        assert!(final_message(&mut rx).await.changes.is_none());
        assert!(refs(&repo).is_empty());
    }

    #[tokio::test]
    async fn non_git_thread_checkpoints_into_its_engine_root() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        let (engine, thread) = setup_with(
            "claude",
            EDITING_CLI,
            dir.path(),
            true,
            Permissions::Edit,
            &plain,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        let message = final_message(&mut rx).await;
        assert_eq!(message.state, MessageState::Completed, "{message:?}");
        assert!(message.changes.is_some());
        assert!(dir.path().join("data/checkpoints").is_dir());
        assert!(!plain.join(".git").exists());
    }

    #[tokio::test]
    async fn attaching_mid_turn_returns_state_consistent_with_delta_seq() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(
            r#"printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"part"}}}'
exec sleep 60"#,
            dir.path(),
            true,
        );
        let states = Arc::new(Mutex::new(Vec::new()));
        let seen = states.clone();
        engine.on_status(move |_, s| seen.lock().unwrap().push(s));
        assert!(engine.live(&thread.thread_id).is_none());
        let (accepted, mut rx) = send(&engine, &thread).await;
        let Some(ThreadStreamEvent::Delta { seq, .. }) = rx.recv().await else {
            panic!("expected a delta");
        };
        let live = engine.live(&thread.thread_id).expect("live turn");
        assert_eq!(live.message_id, accepted.assistant.message_id);
        assert_eq!((live.seq, live.content.as_str()), (seq, "part"));
        assert_eq!(engine.run_state(&thread.thread_id), RunState::Running);
        let stopper = engine.clone();
        let id = thread.thread_id.clone();
        blocking(move || stopper.stop(&id)).await.unwrap();
        final_message(&mut rx).await;
        assert!(engine.live(&thread.thread_id).is_none());
        assert_eq!(engine.run_state(&thread.thread_id), RunState::Idle);
        assert_eq!(
            *states.lock().unwrap(),
            vec![RunState::Running, RunState::Idle]
        );
    }

    #[tokio::test]
    async fn failed_cli_turn_is_classified() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup(
            r#"printf '%s\n' '{"type":"result","is_error":true,"result":"Not logged in"}'"#,
            dir.path(),
            true,
        );
        let (_, mut rx) = send(&engine, &thread).await;
        let m = final_message(&mut rx).await;
        assert_eq!(m.state, MessageState::Failed);
        assert_eq!(m.error_kind, Some(crate::errors::ErrorKind::Auth));
    }

    #[tokio::test]
    async fn selective_undo_marks_agent_files_and_validates_paths() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        std::fs::write(repo.join("b.txt"), "b\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "b"]);
        // The CLI edits both files but only reports an edit of a.txt (absolute path).
        let body = format!(
            r#"echo two > a.txt
echo two > b.txt
printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"tool_use","id":"t1","name":"Edit","input":{{"file_path":"{}/a.txt","old_string":"one","new_string":"two"}}}}]}}}}' '{{"type":"result","result":"done"}}'"#,
            repo.display()
        );
        let (engine, thread) =
            setup_with("claude", &body, dir.path(), true, Permissions::Edit, &repo);
        let (accepted, mut rx) = send(&engine, &thread).await;
        let message = final_message(&mut rx).await;
        let files = message.changes.unwrap().files;
        let agent: Vec<(&str, bool)> = files.iter().map(|f| (f.path.as_str(), f.agent)).collect();
        assert_eq!(agent, vec![("a.txt", true), ("b.txt", false)]);

        let undo = |paths: Option<Vec<String>>| {
            let (e, t, m) = (
                engine.clone(),
                thread.thread_id.clone(),
                accepted.assistant.message_id.clone(),
            );
            blocking(move || e.turn_undo(&t, &m, paths))
        };
        assert!(undo(Some(vec!["nope.txt".into()])).await.is_err());
        let (report, _) = undo(Some(vec!["a.txt".into()])).await.unwrap();
        assert_eq!(report.restored, vec!["a.txt".to_string()]);
        assert_eq!(
            std::fs::read_to_string(repo.join("a.txt")).unwrap(),
            "one\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("b.txt")).unwrap(),
            "two\n"
        );
        let changes = assistant(&engine, &thread.thread_id).changes.unwrap();
        assert!(!changes.undone);
        assert_eq!(
            changes.files.iter().map(|f| f.undone).collect::<Vec<_>>(),
            vec![true, false]
        );
        let (report, _) = undo(Some(vec!["b.txt".into()])).await.unwrap();
        assert_eq!(report.restored, vec!["b.txt".to_string()]);
        assert!(
            assistant(&engine, &thread.thread_id)
                .changes
                .unwrap()
                .undone
        );
        engine.remove_checkpoints(&thread.thread_id, repo.to_str());
    }

    #[tokio::test]
    async fn failed_codex_resume_starts_a_new_thread_with_a_notice() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
printf '%s\n' '{"id":1,"result":{}}'
read -r initialized
read -r resume
printf '%s\n' '{"id":2,"error":{"message":"thread not found"}}'
read -r start
printf '%s\n' '{"id":3,"result":{"thread":{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}'
read -r turn
printf '%s\n' '{"id":4,"result":{"turn":{"id":"T1"}}}' '{"method":"item/agentMessage/delta","params":{"itemId":"m","delta":"ok"}}' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"completed"}}}'
read -r never"#;
        let (engine, thread) = setup_edit("codex", body, dir.path());
        let id = thread.thread_id.clone();
        engine
            .with(|i| {
                i.store
                    .set_native_session(&id, Some("1b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"))
            })
            .unwrap();
        let (_, mut rx) = send_as("codex", &engine, &thread.thread_id, thread.revision, "s1").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let n = &message.activity[0];
        assert_eq!(
            (n.kind, n.title.as_str()),
            (ActivityKind::Notice, "context_reset")
        );
        assert_eq!(n.detail.as_deref(), Some("thread not found"));
    }
    /// An attached sink whose receiver is gone: counts how often it was tried.
    struct Dying(Arc<std::sync::atomic::AtomicUsize>);

    impl EventSink for Dying {
        fn send(&self, _: ThreadStreamEvent) {}

        fn try_send(&self, _: ThreadStreamEvent) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst);
            false
        }
    }

    const DELTA_FN: &str = r#"
delta() {
  printf '%s\n' "{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"$1\"}}}"
}
result() {
  printf '%s\n' '{"type":"result","result":"x"}'
}
init() {
  printf '%s\n' '{"type":"system","subtype":"init","session_id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}'
}
replay() {
  printf '%s\n' "{\"type\":\"user\",\"isReplay\":true,\"message\":{\"role\":\"user\",\"content\":\"$1\"}}"
}
"#;

    /// Claude fake: one steering line arrives mid-turn; `$1` is what the CLI prints after it.
    fn claude_steer(after: &str) -> String {
        format!(
            "{DELTA_FN}read -r init\nread -r first\ninit\ndelta one\nread -r steer\nprintf '%s\\n' \"$steer\" > steer.txt\n{after}\nread -r never\n"
        )
    }

    async fn wait_delta(rx: &mut UnboundedReceiver<ThreadStreamEvent>) {
        while !matches!(rx.recv().await, Some(ThreadStreamEvent::Delta { .. })) {}
    }

    #[tokio::test]
    async fn steer_folded_into_the_turn_is_shown_and_reaches_attached_sinks() {
        let dir = tempfile::tempdir().unwrap();
        let body = claude_steer("replay more\ndelta two\nresult");
        let (engine, thread) = setup(&body, dir.path(), false);
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        wait_delta(&mut rx).await;
        let (tx, mut attached_rx) = unbounded_channel();
        let live = engine
            .attach(&tid, Arc::new(Recorder(tx)))
            .expect("a turn is running");
        assert_eq!((live.seq, live.content.as_str()), (1, "one"));
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        engine.attach(&tid, Arc::new(Dying(tries.clone()))).unwrap();
        engine.steer(&tid, "  more  ".into()).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        // Text after the steering note starts a new paragraph.
        assert_eq!(message.content, "one\n\ntwo");
        let note = &message.activity[0];
        assert_eq!(
            (
                note.kind,
                note.title.as_str(),
                note.detail.as_deref(),
                note.at
            ),
            (ActivityKind::Notice, "steer", Some("more"), 3)
        );
        let line = std::fs::read_to_string(dir.path().join("steer.txt")).unwrap();
        assert!(
            line.contains(r#""type":"user""#) && line.contains("more"),
            "{line}"
        );
        // The attached sink saw the rest of the turn, the final event last.
        let mut seen = vec![];
        while let Ok(e) = attached_rx.try_recv() {
            seen.push(e);
        }
        assert!(matches!(
            seen.as_slice(),
            [
                ThreadStreamEvent::Activity { .. },
                ThreadStreamEvent::Delta { seq: 2, .. },
                ThreadStreamEvent::Final { .. }
            ]
        ));
        // A sink whose send failed is dropped after the first try.
        assert_eq!(tries.load(Ordering::SeqCst), 1);
        assert!(engine.attach(&tid, Arc::new(Dying(tries))).is_none());
        assert_eq!(
            engine.steer(&tid, "late".into()).await.unwrap_err(),
            STEER_UNSUPPORTED
        );
        // The steer was replayed before the `result`: the process stays for the next send.
        assert_eq!(engine.sessions().unwrap().len(), 1);
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn steer_never_replayed_drops_the_process_after_the_grace() {
        let dir = tempfile::tempdir().unwrap();
        let body = claude_steer("delta two\nresult");
        let (engine, thread) = setup(&body, dir.path(), false);
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        wait_delta(&mut rx).await;
        engine.steer(&tid, "more".into()).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.content, "one\n\ntwo");
        // A late turn could leak into the next reply, so the process is not reused.
        assert!(engine.sessions().unwrap().is_empty());
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn steer_whose_caller_gave_up_is_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let body = claude_steer("delta two\nresult");
        let (engine, thread) = setup(&body, dir.path(), false);
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        wait_delta(&mut rx).await;
        let turn = engine.0.live.lock().unwrap().get(&tid).cloned().unwrap();
        let tx = turn.lock().unwrap().steer.clone().unwrap();
        // A timed-out steer leaves its request queued with a closed reply.
        let (reply, done) = oneshot::channel();
        drop(done);
        let sent = Arc::new(AtomicBool::new(false));
        tx.send(SteerReq {
            text: "abandoned".into(),
            reply,
            sent: sent.clone(),
        })
        .unwrap();
        engine.steer(&tid, "real".into()).await.unwrap();
        final_of(&mut rx).await;
        let line = std::fs::read_to_string(dir.path().join("steer.txt")).unwrap();
        assert!(
            line.contains("real") && !line.contains("abandoned"),
            "{line}"
        );
        assert!(!sent.load(Ordering::SeqCst));
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn steer_queued_by_the_cli_continues_the_reply_in_a_second_turn() {
        let dir = tempfile::tempdir().unwrap();
        let body = claude_steer("result\ninit\nreplay more\ndelta two\nresult");
        let (engine, thread) = setup(&body, dir.path(), false);
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        wait_delta(&mut rx).await;
        engine.steer(&tid, "more".into()).await.unwrap();
        let started = Instant::now();
        let (_, message) = final_of(&mut rx).await;
        // Two user lines, two results: the first `result` must not end the turn.
        assert_eq!(message.content, "one\n\ntwo");
        assert!(
            started.elapsed() < STEER_GRACE,
            "no grace wait after the last result"
        );
        assert_eq!(engine.sessions().unwrap().len(), 1, "the process is reused");
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn steer_needs_a_live_claude_or_codex_turn() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_cli("agy", "exec sleep 60", dir.path(), true);
        let tid = thread.thread_id.clone();
        let unsupported = |e: Result<(), String>| assert_eq!(e.unwrap_err(), STEER_UNSUPPORTED);
        unsupported(engine.steer(&tid, "x".into()).await);
        let (_, mut rx) = send_as("agy", &engine, &tid, thread.revision, "s1").await;
        // An ACP turn has no way to take a message mid-turn.
        unsupported(engine.steer(&tid, "x".into()).await);
        let stopper = engine.clone();
        blocking(move || stopper.stop(&tid)).await.unwrap();
        final_of(&mut rx).await;
    }

    /// Claude fake: reports its commands, then asks one question (sanitized `AskUserQuestion` capture).
    const ASK: &str = r#"
delta() {
  printf '%s\n' "{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"$1\"}}}"
}
read -r init
printf '%s\n' '{"type":"control_response","response":{"subtype":"success","request_id":"lomi-1","response":{"commands":[{"name":"hello","description":"Say hello","argumentHint":"<name>"}]}}}'
read -r first
printf '%s\n' '{"type":"control_request","request_id":"Q1","request":{"subtype":"can_use_tool","tool_name":"AskUserQuestion","display_name":"AskUserQuestion","input":{"questions":[{"question":"Which color do you prefer?","header":"Color","options":[{"label":"Red","description":"Pick red"},{"label":"Green","description":"Pick green"}],"multiSelect":false}]},"tool_use_id":"toolu_Q","requires_user_interaction":true}}'
read -r answer
printf '%s\n' "$answer" > answer.txt
delta done
printf '%s\n' '{"type":"result","result":"x"}'
read -r never
"#;

    fn color(answer: &str) -> Option<HashMap<String, Vec<String>>> {
        Some(HashMap::from([(
            "Which color do you prefer?".to_string(),
            vec![answer.to_string()],
        )]))
    }

    #[tokio::test]
    async fn claude_question_is_answered_even_on_a_read_only_thread() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_with(
            "claude",
            ASK,
            dir.path(),
            false,
            Permissions::ReadOnly,
            dir.path(),
        );
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        let (activity, q) = pending_question(&mut rx).await;
        // Not mutating, so a read-only thread is not denied on its own.
        assert_eq!(q.state, QuestionState::Pending);
        assert_eq!(
            (
                activity.id.as_str(),
                activity.kind,
                activity.status,
                &activity.approval
            ),
            (
                "toolu_Q",
                ActivityKind::Question,
                ActivityStatus::Running,
                &None
            )
        );
        assert_eq!(q.request_id, "Q1");
        let item = &q.items[0];
        assert_eq!(
            (
                item.id.as_str(),
                item.header.as_str(),
                item.multi_select,
                item.allow_other
            ),
            ("Which color do you prefer?", "Color", false, true)
        );
        assert_eq!(item.options[1].label, "Green");
        assert_eq!(engine.run_state(&tid), RunState::Waiting);
        assert_eq!(
            engine.commands(Some(&tid), "", ""),
            vec![ThreadCommand {
                name: "hello".into(),
                description: "Say hello".into(),
                argument_hint: "<name>".into()
            }]
        );
        // A question is not an approval, and only asked items are accepted.
        assert!(engine.respond(&tid, "Q1", Decision::Allow).is_err());
        let wrong = Some(HashMap::from([(
            "Other?".to_string(),
            vec!["x".to_string()],
        )]));
        assert_eq!(
            engine.answer(&tid, "Q1", wrong).unwrap_err(),
            "Invalid answer."
        );
        engine.answer(&tid, "Q1", color("Green")).unwrap();
        assert!(engine.answer(&tid, "Q1", color("Red")).is_err());
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let q = message.activity[0].question.as_ref().unwrap();
        assert_eq!(q.state, QuestionState::Answered);
        assert_eq!(q.answers, color("Green"));
        assert_eq!(message.activity[0].status, ActivityStatus::Completed);
        let sent: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("answer.txt")).unwrap())
                .unwrap();
        let body = &sent["response"]["response"];
        assert_eq!(body["behavior"], "allow");
        assert_eq!(
            body["updatedInput"]["answers"],
            serde_json::json!({"Which color do you prefer?": "Green"})
        );
        assert_eq!(body["updatedInput"]["questions"][0]["header"], "Color");
        engine.kill_cli_groups();
    }

    #[tokio::test]
    async fn declined_and_unanswered_questions_end_declined_or_expired() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_edit("claude", ASK, dir.path());
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send(&engine, &thread).await;
        pending_question(&mut rx).await;
        engine.answer(&tid, "Q1", None).unwrap();
        let (summary, message) = final_of(&mut rx).await;
        let q = message.activity[0].question.as_ref().unwrap();
        assert_eq!(
            (q.state, q.answers.as_ref()),
            (QuestionState::Declined, None)
        );
        assert_eq!(message.activity[0].status, ActivityStatus::Failed);
        let sent = std::fs::read_to_string(dir.path().join("answer.txt")).unwrap();
        assert!(sent.contains(r#""behavior":"deny""#), "{sent}");
        engine.kill_cli_groups();

        // Stopping with the question open expires it and tells the CLI.
        let dir = tempfile::tempdir().unwrap();
        let body = r#"read -r init
read -r first
printf '%s\n' '{"type":"control_request","request_id":"Q2","request":{"subtype":"can_use_tool","tool_name":"AskUserQuestion","input":{"questions":[{"question":"Which?","header":"H","options":[],"multiSelect":true}]},"tool_use_id":"toolu_Q"}}'
read -r deny
printf '%s\n' "$deny" > denied.txt
read -r interrupt
printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true}'
read -r never"#;
        let (engine, thread) = setup_edit("claude", body, dir.path());
        let (_, mut rx) = send(&engine, &thread).await;
        pending_question(&mut rx).await;
        let (stopper, id) = (engine.clone(), thread.thread_id.clone());
        blocking(move || stopper.stop(&id)).await.unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(message.state, MessageState::Stopped);
        let a = &message.activity[0];
        assert_eq!(a.question.as_ref().unwrap().state, QuestionState::Expired);
        assert_eq!(a.status, ActivityStatus::Failed);
        let denied = std::fs::read_to_string(dir.path().join("denied.txt")).unwrap();
        assert!(denied.contains(r#""behavior":"deny""#), "{denied}");
        let _ = summary;
        engine.kill_cli_groups();
    }

    /// Codex fake: asks one `requestUserInput` question (sanitized capture), then ends the turn.
    const CODEX_ASK: &str = r#"
read -r init
printf '%s\n' '{"id":1,"result":{"userAgent":"x"}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}'
read -r first
printf '%s\n' '{"id":3,"result":{"turn":{"id":"T1","status":"inProgress"}}}' '{"method":"turn/started","params":{"turn":{"id":"T1"}}}'
printf '%s\n' '{"method":"item/tool/requestUserInput","id":0,"params":{"threadId":"t","turnId":"T1","itemId":"call_1","questions":[{"id":"color","header":"Color","question":"Which color do you prefer?","isOther":true,"isSecret":false,"options":[{"label":"Red","description":"Choose Red."},{"label":"Green","description":"Choose Green."}]},{"id":"pin","header":"PIN","question":"Secret?","isOther":true,"isSecret":true,"options":null}],"isBlocking":true,"autoResolutionMs":null}}'
read -r answer
printf '%s\n' "$answer" > answer.txt
printf '%s\n' '{"method":"item/agentMessage/delta","params":{"itemId":"M1","delta":"picked"}}' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"completed"}}}'
read -r never
"#;

    #[tokio::test]
    async fn codex_user_input_is_answered_and_secrets_are_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_with(
            "codex",
            CODEX_ASK,
            dir.path(),
            false,
            Permissions::ReadOnly,
            dir.path(),
        );
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send_as("codex", &engine, &tid, thread.revision, "s1").await;
        let (activity, q) = pending_question(&mut rx).await;
        assert_eq!(
            (activity.id.as_str(), activity.kind),
            ("call_1", ActivityKind::Question)
        );
        assert!(q.request_id.ends_with(":0"), "{}", q.request_id);
        assert_eq!(q.items.len(), 2);
        assert_eq!(q.items[0].options[0].description, "Choose Red.");
        assert!(q.items[0].allow_other && !q.items[0].multi_select);
        assert_eq!(engine.run_state(&tid), RunState::Waiting);
        assert!(
            engine
                .respond(&tid, &q.request_id, Decision::Allow)
                .is_err()
        );
        let answers = HashMap::from([
            ("color".to_string(), vec!["Green".to_string()]),
            ("pin".to_string(), vec!["1234".to_string()]),
        ]);
        engine.answer(&tid, &q.request_id, Some(answers)).unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        let stored = message.activity[0].question.as_ref().unwrap();
        assert_eq!(stored.state, QuestionState::Answered);
        assert_eq!(
            stored.answers,
            Some(HashMap::from([(
                "color".to_string(),
                vec!["Green".to_string()]
            )]))
        );
        let sent: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("answer.txt")).unwrap())
                .unwrap();
        assert_eq!(
            sent,
            serde_json::json!({"id":0,"result":{"answers":{"color":{"answers":["Green"]},"pin":{"answers":["1234"]}}}})
        );
        assert_eq!(engine.commands(Some(&tid), "", "")[0].name, "compact");
        engine.kill_cli_groups();
    }

    /// Codex fake: asks through `request_user_input_async` (shape of a Codex 0.172
    /// capture): the tool returns at once and the answer must arrive as a steer.
    const CODEX_ASK_ASYNC: &str = r#"
read -r init
printf '%s\n' '{"id":1,"result":{"userAgent":"x"}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}'
read -r first
printf '%s\n' '{"id":3,"result":{"turn":{"id":"T1","status":"inProgress"}}}' '{"method":"turn/started","params":{"turn":{"id":"T1"}}}'
printf '%s\n' '{"method":"item/completed","params":{"item":{"type":"agentMessage","moderation":null,"id":"call_f9","text":"Which color do you prefer?\n- red\n- blue","phase":"final_answer","memoryCitation":null,"delivery":"async","questions":[{"title":"Which color do you prefer?","options":["red","blue"]}]},"threadId":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d","turnId":"T1"}}' '{"method":"item/completed","params":{"item":{"type":"sleep","id":"s1","durationMs":60000}}}'
read -r steer
printf '%s\n' "$steer" > steer.txt
printf '%s\n' '{"id":4,"result":{"turnId":"T1"}}' '{"method":"item/agentMessage/delta","params":{"itemId":"M1","delta":"blue"}}' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"completed"}}}'
read -r never
"#;

    #[tokio::test]
    async fn codex_async_question_is_answered_with_a_steer() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = setup_edit("codex", CODEX_ASK_ASYNC, dir.path());
        let tid = thread.thread_id.clone();
        let (_, mut rx) = send_as("codex", &engine, &tid, thread.revision, "s1").await;
        let (activity, q) = pending_question(&mut rx).await;
        assert_eq!(
            (activity.id.as_str(), activity.kind),
            ("call_f9", ActivityKind::Question)
        );
        assert_eq!(q.items[0].options[1].label, "blue");
        // Only asked ids are accepted.
        let bad = HashMap::from([("q9".to_string(), vec!["x".to_string()])]);
        assert!(engine.answer(&tid, &q.request_id, Some(bad)).is_err());
        let answers = HashMap::from([("q1".to_string(), vec!["blue".to_string()])]);
        engine
            .answer(&tid, &q.request_id, Some(answers.clone()))
            .unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert_eq!(message.content, "blue");
        let stored = message.activity[0].question.as_ref().unwrap();
        assert_eq!(
            (stored.state, stored.answers.clone()),
            (QuestionState::Answered, Some(answers))
        );
        let line: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("steer.txt")).unwrap())
                .unwrap();
        assert_eq!(line["method"], "turn/steer");
        assert_eq!(line["params"]["expectedTurnId"], "T1");
        assert!(
            line["params"]["input"][0]["text"]
                .as_str()
                .unwrap()
                .ends_with("Which color do you prefer?\nblue")
        );
        engine.kill_cli_groups();
    }

    /// Codex fake: a turn that waits for `turn/steer`, answering it as `$1` says.
    fn codex_steer(reply: &str) -> String {
        format!(
            r#"
read -r init
printf '%s\n' '{{"id":1,"result":{{"userAgent":"x"}}}}'
read -r initialized
read -r start
printf '%s\n' '{{"id":2,"result":{{"thread":{{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}}}}'
read -r first
printf '%s\n' '{{"id":3,"result":{{"turn":{{"id":"T1"}}}}}}' '{{"method":"turn/started","params":{{"turn":{{"id":"T1"}}}}}}' '{{"method":"item/agentMessage/delta","params":{{"itemId":"M1","delta":"one"}}}}'
read -r steer
printf '%s\n' "$steer" > steer.txt
printf '%s\n' '{reply}' '{{"method":"turn/completed","params":{{"turn":{{"id":"T1","status":"completed"}}}}}}'
read -r never
"#
        )
    }

    #[tokio::test]
    async fn codex_steer_targets_the_current_turn_and_reports_refusals() {
        for (reply, ok) in [
            (r#"{"id":4,"result":{"turnId":"T1"}}"#, true),
            (
                r#"{"id":4,"error":{"code":-32600,"message":"no active turn to steer"}}"#,
                false,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (engine, thread) = setup_edit("codex", &codex_steer(reply), dir.path());
            let tid = thread.thread_id.clone();
            let (_, mut rx) = send_as("codex", &engine, &tid, thread.revision, "s1").await;
            wait_delta(&mut rx).await;
            let sent = engine.steer(&tid, "more".into()).await;
            assert_eq!(sent.is_ok(), ok, "{sent:?}");
            let (_, message) = final_of(&mut rx).await;
            let line: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(dir.path().join("steer.txt")).unwrap(),
            )
            .unwrap();
            assert_eq!(line["method"], "turn/steer");
            assert_eq!(line["params"]["expectedTurnId"], "T1");
            assert_eq!(line["params"]["input"][0]["text"], "more");
            // Only a delivered steer is recorded in the reply.
            let notes = message
                .activity
                .iter()
                .filter(|a| a.title == "steer")
                .count();
            assert_eq!(notes, usize::from(ok));
            engine.kill_cli_groups();
        }
    }

    #[tokio::test]
    async fn codex_compact_runs_thread_compact_instead_of_a_turn() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"
read -r init
printf '%s\n' '{"id":1,"result":{"userAgent":"x"}}'
read -r initialized
read -r start
printf '%s\n' '{"id":2,"result":{"thread":{"id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}}}'
read -r compact
printf '%s\n' "$compact" > compact.txt
printf '%s\n' '{"id":3,"result":{}}' '{"method":"turn/started","params":{"turn":{"id":"T1"}}}' '{"method":"item/started","params":{"item":{"type":"contextCompaction","id":"C1"}}}' '{"method":"item/completed","params":{"item":{"type":"contextCompaction","id":"C1"}}}' '{"method":"turn/completed","params":{"turn":{"id":"T1","status":"completed"}}}'
read -r never
"#;
        let (engine, thread) = setup_edit("codex", body, dir.path());
        let tid = thread.thread_id.clone();
        let (_, mut rx) =
            send_text("codex", &engine, &tid, thread.revision, "s1", " /compact ").await;
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert_eq!(message.activity[0].title, "context_compacted");
        let line = std::fs::read_to_string(dir.path().join("compact.txt")).unwrap();
        assert!(
            line.contains(r#""method":"thread/compact/start""#),
            "{line}"
        );
        engine.kill_cli_groups();
    }
}

/// Tests that drive the installed agent CLIs (and their shared helpers); unlike
/// `tests`, which fakes CLIs with shell scripts, they build on every platform.
#[cfg(test)]
mod real_cli {
    use super::*;
    use std::path::Path;

    pub(super) struct Recorder(pub(super) UnboundedSender<ThreadStreamEvent>);

    impl EventSink for Recorder {
        fn send(&self, event: ThreadStreamEvent) {
            let _ = self.0.send(event);
        }
    }

    pub(super) async fn final_of(
        rx: &mut UnboundedReceiver<ThreadStreamEvent>,
    ) -> (ThreadSummary, ThreadMessage) {
        loop {
            if let ThreadStreamEvent::Final { thread, message } = rx.recv().await.expect("final") {
                return (thread, message);
            }
        }
    }

    /// Drives the installed `claude` (Claude Code): `cargo test -p lomi-chat real_claude -- --ignored`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Claude Code account"]
    async fn real_claude_session_approves_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let bin = which("claude").expect("claude on PATH");
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let engine = Engine::new(dir.path().join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: "claude".into(),
                        cli: "claude".into(),
                        label: "Claude".into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.path().to_string_lossy().into_owned(),
                        instance_id: "claude".into(),
                        model: "haiku".into(),
                        title: "T".into(),
                        cwd: Some(dir.path().to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions: Permissions::Edit,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        let turn = |op: &'static str, revision: u64, text: &'static str| {
            let engine = engine.clone();
            let tid = thread.thread_id.clone();
            async move {
                let (tx, rx) = unbounded_channel();
                engine
                    .send(
                        ThreadSend {
                            operation_id: op.into(),
                            thread_id: tid,
                            expected_revision: revision,
                            instance_id: "claude".into(),
                            model: "haiku".into(),
                            text: text.into(),
                            attachments: vec![],
                        },
                        Arc::new(Recorder(tx)),
                    )
                    .await
                    .unwrap();
                rx
            }
        };
        let mut rx = turn(
            "s1",
            thread.revision,
            "Run exactly this shell command with the Bash tool: node -e \"require('fs').writeFileSync('made.txt','x')\" and then reply DONE.",
        )
        .await;
        let (summary, message) = loop {
            match rx.recv().await.expect("event") {
                ThreadStreamEvent::Activity { activity, .. } => {
                    if let Some(a) = activity
                        .approval
                        .filter(|a| a.state == ApprovalState::Pending)
                    {
                        engine
                            .respond(&thread.thread_id, &a.request_id, Decision::Allow)
                            .unwrap();
                    }
                }
                ThreadStreamEvent::Final { thread, message } => break (thread, message),
                _ => {}
            }
        };
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(dir.path().join("made.txt").exists());
        assert!(message.activity.iter().any(|a| {
            a.approval
                .as_ref()
                .is_some_and(|a| a.state == ApprovalState::Allowed)
        }));
        let first = engine.0.sessions.lock().unwrap()[&thread.thread_id].clone();
        let mut rx = turn("s2", summary.revision, "Reply with the word AGAIN.").await;
        let message = loop {
            if let ThreadStreamEvent::Final { message, .. } = rx.recv().await.expect("event") {
                break message;
            }
        };
        assert!(message.content.contains("AGAIN"), "{}", message.content);
        let again = engine.0.sessions.lock().unwrap()[&thread.thread_id].clone();
        assert!(
            Arc::ptr_eq(&first, &again),
            "the second turn reused the process"
        );
        engine.forget_session(&thread.thread_id);
    }

    fn which(name: &str) -> Option<PathBuf> {
        // Windows installs CLIs as `.exe` (native) or `.cmd` (npm shims).
        let names: &[String] = if cfg!(windows) {
            &[format!("{name}.exe"), format!("{name}.cmd"), name.into()]
        } else {
            &[name.to_string()]
        };
        std::env::split_paths(&std::env::var_os("PATH")?)
            .flat_map(|d| names.iter().map(move |n| d.join(n)))
            .find(|p| p.is_file())
    }

    /// Rewinds a real CLI thread to its second user message and checks the agent
    /// forgot that turn: `cargo test -p lomi-chat real_rewind -- --ignored`. Agents that
    /// cannot rewind their own session (`Replay`) get the kept conversation as text.
    async fn real_rewind_forgets_the_later_turn(cli: &str, model: &str, context: RewindContext) {
        let dir = tempfile::tempdir().unwrap();
        let bin = which(cli).unwrap_or_else(|| panic!("{cli} on PATH"));
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let engine = Engine::new(dir.path().join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: cli.into(),
                        cli: cli.into(),
                        label: cli.into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.path().to_string_lossy().into_owned(),
                        instance_id: cli.into(),
                        model: model.into(),
                        title: "T".into(),
                        cwd: Some(dir.path().to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions: Permissions::Edit,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        let turn = |op: &str, revision: u64, text: &str| {
            let engine = engine.clone();
            let send = ThreadSend {
                operation_id: op.into(),
                thread_id: thread.thread_id.clone(),
                expected_revision: revision,
                instance_id: cli.into(),
                model: model.into(),
                text: text.into(),
                attachments: vec![],
            };
            async move {
                let (tx, mut rx) = unbounded_channel();
                engine.send(send, Arc::new(Recorder(tx))).await.unwrap();
                let (summary, message) = final_of(&mut rx).await;
                assert_eq!(
                    message.state,
                    MessageState::Completed,
                    "{:?}",
                    message.error
                );
                (summary, message)
            }
        };
        let rule = "Do not use any tools. Reply with only the word OK.";
        let (s, _) = turn(
            "r1",
            thread.revision,
            &format!("Remember the secret word APPLE. {rule}"),
        )
        .await;
        let (s, _) = turn(
            "r2",
            s.revision,
            &format!("The secret word is now BANANA instead. {rule}"),
        )
        .await;
        let second = engine
            .with(|i| i.store.messages_page(&thread.thread_id, None, 50))
            .unwrap()
            .0
            .into_iter()
            .filter(|m| m.role == Role::User)
            .nth(1)
            .expect("second user message");
        let report = engine
            .rewind(&ThreadRewind {
                thread_id: thread.thread_id.clone(),
                message_id: second.message_id,
                expected_revision: s.revision,
                restore_files: false,
            })
            .unwrap();
        assert_eq!(report.context, context);
        let (_, answer) = turn(
            "r3",
            report.thread.revision,
            "What is the secret word? Do not use any tools. Reply with only the word.",
        )
        .await;
        let text = answer.content.to_uppercase();
        assert!(
            text.contains("APPLE") && !text.contains("BANANA"),
            "{}",
            answer.content
        );
        engine.forget_session(&thread.thread_id);
    }

    #[tokio::test]
    #[ignore = "spends a few tokens of the local Claude Code account"]
    async fn real_rewind_claude() {
        real_rewind_forgets_the_later_turn("claude", "haiku", RewindContext::Native).await;
    }

    #[tokio::test]
    #[ignore = "spends a few tokens of the local Codex account"]
    async fn real_rewind_codex() {
        real_rewind_forgets_the_later_turn("codex", cli::DEFAULT_MODEL, RewindContext::Native)
            .await;
    }

    /// A chat started with Claude Code moves to Codex, which must know the earlier turn:
    /// `cargo test -p lomi-chat real_switch -- --ignored`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Claude Code and Codex accounts"]
    async fn real_switch_claude_to_codex() {
        let dir = tempfile::tempdir().unwrap();
        let (claude, codex) = (which("claude").unwrap(), which("codex").unwrap());
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |cli| {
                Some(if cli == "codex" {
                    codex.clone()
                } else {
                    claude.clone()
                })
            }),
        };
        let engine = Engine::new(dir.path().join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    for cli in ["claude", "codex"] {
                        s.cli_providers.push(CliProvider {
                            instance_id: cli.into(),
                            cli: cli.into(),
                            label: cli.into(),
                            enabled: true,
                            models: vec![],
                        });
                    }
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.path().to_string_lossy().into_owned(),
                        instance_id: "claude".into(),
                        model: "haiku".into(),
                        title: "T".into(),
                        cwd: Some(dir.path().to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions: Permissions::Edit,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        let turn = |op: &str, revision: u64, cli: &str, model: &str, text: &str| {
            let engine = engine.clone();
            let send = ThreadSend {
                operation_id: op.into(),
                thread_id: thread.thread_id.clone(),
                expected_revision: revision,
                instance_id: cli.into(),
                model: model.into(),
                text: text.into(),
                attachments: vec![],
            };
            async move {
                let (tx, mut rx) = unbounded_channel();
                engine.send(send, Arc::new(Recorder(tx))).await.unwrap();
                let (summary, message) = final_of(&mut rx).await;
                assert_eq!(
                    message.state,
                    MessageState::Completed,
                    "{:?}",
                    message.error
                );
                (summary, message)
            }
        };
        let (s, _) = turn(
            "w1",
            thread.revision,
            "claude",
            "haiku",
            "Remember the secret word MANGO. Do not use any tools. Reply with only OK.",
        )
        .await;
        let (s, answer) = turn(
            "w2",
            s.revision,
            "codex",
            cli::DEFAULT_MODEL,
            "What is the secret word? Do not use any tools. Reply with only the word.",
        )
        .await;
        assert!(
            answer.content.to_uppercase().contains("MANGO"),
            "{}",
            answer.content
        );
        assert_eq!(s.instance_id, "codex");
        engine.forget_session(&thread.thread_id);
    }

    #[tokio::test]
    #[ignore = "spends a few tokens of the local Antigravity account"]
    async fn real_rewind_agy() {
        real_rewind_forgets_the_later_turn("agy", cli::DEFAULT_MODEL, RewindContext::Replay).await;
    }

    #[tokio::test]
    #[ignore = "spends a few tokens of the local Kimi Code account"]
    async fn real_rewind_kimi() {
        real_rewind_forgets_the_later_turn("kimi", cli::DEFAULT_MODEL, RewindContext::Replay).await;
    }

    /// Drives the installed `codex` app-server: `cargo test -p lomi-chat real_codex -- --ignored`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Codex account"]
    async fn real_codex_session_runs_a_command_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let bin = which("codex").expect("codex on PATH");
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let engine = Engine::new(dir.path().join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: "codex".into(),
                        cli: "codex".into(),
                        label: "Codex".into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.path().to_string_lossy().into_owned(),
                        instance_id: "codex".into(),
                        model: cli::DEFAULT_MODEL.into(),
                        title: "T".into(),
                        cwd: Some(dir.path().to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions: Permissions::Edit,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        let turn = |op: &'static str, revision: u64, text: &'static str| {
            let engine = engine.clone();
            let tid = thread.thread_id.clone();
            async move {
                let (tx, rx) = unbounded_channel();
                engine
                    .send(
                        ThreadSend {
                            operation_id: op.into(),
                            thread_id: tid,
                            expected_revision: revision,
                            instance_id: "codex".into(),
                            model: cli::DEFAULT_MODEL.into(),
                            text: text.into(),
                            attachments: vec![],
                        },
                        Arc::new(Recorder(tx)),
                    )
                    .await
                    .unwrap();
                rx
            }
        };
        let mut rx = turn(
            "s1",
            thread.revision,
            "Run the shell command `echo lomi-check` and then reply DONE.",
        )
        .await;
        let (summary, message) = loop {
            match rx.recv().await.expect("event") {
                ThreadStreamEvent::Activity { activity, .. } => {
                    // Not expected in the workspace sandbox, but answer if it happens.
                    if let Some(a) = activity
                        .approval
                        .filter(|a| a.state == ApprovalState::Pending)
                    {
                        engine
                            .respond(&thread.thread_id, &a.request_id, Decision::Allow)
                            .unwrap();
                    }
                }
                ThreadStreamEvent::Final { thread, message } => break (thread, message),
                _ => {}
            }
        };
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.contains("DONE"), "{}", message.content);
        assert!(
            message
                .activity
                .iter()
                .any(|a| a.kind == ActivityKind::Execute && a.status == ActivityStatus::Completed)
        );
        assert!(message.usage.is_some());
        let first = engine.0.codex.lock().unwrap()[&thread.thread_id].clone();
        let mut rx = turn("s2", summary.revision, "Reply with the word AGAIN.").await;
        let (_, message) = final_of(&mut rx).await;
        assert!(message.content.contains("AGAIN"), "{}", message.content);
        let again = engine.0.codex.lock().unwrap()[&thread.thread_id].clone();
        assert!(
            Arc::ptr_eq(&first, &again),
            "the second turn reused the process"
        );
        engine.forget_session(&thread.thread_id);
    }

    /// Drives the installed `agy` ACP agent: `cargo test -p lomi-chat real_agy -- --ignored`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Antigravity account"]
    async fn real_agy_session_answers_and_stays_warm() {
        let dir = tempfile::tempdir().unwrap();
        let bin = which("agy").expect("agy on PATH");
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let engine = Engine::new(dir.path().join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: "agy".into(),
                        cli: "agy".into(),
                        label: "Antigravity".into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.path().to_string_lossy().into_owned(),
                        instance_id: "agy".into(),
                        model: cli::DEFAULT_MODEL.into(),
                        title: "T".into(),
                        cwd: Some(dir.path().to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions: Permissions::Edit,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        let turn = |op: &'static str, revision: u64, text: &'static str| {
            let engine = engine.clone();
            let tid = thread.thread_id.clone();
            async move {
                let (tx, rx) = unbounded_channel();
                engine
                    .send(
                        ThreadSend {
                            operation_id: op.into(),
                            thread_id: tid,
                            expected_revision: revision,
                            instance_id: "agy".into(),
                            model: cli::DEFAULT_MODEL.into(),
                            text: text.into(),
                            attachments: vec![],
                        },
                        Arc::new(Recorder(tx)),
                    )
                    .await
                    .unwrap();
                rx
            }
        };
        let mut rx = turn("s1", thread.revision, "Reply with the single word PONG.").await;
        let (summary, message) = loop {
            match rx.recv().await.expect("event") {
                ThreadStreamEvent::Activity { activity, .. } => {
                    // Not expected for a plain reply, but answer if it happens.
                    if let Some(a) = activity
                        .approval
                        .filter(|a| a.state == ApprovalState::Pending)
                    {
                        engine
                            .respond(&thread.thread_id, &a.request_id, Decision::Allow)
                            .unwrap();
                    }
                }
                ThreadStreamEvent::Final { thread, message } => break (thread, message),
                _ => {}
            }
        };
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.contains("PONG"), "{}", message.content);
        assert!(message.usage.is_some());
        let first = engine.0.acp.lock().unwrap()[&thread.thread_id].clone();
        let mut rx = turn("s2", summary.revision, "Reply with the word AGAIN.").await;
        let (_, message) = final_of(&mut rx).await;
        assert!(message.content.contains("AGAIN"), "{}", message.content);
        let again = engine.0.acp.lock().unwrap()[&thread.thread_id].clone();
        assert!(
            Arc::ptr_eq(&first, &again),
            "the second turn reused the process"
        );
        engine.forget_session(&thread.thread_id);
    }

    pub(super) async fn pending_question(
        rx: &mut UnboundedReceiver<ThreadStreamEvent>,
    ) -> (Activity, Question) {
        loop {
            match rx.recv().await.expect("stream ended before a question") {
                ThreadStreamEvent::Activity { activity, .. } => {
                    if let Some(q) = activity.question.clone().map(|q| *q) {
                        return (activity, q);
                    }
                }
                ThreadStreamEvent::Final { message, .. } => {
                    panic!("turn ended before a question: {:?}", message.error)
                }
                _ => {}
            }
        }
    }

    /// `cargo test -p lomi-chat real_claude -- --ignored`: answers a real `AskUserQuestion`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Claude Code account"]
    async fn real_claude_question_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = real_engine("claude", dir.path(), Permissions::Edit);
        let tid = thread.thread_id.clone();
        let (tx, mut rx) = unbounded_channel();
        engine
            .send(
                ThreadSend {
                    operation_id: "s1".into(),
                    thread_id: tid.clone(),
                    expected_revision: thread.revision,
                    instance_id: "claude".into(),
                    model: "haiku".into(),
                    text: "Use the AskUserQuestion tool to ask me which color I prefer, options Red, Green, Blue. After I answer, reply with exactly: YOU PICKED <color>".into(),
                    attachments: vec![],
                },
                Arc::new(Recorder(tx)),
            )
            .await
            .unwrap();
        let (_, q) = pending_question(&mut rx).await;
        let id = q.items[0].id.clone();
        engine
            .answer(
                &tid,
                &q.request_id,
                Some(HashMap::from([(id, vec!["Green".to_string()])])),
            )
            .unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.contains("Green"), "{}", message.content);
        engine.forget_session(&tid);
    }

    /// Engine on the installed CLI `cli`, with a thread in `dir`.
    fn real_engine(cli: &str, dir: &Path, permissions: Permissions) -> (Engine, ThreadSummary) {
        let bin = which(cli).expect("CLI on PATH");
        let hooks = Hooks {
            api_key: Box::new(|_| Ok(None)),
            threads_changed: Box::new(|_, _| {}),
            resolve_cli: Box::new(move |_| Some(bin.clone())),
        };
        let engine = Engine::new(dir.join("data"), hooks);
        let thread = engine
            .with(|i| {
                i.settings.mutate(&i.dir.clone(), None, |s| {
                    s.cli_providers.push(CliProvider {
                        instance_id: cli.into(),
                        cli: cli.into(),
                        label: cli.into(),
                        enabled: true,
                        models: vec![],
                    });
                    Ok(())
                })?;
                i.store.create(
                    &ThreadCreate {
                        operation_id: "c1".into(),
                        project: dir.to_string_lossy().into_owned(),
                        instance_id: cli.into(),
                        model: cli::DEFAULT_MODEL.into(),
                        title: "T".into(),
                        cwd: Some(dir.to_string_lossy().into_owned()),
                        effort: None,
                        workspace_id: None,
                        permissions,
                        workspace: Workspace::default(),
                    },
                    "T",
                    ThreadKind::Cli,
                )
            })
            .unwrap();
        (engine, thread)
    }

    async fn real_send(
        engine: &Engine,
        thread: &ThreadSummary,
        model: &str,
        text: &str,
    ) -> UnboundedReceiver<ThreadStreamEvent> {
        let (tx, rx) = unbounded_channel();
        engine
            .send(
                ThreadSend {
                    operation_id: "s1".into(),
                    thread_id: thread.thread_id.clone(),
                    expected_revision: thread.revision,
                    instance_id: thread.instance_id.clone(),
                    model: model.into(),
                    text: text.into(),
                    attachments: vec![],
                },
                Arc::new(Recorder(tx)),
            )
            .await
            .unwrap();
        rx
    }

    /// `cargo test -p lomi-chat real_claude -- --ignored`: a steer during a tool call joins
    /// the turn and the process stays warm.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Claude Code account"]
    async fn real_claude_steer_keeps_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = real_engine("claude", dir.path(), Permissions::Full);
        let tid = thread.thread_id.clone();
        let mut rx = real_send(
            &engine,
            &thread,
            "haiku",
            "Run the shell command `sleep 4` with Bash, then reply with exactly: DONE1",
        )
        .await;
        while !matches!(rx.recv().await, Some(ThreadStreamEvent::Activity { .. })) {}
        engine
            .steer(&tid, "Also append the word STEERED at the end.".into())
            .await
            .unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.contains("STEERED"), "{}", message.content);
        assert_eq!(engine.sessions().unwrap().len(), 1, "the process is reused");
        engine.forget_session(&tid);
    }

    /// `cargo test -p lomi-chat real_codex -- --ignored`: a read-only (plan mode) turn asks
    /// a question through `requestUserInput`.
    #[tokio::test]
    #[ignore = "spends a few tokens of the local Codex account"]
    async fn real_codex_read_only_question_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, thread) = real_engine("codex", dir.path(), Permissions::ReadOnly);
        let tid = thread.thread_id.clone();
        let mut rx = real_send(
            &engine,
            &thread,
            cli::DEFAULT_MODEL,
            "Before anything else, ask me which language I prefer with your request_user_input tool, options Python and Rust. After I answer, reply with exactly: YOU PICKED <language>",
        )
        .await;
        let (_, q) = pending_question(&mut rx).await;
        let id = q.items[0].id.clone();
        let pick = q.items[0]
            .options
            .iter()
            .find(|o| o.label.contains("Rust"))
            .map(|o| o.label.clone())
            .unwrap_or_else(|| "Rust".into());
        engine
            .answer(&tid, &q.request_id, Some(HashMap::from([(id, vec![pick])])))
            .unwrap();
        let (_, message) = final_of(&mut rx).await;
        assert_eq!(
            message.state,
            MessageState::Completed,
            "{:?}",
            message.error
        );
        assert!(message.content.contains("Rust"), "{}", message.content);
        engine.forget_session(&tid);
    }

    /// `cargo test -p lomi-chat real_models -- --ignored --nocapture`: the models and efforts
    /// of every installed agent, without a prompt.
    #[tokio::test]
    #[ignore = "starts every installed CLI"]
    async fn real_models_of_every_installed_cli() {
        for cli in cli::chat_clis().filter(|c| which(c).is_some()) {
            let dir = tempfile::tempdir().unwrap();
            let (engine, _) = real_engine(cli, dir.path(), Permissions::ReadOnly);
            let token = || lomi_cli_usage::claude_access_token(&crate::home());
            let list = engine.cli_models(cli, false, token).await;
            println!("{cli}: {} models", list.len());
            for m in &list {
                println!("  {} | {} | {}", m.id, m.label, m.efforts.join(" "));
            }
            assert_ne!(list[0].id, cli::DEFAULT_MODEL, "{cli}");
        }
    }

    /// `LOMI_ACP_CLI=crush cargo test -p lomi-chat real_acp -- --ignored`: the agent named
    /// there asks before it writes, and a denial leaves the folder unchanged.
    #[tokio::test]
    #[ignore = "runs one turn of the local agent named in LOMI_ACP_CLI"]
    async fn real_acp_agent_asks_before_it_writes() {
        let cli = std::env::var("LOMI_ACP_CLI").expect("LOMI_ACP_CLI");
        let dir = tempfile::tempdir().unwrap();
        let read_only = std::env::var("LOMI_ACP_ACCESS").is_ok_and(|level| level == "read-only");
        let level = if read_only {
            Permissions::ReadOnly
        } else {
            Permissions::Edit
        };
        let (engine, thread) = real_engine(&cli, dir.path(), level);
        let tid = thread.thread_id.clone();
        let text = "Create the file made.txt with the text hello.";
        let mut rx = real_send(&engine, &thread, cli::DEFAULT_MODEL, text).await;
        let mut asked = 0;
        let message = loop {
            match rx.recv().await.expect("final") {
                ThreadStreamEvent::Activity { activity, .. } => {
                    let pending = activity
                        .approval
                        .filter(|a| a.state == ApprovalState::Pending);
                    if let Some(approval) = pending {
                        asked += 1;
                        engine
                            .respond(&tid, &approval.request_id, Decision::Deny)
                            .unwrap();
                    }
                }
                ThreadStreamEvent::Final { message, .. } => break message,
                _ => {}
            }
        };
        println!("{cli}: {:?} {:?}", message.state, message.error);
        println!("activity: {:?}", message.activity);
        assert_eq!(asked > 0, !read_only);
        assert!(!dir.path().join("made.txt").exists());
        engine.forget_session(&tid);
    }
}
