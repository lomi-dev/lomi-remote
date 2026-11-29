//! The race between the relay and the direct path (plan-1.0 P6.3), sans-I/O.
//!
//! One race connects one device to one Host. Its members are tunnels, each on its own path: one
//! over the relay and up to [`MAX_ATTEMPTS`](crate::direct::MAX_ATTEMPTS) direct ones (one per
//! advertised endpoint). All run the same handshake with the pinned Host key; **the first member
//! that gets an authenticated greeting from the Host wins** (`Open`, or `ApprovalPending`: the
//! Host has shown its key and the code), the others are closed. A member that fails loses quietly:
//! the platform sees one `raceState` and the events of the winner, never the losers' states.
//!
//! Memory: the path that last completed a tunnel on this network decides the order. After a direct
//! success both start at once but the relay waits [`RELAY_STAGGER_MS`], so a working LAN never
//! touches the relay. Otherwise everything starts at once: a blocked port costs nothing visible
//! because the relay is already running, and a direct attempt is never held back, so one failure
//! (or one forged reset) cannot pin a client to the relay: the next race tries direct again and
//! a success puts `direct` back in the memory. If every member that has started dies, the ones
//! still waiting start immediately.
//!
//! The race owns no streams. When the winner closes, the race says so (`pathLost`) and the platform
//! reconnects exactly as it does after a relay loss: a new race, `hello.resume` from the cursors.
use crate::direct::Path;
use crate::tunnel::Event;
use serde_json::{Value, json};

pub const RELAY_STAGGER_MS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Racing,
    Won,
    /// The winner closed, every member did, or the platform ended the race.
    Over,
}

struct Member {
    tunnel: u32,
    path: Path,
    /// Not started yet: waits for `due`.
    due: Option<u64>,
    started: bool,
    alive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// `tunnel.start` with this member's share of the random bytes.
    Start(u32),
    Close(u32),
    /// A `race*` event record (the bridge adds `race`).
    Emit(Value),
    /// Record the winner's path in the directory.
    Remember(Path),
    /// The winner closed after it won: the bridge adds the tunnel's resume cursors.
    PathLost {
        tunnel: u32,
        path: Path,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Show the event to the platform.
    Pass,
    Swallow,
}

pub struct Race {
    members: Vec<Member>,
    state: State,
    winner: Option<u32>,
    pub host: String,
    pub network: String,
    memory: Option<Path>,
}

impl Race {
    /// `relay` and `directs` are tunnel handles. `memory` is what the directory remembers for this
    /// Host and network.
    pub fn new(
        host: String,
        network: String,
        relay: u32,
        directs: &[u32],
        memory: Option<Path>,
    ) -> Self {
        let member = |tunnel, path| Member {
            tunnel,
            path,
            due: None,
            started: false,
            alive: true,
        };
        let mut members = vec![member(relay, Path::Relay)];
        members.extend(directs.iter().map(|d| member(*d, Path::Direct)));
        Self {
            members,
            state: State::Racing,
            winner: None,
            host,
            network,
            memory,
        }
    }

    pub fn tunnels(&self) -> impl Iterator<Item = u32> + '_ {
        self.members.iter().map(|m| m.tunnel)
    }
    pub fn owns(&self, tunnel: u32) -> bool {
        self.members.iter().any(|m| m.tunnel == tunnel)
    }

    pub fn start(&mut self, now: u64) -> Vec<Action> {
        let has_direct = self.members.iter().any(|m| m.path == Path::Direct);
        for m in &mut self.members {
            let wait = match (m.path, self.memory) {
                (Path::Relay, Some(Path::Direct)) if has_direct => RELAY_STAGGER_MS,
                _ => 0,
            };
            m.due = Some(now + wait);
        }
        let mut out = vec![Action::Emit(self.state_event("racing", None))];
        out.extend(self.start_due(now));
        out
    }

    /// Starts members whose wait is over.
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        if self.state == State::Racing {
            self.start_due(now)
        } else {
            Vec::new()
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        if self.state != State::Racing {
            return None;
        }
        self.members
            .iter()
            .filter(|m| !m.started && m.alive)
            .filter_map(|m| m.due)
            .min()
    }

    fn start_due(&mut self, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        for m in &mut self.members {
            if !m.started && m.alive && m.due.is_some_and(|d| d <= now) {
                m.started = true;
                out.push(Action::Start(m.tunnel));
            }
        }
        out
    }

    /// The platform ends the race: every member that runs is closed.
    pub fn close(&mut self) -> Vec<Action> {
        self.state = State::Over;
        self.members
            .iter_mut()
            .filter(|m| m.started && m.alive)
            .map(|m| {
                m.alive = false;
                Action::Close(m.tunnel)
            })
            .collect()
    }

    fn state_event(&self, state: &str, member: Option<&Member>) -> Value {
        let mut v = json!({ "type": "raceState", "state": state });
        if let Some(m) = member {
            v["path"] = json!(m.path.name());
            v["tunnel"] = json!(m.tunnel);
        }
        v
    }

    /// Decides what the platform sees of a member's event and what the bridge does next.
    pub fn on_event(&mut self, tunnel: u32, e: &Event, now: u64) -> (Verdict, Vec<Action>) {
        let Some(i) = self.members.iter().position(|m| m.tunnel == tunnel) else {
            return (Verdict::Pass, Vec::new());
        };
        let mut out = Vec::new();
        if let Some(w) = self.winner {
            if w != tunnel {
                return (Verdict::Swallow, out);
            }
            match e {
                Event::Open { .. } => out.push(Action::Remember(self.members[i].path)),
                Event::Closed { reason, .. } => {
                    self.members[i].alive = false;
                    self.state = State::Over;
                    if reason != "requested" {
                        out.push(Action::PathLost {
                            tunnel,
                            path: self.members[i].path,
                            reason: reason.clone(),
                        });
                    }
                }
                _ => {}
            }
            return (Verdict::Pass, out);
        }
        if self.state != State::Racing {
            return (Verdict::Swallow, out);
        }
        match e {
            Event::Open { .. } | Event::ApprovalPending { .. } => {
                self.winner = Some(tunnel);
                self.state = State::Won;
                for m in self.members.iter_mut().filter(|m| m.tunnel != tunnel) {
                    if m.started && m.alive {
                        out.push(Action::Close(m.tunnel));
                    }
                    m.alive = false;
                }
                out.push(Action::Emit(
                    self.state_event("won", Some(&self.members[i])),
                ));
                if matches!(e, Event::Open { .. }) {
                    out.push(Action::Remember(self.members[i].path));
                }
                (Verdict::Pass, out)
            }
            Event::Closed { reason, .. } => {
                let m = &mut self.members[i];
                (m.alive, m.started) = (false, true);
                if m.path == Path::Direct {
                    out.push(Action::Emit(json!({
                        "type": "pathFailed", "path": "direct", "tunnel": tunnel, "reason": reason,
                    })));
                }
                if self.members.iter().any(|m| m.started && m.alive) {
                    return (Verdict::Swallow, out);
                }
                // Nobody who runs is left: whoever waited goes now.
                for m in self.members.iter_mut().filter(|m| !m.started && m.alive) {
                    m.due = Some(now);
                }
                let starts = self.start_due(now);
                if starts.is_empty() {
                    self.state = State::Over;
                    out.push(Action::Emit(self.state_event("failed", None)));
                    return (Verdict::Pass, out);
                }
                out.extend(starts);
                (Verdict::Swallow, out)
            }
            Event::State(_) => (Verdict::Swallow, out),
            // A member's epochs are its own business until there is a winner: showing them would
            // let the platform start a second race while this one still runs.
            Event::StaleEpoch(_) => (Verdict::Swallow, out),
            // `updateRequired`: about the Host or the app, the same on every path, and final.
            _ => (Verdict::Pass, out),
        }
    }
}
