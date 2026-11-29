//! P5.7: tells the Remote API that a chat reply finished, so the account's phones get a push
//! with no content. The request names a workspace id and an opaque key, never text, title or
//! Host name. It is best effort: a bounded queue, its own thread, one send per event, no retry,
//! and every failure is dropped silently, so the chat never waits for or fails on a push.
//! The credential comes from the actor's heartbeat (`offer`), like the uplink token: without
//! a heartbeat in the last `OFFER_TTL` (paused, locked, logged out) nothing is sent.
use super::*;
use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError},
    time::Instant,
};

const OFFER_TTL: Duration = Duration::from_secs(10);
/// An event that waited longer is stale: the phone should not buzz for an old reply.
const EVENT_TTL: Duration = Duration::from_secs(60);
const QUEUE: usize = 16;
/// The server allows 20 a minute per Host; staying under it keeps a bursty Host from being refused.
const PER_MINUTE: usize = 12;

struct Event {
    workspace: String,
    dedupe_key: String,
    at: Instant,
}
#[derive(Clone)]
struct Offer {
    host: HostId,
    access: HostAccessCredential,
    origin: String,
    at: Instant,
}
#[derive(Default)]
struct State {
    offer: Option<Offer>,
    queue: VecDeque<Event>,
    sent: VecDeque<Instant>,
    worker: bool,
}
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}
static SHARED: OnceLock<Shared> = OnceLock::new();
type Tap = Box<dyn Fn(&str, &str) + Send + Sync>;
static TAP: OnceLock<Tap> = OnceLock::new();
fn shared() -> &'static Shared {
    SHARED.get_or_init(|| Shared {
        state: Mutex::default(),
        wake: Condvar::new(),
    })
}
fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Called by every heartbeat (`DataTransport::heartbeat`) with the credential it uses.
pub(crate) fn offer(host: HostId, access: &HostAccessCredential, origin: &str) {
    let sh = shared();
    let mut st = lock(&sh.state);
    st.offer = Some(Offer {
        host,
        access: access.clone(),
        origin: origin.to_owned(),
        at: Instant::now(),
    });
    if !st.worker
        && std::thread::Builder::new()
            .name("lomi-push".into())
            .spawn(run)
            .is_ok()
    {
        st.worker = true;
    }
}

fn token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Queues one notification for a finished reply. Never blocks and never fails; invalid input
/// (not a canonical workspace id or a plain key) is dropped.
pub fn chat_reply_finished(workspace: &str, dedupe_key: &str) {
    let sh = shared();
    if enqueue(&mut lock(&sh.state), workspace, dedupe_key, Instant::now()) {
        if let Some(tap) = TAP.get() {
            tap(workspace, dedupe_key);
        }
        sh.wake.notify_one();
    }
}
fn enqueue(st: &mut State, workspace: &str, dedupe_key: &str, at: Instant) -> bool {
    if workspace.len() != 36 || !token(workspace, 36) || !token(dedupe_key, 128) {
        return false;
    }
    if st.queue.len() >= QUEUE {
        st.queue.pop_front();
    }
    st.queue.push_back(Event {
        workspace: workspace.to_owned(),
        dedupe_key: dedupe_key.to_owned(),
        at,
    });
    true
}

/// Observes every queued event (workspace, key) in this process; set once, for tests.
#[doc(hidden)]
pub fn tap(f: impl Fn(&str, &str) + Send + Sync + 'static) {
    let _ = TAP.set(Box::new(f));
}

/// Pops the next event that may be sent now, spending one slot of the local rate limit.
fn next(st: &mut State, now: Instant) -> Option<(Event, Offer)> {
    st.queue.retain(|e| now.duration_since(e.at) < EVENT_TTL);
    st.sent
        .retain(|t| now.duration_since(*t) < Duration::from_secs(60));
    let event = st.queue.pop_front()?;
    let offer = st
        .offer
        .clone()
        .filter(|o| now.duration_since(o.at) < OFFER_TTL)?;
    if st.sent.len() >= PER_MINUTE {
        return None;
    }
    st.sent.push_back(now);
    Some((event, offer))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    event: &'static str,
    workspace_id: &'a str,
    dedupe_key: &'a str,
}

fn run() {
    let sh = shared();
    let mut transport: Option<(String, DataTransport)> = None;
    loop {
        let job = {
            let mut st = lock(&sh.state);
            while st.queue.is_empty() {
                st = sh.wake.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
            next(&mut st, Instant::now())
        };
        let Some((event, offer)) = job else { continue };
        if transport.as_ref().is_none_or(|(o, _)| *o != offer.origin) {
            transport = tls_config()
                .and_then(|tls| DataTransport::with_tls(RemoteApiOrigin(offer.origin.clone()), tls))
                .ok()
                .map(|t| (offer.origin.clone(), t));
        }
        if let Some((_, t)) = &transport {
            let _ = t.chat_reply_push(
                offer.host,
                &Request {
                    event: "chat.reply.finished",
                    workspace_id: &event.workspace,
                    dedupe_key: &event.dedupe_key,
                },
                &offer.access,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_at(at: Instant) -> Offer {
        Offer {
            host: HostId::try_from("11111111-1111-4111-8111-111111111111".to_owned()).unwrap(),
            access: HostAccessCredential::try_from("token".to_owned()).unwrap(),
            origin: "https://api.example".into(),
            at,
        }
    }
    fn event(at: Instant) -> Event {
        Event {
            workspace: "w".into(),
            dedupe_key: "k".into(),
            at,
        }
    }

    #[test]
    fn nothing_is_sent_without_a_fresh_credential_or_for_a_stale_event() {
        let now = Instant::now();
        let mut st = State::default();
        st.queue.push_back(event(now));
        assert!(next(&mut st, now).is_none(), "no offer");
        assert!(st.queue.is_empty());
        st.offer = Some(offer_at(now));
        st.queue.push_back(event(now));
        assert!(
            next(&mut st, now + Duration::from_secs(11)).is_none(),
            "stale offer"
        );
        st.offer = Some(offer_at(now));
        st.queue.push_back(event(now));
        assert!(next(&mut st, now + Duration::from_secs(5)).is_some());
        st.queue.push_back(event(now));
        st.offer = Some(offer_at(now + Duration::from_secs(60)));
        assert!(
            next(&mut st, now + Duration::from_secs(61)).is_none(),
            "event older than its TTL"
        );
    }

    #[test]
    fn the_local_limit_allows_twelve_a_minute_and_then_recovers() {
        let now = Instant::now();
        let mut st = State {
            offer: Some(offer_at(now)),
            ..State::default()
        };
        for _ in 0..PER_MINUTE {
            st.queue.push_back(event(now));
            assert!(next(&mut st, now).is_some());
        }
        st.queue.push_back(event(now));
        assert!(
            next(&mut st, now).is_none(),
            "13th within the minute is dropped"
        );
        st.offer = Some(offer_at(now + Duration::from_secs(59)));
        st.queue.push_back(event(now + Duration::from_secs(59)));
        assert!(next(&mut st, now + Duration::from_secs(59)).is_none());
        st.offer = Some(offer_at(now + Duration::from_secs(61)));
        st.queue.push_back(event(now + Duration::from_secs(61)));
        assert!(next(&mut st, now + Duration::from_secs(61)).is_some());
    }

    #[test]
    fn the_queue_is_bounded_and_drops_input_that_is_not_plain() {
        let now = Instant::now();
        let mut st = State::default();
        let ws = "11111111-1111-4111-8111-111111111111";
        for i in 0..100 {
            assert!(enqueue(&mut st, ws, &format!("k{i}"), now));
        }
        assert_eq!(st.queue.len(), QUEUE);
        assert_eq!(st.queue.back().unwrap().dedupe_key, "k99");
        for (w, k) in [
            ("short", "k"),
            (ws, ""),
            (ws, "has space"),
            (ws, &"x".repeat(129)),
        ] {
            assert!(!enqueue(&mut st, w, k, now), "{w} {k}");
        }
    }

    #[test]
    fn the_request_carries_exactly_three_fields() {
        let json = serde_json::to_string(&Request {
            event: "chat.reply.finished",
            workspace_id: "w",
            dedupe_key: "k",
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"event":"chat.reply.finished","workspaceId":"w","dedupeKey":"k"}"#
        );
    }
}
