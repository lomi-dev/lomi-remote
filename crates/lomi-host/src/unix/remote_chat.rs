//! Chat AI workspace service. Execution (CLI processes, the thread store) lives on
//! the Host; remote clients only send intents and receive a stream. The engine runs
//! on its own thread with a Tokio runtime; ingress and local IPC (std threads)
//! talk to it through a job channel. Every operation is scoped to the channel's
//! grant workspace, and the working directory always comes from the Host store.
use lomi_chat::{
    attachments::{Attachment, Kind as AttachmentKind},
    checkpoint::ChangeStatus,
    cli,
    engine::{self as chat_engine, Engine, EventSink, Hooks},
    errors::ErrorKind,
    session,
    settings::{self, ApiKind, Permissions, Workspace},
    store::{self, MessageState, Role, RunState, ThreadKind, ThreadStreamEvent, ThreadSummary},
};
use lomi_remote_protocol::{
    CHAT_ACTIVITIES_MAX, CHAT_ACTIVITY_TEXT_BYTES, CHAT_ATTACHMENTS_MAX, CHAT_CHANGED_FILES_MAX,
    CHAT_MESSAGE_CONTENT_BYTES, CHAT_STREAM_TEXT_BYTES, CHAT_THREAD_FILES_MAX, Capability,
    CapabilitySet, ChatActivity, ChatActivityDiff, ChatActivityId, ChatActivityKind,
    ChatActivityStatus, ChatActivityText, ChatAnswer, ChatApproval, ChatApprovalState,
    ChatAttachment, ChatAttachmentId, ChatAttachmentKind, ChatChangeStatus, ChatCommand,
    ChatDecision, ChatEffort, ChatErrorKind, ChatFileChange, ChatFileName, ChatKind, ChatMessage,
    ChatMessageContent, ChatMessageId, ChatMessageState, ChatModel, ChatModelId, ChatName,
    ChatPath, ChatPermissions, ChatProvider, ChatProviderId, ChatQuestion, ChatQuestionItem,
    ChatQuestionOption, ChatQuestionState, ChatRewindContext, ChatRole, ChatRunState,
    ChatSnapshotPart, ChatStopReason, ChatStreamFrame, ChatStreamText, ChatTab, ChatTabsResult,
    ChatThread, ChatThreadId, ChatTitle, ChatTurnChanges, ChatUsage, ChatWorkspaceMode, DecimalU64,
    Effect, ErrorCode, ErrorDetails, MAX_FRAGMENT_PAYLOAD_LEN, RemoteError, WorkspaceId,
    ipc::ChatLevel,
    rpc::{BoundedList, DisplayText, RpcCall, RpcResult, SubscriptionId},
    streams::ResyncReason,
    tunnel::TRANSFER_MAX,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    io::Write,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SEND_LIMIT: (usize, Duration) = (20, Duration::from_secs(60));
/// Uploads announced per consumer: a looping client, not a limit on work.
const ATTACH_LIMIT: (usize, Duration) = (60, Duration::from_secs(60));
/// How often a running Host drops unsent attachments older than a day.
/// Disk ceiling of the attachments of one Host profile.
const ATTACHMENTS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
const CREATE_LIMIT: (usize, Duration) = (30, Duration::from_secs(3600));
const QUEUE_FRAMES: usize = 128;
const QUEUE_BYTES: usize = 1024 * 1024;
const AUDIT_MAX_LINES: usize = 10_000;
const AUDIT_MAX_AGE_MS: u64 = 30 * 24 * 3600 * 1000;
const PROVIDERS_TTL: Duration = Duration::from_secs(300);
/// A stopped CLI gets `INTERRUPT_WAIT` to end its turn before the engine kills it.
const STOP_WAIT: Duration = chat_engine::INTERRUPT_WAIT.saturating_add(Duration::from_secs(3));

/// Identity of the grant behind a request (limits and audit; never an authority).
#[derive(Clone, Debug)]
pub(super) struct Grant {
    pub capabilities: CapabilitySet,
    pub account: String,
    pub consumer: String,
    pub fingerprint: String,
    pub grant_id: String,
}
impl Grant {
    /// The local owner (CLI/IPC): all chat rights, recorded as `local`.
    pub(super) fn local() -> Self {
        let caps = ChatLevel::Full.ceiling().expect("full level has a ceiling");
        Self {
            capabilities: caps,
            account: "local".into(),
            consumer: "local".into(),
            fingerprint: String::new(),
            grant_id: String::new(),
        }
    }
    fn has(&self, cap: Capability) -> bool {
        self.capabilities.contains(cap)
    }
}

/// Host-resolved scope of a request; nothing here comes from the client.
#[derive(Clone, Debug)]
pub(super) struct Scope {
    pub workspace: WorkspaceId,
    pub root: PathBuf,
    pub level: ChatLevel,
    /// Workspace fence this request was gated under.
    pub fence: u64,
}

// ---- authorization ------------------------------------------------------

fn permission_level(p: ChatPermissions) -> ChatLevel {
    match p {
        ChatPermissions::ReadOnly => ChatLevel::Send,
        ChatPermissions::Edit => ChatLevel::Edit,
        ChatPermissions::Full => ChatLevel::Full,
    }
}
fn permission_cap(p: ChatPermissions) -> Capability {
    match p {
        ChatPermissions::ReadOnly => Capability::ChatSend,
        ChatPermissions::Edit => Capability::ChatPermissionsEdit,
        ChatPermissions::Full => Capability::ChatPermissionsFull,
    }
}
/// Calls that need only `chat.read` (spec §6: `view` keeps chat readable at level `Off`).
fn read_only(method: lomi_remote_protocol::Method) -> bool {
    use lomi_remote_protocol::Method as M;
    matches!(
        method,
        M::ChatProviders
            | M::ChatThreadsList
            | M::ChatThreadGet
            | M::ChatSubscribe
            | M::ChatTurnDiff
            | M::ChatThreadCommands
            | M::ChatTabsList
    )
}
/// A grant may create or send to a thread of mode `p` only when it carries that
/// mode's capability and the workspace's current level allows the mode.
fn permits(grant: &Grant, level: ChatLevel, p: ChatPermissions) -> bool {
    level >= permission_level(p) && grant.has(permission_cap(p))
}
fn thread_permission(p: Permissions) -> ChatPermissions {
    match p {
        Permissions::ReadOnly => ChatPermissions::ReadOnly,
        Permissions::Edit => ChatPermissions::Edit,
        Permissions::Full => ChatPermissions::Full,
    }
}
fn store_permission(p: ChatPermissions) -> Permissions {
    match p {
        ChatPermissions::ReadOnly => Permissions::ReadOnly,
        ChatPermissions::Edit => Permissions::Edit,
        ChatPermissions::Full => Permissions::Full,
    }
}
fn perm_text(p: ChatPermissions) -> &'static str {
    match p {
        ChatPermissions::ReadOnly => "read-only",
        ChatPermissions::Edit => "edit",
        ChatPermissions::Full => "full",
    }
}

// ---- errors ---------------------------------------------------------------

fn error(code: ErrorCode) -> RemoteError {
    revision_error(code, 0, 0)
}
/// `RevisionConflict` must carry revision details; the real numbers are filled in
/// by `run` once the thread's current revision is known.
fn revision_error(code: ErrorCode, expected: u64, actual: u64) -> RemoteError {
    let details = if code == ErrorCode::RevisionConflict {
        ErrorDetails::Revision(lomi_remote_protocol::RevisionErrorDetails {
            expected_revision: DecimalU64(expected),
            actual_revision: DecimalU64(actual),
        })
    } else {
        ErrorDetails::empty()
    };
    RemoteError::new(
        code,
        matches!(code, ErrorCode::ResourceExhausted),
        Effect::None,
        details,
        None,
    )
    .expect("static safe error")
}
fn unknown_outcome() -> RemoteError {
    RemoteError::new(
        ErrorCode::OutcomeUnknown,
        false,
        Effect::Unknown,
        ErrorDetails::empty(),
        None,
    )
    .expect("static safe error")
}
const FULL: &str = "attachment storage is full";
/// Maps store/engine failure text (never shown to the client) to a protocol code.
fn map_failure(message: &str) -> RemoteError {
    error(
        if message == store::GONE
            || message == store::NO_MESSAGE
            || message == session::NOT_PENDING
            || message.contains("has no recorded changes")
            || message.contains("cannot be edited")
        {
            ErrorCode::ResourceNotFound
        } else if message == store::REUSED {
            ErrorCode::IdempotencyConflict
        } else if message.contains("changed in another view") {
            ErrorCode::RevisionConflict
        } else if message.contains("already waiting")
            || message.contains("Wait for the response")
            || message.contains("Stop the response")
            || message.contains("Stop the reply")
        {
            ErrorCode::ChatBusy
        } else if message.contains(FULL) || message == chat_engine::TOO_MANY_LIVE {
            ErrorCode::ResourceExhausted
        } else if message.contains("Another Lomi instance") || message.contains("unavailable") {
            ErrorCode::ServiceUnavailable
        } else {
            ErrorCode::InvalidArgument
        },
    )
}

// ---- DTO conversion -------------------------------------------------------

pub(super) fn to_thread(t: &ThreadSummary) -> Result<ChatThread, RemoteError> {
    let bad = |_| error(ErrorCode::ServiceUnavailable);
    Ok(ChatThread {
        thread_id: ChatThreadId::try_from(t.thread_id.clone()).map_err(bad)?,
        kind: match t.kind {
            ThreadKind::Api => ChatKind::Api,
            ThreadKind::Cli => ChatKind::Cli,
        },
        provider_id: ChatProviderId::try_from(t.instance_id.clone()).map_err(bad)?,
        model: ChatModelId::try_from(t.model.clone()).map_err(bad)?,
        title: ChatTitle::try_from(t.title.clone()).map_err(bad)?,
        effort: t
            .effort
            .clone()
            .map(ChatEffort::try_from)
            .transpose()
            .map_err(bad)?,
        permissions: thread_permission(t.permissions),
        workspace_mode: match t.workspace {
            Workspace::Project => ChatWorkspaceMode::Project,
            Workspace::Private => ChatWorkspaceMode::Private,
        },
        revision: DecimalU64(t.revision),
        created_ms: DecimalU64(t.created_ms),
        updated_ms: DecimalU64(t.updated_ms),
        streaming: t.streaming,
        // `waiting` comes from the engine: see `Router::dto`.
        run_state: if t.streaming {
            ChatRunState::Running
        } else {
            ChatRunState::Idle
        },
    })
}
fn message_state(s: MessageState) -> ChatMessageState {
    match s {
        MessageState::Committed => ChatMessageState::Committed,
        MessageState::Dispatching => ChatMessageState::Dispatching,
        MessageState::Streaming => ChatMessageState::Streaming,
        MessageState::Completed => ChatMessageState::Completed,
        MessageState::Stopped => ChatMessageState::Stopped,
        MessageState::Failed => ChatMessageState::Failed,
        MessageState::Interrupted => ChatMessageState::Interrupted,
    }
}
/// Longest prefix of `text` within `max` bytes that ends on a char boundary.
fn prefix(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
/// Largest encoded size of one message DTO. A `message` frame and a one-message
/// `thread.get` page stay below the 1 MiB logical cap even after JSON escaping.
const MESSAGE_JSON_BUDGET: usize = 900 * 1024;
/// Largest encoded `thread.get` page (the response envelope adds well under 64 KiB).
const PAGE_JSON_BUDGET: usize = lomi_remote_protocol::MAX_MESSAGE_LEN - 64 * 1024;

fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 || c as u32 == 0x7f => 6,
        c => c.len_utf8(),
    }
}
/// Longest prefix of `text` whose JSON-escaped form is at most `max` bytes.
fn fit_json(text: &str, max: usize) -> &str {
    let mut used = 0;
    for (i, c) in text.char_indices() {
        used += escaped_len(c);
        if used > max {
            return &text[..i];
        }
    }
    text
}
fn to_attachment(a: &Attachment) -> Option<ChatAttachment> {
    Some(ChatAttachment {
        attachment_id: ChatAttachmentId::try_from(a.id.clone()).ok()?,
        name: ChatFileName::try_from(a.name.clone()).ok()?,
        mime: ChatName::try_from(a.mime.clone()).ok()?,
        kind: match a.kind {
            AttachmentKind::Image => ChatAttachmentKind::Image,
            AttachmentKind::Pdf => ChatAttachmentKind::Pdf,
            AttachmentKind::Text => ChatAttachmentKind::Text,
        },
        size: DecimalU64(a.size),
    })
}
/// Activity text without NUL, cut to the protocol bound on a char boundary.
fn activity_text(text: &str, max: usize) -> ChatActivityText {
    let clean = prefix(text, max.min(CHAT_ACTIVITY_TEXT_BYTES)).replace('\0', "");
    ChatActivityText::try_from(clean).expect("bounded NUL-free text")
}
fn to_activity(a: &store::Activity) -> Option<ChatActivity> {
    use store::{ActivityKind as K, ActivityStatus as S};
    Some(ChatActivity {
        id: ChatActivityId::try_from(a.id.clone()).ok()?,
        kind: match a.kind {
            K::Reasoning => ChatActivityKind::Reasoning,
            K::Read => ChatActivityKind::Read,
            K::Edit => ChatActivityKind::Edit,
            K::Search => ChatActivityKind::Search,
            K::Execute => ChatActivityKind::Execute,
            K::Fetch => ChatActivityKind::Fetch,
            K::Agent => ChatActivityKind::Agent,
            K::Notice => ChatActivityKind::Notice,
            K::Question => ChatActivityKind::Question,
            K::Other => ChatActivityKind::Other,
        },
        title: activity_text(&a.title, 1024),
        status: match a.status {
            S::Running => ChatActivityStatus::Running,
            S::Completed => ChatActivityStatus::Completed,
            S::Failed => ChatActivityStatus::Failed,
        },
        at: DecimalU64(a.at),
        detail: a
            .detail
            .as_deref()
            .map(|d| activity_text(d, store::DETAIL_CAP)),
        diff: a.diff.as_ref().map(|d| ChatActivityDiff {
            path: activity_text(&d.path, 4096),
            before: d
                .before
                .as_deref()
                .map(|b| activity_text(b, store::DIFF_CAP)),
            after: activity_text(&d.after, store::DIFF_CAP),
        }),
        approval: a.approval.as_ref().and_then(to_approval),
        question: a.question.as_deref().and_then(to_question),
    })
}
fn to_approval(a: &store::Approval) -> Option<ChatApproval> {
    use store::ApprovalState as S;
    Some(ChatApproval {
        request_id: ChatActivityId::try_from(a.request_id.clone()).ok()?,
        state: match a.state {
            S::Pending => ChatApprovalState::Pending,
            S::Allowed => ChatApprovalState::Allowed,
            S::Denied => ChatApprovalState::Denied,
            S::Expired => ChatApprovalState::Expired,
        },
        can_remember: a.can_remember,
    })
}
/// Bounded so one activity stays far below a frame: 16 items of 16 options, short labels.
fn to_question(q: &store::Question) -> Option<ChatQuestion> {
    use store::QuestionState as S;
    let items = q.items.iter().take(16).map(|i| ChatQuestionItem {
        id: activity_text(&i.id, 4096),
        header: activity_text(&i.header, 512),
        question: activity_text(&i.question, 4096),
        options: BoundedList(
            i.options
                .iter()
                .take(16)
                .map(|o| ChatQuestionOption {
                    label: activity_text(&o.label, 512),
                    description: activity_text(&o.description, 1024),
                })
                .collect(),
        ),
        multi_select: i.multi_select,
        allow_other: i.allow_other,
        secret: i.secret,
    });
    // The engine never stores a secret answer; sorted so a message reads the same every time.
    let answers = q.answers.as_ref().map(|a| {
        let mut list: Vec<_> = a
            .iter()
            .take(16)
            .map(|(id, values)| ChatAnswer {
                id: activity_text(id, 4096),
                values: BoundedList(
                    values
                        .iter()
                        .take(16)
                        .map(|v| activity_text(v, 4096))
                        .collect(),
                ),
            })
            .collect();
        list.sort_by(|x, y| x.id.as_str().cmp(y.id.as_str()));
        BoundedList(list)
    });
    Some(ChatQuestion {
        request_id: ChatActivityId::try_from(q.request_id.clone()).ok()?,
        items: BoundedList(items.collect()),
        state: match q.state {
            S::Pending => ChatQuestionState::Pending,
            S::Answered => ChatQuestionState::Answered,
            S::Declined => ChatQuestionState::Declined,
            S::Expired => ChatQuestionState::Expired,
        },
        answers,
    })
}
fn to_usage(u: &store::Usage) -> ChatUsage {
    ChatUsage {
        input_tokens: DecimalU64(u.input_tokens),
        output_tokens: DecimalU64(u.output_tokens),
        cached_input_tokens: DecimalU64(u.cached_input_tokens),
        cost_micro_usd: u
            .cost_usd
            .filter(|c| c.is_finite() && *c >= 0.0)
            .map(|c| DecimalU64((c * 1e6).round() as u64)),
    }
}
fn to_path(path: &str) -> Option<ChatPath> {
    ChatPath::try_from(path.to_owned()).ok()
}
fn to_paths(paths: &[String]) -> BoundedList<ChatPath, 2000> {
    BoundedList(
        paths
            .iter()
            .filter_map(|p| to_path(p))
            .take(CHAT_CHANGED_FILES_MAX)
            .collect(),
    )
}
fn to_changes(c: &store::TurnChanges) -> ChatTurnChanges {
    ChatTurnChanges {
        files: BoundedList(
            c.files
                .iter()
                .filter_map(|f| {
                    Some(ChatFileChange {
                        path: to_path(&f.path)?,
                        status: match f.status {
                            ChangeStatus::Added => ChatChangeStatus::Added,
                            ChangeStatus::Modified => ChatChangeStatus::Modified,
                            ChangeStatus::Deleted => ChatChangeStatus::Deleted,
                            ChangeStatus::Renamed => ChatChangeStatus::Renamed,
                        },
                        additions: f.additions,
                        deletions: f.deletions,
                        binary: f.binary,
                        agent: f.agent,
                        undone: f.undone,
                    })
                })
                .take(CHAT_CHANGED_FILES_MAX)
                .collect(),
        ),
        undone: c.undone,
    }
}
/// Encoded bytes a message's activity and change list may take; the content gets the rest.
const EXTRAS_JSON_BUDGET: usize = 384 * 1024;
type Extras = (Vec<ChatActivity>, Option<ChatTurnChanges>);
/// Cuts the extras until they fit `EXTRAS_JSON_BUDGET`: diffs first, then details, then the
/// oldest half of the activities, then half of the change list. True when anything was cut.
fn fit_extras((activity, changes): &mut Extras) -> bool {
    let size = |a: &Vec<ChatActivity>, c: &Option<ChatTurnChanges>| {
        serde_json::to_vec(&(a, c)).map_or(usize::MAX, |v| v.len())
    };
    let mut cut = false;
    while size(activity, changes) > EXTRAS_JSON_BUDGET {
        cut = true;
        if activity.iter().any(|a| a.diff.is_some()) {
            activity.iter_mut().for_each(|a| a.diff = None);
        } else if activity.iter().any(|a| a.detail.is_some()) {
            activity.iter_mut().for_each(|a| a.detail = None);
        } else if !activity.is_empty() {
            activity.drain(..activity.len().div_ceil(2));
        } else if let Some(c) = changes.as_mut().filter(|c| !c.files.0.is_empty()) {
            c.files.0.truncate(c.files.0.len() / 2);
        } else {
            break;
        }
    }
    cut
}
fn to_message(m: &store::ThreadMessage) -> Result<ChatMessage, RemoteError> {
    let bad = |_| error(ErrorCode::ServiceUnavailable);
    let mut extras: Extras = (
        m.activity
            .iter()
            .filter_map(to_activity)
            .take(CHAT_ACTIVITIES_MAX)
            .collect(),
        m.changes.as_ref().map(to_changes),
    );
    let cut = fit_extras(&mut extras);
    let build = |shown: &str, full: bool| -> Result<ChatMessage, RemoteError> {
        Ok(ChatMessage {
            message_id: ChatMessageId::try_from(m.message_id.clone()).map_err(bad)?,
            seq: DecimalU64(m.seq),
            role: match m.role {
                Role::User => ChatRole::User,
                Role::Assistant => ChatRole::Assistant,
            },
            content: ChatMessageContent::try_from(shown.to_string()).map_err(bad)?,
            truncated: !full || cut,
            state: message_state(m.state),
            provider_id: ChatProviderId::try_from(m.instance_id.clone()).map_err(bad)?,
            model: ChatModelId::try_from(m.model.clone()).map_err(bad)?,
            stream_seq: DecimalU64(m.stream_seq),
            stop_reason: m
                .stop_reason
                .clone()
                .and_then(|r| ChatStopReason::try_from(r).ok()),
            error: m
                .error
                .as_deref()
                .and_then(|e| DisplayText::try_from(prefix(e, 4000).to_string()).ok()),
            error_kind: m.error_kind.map(|k| match k {
                ErrorKind::Auth => ChatErrorKind::Auth,
                ErrorKind::RateLimit => ChatErrorKind::RateLimit,
                ErrorKind::Network => ChatErrorKind::Network,
                ErrorKind::MissingCli => ChatErrorKind::MissingCli,
                ErrorKind::ContextLength => ChatErrorKind::ContextLength,
                ErrorKind::Other => ChatErrorKind::Other,
            }),
            retry_at_ms: m.retry_at_ms.map(DecimalU64),
            created_ms: DecimalU64(m.created_ms),
            attachments: BoundedList(
                m.attachments
                    .iter()
                    .filter_map(to_attachment)
                    .take(CHAT_ATTACHMENTS_MAX)
                    .collect(),
            ),
            activity: BoundedList(extras.0.clone()),
            usage: m.usage.as_ref().map(to_usage),
            changes: extras.1.clone(),
        })
    };
    // Budget by the encoded size: quotes, newlines and control characters expand.
    let overhead = serde_json::to_vec(&build("", true)?).map_or(0, |v| v.len());
    let capped = prefix(&m.content, CHAT_MESSAGE_CONTENT_BYTES);
    let shown = fit_json(capped, MESSAGE_JSON_BUDGET.saturating_sub(overhead));
    build(shown, shown.len() == m.content.len())
}
/// Drops the oldest messages until the encoded page fits one logical message.
fn fit_page(messages: &mut Vec<ChatMessage>, thread_bytes: usize) -> bool {
    let size = |m: &ChatMessage| serde_json::to_vec(m).map_or(MESSAGE_JSON_BUDGET, |v| v.len() + 1);
    let mut total = thread_bytes + messages.iter().map(size).sum::<usize>();
    let mut trimmed = false;
    while messages.len() > 1 && total > PAGE_JSON_BUDGET {
        total -= size(&messages.remove(0));
        trimmed = true;
    }
    trimmed
}

/// Splits `text` into chunks that respect both the 12 KiB text cap and the plaintext
/// frame size once JSON-escaped (control characters expand up to six times).
fn split_text(text: &str) -> Vec<&str> {
    const ESCAPED_BUDGET: usize = MAX_FRAGMENT_PAYLOAD_LEN - 512;
    let mut out = Vec::new();
    let (mut start, mut raw, mut escaped) = (0, 0, 0);
    for (i, c) in text.char_indices() {
        let e = escaped_len(c);
        if raw + c.len_utf8() > CHAT_STREAM_TEXT_BYTES || escaped + e > ESCAPED_BUDGET {
            out.push(&text[start..i]);
            (start, raw, escaped) = (i, 0, 0);
        }
        raw += c.len_utf8();
        escaped += e;
    }
    if start < text.len() || out.is_empty() {
        out.push(&text[start..]);
    }
    out
}

// ---- stream router ----------------------------------------------------------

struct Snapshot {
    message_id: String,
    state: ChatMessageState,
    stream_seq: u64,
    parts: VecDeque<String>,
    part: u32,
}
impl Snapshot {
    fn new(message_id: String, state: ChatMessageState, stream_seq: u64, text: &str) -> Self {
        Self {
            message_id,
            state,
            stream_seq,
            parts: split_text(text).into_iter().map(str::to_owned).collect(),
            part: 0,
        }
    }
    fn next(&mut self) -> Option<ChatStreamFrame> {
        let text = self.parts.pop_front()?;
        let part = self.part;
        self.part += 1;
        Some(ChatStreamFrame::Snapshot {
            message_id: ChatMessageId::try_from(self.message_id.clone()).ok()?,
            state: self.state,
            stream_seq: DecimalU64(self.stream_seq),
            part: ChatSnapshotPart::try_from(part.min(170)).ok()?,
            last: self.parts.is_empty(),
            text: ChatStreamText::try_from(text).ok()?,
        })
    }
}

#[derive(Default)]
struct Queue {
    snapshot: Option<Snapshot>,
    frames: VecDeque<(ChatStreamFrame, usize)>,
    bytes: usize,
    /// Overflowed: the next poll yields `resync`, after which the sub is dead.
    resync: bool,
    dead: bool,
}
struct SubShared {
    workspace: String,
    thread: Option<String>,
    queue: Mutex<Queue>,
    /// Called after a frame or an overflow was queued (never under the queue lock).
    waker: Mutex<Option<Waker>>,
}
pub(super) type Waker = Arc<dyn Fn() + Send + Sync>;
impl SubShared {
    fn push(&self, frame: ChatStreamFrame, size: usize) {
        {
            let Ok(mut q) = self.queue.lock() else { return };
            if q.dead || q.resync {
                return;
            }
            if q.frames.len() >= QUEUE_FRAMES || q.bytes + size > QUEUE_BYTES {
                q.frames.clear();
                q.snapshot = None;
                q.bytes = 0;
                q.resync = true;
            } else {
                q.bytes += size;
                q.frames.push_back((frame, size));
            }
        }
        if let Some(wake) = self.waker.lock().ok().and_then(|w| w.clone()) {
            wake();
        }
    }
}

/// The connection's chat subscription (one slot per connection).
pub(super) struct ChatSub {
    shared: Arc<SubShared>,
}
impl ChatSub {
    /// Registers the wake-up for new frames; poll once after setting it.
    pub(super) fn set_waker(&self, waker: Waker) {
        if let Ok(mut w) = self.shared.waker.lock() {
            *w = Some(waker);
        }
    }
    /// Next frame in order: pending snapshot parts, then queued frames, then
    /// `resync` once after an overflow. None while idle.
    pub(super) fn poll(&self) -> Option<ChatStreamFrame> {
        let mut q = self.shared.queue.lock().ok()?;
        if q.dead {
            return None;
        }
        if q.resync {
            q.dead = true;
            return Some(ChatStreamFrame::Resync {
                reason: ResyncReason::SubscriberOverflow,
            });
        }
        if let Some(snapshot) = q.snapshot.as_mut() {
            if let Some(frame) = snapshot.next() {
                return Some(frame);
            }
            q.snapshot = None;
        }
        let (frame, size) = q.frames.pop_front()?;
        q.bytes -= size;
        Some(frame)
    }
    /// After an overflow the subscription is finished and the connection drops it.
    pub(super) fn is_dead(&self) -> bool {
        self.shared.queue.lock().map(|q| q.dead).unwrap_or(true)
    }
}

struct Active {
    thread: String,
    text: String,
    /// Host frame counter; equals the engine's `seq` unless a delta had to be split.
    seq: u64,
    /// Current state of each activity, in order of first appearance.
    activity: Vec<ChatActivity>,
}
/// Activities a new subscription gets after the snapshot of a running reply; older ones
/// reach it with the stored message (`chat.thread.get`, flushed while streaming) and the
/// final `message` frame.
const SNAPSHOT_ACTIVITIES: usize = 32;
#[derive(Default)]
struct RouterState {
    subs: Vec<Weak<SubShared>>,
    active: HashMap<String, Active>,
    /// Recently finished message ids, so a late `begin` cannot leak an entry.
    done: VecDeque<String>,
    thread_workspace: HashMap<String, String>,
    /// (consumer id, grant id) behind each running generation, by thread.
    origins: HashMap<String, (String, String)>,
    /// Bumped by every thread create, change (run state included) and delete: the directory
    /// stream rebuilds when it moves.
    revision: u64,
    /// Threads whose turn waits for an approval or an answer.
    waiting: HashSet<String>,
}
#[derive(Default)]
struct Router(Mutex<RouterState>);

fn frame_size(frame: &ChatStreamFrame) -> usize {
    256 + match frame {
        ChatStreamFrame::Delta { text, .. } => text.as_str().len(),
        ChatStreamFrame::Message { .. } | ChatStreamFrame::Activity { .. } => {
            serde_json::to_vec(frame).map_or(MESSAGE_JSON_BUDGET, |v| v.len())
        }
        _ => 0,
    }
}

impl Router {
    fn lock(&self) -> std::sync::MutexGuard<'_, RouterState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn deliver(
        state: &mut RouterState,
        workspace: &str,
        thread: Option<&str>,
        frame: ChatStreamFrame,
    ) {
        state.subs.retain(|w| w.strong_count() > 0);
        let size = frame_size(&frame);
        for sub in state.subs.iter().filter_map(Weak::upgrade) {
            let wanted = sub.workspace == workspace
                && thread.is_none_or(|t| sub.thread.as_deref() == Some(t));
            if wanted {
                sub.push(frame.clone(), size);
            }
        }
    }
    /// The thread DTO with the engine's `waiting` state.
    fn dto(&self, t: &ThreadSummary) -> Result<ChatThread, RemoteError> {
        let mut thread = to_thread(t)?;
        if t.streaming && self.lock().waiting.contains(&t.thread_id) {
            thread.run_state = ChatRunState::Waiting;
        }
        Ok(thread)
    }
    /// Records a run-state change; true when `waiting` flipped.
    fn set_state(&self, thread: &str, state: RunState) -> bool {
        let mut s = self.lock();
        if state == RunState::Waiting {
            s.waiting.insert(thread.to_owned())
        } else {
            s.waiting.remove(thread)
        }
    }
    fn thread_changed(&self, t: &ThreadSummary) {
        let (Some(ws), Ok(thread)) = (t.workspace_id.clone(), self.dto(t)) else {
            return;
        };
        let mut s = self.lock();
        s.revision += 1;
        s.thread_workspace.insert(t.thread_id.clone(), ws.clone());
        Self::deliver(&mut s, &ws, None, ChatStreamFrame::Thread { thread });
    }
    fn thread_deleted(&self, workspace: Option<&str>, thread_id: &str) {
        let mut s = self.lock();
        s.revision += 1;
        let known = s.thread_workspace.remove(thread_id);
        let Some(ws) = workspace.map(str::to_owned).or(known) else {
            return;
        };
        s.active.retain(|_, a| a.thread != thread_id);
        if let Ok(id) = ChatThreadId::try_from(thread_id.to_owned()) {
            Self::deliver(
                &mut s,
                &ws,
                None,
                ChatStreamFrame::ThreadDeleted { thread_id: id },
            );
        }
    }
    fn set_origin(&self, thread: &str, grant: &Grant) {
        self.lock().origins.insert(
            thread.to_owned(),
            (grant.consumer.clone(), grant.grant_id.clone()),
        );
    }
    fn origin(&self, thread: &str) -> Option<(String, String)> {
        self.lock().origins.get(thread).cloned()
    }
    fn begin(&self, thread: &str, message_id: &str) {
        let mut s = self.lock();
        if !s.done.iter().any(|d| d == message_id) {
            s.active
                .entry(message_id.to_owned())
                .or_insert_with(|| Active {
                    thread: thread.to_owned(),
                    text: String::new(),
                    seq: 0,
                    activity: Vec::new(),
                });
        }
    }
    fn delta(&self, workspace: &str, thread: &str, message_id: &str, text: &str) {
        let Ok(id) = ChatMessageId::try_from(message_id.to_owned()) else {
            return;
        };
        let mut s = self.lock();
        if s.done.iter().any(|d| d == message_id) {
            return;
        }
        let entry = s
            .active
            .entry(message_id.to_owned())
            .or_insert_with(|| Active {
                thread: thread.to_owned(),
                text: String::new(),
                seq: 0,
                activity: Vec::new(),
            });
        entry.text.push_str(text);
        let mut frames = Vec::new();
        for chunk in split_text(text).into_iter().filter(|c| !c.is_empty()) {
            entry.seq += 1;
            if let Ok(chunk) = ChatStreamText::try_from(chunk.to_owned()) {
                frames.push(ChatStreamFrame::Delta {
                    message_id: id,
                    seq: DecimalU64(entry.seq),
                    text: chunk,
                });
            }
        }
        for frame in frames {
            Self::deliver(&mut s, workspace, Some(thread), frame);
        }
    }
    fn activity(&self, workspace: &str, thread: &str, message_id: &str, a: &store::Activity) {
        let (Ok(id), Some(activity)) = (
            ChatMessageId::try_from(message_id.to_owned()),
            to_activity(a),
        ) else {
            return;
        };
        let mut s = self.lock();
        let Some(entry) = s.active.get_mut(message_id) else {
            return;
        };
        match entry.activity.iter().position(|x| x.id == activity.id) {
            Some(i) => entry.activity[i] = activity.clone(),
            None if entry.activity.len() < CHAT_ACTIVITIES_MAX => {
                entry.activity.push(activity.clone())
            }
            None => {}
        }
        Self::deliver(
            &mut s,
            workspace,
            Some(thread),
            ChatStreamFrame::Activity {
                message_id: id,
                activity,
            },
        );
    }
    fn finished(&self, workspace: &str, thread: &ThreadSummary, message: &store::ThreadMessage) {
        let mut s = self.lock();
        s.origins.remove(&thread.thread_id);
        s.active.remove(&message.message_id);
        s.done.push_back(message.message_id.clone());
        if s.done.len() > 64 {
            s.done.pop_front();
        }
        if let Ok(message) = to_message(message) {
            Self::deliver(
                &mut s,
                workspace,
                Some(&thread.thread_id),
                ChatStreamFrame::Message { message },
            );
        }
        drop(s);
        self.thread_changed(thread);
    }
    /// Registers a subscription and, atomically with it, captures the snapshot so no
    /// delta is lost or repeated: live text of an in-flight message, else
    /// `stored()` (called under the lock) for the latest assistant message.
    fn subscribe(
        &self,
        workspace: &str,
        thread: Option<&str>,
        stored: impl FnOnce() -> Option<Snapshot>,
    ) -> ChatSub {
        let mut s = self.lock();
        let live = thread.and_then(|t| s.active.iter().find(|(_, a)| a.thread == t));
        let mut frames = VecDeque::new();
        if let Some((id, a)) = live
            && let Ok(message_id) = ChatMessageId::try_from(id.clone())
        {
            let skip = a.activity.len().saturating_sub(SNAPSHOT_ACTIVITIES);
            for activity in &a.activity[skip..] {
                let frame = ChatStreamFrame::Activity {
                    message_id,
                    activity: activity.clone(),
                };
                frames.push_back((frame.clone(), frame_size(&frame)));
            }
        }
        let snapshot = live
            .map(|(id, a)| Snapshot::new(id.clone(), ChatMessageState::Streaming, a.seq, &a.text))
            .or_else(|| thread.and_then(|_| stored()));
        let bytes = frames.iter().map(|(_, n)| n).sum();
        let shared = Arc::new(SubShared {
            workspace: workspace.to_owned(),
            thread: thread.map(str::to_owned),
            queue: Mutex::new(Queue {
                snapshot,
                frames,
                bytes,
                ..Queue::default()
            }),
            waker: Mutex::new(None),
        });
        s.subs.retain(|w| w.strong_count() > 0);
        s.subs.push(Arc::downgrade(&shared));
        ChatSub { shared }
    }
}

struct HostSink {
    workspace: String,
    thread: String,
    router: Arc<Router>,
}
impl EventSink for HostSink {
    fn send(&self, event: ThreadStreamEvent) {
        match event {
            ThreadStreamEvent::Delta {
                message_id, text, ..
            } => self
                .router
                .delta(&self.workspace, &self.thread, &message_id, &text),
            ThreadStreamEvent::Final { thread, message } => {
                // P5.7: a completed reply (not stopped or failed) asks for a push with no
                // content: the workspace id and a hash of the message id, queued off this path.
                if message.state == MessageState::Completed {
                    lomi_host_http::push::chat_reply_finished(
                        &self.workspace,
                        &format!("{:x}", Sha256::digest(message.message_id.as_bytes())),
                    );
                }
                self.router.finished(&self.workspace, &thread, &message)
            }
            ThreadStreamEvent::Activity {
                message_id,
                activity,
            } => self
                .router
                .activity(&self.workspace, &self.thread, &message_id, &activity),
        }
    }
}

// ---- rate limits ----------------------------------------------------------------

#[derive(Default)]
struct Limits(HashMap<(&'static str, String), VecDeque<Instant>>);
impl Limits {
    /// Records one use; false when `max` uses already happened within `window`.
    fn allow(
        &mut self,
        kind: &'static str,
        consumer: &str,
        now: Instant,
        (max, window): (usize, Duration),
    ) -> bool {
        let uses = self.0.entry((kind, consumer.to_owned())).or_default();
        while uses
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            uses.pop_front();
        }
        if uses.len() >= max {
            return false;
        }
        uses.push_back(now);
        true
    }
}

// ---- audit ----------------------------------------------------------------------

struct Audit {
    path: PathBuf,
    lines: Mutex<Option<(usize, u64)>>,
    /// Per consumer: window start, rows written, rows dropped in this window.
    denies: Mutex<HashMap<String, (Instant, u32, u32)>>,
}
const DENY_ROWS_PER_MINUTE: u32 = 60;
fn now_ms() -> u64 {
    store::now_ms()
}
impl Audit {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            path: dir.join("audit.jsonl"),
            lines: Mutex::new(None),
            denies: Mutex::default(),
        }
    }
    /// One metadata line; prompt text is never passed in, only its size and hash.
    /// False when the row could not be written.
    fn record(&self, grant: &Grant, workspace: &str, rec: serde_json::Value) -> bool {
        let mut line = serde_json::json!({
            "time": now_ms(),
            "account": grant.account,
            "consumer": grant.consumer,
            "fingerprint": grant.fingerprint,
            "grant": grant.grant_id,
            "workspace": workspace,
        });
        if let (Some(base), Some(extra)) = (line.as_object_mut(), rec.as_object()) {
            base.extend(extra.clone());
        }
        let Ok(mut text) = serde_json::to_string(&line) else {
            return false;
        };
        text.push('\n');
        let Ok(mut state) = self.lines.lock() else {
            return false;
        };
        if store_reject_link(&self.path).is_err() {
            return false;
        }
        let (count, first) = state.get_or_insert_with(|| self.scan());
        let now = now_ms();
        if *count >= AUDIT_MAX_LINES
            || (*count > 0 && now.saturating_sub(*first) > AUDIT_MAX_AGE_MS)
        {
            // A failed rename keeps the counters so the next write retries it.
            if std::fs::rename(&self.path, self.path.with_extension("jsonl.1")).is_ok() {
                (*count, *first) = (0, now);
            }
        }
        if *count == 0 {
            *first = now;
        }
        let written = open_private(&self.path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .is_ok();
        if written {
            *count += 1;
        }
        written
    }
    /// Deny rows are best effort and rate limited per consumer: at most
    /// `DENY_ROWS_PER_MINUTE` a minute, then one summary row with the dropped count.
    fn record_deny(&self, grant: &Grant, workspace: &str, rec: serde_json::Value) {
        let Ok(mut denies) = self.denies.lock() else {
            return;
        };
        let entry = denies
            .entry(grant.consumer.clone())
            .or_insert((Instant::now(), 0, 0));
        let mut summary = None;
        if entry.0.elapsed() >= Duration::from_secs(60) {
            summary = Some(entry.2).filter(|dropped| *dropped > 0);
            *entry = (Instant::now(), 0, 0);
        }
        let write = entry.1 < DENY_ROWS_PER_MINUTE;
        if write {
            entry.1 += 1;
        } else {
            entry.2 += 1;
        }
        drop(denies);
        if let Some(dropped) = summary {
            self.record(
                grant,
                workspace,
                serde_json::json!({"op": "deny", "summary": true, "dropped": dropped, "outcome": "coalesced"}),
            );
        }
        if write {
            self.record(grant, workspace, rec);
        }
    }
    /// (line count, time of the first line) of the current file.
    fn scan(&self) -> (usize, u64) {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let first = text
            .lines()
            .next()
            .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .and_then(|v| v["time"].as_u64())
            .unwrap_or_else(now_ms);
        (text.lines().count(), first)
    }
    fn tail(&self, limit: usize) -> Vec<String> {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(limit)..]
            .iter()
            .map(|l| (*l).to_owned())
            .collect()
    }
}
fn store_reject_link(path: &std::path::Path) -> Result<(), String> {
    lomi_chat::storage::reject_link(path)
}
fn open_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    // Windows has no mode bits; restrict the ACL to the current user instead.
    #[cfg(windows)]
    lomi_chat::storage::private(path, false).map_err(std::io::Error::other)?;
    Ok(file)
}
fn prompt_meta(text: &str) -> serde_json::Value {
    serde_json::json!({"promptBytes": text.len(), "promptSha256": format!("{:x}", Sha256::digest(text.as_bytes()))})
}

// ---- providers ---------------------------------------------------------------------

struct Providers {
    list: Vec<ChatProvider>,
    at: Option<Instant>,
}

// ---- service context ------------------------------------------------------------------

/// Claude Code's own account token, so the model list is the account's (as on desktop), not the three aliases.
/// Blocking: may ask the macOS keychain; `cli::models` calls it off the async workers.
fn claude_access_token() -> Option<zeroize::Zeroizing<String>> {
    lomi_cli_usage::claude_access_token(&lomi_chat::home())
}

#[cfg(test)]
type TestHook = Arc<dyn Fn() + Send + Sync>;
/// Reads the API key of a provider instance from the Host's secret storage. The key never
/// leaves the Host: no method returns it and the engine redacts it from provider errors.
pub(super) type KeyReader =
    Arc<dyn Fn(&str) -> Result<Option<Zeroizing<String>>, String> + Send + Sync>;
/// Locates a CLI binary by id.
type Resolver = Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;
type Job = Box<dyn FnOnce(Ctx) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

#[derive(Clone)]
struct Ctx {
    engine: Engine,
    router: Arc<Router>,
    audit: Arc<Audit>,
    limits: Arc<Mutex<Limits>>,
    providers: Arc<Mutex<Providers>>,
    /// Most bytes of attachments the Host profile stores, sent ones included (they live as long
    /// as their thread). An upload that would pass it is refused with `RESOURCE_EXHAUSTED`.
    attach_cap: Arc<std::sync::atomic::AtomicU64>,
    resolve: Resolver,
    /// Probe CLIs for models and login status (off in tests).
    probe: bool,
    /// Level floor per workspace, set synchronously by `enforce` before any kill
    /// snapshot, so a send racing a disable or lowering cannot outlive it.
    floors: Arc<Mutex<HashMap<String, (ChatLevel, u64)>>>,
    /// Chat tabs open per workspace, in order. Mirrored to `tabs_path` after every edit.
    tabs: Arc<Mutex<HashMap<String, Vec<ChatTab>>>>,
    tabs_path: Arc<PathBuf>,
    /// Test override for the global authorization lock.
    #[cfg(test)]
    lock_override: Arc<std::sync::atomic::AtomicBool>,
    /// Serializes provider probes (single flight).
    refresh: Arc<tokio::sync::Mutex<()>>,
    refreshes: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    after_send: Arc<Mutex<Option<TestHook>>>,
}

async fn blk<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, RemoteError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| error(ErrorCode::ServiceUnavailable))?
        .map_err(|m| map_failure(&m))
}

impl Ctx {
    /// Best-effort row (deny rows are rate limited).
    fn audit(&self, grant: &Grant, workspace: &str, rec: serde_json::Value) {
        if rec["op"] == "deny" {
            self.audit.record_deny(grant, workspace, rec);
        } else {
            self.audit.record(grant, workspace, rec);
        }
    }
    /// Fail-closed row for effects (create/send): without a record the op is refused.
    fn audit_strict(
        &self,
        grant: &Grant,
        workspace: &str,
        rec: serde_json::Value,
    ) -> Result<(), RemoteError> {
        if self.audit.record(grant, workspace, rec) {
            Ok(())
        } else {
            Err(error(ErrorCode::ServiceUnavailable))
        }
    }
    /// The workspace level after any revocation noted since the request was gated.
    /// A floor derived from an older fence than the request's is stale (the owner has
    /// changed the level since) and is ignored; a newer fence always applies.
    fn effective(&self, ws: &str, scope: &Scope) -> ChatLevel {
        let floor = self
            .floors
            .lock()
            .ok()
            .and_then(|f| f.get(ws).copied())
            .filter(|(_, fence)| *fence >= scope.fence)
            .map_or(ChatLevel::Full, |(level, _)| level);
        scope.level.min(floor)
    }
    /// Host authorization is locked or revoking (committed state, cleared on unlock).
    fn is_locked(&self) -> bool {
        #[cfg(test)]
        if self
            .lock_override
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return true;
        }
        self.probe && lomi_host_store::authorization_locked()
    }

    /// Edits the workspace's tabs and answers with the list after the edit.
    fn edit_tabs(
        &self,
        ws: &str,
        edit: impl FnOnce(&mut Vec<ChatTab>) -> Result<(), RemoteError>,
    ) -> Result<ChatTabsResult, RemoteError> {
        let mut all = self
            .tabs
            .lock()
            .map_err(|_| error(ErrorCode::ServiceUnavailable))?;
        let tabs = all.entry(ws.to_owned()).or_default();
        let before = tabs.clone();
        edit(tabs)?;
        if *tabs != before {
            // The directory lists open tabs' chats, so it must rebuild.
            self.router.lock().revision += 1;
        }
        let result = ChatTabsResult {
            tabs: BoundedList(tabs.clone()),
        };
        self.save_tabs(&all);
        Ok(result)
    }

    /// Best-effort: a failed write only loses tabs on the next restart.
    fn save_tabs(&self, all: &HashMap<String, Vec<ChatTab>>) {
        if let Ok(data) = serde_json::to_vec(all) {
            let _ = lomi_chat::storage::atomic(&self.tabs_path, &data);
        }
    }

    fn deny(&self, grant: &Grant, workspace: &str, op: &str, why: &str) -> RemoteError {
        self.audit(
            grant,
            workspace,
            serde_json::json!({"op": "deny", "denied": op, "outcome": why}),
        );
        error(ErrorCode::ScopeDenied)
    }
    /// Uploads made for `thread` that no message uses yet.
    async fn unsent(&self, thread: &str) -> Result<usize, RemoteError> {
        let (engine, thread) = (self.engine.clone(), thread.to_owned());
        blk(move || engine.with(|i| i.store.attachments_unsent(&thread))).await
    }
    fn limited(&self, grant: &Grant, kind: &'static str, rule: (usize, Duration)) -> bool {
        self.limits
            .lock()
            .map(|mut l| l.allow(kind, &grant.consumer, Instant::now(), rule))
            .unwrap_or(false)
    }

    /// Loads a thread and enforces workspace scoping: another workspace's thread
    /// looks exactly like a missing one.
    async fn scoped_thread(
        &self,
        ws: &str,
        id: &ChatThreadId,
    ) -> Result<ThreadSummary, RemoteError> {
        let (engine, id, ws) = (self.engine.clone(), String::from(*id), ws.to_owned());
        let thread = blk(move || engine.with(|i| i.store.thread(&id))).await?;
        if thread.workspace_id.as_deref() != Some(&ws) {
            return Err(error(ErrorCode::ResourceNotFound));
        }
        Ok(thread)
    }

    /// The provider with this id from the cached list (probed once when nothing is cached yet).
    async fn provider(&self, id: &str) -> Option<lomi_remote_protocol::ChatProvider> {
        let find = || {
            self.providers.lock().ok().and_then(|c| {
                c.list
                    .iter()
                    .find(|x| x.provider_id.as_str() == id)
                    .cloned()
            })
        };
        let known = find();
        if self
            .providers
            .lock()
            .map(|c| c.at.is_none())
            .unwrap_or(true)
        {
            self.refresh_providers().await;
        }
        known.or_else(find)
    }

    async fn refresh_providers(&self) {
        let began = Instant::now();
        let _flight = self.refresh.lock().await;
        // A probe that finished while this caller waited already answers it.
        if self
            .providers
            .lock()
            .is_ok_and(|p| p.at.is_some_and(|at| at >= began))
        {
            return;
        }
        self.refreshes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ctx = self.clone();
        let Ok((settings, api)) = blk({
            let engine = self.engine.clone();
            move || {
                engine.with(|i| {
                    Ok((
                        i.settings.cli_providers.clone(),
                        i.settings.api_providers.clone(),
                    ))
                })
            }
        })
        .await
        else {
            return;
        };
        let mut list = Vec::new();
        for p in api.into_iter().filter(|p| p.enabled) {
            // Metadata only: the key itself is read by the engine when a send needs it.
            let provider = (|| -> Result<ChatProvider, &'static str> {
                Ok(ChatProvider {
                    provider_id: ChatProviderId::try_from(p.instance_id.clone())?,
                    kind: ChatKind::Api,
                    name: ChatName::try_from(p.label.clone())?,
                    cli: None,
                    models: BoundedList(
                        p.models
                            .iter()
                            .filter(|m| m.enabled)
                            .filter_map(|m| {
                                Some(ChatModel {
                                    model_id: ChatModelId::try_from(m.id.clone()).ok()?,
                                    name: ChatName::try_from(m.id.clone()).ok()?,
                                })
                            })
                            .take(256)
                            .collect(),
                    ),
                    efforts: BoundedList(Vec::new()),
                    logged_in: Some(p.api_key_set || p.kind == ApiKind::OpenaiCompatible),
                    // An API thread runs no tools, so it can never write.
                    read_only_enforced: true,
                })
            })();
            if let Ok(provider) = provider {
                list.push(provider);
            }
        }
        // All at once: an agent asked for its models for the first time takes seconds.
        let probed: Vec<_> = settings
            .into_iter()
            .filter(|p| p.enabled && (ctx.resolve)(&p.cli).is_some())
            .map(|p| {
                let (engine, cli) = (ctx.engine.clone(), p.cli.clone());
                let probe = ctx.probe.then(|| {
                    tokio::spawn(async move {
                        let models = engine.cli_models(&cli, false, claude_access_token).await;
                        (models, cli::status(&cli).await.signed_in)
                    })
                });
                (p, probe)
            })
            .collect();
        for (p, probe) in probed {
            let (models, logged_in) = match probe {
                Some(probe) => probe.await.unwrap_or_default(),
                None => (Vec::new(), None),
            };
            let mut efforts: Vec<String> = Vec::new();
            for e in models.iter().flat_map(|m| &m.efforts) {
                if !efforts.contains(e) {
                    efforts.push(e.clone());
                }
            }
            let provider = (|| -> Result<ChatProvider, &'static str> {
                Ok(ChatProvider {
                    provider_id: ChatProviderId::try_from(p.instance_id.clone())?,
                    kind: ChatKind::Cli,
                    name: ChatName::try_from(p.label.clone())?,
                    cli: Some(ChatName::try_from(p.cli.clone())?),
                    models: BoundedList(
                        models
                            .iter()
                            .filter_map(|m| {
                                Some(ChatModel {
                                    model_id: ChatModelId::try_from(m.id.clone()).ok()?,
                                    name: ChatName::try_from(m.label.clone()).ok()?,
                                })
                            })
                            .take(256)
                            .collect(),
                    ),
                    efforts: BoundedList(
                        efforts
                            .into_iter()
                            .filter_map(|e| ChatEffort::try_from(e).ok())
                            .take(16)
                            .collect(),
                    ),
                    logged_in,
                    read_only_enforced: cli::read_only_enforced(&p.cli),
                })
            })();
            if let Ok(provider) = provider {
                list.push(provider);
            }
        }
        if let Ok(mut cache) = ctx.providers.lock() {
            *cache = Providers {
                list,
                at: Some(Instant::now()),
            };
        }
    }
}

/// Handle to the running service.
struct Handle {
    ctx: Ctx,
    jobs: tokio::sync::mpsc::UnboundedSender<Job>,
    /// The service thread ended (panic or shutdown): the next call restarts it.
    dead: Arc<std::sync::atomic::AtomicBool>,
    /// Set when serving an embedding desktop's engine (see [`Chat::with_engine`]).
    _watch: Option<lomi_chat::engine::Watch>,
}
impl Handle {
    fn owns_engine(&self) -> bool {
        self._watch.is_none()
    }
}
impl Handle {
    fn call<T, F, Fut>(&self, deadline: Instant, mutation: bool, f: F) -> Result<T, RemoteError>
    where
        T: Send + 'static,
        F: FnOnce(Ctx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let job: Job = Box::new(move |ctx| {
            Box::pin(async move {
                let _ = tx.send(f(ctx).await);
            })
        });
        self.jobs.send(job).map_err(|_| {
            self.dead.store(true, std::sync::atomic::Ordering::Release);
            error(ErrorCode::ServiceUnavailable)
        })?;
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| {
                if mutation {
                    unknown_outcome()
                } else {
                    error(ErrorCode::DeadlineExceeded)
                }
            })
    }
}

fn start(
    root: PathBuf,
    resolve: Resolver,
    probe: bool,
    keys: Option<KeyReader>,
) -> Result<Arc<Handle>, RemoteError> {
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let resolve_cli = resolve.clone();
    let changed_tx = events_tx.clone();
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel::<(String, RunState)>();
    let engine = Engine::restricted(
        root,
        Hooks {
            // Only the engine reads a key, right before the request it authorizes.
            api_key: Box::new(move |id| keys.as_ref().map_or(Ok(None), |read| read(id))),
            threads_changed: Box::new(move |_, id| {
                let _ = events_tx.send(id.to_owned());
            }),
            resolve_cli: Box::new(move |cli| resolve_cli(cli)),
        },
    );
    // Called under engine locks (storage included), so it only queues; see the status task.
    engine.on_status(move |id, state| {
        let _ = status_tx.send((id.to_owned(), state));
    });
    serve(
        engine, None, changed_tx, events_rx, status_rx, resolve, probe,
    )
}

/// Serves `engine`, which an embedding desktop owns: its CLIs are never killed from here.
fn start_shared(
    engine: Engine,
    resolve: Resolver,
    probe: bool,
) -> Result<Arc<Handle>, RemoteError> {
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel::<(String, RunState)>();
    let changed_tx = events_tx.clone();
    let watch = engine.watch(
        move |_, id| {
            let _ = events_tx.send(id.to_owned());
        },
        move |id, state| {
            let _ = status_tx.send((id.to_owned(), state));
        },
    );
    serve(
        engine,
        Some(watch),
        changed_tx,
        events_rx,
        status_rx,
        resolve,
        probe,
    )
}

fn serve(
    engine: Engine,
    watch: Option<lomi_chat::engine::Watch>,
    changed_tx: tokio::sync::mpsc::UnboundedSender<String>,
    mut events_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
    mut status_rx: tokio::sync::mpsc::UnboundedReceiver<(String, RunState)>,
    resolve: Resolver,
    probe: bool,
) -> Result<Arc<Handle>, RemoteError> {
    let router = Arc::new(Router::default());
    let owned = watch.is_none();
    // Takes the data-root owner lock now and installs the detected CLI providers.
    let installed: Vec<String> = cli::chat_clis()
        .filter(|id| resolve(id).is_some())
        .map(str::to_owned)
        .collect();
    let dir = engine
        .with(|i| {
            let dir = i.dir.clone();
            // A shared desktop engine keeps the provider list its owner manages.
            if owned {
                settings::detect_cli_providers(&mut i.settings, &dir, &installed)?;
            }
            Ok(dir)
        })
        .map_err(|m| map_failure(&m))?;
    let tabs_path = dir.join("chat-tabs.json");
    let engine_for_tabs = engine.clone();
    let ctx = Ctx {
        engine,
        router,
        audit: Arc::new(Audit::new(&dir)),
        limits: Arc::default(),
        providers: Arc::new(Mutex::new(Providers {
            list: Vec::new(),
            at: None,
        })),
        attach_cap: Arc::new(std::sync::atomic::AtomicU64::new(ATTACHMENTS_MAX_BYTES)),
        resolve,
        probe,
        floors: Arc::default(),
        tabs: Arc::new(Mutex::new(load_tabs(&engine_for_tabs, &tabs_path))),
        tabs_path: Arc::new(tabs_path),
        #[cfg(test)]
        lock_override: Arc::default(),
        refresh: Arc::default(),
        refreshes: Arc::default(),
        #[cfg(test)]
        after_send: Arc::default(),
    };
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_dead = dead.clone();
    let (jobs, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
    let thread_ctx = ctx.clone();
    std::thread::Builder::new()
        .name("lomi-chat".into())
        .spawn(move || {
            // A panic must not leave a permanently dead slot: it marks the handle dead
            // and the next call starts a fresh service.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let ctx = thread_ctx;
                    let changes = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(id) = events_rx.recv().await {
                            let (engine, router) = (changes.engine.clone(), changes.router.clone());
                            let _ = tokio::task::spawn_blocking(move || {
                                match engine.with(|i| i.store.thread(&id)) {
                                    Ok(thread) => router.thread_changed(&thread),
                                    Err(_) => router.thread_deleted(None, &id),
                                }
                            })
                            .await;
                        }
                    });
                    // Waiting for or leaving an approval/question re-sends the thread.
                    let router = ctx.router.clone();
                    tokio::spawn(async move {
                        while let Some((id, state)) = status_rx.recv().await {
                            if router.set_state(&id, state) {
                                let _ = changed_tx.send(id);
                            }
                        }
                    });
                    let first = ctx.clone();
                    tokio::spawn(async move { first.refresh_providers().await });
                    // A Host runs for weeks: unsent uploads are pruned here, not only at open.
                    let pruning = ctx.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(PRUNE_EVERY).await;
                            let engine = pruning.engine.clone();
                            let _ = blk(move || engine.with(|i| i.store.prune_unsent())).await;
                        }
                    });
                    while let Some(job) = rx.recv().await {
                        tokio::spawn(job(ctx.clone()));
                    }
                    // The Host is gone: stop every CLI so nothing outlives it.
                    if owned {
                        ctx.engine.kill_cli_groups();
                    }
                });
            }));
            thread_dead.store(true, std::sync::atomic::Ordering::Release);
        })
        .map_err(|_| error(ErrorCode::ServiceUnavailable))?;
    Ok(Arc::new(Handle {
        ctx,
        jobs,
        dead,
        _watch: watch,
    }))
}

// ---- public facade -----------------------------------------------------------------------

/// Applies revocations the Host store noted (any path that fenced, unshared,
/// removed or locked authorization) so generations never outlive access.
fn spawn_watchdog(handle: std::sync::Weak<Handle>, gate: DeviceGateSlot) {
    let _ = std::thread::Builder::new()
        .name("lomi-chat-revoke".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let Some(h) = handle.upgrade() else { return };
                if h.dead.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                h.apply(lomi_host_store::take_chat_revocations());
                h.sweep_devices(&gate);
            }
        });
}

/// Tells whether the device grant behind a running generation (the grant id, the hex device key)
/// is still accepted: not revoked, not expired.
pub(super) type DeviceGate = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type DeviceGateSlot = Arc<Mutex<Option<DeviceGate>>>;

/// Lazily started chat service of one Host profile.
#[derive(Default)]
pub(super) struct Chat {
    gate: DeviceGateSlot,
    root: Option<PathBuf>,
    keys: Option<KeyReader>,
    /// The embedding desktop's engine; the Host then owns no chat storage or CLI.
    shared: Option<Engine>,
    #[cfg(test)]
    resolve: Option<Resolver>,
    handle: Mutex<Option<Arc<Handle>>>,
}

impl Chat {
    /// `root` is `<profile>/chat`; nothing is created until the first chat call. `keys` reads
    /// API provider keys from the Host's secret storage (`None`: no API provider can send).
    pub(super) fn at(root: PathBuf, keys: Option<KeyReader>) -> Self {
        Self {
            root: Some(root),
            keys,
            ..Self::default()
        }
    }
    /// Serves the embedding desktop's `engine` (same storage, keys and CLIs as its own UI).
    pub(super) fn with_engine(engine: Engine) -> Self {
        Self {
            shared: Some(engine),
            ..Self::default()
        }
    }
    /// A service that starts `resolve`'s CLIs instead of the installed ones.
    #[cfg(test)]
    pub(super) fn with_resolver(
        root: PathBuf,
        resolve: impl Fn(&str) -> Option<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        Self {
            root: Some(root),
            keys: None,
            resolve: Some(Arc::new(resolve)),
            shared: None,
            gate: DeviceGateSlot::default(),
            handle: Mutex::new(None),
        }
    }
    fn handle(&self) -> Result<Arc<Handle>, RemoteError> {
        let mut slot = self
            .handle
            .lock()
            .map_err(|_| error(ErrorCode::ServiceUnavailable))?;
        if let Some(h) = slot.as_ref() {
            if !h.dead.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(h.clone());
            }
            // Dead service: release its CLIs and storage lock, then restart below.
            if h.owns_engine() {
                h.ctx.engine.kill_cli_groups();
            }
            *slot = None;
        }
        #[cfg(test)]
        let (resolve, probe): (Resolver, bool) = match &self.resolve {
            Some(r) => (r.clone(), false),
            None => (Arc::new(lomi_chat::cli_bin::resolve), true),
        };
        #[cfg(not(test))]
        let (resolve, probe): (Resolver, bool) = (Arc::new(lomi_chat::cli_bin::resolve), true);
        let handle = match &self.shared {
            Some(engine) => start_shared(engine.clone(), resolve, probe)?,
            None => {
                let root = self
                    .root
                    .clone()
                    .ok_or_else(|| error(ErrorCode::ServiceUnavailable))?;
                start(root, resolve, probe, self.keys.clone())?
            }
        };
        if probe {
            // Revocations noted before the service existed concern nothing running.
            let _ = lomi_host_store::take_chat_revocations();
            spawn_watchdog(Arc::downgrade(&handle), self.gate.clone());
        }
        *slot = Some(handle.clone());
        Ok(handle)
    }
    /// Moves whenever a thread is created, changed or deleted; 0 while the service is not running.
    pub(super) fn revision(&self) -> u64 {
        self.running().map_or(0, |h| h.ctx.router.lock().revision)
    }
    /// The running service, without starting it (revocation hooks).
    fn running(&self) -> Option<Arc<Handle>> {
        self.handle.lock().ok()?.clone()
    }

    /// Runs one remote chat request. `sub` is the connection's single subscription slot.
    pub(super) fn execute(
        &self,
        call: &RpcCall,
        grant: &Grant,
        scope: &Scope,
        deadline: Instant,
        sub: &mut Option<ChatSub>,
    ) -> Result<RpcResult, RemoteError> {
        let ws = String::from(scope.workspace);
        let handle = self.handle()?;
        if scope.level == ChatLevel::Off && !read_only(call.method()) {
            handle.ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "deny", "outcome": "chat disabled"}),
            );
            return Err(error(ErrorCode::ScopeDenied));
        }
        let (g, s, call) = (grant.clone(), scope.clone(), call.clone());
        let mutation = lomi_remote_protocol::is_chat_effect(call.method());
        let reply = handle.call(deadline, mutation, move |ctx| async move {
            run(&ctx, &g, &s, call).await
        })??;
        match reply {
            Reply::Result(r) => Ok(r),
            Reply::Subscribed(new, result) => {
                *sub = Some(new);
                Ok(result)
            }
        }
    }

    /// Stops generations of `workspace` whose mode exceeds `level` (`Off` stops all) and keeps
    /// that floor for requests gated before `fence` (unshare, remove).
    pub(super) fn enforce_level(&self, workspace: WorkspaceId, level: ChatLevel, fence: u64) {
        if let Some(h) = self.running() {
            h.enforce(String::from(workspace), level, fence);
        }
    }
    /// Stops generations and warm processes of `workspace` whose mode exceeds `level` (`Off`
    /// stops all; a shared desktop engine keeps the owner's own). No floor is kept: the level
    /// follows the pairing access, which can rise again, and every later request is gated on
    /// the live access anyway.
    pub(super) fn stop_above(&self, workspace: WorkspaceId, level: ChatLevel) {
        if let Some(h) = self.running() {
            let workspace = String::from(workspace);
            h.kill(move |t, _| {
                t.workspace_id.as_deref() == Some(&workspace)
                    && (level == ChatLevel::Off
                        || permission_level(thread_permission(t.permissions)) > level)
            });
        }
    }
    /// Host logout/revoke: every generation stops.
    pub(super) fn kill_all(&self) {
        if let Some(h) = self.running() {
            h.kill(|_, _| true);
        }
    }
    /// Daemon shutdown: no CLI process group may outlive the Host.
    pub(super) fn shutdown(&self) {
        let Some(h) = self.running() else { return };
        if !h.owns_engine() {
            // The desktop keeps its chats; what remote devices started ends with the Host, and
            // is waited for because the service runtime goes away right after.
            let _ = h.call(Instant::now() + Duration::from_secs(10), true, |ctx| {
                revoke(ctx, |_, origin| origin.is_some())
            });
            return;
        }
        h.ctx.engine.kill_cli_groups();
    }
    /// Installs the check the revoke watchdog runs on every device's running generations
    /// (audit G1-2): a generation whose grant the gate no longer accepts is stopped.
    pub(super) fn set_device_gate(&self, gate: DeviceGate) {
        if let Ok(mut slot) = self.gate.lock() {
            *slot = Some(gate);
        }
    }
    /// One watchdog pass; the watchdog calls it twice a second.
    #[cfg(test)]
    pub(super) fn sweep_devices(&self) {
        if let Some(h) = self.running() {
            h.sweep_devices(&self.gate);
        }
    }
    /// Stops generations started by a revoked grant (what the device watchdog does per grant).
    #[cfg(test)]
    pub(super) fn revoke_origin(&self, consumer: Option<&str>, grant: Option<&str>) {
        if let Some(h) = self.running() {
            let (c, g) = (consumer.map(str::to_owned), grant.map(str::to_owned));
            h.kill(move |_, origin| {
                origin.is_some_and(|(oc, og)| {
                    c.as_deref().is_none_or(|c| c == oc) && g.as_deref().is_none_or(|g| g == og)
                })
            });
        }
    }

    /// CLIs of `workspace`'s chat turns running now; none while the chat service is stopped
    /// (a usage poll never starts it).
    pub(super) fn running_clis(&self, workspace: WorkspaceId) -> Vec<String> {
        let Some(h) = self.running() else {
            return Vec::new();
        };
        let ws = String::from(workspace);
        let threads = h.call(
            Instant::now() + Duration::from_secs(5),
            false,
            move |ctx| async move {
                blk(move || ctx.engine.with(|i| i.store.list_workspace(&ws))).await
            },
        );
        let mut clis: Vec<String> = threads
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.kind == ThreadKind::Cli && t.streaming)
            .map(|t| t.instance_id)
            .collect();
        clis.sort();
        clis.dedup();
        clis
    }
    pub(super) fn local_threads(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ThreadSummary>, RemoteError> {
        let h = self.handle()?;
        let ws = String::from(workspace);
        h.call(
            Instant::now() + Duration::from_secs(10),
            false,
            move |ctx| async move {
                blk(move || ctx.engine.with(|i| i.store.list_workspace(&ws))).await
            },
        )?
    }
    /// The threads a client should show as open: bound to an open chat tab of the workspace,
    /// or running now (generating or waiting), in `local_threads` order.
    pub(super) fn local_open_threads(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<ThreadSummary>, RemoteError> {
        let mut threads = self.local_threads(workspace)?;
        let open: HashSet<String> = self
            .running()
            .and_then(|h| {
                let all = h.ctx.tabs.lock().ok()?;
                Some(
                    all.get(&String::from(workspace))?
                        .iter()
                        .filter_map(|t| t.thread_id.map(String::from))
                        .collect(),
                )
            })
            .unwrap_or_default();
        threads.retain(|t| t.streaming || open.contains(&t.thread_id));
        Ok(threads)
    }
    pub(super) fn local_stop(&self, thread_id: &str) -> Result<ThreadSummary, RemoteError> {
        let h = self.handle()?;
        let id = thread_id.to_owned();
        h.call(
            Instant::now() + Duration::from_secs(15),
            false,
            move |ctx| async move {
                let thread = {
                    let (e, id) = (ctx.engine.clone(), id.clone());
                    blk(move || e.with(|i| i.store.thread(&id))).await?
                };
                ctx.audit(
                    &Grant::local(),
                    thread.workspace_id.as_deref().unwrap_or(""),
                    serde_json::json!({"op": "stop", "thread": id, "outcome": "ok"}),
                );
                stop_and_wait(&ctx, &id).await?;
                let e = ctx.engine.clone();
                blk(move || e.with(|i| i.store.thread(&id))).await
            },
        )?
    }
    pub(super) fn local_delete(&self, thread_id: &str) -> Result<(), RemoteError> {
        let h = self.handle()?;
        let id = thread_id.to_owned();
        h.call(
            Instant::now() + Duration::from_secs(30),
            true,
            move |ctx| async move {
                let thread = {
                    let (e, id) = (ctx.engine.clone(), id.clone());
                    blk(move || e.with(|i| i.store.thread(&id))).await?
                };
                let op = format!("local-{}", uuid::Uuid::new_v4());
                delete_thread(
                    &ctx,
                    &Grant::local(),
                    thread.workspace_id.as_deref().unwrap_or(""),
                    &thread,
                    &op,
                    None,
                )
                .await
            },
        )?
    }
    /// Stores a finished upload as an unsent attachment of `thread`. What `chat.attachment.begin`
    /// checked is checked again: the bytes arrived later, so the grant, the level or the thread
    /// may have changed in between. The type and the size are decided here, from the content.
    pub(super) fn attachment_finish(
        &self,
        grant: &Grant,
        scope: &Scope,
        thread: ChatThreadId,
        name: String,
        data: Vec<u8>,
    ) -> Result<ChatAttachment, RemoteError> {
        let h = self.handle()?;
        let (g, s) = (grant.clone(), scope.clone());
        h.call(
            Instant::now() + Duration::from_secs(30),
            true,
            move |ctx| async move { finish_upload(&ctx, &g, &s, thread, &name, data).await },
        )?
    }
    pub(super) fn audit_tail(&self, limit: usize) -> Result<Vec<String>, RemoteError> {
        let h = self.handle()?;
        Ok(h.ctx.audit.tail(limit))
    }
}

impl Handle {
    /// Lowers the workspace floor right now, then stops generations above `level`.
    fn enforce(&self, workspace: String, level: ChatLevel, fence: u64) {
        if let Ok(mut floors) = self.ctx.floors.lock() {
            // Bound to the fence it was derived from; an older record never
            // overrides a newer one, equal fences keep the lower level.
            let entry = floors.entry(workspace.clone()).or_insert((level, fence));
            if fence > entry.1 {
                *entry = (level, fence);
            } else if fence == entry.1 {
                entry.0 = entry.0.min(level);
            }
        }
        self.kill(move |t, _| {
            t.workspace_id.as_deref() == Some(&workspace)
                && (level == ChatLevel::Off
                    || permission_level(thread_permission(t.permissions)) > level)
        });
    }
    /// Stops the running generations of devices whose grant `gate` no longer accepts. The
    /// local owner (empty grant id) is never gated.
    fn sweep_devices(&self, gate: &DeviceGateSlot) {
        let Some(gate) = gate.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let mut grants: Vec<String> = self
            .ctx
            .router
            .lock()
            .origins
            .values()
            .filter(|(_, g)| !g.is_empty())
            .map(|(_, g)| g.clone())
            .collect();
        grants.sort();
        grants.dedup();
        for dead in grants.into_iter().filter(|g| !gate(g)) {
            self.kill(move |_, origin| origin.is_some_and(|(_, g)| g == dead));
        }
    }
    fn apply(&self, revoked: lomi_host_store::ChatRevocations) {
        if revoked.all {
            self.kill(|_, _| true);
        }
        for (workspace, level, fence) in revoked.workspaces {
            self.enforce(String::from(workspace), level, fence);
        }
    }
    /// Stops every running generation matching `pred(thread, origin)`, in the background.
    fn kill(&self, pred: impl Fn(&ThreadSummary, Option<(&str, &str)>) -> bool + Send + 'static) {
        // On a shared desktop engine, revoking remote access never stops the owner's own chats.
        let owned = self.owns_engine();
        let pred = move |t: &ThreadSummary, origin: Option<(&str, &str)>| {
            (owned || origin.is_some()) && pred(t, origin)
        };
        let _ = self
            .jobs
            .send(Box::new(move |ctx| Box::pin(revoke(ctx, pred))));
    }
}

/// Stops the running generations and warm processes `pred` selects (access revoked).
async fn revoke(ctx: Ctx, pred: impl Fn(&ThreadSummary, Option<(&str, &str)>) -> bool + Send) {
    let e = ctx.engine.clone();
    let Ok(running) = blk(move || e.with(|i| i.store.streaming_threads())).await else {
        return;
    };
    let matching: Vec<_> = running
        .into_iter()
        .filter_map(|t| {
            let origin = ctx.router.origin(&t.thread_id);
            pred(&t, origin.as_ref().map(|(c, g)| (c.as_str(), g.as_str()))).then_some((t, origin))
        })
        .collect();
    for (t, origin) in matching {
        let (consumer, grant_id) = origin.unwrap_or_default();
        ctx.audit(
                &Grant::local(),
                t.workspace_id.as_deref().unwrap_or(""),
                serde_json::json!({"op": "kill", "thread": t.thread_id, "permissions": perm_text(thread_permission(t.permissions)), "originConsumer": consumer, "originGrant": grant_id, "outcome": "access revoked"}),
            );
        let _ = stop_and_wait(&ctx, &t.thread_id).await;
    }
    // Idle warm processes go too: a session-wide approval must not outlive access.
    let e = ctx.engine.clone();
    let ids = e.warm_threads();
    let warm = blk(move || {
        e.with(|i| {
            Ok(ids
                .iter()
                .filter_map(|id| i.store.thread(id).ok())
                .collect::<Vec<_>>())
        })
    })
    .await
    .unwrap_or_default();
    for t in warm {
        let origin = ctx.router.origin(&t.thread_id);
        if pred(&t, origin.as_ref().map(|(c, g)| (c.as_str(), g.as_str()))) {
            ctx.engine.forget_session(&t.thread_id);
        }
    }
}

enum Reply {
    Result(RpcResult),
    Subscribed(ChatSub, RpcResult),
}

async fn stop_and_wait(ctx: &Ctx, id: &str) -> Result<(), RemoteError> {
    let (engine, tid) = (ctx.engine.clone(), id.to_owned());
    blk(move || engine.stop(&tid)).await?;
    let start = Instant::now();
    while ctx.engine.is_active(id).unwrap_or(false) {
        if start.elapsed() > STOP_WAIT {
            return Err(error(ErrorCode::ChatBusy));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

/// Deletes a thread (stopping it first). `expected` is checked before anything stops.
async fn delete_thread(
    ctx: &Ctx,
    grant: &Grant,
    ws: &str,
    thread: &ThreadSummary,
    operation: &str,
    expected: Option<u64>,
) -> Result<(), RemoteError> {
    let id = thread.thread_id.clone();
    let request = delete_request(&id, expected);
    let mut revision = expected.unwrap_or(thread.revision);
    if thread.streaming {
        if expected.is_some_and(|r| r != thread.revision) {
            return Err(error(ErrorCode::RevisionConflict));
        }
        stop_and_wait(ctx, &id).await?;
        // The stop committed the outcome and bumped the revision.
        let (engine, tid) = (ctx.engine.clone(), id.clone());
        revision = blk(move || engine.with(|i| i.store.thread(&tid)))
            .await
            .map_or(revision, |t| t.revision);
    }
    let (engine, tid, op) = (ctx.engine.clone(), id.clone(), operation.to_owned());
    let outcome = blk(move || {
        engine.with(|i| {
            i.store.delete_receipted(
                &op,
                &request,
                &store::ThreadDelete {
                    thread_id: tid,
                    expected_revision: revision,
                },
            )
        })
    })
    .await;
    let audit = |outcome: &str| {
        ctx.audit(
            grant,
            ws,
            serde_json::json!({"op": "delete", "thread": id, "provider": thread.instance_id, "permissions": perm_text(thread_permission(thread.permissions)), "outcome": outcome}),
        )
    };
    match outcome {
        Ok(()) => {
            audit("ok");
            ctx.engine.forget_session(&id);
            if let Ok(mut all) = ctx.tabs.lock() {
                for t in all.entry(ws.to_owned()).or_default() {
                    if t.thread_id.is_some_and(|x| String::from(x) == id) {
                        t.thread_id = None;
                    }
                }
                ctx.save_tabs(&all);
            }
            ctx.router.thread_deleted(Some(ws), &id);
            Ok(())
        }
        Err(e) => {
            audit("error");
            Err(e)
        }
    }
}
fn delete_request(thread_id: &str, expected: Option<u64>) -> String {
    serde_json::json!({"delete": thread_id, "rev": expected}).to_string()
}

async fn run(ctx: &Ctx, grant: &Grant, scope: &Scope, call: RpcCall) -> Result<Reply, RemoteError> {
    let target = match &call {
        RpcCall::ChatSend(p) => Some((p.thread_id, p.expected_revision.0)),
        RpcCall::ChatThreadUpdate(p) => Some((p.thread_id, p.expected_revision.0)),
        RpcCall::ChatThreadSetPermissions(p) => Some((p.thread_id, p.expected_revision.0)),
        RpcCall::ChatThreadDelete(p) => Some((p.thread_id, p.expected_revision.0)),
        RpcCall::ChatThreadRewind(p) => Some((p.thread_id, p.expected_revision.0)),
        _ => None,
    };
    let ws = String::from(scope.workspace);
    match (run_call(ctx, grant, scope, call).await, target) {
        (Err(e), Some((id, expected))) if e.code() == ErrorCode::RevisionConflict => {
            let actual = ctx.scoped_thread(&ws, &id).await.map_or(0, |t| t.revision);
            Err(revision_error(
                ErrorCode::RevisionConflict,
                expected,
                actual,
            ))
        }
        (result, _) => result,
    }
}

async fn finish_upload(
    ctx: &Ctx,
    grant: &Grant,
    scope: &Scope,
    thread_id: ChatThreadId,
    name: &str,
    data: Vec<u8>,
) -> Result<ChatAttachment, RemoteError> {
    let ws = String::from(scope.workspace);
    if ctx.effective(&ws, scope) == ChatLevel::Off || ctx.is_locked() {
        return Err(ctx.deny(grant, &ws, "attach", "chat disabled"));
    }
    let thread = ctx.scoped_thread(&ws, &thread_id).await?;
    if !permits(
        grant,
        ctx.effective(&ws, scope),
        thread_permission(thread.permissions),
    ) {
        return Err(ctx.deny(grant, &ws, "attach", "thread permission above grant"));
    }
    if data.is_empty() || data.len() > TRANSFER_MAX {
        return Err(error(ErrorCode::InvalidArgument));
    }
    if ctx.unsent(&thread.thread_id).await? >= CHAT_ATTACHMENTS_MAX {
        return Err(error(ErrorCode::ResourceExhausted));
    }
    let (engine, name) = (ctx.engine.clone(), name.to_owned());
    let size = data.len();
    let (owner, cap) = (
        thread.thread_id.clone(),
        ctx.attach_cap.load(std::sync::atomic::Ordering::Relaxed),
    );
    let stored = blk(move || {
        engine.with(|i| {
            // Counted and stored under the engine lock, so concurrent uploads cannot both fit.
            if i.store
                .attachments_bytes()?
                .saturating_add(data.len() as u64)
                > cap
            {
                return Err(FULL.to_owned());
            }
            i.store.attachment_import_for(Some(&owner), &name, &data)
        })
    })
    .await;
    // Content type and size only: neither the name nor the bytes go to the audit log.
    let meta = |outcome: &str, kind: Option<&str>| serde_json::json!({"op": "attach", "thread": thread.thread_id, "bytes": size, "kind": kind, "outcome": outcome});
    let stored = match stored {
        Ok(a) => a,
        Err(e) => {
            ctx.audit(grant, &ws, meta("rejected", None));
            return Err(e);
        }
    };
    let dto = to_attachment(&stored).ok_or_else(|| error(ErrorCode::ServiceUnavailable))?;
    ctx.audit(grant, &ws, meta("ok", Some(&stored.mime)));
    Ok(dto)
}

/// Tabs saved by an earlier run; a tab whose thread was deleted meanwhile is dropped.
fn load_tabs(engine: &Engine, path: &std::path::Path) -> HashMap<String, Vec<ChatTab>> {
    let mut all: HashMap<String, Vec<ChatTab>> = std::fs::read(path)
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default();
    for tabs in all.values_mut() {
        tabs.truncate(32);
        tabs.retain(|t| {
            t.thread_id
                .as_ref()
                .is_none_or(|id| engine.with(|i| i.store.thread(&String::from(*id))).is_ok())
        });
    }
    all
}

fn push_tab(
    tabs: &mut Vec<ChatTab>,
    tab_id: lomi_remote_protocol::TabId,
    thread_id: Option<ChatThreadId>,
) -> Result<(), RemoteError> {
    if tabs.len() >= 32 {
        return Err(error(ErrorCode::ResourceExhausted));
    }
    tabs.push(ChatTab { tab_id, thread_id });
    Ok(())
}

async fn run_call(
    ctx: &Ctx,
    grant: &Grant,
    scope: &Scope,
    call: RpcCall,
) -> Result<Reply, RemoteError> {
    let ws = String::from(scope.workspace);
    let level = ctx.effective(&ws, scope);
    if (level == ChatLevel::Off && !read_only(call.method())) || ctx.is_locked() {
        return Err(ctx.deny(grant, &ws, call.method().as_str(), "chat disabled"));
    }
    let ok = |r| Ok(Reply::Result(r));
    match call {
        RpcCall::ChatTabsList(_) => ok(RpcResult::ChatTabsList(ctx.edit_tabs(&ws, |_| Ok(()))?)),
        RpcCall::ChatTabOpen(p) => ok(RpcResult::ChatTabOpen(ctx.edit_tabs(&ws, |tabs| {
            if tabs.iter().any(|t| t.tab_id == p.tab_id) {
                return Ok(());
            }
            push_tab(tabs, p.tab_id, p.thread_id)
        })?)),
        RpcCall::ChatTabBind(p) => ok(RpcResult::ChatTabBind(ctx.edit_tabs(&ws, |tabs| {
            match tabs.iter_mut().find(|t| t.tab_id == p.tab_id) {
                Some(t) => {
                    t.thread_id = Some(p.thread_id);
                    Ok(())
                }
                None => push_tab(tabs, p.tab_id, Some(p.thread_id)),
            }
        })?)),
        RpcCall::ChatTabClose(p) => ok(RpcResult::ChatTabClose(ctx.edit_tabs(&ws, |tabs| {
            tabs.retain(|t| t.tab_id != p.tab_id);
            Ok(())
        })?)),
        RpcCall::ChatProviders(_) => {
            let stale = ctx
                .providers
                .lock()
                .map(|p| p.at.is_none_or(|t| t.elapsed() > PROVIDERS_TTL))
                .unwrap_or(true);
            if stale {
                ctx.refresh_providers().await;
            }
            let list = ctx
                .providers
                .lock()
                .map(|p| p.list.clone())
                .unwrap_or_default();
            ok(RpcResult::ChatProviders(
                lomi_remote_protocol::ChatProvidersResult {
                    providers: BoundedList(list),
                },
            ))
        }
        RpcCall::ChatThreadsList(p) => {
            let (e, w) = (ctx.engine.clone(), ws.clone());
            let all = blk(move || e.with(|i| i.store.list_workspace(&w))).await?;
            let offset = p
                .cursor
                .as_ref()
                .map(|c| c.as_str().parse::<usize>())
                .transpose()
                .map_err(|_| error(ErrorCode::InvalidArgument))?
                .unwrap_or(0);
            let limit = p.limit.0 as usize;
            let page: Vec<_> = all.iter().skip(offset).take(limit).collect();
            let next = (offset + page.len() < all.len()).then(|| (offset + page.len()).to_string());
            ok(RpcResult::ChatThreadsList(
                lomi_remote_protocol::ChatThreadsListResult {
                    threads: BoundedList(
                        page.into_iter()
                            .map(|t| ctx.router.dto(t))
                            .collect::<Result<_, _>>()?,
                    ),
                    next_cursor: next
                        .and_then(|n| lomi_remote_protocol::ChatCursor::try_from(n).ok()),
                },
            ))
        }
        RpcCall::ChatThreadGet(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let (e, id) = (ctx.engine.clone(), thread.thread_id.clone());
            let (before, limit) = (p.before_seq.map(|s| s.0), p.limit.0 as usize);
            let (messages, more) =
                blk(move || e.with(|i| i.store.messages_page(&id, before, limit))).await?;
            let mut out: Vec<ChatMessage> =
                messages.iter().map(to_message).collect::<Result<_, _>>()?;
            let thread_dto = ctx.router.dto(&thread)?;
            let trimmed = fit_page(
                &mut out,
                serde_json::to_vec(&thread_dto).map_or(0, |v| v.len()),
            );
            ok(RpcResult::ChatThreadGet(
                lomi_remote_protocol::ChatThreadGetResult {
                    thread: thread_dto,
                    messages: BoundedList(out),
                    has_more: more || trimmed,
                },
            ))
        }
        RpcCall::ChatSubscribe(p) => {
            let thread = match &p.thread_id {
                Some(id) => Some(ctx.scoped_thread(&ws, id).await?),
                None => None,
            };
            let (e, r, w) = (ctx.engine.clone(), ctx.router.clone(), ws.clone());
            let tid = thread.as_ref().map(|t| t.thread_id.clone());
            let sub = blk(move || {
                Ok(r.subscribe(&w, tid.as_deref(), || {
                    let id = tid.as_deref()?;
                    let m = e.with(|i| i.store.last_message(id)).ok()??;
                    (m.role == Role::Assistant).then(|| {
                        Snapshot::new(
                            m.message_id,
                            message_state(m.state),
                            m.stream_seq,
                            &m.content,
                        )
                    })
                }))
            })
            .await?;
            // `after` is advisory: the live text (or the stored latest message) is always
            // sent as a snapshot, which also covers a cursor that matches the live message.
            let result = RpcResult::ChatSubscribe(lomi_remote_protocol::ChatSubscribeResult {
                subscription_id: SubscriptionId::try_from(format!(
                    "chat-{}",
                    uuid::Uuid::new_v4().simple()
                ))
                .map_err(|_| error(ErrorCode::ServiceUnavailable))?,
            });
            Ok(Reply::Subscribed(sub, result))
        }
        RpcCall::ChatThreadCreate(p) => {
            let op = String::from(p.operation_id);
            let level_ok = permits(grant, level, p.permissions);
            if !level_ok {
                return Err(ctx.deny(grant, &ws, "create", "permission not granted"));
            }
            let provider = p.provider_id.as_str().to_owned();
            let known = ctx.provider(&provider).await;
            let Some(known) = known else {
                return Err(error(ErrorCode::InvalidArgument));
            };
            if !known.models.0.is_empty() && !known.models.0.iter().any(|m| m.model_id == p.model) {
                return Err(error(ErrorCode::InvalidArgument));
            }
            // An API thread runs no tools, so edit and full would promise what it cannot do.
            let kind = match known.kind {
                ChatKind::Api if p.permissions != ChatPermissions::ReadOnly => {
                    return Err(error(ErrorCode::InvalidArgument));
                }
                ChatKind::Api => ThreadKind::Api,
                ChatKind::Cli => ThreadKind::Cli,
            };
            let request = store::ThreadCreate {
                operation_id: op,
                project: scope.root.to_string_lossy().into_owned(),
                instance_id: provider.clone(),
                model: p.model.as_str().to_owned(),
                title: p
                    .title
                    .as_ref()
                    .map_or("New chat".to_owned(), |t| t.as_str().to_owned()),
                cwd: Some(scope.root.to_string_lossy().into_owned()),
                effort: p.effort.as_ref().map(|e| e.as_str().to_owned()),
                workspace_id: Some(ws.clone()),
                permissions: store_permission(p.permissions),
                workspace: match p.workspace_mode {
                    ChatWorkspaceMode::Project => Workspace::Project,
                    ChatWorkspaceMode::Private => Workspace::Private,
                },
            };
            // Intent row first: without an audit record the thread is not created.
            ctx.audit_strict(
                grant,
                &ws,
                serde_json::json!({"op": "create", "provider": provider, "model": request.model, "permissions": perm_text(p.permissions), "outcome": "intent"}),
            )?;
            let (e, req) = (ctx.engine.clone(), request.clone());
            let replay = blk(move || e.with(|i| i.store.create_replay(&req))).await?;
            let thread = match replay {
                Some(t) => t,
                None => {
                    if !ctx.limited(grant, "create", CREATE_LIMIT) {
                        ctx.audit(grant, &ws, serde_json::json!({"op": "deny", "denied": "create", "outcome": "rate limit"}));
                        return Err(error(ErrorCode::ResourceExhausted));
                    }
                    let (e, req) = (ctx.engine.clone(), request);
                    let title = store::valid_title(&req.title).map_err(|m| map_failure(&m))?;
                    blk(move || e.with(|i| i.store.create(&req, &title, kind))).await?
                }
            };
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "create", "thread": thread.thread_id, "provider": provider, "model": thread.model, "effort": thread.effort, "permissions": perm_text(thread_permission(thread.permissions)), "outcome": "ok"}),
            );
            ctx.router.thread_changed(&thread);
            ok(RpcResult::ChatThreadCreate(
                lomi_remote_protocol::ChatThreadResult {
                    thread: ctx.router.dto(&thread)?,
                },
            ))
        }
        RpcCall::ChatThreadUpdate(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            if !permits(grant, level, thread_permission(thread.permissions)) {
                return Err(ctx.deny(grant, &ws, "update", "thread permission above grant"));
            }
            // A move to another provider of the same kind (the desktop moves a CLI chat by
            // sending with another CLI); the model must exist at the target.
            let target = p.provider_id.as_ref().map(|id| id.as_str().to_owned());
            let moved = target
                .as_ref()
                .filter(|t| **t != thread.instance_id)
                .cloned();
            if p.model.is_some() || moved.is_some() {
                // Between replies only (the store refuses a running one); the next reply
                // resumes the native session with the new model.
                let provider = moved.as_deref().unwrap_or(&thread.instance_id);
                let Some(known) = ctx.provider(provider).await else {
                    return Err(error(ErrorCode::InvalidArgument));
                };
                let kind = match thread.kind {
                    ThreadKind::Api => ChatKind::Api,
                    ThreadKind::Cli => ChatKind::Cli,
                };
                let model = p
                    .model
                    .as_ref()
                    .map_or(thread.model.as_str(), |m| m.as_str());
                if known.kind != kind
                    || (!known.models.0.is_empty()
                        && !known.models.0.iter().any(|m| m.model_id.as_str() == model))
                {
                    return Err(error(ErrorCode::InvalidArgument));
                }
            }
            let op = String::from(p.operation_id);
            let request =
                serde_json::to_string(&p).map_err(|_| error(ErrorCode::InvalidArgument))?;
            let update = store::ThreadUpdate {
                thread_id: thread.thread_id.clone(),
                expected_revision: p.expected_revision.0,
                title: p.title.as_ref().map(|t| t.as_str().to_owned()),
                instance_id: moved.clone(),
                model: p.model.as_ref().map(|m| m.as_str().to_owned()),
                effort: p
                    .effort
                    .as_ref()
                    .map(|e| e.as_ref().map(|e| e.as_str().to_owned())),
                permissions: None,
            };
            let (e, cli_move) = (
                ctx.engine.clone(),
                moved.is_some() && thread.kind == ThreadKind::Cli,
            );
            let updated = blk(move || {
                e.with(|i| {
                    let updated = i
                        .store
                        .update_receipted(&op, &request, &update, |_| Ok(()))?;
                    // What the engine does when a send switches CLIs, under the same lock so
                    // no send starts in between: a new session that gets the chat as text.
                    // A replayed operation finds the thread already moved and skips this.
                    if cli_move && updated.revision == update.expected_revision + 1 {
                        i.store.set_native_session(&updated.thread_id, None)?;
                        i.store.set_pending_rewind(
                            &updated.thread_id,
                            Some(&store::PendingRewind::Replay),
                        )?;
                    }
                    Ok(updated)
                })
            })
            .await?;
            if moved.is_some() {
                ctx.engine.forget_session(&updated.thread_id);
            }
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "update", "thread": updated.thread_id, "provider": updated.instance_id, "model": updated.model, "effort": updated.effort, "permissions": perm_text(thread_permission(updated.permissions)), "outcome": "ok"}),
            );
            ctx.router.thread_changed(&updated);
            ok(RpcResult::ChatThreadUpdate(
                lomi_remote_protocol::ChatThreadResult {
                    thread: ctx.router.dto(&updated)?,
                },
            ))
        }
        RpcCall::ChatThreadSetPermissions(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let (from, to) = (thread_permission(thread.permissions), p.permissions);
            // Raising needs the target mode's right and ceiling; lowering never does.
            if permission_level(to) > permission_level(from) && !permits(grant, level, to) {
                return Err(ctx.deny(grant, &ws, "setPermissions", "permission not granted"));
            }
            // An API thread runs no tools (see create).
            if thread.kind == ThreadKind::Api && to != ChatPermissions::ReadOnly {
                return Err(error(ErrorCode::InvalidArgument));
            }
            if ctx.engine.is_active(&thread.thread_id).unwrap_or(true) {
                return Err(error(ErrorCode::ChatBusy));
            }
            let op = String::from(p.operation_id);
            let request =
                serde_json::to_string(&p).map_err(|_| error(ErrorCode::InvalidArgument))?;
            let update = store::ThreadUpdate {
                thread_id: thread.thread_id.clone(),
                expected_revision: p.expected_revision.0,
                title: None,
                instance_id: None,
                model: None,
                effort: None,
                permissions: Some(store_permission(to)),
            };
            let e = ctx.engine.clone();
            let updated = blk(move || {
                e.with(|i| i.store.update_receipted(&op, &request, &update, |_| Ok(())))
            })
            .await?;
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "permissions", "thread": updated.thread_id, "provider": updated.instance_id, "from": perm_text(from), "to": perm_text(to), "outcome": "ok"}),
            );
            ctx.router.thread_changed(&updated);
            ok(RpcResult::ChatThreadSetPermissions(
                lomi_remote_protocol::ChatThreadResult {
                    thread: ctx.router.dto(&updated)?,
                },
            ))
        }
        RpcCall::ChatThreadDelete(p) => {
            let op = String::from(p.operation_id);
            let id = String::from(p.thread_id);
            match ctx.scoped_thread(&ws, &p.thread_id).await {
                Ok(thread) => {
                    delete_thread(ctx, grant, &ws, &thread, &op, Some(p.expected_revision.0))
                        .await?
                }
                Err(missing) => {
                    // A retry finds the thread gone; the durable tombstone of this
                    // exact operation answers it, anything else stays not-found.
                    let request = delete_request(&id, Some(p.expected_revision.0));
                    let e = ctx.engine.clone();
                    // Only a stored tombstone of this exact operation answers a retry;
                    // this path never deletes (the thread may belong to another workspace).
                    let replayed = blk(move || e.with(|i| i.store.delete_replayed(&op, &request)))
                        .await
                        .map(|found| if found { Ok(()) } else { Err(()) })
                        .unwrap_or(Err(()));
                    if replayed.is_err() {
                        return Err(missing);
                    }
                }
            }
            ok(RpcResult::ChatThreadDelete(
                lomi_remote_protocol::ChatThreadDeleteResult {},
            ))
        }
        RpcCall::ChatSend(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "send", "thread permission above grant"));
            }
            if !ctx.limited(grant, "send", SEND_LIMIT) {
                ctx.audit(grant, &ws, serde_json::json!({"op": "deny", "denied": "send", "thread": thread.thread_id, "outcome": "rate limit"}));
                return Err(error(ErrorCode::ResourceExhausted));
            }
            // Only uploads made for this very thread (the store keeps the binding durably).
            let attachments: Vec<String> =
                p.attachments.0.iter().map(|id| String::from(*id)).collect();
            let (engine, owner, ids) = (
                ctx.engine.clone(),
                thread.thread_id.clone(),
                attachments.clone(),
            );
            if !blk(move || engine.with(|i| i.store.attachments_of(&owner, &ids))).await? {
                return Err(error(ErrorCode::InvalidArgument));
            }
            let request = store::ThreadSend {
                operation_id: String::from(p.operation_id),
                thread_id: thread.thread_id.clone(),
                expected_revision: p.expected_revision.0,
                instance_id: thread.instance_id.clone(),
                model: thread.model.clone(),
                text: p.text.as_str().to_owned(),
                attachments,
            };
            let sink = Arc::new(HostSink {
                workspace: ws.clone(),
                thread: thread.thread_id.clone(),
                router: ctx.router.clone(),
            });
            let meta = |outcome: &str| {
                let mut v = serde_json::json!({"op": "send", "thread": thread.thread_id, "provider": thread.instance_id, "model": thread.model, "effort": thread.effort, "permissions": perm_text(perm), "outcome": outcome});
                v.as_object_mut()
                    .unwrap()
                    .extend(prompt_meta(p.text.as_str()).as_object().unwrap().clone());
                v
            };
            // Intent row before anything is spawned; a failed write refuses the send.
            ctx.audit_strict(grant, &ws, meta("intent"))?;
            let accepted = match ctx.engine.send(request, sink).await {
                Ok(a) => a,
                Err(m) => {
                    ctx.audit(grant, &ws, meta("error"));
                    return Err(map_failure(&m));
                }
            };
            ctx.audit(grant, &ws, meta("accepted"));
            if matches!(
                accepted.assistant.state,
                MessageState::Dispatching | MessageState::Streaming
            ) && ctx.engine.is_active(&thread.thread_id).unwrap_or(false)
            {
                ctx.router.set_origin(&thread.thread_id, grant);
                ctx.router
                    .begin(&thread.thread_id, &accepted.assistant.message_id);
            }
            #[cfg(test)]
            {
                let hook = ctx.after_send.lock().ok().and_then(|h| h.clone());
                if let Some(hook) = hook {
                    hook();
                }
            }
            // The send committed before a disable/lowering may have been noted: the
            // floor is set before any kill snapshot, so re-checking it closes the race.
            if ctx.is_locked() || !permits(grant, ctx.effective(&ws, scope), perm) {
                let _ = stop_and_wait(ctx, &thread.thread_id).await;
                ctx.audit(
                    grant,
                    &ws,
                    serde_json::json!({"op": "kill", "thread": thread.thread_id, "permissions": perm_text(perm), "originConsumer": grant.consumer, "originGrant": grant.grant_id, "outcome": "access revoked during send"}),
                );
                return Err(ctx.deny(grant, &ws, "send", "access revoked during send"));
            }
            ctx.router.thread_changed(&accepted.thread);
            ok(RpcResult::ChatSend(lomi_remote_protocol::ChatSendResult {
                thread: ctx.router.dto(&accepted.thread)?,
                user: to_message(&accepted.user)?,
                assistant: to_message(&accepted.assistant)?,
            }))
        }
        RpcCall::ChatAttachmentBegin(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            if !permits(grant, level, thread_permission(thread.permissions)) {
                return Err(ctx.deny(grant, &ws, "attach", "thread permission above grant"));
            }
            if p.size.0 == 0 || p.size.0 > TRANSFER_MAX as u64 {
                return Err(error(ErrorCode::InvalidArgument));
            }
            if ctx.unsent(&thread.thread_id).await? >= CHAT_ATTACHMENTS_MAX {
                return Err(error(ErrorCode::ResourceExhausted));
            }
            let (engine, size, cap) = (
                ctx.engine.clone(),
                p.size.0,
                ctx.attach_cap.load(std::sync::atomic::Ordering::Relaxed),
            );
            // Told before any byte is sent; the store checks again when the file is stored.
            if blk(move || engine.with(|i| i.store.attachments_bytes()))
                .await?
                .saturating_add(size)
                > cap
            {
                return Err(error(ErrorCode::ResourceExhausted));
            }
            if !ctx.limited(grant, "attach", ATTACH_LIMIT) {
                ctx.audit(grant, &ws, serde_json::json!({"op": "deny", "denied": "attach", "thread": thread.thread_id, "outcome": "rate limit"}));
                return Err(error(ErrorCode::ResourceExhausted));
            }
            ok(RpcResult::ChatAttachmentBegin(
                lomi_remote_protocol::ChatAttachmentBeginResult {},
            ))
        }
        RpcCall::ChatStop(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "stop", "thread": thread.thread_id, "provider": thread.instance_id, "permissions": perm_text(thread_permission(thread.permissions)), "outcome": "ok"}),
            );
            stop_and_wait(ctx, &thread.thread_id).await?;
            let current = ctx.scoped_thread(&ws, &p.thread_id).await?;
            ok(RpcResult::ChatStop(
                lomi_remote_protocol::ChatThreadResult {
                    thread: ctx.router.dto(&current)?,
                },
            ))
        }
        RpcCall::ChatSteer(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "steer", "thread permission above grant"));
            }
            if !ctx.limited(grant, "send", SEND_LIMIT) {
                ctx.audit(grant, &ws, serde_json::json!({"op": "deny", "denied": "steer", "thread": thread.thread_id, "outcome": "rate limit"}));
                return Err(error(ErrorCode::ResourceExhausted));
            }
            let meta = |outcome: &str| {
                let mut v = serde_json::json!({"op": "steer", "thread": thread.thread_id, "provider": thread.instance_id, "permissions": perm_text(perm), "outcome": outcome});
                v.as_object_mut()
                    .unwrap()
                    .extend(prompt_meta(p.text.as_str()).as_object().unwrap().clone());
                v
            };
            ctx.audit_strict(grant, &ws, meta("intent"))?;
            match ctx
                .engine
                .steer(&thread.thread_id, p.text.as_str().to_owned())
                .await
            {
                Ok(()) => ctx.audit(grant, &ws, meta("ok")),
                Err(m) => {
                    ctx.audit(grant, &ws, meta(&m));
                    // Unsupported: nothing took the text, the client sends it after the turn.
                    return Err(match m.as_str() {
                        chat_engine::STEER_UNSUPPORTED => error(ErrorCode::UnsupportedCapability),
                        chat_engine::STEER_UNKNOWN => unknown_outcome(),
                        _ => map_failure(&m),
                    });
                }
            }
            ok(RpcResult::ChatSteer(lomi_remote_protocol::ChatAck {}))
        }
        RpcCall::ChatAnswer(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "answer", "thread permission above grant"));
            }
            let answers = p.answers.map(|list| {
                list.0
                    .into_iter()
                    .map(|a| {
                        let values = a.values.0.into_iter().map(String::from).collect();
                        (String::from(a.id), values)
                    })
                    .collect::<HashMap<String, Vec<String>>>()
            });
            // Never the answers themselves: some are secrets.
            let declined = answers.is_none();
            let (e, tid, rid) = (
                ctx.engine.clone(),
                thread.thread_id.clone(),
                String::from(p.request_id.clone()),
            );
            let done = blk(move || e.answer(&tid, &rid, answers)).await;
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "answer", "thread": thread.thread_id, "request": p.request_id.as_str(), "declined": declined, "outcome": if done.is_ok() { "ok" } else { "error" }}),
            );
            done?;
            ok(RpcResult::ChatAnswer(lomi_remote_protocol::ChatAck {}))
        }
        RpcCall::ChatRespond(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "respond", "thread permission above grant"));
            }
            let (decision, name) = match p.decision {
                ChatDecision::Allow => (store::Decision::Allow, "allow"),
                ChatDecision::AllowSession => (store::Decision::AllowSession, "allow_session"),
                ChatDecision::Deny => (store::Decision::Deny, "deny"),
            };
            let (e, tid, rid) = (
                ctx.engine.clone(),
                thread.thread_id.clone(),
                String::from(p.request_id.clone()),
            );
            let done = blk(move || e.respond(&tid, &rid, decision)).await;
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "respond", "thread": thread.thread_id, "request": p.request_id.as_str(), "decision": name, "permissions": perm_text(perm), "outcome": if done.is_ok() { "ok" } else { "error" }}),
            );
            done?;
            ok(RpcResult::ChatRespond(lomi_remote_protocol::ChatAck {}))
        }
        RpcCall::ChatTurnDiff(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let (e, tid, mid, path) = (
                ctx.engine.clone(),
                thread.thread_id,
                String::from(p.message_id),
                p.path.as_str().to_owned(),
            );
            let diff = blk(move || e.turn_diff(&tid, &mid, &path)).await?;
            // The engine caps a diff at 512 KiB plus a note; escaping may expand it further.
            let shown = fit_json(
                prefix(&diff, CHAT_MESSAGE_CONTENT_BYTES),
                MESSAGE_JSON_BUDGET,
            );
            ok(RpcResult::ChatTurnDiff(
                lomi_remote_protocol::ChatTurnDiffResult {
                    diff: ChatMessageContent::try_from(shown.to_owned())
                        .map_err(|_| error(ErrorCode::ServiceUnavailable))?,
                    truncated: shown.len() < diff.len(),
                },
            ))
        }
        RpcCall::ChatTurnUndo(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "undo", "thread permission above grant"));
            }
            let (tid, mid) = (thread.thread_id.clone(), String::from(p.message_id));
            let paths = p
                .paths
                .map(|l| l.0.into_iter().map(String::from).collect::<Vec<_>>());
            // Intent row first: files are only restored with an audit record.
            ctx.audit_strict(
                grant,
                &ws,
                serde_json::json!({"op": "undo", "thread": tid, "message": mid, "files": paths.as_ref().map(Vec::len), "outcome": "intent"}),
            )?;
            let e = ctx.engine.clone();
            let (t, m) = (tid.clone(), mid.clone());
            let undone = blk(move || e.turn_undo(&t, &m, paths)).await;
            let (report, _) = match undone {
                Ok(r) => r,
                Err(err) => {
                    ctx.audit(grant, &ws, serde_json::json!({"op": "undo", "thread": tid, "message": mid, "outcome": "error"}));
                    return Err(err);
                }
            };
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "undo", "thread": tid, "message": mid, "restored": report.restored.len(), "skipped": report.skipped.len(), "outcome": "ok"}),
            );
            let current = ctx.scoped_thread(&ws, &p.thread_id).await?;
            ctx.router.thread_changed(&current);
            ok(RpcResult::ChatTurnUndo(
                lomi_remote_protocol::ChatTurnUndoResult {
                    thread: ctx.router.dto(&current)?,
                    restored: to_paths(&report.restored),
                    skipped: to_paths(&report.skipped),
                },
            ))
        }
        RpcCall::ChatThreadRewind(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let perm = thread_permission(thread.permissions);
            if !permits(grant, level, perm) {
                return Err(ctx.deny(grant, &ws, "rewind", "thread permission above grant"));
            }
            if ctx.engine.is_active(&thread.thread_id).unwrap_or(true) {
                return Err(error(ErrorCode::ChatBusy));
            }
            let (tid, mid) = (thread.thread_id.clone(), String::from(p.message_id));
            ctx.audit_strict(
                grant,
                &ws,
                serde_json::json!({"op": "rewind", "thread": tid, "message": mid, "restoreFiles": p.restore_files, "outcome": "intent"}),
            )?;
            let cap = ctx.attach_cap.load(std::sync::atomic::Ordering::Relaxed);
            // The removed message's files are copied first as unsent uploads of this thread:
            // the rewind deletes the originals, the copies go out with the edited message.
            let (e, t, m) = (ctx.engine.clone(), tid.clone(), mid.clone());
            let (text, copies) = blk(move || {
                e.with(|i| {
                    let message = i.store.message(&t, &m)?;
                    if message.role != Role::User {
                        return Err("That message cannot be edited.".into());
                    }
                    let size: u64 = message.attachments.iter().map(|a| a.size).sum();
                    if i.store.attachments_bytes()?.saturating_add(size) > cap {
                        return Err(FULL.to_owned());
                    }
                    let dir = i.store.attachments_dir();
                    let mut copies = Vec::new();
                    for a in &message.attachments {
                        let copied = lomi_chat::attachments::read(&dir, a).and_then(|data| {
                            i.store.attachment_import_for(Some(&t), &a.name, &data)
                        });
                        match copied {
                            Ok(c) => copies.push(c),
                            Err(err) => {
                                for c in &copies {
                                    let _ = i.store.attachment_discard(&c.id);
                                }
                                return Err(err);
                            }
                        }
                    }
                    Ok((message.content, copies))
                })
            })
            .await?;

            let request = store::ThreadRewind {
                thread_id: tid.clone(),
                message_id: mid.clone(),
                expected_revision: p.expected_revision.0,
                restore_files: p.restore_files,
            };
            let e = ctx.engine.clone();
            let report = match blk(move || e.rewind(&request)).await {
                Ok(r) => r,
                Err(err) => {
                    let (e, ids) = (
                        ctx.engine.clone(),
                        copies.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
                    );
                    let _ = blk(move || {
                        e.with(|i| {
                            ids.iter()
                                .for_each(|id| drop(i.store.attachment_discard(id)));
                            Ok(())
                        })
                    })
                    .await;
                    ctx.audit(grant, &ws, serde_json::json!({"op": "rewind", "thread": tid, "message": mid, "outcome": "error"}));
                    return Err(err);
                }
            };
            ctx.audit(
                grant,
                &ws,
                serde_json::json!({"op": "rewind", "thread": tid, "message": mid, "restored": report.restored.len(), "skipped": report.skipped.len(), "outcome": "ok"}),
            );
            ctx.router.thread_changed(&report.thread);
            ok(RpcResult::ChatThreadRewind(
                lomi_remote_protocol::ChatThreadRewindResult {
                    thread: ctx.router.dto(&report.thread)?,
                    restored: to_paths(&report.restored),
                    skipped: to_paths(&report.skipped),
                    context: match report.context {
                        store::RewindContext::Api => ChatRewindContext::Api,
                        store::RewindContext::Native => ChatRewindContext::Native,
                        store::RewindContext::Fresh => ChatRewindContext::Fresh,
                        store::RewindContext::Replay => ChatRewindContext::Replay,
                    },
                    // A user message holds at most 256 KiB, below the content bound.
                    text: ChatMessageContent::try_from(
                        prefix(&text, CHAT_MESSAGE_CONTENT_BYTES).to_owned(),
                    )
                    .map_err(|_| error(ErrorCode::ServiceUnavailable))?,
                    attachments: BoundedList(
                        copies
                            .iter()
                            .filter_map(to_attachment)
                            .take(CHAT_ATTACHMENTS_MAX)
                            .collect(),
                    ),
                },
            ))
        }
        RpcCall::ChatThreadCommands(p) => {
            let thread = match &p.thread_id {
                Some(id) => Some(ctx.scoped_thread(&ws, id).await?),
                None => None,
            };
            let project = thread
                .as_ref()
                .map_or(scope.root.to_string_lossy().into_owned(), |t| {
                    t.project.clone()
                });
            let (e, tid, provider) = (
                ctx.engine.clone(),
                thread.map(|t| t.thread_id),
                p.provider_id.as_str().to_owned(),
            );
            let list = blk(move || Ok(e.commands(tid.as_deref(), &provider, &project))).await?;
            ok(RpcResult::ChatThreadCommands(
                lomi_remote_protocol::ChatThreadCommandsResult {
                    commands: BoundedList(
                        list.iter()
                            .filter_map(|c| {
                                Some(ChatCommand {
                                    name: ChatName::try_from(c.name.clone()).ok()?,
                                    description: activity_text(&c.description, 1024),
                                    argument_hint: activity_text(&c.argument_hint, 256),
                                })
                            })
                            .take(256)
                            .collect(),
                    ),
                },
            ))
        }
        RpcCall::ChatThreadFiles(p) => {
            let thread = ctx.scoped_thread(&ws, &p.thread_id).await?;
            let Some(cwd) = thread.cwd else {
                return ok(RpcResult::ChatThreadFiles(
                    lomi_remote_protocol::ChatThreadFilesResult {
                        files: BoundedList(Vec::new()),
                        truncated: false,
                    },
                ));
            };
            let all = blk(move || Ok(lomi_chat::checkpoint::mention_files(cwd.as_ref()))).await?;
            // Paths are kept in order until the encoded list would pass one logical message.
            let (mut files, mut used) = (Vec::new(), 0);
            for path in all.iter().take(CHAT_THREAD_FILES_MAX) {
                let Some(p) = to_path(path) else { continue };
                used += path.chars().map(escaped_len).sum::<usize>() + 3;
                if used > MESSAGE_JSON_BUDGET {
                    break;
                }
                files.push(p);
            }
            let truncated = files.len() < all.len();
            ok(RpcResult::ChatThreadFiles(
                lomi_remote_protocol::ChatThreadFilesResult {
                    files: BoundedList(files),
                    truncated,
                },
            ))
        }
        _ => Err(error(ErrorCode::UnsupportedCapability)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use lomi_remote_protocol::{ChatPermissions as P, decode_request, rpc::RpcResult as R};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    const TEXT: &str = "SECRET-PROMPT-TEXT-123";

    struct Fx {
        dir: PathBuf,
        chat: Chat,
        scope: Scope,
        grant: Grant,
    }
    impl Drop for Fx {
        fn drop(&mut self) {
            if let Some(h) = self.chat.running() {
                h.ctx.engine.kill_cli_groups();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn grant(level: ChatLevel) -> Grant {
        Grant {
            capabilities: level.ceiling().unwrap(),
            account: "acct".into(),
            consumer: "consumer-1".into(),
            fingerprint: "ff".repeat(32),
            grant_id: "grant-1".into(),
        }
    }
    fn fx(script: &str, level: ChatLevel) -> Fx {
        let dir = std::env::temp_dir().join(format!("lomi-chat-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("project")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let bin = dir.join("bin/claude");
        std::fs::write(&bin, format!("#!/bin/sh\n{script}")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let resolve: Resolver = Arc::new(move |cli| (cli == "claude").then(|| bin.clone()));
        Fx {
            chat: Chat {
                root: Some(dir.join("chat")),
                keys: None,
                shared: None,
                resolve: Some(resolve),
                gate: DeviceGateSlot::default(),
                handle: Mutex::new(None),
            },
            scope: Scope {
                workspace: WorkspaceId::from_bytes([7; 16]).unwrap(),
                root: dir.join("project"),
                level,
                fence: 5,
            },
            grant: grant(level),
            dir,
        }
    }
    /// A persistent Claude fake: after the init line, runs `turn` (shell) for every user
    /// line (`$line` holds it) and answers an interrupt like a stopped turn.
    fn live(turn: &str) -> String {
        format!(
            r#"read -r init
while read -r line; do case "$line" in
*'"type":"user"'*) {turn}
;;
*'"subtype":"interrupt"'*) printf '%s\n' '{{"type":"result","subtype":"error_during_execution","is_error":true}}'
;;
esac; done
"#
        )
    }
    const REPLY: &str = r#"printf '%s\n' '{"type":"system","subtype":"init","session_id":"0b3e8a1c-2d4f-4a6b-9c7d-1e2f3a4b5c6d"}' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}}' '{"type":"result","result":"hello"}'"#;
    /// Answers every user line with "hello" from one warm process.
    static HELLO: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| live(REPLY));
    /// Takes a turn and never answers it (until stopped).
    static BUSY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| live(":"));

    fn rpc(method: &str, params: serde_json::Value) -> RpcCall {
        let body = json!({"v":2,"type":"request","requestId":"r1","timeoutMs":1000,
            "call":{"method":method,"params":params}});
        decode_request(body.to_string().as_bytes()).unwrap().call
    }
    fn op() -> String {
        uuid::Uuid::new_v4().to_string()
    }
    impl Fx {
        fn run_as(
            &self,
            grant: &Grant,
            scope: &Scope,
            call: RpcCall,
            sub: &mut Option<ChatSub>,
        ) -> Result<RpcResult, RemoteError> {
            self.chat.execute(
                &call,
                grant,
                scope,
                Instant::now() + Duration::from_secs(20),
                sub,
            )
        }
        fn run(&self, call: RpcCall) -> Result<RpcResult, RemoteError> {
            self.run_as(&self.grant, &self.scope, call, &mut None)
        }
        fn create(&self, perms: &str) -> Result<ChatThread, RemoteError> {
            match self.run(rpc(
                "chat.thread.create",
                json!({"operationId":op(),"providerId":"claude","model":"m","effort":null,
                    "permissions":perms,"workspaceMode":"project","title":null}),
            ))? {
                R::ChatThreadCreate(r) => Ok(r.thread),
                other => panic!("{other:?}"),
            }
        }
        fn send_with(&self, t: &ChatThread, rev: u64, op_id: &str) -> Result<R, RemoteError> {
            self.run(rpc(
                "chat.send",
                json!({"operationId":op_id,"threadId":String::from(t.thread_id),
                    "expectedRevision":rev.to_string(),"text":TEXT,"attachments":[]}),
            ))
        }
        fn threads(&self) -> Vec<ThreadSummary> {
            self.chat.local_threads(self.scope.workspace).unwrap()
        }
        fn wait_idle(&self) {
            let start = Instant::now();
            while self.threads().iter().any(|t| t.streaming) {
                assert!(
                    start.elapsed() < Duration::from_secs(15),
                    "generation never ended"
                );
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        fn audit(&self) -> String {
            std::fs::read_to_string(self.dir.join("chat/audit.jsonl")).unwrap_or_default()
        }
    }

    #[test]
    fn permission_matrix_grant_by_thread_mode_by_level() {
        let grant_with = |caps: &[Capability]| {
            let mut v = vec![Capability::WorkspaceRead];
            v.extend_from_slice(caps);
            Grant {
                capabilities: CapabilitySet::try_from(v).unwrap(),
                ..grant(ChatLevel::Send)
            }
        };
        let send = grant_with(&[Capability::ChatRead, Capability::ChatSend]);
        let edit = grant_with(&[
            Capability::ChatRead,
            Capability::ChatSend,
            Capability::ChatPermissionsEdit,
        ]);
        let full = grant(ChatLevel::Full);
        for (g, name, allowed) in [
            (&send, "send", [true, false, false]),
            (&edit, "edit", [true, true, false]),
            (&full, "full", [true, true, true]),
        ] {
            for (i, p) in [P::ReadOnly, P::Edit, P::Full].into_iter().enumerate() {
                assert_eq!(permits(g, ChatLevel::Full, p), allowed[i], "{name} {p:?}");
                // A lower workspace level caps even a full grant.
                for level in [ChatLevel::Send, ChatLevel::Edit] {
                    let expect = allowed[i] && level >= permission_level(p);
                    assert_eq!(permits(g, level, p), expect, "{name} {p:?} at {level:?}");
                }
            }
        }
    }

    #[test]
    fn denials_are_scope_denied_and_audited() {
        let fx = fx(&HELLO, ChatLevel::Send);
        // Level send: edit threads cannot be created even with a full grant.
        let err = fx.create("edit").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ScopeDenied);
        let off = Scope {
            level: ChatLevel::Off,
            ..fx.scope.clone()
        };
        let err = fx
            .run_as(
                &fx.grant,
                &off,
                rpc(
                    "chat.thread.create",
                    json!({"operationId":op(),"providerId":"claude","model":"m","effort":null,
                        "permissions":"read-only","workspaceMode":"project","title":null}),
                ),
                &mut None,
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ScopeDenied);
        let audit = fx.audit();
        assert_eq!(audit.matches("\"op\":\"deny\"").count(), 2, "{audit}");
        assert!(fx.create("read-only").is_ok());
        // `view` (level Off) still reads chat.
        for m in ["chat.providers", "chat.threads.list", "chat.tabs.list"] {
            let params = if m == "chat.threads.list" {
                json!({"cursor":null,"limit":10})
            } else {
                json!({})
            };
            let r = fx.run_as(&fx.grant, &off, rpc(m, params), &mut None);
            assert!(r.is_ok(), "{m}: {r:?}");
        }
        let t = fx.create("read-only").unwrap();
        for (m, params) in [
            (
                "chat.thread.get",
                json!({"threadId":String::from(t.thread_id),"limit":10}),
            ),
            (
                "chat.subscribe",
                json!({"threadId":String::from(t.thread_id),"after":null}),
            ),
        ] {
            let r = fx.run_as(&fx.grant, &off, rpc(m, params), &mut None);
            assert!(r.is_ok(), "{m}: {r:?}");
        }
        let denied = fx.run_as(
            &fx.grant,
            &off,
            rpc(
                "chat.send",
                json!({"operationId":op(),"threadId":String::from(t.thread_id),
                    "expectedRevision":t.revision.0.to_string(),"text":TEXT,"attachments":[]}),
            ),
            &mut None,
        );
        assert_eq!(denied.unwrap_err().code(), ErrorCode::ScopeDenied);
    }

    #[test]
    fn a_shared_desktop_engine_serves_remote_calls_and_outlives_the_host() {
        let mut fx = fx(&HELLO, ChatLevel::Full);
        // The desktop's own hooks locate CLIs; the Host only serves its engine.
        let bin = fx.dir.join("bin/claude");
        let desktop = Engine::restricted(
            fx.dir.join("desktop-chat"),
            Hooks {
                api_key: Box::new(|_| Ok(None)),
                threads_changed: Box::new(|_, _| {}),
                resolve_cli: Box::new(move |cli| (cli == "claude").then(|| bin.clone())),
            },
        );
        // The desktop detects its own CLI providers; the Host leaves that list alone.
        desktop
            .with(|i| {
                let dir = i.dir.clone();
                settings::detect_cli_providers(&mut i.settings, &dir, &["claude".to_owned()])
            })
            .unwrap();
        fx.chat = Chat {
            resolve: fx.chat.resolve.clone(),
            ..Chat::with_engine(desktop.clone())
        };
        let thread = fx.create("read-only").unwrap();
        let id = String::from(thread.thread_id);
        // The remote thread lives in the desktop's own storage.
        let stored = desktop.with(|i| i.store.thread(&id)).unwrap();
        assert_eq!(
            stored.workspace_id.as_deref(),
            Some(String::from(fx.scope.workspace).as_str())
        );
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        // Stopping the embedded Host leaves the desktop engine usable.
        fx.chat.shutdown();
        assert!(desktop.with(|i| i.store.thread(&id)).is_ok());
    }

    #[test]
    fn stopping_the_embedded_host_ends_remote_replies_on_the_shared_engine() {
        let mut fx = fx(&BUSY, ChatLevel::Full);
        let bin = fx.dir.join("bin/claude");
        let desktop = Engine::restricted(
            fx.dir.join("desktop-chat"),
            Hooks {
                api_key: Box::new(|_| Ok(None)),
                threads_changed: Box::new(|_, _| {}),
                resolve_cli: Box::new(move |cli| (cli == "claude").then(|| bin.clone())),
            },
        );
        desktop
            .with(|i| {
                let dir = i.dir.clone();
                settings::detect_cli_providers(&mut i.settings, &dir, &["claude".to_owned()])
            })
            .unwrap();
        fx.chat = Chat {
            resolve: fx.chat.resolve.clone(),
            ..Chat::with_engine(desktop.clone())
        };
        let thread = fx.create("read-only").unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        let id = String::from(thread.thread_id);
        let streaming = || desktop.with(|i| i.store.thread(&id)).unwrap().streaming;
        let start = Instant::now();
        while !streaming() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "reply never started"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        fx.chat.shutdown();
        assert!(!streaming(), "a remote reply outlived the embedded Host");
    }

    #[test]
    fn threads_are_scoped_to_the_grant_workspace() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let other = Scope {
            workspace: WorkspaceId::from_bytes([9; 16]).unwrap(),
            ..fx.scope.clone()
        };
        let id = String::from(thread.thread_id);
        for (method, params) in [
            ("chat.thread.get", json!({"threadId":id,"limit":10})),
            ("chat.stop", json!({"threadId":id})),
            ("chat.subscribe", json!({"threadId":id,"after":null})),
            (
                "chat.thread.delete",
                json!({"operationId":op(),"threadId":id,"expectedRevision":"1"}),
            ),
            (
                "chat.send",
                json!({"operationId":op(),"threadId":id,"expectedRevision":"1","text":"x","attachments":[]}),
            ),
            (
                "chat.thread.update",
                json!({"operationId":op(),"threadId":id,"expectedRevision":"1","title":"t"}),
            ),
        ] {
            let err = fx
                .run_as(&fx.grant, &other, rpc(method, params), &mut None)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ResourceNotFound, "{method}");
        }
        match fx
            .run_as(
                &fx.grant,
                &other,
                rpc("chat.threads.list", json!({"cursor":null,"limit":50})),
                &mut None,
            )
            .unwrap()
        {
            R::ChatThreadsList(l) => assert!(l.threads.0.is_empty()),
            other => panic!("{other:?}"),
        }
        // The thread lives in the grant workspace with the Host-resolved root as cwd.
        let stored = &fx.threads()[0];
        assert_eq!(
            stored.workspace_id.as_deref(),
            Some(String::from(fx.scope.workspace).as_str())
        );
        assert_eq!(stored.cwd.as_deref(), Some(fx.scope.root.to_str().unwrap()));
    }

    #[test]
    fn send_retry_after_revision_bump_returns_the_same_result() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let first_op = op();
        let first = fx.send_with(&thread, thread.revision.0, &first_op).unwrap();
        fx.wait_idle(); // the revision has moved on
        let again = fx.send_with(&thread, thread.revision.0, &first_op).unwrap();
        let (R::ChatSend(a), R::ChatSend(b)) = (first, again) else {
            panic!()
        };
        assert_eq!(a.user.message_id, b.user.message_id);
        assert_eq!(a.assistant.message_id, b.assistant.message_id);
        // A new operation with the stale revision is a conflict, and a reused id
        // with other parameters is an idempotency conflict.
        let err = fx.send_with(&thread, thread.revision.0, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::RevisionConflict);
        let err = fx
            .run(rpc(
                "chat.send",
                json!({"operationId":first_op,"threadId":String::from(thread.thread_id),
                    "expectedRevision":thread.revision.0.to_string(),"text":"different","attachments":[]}),
            ))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::IdempotencyConflict);
    }

    #[test]
    fn create_replays_by_operation_and_rejects_changed_parameters() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let id = op();
        let params = |perms: &str| {
            json!({"operationId":id,"providerId":"claude","model":"m","effort":null,
            "permissions":perms,"workspaceMode":"project","title":null})
        };
        let (R::ChatThreadCreate(a), R::ChatThreadCreate(b)) = (
            fx.run(rpc("chat.thread.create", params("read-only")))
                .unwrap(),
            fx.run(rpc("chat.thread.create", params("read-only")))
                .unwrap(),
        ) else {
            panic!()
        };
        assert_eq!(a.thread.thread_id, b.thread.thread_id);
        assert_eq!(fx.threads().len(), 1);
        let err = fx
            .run(rpc("chat.thread.create", params("edit")))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::IdempotencyConflict);
    }

    #[test]
    fn delete_is_idempotent_and_update_replays() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let id = String::from(thread.thread_id);
        let update = json!({"operationId":op(),"threadId":id,"expectedRevision":thread.revision.0.to_string(),"title":"Renamed"});
        let (R::ChatThreadUpdate(a), R::ChatThreadUpdate(b)) = (
            fx.run(rpc("chat.thread.update", update.clone())).unwrap(),
            fx.run(rpc("chat.thread.update", update)).unwrap(),
        ) else {
            panic!()
        };
        assert_eq!(a.thread.revision, b.thread.revision);
        let delete = json!({"operationId":op(),"threadId":id,"expectedRevision":a.thread.revision.0.to_string()});
        fx.run(rpc("chat.thread.delete", delete.clone())).unwrap();
        fx.run(rpc("chat.thread.delete", delete)).unwrap(); // retry after the thread is gone
        assert!(fx.threads().is_empty());
        let other = json!({"operationId":op(),"threadId":id,"expectedRevision":"9"});
        assert_eq!(
            fx.run(rpc("chat.thread.delete", other)).unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );
    }

    #[test]
    fn remote_sends_use_the_restricted_argv_and_audit_has_no_prompt_text() {
        let script = format!("printf '%s\\n' \"$@\" > '{}'\n{}", "$ARGV_OUT", *HELLO);
        let fx = fx("", ChatLevel::Full);
        let out = fx.dir.join("argv.txt");
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\n{}",
                script.replace("$ARGV_OUT", out.to_str().unwrap())
            ),
        )
        .unwrap();
        let thread = fx.create("read-only").unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        let argv = std::fs::read_to_string(&out).unwrap();
        assert!(
            argv.contains("--restricted") && argv.contains("--strict-mcp-config"),
            "{argv}"
        );
        let audit = fx.audit();
        assert!(
            !audit.contains(TEXT),
            "prompt text leaked into the audit log"
        );
        assert!(
            audit.contains("promptSha256")
                && audit.contains(&format!("\"promptBytes\":{}", TEXT.len()))
        );
        let line: serde_json::Value =
            serde_json::from_str(audit.lines().find(|l| l.contains("\"send\"")).unwrap()).unwrap();
        for key in [
            "time",
            "account",
            "consumer",
            "fingerprint",
            "grant",
            "workspace",
            "thread",
            "provider",
            "model",
            "permissions",
            "outcome",
        ] {
            assert!(line.get(key).is_some(), "missing {key}");
        }
        let mode = std::fs::metadata(fx.dir.join("chat/audit.jsonl"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    fn set_permissions(
        fx: &Fx,
        grant: &Grant,
        scope: &Scope,
        t: &ChatThread,
        rev: u64,
        to: &str,
    ) -> Result<ChatThread, RemoteError> {
        let call = rpc(
            "chat.thread.setPermissions",
            json!({"operationId":op(),"threadId":String::from(t.thread_id),
                "expectedRevision":rev.to_string(),"permissions":to}),
        );
        match fx.run_as(grant, scope, call, &mut None)? {
            R::ChatThreadSetPermissions(r) => Ok(r.thread),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn set_permissions_checks_grant_ceiling_and_direction() {
        let script = format!("printf '%s\\n' \"$@\" > '{}'\n{}", "$ARGV_OUT", *HELLO);
        let fx = fx("", ChatLevel::Full);
        let out = fx.dir.join("argv.txt");
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\n{}",
                script.replace("$ARGV_OUT", out.to_str().unwrap())
            ),
        )
        .unwrap();
        let (g, s) = (&fx.grant, &fx.scope);
        let t = fx.create("read-only").unwrap();
        // A grant with chat.send only cannot raise, whatever the ceiling.
        let send_only = Grant {
            capabilities: ChatLevel::Send.ceiling().unwrap(),
            ..fx.grant.clone()
        };
        for to in ["edit", "full"] {
            let e = set_permissions(&fx, &send_only, s, &t, t.revision.0, to).unwrap_err();
            assert_eq!(e.code(), ErrorCode::ScopeDenied, "{to}");
        }
        // An edit grant reaches edit but not full; a ceiling below the mode refuses too.
        let edit_only = Grant {
            capabilities: ChatLevel::Edit.ceiling().unwrap(),
            ..fx.grant.clone()
        };
        let low = Scope {
            level: ChatLevel::Edit,
            ..s.clone()
        };
        assert_eq!(
            set_permissions(&fx, g, &low, &t, t.revision.0, "full")
                .unwrap_err()
                .code(),
            ErrorCode::ScopeDenied
        );
        assert_eq!(
            set_permissions(&fx, &edit_only, s, &t, t.revision.0, "full")
                .unwrap_err()
                .code(),
            ErrorCode::ScopeDenied
        );
        let edit = set_permissions(&fx, &edit_only, s, &t, t.revision.0, "edit").unwrap();
        assert_eq!(edit.permissions, P::Edit);
        assert_eq!(edit.revision.0, t.revision.0 + 1);
        // A stale revision is a conflict.
        assert_eq!(
            set_permissions(&fx, g, s, &t, t.revision.0, "full")
                .unwrap_err()
                .code(),
            ErrorCode::RevisionConflict
        );
        let full = set_permissions(&fx, g, s, &edit, edit.revision.0, "full").unwrap();
        assert_eq!(full.permissions, P::Full);
        // The next reply carries the new mode's flags.
        fx.send_with(&full, full.revision.0, &op()).unwrap();
        fx.wait_idle();
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("bypassPermissions")
        );
        // Lowering needs chat.send only, even from a mode the grant cannot set, and even when
        // the ceiling dropped below the thread's mode.
        let now = fx.threads().remove(0);
        let down =
            set_permissions(&fx, &send_only, &low, &full, now.revision, "read-only").unwrap();
        assert_eq!(down.permissions, P::ReadOnly);
        let audit = fx.audit();
        assert!(audit.contains("\"op\":\"permissions\""), "{audit}");
        assert!(
            audit.contains("\"from\":\"full\",\"to\":\"read-only\""),
            "{audit}"
        );
        assert!(
            audit.matches("\"denied\":\"setPermissions\"").count() >= 3,
            "{audit}"
        );
    }

    #[test]
    fn set_permissions_is_refused_while_a_reply_runs_and_replays_by_operation() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let t = fx.create("read-only").unwrap();
        let params = |rev: u64, id: &str| {
            json!({"operationId":id,"threadId":String::from(t.thread_id),
                "expectedRevision":rev.to_string(),"permissions":"edit"})
        };
        let id = op();
        let (R::ChatThreadSetPermissions(a), R::ChatThreadSetPermissions(b)) = (
            fx.run(rpc("chat.thread.setPermissions", params(t.revision.0, &id)))
                .unwrap(),
            fx.run(rpc("chat.thread.setPermissions", params(t.revision.0, &id)))
                .unwrap(),
        ) else {
            panic!()
        };
        assert_eq!(a.thread.revision, b.thread.revision);
        let sent = fx.send_with(&a.thread, a.thread.revision.0, &op()).unwrap();
        let R::ChatSend(sent) = sent else { panic!() };
        std::thread::sleep(Duration::from_millis(300));
        let busy = fx
            .run(rpc(
                "chat.thread.setPermissions",
                json!({"operationId":op(),"threadId":String::from(t.thread_id),
                    "expectedRevision":sent.thread.revision.0.to_string(),"permissions":"read-only"}),
            ))
            .unwrap_err();
        assert_eq!(busy.code(), ErrorCode::ChatBusy);
        assert_eq!(fx.threads()[0].permissions, Permissions::Edit);
    }

    #[test]
    fn an_api_thread_cannot_leave_read_only_and_a_model_stays_in_the_provider_list() {
        let (port, _) = provider(200, "text/event-stream", SSE.into());
        let fx = with_provider(port);
        let t = create_api(&fx, "read-only").unwrap();
        assert_eq!(
            set_permissions(&fx, &fx.grant, &fx.scope, &t, t.revision.0, "edit")
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        let update = |model: &str| {
            fx.run(rpc(
                "chat.thread.update",
                json!({"operationId":op(),"threadId":String::from(t.thread_id),
                    "expectedRevision":t.revision.0.to_string(),"model":model}),
            ))
        };
        assert_eq!(
            update("not-listed").unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        assert!(update("gpt-test").is_ok());
    }

    #[test]
    fn a_cli_thread_changes_model_between_replies_and_resumes_its_session() {
        let script = format!("printf '%s\\n' \"$@\" > '{}'\n{}", "$ARGV_OUT", *HELLO);
        let fx = fx("", ChatLevel::Full);
        let out = fx.dir.join("argv.txt");
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\n{}",
                script.replace("$ARGV_OUT", out.to_str().unwrap())
            ),
        )
        .unwrap();
        let t = fx.create("read-only").unwrap();
        let update = |t: &ThreadSummary, model: &str| {
            fx.run(rpc(
                "chat.thread.update",
                json!({"operationId":op(),"threadId":t.thread_id,
                    "expectedRevision":t.revision.to_string(),"model":model}),
            ))
        };
        let R::ChatThreadUpdate(r) = update(&fx.threads()[0], "other-model").unwrap() else {
            panic!()
        };
        assert_eq!(r.thread.model.as_str(), "other-model");
        fx.send_with(&r.thread, r.thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        let argv = std::fs::read_to_string(&out).unwrap();
        assert!(argv.lines().any(|l| l == "other-model"), "{argv}");
        let _ = t;
    }

    /// Every event the push queue saw in this process, as (workspace, key).
    fn pushes() -> &'static Mutex<Vec<(String, String)>> {
        static SEEN: std::sync::OnceLock<Mutex<Vec<(String, String)>>> = std::sync::OnceLock::new();
        SEEN.get_or_init(|| {
            lomi_host_http::push::tap(|w, k| {
                pushes().lock().unwrap().push((w.to_owned(), k.to_owned()));
            });
            Mutex::default()
        })
    }
    fn pushes_for(ws: WorkspaceId) -> Vec<String> {
        let ws = String::from(ws);
        let seen = pushes().lock().unwrap();
        seen.iter()
            .filter(|(w, _)| *w == ws)
            .map(|(_, k)| k.clone())
            .collect()
    }

    #[test]
    fn a_completed_reply_queues_one_push_with_no_content_and_a_failed_one_none() {
        pushes();
        let mut done = fx("", ChatLevel::Full);
        std::fs::write(
            done.dir.join("bin/claude"),
            format!("#!/bin/sh\n{}", *HELLO),
        )
        .unwrap();
        done.scope.workspace = WorkspaceId::from_bytes([0xa5; 16]).unwrap();
        let t = done.create("read-only").unwrap();
        done.send_with(&t, t.revision.0, &op()).unwrap();
        done.wait_idle();
        let keys = pushes_for(done.scope.workspace);
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert!(keys[0].len() == 64 && keys[0].bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!keys[0].contains("hello") && !keys[0].contains(TEXT));

        let mut failed = fx(&live("exit 3"), ChatLevel::Full);
        failed.scope.workspace = WorkspaceId::from_bytes([0xa6; 16]).unwrap();
        let t = failed.create("read-only").unwrap();
        failed.send_with(&t, t.revision.0, &op()).unwrap();
        failed.wait_idle();
        assert!(failed.threads()[0].last_failed);
        assert!(pushes_for(failed.scope.workspace).is_empty());
    }

    #[test]
    fn a_failed_reply_marks_the_thread_for_the_directory() {
        let body = format!(r#"{{"error":{{"message":"bad {KEY}"}}}}"#);
        let (port, _) = provider(400, "application/json", body);
        let fx = with_provider(port);
        let t = create_api(&fx, "read-only").unwrap();
        assert!(!fx.threads()[0].last_failed);
        fx.send_with(&t, t.revision.0, &op()).unwrap();
        fx.wait_idle();
        assert!(fx.threads()[0].last_failed);
    }

    #[test]
    fn disabling_or_lowering_kills_only_generations_above_the_level() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let read_only = fx.create("read-only").unwrap();
        let full = fx.create("full").unwrap();
        fx.send_with(&read_only, read_only.revision.0, &op())
            .unwrap();
        fx.send_with(&full, full.revision.0, &op()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(fx.threads().iter().all(|t| t.streaming));
        // Lowering to edit stops the full thread only.
        fx.chat.stop_above(fx.scope.workspace, ChatLevel::Edit);
        let start = Instant::now();
        while fx.threads().iter().filter(|t| t.streaming).count() != 1 {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(30));
        }
        let still = fx.threads().into_iter().find(|t| t.streaming).unwrap();
        assert_eq!(still.thread_id, String::from(read_only.thread_id));
        // Disabling stops everything of the workspace.
        fx.chat.stop_above(fx.scope.workspace, ChatLevel::Off);
        fx.wait_idle();
        let audit = fx.audit();
        assert_eq!(audit.matches("\"op\":\"kill\"").count(), 2, "{audit}");
    }

    /// Access off then back on (view → work, unpair → pair again): chat works again at once.
    #[test]
    fn stopping_for_an_access_change_leaves_no_floor() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let full = fx.create("full").unwrap();
        fx.chat.stop_above(fx.scope.workspace, ChatLevel::Off);
        fx.send_with(&full, full.revision.0, &op()).unwrap();
        let start = Instant::now();
        while !fx.threads().iter().any(|t| t.streaming) {
            assert!(start.elapsed() < Duration::from_secs(10), "never started");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    #[test]
    fn rate_limits_per_consumer() {
        let mut limits = Limits::default();
        let t0 = Instant::now();
        for _ in 0..20 {
            assert!(limits.allow("send", "a", t0, SEND_LIMIT));
        }
        assert!(!limits.allow("send", "a", t0, SEND_LIMIT));
        assert!(
            limits.allow("send", "b", t0, SEND_LIMIT),
            "limits are per consumer"
        );
        assert!(limits.allow("send", "a", t0 + Duration::from_secs(61), SEND_LIMIT));
        for _ in 0..30 {
            assert!(limits.allow("create", "a", t0, CREATE_LIMIT));
        }
        assert!(!limits.allow("create", "a", t0 + Duration::from_secs(3599), CREATE_LIMIT));
        assert!(limits.allow("create", "a", t0 + Duration::from_secs(3601), CREATE_LIMIT));
    }

    #[test]
    fn send_rate_limit_is_enforced_end_to_end() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        for _ in 0..20 {
            // Invalid revisions still count as attempts, which is the point of the limit.
            let _ = fx.send_with(&thread, 999, &op());
        }
        let err = fx.send_with(&thread, 999, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    }

    #[test]
    fn subscribe_resumes_with_snapshot_then_deltas_then_message() {
        let script = live(
            r#"printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"one "}}}'
sleep 2
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"two"}}}' '{"type":"result","result":"one two"}'"#,
        );
        let fx = fx(&script, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let mut events = None;
        fx.run_as(
            &fx.grant,
            &fx.scope,
            rpc("chat.subscribe", json!({"threadId":null,"after":null})),
            &mut events,
        )
        .unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        std::thread::sleep(Duration::from_millis(900));
        let mut sub = None;
        let id = String::from(thread.thread_id);
        let after = json!({"threadId":id,"after":{"messageId":"0".repeat(32),"streamSeq":"0"}});
        fx.run_as(&fx.grant, &fx.scope, rpc("chat.subscribe", after), &mut sub)
            .unwrap();
        let sub = sub.unwrap();
        let (mut frames, start) = (Vec::new(), Instant::now());
        while !frames
            .iter()
            .any(|f| matches!(f, ChatStreamFrame::Message { .. }))
        {
            assert!(start.elapsed() < Duration::from_secs(15), "{frames:?}");
            match sub.poll() {
                Some(f) => frames.push(f),
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let ChatStreamFrame::Snapshot {
            text,
            stream_seq,
            last,
            ..
        } = &frames[0]
        else {
            panic!("snapshot first: {frames:?}")
        };
        assert!(*last && text.as_str() == "one ", "{frames:?}");
        let deltas: Vec<_> = frames
            .iter()
            .filter_map(|f| match f {
                ChatStreamFrame::Delta { seq, text, .. } => Some((seq.0, text.as_str().to_owned())),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec![(stream_seq.0 + 1, "two".to_owned())]);
        let ChatStreamFrame::Message { message } = frames.last().unwrap() else {
            panic!()
        };
        assert_eq!(message.content.as_str(), "one two");
        // The thread-wide subscription saw thread frames only (no deltas).
        let mut thread_frames = 0;
        while let Some(f) = events.as_ref().unwrap().poll() {
            assert!(matches!(f, ChatStreamFrame::Thread { .. }), "{f:?}");
            thread_frames += 1;
        }
        assert!(thread_frames > 0);
    }

    #[test]
    fn subscribing_to_a_missing_or_deleted_thread_is_not_found() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let missing = fx.run(rpc(
            "chat.subscribe",
            json!({"threadId":"a".repeat(32),"after":null}),
        ));
        assert_eq!(missing.unwrap_err().code(), ErrorCode::ResourceNotFound);
        let thread = fx.create("read-only").unwrap();
        let id = String::from(thread.thread_id);
        fx.run(rpc("chat.thread.delete", json!({"operationId":op(),"threadId":id,"expectedRevision":thread.revision.0.to_string()}))).unwrap();
        let gone = fx.run(rpc("chat.subscribe", json!({"threadId":id,"after":null})));
        assert_eq!(gone.unwrap_err().code(), ErrorCode::ResourceNotFound);
    }

    #[test]
    fn slow_subscriber_overflows_into_resync_and_dies() {
        let router = Router::default();
        let id = "a".repeat(32);
        let sub = router.subscribe("ws", Some(&id), || None);
        for _ in 0..(QUEUE_FRAMES + 1) {
            router.delta("ws", &id, &"b".repeat(32), "x");
        }
        assert!(matches!(
            sub.poll(),
            Some(ChatStreamFrame::Resync {
                reason: ResyncReason::SubscriberOverflow
            })
        ));
        assert!(sub.poll().is_none() && sub.is_dead());
        // Byte budget: a few large deltas overflow before the frame budget does.
        let sub = router.subscribe("ws", Some(&id), || None);
        let big = "y".repeat(CHAT_STREAM_TEXT_BYTES);
        for _ in 0..100 {
            router.delta("ws", &id, &"b".repeat(32), &big);
        }
        assert!(matches!(sub.poll(), Some(ChatStreamFrame::Resync { .. })));
    }

    #[test]
    fn text_is_split_to_fit_frames_including_json_escaping() {
        use lomi_remote_protocol::decode_chat_frame;
        for text in [
            "é".repeat(20_000),
            "\u{1}".repeat(30_000),
            "a\n\"".repeat(15_000),
        ] {
            let parts = split_text(&text);
            assert_eq!(parts.concat(), text);
            for part in parts {
                let frame = ChatStreamFrame::Delta {
                    message_id: ChatMessageId::try_from("c".repeat(32)).unwrap(),
                    seq: DecimalU64(1),
                    text: ChatStreamText::try_from(part.to_owned()).unwrap(),
                };
                let bytes = serde_json::to_vec(&frame).unwrap();
                assert!(decode_chat_frame(&bytes).is_ok(), "{} bytes", bytes.len());
            }
        }
    }

    #[test]
    fn oversized_messages_are_truncated_on_a_char_boundary() {
        let m = store::ThreadMessage {
            message_id: "d".repeat(32),
            seq: 2,
            role: Role::Assistant,
            content: "é".repeat(CHAT_MESSAGE_CONTENT_BYTES),
            state: MessageState::Completed,
            instance_id: "claude".into(),
            model: "m".into(),
            stream_seq: 3,
            stop_reason: None,
            error: None,
            error_kind: None,
            retry_at_ms: None,
            created_ms: 1,
            attachments: vec![],
            activity: vec![],
            usage: None,
            changes: None,
        };
        let dto = to_message(&m).unwrap();
        assert!(dto.truncated && dto.content.as_str().len() <= CHAT_MESSAGE_CONTENT_BYTES);
        assert!(dto.content.as_str().chars().all(|c| c == 'é'));
        let small = store::ThreadMessage {
            content: "ok".into(),
            ..m
        };
        assert!(!to_message(&small).unwrap().truncated);
    }

    #[test]
    fn audit_rotates_by_line_count() {
        let dir = std::env::temp_dir().join(format!("lomi-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = Audit::new(&dir);
        *audit.lines.lock().unwrap() = Some((AUDIT_MAX_LINES, now_ms()));
        std::fs::write(dir.join("audit.jsonl"), "old\n").unwrap();
        audit.record(&Grant::local(), "ws", json!({"op":"create"}));
        assert!(dir.join("audit.jsonl.1").exists());
        assert_eq!(audit.tail(10).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_racing_a_lowering_is_stopped_after_commit() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let thread = fx.create("full").unwrap();
        let h = fx.chat.handle().unwrap();
        // The lowering lands after the request was gated and committed, before any kill snapshot.
        let hook_chat = fx.chat.handle().unwrap();
        let ws = String::from(fx.scope.workspace);
        *h.ctx.after_send.lock().unwrap() = Some(Arc::new(move || {
            hook_chat.enforce(ws.clone(), ChatLevel::Edit, 5)
        }));
        let err = fx.send_with(&thread, thread.revision.0, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ScopeDenied);
        fx.wait_idle();
        let audit = fx.audit();
        assert!(audit.contains("access revoked during send"), "{audit}");
        // The floor also refuses later requests that still carry a stale level.
        *h.ctx.after_send.lock().unwrap() = None;
        let err = fx.send_with(&thread, 1, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ScopeDenied);
        // A read-only thread is still allowed at the lowered level.
        let ro = fx.create("read-only").unwrap();
        assert!(fx.send_with(&ro, ro.revision.0, &op()).is_ok());
        h.enforce(String::from(fx.scope.workspace), ChatLevel::Off, 5);
        assert_eq!(
            fx.create("read-only").unwrap_err().code(),
            ErrorCode::ScopeDenied
        );
    }

    #[test]
    fn revocation_signals_stop_generations_and_origin_is_recorded() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let a = fx.create("read-only").unwrap();
        let b = fx.create("read-only").unwrap();
        let other = Grant {
            consumer: "consumer-2".into(),
            grant_id: "grant-2".into(),
            ..fx.grant.clone()
        };
        fx.send_with(&a, a.revision.0, &op()).unwrap();
        fx.run_as(&other, &fx.scope, rpc("chat.send", json!({"operationId":op(),"threadId":String::from(b.thread_id),"expectedRevision":b.revision.0.to_string(),"text":"x","attachments":[]})), &mut None).unwrap();
        let h = fx.chat.handle().unwrap();
        assert_eq!(
            h.ctx.router.origin(&String::from(a.thread_id)),
            Some(("consumer-1".into(), "grant-1".into()))
        );
        // A revoked grant stops only its own generations (a disconnect would not call this).
        fx.chat.revoke_origin(None, Some("grant-2"));
        let start = Instant::now();
        while fx.threads().iter().filter(|t| t.streaming).count() != 1 {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(30));
        }
        let audit = fx.audit();
        assert!(audit.contains("\"originGrant\":\"grant-2\""), "{audit}");
        // The store-noted "authorization lost" signal stops everything.
        h.apply(lomi_host_store::ChatRevocations {
            all: true,
            workspaces: vec![],
        });
        fx.wait_idle();
    }

    /// Audit G1-2: a device's generation ends when its pairing access is turned off or the pair
    /// is removed.
    #[test]
    fn a_device_without_pairing_access_loses_its_running_generation() {
        use lomi_host_store::{HostStore, Limits, PairState};
        use lomi_remote_protocol::{
            AccessPreset, DeviceDisplayName, PairAccess, PairId, PairMemberKind, PairPeer, PairSlot,
        };
        use std::os::unix::fs::PermissionsExt;
        let hex_of = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let fx = fx(&BUSY, ChatLevel::Full);
        let dir = std::env::temp_dir().join(format!("g12-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(Mutex::new(
            HostStore::open(&dir.join("host.sqlite3"), Limits::default()).unwrap(),
        ));
        fx.chat
            .set_device_gate(crate::unix::tunnel_service::device_gate(store.clone()));
        let peer = |slot, kind, name: &str| PairPeer {
            slot,
            kind,
            name: DeviceDisplayName::try_from(name.to_owned()).unwrap(),
            last_seen_at: None,
        };
        let pair = |partner: u8, outgoing: Option<PairAccess>| PairState {
            pair_id: PairId::from_bytes([0x61; 16]).unwrap(),
            account_id: [1; 16],
            epoch: 1,
            created_at: 1,
            me: peer(PairSlot::SHARER, PairMemberKind::Desktop, "mac"),
            partner: peer(PairSlot::VIEWER, PairMemberKind::Mobile, "phone"),
            partner_device_id: None,
            partner_device_fingerprint: Some([partner; 32]),
            partner_host_fingerprint: None,
            own_device_fingerprint: None,
            expected_device_confirm: None,
            outgoing,
            pending_access: None,
            incoming: None,
            version: 1,
            mirror_pending: false,
        };
        let work = || PairAccess::preset(AccessPreset::Work);
        let start_as = |n: u8| {
            let g = Grant {
                consumer: hex_of(&[n; 16]),
                grant_id: hex_of(&[n; 32]),
                ..fx.grant.clone()
            };
            let t = fx.create("read-only").unwrap();
            fx.run_as(&g, &fx.scope, rpc("chat.send", json!({"operationId":op(),"threadId":String::from(t.thread_id),"expectedRevision":t.revision.0.to_string(),"text":"x","attachments":[]})), &mut None).unwrap();
        };
        let streaming = || fx.threads().iter().filter(|t| t.streaming).count();
        let settle = |want: usize| {
            let start = Instant::now();
            while streaming() != want {
                assert!(start.elapsed() < Duration::from_secs(10), "want {want}");
                fx.chat.sweep_devices();
                std::thread::sleep(Duration::from_millis(30));
            }
        };
        let save = |p: &PairState| store.lock().unwrap().save_pair_state(p).unwrap();
        save(&pair(7, work()));
        start_as(7);
        start_as(7);
        fx.chat.sweep_devices();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            streaming(),
            2,
            "the partner with access keeps its generations"
        );
        // The owner turns the access off: both stop.
        save(&pair(7, None));
        settle(0);
        // Access back on, then the pair is removed.
        save(&pair(7, work()));
        start_as(7);
        settle(1);
        store.lock().unwrap().clear_pair_state().unwrap();
        settle(0);
        // A device that is not the partner has no generation to keep.
        save(&pair(9, work()));
        start_as(7);
        settle(0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encoded_size_budgets_hold_for_hostile_content() {
        use lomi_remote_protocol::decode_chat_frame;
        let make = |content: String, seq: u64| store::ThreadMessage {
            message_id: format!("{seq:032x}"),
            seq,
            role: Role::Assistant,
            content,
            state: MessageState::Completed,
            instance_id: "claude".into(),
            model: "m".into(),
            stream_seq: 1,
            stop_reason: None,
            error: None,
            error_kind: None,
            retry_at_ms: None,
            created_ms: 1,
            attachments: vec![],
            activity: vec![],
            usage: None,
            changes: None,
        };
        for unit in ["\"", "\n", "\u{1}", "\\", "\u{7f}é"] {
            let m = make(unit.repeat(CHAT_MESSAGE_CONTENT_BYTES), 2);
            let dto = to_message(&m).unwrap();
            assert!(dto.truncated, "{unit:?}");
            let frame = ChatStreamFrame::Message {
                message: dto.clone(),
            };
            let bytes = serde_json::to_vec(&frame).unwrap();
            assert!(
                bytes.len() <= MESSAGE_JSON_BUDGET + 4096,
                "{unit:?} {}",
                bytes.len()
            );
            assert!(decode_chat_frame(&bytes).is_ok(), "{unit:?}");
            // A page of several such messages is trimmed to fit one logical message.
            let mut page: Vec<_> = (0..6)
                .map(|i| to_message(&make(unit.repeat(CHAT_MESSAGE_CONTENT_BYTES), i + 2)).unwrap())
                .collect();
            let trimmed = fit_page(&mut page, 600);
            assert!(trimmed && !page.is_empty());
            let total: usize = page
                .iter()
                .map(|m| serde_json::to_vec(m).unwrap().len())
                .sum();
            assert!(
                total + 600 < lomi_remote_protocol::MAX_MESSAGE_LEN,
                "{unit:?} {total}"
            );
        }
    }

    #[test]
    fn deny_rows_are_coalesced_per_consumer() {
        let dir = std::env::temp_dir().join(format!("lomi-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = Audit::new(&dir);
        let g = grant(ChatLevel::Send);
        for _ in 0..100 {
            audit.record_deny(&g, "ws", json!({"op":"deny","outcome":"x"}));
        }
        assert_eq!(audit.tail(1000).len(), 60);
        // Another consumer has its own budget.
        let g2 = Grant {
            consumer: "c2".into(),
            ..g.clone()
        };
        audit.record_deny(&g2, "ws", json!({"op":"deny","outcome":"x"}));
        assert_eq!(audit.tail(1000).len(), 61);
        // The next window starts with one summary row carrying the dropped count.
        audit
            .denies
            .lock()
            .unwrap()
            .get_mut("consumer-1")
            .unwrap()
            .0 = Instant::now() - Duration::from_secs(61);
        audit.record_deny(&g, "ws", json!({"op":"deny","outcome":"y"}));
        let lines = audit.tail(1000);
        let summary: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("\"summary\":true"))
            .collect();
        assert_eq!(summary.len(), 1);
        assert!(summary[0].contains("\"dropped\":40"), "{}", summary[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failing_audit_write_refuses_create_and_send() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        // Make the audit file unwritable: a directory sits where the log must be.
        let path = fx.dir.join("chat/audit.jsonl");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = fx.create("read-only").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ServiceUnavailable);
        let err = fx.send_with(&thread, thread.revision.0, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ServiceUnavailable);
        assert_eq!(fx.threads().len(), 1, "no thread was created");
        assert!(
            fx.threads().iter().all(|t| !t.streaming),
            "nothing was spawned"
        );
    }

    #[test]
    fn concurrent_provider_requests_share_one_probe() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let h = fx.chat.handle().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    fx.run(rpc("chat.providers", json!({}))).unwrap();
                });
            }
        });
        let probes = h.ctx.refreshes.load(std::sync::atomic::Ordering::Relaxed);
        assert!(probes <= 2, "{probes} probes for 8 callers");
    }

    #[test]
    fn a_panicking_service_restarts_on_the_next_call() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let old = fx.chat.handle().unwrap();
        // A job that panics when invoked takes the runtime future down with it.
        old.jobs
            .send(Box::new(|_| panic!("simulated service panic")))
            .unwrap();
        let start = Instant::now();
        while !old.dead.load(std::sync::atomic::Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(old);
        let thread = fx.create("read-only").unwrap();
        assert_eq!(fx.threads().len(), 1);
        assert_eq!(thread.permissions, P::ReadOnly);
    }

    #[test]
    fn a_delete_replay_never_touches_another_workspaces_thread() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let other = Scope {
            workspace: WorkspaceId::from_bytes([9; 16]).unwrap(),
            ..fx.scope.clone()
        };
        let id = String::from(thread.thread_id);
        let err = fx
            .run_as(
                &fx.grant,
                &other,
                rpc(
                    "chat.thread.delete",
                    json!({"operationId":op(),"threadId":id,"expectedRevision":"0"}),
                ),
                &mut None,
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceNotFound);
        assert_eq!(fx.threads().len(), 1, "the foreign delete deleted nothing");
    }

    #[test]
    fn floors_bound_to_an_older_fence_never_disable_chat() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let h = fx.chat.handle().unwrap();
        let ws = String::from(fx.scope.workspace);
        let thread = fx.create("full").unwrap();
        // Full -> Send -> Full: the Send record (fence 6) is drained after the raise (fence 7).
        h.enforce(ws.clone(), ChatLevel::Send, 6);
        let raised = Scope {
            fence: 7,
            ..fx.scope.clone()
        };
        assert_eq!(
            h.ctx.effective(&ws, &raised),
            ChatLevel::Full,
            "stale floor ignored"
        );
        let sent = fx.run_as(
            &fx.grant,
            &raised,
            rpc(
                "chat.send",
                json!({"operationId":op(),"threadId":String::from(thread.thread_id),
                "expectedRevision":thread.revision.0.to_string(),"text":"x","attachments":[]}),
            ),
            &mut None,
        );
        assert!(sent.is_ok(), "{sent:?}");
        // A request gated before the change (older fence) is still capped by it.
        let older = Scope {
            fence: 5,
            ..fx.scope.clone()
        };
        assert_eq!(h.ctx.effective(&ws, &older), ChatLevel::Send);
        // An older record never overrides a newer floor; equal fences keep the lower level.
        h.enforce(ws.clone(), ChatLevel::Full, 3);
        assert_eq!(h.ctx.effective(&ws, &older), ChatLevel::Send);
        h.enforce(ws.clone(), ChatLevel::Off, 6);
        assert_eq!(h.ctx.effective(&ws, &older), ChatLevel::Off);
        // The owner re-enabling at a newer fence restores access immediately.
        h.enforce(ws.clone(), ChatLevel::Full, 8);
        let newer = Scope {
            fence: 8,
            ..fx.scope.clone()
        };
        assert_eq!(h.ctx.effective(&ws, &newer), ChatLevel::Full);
    }

    #[test]
    fn a_send_committed_after_an_authorization_lock_is_stopped() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let h = fx.chat.handle().unwrap();
        let flag = h.ctx.lock_override.clone();
        // The lock lands after the request was gated, before the post-send recheck.
        *h.ctx.after_send.lock().unwrap() = Some(Arc::new(move || {
            flag.store(true, std::sync::atomic::Ordering::Release)
        }));
        let err = fx.send_with(&thread, thread.revision.0, &op()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ScopeDenied);
        fx.wait_idle();
        // While locked every chat call is refused; clearing the lock restores service.
        assert_eq!(
            fx.create("read-only").unwrap_err().code(),
            ErrorCode::ScopeDenied
        );
        *h.ctx.after_send.lock().unwrap() = None;
        h.ctx
            .lock_override
            .store(false, std::sync::atomic::Ordering::Release);
        assert!(fx.create("read-only").is_ok());
    }

    #[test]
    fn a_failed_audit_rotation_keeps_the_counter_and_retries() {
        let dir = std::env::temp_dir().join(format!("lomi-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = Audit::new(&dir);
        // The rotation target is a non-empty directory, so the rename fails.
        std::fs::create_dir_all(dir.join("audit.jsonl.1/x")).unwrap();
        std::fs::write(dir.join("audit.jsonl"), "old\n").unwrap();
        *audit.lines.lock().unwrap() = Some((AUDIT_MAX_LINES, now_ms()));
        audit.record(&Grant::local(), "ws", json!({"op":"create"}));
        assert!(
            audit.lines.lock().unwrap().unwrap().0 > AUDIT_MAX_LINES,
            "counter kept for a retry"
        );
        std::fs::remove_dir_all(dir.join("audit.jsonl.1")).unwrap();
        audit.record(&Grant::local(), "ws", json!({"op":"create"}));
        assert!(dir.join("audit.jsonl.1").exists());
        assert_eq!(audit.lines.lock().unwrap().unwrap().0, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- attachments (E3) ----------------------------------------------------------------

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n0123456789abcdef";

    impl Fx {
        fn upload(
            &self,
            grant: &Grant,
            thread: &ChatThread,
            name: &str,
            data: &[u8],
        ) -> Result<ChatAttachment, RemoteError> {
            self.chat.attachment_finish(
                grant,
                &self.scope,
                thread.thread_id,
                name.to_owned(),
                data.to_vec(),
            )
        }
        fn send_files(&self, t: &ChatThread, ids: &[ChatAttachmentId]) -> Result<R, RemoteError> {
            self.run(rpc(
                "chat.send",
                json!({"operationId":op(),"threadId":String::from(t.thread_id),
                    "expectedRevision":t.revision.0.to_string(),"text":TEXT,
                    "attachments":ids.iter().map(|i| String::from(*i)).collect::<Vec<_>>()}),
            ))
        }
        fn messages(&self, t: &ChatThread) -> Vec<ChatMessage> {
            match self
                .run(rpc(
                    "chat.thread.get",
                    json!({"threadId":String::from(t.thread_id),"limit":50}),
                ))
                .unwrap()
            {
                R::ChatThreadGet(r) => r.messages.0,
                other => panic!("{other:?}"),
            }
        }
        fn begin(&self, t: &ChatThread, size: u64) -> Result<R, RemoteError> {
            self.run(rpc(
                "chat.attachment.begin",
                json!({"threadId":String::from(t.thread_id),"name":"a.png","size":size.to_string()}),
            ))
        }
    }

    #[test]
    fn an_uploaded_attachment_reaches_the_cli_argv_and_the_prompt() {
        let fx = fx("", ChatLevel::Full);
        let (argv, stdin) = (fx.dir.join("argv.txt"), fx.dir.join("stdin.txt"));
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{}",
                argv.display(),
                live(&format!(
                    "printf '%s\\n' \"$line\" > '{}'\n{REPLY}",
                    stdin.display()
                ))
            ),
        )
        .unwrap();
        let thread = fx.create("read-only").unwrap();
        let file = fx
            .upload(&fx.grant, &thread, "../../etc/pi\u{202E}c.png\u{200B}", PNG)
            .unwrap();
        assert_eq!(file.kind, ChatAttachmentKind::Image);
        assert_eq!(file.mime.as_str(), "image/png");
        assert_eq!(
            file.name.as_str(),
            "pic.png",
            "only the basename is kept, without format characters"
        );
        fx.send_files(&thread, &[file.attachment_id]).unwrap();
        fx.wait_idle();
        let id = String::from(file.attachment_id);
        // the CLI is given this thread's folder, never the one every thread and workspace share
        let shared = fx.dir.join("chat/attachments");
        let folder = fx
            .dir
            .join("chat/attach")
            .join(String::from(thread.thread_id));
        let argv = std::fs::read_to_string(&argv).unwrap();
        assert!(
            argv.contains(&format!("--add-dir={}", folder.display())),
            "{argv}"
        );
        assert!(!argv.contains(&format!("{}", shared.display())), "{argv}");
        let stdin = std::fs::read_to_string(&stdin).unwrap();
        assert!(
            stdin.contains(&format!("{}/{id}.png", folder.display())),
            "{stdin}"
        );
        assert_eq!(
            std::fs::read(shared.join(format!("{id}.png"))).unwrap(),
            PNG
        );
        let linked: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
        assert_eq!(linked.len(), 1, "only this send's file is reachable");
        let user = &fx.messages(&thread)[0];
        assert_eq!(user.attachments.0.len(), 1);
        assert_eq!(user.attachments.0[0].attachment_id, file.attachment_id);
    }

    #[test]
    fn a_type_or_size_the_host_does_not_accept_is_refused_from_the_content() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let refused = |r: Result<ChatAttachment, RemoteError>| {
            assert_eq!(r.unwrap_err().code(), ErrorCode::InvalidArgument)
        };
        // a name that claims an image does not make bytes an image
        refused(fx.upload(&fx.grant, &thread, "a.png", b"\x00\x01\x02 binary"));
        refused(fx.upload(&fx.grant, &thread, "a.txt", &[]));
        refused(fx.upload(&fx.grant, &thread, "a.txt", &vec![b'x'; 512 * 1024 + 1]));
        refused(fx.upload(&fx.grant, &thread, "a.png", &vec![0x89; TRANSFER_MAX + 1]));
        assert!(
            fx.upload(&fx.grant, &thread, "a.txt", b"plain text")
                .is_ok()
        );
        // announced sizes are bounded before any byte is sent
        assert_eq!(
            fx.begin(&thread, 0).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            fx.begin(&thread, TRANSFER_MAX as u64 + 1)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        assert!(fx.begin(&thread, TRANSFER_MAX as u64).is_ok());
    }

    #[test]
    fn only_a_grant_that_may_send_in_the_thread_uploads_and_a_thread_holds_ten() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let edit = fx.create("edit").unwrap();
        let read_only_grant = Grant {
            capabilities: ChatLevel::Send.ceiling().unwrap(),
            ..grant(ChatLevel::Send)
        };
        // a send-level grant may not send to an edit thread, so it may not attach to it either
        for r in [
            fx.run_as(
                &read_only_grant,
                &fx.scope,
                rpc(
                    "chat.attachment.begin",
                    json!({"threadId":String::from(edit.thread_id),"name":"a","size":"3"}),
                ),
                &mut None,
            )
            .map(|_| ()),
            fx.upload(&read_only_grant, &edit, "a.txt", b"abc")
                .map(|_| ()),
        ] {
            assert_eq!(r.unwrap_err().code(), ErrorCode::ScopeDenied);
        }
        let thread = fx.create("read-only").unwrap();
        for _ in 0..CHAT_ATTACHMENTS_MAX {
            fx.upload(&fx.grant, &thread, "a.txt", b"abc").unwrap();
        }
        assert_eq!(
            fx.upload(&fx.grant, &thread, "a.txt", b"abc")
                .unwrap_err()
                .code(),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(
            fx.begin(&thread, 3).unwrap_err().code(),
            ErrorCode::ResourceExhausted
        );
    }

    #[test]
    fn an_attachment_is_only_usable_in_its_own_thread() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let (mine, other) = (
            fx.create("read-only").unwrap(),
            fx.create("read-only").unwrap(),
        );
        let file = fx.upload(&fx.grant, &mine, "a.txt", b"abc").unwrap();
        let ghost = ChatAttachmentId::try_from("ab".repeat(16)).unwrap();
        for (thread, ids) in [(&other, vec![file.attachment_id]), (&mine, vec![ghost])] {
            assert_eq!(
                fx.send_files(thread, &ids).unwrap_err().code(),
                ErrorCode::InvalidArgument
            );
        }
        // the same id twice, and more than ten ids, never reach the store's own limits
        assert!(
            fx.send_files(&mine, &[file.attachment_id, file.attachment_id])
                .is_err()
        );
        assert!(fx.send_files(&mine, &[file.attachment_id]).is_ok());
        // a workspace sees only its own threads: the same id from another workspace finds nothing
        let elsewhere = Scope {
            workspace: WorkspaceId::from_bytes([8; 16]).unwrap(),
            ..fx.scope.clone()
        };
        let r = fx.run_as(
            &fx.grant,
            &elsewhere,
            rpc(
                "chat.attachment.begin",
                json!({"threadId":String::from(mine.thread_id),"name":"a","size":"3"}),
            ),
            &mut None,
        );
        assert_eq!(r.unwrap_err().code(), ErrorCode::ResourceNotFound);
    }

    #[test]
    fn a_send_without_files_never_gets_the_shared_folder() {
        let fx = fx("", ChatLevel::Full);
        let argv = fx.dir.join("argv.txt");
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{}",
                argv.display(),
                *HELLO
            ),
        )
        .unwrap();
        let thread = fx.create("read-only").unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        // The warm process always gets this thread's folder, so later files need no restart.
        let argv = std::fs::read_to_string(&argv).unwrap();
        let own = fx
            .dir
            .join("chat/attach")
            .join(String::from(thread.thread_id));
        let dirs: Vec<_> = argv
            .lines()
            .filter(|l| l.starts_with("--add-dir"))
            .collect();
        // The project root follows only so the CLI loads its instruction files (CLAUDE.md).
        assert_eq!(
            dirs,
            [
                format!("--add-dir={}", own.display()),
                format!("--add-dir={}", fx.scope.root.display())
            ],
            "{argv}"
        );
    }

    #[test]
    fn the_attachment_storage_has_a_ceiling_that_refuses_with_a_clear_code() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        fx.chat
            .handle()
            .unwrap()
            .ctx
            .attach_cap
            .store(10, std::sync::atomic::Ordering::Relaxed);
        fx.upload(&fx.grant, &thread, "a.txt", b"123456").unwrap();
        let full = |r: Result<_, RemoteError>| match r {
            Err(e) => assert_eq!(e.code(), ErrorCode::ResourceExhausted),
            Ok(_) => panic!("accepted past the ceiling"),
        };
        full(
            fx.upload(&fx.grant, &thread, "b.txt", b"123456")
                .map(|_| ()),
        );
        full(fx.begin(&thread, 5).map(|_| ()));
        assert!(fx.begin(&thread, 4).is_ok(), "what still fits is announced");
        // a sent attachment counts until its thread is deleted
        let files = fx.threads();
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn uploads_survive_a_restart_and_stay_bound_to_their_thread() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let (mine, other) = (
            fx.create("read-only").unwrap(),
            fx.create("read-only").unwrap(),
        );
        let file = fx.upload(&fx.grant, &mine, "a.txt", b"abc").unwrap();
        // the service ends and a new one opens the same storage
        if let Some(h) = fx.chat.handle.lock().unwrap().take() {
            h.ctx.engine.kill_cli_groups();
        }
        let start = Instant::now();
        while fx.chat.local_threads(fx.scope.workspace).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "storage never freed"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            fx.send_files(&other, &[file.attachment_id])
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        assert!(fx.send_files(&mine, &[file.attachment_id]).is_ok());
    }

    #[test]
    fn deleting_a_thread_deletes_its_attachment_files() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let sent = fx.upload(&fx.grant, &thread, "a.txt", b"sent").unwrap();
        fx.send_files(&thread, &[sent.attachment_id]).unwrap();
        fx.wait_idle();
        let unsent = fx.upload(&fx.grant, &thread, "b.txt", b"unsent").unwrap();
        let folder = fx.dir.join("chat/attachments");
        let files = || std::fs::read_dir(&folder).map_or(0, |d| d.count());
        assert_eq!(files(), 2);
        let current = fx
            .threads()
            .into_iter()
            .find(|t| t.thread_id == String::from(thread.thread_id))
            .unwrap();
        fx.run(rpc(
            "chat.thread.delete",
            json!({"operationId":op(),"threadId":String::from(thread.thread_id),
                "expectedRevision":current.revision.to_string()}),
        ))
        .unwrap();
        assert_eq!(
            files(),
            0,
            "the sent file and the unsent upload are both gone"
        );
        let _ = unsent;
    }

    // ---- API providers (E4) --------------------------------------------------------------

    const KEY: &str = "SENTINEL-API-KEY-9f3a77";

    /// A loopback provider answering every request with `status` and `reply`; returns its port
    /// and the raw requests it saw.
    fn provider(
        status: u16,
        content_type: &'static str,
        reply: String,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        if n == 0 { break } else { continue }
                    };
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= length || n == 0 {
                        break;
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (port, seen)
    }
    const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\ndata: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";

    fn with_provider(port: u16) -> Fx {
        let mut fx = fx(&HELLO, ChatLevel::Full);
        let mut settings = settings::ChatSettings::default();
        settings.api_providers.push(settings::ApiProvider {
            instance_id: "mock".into(),
            kind: ApiKind::Openai,
            label: "Mock".into(),
            accent_color: None,
            enabled: true,
            base_url: format!("http://127.0.0.1:{port}/v1"),
            headers: vec![],
            models: vec![settings::ModelEntry {
                id: "gpt-test".into(),
                source: settings::ModelSource::Manual,
                enabled: true,
                favorite: false,
            }],
            api_key_set: true,
        });
        std::fs::create_dir_all(fx.dir.join("chat")).unwrap();
        std::fs::write(
            fx.dir.join("chat/settings.json"),
            serde_json::to_vec(&settings).unwrap(),
        )
        .unwrap();
        let keys: KeyReader =
            Arc::new(|id| Ok((id == "mock").then(|| Zeroizing::new(KEY.to_owned()))));
        fx.chat.keys = Some(keys);
        fx
    }
    fn create_api(fx: &Fx, perms: &str) -> Result<ChatThread, RemoteError> {
        match fx.run(rpc(
            "chat.thread.create",
            json!({"operationId":op(),"providerId":"mock","model":"gpt-test","effort":null,
                "permissions":perms,"workspaceMode":"project","title":null}),
        ))? {
            R::ChatThreadCreate(r) => Ok(r.thread),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_api_provider_streams_through_the_host_and_its_key_goes_nowhere_else() {
        let (port, seen) = provider(200, "text/event-stream", SSE.into());
        let fx = with_provider(port);
        let listed = fx
            .run(rpc("chat.providers", json!({})))
            .map(|r| serde_json::to_string(&r).unwrap())
            .unwrap();
        assert!(listed.contains("\"providerId\":\"mock\"") && listed.contains("\"kind\":\"api\""));
        // an API thread runs no tools: only read-only is offered
        assert_eq!(
            create_api(&fx, "edit").unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        let thread = create_api(&fx, "read-only").unwrap();
        assert_eq!(thread.kind, ChatKind::Api);
        let sent = fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        let messages = fx.messages(&thread);
        let reply = messages
            .iter()
            .find(|m| m.role == ChatRole::Assistant)
            .unwrap();
        assert_eq!(reply.content.as_str(), "hello");
        assert_eq!(reply.state, ChatMessageState::Completed);
        let request = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(
            request.starts_with("post /v1/chat/completions "),
            "{request}"
        );
        assert!(request.contains(&format!(
            "authorization: bearer {}",
            KEY.to_ascii_lowercase()
        )));
        assert!(
            request.contains("\"stream\":true") && request.contains(&TEXT.to_ascii_lowercase())
        );
        let everywhere = format!(
            "{listed}{}{}{}",
            serde_json::to_string(&sent).unwrap(),
            serde_json::to_string(&messages).unwrap(),
            fx.audit()
        );
        assert!(!everywhere.contains(KEY), "the key left the Host's request");
    }

    #[test]
    fn a_provider_error_that_echoes_the_key_is_redacted() {
        let body = format!(r#"{{"error":{{"message":"invalid key {KEY} for this project"}}}}"#);
        let (port, _) = provider(400, "application/json", body);
        let fx = with_provider(port);
        let thread = create_api(&fx, "read-only").unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        let messages = fx.messages(&thread);
        let reply = messages
            .iter()
            .find(|m| m.role == ChatRole::Assistant)
            .unwrap();
        assert_eq!(reply.state, ChatMessageState::Failed);
        let shown = serde_json::to_string(&messages).unwrap() + &fx.audit();
        assert!(
            shown.contains("redacted") && !shown.contains(KEY),
            "{shown}"
        );
    }

    #[test]
    fn an_api_provider_without_a_stored_key_cannot_send() {
        let (port, seen) = provider(200, "text/event-stream", SSE.into());
        let mut fx = with_provider(port);
        fx.chat.keys = Some(Arc::new(|_| Ok(None)));
        let thread = create_api(&fx, "read-only").unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        fx.wait_idle();
        assert!(seen.lock().unwrap().is_empty(), "no request without a key");
        let messages = fx.messages(&thread);
        assert_eq!(messages.last().unwrap().state, ChatMessageState::Failed);
    }

    // ---- parity (stage A) -------------------------------------------------------------

    /// A Claude one-shot that rewrites `a.txt` and streams the recorded tool fixture (init with
    /// two `/` commands, reasoning, tool calls, usage, a session id).
    fn edit_fx() -> Fx {
        // The warm process reports its commands in the reply to `initialize`.
        let script = live("printf 'new\\n' > a.txt\ncat \"$(dirname \"$0\")/stream.jsonl\"")
            .replacen(
                "read -r init\n",
                r#"read -r init
printf '%s\n' '{"type":"control_response","response":{"subtype":"success","request_id":"lomi-1","response":{"commands":[{"name":"compact"},{"name":"review"}]}}}'
"#,
                1,
            );
        let fx = fx(&script, ChatLevel::Full);
        let stream = include_str!("../../../lomi-chat/src/fixtures/claude-tools.jsonl").replace(
            "\"slash_commands\": []",
            "\"slash_commands\": [\"compact\", \"review\"]",
        );
        std::fs::write(fx.dir.join("bin/stream.jsonl"), stream).unwrap();
        std::fs::write(fx.scope.root.join("a.txt"), "old\n").unwrap();
        fx
    }
    fn tid(t: &ChatThread) -> String {
        String::from(t.thread_id)
    }
    fn reader() -> Grant {
        Grant {
            capabilities: CapabilitySet::try_from(vec![
                Capability::WorkspaceRead,
                Capability::ChatRead,
            ])
            .unwrap(),
            ..grant(ChatLevel::Full)
        }
    }

    #[test]
    fn an_edit_turn_streams_activity_and_its_changes_diff_and_undo() {
        let fx = edit_fx();
        let thread = fx.create("edit").unwrap();
        let mut sub = None;
        fx.run_as(
            &fx.grant,
            &fx.scope,
            rpc(
                "chat.subscribe",
                json!({"threadId":tid(&thread),"after":null}),
            ),
            &mut sub,
        )
        .unwrap();
        fx.send_with(&thread, thread.revision.0, &op()).unwrap();
        let (mut frames, start) = (Vec::new(), Instant::now());
        while !frames
            .iter()
            .any(|f| matches!(f, ChatStreamFrame::Message { .. }))
        {
            assert!(start.elapsed() < Duration::from_secs(15), "{frames:?}");
            match sub.as_ref().unwrap().poll() {
                Some(f) => frames.push(f),
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        fx.wait_idle();
        let edits = frames
            .iter()
            .filter(|f| matches!(f, ChatStreamFrame::Activity { activity, .. } if activity.kind == ChatActivityKind::Edit))
            .count();
        assert!(edits > 0, "{frames:?}");
        let messages = fx.messages(&thread);
        let reply = messages.last().unwrap();
        assert_eq!(reply.state, ChatMessageState::Completed);
        assert!(
            reply
                .activity
                .0
                .iter()
                .any(|a| a.kind == ChatActivityKind::Read)
        );
        assert!(reply.usage.is_some() && !reply.truncated);
        let changes = reply
            .changes
            .as_ref()
            .expect("the checkpoint recorded the edit");
        assert_eq!(changes.files.0.len(), 1);
        assert_eq!(changes.files.0[0].path.as_str(), "a.txt");
        assert_eq!(changes.files.0[0].status, ChatChangeStatus::Modified);

        let (t, m) = (tid(&thread), String::from(reply.message_id));
        let diff = |path: &str, message: &str| {
            fx.run_as(
                &reader(),
                &fx.scope,
                rpc(
                    "chat.turn.diff",
                    json!({"threadId":t,"messageId":message,"path":path}),
                ),
                &mut None,
            )
        };
        let R::ChatTurnDiff(d) = diff("a.txt", &m).unwrap() else {
            panic!()
        };
        assert!(d.diff.as_str().contains("-old") && d.diff.as_str().contains("+new"));
        assert!(!d.truncated);
        assert_eq!(
            diff("b.txt", &m).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        let user = String::from(messages[0].message_id);
        assert_eq!(
            diff("a.txt", &user).unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );

        let undo = |g: &Grant| {
            fx.run_as(
                g,
                &fx.scope,
                rpc(
                    "chat.turn.undo",
                    json!({"threadId":t,"messageId":m,"paths":null}),
                ),
                &mut None,
            )
        };
        assert_eq!(undo(&reader()).unwrap_err().code(), ErrorCode::ScopeDenied);
        assert_eq!(
            std::fs::read_to_string(fx.scope.root.join("a.txt")).unwrap(),
            "new\n"
        );
        let R::ChatTurnUndo(u) = undo(&fx.grant).unwrap() else {
            panic!()
        };
        assert_eq!(
            u.restored
                .0
                .iter()
                .map(ChatPath::as_str)
                .collect::<Vec<_>>(),
            ["a.txt"]
        );
        assert!(u.thread.revision.0 > thread.revision.0);
        assert_eq!(
            std::fs::read_to_string(fx.scope.root.join("a.txt")).unwrap(),
            "old\n"
        );
        assert!(
            fx.messages(&thread)
                .last()
                .unwrap()
                .changes
                .as_ref()
                .unwrap()
                .undone
        );
        assert_eq!(
            undo(&fx.grant).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );

        // The one-shot's init line fills the `/` list, for the thread and for new chats.
        for params in [
            json!({"threadId":t,"providerId":"claude"}),
            json!({"threadId":null,"providerId":"claude"}),
        ] {
            let start = Instant::now();
            loop {
                let R::ChatThreadCommands(c) = fx
                    .run_as(
                        &reader(),
                        &fx.scope,
                        rpc("chat.thread.commands", params.clone()),
                        &mut None,
                    )
                    .unwrap()
                else {
                    panic!()
                };
                let names: Vec<_> = c
                    .commands
                    .0
                    .iter()
                    .map(|c| c.name.as_str().to_owned())
                    .collect();
                if names == ["compact", "review"] {
                    break;
                }
                // The per-project cache is written off the turn's thread.
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "{params} {names:?}"
                );
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        std::fs::create_dir_all(fx.scope.root.join("src")).unwrap();
        std::fs::write(fx.scope.root.join("src/m.rs"), "x").unwrap();
        let R::ChatThreadFiles(f) = fx
            .run(rpc("chat.thread.files", json!({"threadId":t})))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            f.files.0.iter().map(ChatPath::as_str).collect::<Vec<_>>(),
            ["a.txt", "src/m.rs"]
        );
        assert!(!f.truncated);
    }

    #[test]
    fn rewind_returns_the_message_with_fresh_uploads_and_refuses_unsafe_cases() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let file = fx.upload(&fx.grant, &thread, "a.txt", b"abc").unwrap();
        fx.send_files(&thread, &[file.attachment_id]).unwrap();
        fx.wait_idle();
        let messages = fx.messages(&thread);
        let current = fx.threads()[0].revision;
        let (t, user, reply) = (
            tid(&thread),
            String::from(messages[0].message_id),
            String::from(messages[1].message_id),
        );
        let rewind = |g: &Grant, scope: &Scope, message: &str, rev: u64| {
            fx.run_as(
                g,
                scope,
                rpc(
                    "chat.thread.rewind",
                    json!({"threadId":t,"messageId":message,"expectedRevision":rev.to_string(),"restoreFiles":true}),
                ),
                &mut None,
            )
        };
        let code = |r: Result<RpcResult, RemoteError>| r.unwrap_err().code();
        assert_eq!(
            code(rewind(&reader(), &fx.scope, &user, current)),
            ErrorCode::ScopeDenied
        );
        assert_eq!(
            code(rewind(&fx.grant, &fx.scope, &user, current - 1)),
            ErrorCode::RevisionConflict
        );
        assert_eq!(
            code(rewind(&fx.grant, &fx.scope, &reply, current)),
            ErrorCode::ResourceNotFound
        );
        let other = Scope {
            workspace: WorkspaceId::from_bytes([9; 16]).unwrap(),
            ..fx.scope.clone()
        };
        assert_eq!(
            code(rewind(&fx.grant, &other, &user, current)),
            ErrorCode::ResourceNotFound
        );
        assert_eq!(fx.messages(&thread).len(), 2, "nothing was removed");

        let R::ChatThreadRewind(r) = rewind(&fx.grant, &fx.scope, &user, current).unwrap() else {
            panic!()
        };
        assert_eq!(r.text.as_str(), TEXT);
        assert_eq!(r.context, ChatRewindContext::Fresh);
        assert_eq!(r.attachments.0.len(), 1);
        assert_ne!(r.attachments.0[0].attachment_id, file.attachment_id);
        assert!(fx.messages(&thread).is_empty());
        // The copy is an unsent upload of this thread: the edited message sends it.
        let edited = ChatThread {
            revision: r.thread.revision,
            ..thread.clone()
        };
        fx.send_files(&edited, &[r.attachments.0[0].attachment_id])
            .unwrap();
        fx.wait_idle();

        // While a reply runs nothing is removed.
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\n{}",
                live("sleep 3\nprintf '%s\\n' '{\"type\":\"result\",\"result\":\"late\"}'")
            ),
        )
        .unwrap();
        // The warm process would still run the old script.
        fx.chat.running().unwrap().ctx.engine.forget_session(&t);
        let rev = fx.threads()[0].revision;
        let running = ChatThread {
            revision: DecimalU64(rev),
            ..thread.clone()
        };
        fx.send_with(&running, rev, &op()).unwrap();
        let now = fx.threads()[0].revision;
        let first = String::from(fx.messages(&thread)[0].message_id);
        assert_eq!(
            code(rewind(&fx.grant, &fx.scope, &first, now)),
            ErrorCode::ChatBusy
        );
        fx.run(rpc("chat.stop", json!({"threadId":t}))).unwrap();
    }

    #[test]
    fn a_cli_thread_moves_to_another_cli_and_replays_the_chat() {
        let mut fx = fx(&HELLO, ChatLevel::Full);
        let bin = fx.dir.join("bin/claude");
        fx.chat = Chat {
            root: Some(fx.dir.join("chat")),
            keys: None,
            shared: None,
            resolve: Some(Arc::new(move |cli| {
                matches!(cli, "claude" | "codex").then(|| bin.clone())
            })),
            gate: DeviceGateSlot::default(),
            handle: Mutex::new(None),
        };
        let thread = fx.create("read-only").unwrap();
        let engine = fx.chat.handle().unwrap().ctx.engine.clone();
        engine
            .with(|i| i.store.set_native_session(&tid(&thread), Some("sess")))
            .unwrap();
        let update = |provider: &str, rev: u64, op_id: &str| {
            fx.run(rpc(
                "chat.thread.update",
                json!({"operationId":op_id,"threadId":tid(&thread),"expectedRevision":rev.to_string(),
                    "providerId":provider,"model":"m"}),
            ))
        };
        assert_eq!(
            update("nope", thread.revision.0, &op()).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        let id = op();
        let R::ChatThreadUpdate(moved) = update("codex", thread.revision.0, &id).unwrap() else {
            panic!()
        };
        assert_eq!(moved.thread.provider_id.as_str(), "codex");
        let (session, pending) = engine
            .with(|i| {
                Ok((
                    i.store.native_session(&tid(&thread))?,
                    i.store.pending_rewind(&tid(&thread))?,
                ))
            })
            .unwrap();
        assert_eq!(session, None, "the old CLI's session is not resumed");
        assert_eq!(pending, Some(store::PendingRewind::Replay));
        // A replay returns the same thread and changes nothing.
        let R::ChatThreadUpdate(again) = update("codex", thread.revision.0, &id).unwrap() else {
            panic!()
        };
        assert_eq!(again.thread, moved.thread);
    }

    #[test]
    fn every_parity_method_is_scoped_to_the_grant_workspace() {
        let fx = fx(&HELLO, ChatLevel::Full);
        let thread = fx.create("read-only").unwrap();
        let other = Scope {
            workspace: WorkspaceId::from_bytes([9; 16]).unwrap(),
            ..fx.scope.clone()
        };
        let (t, m) = (tid(&thread), "0".repeat(32));
        for (method, params) in [
            (
                "chat.turn.diff",
                json!({"threadId":t,"messageId":m,"path":"a"}),
            ),
            (
                "chat.turn.undo",
                json!({"threadId":t,"messageId":m,"paths":null}),
            ),
            (
                "chat.thread.commands",
                json!({"threadId":t,"providerId":"claude"}),
            ),
            ("chat.thread.files", json!({"threadId":t})),
            (
                "chat.thread.update",
                json!({"operationId":op(),"threadId":t,"expectedRevision":"1","providerId":"claude"}),
            ),
        ] {
            let err = fx
                .run_as(&fx.grant, &other, rpc(method, params), &mut None)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ResourceNotFound, "{method}");
        }
    }

    #[test]
    fn activity_and_changes_are_cut_to_fit_one_message() {
        let huge = "\u{1}".repeat(store::DIFF_CAP);
        let activity: Vec<_> = (0..store::MAX_ACTIVITIES)
            .map(|i| store::Activity {
                id: format!("t{i}"),
                kind: store::ActivityKind::Edit,
                title: "\u{1}".repeat(4096),
                status: store::ActivityStatus::Completed,
                at: 0,
                detail: Some("\u{1}".repeat(store::DETAIL_CAP)),
                diff: Some(store::ActivityDiff {
                    path: "a".into(),
                    before: Some(huge.clone()),
                    after: huge.clone(),
                }),
                approval: None,
                question: None,
            })
            .collect();
        let files = (0..2000)
            .map(|i| lomi_chat::checkpoint::FileChange {
                path: format!("{}{i}", "\u{1}x".repeat(500)),
                status: ChangeStatus::Added,
                additions: 1,
                deletions: 0,
                binary: false,
                agent: false,
                undone: false,
            })
            .collect();
        let message = store::ThreadMessage {
            message_id: "0".repeat(32),
            seq: 1,
            role: Role::Assistant,
            content: "\u{1}".repeat(store::MAX_CONTEXT),
            state: MessageState::Completed,
            instance_id: "claude".into(),
            model: "m".into(),
            stream_seq: 1,
            stop_reason: None,
            error: None,
            error_kind: None,
            retry_at_ms: None,
            created_ms: 1,
            attachments: Vec::new(),
            activity,
            usage: None,
            changes: Some(store::TurnChanges {
                files,
                undone: false,
            }),
        };
        let dto = to_message(&message).unwrap();
        assert!(dto.truncated);
        assert!(serde_json::to_vec(&dto).unwrap().len() <= MESSAGE_JSON_BUDGET + 1024);
        let frame = ChatStreamFrame::Message { message: dto };
        assert!(serde_json::to_vec(&frame).unwrap().len() < lomi_remote_protocol::MAX_MESSAGE_LEN);
    }

    // ---- warm processes (stage B: one long-lived CLI process per thread) ----

    const DELTA_FN: &str = r#"
delta() {
  printf '%s\n' "{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"$1\"}}}"
}
result() {
  printf '%s\n' '{"type":"result","result":"x"}'
}
"#;
    /// Replies with its own pid, so a reply tells which process answered.
    fn pid_fx(level: ChatLevel) -> Fx {
        fx(
            &format!("{DELTA_FN}{}", live("delta \"pid $$\"\nresult")),
            level,
        )
    }

    impl Fx {
        fn engine(&self) -> Engine {
            self.chat.running().unwrap().ctx.engine.clone()
        }
        fn send_now(&self, t: &ChatThread) -> Result<R, RemoteError> {
            let id = tid(t);
            let rev = self
                .threads()
                .into_iter()
                .find(|x| x.thread_id == id)
                .unwrap()
                .revision;
            self.send_with(t, rev, &op())
        }
        fn reply(&self, t: &ChatThread) -> ChatMessage {
            self.messages(t).pop().unwrap()
        }
        fn warm(&self) -> Vec<String> {
            self.engine().warm_threads()
        }
        fn watch(&self, t: &ChatThread) -> ChatSub {
            let mut sub = None;
            self.run_as(
                &self.grant,
                &self.scope,
                rpc("chat.subscribe", json!({"threadId":tid(t),"after":null})),
                &mut sub,
            )
            .unwrap();
            sub.unwrap()
        }
        fn call(&self, method: &str, params: serde_json::Value) -> Result<R, RemoteError> {
            self.run(rpc(method, params))
        }
    }
    /// Polls `sub` until a frame matches; returns it.
    fn frame_until(
        sub: &ChatSub,
        what: &str,
        f: impl Fn(&ChatStreamFrame) -> bool,
    ) -> ChatStreamFrame {
        let start = Instant::now();
        loop {
            match sub.poll() {
                Some(frame) if f(&frame) => return frame,
                Some(_) => {}
                None => {
                    assert!(start.elapsed() < Duration::from_secs(10), "no {what}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
    fn pending_activity(sub: &ChatSub) -> ChatActivity {
        let ChatStreamFrame::Activity { activity, .. } = frame_until(sub, "prompt", |f| {
            matches!(f, ChatStreamFrame::Activity { activity, .. }
                if activity.approval.as_ref().is_some_and(|a| a.state == ChatApprovalState::Pending)
                    || activity.question.as_ref().is_some_and(|q| q.state == ChatQuestionState::Pending))
        }) else {
            unreachable!()
        };
        activity
    }
    fn wait_state(sub: &ChatSub, state: ChatRunState) {
        frame_until(
            sub,
            "run state",
            |f| matches!(f, ChatStreamFrame::Thread { thread } if thread.run_state == state),
        );
    }
    fn alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid.trim()])
            .status()
            .is_ok_and(|s| s.success())
    }

    /// SIGKILL is delivered at once but the process stays visible to `kill -0` until its
    /// parent reaps it, so "gone" means: confirmed exit within a deadline.
    fn gone(pid: &str) -> bool {
        let start = Instant::now();
        while alive(pid) {
            if start.elapsed() > Duration::from_secs(5) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    #[test]
    fn a_thread_keeps_one_warm_process_until_idle_delete_or_shutdown() {
        let fx = pid_fx(ChatLevel::Full);
        let t = fx.create("read-only").unwrap();
        fx.send_now(&t).unwrap();
        fx.wait_idle();
        let first = fx.reply(&t).content.as_str().to_owned();
        fx.send_now(&t).unwrap();
        fx.wait_idle();
        assert_eq!(
            fx.reply(&t).content.as_str(),
            first,
            "the second send reuses the process"
        );
        assert_eq!(fx.warm(), [tid(&t)]);
        // The idle reaper kills it; the next send starts (and resumes) a new one.
        fx.engine().reap_idle(Duration::ZERO);
        assert!(fx.warm().is_empty());
        assert!(gone(first.trim_start_matches("pid ")));
        fx.send_now(&t).unwrap();
        fx.wait_idle();
        let second = fx.reply(&t).content.as_str().to_owned();
        assert_ne!(second, first);
        // Deleting the thread kills its process.
        let rev = fx.threads()[0].revision;
        fx.call(
            "chat.thread.delete",
            json!({"operationId":op(),"threadId":tid(&t),"expectedRevision":rev.to_string()}),
        )
        .unwrap();
        assert!(fx.warm().is_empty());
        assert!(gone(second.trim_start_matches("pid ")));
        // Host shutdown kills every warm process.
        let u = fx.create("read-only").unwrap();
        fx.send_now(&u).unwrap();
        fx.wait_idle();
        let pid = fx
            .reply(&u)
            .content
            .as_str()
            .trim_start_matches("pid ")
            .to_owned();
        assert!(alive(&pid));
        fx.chat.shutdown();
        let start = Instant::now();
        while alive(&pid) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "survived the Host"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn read_only_and_edit_threads_get_the_desktop_prompting_argv() {
        let fx = fx("", ChatLevel::Full);
        let out = fx.dir.join("argv.txt");
        std::fs::write(
            fx.dir.join("bin/claude"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n{}",
                out.display(),
                *HELLO
            ),
        )
        .unwrap();
        let has = |argv: &str, pair: [&str; 2]| {
            argv.lines()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w == pair)
        };
        let t = fx.create("read-only").unwrap();
        fx.send_now(&t).unwrap();
        fx.wait_idle();
        let argv = std::fs::read_to_string(&out).unwrap();
        for pair in [
            ["--input-format", "stream-json"],
            ["--permission-prompt-tool", "stdio"],
            ["--permission-mode", "plan"],
            [
                "--disallowedTools",
                "Bash,Edit,MultiEdit,Write,NotebookEdit",
            ],
        ] {
            assert!(has(&argv, pair), "{pair:?} {argv}");
        }
        assert!(argv.contains("--restricted") && argv.contains("--strict-mcp-config"));
        std::fs::remove_file(&out).unwrap();
        let e = fx.create("edit").unwrap();
        fx.send_now(&e).unwrap();
        fx.wait_idle();
        let argv = std::fs::read_to_string(&out).unwrap();
        // Edits are accepted; anything else asks through `chat.respond`.
        assert!(has(&argv, ["--permission-mode", "acceptEdits"]), "{argv}");
        assert!(has(&argv, ["--permission-prompt-tool", "stdio"]), "{argv}");
        assert!(!argv.contains("bypassPermissions") && !argv.contains("--restricted"));
    }

    #[test]
    fn steer_joins_the_running_turn_and_is_refused_without_one() {
        let body = format!(
            r#"{DELTA_FN}read -r init
read -r first
delta one
read -r steer
printf '%s\n' "$steer" > "$(dirname "$0")/steer.txt"
printf '%s\n' '{{"type":"user","isReplay":true,"message":{{"role":"user","content":"more"}}}}'
delta two
result
read -r never
"#
        );
        let fx = fx(&body, ChatLevel::Full);
        let t = fx.create("read-only").unwrap();
        let sub = fx.watch(&t);
        fx.send_now(&t).unwrap();
        frame_until(&sub, "delta", |f| {
            matches!(f, ChatStreamFrame::Delta { .. })
        });
        let steer = |g: &Grant, text: &str| {
            fx.run_as(
                g,
                &fx.scope,
                rpc("chat.steer", json!({"threadId":tid(&t),"text":text})),
                &mut None,
            )
        };
        assert_eq!(
            steer(&reader(), "x").unwrap_err().code(),
            ErrorCode::ScopeDenied
        );
        assert!(matches!(steer(&fx.grant, TEXT).unwrap(), R::ChatSteer(_)));
        fx.wait_idle();
        let reply = fx.reply(&t);
        assert_eq!(reply.content.as_str(), "one\n\ntwo");
        assert_eq!(reply.activity.0[0].kind, ChatActivityKind::Notice);
        let line = std::fs::read_to_string(fx.dir.join("bin/steer.txt")).unwrap();
        assert!(
            line.contains(r#""type":"user""#) && line.contains(TEXT),
            "{line}"
        );
        // No turn: the client sends it as the next message instead.
        assert_eq!(
            steer(&fx.grant, "late").unwrap_err().code(),
            ErrorCode::UnsupportedCapability
        );
        let audit = fx.audit();
        assert!(audit.contains(r#""op":"steer""#) && !audit.contains(TEXT));
    }

    const ASK: &str = r#"
*'"type":"user"'*)
printf '%s\n' '{"type":"control_request","request_id":"Q1","request":{"subtype":"can_use_tool","tool_name":"AskUserQuestion","input":{"questions":[{"question":"Which color?","header":"Color","options":[{"label":"Red","description":"Pick red"},{"label":"Green","description":""}],"multiSelect":false}]},"tool_use_id":"toolu_Q"}}'
read -r answer
printf '%s\n' "$answer" > "$(dirname "$0")/answer.txt"
delta done
result
;;"#;

    #[test]
    fn a_question_waits_and_is_answered_with_asked_ids_only() {
        let body = format!(
            "{DELTA_FN}read -r init\nwhile read -r line; do case \"$line\" in{ASK}\nesac; done\n"
        );
        let fx = fx(&body, ChatLevel::Full);
        let t = fx.create("read-only").unwrap();
        let sub = fx.watch(&t);
        fx.send_now(&t).unwrap();
        let activity = pending_activity(&sub);
        let q = activity.question.unwrap();
        assert_eq!(q.request_id.as_str(), "Q1");
        let item = &q.items.0[0];
        assert_eq!(
            (
                item.id.as_str(),
                item.header.as_str(),
                item.options.0[1].label.as_str()
            ),
            ("Which color?", "Color", "Green")
        );
        wait_state(&sub, ChatRunState::Waiting);
        let listed = match fx
            .call("chat.threads.list", json!({"cursor":null,"limit":50}))
            .unwrap()
        {
            R::ChatThreadsList(r) => r.threads.0,
            other => panic!("{other:?}"),
        };
        assert_eq!(listed[0].run_state, ChatRunState::Waiting);
        let answer = |g: &Grant, id: &str, answers: serde_json::Value| {
            fx.run_as(
                g,
                &fx.scope,
                rpc(
                    "chat.answer",
                    json!({"threadId":tid(&t),"requestId":id,"answers":answers}),
                ),
                &mut None,
            )
        };
        let green = json!([{"id":"Which color?","values":["Green"]}]);
        assert_eq!(
            answer(&reader(), "Q1", green.clone()).unwrap_err().code(),
            ErrorCode::ScopeDenied
        );
        assert_eq!(
            answer(&fx.grant, "Q1", json!([{"id":"Other?","values":["x"]}]))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            answer(&fx.grant, "Q9", green.clone()).unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );
        assert!(matches!(
            answer(&fx.grant, "Q1", green.clone()).unwrap(),
            R::ChatAnswer(_)
        ));
        assert_eq!(
            answer(&fx.grant, "Q1", green).unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );
        wait_state(&sub, ChatRunState::Idle);
        let reply = fx.reply(&t);
        let q = reply.activity.0[0].question.as_ref().unwrap();
        assert_eq!(q.state, ChatQuestionState::Answered);
        assert_eq!(
            q.answers.as_ref().unwrap().0[0].values.0[0].as_str(),
            "Green"
        );
        let sent = std::fs::read_to_string(fx.dir.join("bin/answer.txt")).unwrap();
        assert!(sent.contains("Green"), "{sent}");
        assert!(
            !fx.audit().contains("Green"),
            "answers never reach the audit log"
        );
    }

    /// Asks to run `ls` on every user line and replies with what it was told.
    const APPROVE: &str = r#"read -r init
n=0
while read -r line; do case "$line" in
*'"type":"user"'*) n=$((n+1))
printf '%s\n' "{\"type\":\"control_request\",\"request_id\":\"R$n\",\"request\":{\"subtype\":\"can_use_tool\",\"tool_name\":\"Bash\",\"input\":{\"command\":\"ls\"},\"permission_suggestions\":[{\"type\":\"addRules\",\"rules\":[{\"toolName\":\"Bash\"}],\"behavior\":\"allow\",\"destination\":\"session\"}],\"tool_use_id\":\"toolu_$n\"}}"
read -r answer
case "$answer" in
*'"interrupt":true'*) ;;
*'"behavior":"allow"'*) delta allowed; result;;
*) delta denied; result;;
esac
;;
*'"subtype":"interrupt"'*) printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true}'
;;
esac; done
"#;

    #[test]
    fn approvals_are_allowed_denied_or_expire_with_the_turn() {
        let fx = fx(&format!("{DELTA_FN}{APPROVE}"), ChatLevel::Full);
        let t = fx.create("edit").unwrap();
        let sub = fx.watch(&t);
        let respond = |g: &Grant, id: &str, decision: &str| {
            fx.run_as(
                g,
                &fx.scope,
                rpc(
                    "chat.respond",
                    json!({"threadId":tid(&t),"requestId":id,"decision":decision}),
                ),
                &mut None,
            )
        };
        let ask = |n: &str| {
            fx.send_now(&t).unwrap();
            let a = pending_activity(&sub);
            let approval = a.approval.unwrap();
            assert_eq!(
                (approval.request_id.as_str(), approval.can_remember),
                (n, true)
            );
            wait_state(&sub, ChatRunState::Waiting);
        };
        // The reply is stored right after the turn stops streaming: under load, read until it is there.
        let reply_with = |text: &str| {
            let start = Instant::now();
            loop {
                fx.wait_idle();
                let reply = fx.reply(&t);
                if reply.content.as_str() == text || start.elapsed() > Duration::from_secs(15) {
                    return reply;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        };
        ask("R1");
        // A grant that may only send to read-only threads cannot approve in an edit thread.
        assert_eq!(
            respond(&grant(ChatLevel::Send), "R1", "allow")
                .unwrap_err()
                .code(),
            ErrorCode::ScopeDenied
        );
        assert!(matches!(
            respond(&fx.grant, "R1", "allow").unwrap(),
            R::ChatRespond(_)
        ));
        assert_eq!(
            respond(&fx.grant, "R1", "deny").unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );
        let reply = reply_with("allowed");
        assert_eq!(reply.content.as_str(), "allowed");
        assert_eq!(
            reply.activity.0[0].approval.as_ref().unwrap().state,
            ChatApprovalState::Allowed
        );
        ask("R2");
        respond(&fx.grant, "R2", "deny").unwrap();
        let reply = reply_with("denied");
        assert_eq!(reply.content.as_str(), "denied");
        assert_eq!(
            reply.activity.0[0].approval.as_ref().unwrap().state,
            ChatApprovalState::Denied
        );
        // Stopping the turn expires the prompt; the process answered the interrupt and stays.
        ask("R3");
        fx.call("chat.stop", json!({"threadId":tid(&t)})).unwrap();
        let reply = fx.reply(&t);
        assert_eq!(reply.state, ChatMessageState::Stopped);
        assert_eq!(
            reply.activity.0[0].approval.as_ref().unwrap().state,
            ChatApprovalState::Expired
        );
        assert_eq!(
            respond(&fx.grant, "R3", "allow").unwrap_err().code(),
            ErrorCode::ResourceNotFound
        );
        assert_eq!(fx.warm(), [tid(&t)]);
        let audit = fx.audit();
        assert!(audit.contains(r#""decision":"allow""#) && audit.contains(r#""decision":"deny""#));
    }

    #[test]
    fn stop_kills_a_process_that_ignores_the_interrupt() {
        let fx = fx(
            "read -r init\nread -r first\nexec sleep 60",
            ChatLevel::Full,
        );
        let t = fx.create("read-only").unwrap();
        fx.send_now(&t).unwrap();
        let start = Instant::now();
        fx.call("chat.stop", json!({"threadId":tid(&t)})).unwrap();
        assert!(start.elapsed() < STOP_WAIT);
        assert_eq!(fx.reply(&t).state, ChatMessageState::Stopped);
        assert!(fx.warm().is_empty());
    }

    #[test]
    fn warm_processes_are_bounded_per_host() {
        let fx = pid_fx(ChatLevel::Full);
        let threads: Vec<_> = (0..=chat_engine::HOST_MAX_LIVE)
            .map(|_| fx.create("read-only").unwrap())
            .collect();
        let mut pids = Vec::new();
        for t in &threads {
            fx.send_now(t).unwrap();
            fx.wait_idle();
            pids.push(
                fx.reply(t)
                    .content
                    .as_str()
                    .trim_start_matches("pid ")
                    .to_owned(),
            );
        }
        // The longest-idle process made room for the last one.
        let warm = fx.warm();
        assert_eq!(warm.len(), chat_engine::HOST_MAX_LIVE);
        assert!(!warm.contains(&tid(&threads[0])) && gone(&pids[0]));
        assert!(alive(pids.last().unwrap()));
    }

    #[test]
    fn a_send_past_the_bound_fails_while_every_process_runs_a_turn() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let threads: Vec<_> = (0..=chat_engine::HOST_MAX_LIVE)
            .map(|_| fx.create("read-only").unwrap())
            .collect();
        let (last, running) = threads.split_last().unwrap();
        for t in running {
            fx.send_now(t).unwrap();
        }
        let start = Instant::now();
        while fx.warm().len() < running.len() {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        }
        fx.send_now(last).unwrap();
        let start = Instant::now();
        let failed = loop {
            let reply = fx.reply(last);
            if reply.state == ChatMessageState::Failed {
                break reply;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(
            failed
                .error
                .as_ref()
                .is_some_and(|e| e.as_str().contains("Too many chats")),
            "{failed:?}"
        );
        for t in running {
            fx.call("chat.stop", json!({"threadId":tid(t)})).unwrap();
        }
    }

    #[test]
    fn lowering_access_also_kills_idle_warm_processes_above_the_level() {
        let fx = pid_fx(ChatLevel::Full);
        let (low, high) = (fx.create("read-only").unwrap(), fx.create("edit").unwrap());
        for t in [&low, &high] {
            fx.send_now(t).unwrap();
            fx.wait_idle();
        }
        assert_eq!(fx.warm().len(), 2);
        fx.chat.stop_above(fx.scope.workspace, ChatLevel::Send);
        let start = Instant::now();
        while fx.warm().len() != 1 {
            assert!(start.elapsed() < Duration::from_secs(5), "{:?}", fx.warm());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fx.warm(), [tid(&low)]);
    }

    fn tabs(r: Result<RpcResult, RemoteError>) -> Vec<(String, Option<String>)> {
        let (R::ChatTabsList(t) | R::ChatTabOpen(t) | R::ChatTabBind(t) | R::ChatTabClose(t)) =
            r.unwrap()
        else {
            panic!("not a tab result")
        };
        t.tabs
            .0
            .into_iter()
            .map(|t| (String::from(t.tab_id), t.thread_id.map(String::from)))
            .collect()
    }

    #[test]
    fn chat_tabs_open_bind_close_and_list_in_order() {
        let fx = fx("", ChatLevel::Edit);
        let (a, b) = (op(), op());
        let thread = "0b3e8a1c2d4f4a6b9c7d1e2f3a4b5c6d";
        let open = |tab: &str, thread: Option<&str>| {
            fx.run(rpc(
                "chat.tab.open",
                json!({"operationId":op(),"tabId":tab,"threadId":thread}),
            ))
        };
        assert!(tabs(fx.run(rpc("chat.tabs.list", json!({})))).is_empty());
        assert_eq!(tabs(open(&a, None)), [(a.clone(), None)]);
        // Opening again is a no-op, even with a thread.
        open(&a, None).unwrap();
        assert_eq!(tabs(open(&b, Some(thread))).len(), 2);
        assert_eq!(tabs(open(&a, Some(thread))).len(), 2);
        let listed = tabs(fx.run(rpc("chat.tabs.list", json!({}))));
        assert_eq!(
            listed,
            [(a.clone(), None), (b.clone(), Some(thread.to_owned()))]
        );
        // Bind sets the thread of an existing tab; an absent tab is added bound.
        let bind = |tab: &str| {
            fx.run(rpc(
                "chat.tab.bind",
                json!({"operationId":op(),"tabId":tab,"threadId":thread}),
            ))
        };
        assert_eq!(
            bind(&a)
                .map(|r| tabs(Ok(r))[0].clone())
                .unwrap()
                .1
                .as_deref(),
            Some(thread)
        );
        let c = op();
        assert_eq!(
            tabs(bind(&c)).last().unwrap(),
            &(c.clone(), Some(thread.to_owned()))
        );
        // Close removes; closing an absent tab is a no-op.
        let close = |tab: &str| {
            fx.run(rpc(
                "chat.tab.close",
                json!({"operationId":op(),"tabId":tab}),
            ))
        };
        let left: Vec<_> = tabs(close(&b)).into_iter().map(|t| t.0).collect();
        assert_eq!(left, [a, c]);
        assert_eq!(tabs(close(&b)).len(), 2);
    }

    #[test]
    fn open_threads_are_tab_bound_or_running_and_tab_edits_bump_the_revision() {
        let fx = fx(&BUSY, ChatLevel::Full);
        let open_ids = |fx: &Fx| -> Vec<String> {
            fx.chat
                .local_open_threads(fx.scope.workspace)
                .unwrap()
                .into_iter()
                .map(|t| t.thread_id)
                .collect()
        };
        let (idle, tabbed, busy) = (
            fx.create("read-only").unwrap(),
            fx.create("read-only").unwrap(),
            fx.create("read-only").unwrap(),
        );
        let (idle, tabbed, busy) = (
            String::from(idle.thread_id),
            String::from(tabbed.thread_id),
            busy,
        );
        // (a) idle and in no tab: not listed.
        assert!(open_ids(&fx).is_empty());
        // (b) bound to an open tab: listed.
        let before = fx.chat.revision();
        let tab = op();
        fx.run(rpc(
            "chat.tab.open",
            json!({"operationId":op(),"tabId":tab,"threadId":tabbed}),
        ))
        .unwrap();
        assert!(fx.chat.revision() > before);
        assert_eq!(open_ids(&fx), std::slice::from_ref(&tabbed));
        // A plain list changes nothing.
        let same = fx.chat.revision();
        fx.run(rpc("chat.tabs.list", json!({}))).unwrap();
        assert_eq!(fx.chat.revision(), same);
        // (c) streaming without a tab: listed.
        fx.send_with(&busy, busy.revision.0, &op()).unwrap();
        let busy_id = String::from(busy.thread_id);
        assert!(open_ids(&fx).contains(&busy_id));
        assert!(!open_ids(&fx).contains(&idle));
        // (d) closing the tab drops the thread and bumps the revision.
        let before = fx.chat.revision();
        fx.run(rpc(
            "chat.tab.close",
            json!({"operationId":op(),"tabId":tab}),
        ))
        .unwrap();
        assert!(fx.chat.revision() > before);
        assert!(!open_ids(&fx).contains(&tabbed));
        fx.run(rpc("chat.stop", json!({"threadId":busy_id})))
            .unwrap();
    }

    #[test]
    fn chat_tabs_survive_a_restart_and_drop_deleted_threads() {
        let fx = fx("", ChatLevel::Edit);
        let thread = fx.create("read-only").unwrap();
        let id = String::from(thread.thread_id);
        let ids: Vec<String> = (0..3).map(|_| op()).collect();
        let gone = "0b3e8a1c2d4f4a6b9c7d1e2f3a4b5c6d";
        for (tab, th) in ids.iter().zip([None, Some(id.as_str()), Some(gone)]) {
            fx.run(rpc(
                "chat.tab.open",
                json!({"operationId":op(),"tabId":tab,"threadId":th}),
            ))
            .unwrap();
        }
        // Restart: release the running service, then start a new one over the same directory.
        let old = fx.chat.handle.lock().unwrap().take().unwrap();
        let start = Instant::now();
        // Dropping the last reference closes the job channel and ends the service.
        let dead = old.dead.clone();
        drop(old);
        while !dead.load(std::sync::atomic::Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        let listed = tabs(fx.run(rpc("chat.tabs.list", json!({}))));
        assert_eq!(listed, [(ids[0].clone(), None), (ids[1].clone(), Some(id))]);
    }

    #[test]
    fn chat_tabs_are_limited_to_32_and_follow_the_level() {
        let fx = fx("", ChatLevel::Edit);
        for _ in 0..32 {
            fx.run(rpc(
                "chat.tab.open",
                json!({"operationId":op(),"tabId":op(),"threadId":null}),
            ))
            .unwrap();
        }
        let over = fx
            .run(rpc(
                "chat.tab.open",
                json!({"operationId":op(),"tabId":op(),"threadId":null}),
            ))
            .unwrap_err();
        assert_eq!(over.code(), ErrorCode::ResourceExhausted);
        assert_eq!(tabs(fx.run(rpc("chat.tabs.list", json!({})))).len(), 32);
        let off = Scope {
            level: ChatLevel::Off,
            ..fx.scope.clone()
        };
        let denied = fx
            .run_as(
                &fx.grant,
                &off,
                rpc(
                    "chat.tab.open",
                    json!({"operationId":op(),"tabId":op(),"threadId":null}),
                ),
                &mut None,
            )
            .unwrap_err();
        assert_eq!(denied.code(), ErrorCode::ScopeDenied);
    }
}
