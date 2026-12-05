//! Chat AI wire types (types only; Host behavior lives elsewhere).
//! Additive to application v2: methods are `chat.*`, the stream is message kind 6.
//! Threads never expose local paths. `u64` values use `DecimalU64` like the rest of
//! the protocol, so JavaScript clients never lose precision.
//! `chat.thread.get` results share the 1 MiB logical message cap with every other
//! response; the schema cannot bound the total, so the Host trims pages to fit.
use crate::rpc::{BoundedList, DisplayText, PageLimit, SubscriptionId, dto, text_type};
use crate::streams::ResyncReason;
use crate::{DecimalU64, Method, OperationId, TabId};
use crate::{MAX_FRAGMENT_PAYLOAD_LEN, MAX_MESSAGE_LEN};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// Largest `text` of one snapshot/delta frame; leaves room for JSON framing and escaping.
pub const CHAT_STREAM_TEXT_BYTES: usize = 12 * 1024;
pub const CHAT_SEND_TEXT_BYTES: usize = 64 * 1024;
/// Remote copies of stored messages (up to 2 MiB) are truncated to this size so a
/// message frame or history page fits the 1 MiB logical message cap; `truncated` marks it.
pub const CHAT_MESSAGE_CONTENT_BYTES: usize = 512 * 1024;
pub const CHAT_ACTIVITY_TEXT_BYTES: usize = 16 * 1024;
/// Most activities one message carries (the engine limit).
pub const CHAT_ACTIVITIES_MAX: usize = 500;
/// Most files one turn's change list carries (the checkpoint limit).
pub const CHAT_CHANGED_FILES_MAX: usize = 2000;
/// Most paths one `chat.thread.files` page carries.
pub const CHAT_THREAD_FILES_MAX: usize = 20_000;

macro_rules! hex_ids {
    ($($name:ident),+ $(,)?) => { $(
        /// 32 lowercase hex characters, the desktop chat store id format.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name([u8; 16]);
        impl TryFrom<String> for $name {
            type Error = &'static str;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                if s.len() != 32 { return Err("expected 32 lowercase hex characters"); }
                let mut bytes = [0u8; 16];
                for (i, b) in s.bytes().enumerate() {
                    let v = match b {
                        b'0'..=b'9' => b - b'0',
                        b'a'..=b'f' => b - b'a' + 10,
                        _ => return Err("expected lowercase hex"),
                    };
                    bytes[i / 2] |= v << if i % 2 == 0 { 4 } else { 0 };
                }
                Ok(Self(bytes))
            }
        }
        impl From<$name> for String {
            fn from(id: $name) -> Self { id.0.iter().map(|b| format!("{b:02x}")).collect() }
        }
        impl JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> { stringify!($name).into() }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({"type":"string","pattern":"^[0-9a-f]{32}$","not":{"pattern":"[^0-9a-f]"},"minLength":32,"maxLength":32})
            }
        }
    )+ };
}
hex_ids!(ChatThreadId, ChatMessageId, ChatAttachmentId);

macro_rules! checked_string {
    ($name:ident, $check:expr, $schema:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = &'static str;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                let check: fn(&str) -> bool = $check;
                if check(&s) {
                    Ok(Self(s))
                } else {
                    Err("invalid bounded chat string")
                }
            }
        }
        impl From<$name> for String {
            fn from(s: $name) -> Self {
                s.0
            }
        }
        impl JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                $schema
            }
        }
    };
}
// Same rules as the desktop settings: valid_model_id, valid_effort and valid_title.
checked_string!(
    ChatModelId,
    |s| (1..=256).contains(&s.chars().count()) && !s.chars().any(char::is_control),
    json_schema!({"type":"string","minLength":1,"maxLength":256,"not":{"pattern":r"[\u0000-\u001F\u007F-\u009F]"}})
);
checked_string!(
    ChatEffort,
    |s| (1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase()),
    json_schema!({"type":"string","pattern":"^[a-z]{1,16}$","minLength":1,"maxLength":16})
);
checked_string!(
    ChatTitle,
    |s| (1..=200).contains(&s.chars().count()) && !s.chars().any(char::is_control),
    json_schema!({"type":"string","minLength":1,"maxLength":200,"not":{"pattern":r"[\u0000-\u001F\u007F-\u009F]"}})
);
// Prompt: any text except NUL (newlines and tabs are normal prompt content).
checked_string!(
    ChatText,
    |s| !s.is_empty() && s.len() <= CHAT_SEND_TEXT_BYTES && !s.contains('\0'),
    json_schema!({"type":"string","minLength":1,"maxLength":65536,"x-lomi-maxUtf8Bytes":65536,"not":{"pattern":r"\u0000"}})
);
checked_string!(
    ChatMessageContent,
    |s| s.len() <= CHAT_MESSAGE_CONTENT_BYTES,
    json_schema!({"type":"string","maxLength":524288,"x-lomi-maxUtf8Bytes":524288})
);
// May be empty (a keep-alive style snapshot of a message with no text yet).
checked_string!(
    ChatStreamText,
    |s| s.len() <= CHAT_STREAM_TEXT_BYTES,
    json_schema!({"type":"string","maxLength":12288,"x-lomi-maxUtf8Bytes":12288})
);
// Activity texts: titles, details and diff sides (the engine caps details at 4 KiB, diffs at 16 KiB).
checked_string!(
    ChatActivityText,
    |s| s.len() <= CHAT_ACTIVITY_TEXT_BYTES && !s.contains('\0'),
    json_schema!({"type":"string","maxLength":16384,"x-lomi-maxUtf8Bytes":16384,"not":{"pattern":r"\u0000"}})
);
// A path relative to the thread folder (turn changes, `@` mentions).
checked_string!(
    ChatPath,
    |s| (1..=4096).contains(&s.len()) && !s.chars().any(char::is_control),
    json_schema!({"type":"string","minLength":1,"maxLength":4096,"x-lomi-maxUtf8Bytes":4096,"not":{"pattern":r"[\u0000-\u001F\u007F-\u009F]"}})
);
text_type!(ChatActivityId, 256, false);
text_type!(ChatProviderId, 128, true);
text_type!(ChatName, 256, false);
// Sanitized basename, at most 128 characters.
text_type!(ChatFileName, 512, false);
text_type!(ChatCursor, 256, true);
text_type!(ChatStopReason, 64, true);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChatKind {
    Api,
    Cli,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum ChatPermissions {
    #[serde(rename = "read-only")]
    ReadOnly,
    #[serde(rename = "edit")]
    Edit,
    #[serde(rename = "full")]
    Full,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChatWorkspaceMode {
    Project,
    Private,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    User,
    Assistant,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatMessageState {
    Committed,
    Dispatching,
    Streaming,
    Completed,
    Stopped,
    Failed,
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChatAttachmentKind {
    Image,
    Pdf,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatActivityKind {
    Reasoning,
    Read,
    Edit,
    Search,
    Execute,
    Fetch,
    Agent,
    Notice,
    Question,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatActivityStatus {
    Running,
    Completed,
    Failed,
}
/// Class of the error of a failed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatErrorKind {
    Auth,
    RateLimit,
    Network,
    MissingCli,
    ContextLength,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}
/// How the agent regains the kept conversation after a rewind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ChatRewindContext {
    Api,
    Native,
    Fresh,
    Replay,
}

/// Most attachments one message carries (the desktop limit).
pub const CHAT_ATTACHMENTS_MAX: usize = 10;

/// Run state of a thread: `waiting` while a tool-permission prompt or a question is pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatRunState {
    Idle,
    Running,
    Waiting,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatApprovalState {
    Pending,
    Allowed,
    Denied,
    /// The turn ended (stop, failure) before an answer.
    Expired,
}
/// Answer to a tool-permission prompt (`chat.respond`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatDecision {
    Allow,
    /// Also allow it for the rest of the CLI session; only when `canRemember`.
    AllowSession,
    Deny,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatQuestionState {
    Pending,
    Answered,
    Declined,
    Expired,
}

dto!(ChatModel {
    model_id: ChatModelId,
    name: ChatName
});
dto!(ChatProvider {
    provider_id: ChatProviderId,
    kind: ChatKind,
    name: ChatName,
    cli: Option<ChatName>,
    models: BoundedList<ChatModel, 256>,
    efforts: BoundedList<ChatEffort, 16>,
    logged_in: Option<bool>,
    read_only_enforced: bool
});
dto!(ChatThread {
    thread_id: ChatThreadId,
    kind: ChatKind,
    provider_id: ChatProviderId,
    model: ChatModelId,
    title: ChatTitle,
    effort: Option<ChatEffort>,
    permissions: ChatPermissions,
    workspace_mode: ChatWorkspaceMode,
    revision: DecimalU64,
    created_ms: DecimalU64,
    updated_ms: DecimalU64,
    streaming: bool,
    run_state: ChatRunState
});
// `mime` is the type the Host detected from the content, never the one the client claimed.
dto!(ChatAttachment {
    attachment_id: ChatAttachmentId,
    name: ChatFileName,
    mime: ChatName,
    kind: ChatAttachmentKind,
    size: DecimalU64
});
dto!(ChatActivityDiff {
    path: ChatActivityText,
    before: Option<ChatActivityText>,
    after: ChatActivityText
});
// A tool-permission prompt of a running turn; answered with `chat.respond`.
dto!(ChatApproval {
    request_id: ChatActivityId,
    state: ChatApprovalState,
    can_remember: bool
});
dto!(ChatQuestionOption {
    label: ChatActivityText,
    description: ChatActivityText
});
// `id` keys the answer (Claude has no ids: it is the question text). A `secret` answer
// reaches the CLI but is never stored or echoed back.
dto!(ChatQuestionItem {
    id: ChatActivityText,
    header: ChatActivityText,
    question: ChatActivityText,
    options: BoundedList<ChatQuestionOption, 16>,
    multi_select: bool,
    allow_other: bool,
    secret: bool
});
// Chosen option labels or free text of one question item.
dto!(ChatAnswer {
    id: ChatActivityText,
    values: BoundedList<ChatActivityText, 16>
});
// A question the agent asked (`AskUserQuestion`, Codex `requestUserInput`); answered with `chat.answer`.
dto!(ChatQuestion {
    request_id: ChatActivityId,
    items: BoundedList<ChatQuestionItem, 16>,
    state: ChatQuestionState,
    answers: Option<BoundedList<ChatAnswer, 16>>
});
// One tool call or reasoning block of a CLI turn; `at` is the UTF-16 offset into the
// message content where it happened. Upserted by `id`.
dto!(ChatActivity {
    id: ChatActivityId,
    kind: ChatActivityKind,
    title: ChatActivityText,
    status: ChatActivityStatus,
    at: DecimalU64,
    detail: Option<ChatActivityText>,
    diff: Option<ChatActivityDiff>,
    approval: Option<ChatApproval>,
    question: Option<ChatQuestion>
});
// Cost in millionths of a US dollar, so the DTO stays integral.
dto!(ChatUsage {
    input_tokens: DecimalU64,
    output_tokens: DecimalU64,
    cached_input_tokens: DecimalU64,
    cost_micro_usd: Option<DecimalU64>
});
dto!(ChatFileChange {
    path: ChatPath,
    status: ChatChangeStatus,
    additions: u32,
    deletions: u32,
    binary: bool,
    agent: bool,
    undone: bool
});
dto!(ChatTurnChanges {
    files: BoundedList<ChatFileChange, 2000>,
    undone: bool
});
dto!(ChatCommand {
    name: ChatName,
    description: ChatActivityText,
    argument_hint: ChatActivityText
});
// `truncated`: the content, or activity details or the change list, were cut to fit the
// logical message cap; `chat.thread.get` of a smaller page cannot recover them.
dto!(ChatMessage {
    message_id: ChatMessageId,
    seq: DecimalU64,
    role: ChatRole,
    content: ChatMessageContent,
    truncated: bool,
    state: ChatMessageState,
    provider_id: ChatProviderId,
    model: ChatModelId,
    stream_seq: DecimalU64,
    stop_reason: Option<ChatStopReason>,
    error: Option<DisplayText>,
    error_kind: Option<ChatErrorKind>,
    retry_at_ms: Option<DecimalU64>,
    created_ms: DecimalU64,
    attachments: BoundedList<ChatAttachment, 10>,
    activity: BoundedList<ChatActivity, 500>,
    usage: Option<ChatUsage>,
    changes: Option<ChatTurnChanges>
});

crate::rpc::bounded_number!(ChatMessagePageLimit, 1, 50);
// 2 MiB of in-progress text in 12 KiB parts.
crate::rpc::bounded_number!(ChatSnapshotPart, 0, 170);

dto!(ChatProvidersParams {});
dto!(ChatProvidersResult {
    providers: BoundedList<ChatProvider, 32>
});
dto!(ChatThreadsListParams {
    cursor: Option<ChatCursor>,
    limit: PageLimit
});
dto!(ChatThreadsListResult {
    threads: BoundedList<ChatThread, 200>,
    next_cursor: Option<ChatCursor>
});
dto!(ChatThreadGetParams {
    thread_id: ChatThreadId,
    before_seq: Option<DecimalU64>,
    limit: ChatMessagePageLimit
});
dto!(ChatThreadGetResult {
    thread: ChatThread,
    messages: BoundedList<ChatMessage, 50>,
    has_more: bool
});
dto!(ChatStreamCursor {
    message_id: ChatMessageId,
    stream_seq: DecimalU64
});
// Replaces the connection's previous chat subscription.
dto!(ChatSubscribeParams {
    thread_id: Option<ChatThreadId>,
    after: Option<ChatStreamCursor>
});
dto!(ChatSubscribeResult {
    subscription_id: SubscriptionId
});
dto!(ChatThreadCreateParams {
    operation_id: OperationId,
    provider_id: ChatProviderId,
    model: ChatModelId,
    effort: Option<ChatEffort>,
    permissions: ChatPermissions,
    workspace_mode: ChatWorkspaceMode,
    title: Option<ChatTitle>
});
dto!(ChatThreadResult { thread: ChatThread });

/// Omitted fields stay unchanged; `effort: null` clears it back to the provider default.
/// `providerId` moves the thread to another provider of the same kind between replies; a CLI
/// thread then starts a new session that receives the conversation so far as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChatThreadUpdateParams {
    pub operation_id: OperationId,
    pub thread_id: ChatThreadId,
    pub expected_revision: DecimalU64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<ChatTitle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<ChatProviderId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<ChatModelId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<Option<ChatEffort>>,
}
impl<'de> Deserialize<'de> for ChatThreadUpdateParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            operation_id: OperationId,
            thread_id: ChatThreadId,
            expected_revision: DecimalU64,
            #[serde(default)]
            title: Option<ChatTitle>,
            #[serde(default)]
            provider_id: Option<ChatProviderId>,
            #[serde(default)]
            model: Option<ChatModelId>,
            #[serde(default, deserialize_with = "set_or_clear")]
            effort: Option<Option<ChatEffort>>,
        }
        let w: Wire = crate::rpc::deserialize_object(deserializer)?;
        Ok(Self {
            operation_id: w.operation_id,
            thread_id: w.thread_id,
            expected_revision: w.expected_revision,
            title: w.title,
            provider_id: w.provider_id,
            model: w.model,
            effort: w.effort,
        })
    }
}
fn set_or_clear<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<ChatEffort>>, D::Error> {
    Option::<ChatEffort>::deserialize(d).map(Some)
}

dto!(ChatThreadSetPermissionsParams {
    operation_id: OperationId,
    thread_id: ChatThreadId,
    expected_revision: DecimalU64,
    permissions: ChatPermissions
});

dto!(ChatThreadDeleteParams {
    operation_id: OperationId,
    thread_id: ChatThreadId,
    expected_revision: DecimalU64
});
dto!(ChatThreadDeleteResult {});
dto!(ChatSendParams {
    operation_id: OperationId,
    thread_id: ChatThreadId,
    expected_revision: DecimalU64,
    text: ChatText,
    attachments: BoundedList<ChatAttachmentId, 10>
});
// Announces an upload on the `transfer` stream: the stream's OPEN carries this request's id and the
// Host-detected `ChatAttachment` comes back as the `ChatUploadFrame` on that stream.
dto!(ChatAttachmentBeginParams {
    thread_id: ChatThreadId,
    name: ChatFileName,
    size: DecimalU64
});
dto!(ChatAttachmentBeginResult {});
dto!(ChatSendResult {
    thread: ChatThread,
    user: ChatMessage,
    assistant: ChatMessage
});
dto!(ChatStopParams {
    thread_id: ChatThreadId
});
// Adds `text` to the running turn (Claude, Codex). UNSUPPORTED_CAPABILITY: nothing took it
// (no turn, or an agent that cannot steer), so the client sends it after the turn instead;
// OUTCOME_UNKNOWN: it may have reached the CLI, so it must not be sent again.
dto!(ChatSteerParams {
    thread_id: ChatThreadId,
    text: ChatText
});
// `answers: null` declines the question. Only asked item ids are accepted.
dto!(ChatAnswerParams {
    thread_id: ChatThreadId,
    request_id: ChatActivityId,
    answers: Option<BoundedList<ChatAnswer, 16>>
});
dto!(ChatRespondParams {
    thread_id: ChatThreadId,
    request_id: ChatActivityId,
    decision: ChatDecision
});
dto!(ChatAck {});

// A chat tab open in the workspace; `threadId: null` is a "New chat" tab with no thread yet.
dto!(ChatTab {
    tab_id: TabId,
    thread_id: Option<ChatThreadId>
});
dto!(ChatTabsListParams {});
dto!(ChatTabsResult {
    tabs: BoundedList<ChatTab, 32>
});
dto!(ChatTabOpenParams {
    operation_id: OperationId,
    tab_id: TabId,
    thread_id: Option<ChatThreadId>
});
dto!(ChatTabBindParams {
    operation_id: OperationId,
    tab_id: TabId,
    thread_id: ChatThreadId
});
dto!(ChatTabCloseParams {
    operation_id: OperationId,
    tab_id: TabId
});

dto!(ChatTurnDiffParams {
    thread_id: ChatThreadId,
    message_id: ChatMessageId,
    path: ChatPath
});
dto!(ChatTurnDiffResult {
    diff: ChatMessageContent,
    truncated: bool
});
// `paths` restores only those files of the turn; omitted restores all of them.
dto!(ChatTurnUndoParams {
    thread_id: ChatThreadId,
    message_id: ChatMessageId,
    paths: Option<BoundedList<ChatPath, 2000>>
});
dto!(ChatTurnUndoResult {
    thread: ChatThread,
    restored: BoundedList<ChatPath, 2000>,
    skipped: BoundedList<ChatPath, 2000>
});
// Deletes the user message `messageId` and everything after it ("Edit from here").
dto!(ChatThreadRewindParams {
    thread_id: ChatThreadId,
    message_id: ChatMessageId,
    expected_revision: DecimalU64,
    restore_files: bool
});
// `text` and `attachments` are the removed message's, the attachments as fresh unsent
// uploads of the same thread, ready for the next `chat.send`.
dto!(ChatThreadRewindResult {
    thread: ChatThread,
    restored: BoundedList<ChatPath, 2000>,
    skipped: BoundedList<ChatPath, 2000>,
    context: ChatRewindContext,
    text: ChatMessageContent,
    attachments: BoundedList<ChatAttachment, 10>
});
// Without `threadId`: the list last reported for the provider in this workspace.
dto!(ChatThreadCommandsParams {
    thread_id: Option<ChatThreadId>,
    provider_id: ChatProviderId
});
dto!(ChatThreadCommandsResult {
    commands: BoundedList<ChatCommand, 256>
});
dto!(ChatThreadFilesParams {
    thread_id: ChatThreadId
});
dto!(ChatThreadFilesResult {
    files: BoundedList<ChatPath, 20000>,
    truncated: bool
});

/// Chat mutations are idempotent by the `operationId` in their params. They have no
/// workspace-bound operation receipt, so effectful errors carry `operationId` only.
pub fn is_chat_mutation(method: Method) -> bool {
    matches!(
        method,
        Method::ChatThreadCreate
            | Method::ChatThreadUpdate
            | Method::ChatThreadSetPermissions
            | Method::ChatThreadDelete
            | Method::ChatSend
            | Method::ChatTabOpen
            | Method::ChatTabBind
            | Method::ChatTabClose
    )
}

/// Chat calls with an effect a deadline may leave unknown (`OUTCOME_UNKNOWN`): the
/// idempotent mutations, undo and rewind (guarded by turn and revision state), and what a
/// running turn takes: steer, answer and respond.
pub fn is_chat_effect(method: Method) -> bool {
    is_chat_mutation(method)
        || matches!(
            method,
            Method::ChatTurnUndo
                | Method::ChatThreadRewind
                | Method::ChatSteer
                | Method::ChatAnswer
                | Method::ChatRespond
        )
}

/// Kind 6 stream frames. Snapshot and delta frames must fit one plaintext frame
/// (`MAX_FRAGMENT_PAYLOAD_LEN`); `message`, `thread` and `activity` may span fragments up to the
/// 1 MiB logical message cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ChatStreamFrame {
    Snapshot {
        message_id: ChatMessageId,
        state: ChatMessageState,
        stream_seq: DecimalU64,
        part: ChatSnapshotPart,
        last: bool,
        text: ChatStreamText,
    },
    Delta {
        message_id: ChatMessageId,
        seq: DecimalU64,
        text: ChatStreamText,
    },
    Message {
        message: ChatMessage,
    },
    Thread {
        thread: ChatThread,
    },
    /// Upsert of one activity of the streaming message (always its full current state).
    Activity {
        message_id: ChatMessageId,
        activity: ChatActivity,
    },
    ThreadDeleted {
        thread_id: ChatThreadId,
    },
    Resync {
        reason: ResyncReason,
    },
}

/// The only message the Host sends on an upload `transfer` stream, right before it closes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ChatUploadFrame {
    Done { attachment: ChatAttachment },
    Failed { code: crate::ErrorCode },
}

pub fn decode_chat_frame(bytes: &[u8]) -> Result<ChatStreamFrame, String> {
    if bytes.len() > MAX_MESSAGE_LEN {
        return Err("control frame exceeds 1 MiB".into());
    }
    let frame: ChatStreamFrame = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if let ChatStreamFrame::Delta { seq, text, .. } = &frame
        && (seq.0 == 0 || text.as_str().is_empty())
    {
        return Err("delta needs a positive seq and text".into());
    }
    // Escaping can expand text, so the encoded frame is checked as well as the text.
    if matches!(
        frame,
        ChatStreamFrame::Snapshot { .. }
            | ChatStreamFrame::Delta { .. }
            | ChatStreamFrame::Resync { .. }
            | ChatStreamFrame::ThreadDeleted { .. }
    ) && bytes.len() > MAX_FRAGMENT_PAYLOAD_LEN
    {
        return Err("chat frame exceeds one plaintext frame".into());
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Capability, CapabilitySet, RpcCall, RpcResult, decode_request, http::PublishedWorkspace,
    };
    use serde_json::json;

    const OP: &str = "11111111-1111-4111-8111-111111111111";
    const TID: &str = "0123456789abcdef0123456789abcdef";

    fn request(method: &str, params: serde_json::Value) -> Result<crate::RpcRequest, String> {
        let body = json!({"v":2,"type":"request","requestId":"r1","timeoutMs":1000,
            "call":{"method":method,"params":params}});
        decode_request(body.to_string().as_bytes())
    }
    fn thread() -> serde_json::Value {
        json!({"threadId":TID,"kind":"cli","providerId":"claude","model":"m","title":"t",
            "effort":null,"permissions":"read-only","workspaceMode":"private",
            "revision":"1","createdMs":"1","updatedMs":"2","streaming":false,"runState":"idle"})
    }
    fn message(content: &str) -> serde_json::Value {
        json!({"messageId":TID,"seq":"1","role":"assistant","content":content,"truncated":false,"state":"streaming",
            "providerId":"claude","model":"m","streamSeq":"0","stopReason":null,"error":null,"errorKind":null,"retryAtMs":null,"createdMs":"1","attachments":[],
            "activity":[],"usage":null,"changes":null})
    }

    #[test]
    fn capability_names_and_dependencies() {
        let names = [
            (
                Capability::ChatRead,
                "chat.read",
                vec![Capability::WorkspaceRead],
            ),
            (
                Capability::ChatSend,
                "chat.send",
                vec![Capability::WorkspaceRead, Capability::ChatRead],
            ),
            (
                Capability::ChatPermissionsEdit,
                "chat.permissions.edit",
                vec![
                    Capability::WorkspaceRead,
                    Capability::ChatRead,
                    Capability::ChatSend,
                ],
            ),
            (
                Capability::ChatPermissionsFull,
                "chat.permissions.full",
                vec![
                    Capability::WorkspaceRead,
                    Capability::ChatRead,
                    Capability::ChatSend,
                    Capability::ChatPermissionsEdit,
                ],
            ),
        ];
        for (cap, name, deps) in names {
            assert_eq!(serde_json::to_value(cap).unwrap(), json!(name));
            assert_eq!(cap.dependencies(), deps.as_slice());
            assert!(Capability::ALL.contains(&cap));
        }
        let default = CapabilitySet::control_with_workspace_tools();
        assert!(
            Capability::ALL
                .iter()
                .filter(|c| c.is_chat())
                .all(|c| !default.contains(*c))
        );
        let chat = CapabilitySet::try_from(vec![
            Capability::WorkspaceRead,
            Capability::ChatRead,
            Capability::ChatSend,
        ])
        .unwrap();
        assert!(default.union(&chat).contains(Capability::ChatSend));
        assert!(CapabilitySet::try_from(vec![Capability::ChatSend]).is_err());
    }

    #[test]
    fn chat_method_rights() {
        let read = [Capability::WorkspaceRead, Capability::ChatRead];
        assert_eq!(
            crate::required_capabilities("chat.providers"),
            Some(&read[..])
        );
        assert_eq!(
            crate::required_capabilities("chat.stop"),
            Some(
                &[
                    Capability::WorkspaceRead,
                    Capability::ChatRead,
                    Capability::ChatSend
                ][..]
            )
        );
    }

    #[test]
    fn every_request_decodes_and_rejects_unknown_fields() {
        let cases = [
            ("chat.providers", json!({})),
            ("chat.threads.list", json!({"cursor":null,"limit":10})),
            (
                "chat.thread.get",
                json!({"threadId":TID,"beforeSeq":"5","limit":50}),
            ),
            (
                "chat.subscribe",
                json!({"threadId":TID,"after":{"messageId":TID,"streamSeq":"3"}}),
            ),
            (
                "chat.thread.create",
                json!({"operationId":OP,"providerId":"claude","model":"m","effort":"high",
                    "permissions":"edit","workspaceMode":"project","title":null}),
            ),
            (
                "chat.thread.update",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","effort":null}),
            ),
            (
                "chat.thread.setPermissions",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","permissions":"edit"}),
            ),
            (
                "chat.thread.delete",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1"}),
            ),
            (
                "chat.send",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","text":"hi","attachments":[]}),
            ),
            ("chat.stop", json!({"threadId":TID})),
            (
                "chat.turn.diff",
                json!({"threadId":TID,"messageId":TID,"path":"src/a.rs"}),
            ),
            (
                "chat.turn.undo",
                json!({"threadId":TID,"messageId":TID,"paths":["src/a.rs"]}),
            ),
            (
                "chat.thread.rewind",
                json!({"threadId":TID,"messageId":TID,"expectedRevision":"3","restoreFiles":true}),
            ),
            (
                "chat.thread.commands",
                json!({"threadId":null,"providerId":"claude"}),
            ),
            ("chat.thread.files", json!({"threadId":TID})),
            ("chat.tabs.list", json!({})),
            (
                "chat.tab.open",
                json!({"operationId":OP,"tabId":OP,"threadId":null}),
            ),
            (
                "chat.tab.bind",
                json!({"operationId":OP,"tabId":OP,"threadId":TID}),
            ),
            ("chat.tab.close", json!({"operationId":OP,"tabId":OP})),
            (
                "chat.thread.update",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","providerId":"codex","model":"m"}),
            ),
        ];
        for (method, params) in cases {
            let decoded =
                request(method, params.clone()).unwrap_or_else(|e| panic!("{method}: {e}"));
            assert_eq!(decoded.call.method().as_str(), method);
            let mut extra = params;
            extra["bogus"] = json!(1);
            assert!(
                request(method, extra).is_err(),
                "{method} accepted unknown field"
            );
        }
    }

    #[test]
    fn parity_methods_need_only_the_existing_chat_grants() {
        let read = [Capability::WorkspaceRead, Capability::ChatRead];
        let send = [
            Capability::WorkspaceRead,
            Capability::ChatRead,
            Capability::ChatSend,
        ];
        for m in ["chat.turn.diff", "chat.thread.commands"] {
            assert_eq!(crate::required_capabilities(m), Some(&read[..]), "{m}");
        }
        for m in ["chat.turn.undo", "chat.thread.rewind", "chat.thread.files"] {
            assert_eq!(crate::required_capabilities(m), Some(&send[..]), "{m}");
        }
        assert!(is_chat_effect(Method::ChatTurnUndo) && is_chat_effect(Method::ChatThreadRewind));
        assert!(!is_chat_effect(Method::ChatTurnDiff) && !is_chat_mutation(Method::ChatTurnUndo));
        // A path is relative text without control characters.
        let diff = |path: &str| {
            request(
                "chat.turn.diff",
                json!({"threadId":TID,"messageId":TID,"path":path}),
            )
        };
        assert!(diff("").is_err() && diff("a\nb").is_err() && diff("a b/ć.rs").is_ok());
    }

    #[test]
    fn activity_frames_and_message_extras_round_trip() {
        let activity = json!({"id":"toolu_1","kind":"edit","title":"Edit a.rs","status":"completed",
            "at":"12","detail":null,"diff":{"path":"a.rs","before":null,"after":"x"},
            "approval":{"requestId":"R1","state":"allowed","canRemember":true},"question":null});
        let frame = json!({"type":"activity","messageId":TID,"activity":activity});
        let decoded = decode_chat_frame(frame.to_string().as_bytes()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), frame);
        let mut m = message("done");
        m["state"] = json!("failed");
        m["errorKind"] = json!("rate_limit");
        m["retryAtMs"] = json!("1700000000000");
        m["activity"] = json!([activity]);
        m["usage"] = json!({"inputTokens":"10","outputTokens":"5","cachedInputTokens":"0","costMicroUsd":"1200"});
        m["changes"] = json!({"undone":false,"files":[{"path":"a.rs","status":"modified","additions":1,
            "deletions":0,"binary":false,"agent":true,"undone":false}]});
        let parsed: ChatMessage = serde_json::from_value(m.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), m);
        m["errorKind"] = json!("teapot");
        assert!(serde_json::from_value::<ChatMessage>(m).is_err());
        let question = json!({"requestId":"Q1","state":"answered","items":[{"id":"Color?","header":"Color",
            "question":"Color?","options":[{"label":"Red","description":""}],"multiSelect":false,
            "allowOther":true,"secret":false}],"answers":[{"id":"Color?","values":["Red"]}]});
        let mut asked = activity.clone();
        asked["kind"] = json!("question");
        asked["approval"] = json!(null);
        asked["question"] = question;
        let parsed: ChatActivity = serde_json::from_value(asked.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), asked);
    }

    #[test]
    fn turn_input_methods_need_chat_send_and_validate_their_params() {
        let send = crate::required_capabilities("chat.send");
        for m in ["chat.steer", "chat.answer", "chat.respond"] {
            assert_eq!(crate::required_capabilities(m), send, "{m}");
            assert!(is_chat_effect(Method::parse(m).unwrap()), "{m}");
        }
        assert!(request("chat.steer", json!({"threadId":TID,"text":"more"})).is_ok());
        assert!(request("chat.steer", json!({"threadId":TID,"text":""})).is_err());
        let answer = |answers| {
            request(
                "chat.answer",
                json!({"threadId":TID,"requestId":"Q1","answers":answers}),
            )
        };
        assert!(answer(json!([{"id":"Color?","values":["Red"]}])).is_ok());
        assert!(answer(json!(null)).is_ok());
        assert!(answer(json!([{"id":"Color?","values":"Red"}])).is_err());
        let respond = |d| {
            request(
                "chat.respond",
                json!({"threadId":TID,"requestId":"R1","decision":d}),
            )
        };
        for d in ["allow", "allow_session", "deny"] {
            assert!(respond(d).is_ok(), "{d}");
        }
        assert!(respond("always").is_err());
    }

    #[test]
    fn set_permissions_needs_a_known_mode_and_chat_send() {
        let params = |mode: &str| json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","permissions":mode});
        assert!(request("chat.thread.setPermissions", params("full")).is_ok());
        assert!(request("chat.thread.setPermissions", params("root")).is_err());
        let needs = crate::required_capabilities("chat.thread.setPermissions");
        assert_eq!(needs, crate::required_capabilities("chat.send"));
    }

    #[test]
    fn update_distinguishes_absent_and_null_effort() {
        let call = |p| match request("chat.thread.update", p).unwrap().call {
            RpcCall::ChatThreadUpdate(u) => u,
            _ => unreachable!(),
        };
        let base = json!({"operationId":OP,"threadId":TID,"expectedRevision":"1"});
        assert_eq!(call(base.clone()).effort, None);
        let mut cleared = base.clone();
        cleared["effort"] = json!(null);
        let cleared = call(cleared);
        assert_eq!(cleared.effort, Some(None));
        assert_eq!(
            serde_json::to_value(&cleared).unwrap()["effort"],
            json!(null)
        );
        assert!(
            serde_json::to_value(call(base))
                .unwrap()
                .get("effort")
                .is_none()
        );
    }

    #[test]
    fn input_bounds() {
        let send = |text: &str, tid: &str| {
            request(
                "chat.send",
                json!({"operationId":OP,"threadId":tid,"expectedRevision":"1","text":text,"attachments":[]}),
            )
        };
        assert!(send("", TID).is_err());
        assert!(send(&"a".repeat(CHAT_SEND_TEXT_BYTES), TID).is_ok());
        assert!(send(&"a".repeat(CHAT_SEND_TEXT_BYTES + 1), TID).is_err());
        assert!(send("hi", &TID.to_uppercase()).is_err());
        assert!(send("hi", "abc").is_err());
        let get = |limit| request("chat.thread.get", json!({"threadId":TID,"limit":limit}));
        assert!(get(0).is_err() && get(51).is_err() && get(1).is_ok());
    }

    #[test]
    fn attachments_are_bounded_and_the_upload_is_announced() {
        let ids = |n: usize| (0..n).map(|_| TID).collect::<Vec<_>>();
        let send = |attachments: Vec<&str>| {
            request(
                "chat.send",
                json!({"operationId":OP,"threadId":TID,"expectedRevision":"1","text":"hi","attachments":attachments}),
            )
        };
        assert!(send(ids(CHAT_ATTACHMENTS_MAX)).is_ok());
        assert!(send(ids(CHAT_ATTACHMENTS_MAX + 1)).is_err());
        assert!(send(vec!["not-an-id"]).is_err());
        let begin = |params| request("chat.attachment.begin", params);
        assert!(begin(json!({"threadId":TID,"name":"a.png","size":"12"})).is_ok());
        assert!(begin(json!({"threadId":TID,"name":"","size":"12"})).is_err());
        assert!(begin(json!({"threadId":TID,"name":"a","size":"1","path":"/etc"})).is_err());
        assert_eq!(
            crate::required_capabilities("chat.attachment.begin"),
            crate::required_capabilities("chat.send"),
            "an upload needs exactly what a send needs"
        );
        let frame: ChatUploadFrame = serde_json::from_value(json!({"type":"done","attachment":{
            "attachmentId":TID,"name":"a.png","mime":"image/png","kind":"image","size":"12"}}))
        .unwrap();
        assert!(matches!(frame, ChatUploadFrame::Done { .. }));
        assert!(
            serde_json::from_value::<ChatUploadFrame>(
                json!({"type":"failed","code":"RESOURCE_EXHAUSTED"})
            )
            .is_ok()
        );
    }

    #[test]
    fn no_method_configures_a_provider_or_carries_a_key() {
        // E4: providers, base URLs and keys are set on the Host only; the one provider method
        // reads, and what it returns names no URL and no secret.
        for method in crate::METHODS.iter().filter(|m| m.starts_with("chat.")) {
            let configures = ["provider", "key", "url", "secret"]
                .iter()
                .any(|word| method.to_ascii_lowercase().contains(word));
            assert!(!configures || *method == "chat.providers", "{method}");
        }
        let provider = serde_json::to_value(ChatProvider {
            provider_id: ChatProviderId::try_from("mock".to_owned()).unwrap(),
            kind: ChatKind::Api,
            name: ChatName::try_from("Mock".to_owned()).unwrap(),
            cli: None,
            models: BoundedList(vec![]),
            efforts: BoundedList(vec![]),
            logged_in: Some(true),
            read_only_enforced: true,
        })
        .unwrap();
        let mut keys: Vec<_> = provider.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "cli",
                "efforts",
                "kind",
                "loggedIn",
                "models",
                "name",
                "providerId",
                "readOnlyEnforced"
            ]
        );
    }

    #[test]
    fn results_round_trip() {
        let result = json!({"method":"chat.send","params":{"thread":thread(),"user":{
            "messageId":TID,"seq":"1","role":"user","content":"hi","truncated":false,"state":"committed",
            "providerId":"claude","model":"m","streamSeq":"0","stopReason":null,"error":null,"errorKind":null,
            "retryAtMs":null,"createdMs":"1","attachments":[],"activity":[],"usage":null,"changes":null},
            "assistant":message("")}});
        let parsed: RpcResult = serde_json::from_value(result.clone()).unwrap();
        assert_eq!(parsed.method(), Method::ChatSend);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), result);
    }

    #[test]
    fn published_workspace_capabilities_are_omitted_when_absent() {
        let base = json!({
            "workspaceId":"22222222-2222-4222-8222-222222222222",
            "workspaceEpoch":"33333333-3333-4333-8333-333333333333",
            "terminals":[]
        });
        let plain: PublishedWorkspace = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(plain.capabilities, None);
        assert_eq!(serde_json::to_value(&plain).unwrap(), base);
        let mut with = base;
        with["capabilities"] = json!(["workspace.read", "chat.read"]);
        let parsed: PublishedWorkspace = serde_json::from_value(with.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), with);
        with["capabilities"] = json!(["chat.read"]);
        assert!(serde_json::from_value::<PublishedWorkspace>(with).is_err());
    }

    #[test]
    fn stream_frames_decode_and_enforce_frame_size() {
        let frame = |v: serde_json::Value| decode_chat_frame(v.to_string().as_bytes());
        let snapshot = |text: String| {
            json!({"type":"snapshot","messageId":TID,"state":"streaming","streamSeq":"4",
                "part":0,"last":true,"text":text})
        };
        assert!(frame(snapshot("x".repeat(CHAT_STREAM_TEXT_BYTES))).is_ok());
        assert!(frame(snapshot("x".repeat(CHAT_STREAM_TEXT_BYTES + 1))).is_err());
        // Escaping expands control characters past one plaintext frame.
        assert!(frame(snapshot("\u{1}".repeat(CHAT_STREAM_TEXT_BYTES))).is_err());
        assert!(frame(json!({"type":"delta","messageId":TID,"seq":"1","text":"a"})).is_ok());
        assert!(frame(json!({"type":"delta","messageId":TID,"seq":"0","text":"a"})).is_err());
        assert!(frame(json!({"type":"delta","messageId":TID,"seq":"1","text":""})).is_err());
        assert!(frame(json!({"type":"message","message":message("done")})).is_ok());
        assert!(frame(json!({"type":"thread","thread":thread()})).is_ok());
        assert!(frame(json!({"type":"threadDeleted","threadId":TID})).is_ok());
        assert!(frame(json!({"type":"resync","reason":"gap"})).is_ok());
        assert!(frame(json!({"type":"resync","reason":"gap","extra":1})).is_err());
        assert!(frame(json!({"type":"unknown"})).is_err());
    }

    #[test]
    fn chat_errors() {
        use crate::{Effect, ErrorCode, ErrorDetails, RemoteError};
        assert_eq!(ErrorCode::ChatBusy.http_status(), 409);
        let err = RemoteError::new(
            ErrorCode::ChatBusy,
            false,
            Effect::None,
            ErrorDetails::empty(),
            None,
        )
        .unwrap();
        assert!(err.validate_for_method(Method::ChatSend).is_ok());
    }
}
