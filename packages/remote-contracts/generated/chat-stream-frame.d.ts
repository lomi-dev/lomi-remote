// Generated from Rust JSON schema. Do not edit.

/**
 * Kind 6 stream frames. Snapshot and delta frames must fit one plaintext frame
 * (`MAX_FRAGMENT_PAYLOAD_LEN`); `message`, `thread` and `activity` may span fragments up to the
 * 1 MiB logical message cap.
 */
export type ChatStreamFrame =
  | {
      last: boolean;
      messageId: ChatMessageId;
      part: ChatSnapshotPart;
      state: ChatMessageState;
      streamSeq: DecimalU64;
      text: ChatStreamText;
      type: "snapshot";
    }
  | {
      messageId: ChatMessageId;
      seq: DecimalU64;
      text: ChatStreamText;
      type: "delta";
    }
  | {
      message: ChatMessage;
      type: "message";
    }
  | {
      thread: ChatThread;
      type: "thread";
    }
  | {
      activity: ChatActivity;
      messageId: ChatMessageId;
      type: "activity";
    }
  | {
      threadId: ChatThreadId;
      type: "threadDeleted";
    }
  | {
      reason: ResyncReason;
      type: "resync";
    };
export type ChatMessageId = string;
export type ChatSnapshotPart = number;
export type ChatMessageState =
  "committed" | "dispatching" | "streaming" | "completed" | "stopped" | "failed" | "interrupted";
export type DecimalU64 = string;
export type ChatStreamText = string;
export type ChatActivityId = string;
export type ChatApprovalState = ("pending" | "allowed" | "denied") | "expired";
export type ChatActivityText = string;
export type ChatActivityKind =
  "reasoning" | "read" | "edit" | "search" | "execute" | "fetch" | "agent" | "notice" | "question" | "other";
/**
 * @maxItems 16
 */
export type BoundedList6 = ChatActivityText[];
/**
 * @maxItems 16
 */
export type BoundedList5 = ChatAnswer[];
/**
 * @maxItems 16
 */
export type BoundedList4 = ChatQuestionOption[];
/**
 * @maxItems 16
 */
export type BoundedList3 = ChatQuestionItem[];
export type ChatQuestionState = "pending" | "answered" | "declined" | "expired";
export type ChatActivityStatus = "running" | "completed" | "failed";
/**
 * @maxItems 500
 */
export type BoundedList2 = ChatActivity[];
export type ChatAttachmentId = string;
export type ChatAttachmentKind = "image" | "pdf" | "text";
export type ChatName = string;
export type ChatFileName = string;
/**
 * @maxItems 10
 */
export type BoundedList = ChatAttachment[];
export type ChatPath = string;
export type ChatChangeStatus = "added" | "modified" | "deleted" | "renamed";
/**
 * @maxItems 2000
 */
export type BoundedList7 = ChatFileChange[];
export type ChatMessageContent = string;
export type DisplayText = string;
/**
 * Class of the error of a failed reply.
 */
export type ChatErrorKind = "auth" | "rate_limit" | "network" | "missing_cli" | "context_length" | "other";
export type ChatModelId = string;
export type ChatProviderId = string;
export type ChatRole = "user" | "assistant";
export type ChatStopReason = string;
export type ChatEffort = string;
export type ChatKind = "api" | "cli";
export type ChatPermissions = "read-only" | "edit" | "full";
/**
 * Run state of a thread: `waiting` while a tool-permission prompt or a question is pending.
 */
export type ChatRunState = "idle" | "running" | "waiting";
export type ChatThreadId = string;
export type ChatTitle = string;
export type ChatWorkspaceMode = "project" | "private";
export type ResyncReason =
  | "gap"
  | "stale_cursor"
  | "workspace_epoch_changed"
  | "runtime_changed"
  | "session_epoch_changed"
  | "profile_changed"
  | "subscriber_overflow"
  | "watch_overflow"
  | "snapshot_invalid"
  | "assembly_timeout";

export interface ChatMessage {
  activity: BoundedList2;
  attachments: BoundedList;
  changes?: ChatTurnChanges | null;
  content: ChatMessageContent;
  createdMs: DecimalU64;
  error?: DisplayText | null;
  errorKind?: ChatErrorKind | null;
  messageId: ChatMessageId;
  model: ChatModelId;
  providerId: ChatProviderId;
  retryAtMs?: DecimalU64 | null;
  role: ChatRole;
  seq: DecimalU64;
  state: ChatMessageState;
  stopReason?: ChatStopReason | null;
  streamSeq: DecimalU64;
  truncated: boolean;
  usage?: ChatUsage | null;
}
export interface ChatActivity {
  approval?: ChatApproval | null;
  at: DecimalU64;
  detail?: ChatActivityText | null;
  diff?: ChatActivityDiff | null;
  id: ChatActivityId;
  kind: ChatActivityKind;
  question?: ChatQuestion | null;
  status: ChatActivityStatus;
  title: ChatActivityText;
}
export interface ChatApproval {
  canRemember: boolean;
  requestId: ChatActivityId;
  state: ChatApprovalState;
}
export interface ChatActivityDiff {
  after: ChatActivityText;
  before?: ChatActivityText | null;
  path: ChatActivityText;
}
export interface ChatQuestion {
  answers?: BoundedList5 | null;
  items: BoundedList3;
  requestId: ChatActivityId;
  state: ChatQuestionState;
}
export interface ChatAnswer {
  id: ChatActivityText;
  values: BoundedList6;
}
export interface ChatQuestionItem {
  allowOther: boolean;
  header: ChatActivityText;
  id: ChatActivityText;
  multiSelect: boolean;
  options: BoundedList4;
  question: ChatActivityText;
  secret: boolean;
}
export interface ChatQuestionOption {
  description: ChatActivityText;
  label: ChatActivityText;
}
export interface ChatAttachment {
  attachmentId: ChatAttachmentId;
  kind: ChatAttachmentKind;
  mime: ChatName;
  name: ChatFileName;
  size: DecimalU64;
}
export interface ChatTurnChanges {
  files: BoundedList7;
  undone: boolean;
}
export interface ChatFileChange {
  additions: number;
  agent: boolean;
  binary: boolean;
  deletions: number;
  path: ChatPath;
  status: ChatChangeStatus;
  undone: boolean;
}
export interface ChatUsage {
  cachedInputTokens: DecimalU64;
  costMicroUsd?: DecimalU64 | null;
  inputTokens: DecimalU64;
  outputTokens: DecimalU64;
}
export interface ChatThread {
  createdMs: DecimalU64;
  effort?: ChatEffort | null;
  kind: ChatKind;
  model: ChatModelId;
  permissions: ChatPermissions;
  providerId: ChatProviderId;
  revision: DecimalU64;
  runState: ChatRunState;
  streaming: boolean;
  threadId: ChatThreadId;
  title: ChatTitle;
  updatedMs: DecimalU64;
  workspaceMode: ChatWorkspaceMode;
}
