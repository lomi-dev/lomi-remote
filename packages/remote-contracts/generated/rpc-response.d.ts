// Generated from Rust JSON schema. Do not edit.

export type RpcResponse =
  | {
      requestId: RequestId;
      result: RpcResult;
      type: "result";
      v: ApplicationMajor;
    }
  | {
      error: RemoteError;
      operationId?: OperationId | null;
      requestId: RequestId;
      type: "error";
      v: ApplicationMajor;
    };
export type RequestId = string;
export type RpcResult =
  | {
      method: "workspace.get";
      params: WorkspaceState;
    }
  | {
      method: "workspace.capabilities";
      params: WorkspaceCapabilitiesResult;
    }
  | {
      method: "workspace.logo";
      params: WorkspaceLogoResult;
    }
  | {
      method: "workspace.subscribe";
      params: WorkspaceSnapshotMetadata;
    }
  | {
      method: "workspace.recent";
      params: WorkspaceRecentResult;
    }
  | {
      method: "workspace.open";
      params: WorkspaceOpenResult;
    }
  | {
      method: "terminal.create";
      params: OperationReceipt;
    }
  | {
      method: "terminal.split";
      params: OperationReceipt;
    }
  | {
      method: "terminal.rename";
      params: OperationReceipt;
    }
  | {
      method: "terminal.move";
      params: OperationReceipt;
    }
  | {
      method: "terminal.close";
      params: OperationReceipt;
    }
  | {
      method: "terminal.restart";
      params: OperationReceipt;
    }
  | {
      method: "terminal.attach";
      params: TerminalSnapshotMetadata;
    }
  | {
      method: "terminal.snapshot";
      params: TerminalSnapshotMetadata;
    }
  | {
      method: "terminal.ack";
      params: TerminalAckResult;
    }
  | {
      method: "terminal.claim";
      params: TerminalLeaseResult;
    }
  | {
      method: "terminal.renew";
      params: TerminalLeaseResult;
    }
  | {
      method: "terminal.release";
      params: TerminalReleaseResult;
    }
  | {
      method: "terminal.input";
      params: InputReceipt;
    }
  | {
      method: "terminal.resize";
      params: TerminalResizeResult;
    }
  | {
      method: "files.list";
      params: FilesListResult;
    }
  | {
      method: "files.stat";
      params: FileMetadata;
    }
  | {
      method: "files.read";
      params: FilesReadResult;
    }
  | {
      method: "files.searchNames";
      params: FilesListResult;
    }
  | {
      method: "files.watch";
      params: FilesWatchResult;
    }
  | {
      method: "files.create";
      params: OperationReceipt;
    }
  | {
      method: "files.mkdir";
      params: OperationReceipt;
    }
  | {
      method: "files.rename";
      params: OperationReceipt;
    }
  | {
      method: "files.remove";
      params: OperationReceipt;
    }
  | {
      method: "git.repositories";
      params: GitRepositoriesResult;
    }
  | {
      method: "git.status";
      params: GitStatusResult;
    }
  | {
      method: "git.diff";
      params: GitDiffResult;
    }
  | {
      method: "git.log";
      params: GitLogResult;
    }
  | {
      method: "git.show";
      params: GitShowResult;
    }
  | {
      method: "git.stage";
      params: OperationReceipt;
    }
  | {
      method: "git.unstage";
      params: OperationReceipt;
    }
  | {
      method: "git.commit";
      params: OperationReceipt;
    }
  | {
      method: "git.fetch";
      params: OperationReceipt;
    }
  | {
      method: "git.push";
      params: OperationReceipt;
    }
  | {
      method: "git.pull";
      params: OperationReceipt;
    }
  | {
      method: "chat.providers";
      params: ChatProvidersResult;
    }
  | {
      method: "chat.threads.list";
      params: ChatThreadsListResult;
    }
  | {
      method: "chat.thread.get";
      params: ChatThreadGetResult;
    }
  | {
      method: "chat.subscribe";
      params: ChatSubscribeResult;
    }
  | {
      method: "chat.thread.create";
      params: ChatThreadResult;
    }
  | {
      method: "chat.thread.update";
      params: ChatThreadResult;
    }
  | {
      method: "chat.thread.setPermissions";
      params: ChatThreadResult;
    }
  | {
      method: "chat.thread.delete";
      params: ChatThreadDeleteResult;
    }
  | {
      method: "chat.send";
      params: ChatSendResult;
    }
  | {
      method: "chat.stop";
      params: ChatThreadResult;
    }
  | {
      method: "chat.attachment.begin";
      params: ChatAttachmentBeginResult;
    }
  | {
      method: "chat.turn.diff";
      params: ChatTurnDiffResult;
    }
  | {
      method: "chat.turn.undo";
      params: ChatTurnUndoResult;
    }
  | {
      method: "chat.thread.rewind";
      params: ChatThreadRewindResult;
    }
  | {
      method: "chat.thread.commands";
      params: ChatThreadCommandsResult;
    }
  | {
      method: "chat.thread.files";
      params: ChatThreadFilesResult;
    }
  | {
      method: "chat.steer";
      params: ChatAck;
    }
  | {
      method: "chat.answer";
      params: ChatAck;
    }
  | {
      method: "chat.respond";
      params: ChatAck;
    }
  | {
      method: "chat.tabs.list";
      params: ChatTabsResult;
    }
  | {
      method: "chat.tab.open";
      params: ChatTabsResult;
    }
  | {
      method: "chat.tab.bind";
      params: ChatTabsResult;
    }
  | {
      method: "chat.tab.close";
      params: ChatTabsResult;
    }
  | {
      method: "cli.usage";
      params: CliUsageResult;
    }
  | {
      method: "operation.status";
      params: OperationReceipt;
    }
  | {
      method: "operation.cancel";
      params: OperationReceipt;
    };
export type DecimalU64 = string;
export type RuntimeId = string;
export type WorkspaceEpoch = string;
export type WorkspaceId = string;
export type DisplayText = string;
/**
 * The shared terminal projection contains no private desktop view descriptors.
 */
export type TerminalLayout =
  | {
      kind: "pane";
      pane: TerminalPane;
    }
  | {
      axis: SplitAxis;
      first: TerminalLayout;
      kind: "split";
      second: TerminalLayout;
    };
export type PaneId = string;
export type TerminalProfile = "lomi-rust-grid-v1-experimental";
export type SessionEpoch = string;
export type TerminalSessionId = string;
export type PaneState = "starting" | "publishing" | "running" | "exited" | "stopped" | "lost";
export type SplitAxis = "horizontal" | "vertical";
export type TabId = string;
/**
 * @maxItems 32
 */
export type BoundedList = TerminalTab[];
export type Capability =
  | (
      | "workspace.read"
      | "terminal.observe"
      | "terminal.control"
      | "terminal.manage"
      | "files.read"
      | "files.write"
      | "git.read"
      | "git.write"
      | "git.network"
      | "git.execute"
      | "chat.read"
      | "chat.send"
      | "chat.permissions.edit"
      | "chat.permissions.full"
    )
  | "workspace.open";
export type CapabilitySet = Capability[];
export type HostProfileId = string;
/**
 * @maxItems 32
 */
export type BoundedList2 = HostProfile[];
export type LogoBase64 = string;
export type LogoMime = "image/png" | "image/jpeg" | "image/webp" | "image/svg+xml" | "image/x-icon";
export type LogoSha256 = string;
export type ChunkCount = number;
export type EventCursor = string;
export type SubscriptionId = string;
export type RecentWorkspaceId = string;
/**
 * @maxItems 20
 */
export type BoundedList3 = RecentWorkspace[];
export type ConsumerAuthorizationId = string;
export type Effect = "none" | "committed" | "partial" | "unknown";
export type OperationId = string;
export type Method =
  | "workspace.get"
  | "workspace.capabilities"
  | "workspace.logo"
  | "workspace.subscribe"
  | "workspace.recent"
  | "workspace.open"
  | "terminal.create"
  | "terminal.split"
  | "terminal.rename"
  | "terminal.move"
  | "terminal.close"
  | "terminal.restart"
  | "terminal.attach"
  | "terminal.snapshot"
  | "terminal.ack"
  | "terminal.claim"
  | "terminal.renew"
  | "terminal.release"
  | "terminal.input"
  | "terminal.resize"
  | "files.list"
  | "files.stat"
  | "files.read"
  | "files.searchNames"
  | "files.watch"
  | "files.create"
  | "files.mkdir"
  | "files.rename"
  | "files.remove"
  | "git.repositories"
  | "git.status"
  | "git.diff"
  | "git.log"
  | "git.show"
  | "git.stage"
  | "git.unstage"
  | "git.commit"
  | "git.fetch"
  | "git.push"
  | "git.pull"
  | "chat.providers"
  | "chat.threads.list"
  | "chat.thread.get"
  | "chat.subscribe"
  | "chat.thread.create"
  | "chat.thread.update"
  | "chat.thread.setPermissions"
  | "chat.thread.delete"
  | "chat.send"
  | "chat.stop"
  | "chat.attachment.begin"
  | "chat.turn.diff"
  | "chat.turn.undo"
  | "chat.thread.rewind"
  | "chat.thread.commands"
  | "chat.thread.files"
  | "chat.steer"
  | "chat.answer"
  | "chat.respond"
  | "chat.tabs.list"
  | "chat.tab.open"
  | "chat.tab.bind"
  | "chat.tab.close"
  | "cli.usage"
  | "operation.status"
  | "operation.cancel";
export type OperationParameterHash = string;
/**
 * Only identifiers/revisions, no names, paths, commands or cached plaintext.
 */
export type OperationResult =
  | {
      domainRevision: DecimalU64;
      kind: "domain";
    }
  | {
      domainRevision: DecimalU64;
      kind: "terminal";
      paneId: PaneId;
      sessionEpoch: SessionEpoch;
      sessionId: TerminalSessionId;
    }
  | {
      entryId: EntryId;
      fileRevision: FileRevision;
      kind: "file";
    }
  | {
      kind: "git";
      repoStateToken: RepoStateToken;
    };
export type EntryId = string;
export type FileRevision = string;
export type RepoStateToken = string;
export type OperationState = "accepted" | "running" | "succeeded" | "failed" | "cancelled" | "outcome_unknown";
export type TerminalDimension = number;
/**
 * An absolute Host path or null when unknown
 */
export type WorkingDirectoryValue = string | null;
export type TimeoutMs = number;
export type LeaseToken = string;
export type InputBytes = number;
export type EntryKind = "file" | "directory" | "symlink" | "other";
export type EncodedPathId = string;
/**
 * @maxItems 200
 */
export type BoundedList4 = FileMetadata[];
export type FileEncoding = "utf8" | "utf16Le" | "utf16Be" | "binary" | "unknown";
export type LineEndings = "lf" | "crLf" | "cr" | "mixed" | "none";
export type RefId = string;
/**
 * @maxItems 200
 */
export type BoundedList7 = RefId[];
export type RemoteId = string;
export type GitRemoteSelectorKind = "head" | "fetch" | "push";
/**
 * @maxItems 200
 */
export type BoundedList8 = GitRemoteSelector[];
/**
 * @maxItems 32
 */
export type BoundedList6 = GitRemote[];
export type RepositoryId = string;
/**
 * @maxItems 32
 */
export type BoundedList5 = GitRepository[];
export type GitChange =
  "unchanged" | "added" | "modified" | "deleted" | "renamed" | "copied" | "unmerged" | "untracked";
/**
 * @maxItems 200
 */
export type BoundedList9 = GitStatusEntry[];
export type DiffLineKind = "context" | "added" | "removed";
export type DiffLineText = string;
/**
 * @maxItems 200
 */
export type BoundedList12 = GitDiffLine[];
/**
 * @maxItems 200
 */
export type BoundedList11 = GitDiffHunk[];
/**
 * @maxItems 200
 */
export type BoundedList10 = GitDiffFile[];
export type ObjectId = string;
/**
 * @maxItems 200
 */
export type BoundedList13 = GitCommitSummary[];
export type ChatName = string;
export type ChatEffort = string;
/**
 * @maxItems 16
 */
export type BoundedList16 = ChatEffort[];
export type ChatKind = "api" | "cli";
export type ChatModelId = string;
/**
 * @maxItems 256
 */
export type BoundedList15 = ChatModel[];
export type ChatProviderId = string;
/**
 * @maxItems 32
 */
export type BoundedList14 = ChatProvider[];
export type ChatCursor = string;
export type ChatPermissions = "read-only" | "edit" | "full";
/**
 * Run state of a thread: `waiting` while a tool-permission prompt or a question is pending.
 */
export type ChatRunState = "idle" | "running" | "waiting";
export type ChatThreadId = string;
export type ChatTitle = string;
export type ChatWorkspaceMode = "project" | "private";
/**
 * @maxItems 200
 */
export type BoundedList17 = ChatThread[];
export type ChatActivityId = string;
export type ChatApprovalState = ("pending" | "allowed" | "denied") | "expired";
export type ChatActivityText = string;
export type ChatActivityKind =
  "reasoning" | "read" | "edit" | "search" | "execute" | "fetch" | "agent" | "notice" | "question" | "other";
/**
 * @maxItems 16
 */
export type BoundedList24 = ChatActivityText[];
/**
 * @maxItems 16
 */
export type BoundedList23 = ChatAnswer[];
/**
 * @maxItems 16
 */
export type BoundedList22 = ChatQuestionOption[];
/**
 * @maxItems 16
 */
export type BoundedList21 = ChatQuestionItem[];
export type ChatQuestionState = "pending" | "answered" | "declined" | "expired";
export type ChatActivityStatus = "running" | "completed" | "failed";
/**
 * @maxItems 500
 */
export type BoundedList20 = ChatActivity[];
export type ChatAttachmentId = string;
export type ChatAttachmentKind = "image" | "pdf" | "text";
export type ChatFileName = string;
/**
 * @maxItems 10
 */
export type BoundedList19 = ChatAttachment[];
export type ChatPath = string;
export type ChatChangeStatus = "added" | "modified" | "deleted" | "renamed";
/**
 * @maxItems 2000
 */
export type BoundedList25 = ChatFileChange[];
export type ChatMessageContent = string;
/**
 * Class of the error of a failed reply.
 */
export type ChatErrorKind = "auth" | "rate_limit" | "network" | "missing_cli" | "context_length" | "other";
export type ChatMessageId = string;
export type ChatRole = "user" | "assistant";
export type ChatMessageState =
  "committed" | "dispatching" | "streaming" | "completed" | "stopped" | "failed" | "interrupted";
export type ChatStopReason = string;
/**
 * @maxItems 50
 */
export type BoundedList18 = ChatMessage[];
/**
 * @maxItems 2000
 */
export type BoundedList26 = ChatPath[];
/**
 * How the agent regains the kept conversation after a rewind.
 */
export type ChatRewindContext = "api" | "native" | "fresh" | "replay";
/**
 * @maxItems 256
 */
export type BoundedList27 = ChatCommand[];
/**
 * @maxItems 20000
 */
export type BoundedList28 = ChatPath[];
/**
 * @maxItems 32
 */
export type BoundedList29 = ChatTab[];
export type UsageAccountKey = string;
/**
 * A CLI agent the Host can recognize in a terminal or run for a chat.
 */
export type CliId =
  | "codex"
  | "agy"
  | "claude"
  | "gemini"
  | "copilot"
  | "opencode"
  | "openclaw"
  | "hermes"
  | "pi"
  | "kilo"
  | "qwen"
  | "kiro"
  | "vibe"
  | "kimi"
  | "grok"
  | "dsh"
  | "openhands"
  | "cline"
  | "goose"
  | "aider"
  | "codewhale"
  | "continue"
  | "reasonix"
  | "crush"
  | "codebuff";
export type CliUsageStatus = "ready" | "unauthenticated" | "unsupported" | "error" | "rate-limited";
export type UsagePermille = number;
/**
 * @maxItems 32
 */
export type BoundedList31 = CliUsageWindow[];
/**
 * @maxItems 64
 */
export type BoundedList30 = CliUsageReport[];
export type ApplicationMajor = 2;
export type ErrorCode =
  | "INVALID_ARGUMENT"
  | "AUTH_REQUIRED"
  | "SCOPE_DENIED"
  | "WORKSPACE_UNSHARED"
  | "REPOSITORY_EXECUTION_REQUIRED"
  | "PROTECTED_PATH"
  | "RESOURCE_NOT_FOUND"
  | "OPERATION_NOT_FOUND"
  | "STALE_EPOCH"
  | "REVISION_CONFLICT"
  | "FILE_CHANGED"
  | "IDEMPOTENCY_CONFLICT"
  | "HOST_BUSY"
  | "CHAT_BUSY"
  | "CONTROL_REQUIRED"
  | "CONTROL_REVOKED"
  | "SESSION_EXITED"
  | "RESYNC_REQUIRED"
  | "DIRECTORY_NOT_EMPTY"
  | "CREDENTIALS_REQUIRED"
  | "GIT_IDENTITY_REQUIRED"
  | "UNSUPPORTED_CAPABILITY"
  | "OUTCOME_UNKNOWN"
  | "OPERATION_EXPIRED"
  | "UPDATE_REQUIRED"
  | "RESOURCE_EXHAUSTED"
  | "PAIR_CODE_INVALID"
  | "PAIR_CODE_CANCELLED"
  | "PAIR_EXISTS"
  | "PAIR_KIND_INVALID"
  | "REAUTH_REQUIRED"
  | "FRESHNESS_REQUIRED"
  | "SERVICE_UNAVAILABLE"
  | "DEADLINE_EXCEEDED";
export type ErrorDetails = RevisionErrorDetails | EmptyErrorDetails;

export interface WorkspaceState {
  context: WorkspaceContext;
  domainRevision: DecimalU64;
  name: DisplayText;
  tabs: BoundedList;
}
export interface WorkspaceContext {
  grantRevision: DecimalU64;
  hostAccessEpoch: DecimalU64;
  runtimeGeneration: DecimalU64;
  runtimeId: RuntimeId;
  workspaceEpoch: WorkspaceEpoch;
  workspaceId: WorkspaceId;
}
export interface TerminalTab {
  layout: TerminalLayout;
  name: DisplayText;
  tabId: TabId;
}
export interface TerminalPane {
  paneId: PaneId;
  session?: TerminalContext | null;
  state: PaneState;
}
export interface TerminalContext {
  paneId: PaneId;
  profile: TerminalProfile;
  sessionEpoch: SessionEpoch;
  sessionId: TerminalSessionId;
  workspace: WorkspaceContext;
}
export interface WorkspaceCapabilitiesResult {
  capabilities: CapabilitySet;
  profiles: BoundedList2;
}
export interface HostProfile {
  name: DisplayText;
  profileId: HostProfileId;
}
export interface WorkspaceLogoResult {
  data: LogoBase64;
  mime: LogoMime;
  sha256: LogoSha256;
}
export interface WorkspaceSnapshotMetadata {
  chunkCount: ChunkCount;
  context: WorkspaceContext;
  cursor: EventCursor;
  domainRevision: DecimalU64;
  subscriptionId: SubscriptionId;
  throughSeq: DecimalU64;
  totalBytes: DecimalU64;
}
export interface WorkspaceRecentResult {
  entries: BoundedList3;
}
export interface RecentWorkspace {
  lastOpenedAt: DecimalU64;
  name: DisplayText;
  recentId: RecentWorkspaceId;
  workspaceId?: WorkspaceId | null;
}
export interface WorkspaceOpenResult {
  recentId: RecentWorkspaceId;
  workspaceId?: WorkspaceId | null;
}
/**
 * Validated receipt DTO, not proof of persistence, admission, authority or fencing.
 * A consumer must authenticate current rights and row binding before disclosure.
 */
export interface OperationReceipt {
  actor: ConsumerAuthorizationId;
  actualRights: CapabilitySet;
  cancelRequested: boolean;
  effect: Effect;
  operationId: OperationId;
  originalMethod: Method;
  parameterHash: OperationParameterHash;
  repositoryExecution: boolean;
  result?: OperationResult | null;
  state: OperationState;
  workspaceId: WorkspaceId;
}
export interface TerminalSnapshotMetadata {
  chunkCount: ChunkCount;
  columns: TerminalDimension;
  outputOffset: DecimalU64;
  rows: TerminalDimension;
  subscriptionId: SubscriptionId;
  terminal: TerminalContext;
  throughSeq: DecimalU64;
  totalBytes: DecimalU64;
  workingDirectory: WorkingDirectoryValue;
}
export interface TerminalAckResult {
  subscriptionId: SubscriptionId;
  throughSeq: DecimalU64;
}
export interface TerminalLeaseResult {
  expiresInMs: TimeoutMs;
  lease: LeaseBinding;
  nextInputId: DecimalU64;
  nextInputSeq: DecimalU64;
  nextResizeSeq: DecimalU64;
  terminal: TerminalContext;
}
export interface LeaseBinding {
  token: LeaseToken;
  version: DecimalU64;
}
export interface TerminalReleaseResult {
  released: boolean;
  terminal: TerminalContext;
}
/**
 * Ephemeral receipt in session-epoch RAM only. No input bytes or keystroke hash.
 * Acceptance counts PTY bytes; it does not mean shell execution or permit replay.
 */
export interface InputReceipt {
  acceptedBytes: InputBytes;
  inputId: DecimalU64;
  inputSeq: DecimalU64;
  sessionEpoch: SessionEpoch;
  sessionId: TerminalSessionId;
  submittedBytes: InputBytes;
}
export interface TerminalResizeResult {
  columns: TerminalDimension;
  resizeSeq: DecimalU64;
  rows: TerminalDimension;
  terminal: TerminalContext;
}
export interface FilesListResult {
  entries: BoundedList4;
  nextCursor?: EventCursor | null;
  truncated: boolean;
}
export interface FileMetadata {
  displayName: DisplayText;
  entryId: EntryId;
  fileRevision: FileRevision;
  kind: EntryKind;
  pathId: EncodedPathId;
  size: DecimalU64;
}
export interface FilesReadResult {
  encoding: FileEncoding;
  lineEndings: LineEndings;
  metadata: FileMetadata;
  offset: DecimalU64;
  truncated: boolean;
}
export interface FilesWatchResult {
  cursor: EventCursor;
  subscriptionId: SubscriptionId;
  throughSeq: DecimalU64;
}
export interface GitRepositoriesResult {
  repositories: BoundedList5;
}
export interface GitRepository {
  displayName: DisplayText;
  remotes: BoundedList6;
  repositoryId: RepositoryId;
}
export interface GitRemote {
  displayName: DisplayText;
  refs: BoundedList7;
  refsStateToken: RepoStateToken;
  remoteId: RemoteId;
  selectors?: BoundedList8;
}
export interface GitRemoteSelector {
  displayName: DisplayText;
  fetch: boolean;
  kind: GitRemoteSelectorKind;
  pull: boolean;
  push: boolean;
  refId: RefId;
}
export interface GitStatusResult {
  entries: BoundedList9;
  head: RepoStateToken;
  index: RepoStateToken;
  nextCursor?: EventCursor | null;
  stateToken: RepoStateToken;
  truncated: boolean;
}
export interface GitStatusEntry {
  displayName: DisplayText;
  entryId: EntryId;
  fileRevision: FileRevision;
  index: GitChange;
  pathId: EncodedPathId;
  worktree: GitChange;
}
export interface GitDiffResult {
  files: BoundedList10;
  nextCursor?: EventCursor | null;
  stateToken: RepoStateToken;
  truncated: boolean;
}
export interface GitDiffFile {
  binary: boolean;
  displayName: DisplayText;
  entryId: EntryId;
  hunks: BoundedList11;
  truncated: boolean;
}
export interface GitDiffHunk {
  lines: BoundedList12;
  newStart: DecimalU64;
  oldStart: DecimalU64;
}
export interface GitDiffLine {
  kind: DiffLineKind;
  text: DiffLineText;
}
export interface GitLogResult {
  commits: BoundedList13;
  nextCursor?: EventCursor | null;
  stateToken: RepoStateToken;
  truncated: boolean;
}
export interface GitCommitSummary {
  author: DisplayText;
  objectId: ObjectId;
  subject: DisplayText;
  timestampSeconds: DecimalU64;
}
export interface GitShowResult {
  commit: GitCommitSummary;
  diff: GitDiffResult;
}
export interface ChatProvidersResult {
  providers: BoundedList14;
}
export interface ChatProvider {
  cli?: ChatName | null;
  efforts: BoundedList16;
  kind: ChatKind;
  loggedIn?: boolean | null;
  models: BoundedList15;
  name: ChatName;
  providerId: ChatProviderId;
  readOnlyEnforced: boolean;
}
export interface ChatModel {
  modelId: ChatModelId;
  name: ChatName;
}
export interface ChatThreadsListResult {
  nextCursor?: ChatCursor | null;
  threads: BoundedList17;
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
export interface ChatThreadGetResult {
  hasMore: boolean;
  messages: BoundedList18;
  thread: ChatThread;
}
export interface ChatMessage {
  activity: BoundedList20;
  attachments: BoundedList19;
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
  answers?: BoundedList23 | null;
  items: BoundedList21;
  requestId: ChatActivityId;
  state: ChatQuestionState;
}
export interface ChatAnswer {
  id: ChatActivityText;
  values: BoundedList24;
}
export interface ChatQuestionItem {
  allowOther: boolean;
  header: ChatActivityText;
  id: ChatActivityText;
  multiSelect: boolean;
  options: BoundedList22;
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
  files: BoundedList25;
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
export interface ChatSubscribeResult {
  subscriptionId: SubscriptionId;
}
export interface ChatThreadResult {
  thread: ChatThread;
}
export interface ChatThreadDeleteResult {}
export interface ChatSendResult {
  assistant: ChatMessage;
  thread: ChatThread;
  user: ChatMessage;
}
export interface ChatAttachmentBeginResult {}
export interface ChatTurnDiffResult {
  diff: ChatMessageContent;
  truncated: boolean;
}
export interface ChatTurnUndoResult {
  restored: BoundedList26;
  skipped: BoundedList26;
  thread: ChatThread;
}
export interface ChatThreadRewindResult {
  attachments: BoundedList19;
  context: ChatRewindContext;
  restored: BoundedList26;
  skipped: BoundedList26;
  text: ChatMessageContent;
  thread: ChatThread;
}
export interface ChatThreadCommandsResult {
  commands: BoundedList27;
}
export interface ChatCommand {
  argumentHint: ChatActivityText;
  description: ChatActivityText;
  name: ChatName;
}
export interface ChatThreadFilesResult {
  files: BoundedList28;
  truncated: boolean;
}
export interface ChatAck {}
export interface ChatTabsResult {
  tabs: BoundedList29;
}
export interface ChatTab {
  tabId: TabId;
  threadId?: ChatThreadId | null;
}
export interface CliUsageResult {
  reports: BoundedList30;
}
export interface CliUsageReport {
  accountKey?: UsageAccountKey | null;
  cli: CliId;
  message?: DisplayText | null;
  paneId?: PaneId | null;
  retryAtMs?: DecimalU64 | null;
  status: CliUsageStatus;
  updatedMs?: DecimalU64 | null;
  windows: BoundedList31;
}
export interface CliUsageWindow {
  label: DisplayText;
  remainingPermille?: UsagePermille | null;
  resetsAtMs?: DecimalU64 | null;
  windowSeconds?: DecimalU64 | null;
}
export interface RemoteError {
  code: ErrorCode;
  details: ErrorDetails;
  effect: Effect;
  message: string;
  operation?: OperationLookup | null;
  retryable: boolean;
}
export interface RevisionErrorDetails {
  actualRevision: DecimalU64;
  expectedRevision: DecimalU64;
}
export interface EmptyErrorDetails {}
/**
 * Status lookup route within the authenticated workspace channel. Never a URL.
 */
export interface OperationLookup {
  operationId: OperationId;
  workspaceId: WorkspaceId;
}
