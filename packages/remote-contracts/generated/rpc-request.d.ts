// Generated from Rust JSON schema. Do not edit.

export type RpcCall =
  | {
      method: "workspace.get";
      params: WorkspaceReadParams;
    }
  | {
      method: "workspace.capabilities";
      params: WorkspaceReadParams;
    }
  | {
      method: "workspace.logo";
      params: WorkspaceReadParams;
    }
  | {
      method: "workspace.subscribe";
      params: WorkspaceSubscribeParams;
    }
  | {
      method: "workspace.recent";
      params: WorkspaceRecentParams;
    }
  | {
      method: "workspace.open";
      params: WorkspaceOpenParams;
    }
  | {
      method: "terminal.create";
      params: TerminalCreateParams;
    }
  | {
      method: "terminal.split";
      params: TerminalSplitParams;
    }
  | {
      method: "terminal.rename";
      params: TerminalRenameParams;
    }
  | {
      method: "terminal.move";
      params: TerminalMoveParams;
    }
  | {
      method: "terminal.close";
      params: TerminalCloseParams;
    }
  | {
      method: "terminal.restart";
      params: TerminalRestartParams;
    }
  | {
      method: "terminal.attach";
      params: TerminalReadParams;
    }
  | {
      method: "terminal.snapshot";
      params: TerminalReadParams;
    }
  | {
      method: "terminal.ack";
      params: TerminalAckParams;
    }
  | {
      method: "terminal.claim";
      params: TerminalClaimParams;
    }
  | {
      method: "terminal.renew";
      params: TerminalLeaseParams;
    }
  | {
      method: "terminal.release";
      params: TerminalLeaseParams;
    }
  | {
      method: "terminal.input";
      params: TerminalInputParams;
    }
  | {
      method: "terminal.resize";
      params: TerminalResizeParams;
    }
  | {
      method: "files.list";
      params: FilesListParams;
    }
  | {
      method: "files.stat";
      params: FilesStatParams;
    }
  | {
      method: "files.read";
      params: FilesReadParams;
    }
  | {
      method: "files.searchNames";
      params: FilesSearchNamesParams;
    }
  | {
      method: "files.watch";
      params: FilesWatchParams;
    }
  | {
      method: "files.create";
      params: FilesCreateParams;
    }
  | {
      method: "files.mkdir";
      params: FilesCreateParams;
    }
  | {
      method: "files.rename";
      params: FilesRenameParams;
    }
  | {
      method: "files.remove";
      params: FilesRemoveParams;
    }
  | {
      method: "git.repositories";
      params: WorkspaceReadParams;
    }
  | {
      method: "git.status";
      params: GitStatusParams;
    }
  | {
      method: "git.diff";
      params: GitDiffParams;
    }
  | {
      method: "git.log";
      params: GitLogParams;
    }
  | {
      method: "git.show";
      params: GitShowParams;
    }
  | {
      method: "git.stage";
      params: GitStageParams;
    }
  | {
      method: "git.unstage";
      params: GitUnstageParams;
    }
  | {
      method: "git.commit";
      params: GitCommitParams;
    }
  | {
      method: "git.fetch";
      params: GitNetworkParams;
    }
  | {
      method: "git.push";
      params: GitNetworkParams;
    }
  | {
      method: "git.pull";
      params: GitPullParams;
    }
  | {
      method: "chat.providers";
      params: ChatProvidersParams;
    }
  | {
      method: "chat.threads.list";
      params: ChatThreadsListParams;
    }
  | {
      method: "chat.thread.get";
      params: ChatThreadGetParams;
    }
  | {
      method: "chat.subscribe";
      params: ChatSubscribeParams;
    }
  | {
      method: "chat.thread.create";
      params: ChatThreadCreateParams;
    }
  | {
      method: "chat.thread.update";
      params: ChatThreadUpdateParams;
    }
  | {
      method: "chat.thread.setPermissions";
      params: ChatThreadSetPermissionsParams;
    }
  | {
      method: "chat.thread.delete";
      params: ChatThreadDeleteParams;
    }
  | {
      method: "chat.send";
      params: ChatSendParams;
    }
  | {
      method: "chat.stop";
      params: ChatStopParams;
    }
  | {
      method: "chat.attachment.begin";
      params: ChatAttachmentBeginParams;
    }
  | {
      method: "chat.turn.diff";
      params: ChatTurnDiffParams;
    }
  | {
      method: "chat.turn.undo";
      params: ChatTurnUndoParams;
    }
  | {
      method: "chat.thread.rewind";
      params: ChatThreadRewindParams;
    }
  | {
      method: "chat.thread.commands";
      params: ChatThreadCommandsParams;
    }
  | {
      method: "chat.thread.files";
      params: ChatThreadFilesParams;
    }
  | {
      method: "chat.steer";
      params: ChatSteerParams;
    }
  | {
      method: "chat.answer";
      params: ChatAnswerParams;
    }
  | {
      method: "chat.respond";
      params: ChatRespondParams;
    }
  | {
      method: "chat.tabs.list";
      params: ChatTabsListParams;
    }
  | {
      method: "chat.tab.open";
      params: ChatTabOpenParams;
    }
  | {
      method: "chat.tab.bind";
      params: ChatTabBindParams;
    }
  | {
      method: "chat.tab.close";
      params: ChatTabCloseParams;
    }
  | {
      method: "cli.usage";
      params: CliUsageParams;
    }
  | {
      method: "operation.status";
      params: OperationStatusParams;
    }
  | {
      method: "operation.cancel";
      params: OperationCancelParams;
    };
export type DecimalU64 = string;
export type RuntimeId = string;
export type WorkspaceEpoch = string;
export type WorkspaceId = string;
export type EventCursor = string;
export type RecentWorkspaceId = string;
export type OperationId = string;
export type HostProfileId = string;
export type DisplayText = string;
export type SplitAxis = "horizontal" | "vertical";
export type PaneId = string;
export type TabId = string;
export type MovePlacement = ("before" | "after") | "newTab";
export type TerminalProfile = "lomi-rust-grid-v1-experimental";
export type SessionEpoch = string;
export type TerminalSessionId = string;
export type SubscriptionId = string;
export type LeaseToken = string;
/**
 * @maxItems 16384
 */
export type BoundedList = number[];
export type TerminalDimension = number;
export type PageLimit = number;
export type EntryId = string;
export type FileRevision = string;
export type PreviewLimit = number;
export type SearchText = string;
export type DestinationState = "absent";
export type EntryName = string;
export type Confirmed = "confirmed";
export type RepositoryId = string;
export type RepoStateToken = string;
export type DiffView = "index" | "worktree";
export type ObjectId = string;
/**
 * @maxItems 200
 */
export type BoundedList2 = GitStagePath[];
/**
 * @maxItems 200
 */
export type BoundedList3 = EntryId[];
export type CommitMessage = string;
export type RefId = string;
export type RemoteId = string;
export type PullMode = "ff-only";
export type ChatCursor = string;
export type ChatMessagePageLimit = number;
export type ChatThreadId = string;
export type ChatMessageId = string;
export type ChatEffort = string;
export type ChatModelId = string;
export type ChatPermissions = "read-only" | "edit" | "full";
export type ChatProviderId = string;
export type ChatTitle = string;
export type ChatWorkspaceMode = "project" | "private";
export type ChatAttachmentId = string;
/**
 * @maxItems 10
 */
export type BoundedList4 = ChatAttachmentId[];
export type ChatText = string;
export type ChatFileName = string;
export type ChatPath = string;
/**
 * @maxItems 2000
 */
export type BoundedList5 = ChatPath[];
export type ChatActivityText = string;
/**
 * @maxItems 16
 */
export type BoundedList7 = ChatActivityText[];
/**
 * @maxItems 16
 */
export type BoundedList6 = ChatAnswer[];
export type ChatActivityId = string;
/**
 * Answer to a tool-permission prompt (`chat.respond`).
 */
export type ChatDecision = ("allow" | "deny") | "allow_session";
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
/**
 * @maxItems 32
 */
export type BoundedList8 = CliId[];
export type RequestId = string;
export type TimeoutMs = number;
export type RequestKind = "request";
export type ApplicationMajor = 2;

export interface RpcRequest {
  call: RpcCall;
  requestId: RequestId;
  timeoutMs: TimeoutMs;
  type: RequestKind;
  v: ApplicationMajor;
  workspaceId?: WorkspaceId | null;
}
export interface WorkspaceReadParams {
  context: WorkspaceContext;
}
export interface WorkspaceContext {
  grantRevision: DecimalU64;
  hostAccessEpoch: DecimalU64;
  runtimeGeneration: DecimalU64;
  runtimeId: RuntimeId;
  workspaceEpoch: WorkspaceEpoch;
  workspaceId: WorkspaceId;
}
export interface WorkspaceSubscribeParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
}
export interface WorkspaceRecentParams {}
export interface WorkspaceOpenParams {
  recentId: RecentWorkspaceId;
}
export interface TerminalCreateParams {
  mutation: MutationContext;
  profileId: HostProfileId;
  tabName: DisplayText;
}
export interface MutationContext {
  context: WorkspaceContext;
  expectedRevision: DecimalU64;
  operationId: OperationId;
}
export interface TerminalSplitParams {
  axis: SplitAxis;
  mutation: MutationContext;
  paneId: PaneId;
  profileId: HostProfileId;
  tabId: TabId;
}
export interface TerminalRenameParams {
  mutation: MutationContext;
  name: DisplayText;
  tabId: TabId;
}
/**
 * `axis` (absent: horizontal) is sent only for vertical moves, so older Hosts keep accepting
 * every move they could already perform. `newTab` ignores `target_pane_id` and `axis`.
 */
export interface TerminalMoveParams {
  axis?: SplitAxis | null;
  mutation: MutationContext;
  paneId: PaneId;
  placement: MovePlacement;
  sourceTabId: TabId;
  targetPaneId: PaneId;
  targetTabId: TabId;
}
export interface TerminalCloseParams {
  expectedSession?: TerminalContext | null;
  mutation: MutationContext;
  paneId: PaneId;
}
export interface TerminalContext {
  paneId: PaneId;
  profile: TerminalProfile;
  sessionEpoch: SessionEpoch;
  sessionId: TerminalSessionId;
  workspace: WorkspaceContext;
}
export interface TerminalRestartParams {
  expectedSession?: TerminalContext | null;
  mutation: MutationContext;
  paneId: PaneId;
  profileId: HostProfileId;
}
export interface TerminalReadParams {
  terminal: TerminalContext;
}
export interface TerminalAckParams {
  subscriptionId: SubscriptionId;
  terminal: TerminalContext;
  throughSeq: DecimalU64;
}
export interface TerminalClaimParams {
  renderedThroughSeq: DecimalU64;
  subscriptionId: SubscriptionId;
  terminal: TerminalContext;
}
export interface TerminalLeaseParams {
  lease: LeaseBinding;
  terminal: TerminalContext;
}
export interface LeaseBinding {
  token: LeaseToken;
  version: DecimalU64;
}
export interface TerminalInputParams {
  bytes: BoundedList;
  inputId: DecimalU64;
  inputSeq: DecimalU64;
  lease: LeaseBinding;
  terminal: TerminalContext;
}
export interface TerminalResizeParams {
  columns: TerminalDimension;
  lease: LeaseBinding;
  resizeSeq: DecimalU64;
  rows: TerminalDimension;
  terminal: TerminalContext;
}
export interface FilesListParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  limit: PageLimit;
  parentEntryId: EntryId;
}
export interface FilesStatParams {
  context: WorkspaceContext;
  entryId: EntryId;
  fileRevision?: FileRevision | null;
}
export interface FilesReadParams {
  context: WorkspaceContext;
  entryId: EntryId;
  fileRevision?: FileRevision | null;
  maxBytes: PreviewLimit;
  offset: DecimalU64;
}
export interface FilesSearchNamesParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  limit: PageLimit;
  parentEntryId: EntryId;
  query: SearchText;
}
export interface FilesWatchParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  entryId: EntryId;
}
export interface FilesCreateParams {
  destination: DestinationState;
  mutation: FileMutationContext;
  name: EntryName;
  parentEntryId: EntryId;
  parentRevision: FileRevision;
}
export interface FileMutationContext {
  context: WorkspaceContext;
  operationId: OperationId;
}
export interface FilesRenameParams {
  destination: DestinationState;
  entryId: EntryId;
  fileRevision: FileRevision;
  mutation: FileMutationContext;
  name: EntryName;
  sourceParentId: EntryId;
  sourceParentRevision: FileRevision;
  targetParentId: EntryId;
  targetParentRevision: FileRevision;
}
export interface FilesRemoveParams {
  confirmation: Confirmed;
  entryId: EntryId;
  fileRevision: FileRevision;
  mutation: FileMutationContext;
  parentEntryId: EntryId;
  parentRevision: FileRevision;
}
export interface GitStatusParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  limit: PageLimit;
  repositoryId: RepositoryId;
  stateToken?: RepoStateToken | null;
}
export interface GitDiffParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  entryId?: EntryId | null;
  limit: PageLimit;
  repositoryId: RepositoryId;
  stateToken: RepoStateToken;
  view: DiffView;
}
export interface GitLogParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  limit: PageLimit;
  repositoryId: RepositoryId;
  stateToken: RepoStateToken;
}
export interface GitShowParams {
  context: WorkspaceContext;
  cursor?: EventCursor | null;
  limit: PageLimit;
  objectId: ObjectId;
  repositoryId: RepositoryId;
  stateToken: RepoStateToken;
}
export interface GitStageParams {
  expected: GitPreconditions;
  mutation: GitMutationContext;
  paths: BoundedList2;
  repositoryId: RepositoryId;
}
export interface GitPreconditions {
  head: RepoStateToken;
  index: RepoStateToken;
}
export interface GitMutationContext {
  context: WorkspaceContext;
  operationId: OperationId;
}
export interface GitStagePath {
  entryId: EntryId;
  fileRevision: FileRevision;
}
export interface GitUnstageParams {
  expected: GitPreconditions;
  mutation: GitMutationContext;
  paths: BoundedList3;
  repositoryId: RepositoryId;
}
export interface GitCommitParams {
  expected: GitPreconditions;
  message: CommitMessage;
  mutation: GitMutationContext;
  repositoryId: RepositoryId;
}
export interface GitNetworkParams {
  expectedRefs: RepoStateToken;
  mutation: GitMutationContext;
  refId: RefId;
  remoteId: RemoteId;
  repositoryId: RepositoryId;
}
export interface GitPullParams {
  expected: GitPreconditions;
  expectedRefs: RepoStateToken;
  expectedWorktree: RepoStateToken;
  mode: PullMode;
  mutation: GitMutationContext;
  refId: RefId;
  remoteId: RemoteId;
  repositoryId: RepositoryId;
}
export interface ChatProvidersParams {}
export interface ChatThreadsListParams {
  cursor?: ChatCursor | null;
  limit: PageLimit;
}
export interface ChatThreadGetParams {
  beforeSeq?: DecimalU64 | null;
  limit: ChatMessagePageLimit;
  threadId: ChatThreadId;
}
export interface ChatSubscribeParams {
  after?: ChatStreamCursor | null;
  threadId?: ChatThreadId | null;
}
export interface ChatStreamCursor {
  messageId: ChatMessageId;
  streamSeq: DecimalU64;
}
export interface ChatThreadCreateParams {
  effort?: ChatEffort | null;
  model: ChatModelId;
  operationId: OperationId;
  permissions: ChatPermissions;
  providerId: ChatProviderId;
  title?: ChatTitle | null;
  workspaceMode: ChatWorkspaceMode;
}
/**
 * Omitted fields stay unchanged; `effort: null` clears it back to the provider default.
 * `providerId` moves the thread to another provider of the same kind between replies; a CLI
 * thread then starts a new session that receives the conversation so far as text.
 */
export interface ChatThreadUpdateParams {
  effort?: ChatEffort | null;
  expectedRevision: DecimalU64;
  model?: ChatModelId | null;
  operationId: OperationId;
  providerId?: ChatProviderId | null;
  threadId: ChatThreadId;
  title?: ChatTitle | null;
}
export interface ChatThreadSetPermissionsParams {
  expectedRevision: DecimalU64;
  operationId: OperationId;
  permissions: ChatPermissions;
  threadId: ChatThreadId;
}
export interface ChatThreadDeleteParams {
  expectedRevision: DecimalU64;
  operationId: OperationId;
  threadId: ChatThreadId;
}
export interface ChatSendParams {
  attachments: BoundedList4;
  expectedRevision: DecimalU64;
  operationId: OperationId;
  text: ChatText;
  threadId: ChatThreadId;
}
export interface ChatStopParams {
  threadId: ChatThreadId;
}
export interface ChatAttachmentBeginParams {
  name: ChatFileName;
  size: DecimalU64;
  threadId: ChatThreadId;
}
export interface ChatTurnDiffParams {
  messageId: ChatMessageId;
  path: ChatPath;
  threadId: ChatThreadId;
}
export interface ChatTurnUndoParams {
  messageId: ChatMessageId;
  paths?: BoundedList5 | null;
  threadId: ChatThreadId;
}
export interface ChatThreadRewindParams {
  expectedRevision: DecimalU64;
  messageId: ChatMessageId;
  restoreFiles: boolean;
  threadId: ChatThreadId;
}
export interface ChatThreadCommandsParams {
  providerId: ChatProviderId;
  threadId?: ChatThreadId | null;
}
export interface ChatThreadFilesParams {
  threadId: ChatThreadId;
}
export interface ChatSteerParams {
  text: ChatText;
  threadId: ChatThreadId;
}
export interface ChatAnswerParams {
  answers?: BoundedList6 | null;
  requestId: ChatActivityId;
  threadId: ChatThreadId;
}
export interface ChatAnswer {
  id: ChatActivityText;
  values: BoundedList7;
}
export interface ChatRespondParams {
  decision: ChatDecision;
  requestId: ChatActivityId;
  threadId: ChatThreadId;
}
export interface ChatTabsListParams {}
export interface ChatTabOpenParams {
  operationId: OperationId;
  tabId: TabId;
  threadId?: ChatThreadId | null;
}
export interface ChatTabBindParams {
  operationId: OperationId;
  tabId: TabId;
  threadId: ChatThreadId;
}
export interface ChatTabCloseParams {
  operationId: OperationId;
  tabId: TabId;
}
export interface CliUsageParams {
  clis: BoundedList8;
  context: WorkspaceContext;
}
export interface OperationStatusParams {
  context: WorkspaceContext;
  operationId: OperationId;
}
export interface OperationCancelParams {
  context: WorkspaceContext;
  operationId: OperationId;
}
