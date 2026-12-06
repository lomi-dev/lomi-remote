// Generated from Rust JSON schema. Do not edit.

export type RequestId = string;
export type ResultOf_LocalResultOr_LocalError =
  | {
      Ok: LocalResult;
    }
  | {
      Err: LocalError;
    };
export type LocalResult =
  | {
      type: "nativeFileStage";
      value: LocalNativeFileStage;
    }
  | {
      type: "nativeEditor";
      value: LocalNativeEditorResult;
    }
  | {
      type: "nativeEditorDisposition";
      value: NativeEditorDisposition;
    }
  | {
      type: "nativeGit";
      value: LocalNativeGitResult;
    }
  | {
      type: "nativeEffectChallenge";
      value: LocalNativeEffectChallenge;
    }
  | {
      type: "authConfigured";
      value: {};
    }
  | {
      type: "loginAccepted";
      value: LocalLoginAccepted;
    }
  | {
      type: "loginStatus";
      value: LocalLoginStatus;
    }
  | {
      type: "loginPresentation";
      value: LocalLoginPresentation;
    }
  | {
      type: "stopping";
      value: {};
    }
  | {
      type: "status";
      value: LocalStatus;
    }
  | {
      type: "hostNameSet";
      value: LocalHostName;
    }
  | {
      type: "maintenanceStatus";
      value: LocalMaintenanceStatus;
    }
  | {
      type: "setupStartMode";
      value: LocalStartModePreference;
    }
  | {
      type: "doctor";
      value: BoundedList;
    }
  | {
      type: "doctorReport";
      value: LocalDoctorReport;
    }
  | {
      type: "operatorSnapshot";
      value: LocalOperatorSnapshot;
    }
  | {
      type: "diagnosticLogs";
      value: DiagnosticLogSnapshot;
    }
  | {
      type: "workspaceDetails";
      value: LocalWorkspaceDetails;
    }
  | {
      type: "workspaceRemovalStatus";
      value: LocalWorkspaceRemovalStatus;
    }
  | {
      type: "workspacePublication";
      value: LocalWorkspacePublication;
    }
  | {
      type: "workspaces";
      value: BoundedList3;
    }
  | {
      type: "profiles";
      value: BoundedList4;
    }
  | {
      type: "workspace";
      value: LocalWorkspaceSummary;
    }
  | {
      type: "workspaceImported";
      value: LocalWorkspaceImportReceipt;
    }
  | {
      type: "workspaceBindings";
      value: WorkspaceBindingsSnapshot;
    }
  | {
      type: "shellProfileRegistered";
      value: {
        profileId: HostProfileId;
      };
    }
  | {
      type: "workspaceState";
      value: WorkspaceState;
    }
  | {
      type: "removed";
      value: WorkspaceId;
    }
  | {
      type: "chatLevel";
      value: LocalChatLevelState;
    }
  | {
      type: "chatThreads";
      value: BoundedList7;
    }
  | {
      type: "chatThread";
      value: LocalChatThread;
    }
  | {
      type: "chatDeleted";
      value: {};
    }
  | {
      type: "chatAudit";
      value: BoundedList8;
    }
  | {
      type: "devices";
      value: LocalDevices;
    }
  | {
      type: "deviceMode";
      value: LocalDeviceModeState;
    }
  | {
      type: "deviceNotices";
      value: BoundedList11;
    }
  | {
      type: "direct";
      value: LocalDirectStatus;
    }
  | {
      type: "pairStatus";
      value: PairStatus;
    }
  | {
      type: "pairCode";
      value: LocalPairCode;
    }
  | {
      type: "rpc";
      value: RpcResponse;
    }
  | {
      type: "streamAcknowledged";
      value: SubscriptionId;
    }
  | {
      type: "nativeLease";
      value: NativeLease;
    }
  | {
      type: "nativeIntent";
      value: HostId;
    }
  | {
      type: "nativeEditorAcknowledged";
      value: HostId;
    }
  | {
      type: "nativeAcknowledged";
      value: HostId;
    };
export type HostId = string;
export type LocalRootPath = string;
export type LocalNativeResultJson = string;
export type LocalNativeEffectState = "running" | "succeeded" | "failed" | "outcomeUnknown";
export type NativeEditorRetirement = "unresolved" | "joined" | "notStarted" | "recovered";
export type HostKeyCommitmentHex = string;
export type LocalNativeGitState = "preparing" | "prepared" | "running" | "succeeded" | "failed" | "outcomeUnknown";
export type DecimalU64 = string;
export type OperationId = string;
export type LocalAuthNetwork = "idle" | "working" | "available" | "unavailable";
export type LocalAuthPhase =
  | "unconfigured"
  | "idle"
  | "initializing"
  | "awaitingApproval"
  | "exchanging"
  | "registering"
  | "ready"
  | "refreshing"
  | "locked"
  | "pendingRevoke"
  | "unavailable";
export type LocalAuthStorage = "unconfigured" | "available" | "locked" | "unavailable";
export type UserCode = string;
export type LocalHostName = string;
export type RuntimeId = string;
export type LocalSharing = "disabled" | "enabled";
/**
 * Saved local preference only. It does not install or start an OS service.
 */
export type LocalStartMode = "manual" | "login" | "boot";
/**
 * Closed diagnostics vocabulary: no arbitrary error text, env, paths, terminal
 * transcripts, account credentials or file payloads can enter this export.
 */
export type DoctorCheck =
  | "ipcVersion"
  | "profileOwner"
  | "service"
  | "autostart"
  | "clock"
  | "network"
  | "dns"
  | "tls"
  | "proxy"
  | "authorization"
  | "storage"
  | "shell"
  | "git"
  | "rootPermissions"
  | "limits";
export type DoctorHealth =
  | "healthy"
  | "unavailable"
  | "permissionDenied"
  | "incompatible"
  | "unknown"
  | "configurationInvalid"
  | "transportUnavailable"
  | "authorizationRejected"
  | "disabledByPolicy";
/**
 * @maxItems 32
 */
export type BoundedList = DoctorDiagnostic[];
export type DiagnosticCode =
  | "hostStarted"
  | "hostStartRejected"
  | "ipcRequestRejected"
  | "ipcVersionMismatch"
  | "profileInvalid"
  | "serviceUnavailable"
  | "serviceRegistrationMissing"
  | "authenticationConfigurationMissing"
  | "authenticationRejected"
  | "networkUnavailable"
  | "networkConfigurationInvalid"
  | "dnsUnavailable"
  | "tlsUnavailable"
  | "networkTimeout"
  | "storageUnavailable"
  | "shellConfigurationMissing"
  | "shellExecutableUnavailable"
  | "builtInGitUnavailable"
  | "nativeGitUnavailable"
  | "activationPending"
  | "resourceLimitReached";
export type DiagnosticComponent =
  | "host"
  | "ipc"
  | "profile"
  | "service"
  | "authentication"
  | "network"
  | "storage"
  | "shell"
  | "git"
  | "updater"
  | "terminal";
export type DiagnosticSeverity = "info" | "warning" | "error";
/**
 * @maxItems 128
 */
export type BoundedList2 = DiagnosticLogEntry[];
export type LocalWorkspaceWebUrl = string;
export type LocalProjectName = string;
export type WorkspaceId = string;
export type LocalWorkspaceRemovalPhase = "not_started" | "stopping" | "uncertain" | "complete";
export type LocalPublicationState = "pending" | "acknowledged" | "unknown";
/**
 * @maxItems 200
 */
export type BoundedList3 = LocalWorkspaceSummary[];
/**
 * @maxItems 200
 */
export type BoundedList4 = LocalProfileSummary[];
/**
 * Owner-local resolution of stable import IDs. `Missing` is distinct from
 * `Retired`: an import may not have been committed yet.
 */
export type WorkspaceBinding =
  | {
      import_id: WorkspaceId;
      state: "missing";
    }
  | {
      import_id: WorkspaceId;
      root_path: LocalRootPath;
      state: "active";
      workspace_id: WorkspaceId;
    }
  | {
      import_id: WorkspaceId;
      state: "pending";
      workspace_id: WorkspaceId;
    }
  | {
      import_id: WorkspaceId;
      state: "retired";
      workspace_id: WorkspaceId;
    };
/**
 * @maxItems 256
 */
export type BoundedList5 = WorkspaceBinding[];
export type HostProfileId = string;
export type WorkspaceEpoch = string;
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
export type BoundedList6 = TerminalTab[];
/**
 * Owner-granted Chat AI level of one workspace. `Off` is the default: nothing
 * chat-related enters the ceiling or the publication.
 */
export type ChatLevel = "off" | "send" | "edit" | "full";
export type ChatPermissions = "read-only" | "edit" | "full";
export type ChatProviderId = string;
export type ChatThreadId = string;
export type ChatTitle = string;
/**
 * @maxItems 200
 */
export type BoundedList7 = LocalChatThread[];
export type LocalChatAuditLine = string;
/**
 * @maxItems 200
 */
export type BoundedList8 = LocalChatAuditLine[];
export type LocalDeviceText = string;
export type LocalDeviceLevel = "read" | "control";
/**
 * @maxItems 16
 */
export type BoundedList9 = LocalDeviceGrant[];
export type LocalDeviceMode = "auto" | "confirm";
export type LocalDeviceReason = "newDevice" | "control";
/**
 * @maxItems 16
 */
export type BoundedList10 = LocalDeviceApproval[];
export type LocalDeviceNoticeKind = "newDevice" | "controlRequested" | "grantsFull" | "rateLimited";
/**
 * @maxItems 32
 */
export type BoundedList11 = LocalDeviceNotice[];
/**
 * @maxItems 8
 */
export type BoundedList12 = string[];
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
/**
 * Permission preset of one access direction. `Custom` is an explicit capability set.
 */
export type AccessPreset = "view" | "work" | "full" | "custom";
export type PairCode = string;
export type PairCheck = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
export type PairSlot = number;
export type PairId = string;
export type IdentityFingerprintHex = string;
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
/**
 * @maxItems 32
 */
export type BoundedList13 = HostProfile[];
export type ChunkCount = number;
export type EventCursor = string;
export type SubscriptionId = string;
export type RecentWorkspaceId = string;
/**
 * @maxItems 20
 */
export type BoundedList14 = RecentWorkspace[];
export type ConsumerAuthorizationId = string;
export type Effect = "none" | "committed" | "partial" | "unknown";
export type Method =
  | "workspace.get"
  | "workspace.capabilities"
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
export type BoundedList15 = FileMetadata[];
export type FileEncoding = "utf8" | "utf16Le" | "utf16Be" | "binary" | "unknown";
export type LineEndings = "lf" | "crLf" | "cr" | "mixed" | "none";
export type RefId = string;
/**
 * @maxItems 200
 */
export type BoundedList18 = RefId[];
export type RemoteId = string;
export type GitRemoteSelectorKind = "head" | "fetch" | "push";
/**
 * @maxItems 200
 */
export type BoundedList19 = GitRemoteSelector[];
/**
 * @maxItems 32
 */
export type BoundedList17 = GitRemote[];
export type RepositoryId = string;
/**
 * @maxItems 32
 */
export type BoundedList16 = GitRepository[];
export type GitChange =
  "unchanged" | "added" | "modified" | "deleted" | "renamed" | "copied" | "unmerged" | "untracked";
/**
 * @maxItems 200
 */
export type BoundedList20 = GitStatusEntry[];
export type DiffLineKind = "context" | "added" | "removed";
export type DiffLineText = string;
/**
 * @maxItems 200
 */
export type BoundedList23 = GitDiffLine[];
/**
 * @maxItems 200
 */
export type BoundedList22 = GitDiffHunk[];
/**
 * @maxItems 200
 */
export type BoundedList21 = GitDiffFile[];
export type ObjectId = string;
/**
 * @maxItems 200
 */
export type BoundedList24 = GitCommitSummary[];
export type ChatName = string;
export type ChatEffort = string;
/**
 * @maxItems 16
 */
export type BoundedList27 = ChatEffort[];
export type ChatKind = "api" | "cli";
export type ChatModelId = string;
/**
 * @maxItems 256
 */
export type BoundedList26 = ChatModel[];
/**
 * @maxItems 32
 */
export type BoundedList25 = ChatProvider[];
export type ChatCursor = string;
/**
 * Run state of a thread: `waiting` while a tool-permission prompt or a question is pending.
 */
export type ChatRunState = "idle" | "running" | "waiting";
export type ChatWorkspaceMode = "project" | "private";
/**
 * @maxItems 200
 */
export type BoundedList28 = ChatThread[];
export type ChatActivityId = string;
export type ChatApprovalState = ("pending" | "allowed" | "denied") | "expired";
export type ChatActivityText = string;
export type ChatActivityKind =
  "reasoning" | "read" | "edit" | "search" | "execute" | "fetch" | "agent" | "notice" | "question" | "other";
/**
 * @maxItems 16
 */
export type BoundedList35 = ChatActivityText[];
/**
 * @maxItems 16
 */
export type BoundedList34 = ChatAnswer[];
/**
 * @maxItems 16
 */
export type BoundedList33 = ChatQuestionOption[];
/**
 * @maxItems 16
 */
export type BoundedList32 = ChatQuestionItem[];
export type ChatQuestionState = "pending" | "answered" | "declined" | "expired";
export type ChatActivityStatus = "running" | "completed" | "failed";
/**
 * @maxItems 500
 */
export type BoundedList31 = ChatActivity[];
export type ChatAttachmentId = string;
export type ChatAttachmentKind = "image" | "pdf" | "text";
export type ChatFileName = string;
/**
 * @maxItems 10
 */
export type BoundedList30 = ChatAttachment[];
export type ChatPath = string;
export type ChatChangeStatus = "added" | "modified" | "deleted" | "renamed";
/**
 * @maxItems 2000
 */
export type BoundedList36 = ChatFileChange[];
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
export type BoundedList29 = ChatMessage[];
/**
 * @maxItems 2000
 */
export type BoundedList37 = ChatPath[];
/**
 * How the agent regains the kept conversation after a rewind.
 */
export type ChatRewindContext = "api" | "native" | "fresh" | "replay";
/**
 * @maxItems 256
 */
export type BoundedList38 = ChatCommand[];
/**
 * @maxItems 20000
 */
export type BoundedList39 = ChatPath[];
/**
 * @maxItems 32
 */
export type BoundedList40 = ChatTab[];
export type UsageAccountKey = string;
/**
 * A CLI agent the Host can recognize in a terminal or run for a chat.
 */
export type CliId =
  | "codex"
  | "agy"
  | "cursor"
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
  | "grok";
export type CliUsageStatus =
  ("ready" | "unauthenticated" | "unsupported" | "error" | "rate-limited") | "keychain-access-required";
export type UsagePermille = number;
/**
 * @maxItems 32
 */
export type BoundedList42 = CliUsageWindow[];
/**
 * @maxItems 64
 */
export type BoundedList41 = CliUsageReport[];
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
  | "PAIR_EXISTS"
  | "PAIR_KIND_INVALID"
  | "REAUTH_REQUIRED"
  | "FRESHNESS_REQUIRED"
  | "SERVICE_UNAVAILABLE"
  | "DEADLINE_EXCEEDED";
export type ErrorDetails = RevisionErrorDetails | EmptyErrorDetails;
export type NativeWriterState = "registered" | "active" | "quarantine" | "finished";
export type LocalError =
  | ("INVALID_ARGUMENT" | "PERMISSION_DENIED" | "VERSION_MISMATCH" | "CONFLICT" | "QUARANTINE" | "UNAVAILABLE")
  | "NATIVE_BIND_REJECTED";
export type LocalIpcMajor = 1;

export interface LocalResponse {
  requestId: RequestId;
  result: ResultOf_LocalResultOr_LocalError;
  version: LocalIpcVersion;
}
export interface LocalNativeFileStage {
  operationId: HostId;
  path: LocalRootPath;
}
export interface LocalNativeEditorResult {
  operationId: HostId;
  resultJson?: LocalNativeResultJson | null;
  state: LocalNativeEffectState;
}
export interface NativeEditorDisposition {
  operationId: HostId;
  retirement: NativeEditorRetirement;
  state: LocalNativeEffectState;
}
export interface LocalNativeGitResult {
  custodySettled: boolean;
  operationId: HostId;
  planHash?: HostKeyCommitmentHex | null;
  previewJson?: LocalNativeResultJson | null;
  requestHash: HostKeyCommitmentHex;
  resultJson?: LocalNativeResultJson | null;
  state: LocalNativeGitState;
}
export interface LocalNativeEffectChallenge {
  challenge: HostId;
  operationId: HostId;
}
export interface LocalLoginAccepted {
  generation: DecimalU64;
  operationId: OperationId;
}
export interface LocalLoginStatus {
  accessExpiresAt?: DecimalU64 | null;
  generation: DecimalU64;
  locked: boolean;
  network: LocalAuthNetwork;
  operationId?: OperationId | null;
  pendingCloudRevoke: boolean;
  phase: LocalAuthPhase;
  refreshAt?: DecimalU64 | null;
  storage: LocalAuthStorage;
}
export interface LocalLoginPresentation {
  expiresAt: DecimalU64;
  nextPollAt: DecimalU64;
  userCode: UserCode;
  verificationUrl: LocalRootPath;
}
export interface LocalStatus {
  hostId: HostId;
  hostName: LocalHostName;
  runtimeId: RuntimeId;
  sharing: LocalSharing;
}
export interface LocalMaintenanceStatus {
  activeTerminals: DecimalU64;
  hostId: HostId;
  profileSchema: DecimalU64;
  runtimeId: RuntimeId;
}
export interface LocalStartModePreference {
  startMode: LocalStartMode;
}
export interface DoctorDiagnostic {
  check: DoctorCheck;
  health: DoctorHealth;
}
export interface LocalDoctorReport {
  checks: BoundedList;
  lastError?: DiagnosticCode | null;
  logsAvailable: boolean;
}
export interface LocalOperatorSnapshot {
  activeTerminals: DecimalU64;
  connectedClients?: number | null;
  login: LocalLoginStatus;
  status: LocalStatus;
  uptimeSeconds: DecimalU64;
}
export interface DiagnosticLogSnapshot {
  available: boolean;
  entries: BoundedList2;
  nextCursor: DecimalU64;
  truncated: boolean;
}
export interface DiagnosticLogEntry {
  code: DiagnosticCode;
  component: DiagnosticComponent;
  sequence: DecimalU64;
  severity: DiagnosticSeverity;
  unixTimeMs?: DecimalU64 | null;
}
export interface LocalWorkspaceDetails {
  remoteWebUrl?: LocalWorkspaceWebUrl | null;
  rootPath: LocalRootPath;
  workspace: LocalWorkspaceSummary;
}
export interface LocalWorkspaceSummary {
  name: LocalProjectName;
  sharing: LocalSharing;
  workspaceId: WorkspaceId;
}
export interface LocalWorkspaceRemovalStatus {
  attemptId?: OperationId | null;
  confirmedSessions: DecimalU64;
  phase: LocalWorkspaceRemovalPhase;
  totalSessions: DecimalU64;
  workspaceId: WorkspaceId;
}
export interface LocalWorkspacePublication {
  authGeneration: DecimalU64;
  consent: LocalSharing;
  hostId: HostId;
  publication: LocalPublicationState;
  workspaceId: WorkspaceId;
}
export interface LocalProfileSummary {
  name: LocalProjectName;
  profileId: HostId;
}
export interface LocalWorkspaceImportReceipt {
  importId: WorkspaceId;
  workspace: LocalWorkspaceSummary;
}
export interface WorkspaceBindingsSnapshot {
  bindings: BoundedList5;
  hostId: HostId;
  runtimeId: RuntimeId;
}
export interface WorkspaceState {
  context: WorkspaceContext;
  domainRevision: DecimalU64;
  name: DisplayText;
  tabs: BoundedList6;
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
export interface LocalChatLevelState {
  level: ChatLevel;
  workspaceId: WorkspaceId;
}
export interface LocalChatThread {
  permissions: ChatPermissions;
  providerId: ChatProviderId;
  streaming: boolean;
  threadId: ChatThreadId;
  title: ChatTitle;
  updatedMs: DecimalU64;
  workspaceId: WorkspaceId;
}
export interface LocalDevices {
  grants: BoundedList9;
  hostFingerprint?: LocalDeviceText | null;
  mode: LocalDeviceMode;
  pending: BoundedList10;
}
export interface LocalDeviceGrant {
  fingerprint: LocalDeviceText;
  grantedAt: DecimalU64;
  kind: LocalDeviceText;
  level: LocalDeviceLevel;
  name: LocalDeviceText;
  serverConfirmedAt: DecimalU64;
  valid: boolean;
}
export interface LocalDeviceApproval {
  at: DecimalU64;
  circuit: LocalDeviceText;
  deviceName: LocalDeviceText;
  fingerprint: LocalDeviceText;
  reason: LocalDeviceReason;
}
export interface LocalDeviceModeState {
  mode: LocalDeviceMode;
}
export interface LocalDeviceNotice {
  deviceName: LocalDeviceText;
  kind: LocalDeviceNoticeKind;
}
export interface LocalDirectStatus {
  addresses: BoundedList12;
  connections: number;
  enabled: boolean;
  listening: boolean;
  port?: number | null;
}
export interface PairStatus {
  code?: LocalPairCode | null;
  pair?: PairView | null;
}
export interface LocalPairCode {
  access: PairAccess;
  code: PairCode;
  expiresAt: DecimalU64;
}
/**
 * One access direction: what the viewing device may do on the sharing Host. A named preset
 * always carries exactly its capabilities; `custom` carries any non-empty closed set.
 */
export interface PairAccess {
  capabilities: CapabilitySet;
  preset: AccessPreset;
}
export interface PairView {
  check?: PairCheck | null;
  epoch: DecimalU64;
  incoming?: PairAccess | null;
  me: PairPeer;
  outgoing?: PairAccess | null;
  pairId: PairId;
  partner: PairPeer;
  partnerDeviceFingerprint?: IdentityFingerprintHex | null;
  partnerHostFingerprint?: IdentityFingerprintHex | null;
}
export interface PairPeer {
  kind: PairMemberKind;
  lastSeenAt?: DecimalU64 | null;
  name: DeviceDisplayName;
  slot: PairSlot;
}
export interface WorkspaceCapabilitiesResult {
  capabilities: CapabilitySet;
  profiles: BoundedList13;
}
export interface HostProfile {
  name: DisplayText;
  profileId: HostProfileId;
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
  entries: BoundedList14;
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
  entries: BoundedList15;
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
  repositories: BoundedList16;
}
export interface GitRepository {
  displayName: DisplayText;
  remotes: BoundedList17;
  repositoryId: RepositoryId;
}
export interface GitRemote {
  displayName: DisplayText;
  refs: BoundedList18;
  refsStateToken: RepoStateToken;
  remoteId: RemoteId;
  selectors?: BoundedList19;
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
  entries: BoundedList20;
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
  files: BoundedList21;
  nextCursor?: EventCursor | null;
  stateToken: RepoStateToken;
  truncated: boolean;
}
export interface GitDiffFile {
  binary: boolean;
  displayName: DisplayText;
  entryId: EntryId;
  hunks: BoundedList22;
  truncated: boolean;
}
export interface GitDiffHunk {
  lines: BoundedList23;
  newStart: DecimalU64;
  oldStart: DecimalU64;
}
export interface GitDiffLine {
  kind: DiffLineKind;
  text: DiffLineText;
}
export interface GitLogResult {
  commits: BoundedList24;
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
  providers: BoundedList25;
}
export interface ChatProvider {
  cli?: ChatName | null;
  efforts: BoundedList27;
  kind: ChatKind;
  loggedIn?: boolean | null;
  models: BoundedList26;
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
  threads: BoundedList28;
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
  messages: BoundedList29;
  thread: ChatThread;
}
export interface ChatMessage {
  activity: BoundedList31;
  attachments: BoundedList30;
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
  answers?: BoundedList34 | null;
  items: BoundedList32;
  requestId: ChatActivityId;
  state: ChatQuestionState;
}
export interface ChatAnswer {
  id: ChatActivityText;
  values: BoundedList35;
}
export interface ChatQuestionItem {
  allowOther: boolean;
  header: ChatActivityText;
  id: ChatActivityText;
  multiSelect: boolean;
  options: BoundedList33;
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
  files: BoundedList36;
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
  restored: BoundedList37;
  skipped: BoundedList37;
  thread: ChatThread;
}
export interface ChatThreadRewindResult {
  attachments: BoundedList30;
  context: ChatRewindContext;
  restored: BoundedList37;
  skipped: BoundedList37;
  text: ChatMessageContent;
  thread: ChatThread;
}
export interface ChatThreadCommandsResult {
  commands: BoundedList38;
}
export interface ChatCommand {
  argumentHint: ChatActivityText;
  description: ChatActivityText;
  name: ChatName;
}
export interface ChatThreadFilesResult {
  files: BoundedList39;
  truncated: boolean;
}
export interface ChatAck {}
export interface ChatTabsResult {
  tabs: BoundedList40;
}
export interface ChatTab {
  tabId: TabId;
  threadId?: ChatThreadId | null;
}
export interface CliUsageResult {
  reports: BoundedList41;
}
export interface CliUsageReport {
  accountKey?: UsageAccountKey | null;
  cli: CliId;
  message?: DisplayText | null;
  paneId?: PaneId | null;
  retryAtMs?: DecimalU64 | null;
  status: CliUsageStatus;
  updatedMs?: DecimalU64 | null;
  windows: BoundedList42;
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
export interface NativeLease {
  expiresAtMs: DecimalU64;
  fence: DecimalU64;
  intentId: HostId;
  state: NativeWriterState;
}
export interface LocalIpcVersion {
  major: LocalIpcMajor;
  minor: number;
}
