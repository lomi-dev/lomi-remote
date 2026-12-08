// Generated from Rust JSON schema. Do not edit.

export type AccountId = string;
export type AccountSessionId = string;
export type ConsumerAuthorizationId = string;
export type DecimalU64 = string;
export type EnrollmentId = string;
export type EntryId = string;
export type EventCursor = string;
export type FileRevision = string;
export type HostAuthorizationId = string;
export type HostId = string;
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
export type OperationId = string;
export type PaneId = string;
export type RepoStateToken = string;
export type RepositoryId = string;
export type RequestId = string;
export type RuntimeId = string;
export type SessionEpoch = string;
export type TabId = string;
export type TerminalSessionId = string;
export type ApplicationMajor = 2;
export type LocalIpcMajor = 1;
export type TerminalProfile = "lomi-rust-grid-v1-experimental";
export type WindowIdentityId = string;
export type WorkspaceEpoch = string;
export type WorkspaceId = string;

export interface FoundationTypes {
  account_id: AccountId;
  account_session_id: AccountSessionId;
  consumer_authorization_id: ConsumerAuthorizationId;
  decimal_u64: DecimalU64;
  enrollment_id: EnrollmentId;
  entry_id: EntryId;
  event_cursor: EventCursor;
  file_revision: FileRevision;
  host_authorization_id: HostAuthorizationId;
  host_id: HostId;
  method: Method;
  operation_id: OperationId;
  pane_id: PaneId;
  repo_state_token: RepoStateToken;
  repository_id: RepositoryId;
  request_id: RequestId;
  runtime_id: RuntimeId;
  session_epoch: SessionEpoch;
  tab_id: TabId;
  terminal_session_id: TerminalSessionId;
  versions: VersionAxes;
  window_identity_id: WindowIdentityId;
  workspace_epoch: WorkspaceEpoch;
  workspace_id: WorkspaceId;
}
export interface VersionAxes {
  applicationMajor: ApplicationMajor;
  localIpc: LocalIpcVersion;
  terminalProfile: TerminalProfile;
}
export interface LocalIpcVersion {
  major: LocalIpcMajor;
  minor: number;
}
