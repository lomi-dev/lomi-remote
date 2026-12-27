// Generated from Rust JSON schema. Do not edit.

export type DirectoryMessage =
  | {
      snapshot: DirectorySnapshot;
    }
  | {
      change: DirectoryUpdate;
    }
  | {
      "access.changed": AccessChanged;
    };
/**
 * @maxItems 4
 */
export type BoundedList = string[];
export type DisplayText = string;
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
/**
 * What this device may do there (ceiling of the workspace, limited by the device grant).
 */
export type CapabilitySet = Capability[];
export type ChatPermissions = "read-only" | "edit" | "full";
export type ChatModelId = string;
export type ChatProviderId = string;
export type DirectoryChatState = ("Idle" | "Generating") | "Error";
export type ChatThreadId = string;
export type ChatTitle = string;
export type DecimalU64 = string;
export type RuntimeId = string;
export type WorkspaceEpoch = string;
export type WorkspaceId = string;
/**
 * The logo of a workspace. An `Image` is fetched with `workspace.logo` (and cached by `sha256`);
 * a `Github` owner's avatar is loaded by the client. No logo: the client's default icon.
 */
export type DirectoryLogo =
  | {
      image: {
        mime: LogoMime;
        sha256: LogoSha256;
        size: LogoBytes;
      };
    }
  | {
      github: {
        owner: GithubOwner;
      };
    };
export type LogoMime = "image/png" | "image/jpeg" | "image/webp" | "image/svg+xml" | "image/x-icon";
export type LogoSha256 = string;
export type LogoBytes = number;
export type GithubOwner = string;
export type DirectoryLayout =
  | {
      Pane: PaneId;
    }
  | {
      Split: {
        axis: SplitAxis;
        first: DirectoryLayout;
        second: DirectoryLayout;
      };
    };
export type PaneId = string;
export type SplitAxis = "horizontal" | "vertical";
export type TabId = string;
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
export type SessionEpoch = string;
export type PaneState = "starting" | "publishing" | "running" | "exited" | "stopped" | "lost";
export type DirectoryChange =
  | {
      workspace: DirectoryWorkspace;
    }
  | {
      removed: WorkspaceId;
    };
export type CapabilitySet1 = Capability[];
/**
 * Permission preset of one access direction. `Custom` is an explicit capability set.
 */
export type AccessPreset = "view" | "work" | "full" | "custom";

export interface DirectorySnapshot {
  host: DirectoryHost;
  seq: number;
  workspaces: DirectoryWorkspace[];
}
export interface DirectoryHost {
  /**
   * Where the Host takes direct connections (P6.2); `None` while the listener is off. Travels
   * only here, inside the tunnel: the server never sees an address.
   */
  direct?: DirectEndpoints | null;
  name: DisplayText;
  platform: DisplayText;
  version: DisplayText;
}
export interface DirectEndpoints {
  addresses: BoundedList;
  /**
   * `SHA-256("lomi-remote/direct-listener" | hostId | hostFingerprint)[..16]`: binds the listing
   * to the Host key, so one cached for another key is dropped.
   *
   * @minItems 16
   * @maxItems 16
   */
  listener: [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number
  ];
  port: number;
}
export interface DirectoryWorkspace {
  capabilities: CapabilitySet;
  chats: DirectoryChat[];
  context: DirectoryContext;
  epoch: WorkspaceEpoch;
  id: WorkspaceId;
  logo?: DirectoryLogo | null;
  name: DisplayText;
  tabs: DirectoryTab[];
  terminals: DirectoryTerminal[];
}
export interface DirectoryChat {
  /**
   * Unix milliseconds.
   */
  lastActivityAt: number;
  mode: ChatPermissions;
  model: ChatModelId;
  provider: ChatProviderId;
  state: DirectoryChatState;
  threadId: ChatThreadId;
  title: ChatTitle;
}
/**
 * The rest of the `WorkspaceContext` that rpc calls on this workspace carry (`id` and `epoch`
 * above are its `workspaceId` and `workspaceEpoch`). A change is sent as an update.
 */
export interface DirectoryContext {
  grantRevision: DecimalU64;
  hostAccessEpoch: DecimalU64;
  runtimeGeneration: DecimalU64;
  runtimeId: RuntimeId;
}
export interface DirectoryTab {
  layout: DirectoryLayout;
  name: DisplayText;
  tabId: TabId;
}
export interface DirectoryTerminal {
  /**
   * The CLI running in the terminal and what it reports through OSC, for devices with
   * `terminal.observe`; `None` without either. Absent in older cached directories.
   */
  agent?: DirectoryAgent | null;
  /**
   * Unix milliseconds of the last output or input, rounded to 1 s; 0 while there is no live
   * session.
   */
  lastActivityAt: number;
  paneId: PaneId;
  /**
   * `None` while the pane has no live session.
   */
  sessionEpoch?: SessionEpoch | null;
  state: PaneState;
  tabId: TabId;
  title: DisplayText;
}
/**
 * A CLI agent in a Host terminal: its identity (foreground process) and its raw activity
 * reports, which clients parse as they parse the same sequences in a local terminal. No
 * notification text: only counters.
 */
export interface DirectoryAgent {
  /**
   * The title starts with a spinner frame.
   */
  busy: boolean;
  /**
   * The recognized CLI in the foreground.
   */
  cli?: CliId | null;
  /**
   * Counts freeform OSC 9 notifications (wrapping).
   */
  notices: number;
  /**
   * The last OSC 9;4 or Lomi OSC 777 body from the foreground CLI, OSC number first.
   */
  signal?: DisplayText | null;
  /**
   * Counts `signal` reports (wrapping).
   */
  signalSeq: number;
  /**
   * The last OSC 7501 status (`state=...`, without texts) from the foreground CLI.
   */
  status?: DisplayText | null;
}
export interface DirectoryUpdate {
  change: DirectoryChange;
  seq: number;
}
/**
 * Sent by the Host right after the `Snapshot` and whenever this device's access changes.
 */
export interface AccessChanged {
  access: PairAccess;
  seq: number;
}
/**
 * One access direction: what the viewing device may do on the sharing Host. A named preset
 * always carries exactly its capabilities; `custom` carries any non-empty closed set.
 */
export interface PairAccess {
  capabilities: CapabilitySet1;
  preset: AccessPreset;
}
