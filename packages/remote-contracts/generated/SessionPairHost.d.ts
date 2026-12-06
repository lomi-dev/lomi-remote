// Generated from Rust JSON schema. Do not edit.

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
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
/**
 * Permission preset of one access direction. `Custom` is an explicit capability set.
 */
export type AccessPreset = "view" | "work" | "full" | "custom";

export interface SessionPairHost {
  capabilities: CapabilitySet;
  kind: PairMemberKind;
  name: DeviceDisplayName;
  preset: AccessPreset;
}
