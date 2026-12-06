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
/**
 * Permission preset of one access direction. `Custom` is an explicit capability set.
 */
export type AccessPreset = "view" | "work" | "full" | "custom";
export type PairSlot = number;
export type DecimalU64 = string;

export interface PairAccessPutResult {
  access?: PairAccessRecord | null;
  epoch: DecimalU64;
}
export interface PairAccessRecord {
  access: PairAccess;
  fromSlot: PairSlot;
  toSlot: PairSlot;
  updatedAt: DecimalU64;
  version: DecimalU64;
}
/**
 * One access direction: what the viewing device may do on the sharing Host. A named preset
 * always carries exactly its capabilities; `custom` carries any non-empty closed set.
 */
export interface PairAccess {
  capabilities: CapabilitySet;
  preset: AccessPreset;
}
