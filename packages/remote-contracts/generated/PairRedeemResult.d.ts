// Generated from Rust JSON schema. Do not edit.

export type PairProofHex = string;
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
/**
 * @maxItems 2
 */
export type BoundedList2 = PairAccessRecord[];
export type IdentityFingerprintHex = string;
export type DeviceId = string;
export type HostId = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
/**
 * @maxItems 2
 */
export type BoundedList = PairMemberRecord[];
export type PairId = string;

export interface PairRedeemResult {
  hostBundle: unknown;
  hostProof: PairProofHex;
  pair: PairRecord;
}
export interface PairRecord {
  access: BoundedList2;
  createdAt: DecimalU64;
  epoch: DecimalU64;
  members: BoundedList;
  pairId: PairId;
  you?: PairSlot | null;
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
export interface PairMemberRecord {
  deviceFingerprint?: IdentityFingerprintHex | null;
  deviceId?: DeviceId | null;
  hostFingerprint?: IdentityFingerprintHex | null;
  hostId?: HostId | null;
  kind: PairMemberKind;
  lastSeenAt?: DecimalU64 | null;
  name: DeviceDisplayName;
  slot: PairSlot;
}
