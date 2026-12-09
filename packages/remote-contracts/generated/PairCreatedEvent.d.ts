// Generated from Rust JSON schema. Do not edit.

export type DecimalU64 = string;
export type PairConfirmHex = string;
export type PairId = string;
export type IdentityFingerprintHex = string;
export type DeviceId = string;
export type HostId = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
export type PairSlot = number;
export type PairSidHex = string;
export type PairPointHex = string;

export interface PairCreatedEvent {
  epoch: DecimalU64;
  hostConfirm?: PairConfirmHex | null;
  pairId: PairId;
  partner: PairMemberRecord;
  seq: DecimalU64;
  sid?: PairSidHex | null;
  yb?: PairPointHex | null;
  you: PairSlot;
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
