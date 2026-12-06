// Generated from Rust JSON schema. Do not edit.

export type PairProofHex = string;
export type DecimalU64 = string;
export type PairId = string;
export type IdentityFingerprintHex = string;
export type DeviceId = string;
export type HostId = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
export type PairSlot = number;

export interface PairCreatedEvent {
  deviceProof?: PairProofHex | null;
  epoch: DecimalU64;
  pairId: PairId;
  partner: PairMemberRecord;
  seq: DecimalU64;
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
