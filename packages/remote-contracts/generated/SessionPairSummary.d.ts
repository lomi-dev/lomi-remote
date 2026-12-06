// Generated from Rust JSON schema. Do not edit.

export type DecimalU64 = string;
export type PairId = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
export type PairSlot = number;

export interface SessionPairSummary {
  epoch: DecimalU64;
  pairId: PairId;
  partner: SessionPairPeer;
  you: PairSlot;
}
export interface SessionPairPeer {
  kind: PairMemberKind;
  lastSeenAt?: DecimalU64 | null;
  name: DeviceDisplayName;
  slot: PairSlot;
}
