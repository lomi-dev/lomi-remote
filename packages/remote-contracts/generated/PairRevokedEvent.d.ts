// Generated from Rust JSON schema. Do not edit.

export type DecimalU64 = string;
export type PairId = string;
export type PairRevokedBy = "device" | "account" | "signout" | "expiry";

export interface PairRevokedEvent {
  epoch: DecimalU64;
  pairId: PairId;
  revokedBy: PairRevokedBy;
  seq: DecimalU64;
}
