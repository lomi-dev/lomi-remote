// Generated from Rust JSON schema. Do not edit.

export type PairConfirmHex = string;
export type PairId = string;
export type DecimalU64 = string;

export interface PairConfirmedEvent {
  deviceConfirm: PairConfirmHex;
  pairId: PairId;
  seq: DecimalU64;
}
