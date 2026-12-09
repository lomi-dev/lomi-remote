// Generated from Rust JSON schema. Do not edit.

export type DeviceId = string;
export type PairConfirmHex = string;
export type DeviceDisplayName = string;
export type PairSidHex = string;
export type PairPointHex = string;

export interface PairRedeemParams {
  deviceId?: DeviceId | null;
  hostConfirm: PairConfirmHex;
  name: DeviceDisplayName;
  sid: PairSidHex;
  yb: PairPointHex;
}
