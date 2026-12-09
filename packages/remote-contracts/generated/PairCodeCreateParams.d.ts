// Generated from Rust JSON schema. Do not edit.

export type HostId = string;
export type DeviceDisplayName = string;
export type PairSidHex = string;
export type PairPointHex = string;

export interface PairCodeCreateParams {
  hostId?: HostId | null;
  name: DeviceDisplayName;
  sid: PairSidHex;
  ya: PairPointHex;
}
