// Generated from Rust JSON schema. Do not edit.

export type PairExchange = number;
export type PairId = string;
export type PairSidHex = string;
export type IdentityFingerprintHex = string;
export type DeviceId = string;
export type HostId = string;
export type PairMemberKind = ("desktop" | "mobile" | "web") | "host";
export type DeviceDisplayName = string;
export type PairPointHex = string;

export interface PairCodeOpenResult {
  exchange: PairExchange;
  pairId: PairId;
  sid: PairSidHex;
  viewer: PairOpenViewer;
  ya: PairPointHex;
}
export interface PairOpenViewer {
  deviceFingerprint?: IdentityFingerprintHex | null;
  deviceId?: DeviceId | null;
  hostFingerprint?: IdentityFingerprintHex | null;
  hostId?: HostId | null;
  kind: PairMemberKind;
  name: DeviceDisplayName;
}
