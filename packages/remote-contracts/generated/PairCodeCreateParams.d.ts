// Generated from Rust JSON schema. Do not edit.

export type PairProofHex = string;
export type HostId = string;
export type PairLookupHex = string;
export type DeviceDisplayName = string;

export interface PairCodeCreateParams {
  deviceProof: PairProofHex;
  hostId?: HostId | null;
  lookup: PairLookupHex;
  name: DeviceDisplayName;
}
