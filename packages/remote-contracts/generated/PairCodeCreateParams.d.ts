// Generated from Rust JSON schema. Do not edit.

export type DeviceId = string;
export type PairProofHex = string;
export type PairLookupHex = string;
export type DeviceDisplayName = string;

export interface PairCodeCreateParams {
  creatorDeviceId?: DeviceId | null;
  hostProof: PairProofHex;
  lookup: PairLookupHex;
  name: DeviceDisplayName;
}
