// Generated from Rust JSON schema. Do not edit.

/**
 * Externally tagged (postcard has no self-describing tags).
 */
export type HostGreeting =
  | {
      welcome: Welcome;
    }
  | {
      approvalPending: ApprovalPending;
    }
  | {
      staleEpoch: StaleEpoch;
    }
  | {
      updateRequired: UpdateRequired;
    }
  | {
      controlPending: ControlPending;
    };
export type OlderSide = "host" | "client";

/**
 * The directory itself goes on the `directory` stream; `directory` says whether it will follow.
 */
export interface Welcome {
  directory: boolean;
}
/**
 * `reveal` is the Host's secret SAS value (audit H3-1): the device checks it against the
 * commitment from handshake message 2 and derives the 6-digit confirmation code itself. The
 * Host never sends a code number.
 */
export interface ApprovalPending {
  deadlineMs: number;
  /**
   * @minItems 32
   * @maxItems 32
   */
  reveal: [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number
  ];
}
export interface StaleEpoch {
  authEpoch: number;
  hostAccessEpoch: number;
  runtimeGeneration: number;
}
export interface UpdateRequired {
  olderSide: OlderSide;
}
/**
 * The owner is asked on the Host to confirm control for this tunnel. `reveal` is the same
 * value as in `ApprovalPending`; the device derives and shows its own copy of the code.
 */
export interface ControlPending {
  deadlineMs: number;
  /**
   * @minItems 32
   * @maxItems 32
   */
  reveal: [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number
  ];
}
