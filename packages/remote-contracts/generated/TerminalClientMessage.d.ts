// Generated from Rust JSON schema. Do not edit.

/**
 * Client to Host. The stream is bound to one terminal and holds at most one lease, so
 * requests carry no lease token.
 */
export type TerminalClientMessage =
  | ("Claim" | "Renew" | "Release")
  | {
      Input: {
        bytes: number[];
        input_seq: number;
      };
    }
  | {
      Resize: {
        cols: number;
        resize_seq: number;
        rows: number;
      };
    };
