// Generated from Rust JSON schema. Do not edit.

/**
 * Host to client. Replies to client messages come in the order of the requests.
 */
export type TerminalHostMessage =
  | "Released"
  | {
      Snapshot: Snapshot;
    }
  | {
      Delta: Delta;
    }
  | {
      Exit: {
        code?: number | null;
        seq: number;
      };
    }
  | {
      Control: {
        controlled: boolean;
        seq: number;
        version: number;
      };
    }
  | {
      Resync: {
        reason: ResyncReason;
      };
    }
  | {
      Lease: {
        expires_in_ms: number;
        next_input_seq: number;
        next_resize_seq: number;
        version: number;
      };
    }
  | {
      InputAck: {
        accepted: number;
        input_seq: number;
      };
    }
  | {
      ResizeAck: {
        cols: number;
        resize_seq: number;
        rows: number;
      };
    }
  | {
      Error: {
        code: string;
      };
    };
export type Run =
  | {
      Text: {
        col: number;
        style: number;
        text: string;
      };
    }
  | {
      Fill: {
        col: number;
        count: number;
        style: number;
        text: string;
      };
    }
  | {
      Cells: {
        cells: Cell[];
        col: number;
        style: number;
      };
    };
export type Color =
  | "Default"
  | {
      Indexed: number;
    }
  | {
      /**
       * @minItems 3
       * @maxItems 3
       */
      Rgb: [unknown, unknown, unknown];
    };
export type ResyncReason =
  | "gap"
  | "stale_cursor"
  | "workspace_epoch_changed"
  | "runtime_changed"
  | "session_epoch_changed"
  | "profile_changed"
  | "subscriber_overflow"
  | "watch_overflow"
  | "snapshot_invalid"
  | "assembly_timeout";

export interface Snapshot {
  alternate: Row[];
  colors: ColorEntry[];
  cols: number;
  cwd?: string | null;
  /**
   * History then screen: `base_y + rows` lines, each covering every column.
   */
  normal: Row[];
  rows: number;
  state: State;
  styles: Style[];
  /**
   * The sequence this state is current through.
   */
  through_seq: number;
  title?: string | null;
}
export interface Row {
  runs: Run[];
  wrapped: boolean;
}
export interface Cell {
  text: string;
  /**
   * 0 for the spacer behind a wide cell, 1, or 2.
   */
  width: number;
}
/**
 * A dynamically set palette entry (index 0..=258).
 */
export interface ColorEntry {
  index: number;
  /**
   * @minItems 3
   * @maxItems 3
   */
  rgb: [number, number, number];
}
/**
 * `active`: 0 normal, 1 alternate. `cursor_x` may equal the column count (a pending wrap).
 */
export interface State {
  active: number;
  cursor_blinking: boolean;
  /**
   * 0 block, 1 underline, 2 bar.
   */
  cursor_shape: number;
  cursor_x: number;
  cursor_y: number;
  /**
   * `MODE_*` bits.
   */
  modes: number;
  /**
   * 0 default, 1 utf8, 2 sgr.
   */
  mouse_encoding: number;
  /**
   * 0 none, 1 x10, 2 vt200, 3 drag, 4 any.
   */
  mouse_tracking: number;
}
/**
 * `flags` are the `FLAG_*` bits; `underline` is 0 (none) to 5 (dashed).
 */
export interface Style {
  bg: Color;
  fg: Color;
  flags: number;
  link?: Link | null;
  underline: number;
  underline_color?: Color | null;
}
export interface Link {
  id: string;
  uri: string;
}
export interface Delta {
  alternate?: BufferDelta | null;
  colors?: ColorEntry[] | null;
  cwd?: string | null;
  normal?: BufferDelta | null;
  seq: number;
  state?: State | null;
  styles: Style[];
  title?: string | null;
}
export interface BufferDelta {
  /**
   * Lines removed from the front (history that fell out) before anything else.
   */
  drop_front: number;
  /**
   * The line count after the change; new lines are appended at the end.
   */
  lines: number;
  rows: RowDelta[];
}
export interface RowDelta {
  /**
   * Index in the buffer's line list after the change (history first, then the screen).
   */
  index: number;
  /**
   * Only the changed cells; a row beyond the old line count is complete.
   */
  runs: Run[];
  wrapped: boolean;
}
