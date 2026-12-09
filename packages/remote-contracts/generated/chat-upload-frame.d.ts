// Generated from Rust JSON schema. Do not edit.

/**
 * The only message the Host sends on an upload `transfer` stream, right before it closes it.
 */
export type ChatUploadFrame =
  | {
      attachment: ChatAttachment;
      type: "done";
    }
  | {
      code: ErrorCode;
      type: "failed";
    };
export type ChatAttachmentId = string;
export type ChatAttachmentKind = "image" | "pdf" | "text";
export type ChatName = string;
export type ChatFileName = string;
export type DecimalU64 = string;
export type ErrorCode =
  | "INVALID_ARGUMENT"
  | "AUTH_REQUIRED"
  | "SCOPE_DENIED"
  | "WORKSPACE_UNSHARED"
  | "REPOSITORY_EXECUTION_REQUIRED"
  | "PROTECTED_PATH"
  | "RESOURCE_NOT_FOUND"
  | "OPERATION_NOT_FOUND"
  | "STALE_EPOCH"
  | "REVISION_CONFLICT"
  | "FILE_CHANGED"
  | "IDEMPOTENCY_CONFLICT"
  | "HOST_BUSY"
  | "CHAT_BUSY"
  | "CONTROL_REQUIRED"
  | "CONTROL_REVOKED"
  | "SESSION_EXITED"
  | "RESYNC_REQUIRED"
  | "DIRECTORY_NOT_EMPTY"
  | "CREDENTIALS_REQUIRED"
  | "GIT_IDENTITY_REQUIRED"
  | "UNSUPPORTED_CAPABILITY"
  | "OUTCOME_UNKNOWN"
  | "OPERATION_EXPIRED"
  | "UPDATE_REQUIRED"
  | "RESOURCE_EXHAUSTED"
  | "PAIR_CODE_INVALID"
  | "PAIR_CODE_CANCELLED"
  | "PAIR_EXISTS"
  | "PAIR_KIND_INVALID"
  | "REAUTH_REQUIRED"
  | "FRESHNESS_REQUIRED"
  | "SERVICE_UNAVAILABLE"
  | "DEADLINE_EXCEEDED";

export interface ChatAttachment {
  attachmentId: ChatAttachmentId;
  kind: ChatAttachmentKind;
  mime: ChatName;
  name: ChatFileName;
  size: DecimalU64;
}
