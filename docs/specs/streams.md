# Streams

Host service: `crates/lomi-host/src/unix/tunnel_service.rs`. Only `directory` and `terminal`
are binary postcard; `rpc` (stream 0), `chat`, `files.watch` and the transfer announcements
are JSON. Every rpc request, stream open and control message passes the one authorization
check ([identity-consent.md](identity-consent.md)). A stream whose workspace is unshared, whose
grant is revoked or whose session ended is reset (404/401).

## rpc (stream 0)

`RpcEnvelope {requestId, timeoutMs (1..120000 ms), workspaceId?, call}`; answers are `result`,
`error` or a transfer answer. The method catalog (`lomi-remote-protocol/src/lib.rs:262-311`)
covers terminal lifecycle (`terminal.create|split|rename|move|close|restart`), files
(`list stat read searchNames create mkdir rename remove`), Git
(`repositories status diff log show stage unstage commit fetch push pull`) and chat
(`providers`, `threads.list`, `thread.get|create|update|setPermissions|delete`, `send`, `stop`,
`attachment.begin`). Terminal input, resize and lease messages are not rpc; they are messages
on the `terminal` stream. `operationId`, receipts and the error code set are unchanged; a
request unanswered when the tunnel closes is `outcomeUnknown` and is never resent.
Concurrency per tunnel and workspace: 4 reads and 1 mutation (`MAX_READS`); 16 calls per
tunnel, 32 per device, 64 per Host.

## directory

Host opens it first (stream 2) after `Welcome`. Postcard `DirectoryMessage`
(`lomi-remote-protocol/src/tunnel.rs:878-1000`): the first message is `Snapshot {seq, host,
workspaces}`; each later one is `Change {seq, Workspace(w) | Removed(id)}` replacing or
removing a whole workspace entry, so the device needs no diff logic. A `Snapshot` may repeat
(it replaces everything and continues `seq`).

- `host`: `name`, `platform`, `version`, `direct` (endpoints, [direct-path.md](direct-path.md)).
- `DirectoryWorkspace`: `id`, `epoch`, `context` (`runtimeId`, `runtimeGeneration`,
  `hostAccessEpoch`, `grantRevision`: what rpc calls carry), `name`, `capabilities` (this
  device's, limited by the control confirmation), `tabs` (name and layout of panes/splits,
  depth at most 16), `terminals`, `chats`.
- `terminals[]`: `paneId`, `tabId`, `title`, `state`, `sessionEpoch` (none without a live
  session), `lastActivityAt` (Unix ms of last input or output, rounded to 1 s, 0 without a
  live session), `agent` (only with `terminal.observe`; none for a plain shell): `cli` (the
  recognized foreground CLI, as `cli.usage` finds it), `busy` (the title starts with a braille
  spinner frame), `status` (`state`, `app` and `kind` of the last OSC 7501 record without an
  `id`), `signal` (last OSC 9;4 or `777;notify;Lomi;<cli>;*` body, OSC number first), `signalSeq` and `notices` (wrapping
  counters of `signal` reports and of freeform OSC 9 notifications, whose text is never
  kept). The Host scans the PTY output for them (`lomi-terminal-state` `AgentSignals`);
  The Host's terminal answers the `OSC 7501;?` support query itself. `status` and `signal` are dropped once the process group that wrote them leaves the
  foreground. Clients parse them as they parse the same sequences in a local terminal and
  turn counter changes (never the first values seen) into notifications.
- `chats[]`: `threadId`, `title`, `provider`, `model`, `mode`, `state` (`Idle|Generating|Error`;
  `Error` = last reply failed), `lastActivityAt`. Most recently active first, at most 50 per
  workspace (`DIRECTORY_CHATS`). So the session list renders without opening a stream.
- Rebuilt at the 250 ms housekeeping tick when the Host projection revision, the chat
  revision or the terminal agent revision (`lomi_terminal::agent_revision`) moved, otherwise
  every 2 s (`DIRECTORY_EVERY`). A device that does not read it
  (8 queued messages) later receives the whole difference.

**Core cache.** `directory.applyHostDirectory` stores the chats and terminals of each cached
workspace (skipped if the workspace epoch differs; terminal `agent` is not kept);
`directory.snapshot` returns them as
`workspaces[].chats` and `.terminals`; the sealed blob keeps them (optional keys, no version
bump). Metadata only, never content. Cached directories are shown before any tunnel exists.

## terminal

`OPEN {workspaceId, paneId, sessionEpoch, cols, rows, afterSeq?}` (device). Messages are
postcard `TerminalHostMessage` / `TerminalClientMessage` (`terminal_wire.rs`), one per
logical message.

| Host to device | Meaning |
| --- | --- |
| `Snapshot` | dimensions, cursor/modes, style table, both buffers as runs (`Text`, `Fill`, `Cells`) |
| `Delta` | `seq`, changed runs per buffer, scroll (`dropFront`), meta; self-contained style table |
| `Exit`, `Control {version, controlled}` | process end; lease changed hands |
| `Resync {reason}` | client fell behind or state invalid; a fresh `Snapshot` follows |
| `Lease`, `Released`, `InputAck`, `ResizeAck`, `Error {code}` | replies, in order |

Device to Host: `Input {inputSeq, bytes <= 16384}`, `Resize`, `Claim`, `Renew`, `Release`.
There is no ack message: stream credit is the acknowledgement. `OPEN` and the first `Claim`
may be sent back to back; the Host applies the OPEN size with the claim and holds the claim
until the snapshot is out. A client cursor resumes only at the model's current `seq`.

- **Model on the Host.** One terminal model per session; all clients see the same state
  (`lomi-terminal-state`). Clients hold no palette state.
- **Coalescing.** PTY bytes arriving within 4 ms of the previous delta wait for its end, so
  a burst costs one delta per window; a quiet start flushes at once; a batch is at most 48 KiB
  (`COALESCE`, `BATCH_MAX`, `lomi-terminal/src/lib.rs:465-470`).
- **Cell budget.** The model keeps at most 32 768 cells over both buffers and history:
  `(2 * rows + history) * cols <= 32768` with rows 2..256, cols 2..512, history at most 4096
  (`lomi-terminal-state/src/lib.rs:26,189-200`). A large view keeps its size and loses
  scrollback instead: `fit_history` trims history to `32768 / cols - 2 * rows` (a view with
  `2 * rows * cols > 32768` is refused). Wire messages are validated against the same bound
  (`MAX_CELLS`) and a 1 MiB message cap.
- **Slow client.** The per-subscriber backlog is 1 MiB (`ATTACHMENT_BYTES`); beyond it the
  subscriber gets `Resync {subscriber_overflow}` and a fresh snapshot. Resync reasons:
  `gap`, `stale_cursor`, `workspace_epoch_changed`, `runtime_changed`, `session_epoch_changed`,
  `profile_changed`, `subscriber_overflow`, `watch_overflow`, `snapshot_invalid`,
  `assembly_timeout`.
- **Lease.** One writer per terminal; a stream holds at most one lease; TTL 5 s
  (`LEASE_TTL`), renewed by `Renew`. A lease needs the control level; without confirmation
  the Host starts the D5 prompt.
- **Decoding in clients.** `terminal.decode` in the core turns a Host message into flat
  little-endian u32 words plus a UTF-8 blob (layout in `crates/lomi-remote-core/README.md`),
  `terminal.encode` builds client messages. No JSON on the render path.

## chat

`OPEN {workspaceId, threadId, after?: {messageId, streamSeq}}`. Frames are JSON
`ChatStreamFrame` (`lomi-remote-protocol/src/chat.rs`): `snapshot` (message parts, state,
`streamSeq`), `delta`, `activity` (upsert by id of one tool call or reasoning block of the
running message, its full current state), `message`, `thread`, `threadDeleted`, `resync`.
Resume sends a snapshot of the running message, its 32 newest activities, then deltas; the
prompt is never resent. Older activities come with `chat.thread.get` and the final message.
A message carries `activity`, `usage`, `errorKind`, `retryAtMs` and the turn's `changes`;
`truncated` marks content, activity details or a change list cut to fit 1 MiB. Backlog limit 128
frames or 1 MiB (`QUEUE_FRAMES`, `QUEUE_BYTES`, `remote_chat.rs:46-47`), then `resync`.
Text per frame at most 12 KiB, a `chat.send` text 64 KiB, a stored message copy 512 KiB.

Actions are rpc with `operationId`: `chat.send`, `chat.stop`, create/update/delete.
`chat.thread.setPermissions {operationId, threadId, expectedRevision, permissions}` sets the
mode (`read-only|edit|full`) and every device gets a `thread` event. Raising needs the
mode's `chat.permissions.*` right and the workspace ceiling (`SCOPE_DENIED`); lowering needs
`chat.send`. A running reply gives `CHAT_BUSY`; an API thread stays `read-only`.
`chat.thread.update` may change the model of a CLI thread between replies, and with
`providerId` move it to another provider of the same kind (a CLI thread then starts a new
session that receives the conversation as text).

Desktop parity (no new grant): `chat.turn.diff {threadId, messageId, path}` (`chat.read`)
returns the unified diff of one changed file of a turn; `chat.turn.undo {threadId,
messageId, paths?}` restores a turn's files and `chat.thread.rewind {threadId, messageId,
expectedRevision, restoreFiles}` deletes a user message and everything after it, optionally
undoing later turns, and returns its text plus fresh unsent copies of its files (both need
`chat.send` and the thread mode's right, `CHAT_BUSY` while a reply runs, an unknown
deadline is `OUTCOME_UNKNOWN`). `chat.thread.commands {threadId?, providerId}`
(`chat.read`) lists the agent's `/` commands the Host last saw; `chat.thread.files
{threadId}` (`chat.send`) lists the thread folder's files for `@` mentions (Git
`ls-files`, else a bounded walk; `truncated` past 20,000 paths or 1 MiB).

**Running turns** (stage B, no new grant). Each CLI thread keeps one warm process like the
desktop: Claude Code over bidirectional stream-json with `--permission-prompt-tool stdio`,
Codex over `codex app-server`, Kimi and Antigravity over ACP. The process is reused while
model, effort, permissions, system prompt and folder stay the same (else replaced and
resumed by its native session id); it is killed after 10 idle minutes, when the thread is
deleted, when access is lowered or revoked (idle ones too, so a session-wide approval never
outlives access) and when the Host exits. At most 8 warm processes per Host
(`HOST_MAX_LIVE`): a new one replaces the longest-idle; when all 8 run a turn the send's
reply fails with a "Too many chats" error. Stop interrupts through the protocol and kills
the process group after 5 s. Read-only Claude threads run in plan mode with a deny rule for
`Bash,Edit,Write,NotebookEdit` (plus `--restricted --strict-mcp-config`); `edit` accepts
edits and asks for everything else; `full` asks nothing.
`ChatThread.runState` is `idle|running|waiting` (`waiting`: an approval or a question is
pending) and every change sends a `thread` frame. An activity carries `approval
{requestId, state: pending|allowed|denied|expired, canRemember}` or `question {requestId,
items[{id, header, question, options[{label, description}], multiSelect, allowOther,
secret}], state: pending|answered|declined|expired, answers?[{id, values[]}]}`; a pending
one expires when the turn ends. All three calls need `chat.send` and the thread mode's
right (like `chat.send`), return `{}`, and a deadline gives `OUTCOME_UNKNOWN`:
`chat.steer {threadId, text}` adds text to the running Claude or Codex turn
(`UNSUPPORTED_CAPABILITY`: no turn or an agent that cannot steer, so the client queues it
as the next `chat.send`; `OUTCOME_UNKNOWN`: it may have reached the CLI, do not resend; it
counts against the send rate). `chat.answer {threadId, requestId, answers | null}` answers
or declines a question; only asked item ids are accepted (`INVALID_ARGUMENT`) and secret
answers are never stored. `chat.respond {threadId, requestId, decision:
allow|allow_session|deny}` answers a tool prompt. A request no longer pending is
`RESOURCE_NOT_FOUND`. The audit log records steer size and hash, answer declined or not,
and the decision, never prompt or answer text.

**Providers.** `chat.providers` lists CLI providers and API providers (`ChatKind::Api|Cli`,
OpenAI-compatible instances). API keys sit in the Host's secret storage; no method returns
a key and errors are redacted. Execution stays on the Host. Rates: 20 sends per minute,
30 thread creations per hour, 60 attachment announcements per minute.

**Attachments** go over `transfer`, not rpc: `chat.attachment.begin {threadId, name, size}`
(same checks as `chat.send`; `size` 1..8 MiB) returns a request id; the device opens
`transfer {requestId}` within 60 s, sends exactly `size` bytes in messages of at most
32 KiB (`TRANSFER_CHUNK`); the Host sniffs the type, stores the file and answers one
`ChatUploadFrame` (`done {attachment}` or `failed {code}`) and closes. Type limits: image
10 MB, PDF 20 MB, text 512 KB (`lomi-chat/src/attachments.rs`), at most 10 per message,
4 uploads at once per tunnel, an idle upload is reset after 30 s (408), 2 GiB per profile
(`RESOURCE_EXHAUSTED` past it). Unsent uploads are deleted after 24 h or with the thread.
The CLI sees only a per-thread folder of hardlinks.

**Push hook.** When a reply ends, the Host posts a content-free event (workspace id and an
opaque dedupe key; never text, title or Host name) to `POST /remote/hosts/{id}/push/events`
(`lomi-host-http/src/push.rs`). Best effort: queue 16, 12 per minute, events older than
60 s dropped, no retry, only while the actor offers a credential.

## files.watch, files and Git

`files.watch` is a JSON `FileWatchFrame` stream (`ack` first at `throughSeq` 0, `invalidated`,
`resyncRequired`); the Host checks the watch on its own 1 s fingerprint timer. Files and Git
methods are the rpc catalog, unchanged. Results of `files.read`, `git.diff`, `git.show` that
serialize to at most 16 KiB (`TRANSFER_INLINE_MAX`) are an ordinary inline `result`. Larger
ones answer with `RpcTransferResponse {transferStream, transferBytes, result}` whose bulk
field is empty; the Host opens a `transfer` stream (OPEN carries the request id), sends the
payload in messages of at most 32 KiB (JSON array of `GitDiffFile` for Git, raw bytes for
files), then closes. A transfer carries at most 8 MiB (`TRANSFER_MAX`). Limits: file preview
1 MiB, list page 200 entries, 4 parallel transfers.
