# Structural hunt: straumr-sftp and straumr-family-tests

Scope: `crates/straumr-sftp/src/` (about 6.1k lines over 13 files) and
`crates/straumr-family-tests/` (one 399-line test file). This comes from
reading the code only. Nothing was built or run.

Findings are numbered so they can be referenced: **T** for axes that should be
types, **D** for decisions made in several places, **S** for structure, **B**
for bugs and surprises.

---

## Summary, by payoff

1. **D1. Session liveness is decided in two places, and they already disagree.**
   `Error::is_fatal()` says `Protocol` is fatal. But `read_dir` returns
   `Error::Protocol` for an unsafe listing name, and `Client.dead` stays false,
   so the session is still usable. A caller who follows `is_fatal()` throws
   away a working session. A caller who follows `is_usable()` keeps one that
   the error docs call gone.
2. **T1/T2. Remote paths, handles and status codes travel as `&[u8]`, `Vec<u8>`
   and `u32`.** As a result, `check_path` runs at about 20 entry points plus
   the encoder. `from`/`to` and `target`/`link` can be swapped, and the
   symlink order is reversed from the draft, so a swap there is a real
   hazard. Status codes are compared to integers in seven places.
3. **D2. Which errors invalidate a checkpoint** is decided separately for
   download and upload, with different answers, and a third time in a doc
   comment.
4. **D3/S2. Process supervision is written twice**, once per driver. The
   copies already differ: the Tokio driver never fills `Failure::cleanup`.
5. **T4. Errors that carry `&'static str` or `String`** (`LimitExceeded`,
   `TimedOut`, `Changed`, `Unsupported`, `Protocol`) stop callers from
   branching on which limit, which timeout or which change.
6. **D4. Which extension a request needs** is decided at each call site in the
   client, not by the request.
7. **Family tests.** They exercise two example helper files and the WebSocket
   upgrade seam. That seam is loosely typed (`Box<dyn Any>`) and the
   handshake glue lives only in an example. That glue belongs in `straumr-ws`.
   `straumr-sftp` is not covered by the family tests at all, which is right.

---

## 1. Axes that should be types

### T1. `RemotePath`, plus typed path pairs

Today a remote path is `&[u8]` everywhere: `client.rs` methods, `Request`
fields, the checkpoints, `InterruptedUpload`, and `Error::CommitUnknown`.

- `check_path` (`wire.rs:841`) runs in `put_path` and again at the start of
  nearly every `Client` method (`client.rs:428, 485, 491, 496, 501, 511, 561-562,
  568-569, 576-577, 584-585, 591, 617, 688, 901, 1043, 1193`). The comment at
  `client.rs:424` explains the second check: an invalid call must not settle
  requests left by another operation. That is a legitimate re-check, but a
  type would make it unnecessary. A `RemotePath` that is validated when it is
  built (non-empty, no NUL) cannot fail during encoding, and there is no
  entry point left that could forget the check.
- Swappable pairs: `rename(from, to)`, `posix_rename(from, to)`,
  `hard_link(from, to)` and `symlink(target, link)`. `Request::Symlink` puts
  the fields on the wire in OpenSSH order, which is the reverse of the draft
  (`wire.rs:331`, `api.rs:135`). Two `&[u8]` arguments in a deliberately
  unusual order are a slot that is easy to get wrong. With `SymlinkTarget`
  (opaque bytes, which may legitimately be relative or dangling) and
  `RemotePath` for `link`, the compiler catches a swap.
- Path grammar is decided in three places. `create_dir_all` splits on `/` and
  skips repeated slashes (`client.rs:513`). `temporary_name` finds the last
  component and refuses `""`, `.` and `..` (`client.rs:1343`). `RemoteName::in_dir`
  joins (`types.rs:268`). `RemoteName` already owns the rule for one
  component. `RemotePath` should own `parent()`, `file_name()`, `ancestors()`
  and `join(&RemoteName)`, so that all three sites read from one grammar.
- `show(path)`, which calls `sanitize_line`, runs again for each error and
  each `RemoteFile`. With a `Display` impl on `RemotePath`, that conversion
  happens in one place.

### T2. `StatusCode` enum instead of `u32`

`wire::status` is a module of `u32` constants. `Status.code: u32` and
`Error::Status { code: u32 }` carry the value, and `Error::status() ->
Option<u32>` returns it. Classification is done by integer comparison at:

- `client.rs:1323` (`ok`): OK.
- `client.rs:375`: commit succeeded when the code is OK.
- `client.rs:384`: the temporary file is gone when the code is OK or
  NO_SUCH_FILE.
- `client.rs:844`: fstat is treated as unsupported when the code is FAILURE
  or OP_UNSUPPORTED.
- `client.rs:649, 781, 995`: EOF.
- `session.rs:248, 266`: not OK.
- `error.rs:175, 180, 295-300`: not found, permission denied, mapping to
  `io::ErrorKind`.
- `client.rs:530`: the client mints its own `Error::Status { code: FAILURE,
  message: "exists and is not a directory" }`. That is a server status the
  server never sent.

Proposal: a `#[non_exhaustive] enum StatusCode { Ok, Eof, NoSuchFile, ...,
Other(u32) }` with methods for these questions (`means_absent`,
`means_unsupported`). Construct `Error::Status` only from a real `Status`.
The client-made "not a directory" case should become its own variant,
`Error::NotADirectory { path }`.

### T3. `Handle` newtype

Handles are `Vec<u8>` (`Reply::Handle`, `RemoteFile.handle`,
`Client.transient`, `Client.closing`). The `MAX_HANDLE` bound is checked in
two places: decode (`wire.rs:606`) and `close_abandoned` (`session.rs:148`).
A `Handle` that can only be made by the decoder makes the second check
impossible to need, and stops a path from being passed where a handle goes.
Both are `&[u8]` in `Request` today.

### T4. Errors that say *what* only in prose

The point here is that a caller cannot branch on the outcome.

- `LimitExceeded(&'static str)` mixes three different things. The caller's
  own limit ("the file is larger than the caller allows", `client.rs:922`;
  `max_entries`). A fixed limit of this crate (`MAX_LISTING`,
  `MAX_OUTSTANDING`, "a file offset beyond 64 bits"). An encoder overflow.
  A tool that wants to say "raise `max_size`" has to match on the text.
  Suggested type: `LimitExceeded(Limit)`, where `Limit` is one of
  `MaxSize { limit }`, `MaxEntries`, `ListingBytes`, `Outstanding`,
  `RequestTooLong` or `Offset`.
- `TimedOut(&'static str)` covers connect, the session deadline, no progress,
  and (through the `last_words` and shutdown paths) cleanup. It should be
  `TimedOut(Timeout)` with `Connect`, `Deadline` or `Idle`. Today
  `client.rs:204-205` already makes this distinction and then flattens it to
  text.
- `Changed(String)` has four causes: size or time differs from the
  checkpoint, shorter than the checkpoint, ended before its size, and changed
  during the transfer (`client.rs:939-1027, 1100`). A resuming caller wants
  to tell "start over" apart from "retry later", so this should be a `Change`
  enum.
- `Unsupported(&'static str)` mixes extension names (`client.rs:610`) with
  "stating the size of an open file" (`client.rs:1098`). It should be
  `Unsupported(Capability)`, which ties into D4.
- `Protocol(String)` is fine for a bug report. But D1 needs one of its
  causes, a hostile listing name, to be a distinct variant
  (`UnsafeName(RemoteName-ish bytes)`), because it is not a broken protocol.
- `Failure.exit: Option<String>` (`error.rs:12`) is an `ExitStatus` rendered
  to text in both drivers (`blocking.rs:202`, `tokio.rs:268`), so a caller
  cannot branch on the exit code or signal. Keep the code and signal as typed
  fields, `Option<i32>` and `Option<i32>`, and render them in `Display`.
- `PipeFailure.operation: &'static str` and `Error::Status.operation:
  &'static str` are closed sets of strings. They should be enums
  (`PipeOp::{ReadOutput, WriteInput, FlushInput, ReadStderr, Wait, Kill,
  Reap}` and `Op::{Stat, Open, Rename, ...}`). The second can be derived from
  the `Request` variant instead of being passed beside it, which also removes
  the risk of passing `"rename"` for a `PosixRename`.

### T5. Open flags and modes

`Sftp::open(path, flags: u32, attrs)` is public, and `wire::open` documents
"TRUNCATE needs CREATE" and "EXCLUSIVE needs CREATE" (`wire.rs:57-59`)
without enforcing either. Proposal: an `OpenOptions` builder, as in std,
that cannot express an invalid combination. The client builds its flags in
three places (`client.rs:926, 1071-1077, 1235`), and those can move to the
same builder.

`permissions: Option<u32>` serves as both `st_mode`, which includes the type
bits (`is_dir`/`is_file` read `S_IFMT` from it), and the chmod argument
(`with_permissions`, `set_permissions(mode: u32)`, `UploadOptions.mode`,
`create_dir(mode)`). A caller can pass `S_IFDIR | 0o755` to chmod. Proposal:
`Mode` (permission bits only, masked to `0o7777`) and `FileType` derived on
read.

### T6. Tuples in `Attrs`

`uid_gid: Option<(u32, u32)>` and `times: Option<(u32, u32)>` (accessed,
modified). Both pairs can be swapped silently on construction. `mtime()`
widens to `u64` while the wire value is `u32`, and
`DownloadCheckpoint.mtime: Option<u64>` stores the widened value. Proposal:
named structs `Owner { uid, gid }` and `Times { accessed, modified }`, with a
`SystemTime` accessor. `extended: Vec<(Vec<u8>, Vec<u8>)>` and the session's
`extensions: Vec<(Vec<u8>, Vec<u8>)>` (public through `Sftp::extensions()`)
are loosely keyed maps. A small `Extensions` type with `get(name)` and
`supports(Extension)` would replace `Session::supports(name, version)`, which
takes two bare byte slices that can be swapped.

### T7. Booleans that are really variants

- `is_ssh: bool` passes through `from_process` → `start` → `Client::start` →
  `ssh::startup_error` (`client.rs:99`, `blocking.rs:559`, `tokio.rs:420`).
  It selects how a startup failure is classified. It should be an enum, or
  better a classifier object (`Option<SshStartup>` that holds the
  `HostKeyLog`; see D3).
- `SshCommand { accepts_new: bool, inherits_environment: bool }` and
  `build_command(_, snapshot_environment: bool)`. Three booleans together
  describe one environment policy: `Isolated`, `Inherit`, or
  `Snapshot(Vec<(OsString, OsString)>)`. The comment at `ssh.rs:247` says
  `Command` hides its inheritance setting. That is why the policy should be
  owned data and not something rebuilt from `Command` afterwards. Today
  `ValidatedSshConfig::command` rebuilds the command with `skip(2)` to drop
  the old `-o ConnectTimeout=` pair (`ssh.rs:184`), which depends on the
  argument layout chosen at `ssh.rs:393`. Keeping the arguments as data and
  rendering the `Command` last would remove that positional coupling.
- `SessionOptions.chunk_size: u32` ("zero requests one byte") and
  `window: usize` ("zero requests one slot") should be `NonZeroU32` and
  `NonZeroUsize`. The clamps at `client.rs:813, 824, 835` exist only because
  of the zero case.
- `SessionOptions` timeouts are validated only at connect
  (`types.rs:38`). A `SessionOptions::new()` builder, or a validated
  wrapper, would give the same "nothing was started" guarantee earlier. This
  is low priority.

---

## 2. Decisions made in more than one place

### D1. "Is the session still usable after this error?" (they disagree)

The sites:
- `Error::is_fatal()` (`error.rs:192`), a fixed list of variants that
  includes `Protocol`.
- `Client.dead`, which `die()` sets from `step()`/`fail()`, `give_up()`,
  `close()` and `abort()`.
- `Session.failed` (`session.rs:57`), set when `receive` fails.
- The doc comment on `Error` (`error.rs:74`): "After TimedOut, Closed or
  Protocol the connection is gone".
- `Client::local` (`client.rs:295`) uses `is_fatal()` to decide whether to
  kill the session.

Where they disagree:
- `RemoteName::new` returns `Error::Protocol` for an unsafe listing name
  (`types.rs:211`). `read_dir_inner` passes it up, `finish` settles, and the
  session stays live (`dead == false`, `is_usable() == true`), while
  `is_fatal()` returns true. The same holds for `refused()`'s "an unfit reply"
  `Protocol`, although the session should make that one unreachable.
- `Limits::decode` failing in `handshake` (`client.rs:149`) is a `Protocol`
  error after the session is ready. Startup fails, so in practice this is
  harmless.
- `Session::request` does not check `failed`. Only `Client.dead` protects
  it.

Owner: make liveness a property of the `Client`/`Session` state, and have
the error *report* it, not *predict* it. Two ways to do that. Either
`Client` returns errors that carry `session_ended: bool`, set by `die()`.
Or `is_fatal` is deleted and callers use `is_usable()`. Hostile names should
become a non-fatal variant of their own (T4).

### D2. "Does this error invalidate the checkpoint?" (sites differ)

The sites:
- `download`: reset on `Changed` (`client.rs:909`).
- `upload`: reset on `Changed | SizeMismatch` (`client.rs:1055`).
- The doc of `Error::Changed`: "the checkpoint has been reset". The doc of
  `SizeMismatch` says nothing about the checkpoint.

The two lists differ today. The difference may be intended, since a
download has no `SizeMismatch`, but nothing records that it is intended.

The rule "a checkpoint belongs to one path" is also written twice
(`client.rs:902-906` and `1044-1048`), copied exactly.

Owner: a `Checkpoint` trait or a shared `CheckpointState { path, offset }`,
with `bind(path) -> Result<()>` and `invalidate_on(&Error)`. Better still,
`Error` gets a method `invalidates_checkpoint()`, so callers and the client
read one answer.

### D3. Startup failure classification

The question is why a connection attempt failed: `Connect`, `HostKey` or
`Authentication`. These sites answer it:
1. `Client::start` (`client.rs:131-138`) maps `TimedOut` to connect timeout,
   maps `Closed` after `is_ready` to `Connect`, and otherwise calls
   `ssh::startup_error`.
2. `ssh::startup_error` / `classify` (`ssh.rs:862-888`) works from the
   stderr text.
3. `HostKeyLog::finish` (`ssh.rs:801-844`) re-runs `classify` on the `-E`
   log and then rewrites `failure.message` back to stderr, but only for
   `Connect`.
4. The connect wrappers repeat `match log { Some(log) => log.finish(result),
   None => result }` four times (`blocking.rs:528-547`, `tokio.rs:386-408`).

Number 3 exists because `-E` moves OpenSSH's own messages out of stderr. So
which text gets classified depends on whether diagnostics are enabled
(`for_driver` only adds `-E` when `straumr_diagnostics::enabled()`). This
is a classification path that changes with a diagnostics switch.
`HostKey`/`Authentication` then carry the log text as `message`, while
`Connect` carries stderr.

Owner: an `ssh::Startup` value made by `for_driver()`. It owns the optional
log, holds both text sources, and exposes one `classify(Failure) -> Error`.
`Client::start` takes `Option<&Startup>` in place of `is_ssh`, and the four
wrappers collapse into one.

### D4. "Which extension does this request need?"

The sites:
- `need(Extension::POSIX_RENAME)` in `posix_rename` and in `upload_atomic`
  when not exclusive.
- `need(HARDLINK)`.
- `need(STATVFS)`.
- `need(FSYNC)` in `sync_file`, `upload` when `options.fsync`, and
  `upload_atomic` when `options.fsync`.
- `supports(LIMITS)` in the handshake.

All of these are in `client.rs`. The encoder separately decides which
extension name to write for each `Request` variant (`wire.rs:476-501`).
`send_file` sends `Request::Fsync` and relies on its *callers* having called
`need` first. A new caller of `send_file` could skip that.

Owner: `Request::extension(&self) -> Option<Extension>`, next to the
encoder. Then `Session::request` refuses an unsupported request with
`Error::Unsupported(Capability::Extension(..))`. The checks at the start of
`upload` and `upload_atomic` stay as an early check (re-checking the same
answer), but they read from the same function.

`wire::extension` (byte constants) and `wire::Extension` (name and version)
also name the same five things twice. `extension::*` exists only so that the
encoder and public users get `&[u8]`. Make `Extension` public and drop the
module.

### D5. Reply shape

The question is which reply fits which request.
- `Session::queue` maps a `Request` to an `Expect` (`session.rs:165-174`),
  and `accept` checks the fit, including a full trial decode of `StatVfs` and
  `Limits` payloads (`session.rs:253-254`).
- Each client method then matches the reply shape again (`Reply::Attrs(a) =>
  ..., other => refused(...)`), and decodes the payload a second time
  (`client.rs:149, 595`).
- `refused()` keeps a `Protocol("an unfit reply")` branch for shapes the
  session already ruled out (`client.rs:1337`).

This is one answer checked twice, and the extended payloads are parsed
twice. The deeper problem is that the shape cannot be expressed in the type
system. Proposal: typed calls, `session.request::<Stat>(path) ->
Ticket<Attrs>`, where `Ticket<R>::take()` returns `Result<R, Status>`. The
session decodes once into the typed answer (`StatVfs`, `Limits`,
`OneName(Vec<u8>)`, `Data(Vec<u8>)`). Then `refused`'s unreachable branch,
the `Name(mut names) if !names.is_empty()` guard (`client.rs:453`) and the
second decodes all go away. This is the same move as the typestate engine in
`ed029df`.

### D6. "When must this phase end?"

The rule is the lesser of the hard deadline and a phase timeout. It is
written three times: `step` (`client.rs:186-187`), `last_words` (`231-232`)
and `close` (`1291-1292`). There are also two "start + duration" functions
with *different overflow policies*. `client::after` falls back to `start`,
which means it is due immediately. `limits::deadline` returns an
`InvalidConfig` error. Owner: one `Client::bounded(timeout) -> Instant`,
and one overflow policy.

### D7. Resuming into a local file and uploading from one

The rule is: create only when offset is 0, refuse a local file shorter than
the checkpoint, truncate to the offset, then seek.
- Blocking: `LocalFile::file` (`blocking.rs:463-481`).
- Tokio: `open_download` (`tokio.rs:73-89`).

The two agree today. `upload_file` is also duplicated
(`blocking.rs:681-696`, `tokio.rs:548-565`), and neither copy checks that the
local source is at least `checkpoint.offset` long. A seek past the end
succeeds and the upload then sends nothing. The size check at the end only
compares against `next`, so this passes silently. Owner: a sans-IO
`LocalResume { offset }` that returns the open plan and the check. Each
driver then runs the plan with its own file API.

### D8. "Is this path an existing directory?" (within `create_dir_all`)

The same three-way rule appears twice inside one function
(`client.rs:520-539` and `545-551`): `is_dir()`, or permissions unknown
followed by an opendir probe. Extract it as `async fn is_directory(path) ->
Result<Option<bool>>`. This is small, but it is one decision.

### D9. Process supervision, per driver (they disagree)

The questions are when the process is gone, what we learned when it ended,
and how it is killed and reaped. Each driver answers them on its own:
- Blocking: `Process::failure`, `Pipes::stop` (kill, reap thread, records a
  `cleanup` `PipeFailure`), `poll_until`, and the stderr thread with
  non-blocking backoff (`blocking.rs:184-336, 586-620`).
- Tokio: `Pipes::poll_failure`, `abort` (`start_kill`, a reaper task *only*
  when a host-key log exists, and otherwise `kill_on_drop` with orphan
  reaping), and the stderr task (`tokio.rs:91-102, 259-330, 446-463`).

Where they disagree: Tokio never sets `Failure::cleanup` or records a kill
failure into `Failure`. Blocking does. Blocking's `complete` condition
requires both "exited or wait failed" and "stderr ended". Tokio gives up on
stderr at `late`. The two shapes are close, but nothing ties them together.

Owner: a `ProcessFailure` accumulator, shared and sans-IO, that takes
events (exit, wait error, stderr chunk, stderr end, kill error) and answers
`is_complete()` and `failure()`. The drivers only feed it events.

### D10. Retry and backoff for "would block"

`REAP_BACKOFF_*` doubling loops appear in `poll_until`, the blocking stderr
thread, and `windows_pipe::read_async`. Agreement here is harmless. I list
it only because S2 would absorb it.

Not findings (these are deliberate re-checks): the `max_entries` check
before and after `.`/`..` filtering (`client.rs:653, 669`), and
`MAX_PACKET` checked in the encoder and in the decoder.

---

## 3. Structure

### S1. Split `wire.rs` from the public surface it carries

`wire.rs` holds the codec, plus `Attrs` and `StatVfs`/`Limits` (public
domain types re-exported from the crate root), plus `check_path` (a client
rule), plus `protocol()` (an error constructor used crate-wide). `lib.rs`
makes both `wire` and `session` `pub`. The comment above `windows_pipe` in
`lib.rs:16-17` is about `wire` and sits in the wrong place. Proposed layout:
- `proto/` with `codec.rs` (Reader, put_*, `Request`/`Message` encode and
  decode), `kinds.rs` (message kinds, attribute flags), `status.rs`
  (`StatusCode`), `extension.rs` (`Extension` and `Request::extension`).
- `model/` with `Attrs`, `Mode`, `Times`, `StatVfs`, `Limits`,
  `RemotePath`, `RemoteName`, `Handle`. These are the domain types, and they
  are separate from the codec.
- `session.rs` as the sans-IO core, with typed tickets (D5).

### S2. Driver-shared parts that live in the wrong place

`ssh.rs` (1063 lines) does three jobs. It builds the command line (its real
job). It defines `Tail`, the stderr accumulator that both drivers use. And
it defines `HostKeyLog`, a temporary directory and a diagnostics hook. It
also has `pipe_stdio`/`prepare_process`, which `from_command` uses for
non-ssh commands. `Tail` and process supervision (D9) belong in a
`process.rs`. The `ssh` module should yield an `SshLaunch { command,
startup: Startup }` and know nothing about drivers.

`blocking.rs` and `tokio.rs` each contain a driver (`Pipes`), process
handling, local-file sinks, connect wrappers and the public `Sftp`. Proposed
split: `driver/{blocking,tokio}.rs` keep only `Transport` impls and the
`Sftp` façades. Local-file adapters go to `local.rs` (D7), and connect
wrappers to a single generic `launch` (D3). The `shared_methods!` macro is
reasonable for keeping two façades in step. Once the connect, local-file and
upload-file methods move into it, almost nothing differs per driver except
`run` versus `.await`.

### S3. `client.rs` mixes the operation engine with transfer algorithms

`client.rs` (1353 lines) holds cancellation-safe bookkeeping (`settle`,
`transient`, `closing`, `atomic`), idle and deadline accounting,
single-request operations, a pipelined download engine, a pipelined upload
engine, and the atomic-upload state machine. The atomic upload's `Phase`
typestate is good. Its outcome logic (`settle_atomic`, `Atomic::record`) is
split from the `Phase` transitions (`set_phase` calls inside
`upload_atomic_inner`). Proposal:
- `transfer/download.rs` and `transfer/upload.rs` as explicit state machines
  (slots and window as data), driven by `Client`. This makes them testable
  without a transport and opens the way to fuzzing the reorder logic.
- `atomic.rs` owning `Atomic` with *all* transitions: `opened(handle)`,
  `commit_queued(id)`, `outcome(reply)`. The client then only stores it.

### S4. `limits.rs` is a grab-bag

It mixes protocol bounds (`MAX_PACKET`, `MAX_HANDLE`), session bounds
(`MAX_OUTSTANDING`, `CLOSE_RESERVE`, `OUTPUT_BUFFER`), driver buffer sizes
(`IO_BUFFER`, `RECEIVE_BUFFER`, `SEND_BUFFER`, `STDERR_*`), defaults for
`SessionOptions`, backoff timings, and timeout validation. `OUTPUT_BUFFER`
is used only as a compaction trigger (`session.rs:159`) and does not bound
anything, even though its doc says "Maximum buffered request bytes". Either
enforce it in `Session::queue` or rename it. Each constant should move to
the module that enforces it, keeping one table for real cross-module limits,
as done in `81fc0c9`.

### S5. `RemoteFile` is not tied to its session by type

The `RemoteFile.session: u64` id comes from a global counter and is checked
at run time (`ForeignHandle`). That is acceptable. But dropping a
`RemoteFile` leaks the server handle until disconnect, and `must_use` is the
only guard. The client already has a cleanup path (`transient` /
`close_abandoned`). A drop-registered close queue, such as a shared
`Arc<Mutex<Vec<Handle>>>` drained by `settle`, would make a leak impossible
without adding a lifetime.

### S6. Tests

The `tests/common` fake server hand-encodes replies separately from
`wire.rs`. That is good: it is an independent oracle. Nothing in-tree
encodes the *server* side from the typed model, so there is no round-trip
property test (`Request` encode → server decode, and the reverse). A small
`#[cfg(test)]` or `test-support` server codec would allow proptest
round-trips without weakening the hand-written oracle.

### Family tests

What they cover: TLS client ↔ TLS acceptor, the HTTP/1 client (blocking
and Tokio) ↔ the web server, the CONNECT tunnel through `straumr-proxy`, the
WebSocket client ↔ the server upgrade hand-off, and ureq through
`straumr-tls`'s connector. These are real cross-crate seams, and the file
tests them end to end.

- **F1. The upgrade seam is untyped, and its glue lives in an example.**
  `Upgraded.state: Box<dyn Any + Send>` (`straumr-server/src/web/drive.rs:69`)
  is recovered with `*up.state.downcast().unwrap()` at three places in the
  test (`family.rs:98, 259, 351`). The handshake glue, which validates the
  request and builds a 101 response with `sec-websocket-accept`, exists only
  in `straumr-server/examples/support/upgrade.rs`. The family test brings it
  in with `#[path]`. Every user of server plus ws therefore has to rewrite
  that glue, and the downcast fails only at run time. Owner: `straumr-ws`,
  behind a `server` feature, providing
  `ws::upgrade::reply(&RequestView) -> Result<(Response, Connection)>`
  together with a typed hand-off: generic `Upgraded<S, St>` or a
  `downcast` helper on the ws side. The family test should then call the
  crate API, not an example file.
- **F2. The ureq connector helper** (`straumr-tls/examples/support/ureq.rs`)
  is also pulled in with `#[path]`. It is example code that tests depend on.
  If `agent()` is the shape users are expected to copy, put it in
  `straumr-tls` behind the `ureq` feature (`TlsConnector::agent()` or
  similar). Otherwise the family test should build the agent inline.
- **F3. Missing seams worth testing.** A response header that the server's
  framing rules (via `straumr-http-core`, see `be5b631`) produce and the
  client parses: chunked trailers, `Connection: close` with no length, a
  HEAD with a length. These are where the shared rules pay off, and only a
  cross-crate test sees both sides. The HTTP/2 client against an external
  origin is not covered here, and the server is HTTP/1 only, so that is
  expected. The proxy test covers only the happy path. Nothing checks a 407
  or a refused CONNECT through the real `ProxyConnector` → `http::Client`
  error mapping, and that mapping is a cross-crate decision.
- **F4. Nothing here belongs to sftp, which is correct.** Its only
  cross-crate dependency is `straumr-diagnostics`.
- **F5. Small issues.** `tunnel()` asserts inside a spawned thread, and its
  `io::copy(...).unwrap()` can panic after the client hangs up, which makes
  the test flaky. The blocking origin `join().unwrap()` waits without a
  limit if the client never connects. Socket timeouts bound it in most paths
  but not `listener.accept()`.

---

## Bugs and surprises

- **B1.** `api.rs:310-313`: the `close` doc says the process is killed "if it
  does not [finish] within the idle timeout". The code uses
  `shutdown_timeout` (`client.rs:1291`). The doc is stale.
- **B2.** D1: after a hostile directory name, `Error::is_fatal()` is true
  while the session stays usable.
- **B3.** D7: `upload_file` with a checkpoint beyond the local file's
  length seeks past the end and "succeeds" without sending anything, even
  though the remote file was cut back to the checkpoint. It should refuse,
  as the download side does.
- **B4.** D3: which stderr text is classified, and what ends up in
  `HostKey`/`Authentication`'s `message`, depends on whether diagnostics are
  enabled.
- **B5.** D9: the Tokio driver never fills `Failure::cleanup`. When there is
  no host-key log, it relies on `kill_on_drop` and Tokio's orphan reaping,
  and so it never sees a reap failure.
- **B6.** The blocking stderr thread (`blocking.rs:591-620`) polls a
  non-blocking fd with a backoff capped at 50 ms for the whole life of the
  session. That is 20 wake-ups a second per idle connection. On Unix a
  blocking read would do, as long as `stop` can interrupt it, but a
  `ProxyCommand` grandchild can keep stderr open. Worth knowing. It may be
  intended.
- **B7.** The blocking `Pipes::pump` builds `Closed(Failure { io })`, but
  `Client::fail` replaces the failure with `last_words()`. Only the
  `poll_failure` merge keeps `io`. That works, but the value built in
  `pump` is dead.
- **B8.** `lib.rs:16-17`: the comment about `wire`/`Session` sits on
  `windows_pipe`.
- **B9.** `Decoder::feed` drains the consumed prefix on every feed
  (`wire.rs:733-736`), which is a memmove of all unconsumed bytes for each
  64 KiB read. With 256 KiB packets this is bounded, but a ring buffer, or
  compacting only past half capacity, would remove it.
- **B10.** `Request::encode` reports `LimitExceeded("the request is too
  long")` after the whole body has been encoded (`wire.rs:367`). A
  `write_at` larger than `write_chunk` cannot hit it, but the public
  `Request::Write` with arbitrary data can. That is fine, just late.
