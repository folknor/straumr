# Design reading: `straumr-sftp`

Read: every source file of `crates/straumr-sftp`, its unit tests, the example, the shared test
fixtures, the `wire`, `changes`, `hostile` and `upload_mode` suites in whole or in large part, and
the names of the remaining tests. Followed outside the scope into `straumr-diagnostics`
(`process.rs`, `sftp.rs`, `event.rs`), `straumr-base` (`line.rs`, `shown.rs`) and
`straumr-proxy/src/system/process.rs`. Nothing was built or run. Everything below is from reading
the code. "Disagrees" means two code paths give different answers on paper.

Paths are relative to `crates/straumr-sftp/src` unless they start with `crates/`.

## Summary

The protocol half is in good shape: strict codec, one operation table, typed calls, a real ledger
for changes. The weight is in three places.

1. **There is no session lifecycle type.** Whether a session is opening, running, dying or over is
   spread over six fields in three structs, and `Connection` is a struct without behaviour. All its
   transitions are methods of `Client<T>`.
2. **Handles, mutations and purposes are typed too weakly for what the code already knows.** This
   costs hand-kept pairs (request and receipt, atomic step and phase, reply kind and handle kind)
   and two public errors that types could remove.
3. **The two drivers each decide things that should be decided above them**: when a session
   attempt begins, what a final `Failure` contains, whether a connection is known to have ended.
   Some of those answers already differ between the drivers.

Ranked by payoff:

| # | Finding | Kind |
|---|---|---|
| 2.1 | An invalid SSH setting is a session failure in one driver and not in the other | disagrees |
| 2.2 | A known end between two calls is seen by one driver only, which turns `Closed` into `Unconfirmed` | disagrees |
| 2.3 | Which characters are unsafe to print: `text.rs` and `straumr_base::Line` have different sets | disagrees |
| 2.4 | A failed preflight binds an upload checkpoint in `upload_with` but not in `upload_file` | disagrees |
| 3.1 | Give the lifecycle one owner, `Connection`, with one state enum | rewrite |
| 1.1 | Typed handles: raw, file, directory | type |
| 2.5 | One table for operation, receipt and effect | single owner |
| 1.2, 2.6 | Who has to hear of a close, and what `Internal` means | type and owner |
| 3.2 | Atomic upload as its own state machine, with step and phase merged | restructure |
| 3.3 | Process supervision out of this crate | move |
| 3.4 | Layered module tree, split `error.rs`, `process.rs`, `ssh.rs`, `client.rs` | restructure |
| 4.1 | Bugs and smells, among them `messages()` going empty when the session ends | bug |

---

## 1. Axes that should be types

### 1.1 `Handle` is three types in one

`model::Handle(Vec<u8>, Option<(SessionId, HandleKind)>)` is at once the raw bytes of a decoded
reply (`Handle::raw`, no binding), a bound file handle and a bound directory handle. The
differences are checked at run time in `Handle::check`, called from a `match` in `Session::queue`.

- That `match` ends in `_ => {}`. A new request that carries a handle is sent unchecked until
  someone remembers this place.
- `Expect::Handle` does not say which kind. `Session::accept` recovers it by matching
  `pending.operation` against `Op::Open` and `Op::OpenDir`, with an unreachable third arm that
  reports `Mismatch::Kind`, a server fault, for what would be our own mistake.
- `Error::HandleKind` is public and exists only because the kind is a value.
- Deriving `PartialEq` compares the binding, so equal wire bytes from two sources are unequal.

Proposal: `RawHandle` in `proto` (what `Reply::Handle` holds), and `FileHandle` and `DirHandle`
in `session`, each with a private `SessionId`, mintable only by `Session::accept`. `calls::open`
returns `Call<FileHandle>` and `calls::open_dir` returns `Call<DirHandle>`. `read`, `write` and
`fsync` take the first, `read_dir` the second, and `close` and `fstat` a sealed trait. The wire
codec works on raw bytes. `Error::HandleKind` goes. `Error::ForeignHandle` stays, as one check
at one place. It also removes `model`'s dependency on `session`.

### 1.2 `Purpose` hides three meanings under `Internal`

`change::Purpose::Internal` is used for:

- requests on the temporary file of an atomic upload (`Client::ask`, when `self.atomic` is some),
- an open for writing that creates nothing (`open_existing`),
- the close of a file that was only read (`begin_close`).

The common reading is "do not list it", which is the consequence and not the fact. The first case
is also inferred from ambient state: `ask` looks at `self.atomic.is_none()` rather than being told
on whose behalf it works. Say what the entry is (`TemporaryFile`, `OpenedExisting`, `ReadOnlyClose`,
and so on) and let `is_listed` derive the consequence. See 2.6 for the sites this would collapse.

### 1.3 Boolean triples that can be swapped

- `Login::new(new_keys: bool, marking: bool, reads_config: bool, pid)`. Tests call it as
  `Login::new(true, true, false, 7)` in four files. `login::Plan` already names the three fields,
  and `Plan::bind` then unpacks them into the positional call. Drop `Login::new`, keep
  `Plan::bind`, and give the fields the types they come from: `HostKeyPolicy`, and an enum for
  marking. Inside `Login` the same facts are stored again: `pid: Option<u32>` and
  `LoginMarks::Disabled` both say "not marked", and `Notice::Unasked` says "not `AcceptNew`".
- `transport::close_output(failed, finished, late)` and `process::wait_outcome(enough, late)`. Both
  take facts from two different drivers by position. `close_output` returns `Option<Close>`, of
  which only `Expired` is possible.
- `reads_config` and `isolated` are the same fact with opposite polarity, passed on as a bare
  `bool` through `template`, `authentication`, `CommandTemplate`, `Plan`, `Login` and
  `RejectedOption::applies(!isolated)`. Use one two-valued enum taken from `SshConfigFile`.
- The compaction class in `change::compact` and `Entry::history` is `Option<(bool, usize)>`, where
  `true` means harmless. A small struct `Charge { class, bytes }` would do.

### 1.4 Public booleans where a sibling is already an enum

`DownloadOptions` has `Length` and `ChangePolicy`. The upload side has `exclusive: bool`,
`fsync: bool` and `UploadCheckpoint::resume(path, offset, created: bool)`.

- `exclusive` means two different promises. A direct upload gets an exclusive open. An atomic one
  gets a plain rename that some servers will not refuse. The doc comments on
  `UploadOptions::exclusive` and `upload_atomic` need a paragraph each for it. Internally the
  atomic case already has a private enum (`Publish::{Exclusive, Replace}`), and the direct case
  another (`StartUpload`). Make the policy an enum, and consider separate option types for direct
  and atomic uploads so that each says what it can promise.
- `created: bool` is the caller vouching for ownership of a remote file, the one fact here that can
  destroy somebody else's data. `resume(path, 0, true)` reads as nothing. Use an enum such as
  `Provenance::{Unknown, MadeByThisUpload}`.

### 1.5 Unit types exist and are unwrapped at the first use

`model` defines `UnixSeconds`, `ByteCount`, `PayloadLimit` and others, but:

- `Attrs::mtime()` returns `Option<u32>`, and so do `Snapshot`, `FileEvidence::Reported`,
  `DownloadCheckpoint::mtime` and `DownloadCheckpoint::resume(path, offset: u64, size: Option<u64>,
  mtime: Option<u32>)`.
- Sizes and offsets are raw `u64` everywhere, so `resume`'s offset and size, `SizeMismatch`'s
  expected and actual, and `WriteProgress`'s three counts are all mutually assignable. An `Offset`
  with checked addition would also absorb `client::advance` and the `u128` in `Reads`.
- `Limits::read` and `Limits::write` are both `PayloadLimit`, the one swap that matters there.
- The macro gives every unit a public field and a `From<raw>`, so `.into()` mints any of them from
  anything.
- `ByteCount` serves only `StatVfs`.

Either carry these through or drop them. Now they are cost without protection.

### 1.6 Output positions are half typed

`session::OutputPosition(u64)` marks where a request ends in the byte stream. Everything it is
compared with is raw: `Session::sent`, `Session::opening`, `Arrival::sent(end: u64)`,
`WriterPosition::{confirmed, possible}` and the blocking driver's `State::written`. The proof that a
request was, may have been, or was not sent rests on these comparisons, so this is the place in the
crate that most deserves one position type. `Session::was_sent` also does not check
`ticket.session`, while `remove_reply` and `was_refused` do.

### 1.7 Change numbers

`DroppedChange::id`, `InterruptedUpload::id`, `Entry::id`, `Receipts(u64)`, `Changes::settled` and
the diagnostic field `upload: u64` are one number space. The docs have to say that an upload's
number is its "opening change number". A `ChangeId` says it. Internally, `finish_close(id:
Result<u64>)` and `settle_before(end: Option<u64>)` pass the same number with two further meanings,
"mine" and "stop before this".

### 1.8 `Failure` flattens the enums it was made from

`ProcessFailure` keeps exact state: `Observation::{Pending, Exited, Failed}` and
`CaptureState::{Redirected, Reading, Eof, Failed}`. `ProcessFailure::failure` flattens that into
twelve independent fields:

- `exit` and `wait_error` are exclusive but both optional.
- `login_marks`, `login_evidence`, `rejected_option` and the hidden `verdict` exist only together,
  when `ssh` was started here.
- `capture`, `clipped` and `message` describe one stream, and are meaningless for a custom one.
- A failed wait is in `wait_error` and can be in `io` as well.

Proposal: `Failure { session, transport: Option<PipeFailure>, process: Option<ProcessReport> }`
with `ProcessReport { end: Pending | Exited(..) | Unobservable(..), stderr: Capture, ssh:
Option<LoginReport>, cleanup }`, and `Capture` carrying its text where there can be one.
`Capture::None` and the "absent for custom transports" comments then go. `Failure::is_silent` and
the detail logic of its `Display` get simpler too.

### 1.9 `InterruptedUpload` can contradict itself

`publication`, `leftover` and `cleanup: Option<Outcome>` are three public fields for one state. The
type allows `cleanup: Some(Done)` with `leftover: Present`. `Client::move_on` computes `leftover`
from the fate of the removal and stores that fate beside it. Make the leftover carry the evidence:
`Leftover::{None, Present { why: NotAsked | Refused(..) }, Unknown}`.

### 1.10 A session ID inside an I/O cause

`IoCause(Arc<io::Error>, Option<SessionId>)`. The second field is not about the cause. It is there
because `Error::Spawn`, `Pipes` and `WorkerSpawn` have no session field, and `Error::in_session`
fills it afterwards. `Error::details` reads it back for these three variants only. `in_session` also
returns every other variant unchanged, without a word. `InvalidConfig` has the same late-filled
field. One `Setup { session, kind }` variant, or an outer error struct with an optional session,
would hold it once.

### 1.11 Local failures travel through `io::Error` and are fished out again

`Source` and `Sink` return `io::Error`. So `local::Step` (operation and cause) is boxed into an
`io::Error` by `local::at`, passes through `Client::local` as `Error::Local`, and is recovered by
`downcast_ref` in `Error::with_local_path`. `LocalFault` (not regular, prefix too short, adapter
count) takes the same road and never comes out: a caller who wants to branch on "the local file is
shorter than the checkpoint" has to call `source.get_ref()` and downcast.

Both traits are private. Let them return a typed `LocalFailure { operation, fault }`, convert plain
adapters at the edge, and expose the fault as a field of `Error::Local` and `LocalFile`.

Related: `error::known`, which lists the types whose `Debug` may be shown, vouches for
`InvalidConfig`, which this crate never puts into an `io::Error`, and not for `LocalFault`, which it
never puts anywhere else. So `Debug` of such an error prints `Custom { kind: InvalidData, .. }` and
hides numbers that are harmless and useful.

### 1.12 Outcomes that a machine gets only as prose

- `Error::metadata()` is made for logs: a bounded category without private text. It returns
  `impl Display`, and the category is one of 34 string literals. Return a struct with a public
  `ErrorKind`, a session and a status. `client::end_reason`, `Opening::ready` and the `io::ErrorKind`
  conversion would match on that kind too.
- `RejectedOption::required_version()` returns `"8.5"` or `"8.7"`.
- `Limit::RequestTooLong` is returned for a path that is too long, for a handle that leaves no room
  for data, and for a publication rename that would not fit.
- `Limit::Outstanding`, `Cleanup`, `ReplyBytes`, `OpenFiles` and `DirectoryDepth` do not carry
  their limit, while `MaxSize`, `MaxEntries` and `ListingBytes` do.

### 1.13 SSH settings are validated late and then lose their type

`SshConfig` keeps `host: String`, `user: Option<String>`, `port: Option<u16>` and
`options: Vec<(String, String)>`, and validates in `template()`. There `Host`, `User`, `Options`
and `Inherited` are good borrowed proof types, but they die with the call.

- An option name has no type. Case-insensitive equality is repeated in `Options::first`, the
  `fixed` check, the `leaks` check and `RejectedOption::hint`, and `IdentityFile` is an exception by
  string comparison inside the `set` closure. `OptionName` with its own `Eq` would hold the rule,
  and a table could say which names are fixed, accumulate, or leak a secret.
- Environment names have the same problem. `Variables::get` compares ignoring ASCII case on
  Windows, and `SshConfig::variables` upper-cases for the same purpose.
- `Auth::Password` needs a user, but the type does not hold one, so `authentication` checks for it
  twice.
- `port(0)` is accepted and refused later. `NonZeroU16` would refuse it at the call.

---

## 2. Decisions made in more than one place

### 2.1 When has a session attempt begun? (disagrees)

Two drivers, two answers for a bad SSH setting given to `connect_with`:

- Blocking (`driver/blocking.rs`, `Sftp::connect_with`) runs `config.command(..)?` before
  `from_process`. No session number, no event, and `Error::session()` is `None`.
- Tokio (`driver/tokio.rs`) puts `config.command(..)` into the launch closure, which runs inside
  `prepare_process` after `Opening::new(session)`. The same mistake gets a session number through
  `in_session`, and the observer hears `SftpEnded { reason: Local }`.

The doc of `Error::session` says `None` for an error "that came before a transport setup attempt".
An operator who counts `SftpEnded` sees misconfigured hosts with one driver and not with the other.
The Tokio driver runs it there to keep file system checks off the runtime thread, which is right.
The boundary is what needs an owner: a shared `Attempt` in `driver/mod.rs` that owns the number,
the deadline and the end report, with resolution of settings as an explicit step before it.

### 2.2 Is the connection known to have ended? (disagrees)

`Transport::is_broken` is specified as "one of the two ways is known to have ended", `take_end`
likewise.

- Blocking: `write_failed || read_ended`. Its reader thread runs ahead, so a server that hangs up
  between two calls is noticed. `is_usable()` turns false and the next call fails with
  `Error::Closed` before anything is sent.
- Tokio: only `Writer::Stopped` (and `Finished`). Nothing reads between calls, and `take_end` does
  not look. `is_usable()` stays true.

The consequence is not only timing. If the server closed its output but still accepts input, as a
half-closed socket or a proxy can, Tokio sends the next change, then reads the end, and reports
`Error::Unconfirmed`. The blocking driver reports `Closed` with nothing sent. The test
`an_end_between_two_calls_is_told_before_a_local_mistake` covers the blocking driver alone. Let
`Client::begin`, or the first poll of `settle`, do one read without waiting on both drivers.

### 2.3 Which characters are unsafe to print? (disagrees)

- `text::breaks_or_turns`: control characters, U+2028 to U+202E, U+2066 to U+2069, and also U+061C,
  U+200E and U+200F.
- `straumr_base::Line` (`crates/straumr-base/src/line.rs`): control characters, U+2028, U+2029,
  U+202A to U+202E, U+2066 to U+2069. It lacks the three direction marks.

One predicate belongs in `straumr-base`, and both formatters should use it. The set in `sftp` is the
better one. `ForeignText`, `Line` and `WholeLine` are not about SFTP at all and could move with it.

### 2.4 When is an upload checkpoint bound? (disagrees)

`Client::upload` calls `checkpoint.bind(..)` and then `check_sync`. `Client::upload_file` calls
`check_binding`, then `check_sync`, and leaves binding to `upload`. So `fsync: true` against a
server without the extension leaves the checkpoint bound to path and policy after `upload_with`, and
unbound after `upload_file`. A caller who then retries with another policy gets
`CheckpointMismatch` from one and not from the other. Do all preflight checks first, in one
function that returns the bound plan, and have both use it.

### 2.5 What does this operation change, and what is its receipt?

The `operations!` table in `proto/operation.rs` owns name, header, reply kind and constructor. Whether
an operation changes something, and what is remembered about it, is answered by hand in:

- `change::Mutation` (13 variants), `Mutation::operation` and `Mutation::path`,
- `client/prepared.rs`, one constructor per operation that pairs a call with a receipt,
- `Client::refusal`, which lists the four operations with two operands,
- `Display for Mutation`, which lists three of them,
- `Entry::history`, which lists what each variant retains,
- `OPS` in `tests/suite/changes.rs`, a copy of the list of mutating operations.

Two of these already differ. `refusal` treats `Symlink` as having two operands and attaches the
mutation so that the error can show both, but `Display for Mutation` prints no target for it. A
refused symlink reads `symlink /link: ...` without the second operand that was kept for that
purpose.

The pairing is also not enforced. `Client::call(calls::remove(path))` compiles, and sends a change
that no ledger knows. Uploads do send writes past the ledger on purpose, with the checkpoint as
the account, and nothing in the types tells the two apart.

Proposal: add an effect column to the table (`Reads` or `Changes`), and type `Call` by it.
`Client::call` takes only reading calls. A changing call can only be admitted with an account:
ledger, checkpoint or atomic upload. Generate `Mutation::operation`, the operand list and the
`Prepared` constructors from the table, or derive the receipt from `Request` with one
`fn receipt(&Request, &Paths) -> Mutation`. `OPS` becomes a filter over `Op::ALL`.

### 2.6 Does anybody have to hear of this close?

"A close matters only if the file was open for writing" is decided in:

- `Client::begin_close`: `writes()` selects `Report` or `Internal`.
- `Client::release`: `file.writes` selects a ledger entry or `Session::close_abandoned`.
- `Changes::file_dropped`: with an ended session, `writes` selects `NotSent` or nothing.
- `Entry::is_listed`: `Purpose::DroppedFile { writes }`, once more, together with the fate.
- `Changes::end_queued` and `Changes::resolve`, which remove entries by combinations of the above.

They agree. The rule should be a constructor, `Entry::close(file, why)`, the only way to make a
close entry. `release` would also stop using two mechanisms for the same thing: today a read-only
transient goes through the session's cleanup reserve and a dropped read-only `RemoteFile` goes
through the ledger and the ordinary slots.

### 2.7 From `Fate` to `Outcome`

`change::Fate` and `change::Outcome` differ by `Outcome::Stopped` only. The conversion is written
three times: `Entry::outcome`, `Entry::into_report` (the refused arm again, to move instead of
clone) and `Client::move_on` in `atomic.rs`. The third knows nothing of `Stopped`, which is right
today. Give `Fate` one `into_outcome(self, progress: Option<WriteProgress>)`.

### 2.8 Why did the session end?

- `client::end_reason(&Error) -> SftpEnd`.
- `driver::Opening::ready`, with its own reduced `match` for `TimedOut` and "everything else is
  `Local`".
- `Connection::report_end` and `Opening::drop`, two "report once" mechanisms with a handover between
  them (`Opening.reason = None`, `Connection.reported`).
- `Client::abort`, which works out the reason again for an opening that was given up, by calling
  `opening_error` a second time.
- `Client::end_with`, which maps `End::Waiting` to `Transport`, as `abort` also does.

They agree for the errors that can reach each. A new variant that ends a setup, for example a
host key failure found before the spawn, would be right in one and `Local` in the other. One
`Attempt`, or the lifecycle of 3.1, should report on its one terminal transition.

### 2.9 Which limit ran out?

`Client::bounded_deadline` returns a `Bound { until, winner }` and always names
`Expired::Idle(self.options.idle_timeout)` as the phase's limit. It is also used for the shutdown
timeout and for the last words timeout, where that name is wrong and the caller drops it. While
opening, `step_watched` says `Expired::Deadline`, and `Client::opening_error` rewrites every
`TimedOut` to `Expired::Connect`. The drivers' `connect_expired` builds the same error a third way.
Let the phase own its limit: `Opening { until, timeout }` and `Running { idle_left }` each know
which `Expired` they produce. `opening_error` is then only about the login verdict.

### 2.10 How large may a write be?

The framing of WRITE is counted in four places:

- `Request::write_room`: `1 + 4 + frame_len(handle) + 8 + 4`.
- `limits::WRITE_FRAMING`: `MAX_CLOSE_FRAME + 8 + 4`, with the longest handle and the prefix.
- `limits::OVERHEAD`: 1024, from which `MAX_CHUNK` follows.
- `Request::encode_body`, the truth.

Constant assertions and the test `settings_session` hold them in step. The encoder could answer: a
`const fn` sum of the field sizes that both `encode_body`'s budget and the limits use. In the same
area, `Client::read_chunk` and `Client::write_ceiling` each decide what an unstated server limit
means (`unwrap_or(UNSTATED_LIMIT)`). The rule belongs in `LimitNegotiation::effective`, which now
returns a `Limits` full of `None` and leaves each reader to interpret that. A resolved
`TransferLimits`, computed once after the handshake, would replace `read_chunk`, `window` and most of
`write_ceiling`.

### 2.11 Does this handle belong to this session?

`Client::check_file` compares the `Weak` of `RemoteFile::dropped_files` with the client's `Arc`.
`Session::queue` compares the `SessionId` bound into the handle. Both return `ForeignHandle`. This
is not one answer confirmed twice: they use different identities. The first is needed only because
the check has to come before `begin_close` changes the permit count. Use `SessionId` in both, and
make the queue pointer what it is, a return address.

### 2.12 How many files are open?

`Client::issued` is a counter kept by hand: plus one in `open`, minus one in `begin_close`, minus
`dropped.len()` in `adopt_dropped_files`. `RemoteFile::dropped_files: Option<Weak<..>>` is set to
`None` to say "already accounted for". A permit owned by `RemoteFile`, moved into `DroppedFile` and
released when the close is adopted, replaces the counter, the `Option` and the subtraction.

### 2.13 What is a finished `Failure`, and in what order is it taken?

`Pipes::known_failure` in both drivers has the same steps: observe the process, freeze its last
words, take the driver's own failure, order the two with `PipeFailure::first`, stop, and record the
stop failure. The order matters ("before stopping, which can make the threads fail as well"), and
only one of the two says so. `stop` also has the same shape twice: retire, look at the
disposition, relinquish or kill. The first-failure rule differs too: blocking compares
`PipeFailure::precedes`, Tokio uses `get_or_insert`. Put a `ProcessLink` in `process.rs` that owns
the child, the shared state and the reaper lease, with `last_words(own: Option<PipeFailure>)`. The
drivers would supply only `try_wait` access and how to wake.

The setup sequences (spawn, take three pipes, check that `collects` matches stderr, make the
"pipe missing" errors) are parallel in the same way.

### 2.14 Is the child gone, and when do we look again?

This question crosses crates:

| Site | Wait | Interrupted | `ECHILD` |
|---|---|---|---|
| `straumr_diagnostics::process` (reaper) | 1 ms doubling to 1 s | look again later | ownership lost |
| `process::observe`, `process::retire` here | pidfd, `SIGCHLD`, 1 to 50 ms | look again | `Relinquish`, then dropped |
| `crates/straumr-proxy/src/system/process.rs`, `supervise` | own backoff | `Failure::Wait`, an error | `Failure::Reaped` |

The proxy's treatment of an interrupted `try_wait` differs from the other two. Within SFTP,
`Disposition::Relinquish` repeats what `Reaper::stop` finds out by itself, so that a loss is told
only once. A `Supervised` child in `straumr-diagnostics` that remembers its last observation would
answer all of this in one place. See 3.3.

### 2.15 What does a local path mean?

- `local::Place::new`: relative to the current directory. On Unix it joins without
  `std::path::absolute`, to keep `file/.`. An empty path is `NotFound`.
- `ssh/resolution.rs`, `Paths::resolve`: `std::path::absolute`, then adds a slash back for `/.`. An
  empty path reaches `absolute` and becomes `Unresolved`. A Windows drive-relative path is refused.
- `LocalPath::under`: joins and checks `is_absolute`. An empty path is `InvalidInput`.
- `local::Gate::of`: `std::path::absolute` as the key.

The `/.` rule is implemented twice in two ways. On Windows, `Place::new` takes a drive-relative path
that both others refuse. The reason for the separation (templates and transfers resolve at different
times) concerns the base directory and not the rule. One `Anchored` path type with
`resolve(base, name)`, used by all four, would settle it. `LocalPath` is also only half a type: the
transfer methods take `impl AsRef<Path>`, so what it proves is dropped at the call and `Place::new`
resolves again.

### 2.16 What if a reply cannot be allocated?

A listing that does not fit in memory is `Error::LimitExceeded(Limit::Collection(path))`.
`Sftp::read` that does not fit is `Error::Local { operation: WriteSink, .. }` with `OutOfMemory`,
although the caller gave no sink. `read` should be a client operation of its own rather than a
`Collection` sink assembled in the `shared_methods!` macro.

### 2.17 Atomic step and atomic phase

See 3.2. `change::Step::{Open, Commit, Remove}` in the ledger and `atomic::Phase::{Opening, Owned,
Committing, Removing}` in the client are two copies of where the upload is. They are kept in step by
calling `ask_step(..)` and then `set_phase(..)` at three places.

---

## 3. Structure

### 3.1 `Connection` should own the life of a session

The state is now spread over:

- `Session::ended`,
- `Connection::end: Option<End>` with `Waiting` and `Finished`,
- `Connection::told`, `Connection::reported`,
- `Connection::phase: Opening | Running { idle_left }`,
- `Fault::delivery`, which says whether an error returned now is the end,
- `Opening::reason` before the client exists.

All the behaviour, in `client/connection.rs`, is `impl<T: Transport> Client<T>`: `step`,
`end_with`, `fail`, `die`, `ended`, `notice_end`, `poll_words`, `cut_words_short`, `account`,
`report_end`. `Connection` itself has none, and its fields are `pub(super)` so that the parent can
reach in. The driver reaches through it too: `Sftp::messages` reads
`self.client.connection.transport.process`.

Combinations that should not exist can be written down: `end` is `None` with the session ended (a
normal close), `told` without an end, `Waiting` while still usable. `Client::ended` treats every odd
one as `Disconnected`.

Proposed:

```rust
enum Life {
    Opening { until: Deadline, timeout: SessionTimeout },
    Running { idle_left: Duration },
    Dying   { reason: SftpEnd, words_until: Deadline },
    Over    { reason: SftpEnd, error: Option<Error> }, // taken by the call that tells
}
```

One `transition` function reports to the observer, so "once" follows from the shape. The error is
moved out by the call that delivers it, which replaces `told`, and `Fault` becomes
`Result<T, Stopped>` with `Stopped::{Call(Error), End}`.

What makes this look hard is that `die` has to settle the ledger at the same moment. The seam is
narrow: `Connection` needs a callback, or returns the tickets it has judged as unknown or not sent,
and the ledger consumes them. That gives three owners with clear jobs:

- `Connection<T>`: transport, session, deadlines, life. Knows tickets, not changes.
- `Ledger`: `Changes`, `transient`, `dropped_files`, the permit count, `atomic` and `interrupted`.
  Knows changes, not bytes. It could be tested without a transport.
- `Client<T>`: operations written over both.

This is a rewrite of `client.rs` and its children, and I think it is the right one. The children all
start with `use super::*`, so they share one namespace and one struct, and the split into files is
one of length and not of responsibility.

### 3.2 The atomic upload is a machine without a home

`Atomic` holds the state, `Client::move_on` changes it, `change::Step` tags its requests in the
ledger, `Client::apply` and `Client::die` route fates to it, `conclude_upload` publishes to three
places (`self.interrupted`, `changes.uploads`, the observer), and `remove_temporary` starts the last
step.

Move the transitions into `Atomic::on(&mut self, fate: &Fate) -> Next`, with the phase as the only
position. The phase says which step was asked, so `Purpose::Atomic(step)` needs no step and the
stale-pair problem goes. `Next` is `Continue`, `Remove` or `Concluded(InterruptedUpload)`. The table
"rename refused, then no file to remove, so unknown" becomes a pure function that can be tested for
every pair of phase and fate, without a peer. Today those cases need scripted servers.

`remove_temporary` returns `InternalFault::MissingHandle` ("an opened file has no handle") when the
phase is not `Owned`. That is another invariant under a borrowed name.

`interrupted_upload()` and `take_dropped_changes().uploads` return the same records through two
doors with different rules on when they disappear. One of them can go.

### 3.3 Process supervision belongs below this crate

`process.rs` (900 lines) mixes four jobs: observing any child, collecting its stderr, the SSH login
verdict of that stderr, and the vocabulary of driver setup (`PipeStage`, `Stream`). The first is not
about SFTP: `end_of` and `descriptor` (pidfd), `Backoff`, `observe`, `retire`, `WatchFallback`,
`driver/tokio/child.rs` nearly whole, and `ProcessEnd` in `driver/blocking/pipes.rs`. Of the family,
`straumr-diagnostics` already owns the kill and the reaping, and the proxy crate has a third waiting
loop.

- Move observation of a child beside `Reaper`, with a blocking and a Tokio wait behind features.
  The proxy then gets the pidfd wake for free.
- That raises a question about the name. `straumr-diagnostics` would be "events, threads and
  processes". A separate `straumr-process` crate over it is the honest shape.
- `WatchFallback` is a public enum with global counters (`WatchFallback::Denied.count()`), the only
  diagnostic of the crate that is not an `Event`. An operator who listens to the observer never
  hears of it. Make it an event, with a rate limit, or move it with the code it describes.

### 3.4 Module tree

The tree is flat and named by history. `client::transfer` holds public option types, `types.rs`
others, and `options.rs` holds `RejectedOption`, which is about `ssh`. `limits.rs` holds protocol
constants, thread buffers, `ssh` prompt lengths and display budgets, and imports from `proto` and
`types`, which import from it. Other cycles: `proto` with `error` and `model`, `model` with
`session` (through `Handle`), `error` with `change` and `local`. Two limits are not in `limits.rs`
at all: 1024 worker threads in `driver/blocking.rs`, and the semaphores of 32 starts and 64 file jobs
in `driver/tokio.rs` and `local/tokio.rs`.

Suggested layers, each depending only on those above it:

```
text                      (or straumr-base)
model/      path, attrs, open options, limits, statvfs
proto/      codec, operations, status, extensions, its own ProtocolError, its constants
session/    ids, tickets, typed handles, calls, send positions, limit negotiation
client/     connection, ledger, atomic, transfer, files, paths, options, errors
transport/  the trait, Source and Sink
process/    child link, stderr capture, launch
ssh/        config, options, resolution, authentication, prompts, login, versions
local/      paths, gates, files
driver/     blocking, tokio
```

- **`error.rs`** (1537 lines) holds settings errors, `ssh` prompt rules, process reports, path
  faults, limits, the client's internal `Fault`, and the umbrella. Each belongs beside what produces
  it. `Error` with 34 variants also serves layers that can produce three: `RemotePath::new` returns
  `InvalidPath`, `Decoder` returns `Protocol`, `Disconnected` or a limit, `SshConfig::validate` only
  `InvalidConfig` (`resolve_program` has to match on it and pass on "any other" that cannot occur).
  Per-layer error types with `From` into `Error` make those signatures true.
- **`ssh.rs`** and `login.rs` are two halves of one contract with OpenSSH. `log_verbose(new_keys)`
  and `Plan` both derive from `Place::selected`, and `SshCommand::launch` has to build them with the
  same arguments. Let `Plan` own the option value: `plan.log_verbose()`.
- **`driver/blocking.rs`** is not thin: shared buffers, three thread loops, admission, write offers,
  setup and the public `Sftp`. The shared `State` with its six flags (`read_ended`, `write_failed`,
  `writer_gone`, `end_is_told`, `stop`, `news`) and `Admission` is a state machine without I/O.
  Tokio's `Writer::{Open, Closing, Finished, Stopped}` is the clearer model of the same thing. Move
  `State`, `Batch` and the hand-over into a module that can be tested without threads.
- **`api.rs`** is right in idea. Still outside the macro, and duplicated with their docs, are
  `messages`, `from_command`, `from_command_with_stderr`, `connect`, `connect_with`,
  `connect_validated`, `download_file`, `upload_file` and `Debug`.

### 3.5 The public sans-IO core is only half of one

`pub mod session` invites a driver of one's own. But such a driver cannot do what ours do:

- `apply_limits`, `receive_at`, `retract_sent`, `was_sent`, `require_extension` and `end` are
  `pub(crate)`. A foreign driver cannot apply the packet limit that it negotiates, nor say how much
  of its output may have been lost.
- The negotiation of limits is in `Client::handshake`, not in `Session`.
- All that makes the crate valuable (settling dropped calls, checkpoints, atomic publication) is in
  `Client<T: Transport>`, which is private, as is `Transport`.

Either make `Client` and `Transport` the public core and `Session` an internal of it, or complete
`Session` and move negotiation into it. The middle state makes promises that no driver of the crate
relies on.

The facade also exports many things twice: at the root and in `model`, `proto` and `session`. The
unit types, on the other hand, are only in `model`, though root types have them as public fields.

### 3.6 Tests

- `tests/suite` is divided by three different axes: by theme (`hostile`, `clock`, `upload_mode`,
  `changes`), by driver (`on_tokio`) and by peer (`interop`, `openssh`, `process`). `changes` is
  Tokio throughout except for `changes/blocking.rs`, so the tests of the blocking driver's end
  handling compile only with the `tokio` feature. `on_tokio` is gated on Unix as a whole, though
  much of it uses in-memory streams.
- Scenarios are run on both drivers only where somebody wrote both: `upload_mode::expect`,
  `both_drivers_report_session_and_pipe_events`. Findings 2.1 and 2.2 sit in that gap. What the
  design has is one client over a `Transport` trait. The matching layout is a contract suite for
  `Transport`, run against both drivers, plus one client suite over a scripted transport. The start
  of the latter exists as `Script` in `client/end_tests.rs`.
- The ledger and the atomic upload have few unit tests of their own, since they cannot be driven
  without a client. 3.1 and 3.2 change that.
- Single `#[test]` functions stand between production items in `client.rs`, `error.rs`, `ssh.rs`,
  `limits.rs`, `model/path.rs`, `client/prepared.rs`, `client/transfer/mod.rs`, `local/gate.rs`.
- `limits.rs` includes `../../../docs/timeouts-and-errors.md` from a unit test in `src`. The file is
  not in the published package, so its unit tests do not compile from there.

---

## 4. Bugs, smells and surprises

### 4.1 Behaviour

- **`Sftp::messages()` forgets everything once the session has ended.** In both drivers it reads
  `transport.process`, which `stop` takes. A caller who gets `Error::Closed`, keeps the session and
  asks for the stderr collected so far gets empty text. The doc says "collected so far". Keep the
  shared state after the child is gone.
- **A third dot entry is reported as the caller's limit.** `read_dir_inner` allows two of `.` and
  `..`, and then fails with `Limit::MaxEntries { limit: self.options.max_entries }`: "too many
  entries (limit 1000000)" for a listing that may have had three. It is a server fault and needs a
  name of its own.
- **`create_dir_all` borrows constants that mean something else.** Its depth limit is
  `limits::MOST_KEPT` ("how many ended changes are kept") and its byte budget is
  `limits::HISTORY_BYTES`. Tuning the history changes how deep a directory may be made.
- **`AttrPatch::from(Attrs)` copies the size.** `set_attrs(b, &stat(a)?.into())`, the obvious way to
  copy permissions and times, truncates or extends `b`. A test insists on it
  (`a_receipt_keeps_only_settable_attributes`). Leave size out of the conversion, or drop the
  conversion and offer `metadata_only()`.
- **A refused `symlink` does not show its target**, see 2.5.
- **The doc comment "A public call begins." stands on `Client::file_evidence`**, and
  `Client::begin`, for which it was written, has none.

### 4.2 Coverage

- **No fuzz target covers SFTP.** `devtools/fuzz` does not depend on the crate. Three parsers here
  take hostile bytes: `proto::Decoder` with `Session::receive`, `Login::read` and the payload
  decoders. The first and last have good property tests. `Login::read` has only examples, and it
  decides between `HostKey`, `Authentication` and `Connect` from a stream in which the server's text
  and other processes' text are mixed. The property worth stating: without a line that carries the
  bound process ID, no input yields a verdict, however it is cut. The part that needs most
  care is `too_many_attempts`, where an unmarked line is half of a verdict and only the line behind it
  has the mark. (`is_cut_success` also believes an unmarked line, but can only suppress a verdict.)

### 4.3 Smaller things

- `Client::before_settling` repeats `Client::local` for `LocalOp::OpenSource`, and `local` maps four
  operations to `LocalWait::BeforeSettlement` that only arrive inside other errors. The mapping and
  one of the two functions can go. `LocalWait` could be the parameter of `local`.
- `FileEvidence::Reported { size, mtime }` and `transfer::Snapshot` are the same pair, filled from
  the same attributes. `file_evidence()` is a side channel that is valid until the next call. It
  would be better as part of the result of a transfer, which is now a bare `u64`.
- `UploadCheckpoint` has two sources for one fact, `created: bool` and the shared `CreationCell`. A
  cell that starts out set would do for a restored one.
- Three enums are called `Phase` (`client`, `client/atomic`, `process`), a fourth is in `login`, two
  `Disposition` (`model`, `process`) and a third in `straumr-diagnostics`, two structs `Prepared`,
  two `Process` and two `Pipes`. `ProcessFailure` is the live state of a process that mostly has not
  failed.
- `Transport::Close` doubles as the result of waiting for a process (`process::wait_outcome`), where
  "closed" is not meant.
- `Shared::guarded` in the blocking driver uses `PipeOp::WriteInput` to mean "this is the writer
  thread". `ThreadRole` exists for that.
- `upload` names `Op::Write` by hand when it builds a refusal, though the ticket carries the
  operation.
- `Error::NotADirectory` prints `create_dir_all {path}`, a method name in an error text.
- The timeouts of this crate cannot be turned off (`SessionTimeout` is at most one day), while
  `set_deadline` takes a `Duration` with `Duration::MAX` as off. Two conventions meet in one
  options type and its session.

---

## 5. What I would keep

- The `operations!` table, and `Ticket<R>` with its projection. They are the pattern for the rest.
- The single implementation of the operations over `Transport`, with the blocking driver polling
  once.
- Position tracking of sent bytes (`Arrival`, `retract_sent`, `was_sent`), which is what makes
  "unconfirmed" and "not sent" honest answers. It deserves types (1.6), not simplification.
- The gate on local files, and its rule that a step is tied to the path and not to the call.
- `StartUpload`, `Binding`, `OpenOptions` and `Publish`: small enums that already do what section 1
  asks for elsewhere.
- The independent wire fixtures in `tests/suite/wire.rs`. They are a second statement of the draft on
  purpose, and not a duplicate to remove.

## 6. Order of work

1. The disagreements 2.1 to 2.4 and the behaviour in 4.1. They are small and visible to callers.
2. Typed handles (1.1) and the effect column (2.5). Both are mechanical once the types exist, and
   they make the next step safer.
3. `Connection`, `Ledger`, `Atomic` (3.1, 3.2), together with 2.6 to 2.9, 2.11, 2.12 and 2.17, which
   mostly disappear in it.
4. The process link, then the move out of the crate (2.13, 2.14, 3.3), with the proxy crate as the
   second user.
5. Splitting `error.rs`, the module tree and the public surface (3.4, 3.5), last, when the types have
   settled.
6. The transport contract suite (3.6) can start at any time. Before step 3 it is the best protection
   there is.
