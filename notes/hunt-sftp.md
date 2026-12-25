# Hygiene hunt: `sftp`

Scope: `crates/straumr-sftp`, `crates/straumr-family-tests/src/bin/sftp_peer.rs` and
`tests/sftp_process.rs`, with the lines that cross into straumr-proxy, straumr-time,
straumr-diagnostics, straumr-tls, straumr-test-support and `devtools/bench`.

Everything here is from reading. Nothing was built or run. All of `src/` was read in full,
and of the tests `common`, `openssh`, `interop`, `metadata`, `diagnostics`, `sftp_process`
and most of `hostile`. `changes`, `tokio`, `clock`, `wire`, `upload_mode` and `alloc` were
only searched. Statements about OpenSSH are from the checkout in `research/`, which calls
itself 10.6. Statements about how the standard library starts a program on Windows are
from the source of the installed nightly.

Paths are relative to `crates/straumr-sftp/src/` unless they name a crate or a top-level
folder. "Enforce" says what could hold the fixed version. Not a ranking. What was a wrong
answer rather than hygiene is marked **[bug]**.

Clean, so that nobody looks again: `src/` writes nothing to standard output or standard
error, sleeps nowhere under a lock, logs no path, secret or server text, and writes to no
file it was not given. Observers and wakers are called without the lock on purpose, and
that holds at every site read. Every limit goes through `straumr_time::Deadline`.

---

## A. Wrong answers met on the way

### A1. [bug] On Windows the default `ssh` is `\usr\bin\ssh` on the current drive, if anybody has put a file there

`SshConfig::ssh_program` in `ssh.rs` tries `/usr/bin/ssh` first, on every system. On
Windows that path is rooted but has no drive, so it means `C:\usr\bin\ssh` for a program
that runs on `C:`. `executable` asks there only whether it is a regular file. The
standard library then starts `ssh.exe` beside it if there is one, or else that very file:
`resolve_exe` falls back to the literal path. By the usual permissions of a system drive any
logged-in user can create a directory in its root. So on a shared Windows machine one user
can choose the program that another user's `Sftp::connect` runs, which then gets the
`Auth::Key` path and the environment. The permissions are from memory, not checked.

`printenv_program`, in the same file, returns early on Windows with a comment about not
using "an arbitrary PATH entry". The rule is known, and was applied to one of two paths.

Move: a table of trusted places per system. On Windows
`%SystemRoot%\System32\OpenSSH\ssh.exe`, with the directory from the system and not from the
environment, then the search.
Enforce: a function `system_programs(name) -> &[&Path]` under `cfg`, as the only holder of
absolute program paths, and a textlint against `"/usr/` and `"/bin/` in
`crates/*/src/**` outside it. A unit test under `cfg(windows)` that the default is absolute
(`Path::is_absolute` is false for `\usr\bin\ssh`).

### A2. [bug] `validate` can pick an `ssh.exe` from the working directory that starting it by name would not

`resolve_program` walks `std::env::split_paths(PATH)` and turns each entry into an absolute
path. An empty entry becomes the working directory. On Unix that is what `execvp` does
too. On Windows the standard library leaves empty entries out (`search_paths` filters
them), and a `PATH` with a trailing or doubled `;` is common there. So `connect` ignores
`.\ssh.exe` and `validate` followed by `connect_validated`, the more careful way, takes it.

Move: skip empty entries on Windows, or everywhere. Better see B1.
Enforce: a test row with a leading, a doubled and a trailing separator. It needs `PATH` as an
argument (E1), since no test can set it for a whole process.

### A3. [bug] The user names that `ssh` refuses are copied, and the copy is out of date

`check_user` refuses ``'`";&<>|(){}$``, a leading `-` and a trailing backslash, and says "The
characters refused here are those `ssh` refuses too". `valid_ruser` in OpenSSH's
`readconf.c` now also refuses a backslash anywhere, `*`, `?`, `[`, `]`, and white space
followed by `-`. The names differ in what matters: `DOMAIN\alice`, which the unit test
`users_cannot_carry_options_or_shell_syntax` lists as good, passes `validate` and then
every connect ends in `Error::Connect` with ssh's sentence about invalid characters.

This is a copy that must exist: old versions refuse less, and what they let through is the
reason for the check. But nothing keeps the two in step.

Move: refuse the union, except the backslash in the middle, which older versions take and
which is the usual form of a domain login. For that one say in the rustdoc from which
version on `ssh` refuses it. Drop the claim that the lists are the same.
Enforce: a test in `tests/openssh.rs` that runs the installed `ssh -G -l NAME` for every
ASCII character in three positions and fails when `ssh` refuses one that `check_user` lets
through and that is not in a short list of known ones.

### A4. [bug] Dropping a file that was opened for writing loses its failed close, and `close` says that all is well

`Error::Unsettled` and `take_dropped_changes` exist so that no change goes unreported.
`Mutation::CloseFile` is one of them, since "some servers store the last of the data only
then". The two ways to abandon that close get different answers:

- the future of `close_file` is dropped: `begin_close` has made an entry, a refusal comes
  out of `take_dropped_changes`, and `close` fails with `Unsettled`;
- the `RemoteFile` is dropped: `Drop` pushes the bare handle into `dropped_files`,
  `settle_before` sends `close_abandoned`, and a refusal is discarded. What is left is
  `Event::SftpCloseRefused` at debug level, without a path. `close` returns `Ok`.

The rustdoc of `RemoteFile` admits it ("nobody learns how that ends"). `write_at`, then a
`?` that leaves the function, then `close()` with success is an ordinary way to get there.

Move: put `(path, handle, writes)` into the queue, and let the settling make a listed
`CloseFile` entry for those that were open for writing. Files opened only to read stay as
they are.
Enforce: by the type of the queue. `Session::close_abandoned` would then be called for
transient handles only. A test beside `a_dropped_file_is_closed_before_the_next_operation`,
whose file is opened for reading.

### A5. [bug] What a server without `fstat` answers is known at one of three sites

`fstat_if_possible` in `client.rs` says "Servers without this request answer with either
code" and takes `Failure` like `OpUnsupported`. `cut_back` in `transfer/upload.rs` takes
only `OpUnsupported` for `Error::Unsupported(OpenFileSize)`, and turns `Failure` into a
plain `Error::Status`. `compare` in `transfer/download.rs` takes neither. So with the very
server the comment is about, a fresh upload works, and resuming it fails with "fstat
/a: SFTP status 4" instead of the typed capability a caller can act on. `compare` would do the
same to a download, but only from a server that has once stated a size. `only_a_missing_fstat_is_forgiven` in
`tests/hostile.rs` tests both codes for a fresh upload only.

Move: one `fstat` in the client that returns `Option<Attrs>`, with `None` for "cannot
tell", and each caller decides about `None`.
Enforce: `calls::fstat` named in one function of the client. A textlint could hold it, a
second test row for a resume holds the behaviour.

### A6. [bug] A local path that is no regular file: checked for a key, not for an upload

`readable` in `ssh.rs` refuses anything but a regular file, with the reason: "Opening
something like a named pipe could block". `open_source` and `open_target` in `local.rs`
open whatever is there. For a named pipe `File::open` waits for the other end. In the
blocking driver that is inside a poll, so neither the idle timeout nor `set_deadline` ends
it, and `upload_file` hangs for ever. A pipe that does open fails at the seek to offset 0,
with an error that names a seek the caller never asked for. `open_target` on
`/dev/null` fails at `set_len`.

Move: one `open_regular` for both files, with a refusal that names what is wrong. If pipes
are to be allowed, then skip the seek and the length at offset 0 and say in the rustdoc
that the open can wait for ever.
Enforce: `File::open` and `OpenOptions` in one place of the crate, by
`disallowed_methods` in a `clippy.toml` of the crate, as straumr-proxy has one.

---

## B. One value, one owner

### B1. Three searches for the same program

Where `ssh` is, is decided by:

- `ssh_program`: `/usr/bin/ssh` if executable, else the bare name;
- `resolve_program`, only through `validate`: its own walk over `PATH`, `.exe` if the name
  has no extension, the execute bits, `NotFound` if `PATH` is unset;
- the system or the standard library when `connect` starts the bare name: `execvp`, which
  has a built-in path where `PATH` is unset, or on Windows the directories of the child's
  `PATH`, of the application and of the system.

They have diverged (A2). An unset `PATH` works with `connect` and fails with `validate`. The
same wrong program is `InvalidConfig(Program, ProgramNotFound)` from one and `Error::Spawn`
from the other, which the last case in `refused_settings_are_named_and_never_quoted` pins.
A fourth copy is `find` in straumr-test-support, with the same bits and the same `.exe`
rule. That one is forced: the crate is not published, so production cannot use it, and it
must not use production code as its oracle. Nothing keeps it in step and nothing has to.

Move: `command` resolves the program as `validate` does. Then `connect` is `validate` plus
start, there is one rule, and a typo is the same error by both ways.
Enforce: `SshCommand.program` as a newtype `ResolvedProgram(PathBuf)` that only
`resolve_program` makes.

### B2. The default chunk is also the guess about a silent server

`DEFAULT_CHUNK` (32 KiB, `types.rs`) is the default of `SessionOptions::chunk_size` and, in
`read_chunk` and `write_chunk`, the limit assumed of a server that does not state one. The
first is a tunable. The second is a fact about the protocol, which obliges servers to take
packets of 34000 bytes. Whoever raises the default for speed also sends more than old
servers must accept, on the servers that cannot say so.

Move: `UNSTATED_LIMIT` beside the packet sizes in `proto`, with the reason.
Enforce: `const _: () = assert!(UNSTATED_LIMIT + OVERHEAD <= 34_000)`.

### B3. A day, twice, and the family's rule for a timeout, a second time

`MAX_TIMEOUT` is 86 400 seconds, `straumr_time::MAX_WAIT` is `24 * 60 * 60`, in a crate
that this one depends on. `devtools/bench/src/sftp/idle.rs` clamps with a third
`86_400`. Behind the number stands a policy: everywhere else in the family
`Duration::MAX` means off, and here it is refused, which `docs/timeouts-and-errors.md` has
to explain twice. Within the crate it differs again. `Sftp::set_deadline` takes any
duration, `MAX` for off and zero for "at once".

The day is not needed for safety: `Deadline::after` clamps and `Alarm` waits in pieces.
The one consumer with a bound is `ConnectTimeout`, which `ssh` reads as a C integer.

Move: drop the type for `straumr_time::NonZeroDuration`, take `MAX` for off, leave
`ConnectTimeout` out of the command line then, and clamp a long one there.
Enforce: the shared type in the signature.

### B4. Sizes and flags of the protocol written as bare numbers

- The four bytes of the length prefix have a name, `PREFIX`, private to `proto/codec.rs`.
  They are also `4` in `Request::encode` (twice), in `OUTPUT_COMPACT_AT` and in
  `Session::queue`. `MAX_HANDLE + 13` beside that is a CLOSE frame, worked out by hand.
- The open flags in `model/mod.rs`: `TRUNCATE` and `EXCLUSIVE` have names. `0x01` and
  `0x02` are in the constructors, `0x04` is in `appends` and `append`, `0x08` in `changes`
  and `create`. The attribute flags are all in `proto/kinds.rs`.
- `PROTOCOL_VERSION` is 3. `Violation::Version` prints "not 3".
- Port 22 is in `SshConfig::command`, and three rustdocs.

Move: all of them to `proto/kinds.rs`, and a `const fn frame_len(body)`.
Enforce: the compiler for the names. `tests/wire.rs` spells the numbers out on purpose and
is the independent check that must stay.

### B5. The defaults are in three places, and one of them is incomplete

`Default for SessionOptions`, `README.md` and the table in `docs/timeouts-and-errors.md` all
have 30, 60, 60 and 2 seconds. They agree today. The rustdoc of the fields, where one
looks first, has no default at all. `max_entries` (a million) is in neither document, and the
numbers for `chunk_size` and `window` are in none.

Move: the number into the rustdoc of the field, and a table in one document only.
Enforce: a doctest on `SessionOptions` that asserts each default.

### B6. The version of OpenSSH is stated in seven texts

8.5 and 8.7 are in `README.md` of the crate and of the repository, `docs/test-environment.md`,
the rustdoc of `SshConfig`, `SshConfigFile::User` and `Error::HostKey`, and the header of
`login.rs`. Nothing in the code knows either number (F1).

Move: two constants, used by the check that F1 proposes, and one text that explains them.
Enforce: a textlint for `OpenSSH (before )?8\.\d` outside the owner and the READMEs.

### B7. Names of threads as bare strings, repeated in a bench

`"sftp-read"`, `"sftp-write"`, `"sftp-process"` and `"sftp-interrupt"` are literals in
`driver/blocking.rs`, and are public through `Error::WorkerSpawn::name`. `"sftp-orphans"` is
in `driver/tokio/child.rs`. The bench `sftp-idle` has `WORKER = "sftp-process"` and counts
threads by it. After a rename its `stop-to-join` would count no threads left and end at
once, the very result it exists to distinguish from a fault. It prints a note on standard
error and exits with success.

Move: a closed enum `Worker` for the field in the error, with the names in one place. The
bench fails if `open` did not find one worker for each session.
Enforce: the enum. The copy in the bench is forced, since it reads `/proc`. The failure
then keeps it in step.

### B8. A test process and its test agree by strings

`sftp_peer.rs` and `sftp_process.rs` share, each with its own spelling, the roles (`"fail"`,
`"flood"`, `"bequeath"` and others), the files `go`, `verdict` and `log`, the exit code 7, the
texts `went wrong`, `late`, `final`, `still here`, and the size of the flood (500 times
1000 bytes there, 500 000 here). `LIFE` (20 s) has to be below the 30 s in `judged`. The
half second in `heir` has to be longer than `REAP_BACKOFF_MAX`, which is private to
the crate. An unknown role panics, so that one shows itself. A renamed file ends as "the
descendant never looked" after 30 seconds.

The opening messages `[0, 0, 0, 5, 2, 0, 0, 0, 3]` are written out three times there, in the
tests of `driver/blocking.rs`, and as `printf` escapes in two shell scripts of
`tests/common/mod.rs`. The shell function `take()` is in `common::shell` and again in
`text_after_the_server_has_spoken_is_not_about_the_login`.

Move: a small module of the family tests with the roles as an enum, the names and the
numbers, used by both sides. `openssh.rs` uses `common::process`.
Enforce: the enum makes an unknown role impossible.

---

## C. Values nobody can find, change or trust

### C1. `limits.rs` holds two of about twenty limits, and the test that guards it guards nothing

The file with that name has `IO_BUFFER` and `STDERR_BUFFER`. The rest:

| Where | What |
|---|---|
| `driver/blocking.rs` | `RECEIVE_BUFFER`, `SEND_BUFFER` |
| `process.rs` | `STDERR_TAIL`, `REAP_BACKOFF_INITIAL`, `REAP_BACKOFF_MAX`, below the code that uses them |
| `driver/tokio/child.rs` | 1 ms and 1 s, inline |
| `client.rs` | `OVERHEAD`, `MAX_LISTING` |
| `change.rs` | `MOST_KEPT` |
| `session.rs` | `MAX_OUTSTANDING`, `CLOSE_RESERVE`, `OUTPUT_COMPACT_AT` |
| `proto/codec.rs` | `MAX_PACKET`, `MAX_HANDLE`, `SPARE_DATA`, `QUOTED_TEXT` |
| `login.rs` | `LINE_MAX` |
| `ssh.rs` | 1023, 253, 30, 128, 100 |
| `types.rs` | the defaults and `MAX_TIMEOUT`, at the end of the file |

`resource_limit_constants_live_in_limits` in `tests/metadata.rs` claims what its name says.
It takes the names in `limits.rs` and checks that no other file defines the same name. So it
would fail only if somebody wrote a second `IO_BUFFER`. All of the above pass.

Relations between them live in comments: "A default window fits" in `SEND_BUFFER` depends
on two defaults in `types.rs`. The window is capped at half of `MAX_OUTSTANDING`.

Move: `limits.rs` for what bounds memory and time, with `const` assertions for the
relations. The numbers that copy `ssh` stay with the function they mirror.
Enforce: a textlint like `tls-limits-owner` on `const (MAX|MIN|MOST)_` and `_(BUFFER|TAIL)`,
in place of the test, which should go.

### C2. Two settings are lowered without a word

- `window` "Limit on in-flight reads or writes" is `NonZeroUsize` and is cut to 512 in
  `Client::window`. The rustdoc does not say so.
- `chunk_size` is documented with "The server's own limits can lower it". So do the fixed
  packet size (255 KiB) and, more often, a server that states no limits, which gives
  32 KiB whatever was set (B2).

Whoever tunes throughput with either sees no effect and no reason. Nothing reports what is
in use: `limits()` has the server's numbers, not the result.

Move: refuse what can never hold when the options are made, and an accessor for the chunk
and window in use.
Enforce: a constructor that checks. `SessionOptions` has public fields today, so there is
nowhere to put one except in the types of the fields.

### C3. The memory for a listing has no setting, no number and no test

`MAX_LISTING` is 256 MiB, the same number as `MAX_DIRENT_MEM` in OpenSSH's client.
`SessionOptions::max_entries` mentions "a fixed limit on its memory" and
`Limit::ListingBytes` "its byte budget", neither with the number, though `MaxSize` and
`MaxEntries` carry theirs. No test reaches it, and none can without sending that much. It
counts entries and names, not the spare room of the vector that holds them.

Move: `max_listing_bytes` beside `max_entries`, and the limit in the error.
Enforce: a field `limit` in the variant, as its neighbours have, and a test with a small one.

### C4. Options that cannot have an effect are taken in silence

`SshConfig::option("StrictHostKeyChecking", "no")`, `"BatchMode"`, `"ConnectTimeout"` and
some twenty more are put on the command line behind the crate's own, where `ssh` ignores them.
The rustdoc says so. The caller who has not read it believes that a setting holds, which for `ConnectTimeout` or `LogLevel`
is a nuisance and for `ForwardAgent` or `ControlPath` a wrong idea of what runs. All names that `command` sets are known at that point.

A name that `ssh` does not know is worse off: it passes `validate` too and is found by
`ssh` at the first connect, as `Error::Connect` with the text of its parser.

Move: `command` keeps the names it has set and refuses a second one with a new
`SettingFault`. Those that take several values, such as `IdentityFile`, are left
out. For unknown names `validate` could run `ssh -G`, which parses everything and connects
to nothing. With a user's configuration that can run its `Match exec`, so only where the
configuration is isolated.
Enforce: `set` records the name itself, so a new fixed option is covered by being set.

### C5. The environment that `ssh` gets is written down nowhere

`isolated_environment` keeps twelve variables, and `SSH_AUTH_SOCK` for `Auth::Default`. The
README and `docs/security.md` say "a small fixed environment". What is left out shows as
something else: without `SHELL` a `ProxyCommand` runs under `/bin/sh` and not under the
user's shell, and without `KRB5CCNAME` a login by a Kerberos ticket
(with the option `GSSAPIAuthentication`) does not find one kept in another place than usual. There is no way to add one. The way out that is offered,
`SshConfigFile::User`, passes everything on and forbids the built-in askpass.

Move: the list in the rustdoc of `SshConfigFile::Isolated`, and a method to add a variable by
name.
Enforce: a public constant that the rustdoc shows, so text and code are one.

---

## D. One policy, several implementations

### D1. Four ways to wait for a child process

- blocking driver: `wait_for_process` asks with `Backoff` (1 ms doubling to 50 ms), and the
  keeper thread calls `wait`;
- Tokio driver: `ended`, with the signal of the system and `Backoff`;
- Tokio driver: `orphans::run`, with its own doubling from 1 ms to 1 s, written inline;
- straumr-proxy: `HELPER_POLL`, a fixed millisecond, in `system/process.rs`.

The third is a copy of `Backoff` with another end. Its rule for a failed `try_wait` is
different as well: `retain(... Ok(None))` drops such a process without a word, while the
others report it.

Move: `Backoff::up_to(max)`, used by all in this crate. The two crates cannot share code
today, since no published crate that both use is about processes. `system/process.rs` runs
a helper to its end and reads its output. That is a different job, and I would not force
the two together. But see D2.
Enforce: `thread::sleep` in `disallowed_methods` for this crate, with one `expect`.

### D2. What becomes of a failed kill depends on the crate

Here a refused kill is `SftpProcessStopFailed`, a warning. In straumr-proxy `Running::drop`
drops the results of `kill` and `wait`, "What of that fails nobody can do anything about",
and then waits without a limit on that thread. Both start programs of the system
and can leave one behind. An operator hears of one of them.

Move: one event `ProcessStopFailed { owner, kind }` for both.
Enforce: nothing mechanical that is worth it. `Child::kill` in `disallowed_methods` for both
crates would at least make each site give a reason.

### D3. An interrupted call is repeated in six places

`transport::retry`, `retry` in `driver/tokio.rs`, `Shared::attempt`, `write_batch`, which does it
by hand between two calls of `attempt`, the loop in `driver/tokio/stderr.rs`, and
`straumr_time::poll_stream`, which is `retry` of the Tokio driver plus a rule about
timeouts.

They are not all the same. The blocking ones must look whether the session is over first,
and `write_batch` has to claim its bytes under a lock. But the one of the Tokio driver
is a copy, and it has diverged: `poll_stream` turns a `TimedOut` or `WouldBlock` of the
stream into `ConnectionAborted`, as `reference/error-model.md` demands under "Streams". A
stream given to `tokio::Sftp::from_io` whose connection the system gave up on ends there
as a `Failure` with a bare `TimedOut` in it. In this crate that is a cause and not a kind,
so the harm is small: a caller that looks for `TimedOut` in the chain takes the death of a
connection for a limit that ran out.

Move: `poll_stream` for the transport. For local sources and sinks, which are not that
stream, keep `retry` and say why.
Enforce: a textlint on `ErrorKind::Interrupted` in `src/` outside `transport.rs` and
`Shared::attempt`.

### D4. Entropy: the same eight lines in three crates, and here the cause is lost

The default source in `Client::start`, `fill_entropy` in straumr-ws and `finish` in
straumr-http's `body.rs` are each `getrandom::fill`, an event, and an error.
straumr-http keeps the cause (`Unbuilt::Random`). This crate and straumr-ws drop it with
`|_|`, so `source()` of `Error::RandomUnavailable` is empty. Rule 7 of the error model says
that a cause survives.

`with_entropy` differs from the rest in three ways. Its function returns the crate's own
`Result`, so a caller's source has to pretend that its failure is one of this crate's, and
nothing reports `EntropyUnavailable` for it. It is a method on a live session, while the
clock, the other thing a test wants to hand in, is in `SessionOptions`. And
straumr-http and straumr-proxy take an `Arc<dyn EntropySource>` for the same purpose.

Move: `SessionOptions::entropy`, one trait for the family, and the event reported by
whoever asks, not by the default source.
Enforce: `getrandom::fill` in `disallowed_methods` outside one function of the family.

### D5. Volatile wiping, a second time, and only of the original

`Drop for Secret` is a copy of what straumr-tls has in `zeroize.rs`, with `unsafe` of
its own. The reason is good: this crate does no cryptography and does not depend on that
one. `notes/todo.md` has it in its list of unsafe code.

But the wipe does not reach what matters. `set_askpass` copies the secret into an
`OsString` for each spelling of the prompt. These copies live in `SshCommand`, in
`ValidatedSshConfig`, which is made to be kept for reconnects, and in the `Command` until
the session exists, and are freed as they are. `ValidatedSshConfig::command` clones them for
each connect. So with the built-in askpass, the only case where this crate passes the
secret on, the wiped copy is one of at least three. `docs/security.md` says
"`Secret` wipes its allocation", which is true and will be read as more.

Move: keep `Secret` in the template and make the variables in `render`. That leaves the
copies in `Command` and in the child, which nobody can wipe. Then say so in
`docs/security.md`. If the wiping is to have one owner, it is a crate of its own below both.
Enforce: `Environment` overrides typed as an enum with a `Secret` variant, so that a secret
cannot be an `OsString` before `render`.

### D6. The rule that binds a checkpoint to a path is there twice

`UploadCheckpoint::bind` is a method over private fields. `bind_checkpoint` for downloads is a
free function in `client.rs` over public ones. A caller can build a `DownloadCheckpoint`
with an offset and no path, or change `offset` and leave `size`, and gets
`CheckpointMismatch` or worse a comparison with nothing. `resume(path, offset, created)`
exists for one and not for the other.

Move: private fields, accessors and `resume` for both.
Enforce: the privacy.

---

## E. Reached for instead of handed in

### E1. The environment and the working directory

`std::env::var_os` in `isolated_environment`, `vars_os` in `validate`, `PATH` in
`resolve_program`, `current_dir` in `local::Place::new`, and `std::path::absolute` for every
path of the configuration. None can be given. straumr-proxy has solved this:
`DesktopEnvironment::from_vars` and the resolver take a list of variables and fall back to
the process. So here no unit test shows which variables pass, that `SSH_AUTH_SOCK` stays
out for a key or a password, or what an empty `PATH` does (A2).

They are also read at different times. `connect` reads them at each connect, `validate`
once. With `SshConfigFile::User` one connect passes on whatever the process has then.

Move: `SshConfig::environment(vars)`, with the process's own as the default, read once when
the command is made.
Enforce: `std::env::{var_os, vars_os, current_dir}` in `disallowed_methods` for the crate.

### E2. Time that is not on the session's clock

`SessionOptions::clock` covers the limits, and its rustdoc names two exceptions. There is a
third: on Windows the reader of standard error under Tokio sleeps on the time of the runtime
(`Polled`), and `ended` does so on every system. With a paused runtime and a clock of
one's own that is still right, since the signal wakes on Unix, but it is not what the
text says.

Enforce: `tokio::time::sleep` in `disallowed_methods`, with an `expect` at the two sites that
says so.

### E3. Tests that wait for real time although there is a clock

`HandClock` is used in `clock.rs`, `tokio.rs` and parts of `changes.rs`. `hostile.rs` waits:
300 ms of idle timeout, 200 ms of connect timeout, 60 ms after every byte in
`a_trickle_of_bytes_is_not_progress`, and a server thread that sleeps five seconds. Each has
an upper bound of one or two seconds of real time, which a busy machine can miss.
`changes.rs` and `interop.rs` have the like. Where a real process is involved that cannot be
helped. In `hostile.rs` there is none.

Move: the scripted server's tests on `HandClock`, which also shows that nothing but the
clock ends them.
Enforce: a textlint on `elapsed() <` in `tests/hostile.rs`, with a marker for the ones that
have a process.

---

## F. The host it runs on

### F1. An `ssh` that is too old is found out by its symptoms

- Before 8.5: `-o PermitRemoteOpen=none` is in the command line for no other reason than to
  make such an `ssh` fail before it can ask on a terminal. A clever tripwire. What the
  operator sees is `Error::Connect` with "Bad configuration option: permitremoteopen",
  about an option that nobody set.
- 8.5 and 8.6 with a configuration file: the same with `stdinnull`.
- 8.5 and 8.6 without one: it works, and every refused key and every wrong password is
  `Error::Connect`. So it is with a `%` in the program's path, a path that is too long, or a
  script that does not `exec`. Nobody is told that classification is off. A caller that asks for
  a new password on `Authentication` never does.

Move: when the output holds the refusal of one of our own options, say `SshTooOld` with the
version that is needed. For the rest an accessor or an event that says that the failures of
this `ssh` have no category: `launch` knows it for the `%`, and for the others the reader
knows it once an unmarked line has come where a marked one must be.
Enforce: a test that feeds the reader the output of an old `ssh`.

### F2. The Windows half of `ssh.rs` has never met an `ssh`

`tests/openssh.rs` is `cfg(unix)`, as the comment in `.github/workflows/windows.yml` says. The
process tests of the family crate run on Windows with a peer that is no `ssh`. So A1, `NUL` as
an askpass that answers nothing, the `KEEP` list with `SystemRoot`, the rule in `Said::parse`
for a path in the mark, and the claim that a login failure is recognised there are untested.
The runner image has an `ssh` client, if I remember it right.

Move: at least `connect` to a `ProxyCommand` that ends, and a refused host key, with the
system's own `ssh`.
Enforce: `scripts/ci_required_tests.py`, which exists for exactly this.

### F3. Processes that cannot be killed are kept and asked for ever

`orphans::ORPHANS` is a static list without a bound, whose thread asks each process again at
least once a second as long as one is left. It takes a process that survives its kill, for
instance one that hangs in a file system that is gone, on a runtime that has ended. A
program that makes a runtime for each job and has such a mount collects them, and nobody
hears of it. straumr-proxy bounds the same case with `HELPER_READERS`.

The blocking driver has a thread for each such process instead, equally without a bound or
a word.

Move: nothing can be done for the process, so tell: an event with the count when a
process has not ended some seconds after its kill.
Enforce: nothing beyond a test of the event.

---

## G. What an operator is told

### G1. One failure can be a line of hundreds of kilobytes

`Display` puts foreign text on one line and escapes it, which is right, and never cuts it:

- `Error::Connect`, `HostKey`, `Authentication`, `TimedOut`, `Closed`: the tail of standard
  error, up to `STDERR_TAIL`, 16 KiB, and each control character grows to several;
- `Error::Status`: the server's message, up to `MAX_PACKET`, 256 KiB;
- `Error::UnsafeName`: a name of the same size;
- `Error::Unsettled`: up to 1024 changes and 1024 uploads, each with its paths.

The third and second are the server's to choose. That the text goes into somebody's log is
the purpose of the escaping, by the rustdoc of `ForeignText`. The rule is known: what is
not SFTP is quoted with at most `QUOTED_TEXT`, 120 bytes. It holds at that one site.

Move: `Line` cuts what it prints and says how much was left out, best in the middle, so
that both ends of ssh's text stay. `Unsettled` names a few and counts the rest.
`as_bytes()` and the fields have everything.
Enforce: `ForeignText` is the only way such text gets printed already, so one test on it.
For `Unsettled` a test with a thousand.

### G2. Levels do not follow what the event means

`Event::level` gives `Warn` to `SftpReadFailed` and `SftpProcessStopFailed`. Everything else
of this crate is `Debug`: that a thread could not be started, that a temporary file with
the caller's data stays on the server, that a close was refused, which can be lost data, that
there is no entropy, and that a new host key was trusted for the first time. The last
is the one moment in which `AcceptNew` can be deceived. The arm `_ => Debug` decides for
every new event as well.

Move: these five to `Warn`.
Enforce: `level` without a wildcard. The enum is `non_exhaustive` only for other crates, so
the compiler then asks for each new event.

### G3. No event says which session

Server events have an `id`. No `Sftp` event has. With more than one session in a process,
"temporary file retained" and "process stop failed" cannot be assigned to anything.
`Session` already has a number of its own, `identity`, from a process-wide counter, and
nobody outside can see it.

Move: that number in each event and as an accessor on `Sftp` and in the errors that end a
session. The process ID beside it for the process events.
Enforce: by the type. A tuple `SftpSession(u64)` that each variant has to take.

### G4. The moments that matter have no event

There are events for a failed read, and none for a failed write, flush or shutdown:
`PipeFailure::new` reports only `ReadOutput` and `ReadStderr`, and a failed `try_wait` (`Wait`,
`Reap`) is at most in the error. `SftpReadFailed` even has the flag `stderr` in place of the `PipeOp` that would fit
all. Nothing is reported for a session that began, one that ended by itself, each of the three
timeouts, a refused host key or login, or a breach of the protocol. straumr-ws has
`WsIdleTimeout`, straumr-http `HttpPingTimeout`.

On the other hand `SftpProcessStopRequested` comes with every session that is dropped and
says nothing about why.

Move: `SftpEnded { session, reason }`, from `Client::end_with`, which is the one place that
every end goes through, and `SftpPipeFailed { op, kind }` from `PipeFailure::new` for all.
Enforce: both are single places already. A test like `tests/diagnostics.rs` for each reason.

### G5. A timeout does not say how long, nor a failure of what

- `Error::TimedOut` names the limit, `Idle`, and not its length. "timed out: no progress from
  the server" cannot be acted on without the source of the program.
- No error has or offers the host. The family keeps hosts out of `Display`, by
  `reference/error-model.md`, and straumr-http has `origin()` for whoever asks. Here nobody
  can ask.
- `Error::Spawn` says "cannot start the SFTP process" and leaves the program out, as it does
  with every setting. But when the caller has set none, the crate chose it. `/usr/bin/ssh` or
  "the first in `PATH`" gives nothing away and is what the reader needs.
- `InvalidConfig` for a timeout says "the timeout is out of range", not which range.
- What `ssh` said on standard error while all went well is kept, 16 KiB of it, and can be read
  only if the session fails later. A warning at login is lost.

Move: the duration in `TimedOut`, a `program` in `Spawn` that says only "the default" or "the
configured one", an accessor `messages()` on a live session.
Enforce: fields of the variants.

### G6. A `close` that runs out of time is a success

`poll_close` returns `Ok` when `shutdown_timeout` passes, and the process is killed. By then
every request has its answer, so no data is at risk and `Ok` can be defended. But the caller
waited a minute by default, and neither the result nor an event says why. `Timeout`
has no variant for it. The rustdoc of `Sftp::close` says that it is killed, and not that this
is success.

Move: an event with the reason, and a shorter default. A minute is the idle limit, which
is about a transfer, copied to a moment where nothing is left to transfer.
Enforce: G4.

---

## H. Errors and types

### H1. `Error::Spawn` is used after the process has started

`prepare_process` returns one closure for every failure up to the session. It also wraps a
failed `io::pipe` for the wake, `fcntl` on the child's ends, `from_std` of Tokio, and "the pipes
are missing". The rustdoc says so, and `Display` says "cannot start the SFTP process" for all of
them. Rule 1 of the error model is that a variant names one event. Out of descriptors and
"no such program" need different answers, and `NotFound` cannot be told apart from the kind
alone by whoever does not know the list.

Move: `Error::Pipes { source }` for all after the start.
Enforce: a function for each instead of the closure.

### H2. The end of the connection is an error with an empty payload, made at thirteen places

`Error::Closed(Failure::default())` is what the transports return to say "over". The client
matches `Error::Closed(_)`, throws the payload away and fills it from `known_failure`. Two
sites in `pump` of the Tokio driver do fill in `io` first, for nobody. Whoever adds a detail
at such a site will find that it never arrives.

Move: `StepError { Deadline, Ended, Session(Error) }`, and the same for `pump` and
`poll_close`. `end_with` then takes an enum that says whether the process is to be heard.
Enforce: the type. A driver can no longer make an `Error::Closed`.

### H3. `Expect` and the function that takes the answer apart are paired by hand

Each row of `define_calls!` in `session.rs` names an `Expect` and an `extract_*`. If the two do
not match, it compiles, and the reply of the server ends in `unreachable!("validated reply and
ticket disagree")`, a panic in the caller's process, set off by the peer. All rows are right
today. The eight `extract_*` functions are the same ten lines.

Move: a trait on the result type with `const EXPECT` and `fn from_answer`, and the return
type picks both. The two `Vec<u8>` (data and a single name) need a newtype.
Enforce: that is the enforcement. The panics go.

While there: each of these functions is documented as "Queue the ... operation". They make a
`Call`. `Session::request` queues it.

### H4. `InvalidPath` and `Internal` hold free text

Everything else in this crate that can be refused has an enum, and tests that read it.
`Error::InvalidPath(&'static str)` has four sentences, and its rustdoc knows two: "empty or
holds a NUL byte". The others are "it does not name a file" and "it is its own temporary
name". The last is no fault of the path at all, but of the caller's entropy.

`NotADirectory` prints "mkdir ...", from a call named `create_dir_all`.

Move: an enum `PathFault`, and the last as an error of the entropy source.
Enforce: the type.

### H5. `validate` builds a command with a timeout that nobody wants

`SshConfig::validate` calls `command(SessionTimeout::new(1 s)?)` to get at the rest and
overwrites the second later. If the second survived somewhere, connects would fail after one.
`ValidatedSshConfig` is a `SshCommand` with a field that must not be read.

Move: the template is a struct without the timeout, `SshCommand` is that and a timeout, and
`command` is `validate` and a timeout, which is B1 again.
Enforce: the missing field.

---

## I. No longer load-bearing, or never was

- **`tests/metadata.rs`, `resource_limit_constants_live_in_limits`**: see C1. It passes
  whatever anybody does except one thing.
- **`tests/metadata.rs`, `wire_metadata_has_one_source`**: the list of test files to check is
  written out. `changes.rs`, `upload_mode.rs`, `clock.rs` and `diagnostics.rs` are not
  in it, and `changes.rs` has `.message(201)` and `.message(105)`. The names of the
  extensions are checked in `src/` only. `hostile.rs`, `changes.rs`, `tokio.rs` and
  `upload_mode.rs` spell `"posix-rename@openssh.com"` and others by hand, `openssh.rs` uses
  `Extension::LIMITS.name`. Both tests read source text, for which the repository has
  textlints now, with globs and one place to look. Move them there. `wire.rs` stays the
  exception that is spelled out on purpose.
- **`pub use crate::error::Capability` in `proto/codec.rs`**: with `pub use codec::*` this
  makes `proto::Capability` a second public name of `straumr_sftp::Capability`. Nothing in the
  workspace uses it, and `AGENTS.md` wants no such names. It looks like a leftover of the time
  when the protocol was apart from the errors.
- **`[[example]]` in `Cargo.toml`** with `required-features = []`: both keys say what Cargo
  finds by itself. It came with the move out of the old umbrella crate.
- **`#[path = "atomic.rs"] mod atomic` and `#[path = "transfer/mod.rs"] mod transfer` in
  `client.rs`**: the modules are children of `client` and their files lie beside it. With
  `client/atomic.rs` and `client/transfer/` neither attribute is needed, `super::super::*` can be
  followed, and nobody looks for `crate::atomic`.
- **The textlint `sftp-temporary-name-entropy`** forbids `RandomState` in this crate. It
  guards against one spelling of one mistake. If D4 is done, the shared rule replaces it.
- **`README.md`**: "Connection failures are classified from `ssh` stderr as ...
  `Error::TimedOut`, or `Error::Connect`". `TimedOut` comes from the clock and `Connect` is
  the absence of a classification.

---

## J. Shared state, briefly

Nothing found that rests only on the order of calls, with one near miss worth a type:

- **At most one change waits.** `Changes::waiting` searches for "the one that waits" and says
  that there is never another, since each call settles first. `ask`, `ask_step`, `write_part`
  and `admit_close` each make an entry `Waiting` without a look. If a second one existed,
  `die` would settle only the newer at the end of the session. The older would stay
  `Waiting` and be told as `Unknown` for ever, also where its request was never sent. The rule is kept by every public operation calling `settle` as its
  first line, which is a convention over some twenty functions.

  Move: `settle` returns a token `Settled<'_>`, which `ask` takes by value. Enforce: the
  token. Until then a `debug_assert` in `Changes::push`.

- **`Interrupt` and its thread, `GATES`, the writer's claim (`writing`) and the wake pipe**
  were read with the question of question 7 in mind. Each has its order written beside it,
  and tests.

---

## K. What one move would settle

Three of these are worth doing as one change each:

1. **`command` = resolve once, then render** (A1, A2, B1, C4, C5, D5, E1, H5). One template
   that has the program, the variables, the secret as `Secret`, and the names of its options,
   made from an environment that is handed in. `connect` and `connect_validated` then differ
   in who keeps it.
2. **An end with a reason** (G3, G4, G5, G6, H2). The transports say `Ended`, the client
   makes the reason, and error and event come from the same value with the same number.
3. **A `clippy.toml` for the crate**, as straumr-proxy has one, with `std::env`,
   `File::open`, `thread::sleep`, `tokio::time::sleep` and `Instant::now`. The `workspace`
   script already compares the family's list with that of a crate that has its own.
