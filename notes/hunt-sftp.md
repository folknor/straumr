# Hygiene hunt: straumr-sftp

Scope: all of `crates/straumr-sftp/` (src, tests, Cargo.toml, README, NOTICE),
read against `brokkr.toml`, `research/ledger.md` (SFTP rulings) and the
workspace manifests. Read-only. Nothing was built or run. Findings are grouped
by the brief's questions and are not ranked. Each one says how the fix could be
held in place, or that it cannot be.

What the build can enforce today, from `brokkr.toml`: workspace lints required,
three `[[textlint]]` regex rules over paths, and one `[[script_check]]`
(Python). No rule mentions this crate. So "textlint" below means a new
`[[textlint]]` entry. "script check" means a new `scripts/*.py` behind
`[[script_check]]`.

---

## 1. One value, one owner

1.1 **The 64 KiB I/O buffer is spelled three times.** It appears in
`blocking.rs` `Shared::read_loop` (`vec![0; 64 * 1024]`), in `Shared::write_loop`
(`rest.len().min(64 * 1024)`) and in `tokio.rs` `Sftp::start`
(`buf: vec![0; 64 * 1024]`). The copies still agree, but nothing ties them
together. The stderr buffer `[0; 4096]` is spelled twice, once in each driver's
`from_process`.
*Enforce:* make each one a named `const` in one shared module (`transport.rs`).
A textlint banning `\d+ \* 1024` in `crates/straumr-sftp/src/` outside that
module would hold it.

1.2 **The default chunk size has two owners.** `client.rs` `DEFAULT_CHUNK = 32 * 1024`
is the protocol floor every server must accept. `types.rs`
`SessionOptions::default` writes `chunk_size: 32 * 1024` as its own literal.
They are the same number for the same reason, but they are written
independently.
*Enforce:* `SessionOptions::default` should read the const. That takes a
one-line change and a textlint ban on the bare literal.

1.3 **Extension names and versions are restated at each call site.** `wire::extension`
owns the names, but each `Client::need` call spells the name again as display
text and spells the version byte-string by hand:
`need(extension::FSYNC, b"1", "fsync@openssh.com")` appears three times
(`sync_file`, `upload`, `upload_atomic`), and `POSIX_RENAME, b"1",
"posix-rename@openssh.com"` twice. The version of each extension is also
spelled in `handshake` (`LIMITS, b"1"`) and `stat_vfs` (`STATVFS, b"2"`). The
version belongs to the extension, not to the call site. One typo makes the
crate decide a server lacks an extension it has. The error then reads
`Unsupported`, and nothing tells you why.
*Enforce:* define `pub struct Extension { name: &'static [u8], version:
&'static [u8] }` constants in `wire::extension`, and have `need(Extension)`
derive the display text from `name`. The bad spelling then cannot be written.
A textlint ban on `@openssh\.com` in `crates/straumr-sftp/src/` outside
`wire.rs` covers the rest.

1.4 **The message-type codes are private, so the tests restate them.** `wire::kind`
is private. `tests/common/mod.rs` re-declares `OPEN = 3`, `CLOSE = 4`, ...,
`EXTENDED = 200`, and the reply builders hard-code `101`, `102`, `103`, `104`,
`105` and `2`. The status codes are public in `wire::status`, but the tests
pass raw numbers there as well. A wrong code in the codec and the same wrong
code in the tests would agree, and the tests would pass.
*Enforce:* make `wire::kind` public (or `#[doc(hidden)] pub`) and have the
tests import it. A textlint can ban `pub const [A-Z_]+: u8 = \d+` under
`crates/straumr-sftp/tests/`.

1.5 **Two different "for ever" caps.** `ssh.rs` `command` clamps
`ConnectTimeout` to `1..=86_400` seconds. `client.rs` `after` falls back to 365
days when the addition overflows. Both handle the same situation, a caller who
means "no limit", and they disagree.

Both copies of the connect timeout also disagree in finer ways.
`connect_timeout.as_secs()` truncates, so 1.9 s becomes 1 s for `ssh` while the
client deadline keeps 1.9 s. A zero timeout becomes 1 s for `ssh`, but the
client's deadline is already over. So ssh and the client already hold different
connect timeouts.
*Enforce:* validate `SessionOptions` once (see 2.3), with a single
`MAX_TIMEOUT`, and round up (`as_secs_f64().ceil()`). A unit test that runs
`command()` and the client deadline from one `SessionOptions` would hold them
together.

1.6 **The "first existing absolute path from a list" lookup is written twice
in production and twice in the tests.** In production: `ssh_program`
(`/usr/bin/ssh`, then `PATH`) and `set_askpass` (`/usr/bin/printenv`,
`/bin/printenv`). In the tests: `common::sftp_server` (four paths) and
`openssh.rs` `World::proxy` (`/usr/sbin/sshd`, `/usr/bin/sshd`). Each copy
has its own fallback and its own failure: production returns a config error,
the tests panic with `expect`. See 11.1 for the host side.
*Enforce:* one `find_program(candidates, fallback)` helper per side.
Structural only. No lint expresses this pattern.

1.7 **Pipe setup and process startup are duplicated across the drivers.**
`SshConfig::command` already sets all three stdio streams to pipes, and both
drivers' `from_process` set them again. The `"the pipes are missing"` error, the
stderr reader loop, the `Tail` setup and the `is_ssh` flag appear in both
drivers. The two copies have already diverged:
- blocking keeps `is_ssh` on `Pipes` and sets it after construction
  (`pipes.is_ssh = is_ssh`, so it is `false` for a window during `Pipes::new`).
- tokio keeps `is_ssh` on `Process`.
- `startup_error` is written twice with different shapes.
*Enforce:* a sans-IO "launch plan" (the command plus a `Tail` plus `is_ssh`)
built once, which each driver only spawns. Structural. A test could compare
the `startup_error` classification of both drivers on the same scripted
failure.

1.8 **The convenience methods are duplicated across the drivers.** `shared_methods!`
exists so that each method is written once. But `download`, `download_with`,
`read`, `upload`, `upload_with`, `upload_atomic`, `close`, `Drop` and `Debug`
are written out in both `blocking.rs` and `tokio.rs`, with copied doc comments.
They have diverged:
- tokio has no `download_file` or `upload_file`. A project that moves from
  blocking to tokio loses resume-to-a-local-file.
- The `upload_atomic` docs differ (tokio adds the dropped-future sentence; that
  difference is legitimate).
- Both carry the same overlong, unwrapped line ("Without it the server's
  default permissions hold from the start. On failure ..."). One edit was
  pasted into both.
*Enforce:* move these methods into `shared_methods!` with the sink/source type
as a macro parameter. A test (or doc test) that lists the public methods of both
`Sftp` types and compares them would hold parity.

1.9 **One message for two different limits.** `read_dir_inner` returns
`LimitExceeded("too many entries in a directory")` for the `max_entries` count
and also for the `MAX_LISTING` byte budget. An operator who raises
`max_entries` after the byte limit tripped sees no change. See also 4.3.

1.10 **The OpenSSH wording copies are forced by the boundary.** That much is
correct. These are copies of OpenSSH's text and limits:
- `password_prompts` and `passphrase_prompts`, including OpenSSH's `%.*s`
  widths 30, 128 and 100.
- The 1023-byte read limit in `Secret::checked`.
- The `classify` lines (`Host key verification failed.`, `Permission denied (`,
  `Too many authentication failures`).
- The 8.5 and 8.7 version requirements in the `SshConfig` docs and the README.

They must stay copies. What keeps them in step:
- The prompts and the classify lines are held by the real-`ssh` tests in
  `tests/openssh.rs` (`the_password_is_given_for_the_question_ssh_asks`,
  `refused_credentials_are_an_authentication_error`,
  `unknown_and_changed_host_keys_are_refused`), but only on the OpenSSH that
  the test host has.
- The 1023 limit and the 30/128/100 widths are held by nothing that runs
  OpenSSH. `secrets_ssh_would_garble_are_refused` only tests our own constant.
- The version floor is not checked anywhere (see 11.2).

*Enforce:* add a real-ssh test with a 1023-byte password and a user name over
30 bytes. Record, in a comment next to each copy, which OpenSSH source
function it mirrors, so a future reader knows what to diff.

---

## 2. Values nobody can find, change, or trust

2.1 **There is no list of the tunables.** `SessionOptions` holds five of them.
The rest are module constants where they were first needed, and nothing lists
them all:
- `blocking.rs`: `RECEIVE_BUFFER` (1 MiB) and `SEND_BUFFER` (4 MiB). These are
  blocking-only; tokio has no equivalent bound (see 8.2).
- `client.rs`: `OVERHEAD`, `DEFAULT_CHUNK`, `MAX_LISTING` (256 MiB, documented
  in `SessionOptions::max_entries` only as "a fixed limit on its memory") and
  `LAST_WORDS` (2 s).
- `session.rs`: `MAX_OUTSTANDING` (1024) and `CLOSE_RESERVE` (1024).
- `ssh.rs`: `Tail::KEEP` (16 KiB).
- The `poll_until` backoff (1 to 50 ms).
- The `window` clamp to `MAX_OUTSTANDING / 2`.

The README's "Time limits" section names only the three timeouts.
*Enforce:* a `limits.rs` (straumr-server already has one) that owns every
constant, with a doc table. A textlint banning `const [A-Z_]+: (usize|u64|Duration)`
outside it in `crates/straumr-sftp/src/` keeps them there.

2.2 **`LAST_WORDS` and `poll_until` cannot be injected.** Every test that ends in
`Error::Closed` with a process attached can wait up to 2 s for stderr. The
blocking driver polls with `thread::sleep`. Tests can only shrink this by
shrinking the session deadline. `tests/common::quick()` still uses 5 s connect
and idle timeouts, so the timeout tests wait real seconds.
*Enforce:* put `LAST_WORDS` in `SessionOptions` (or a `#[doc(hidden)]` test
knob). A test-time budget like the one `docs/check-time.md` describes would
catch a regression.

2.3 **Settings are checked at use, not up front.**
- `SessionOptions` is never validated. `idle_timeout: 0` passes the handshake
  (which runs on `connect_timeout`), then gives `TimedOut("no progress from the
  server")` on the first operation. `chunk_size: 0` and `window: 0` are clamped
  without a word.
- `SshConfig` is plain data until `command()`, which runs inside
  `connect_with`. An unusable option name, `port(0)`, a user without a password
  or a missing key file is reported only at connect time. In a long-running
  service, that time is the first reconnect, possibly hours in.
- An option name that passes the alphanumeric check but is unknown to `ssh`
  (`ConectTimeout`) comes back as `Error::Connect` with ssh's stderr. It is
  never an `InvalidConfig`.

*Enforce:* add `SshConfig::validate()` / `build() -> ValidatedSshConfig`, and
have `connect` take only the validated type. That is a type rule. The file
readability check can stay at connect time, since it is a property of the host.

2.4 **The `ssh` program is resolved again on every connect.** `ssh_program` checks
whether `/usr/bin/ssh` exists each time `command()` runs, and `set_askpass`
looks for `printenv` the same way. A long-running process can switch binaries
between connects, with no record that it did.

---

## 3. One channel, one implementation

3.1 **Nothing in the crate logs, and the workspace has no logging channel.**
There is no `log` or `tracing` in any manifest. So these events leave no trace:
- `ssh` is killed on a timeout or a drop (`Pipes::stop`, tokio `abort`).
- An `AcceptNew` host key is recorded into a known-hosts file.
- A transient handle's close is refused (`release` says "nothing more can be
  done").
- An interrupt or reap thread could not be spawned.
- A temporary file is left behind (that one reaches `interrupted_upload` only
  if the caller asks).
- `ssh` writes warnings to stderr during a session that succeeds. They are kept
  in `Tail` and dropped with it. Examples: "Warning: Permanently added ..." and
  deprecation notices about the server's algorithms.

This is a workspace-wide decision. The ledger has no ruling on it.
*Enforce:* if a channel is adopted, use a crate-level `log` facade behind a
feature. Until then, a test can at least assert that `Failure` carries the
non-fatal warnings when an operator asks for them.

3.2 **There are no direct stdout or stderr writes in production code.** Good. The
only `println!` is in the README example.

---

## 4. Errors

4.1 **I/O errors are swallowed into "the stream ended".**
- `blocking.rs` `read_loop`: `retry(...).unwrap_or(0)` turns any read error
  (EIO, a reset socket from `from_io`) into a clean EOF. That becomes
  `Error::Closed(Failure::default())`: "the SFTP connection closed: no further
  detail".
- `write_loop` and tokio `poll_output` keep only a `write_failed: bool`, and the
  `io::Error` is dropped.
- The stderr readers in both drivers do the same.
- Tokio `poll_failure` drops a `child.wait()` error with `.ok()`.

For `from_io` there is no process, so the dropped `io::Error` was the only
diagnostic there was.
*Enforce:* keep the first `io::Error` in `State` and in the tokio `Pipes`, and
attach it to `Error::Closed` (add an `io: Option<io::Error>` source). Test it
with a reader that returns an error.

4.2 **Cleanup errors are ignored.** `Pipes::stop` does `let _ =` on
`child.kill()`, on spawning the interrupt thread and on spawning the reap
thread. If the interrupt thread cannot be spawned, the caller's interrupt never
runs, and the reader and writer threads stay blocked for good. That is the
leak `from_io` documents as the case *without* an interrupt. This one is
unreported.

4.3 **Many errors do not say what they are about.**
- `Error::Protocol("a reply that does not fit request {id}")` and
  `"a reply to unknown request {id}"` give a request id and no operation or
  path. The id means nothing to an operator.
- `refused`'s `"an unfit reply to {operation}"` gives no path.
- `LimitExceeded(&'static str)` cannot name a subject at all (which directory,
  which file).
- `Changed(String)` ("during the transfer", "it ended before its size") names
  no path, although `download_inner` has it.
- `SizeMismatch` names no path.
- `Error::Local(io::Error)` from `download_file` and `upload_file` (open, seek,
  "the local file is shorter than the checkpoint") names no local path.
- `Error::Spawn(io::Error)` does not name the program it tried to run. "cannot
  start ssh: No such file or directory" gives no hint whether `/usr/bin/ssh` or
  a custom `program()` was the one missing.

*Enforce:* use variants with a `path` field (as `Status` has), and make
`LimitExceeded` a struct carrying `what` plus a subject. The type then requires
a subject. A clippy-style rule cannot do this; the signature can.

4.4 **Errors filed under the wrong variant.** Two misuses:
- `Error::InvalidPath` is used for "the file belongs to another session"
  (`check_file`) and "the checkpoint is for another file". Neither is a path
  error, and `From<Error> for io::Error` turns both into `InvalidInput`.
- `Connect` and `HostKey` both map to `ConnectionRefused`, so an io-level
  caller cannot tell a host-key refusal from a network failure.

4.5 **Two empty-string placeholders.** The transports return `Error::TimedOut("")`,
and `Client::step` and `start` rewrite them. Any transport path that is not
rewritten would show "timed out: ". `Failure::default()` is the same kind of
placeholder for `Closed`.
*Enforce:* the transport trait can return a private `Step` enum (`Timeout`,
`Closed`, `Err(Error)`). The client then has to name the timeout, and the
empty string cannot be written.

4.6 **No abort on input controlled by a caller or a server.** I found no panic,
`unwrap` or index reachable from the wire or from the settings. `read_at`'s
slice is protected by the session's `data.len() <= asked` check, and
`deliver`/`fill` check the counts. `run`'s `Pending` case returns an error
instead of panicking. That is all good.

---

## 5. Policy invented per call site

5.1 **The "settle, then call, then judge the reply" sequence has been
hand-rolled about 15 times.** `simple`, `attrs`, `name` and `simple_file` cover
most of them. `stat_vfs`, `open`, `file_attrs`, `read_at`, `write_at`, the
transfers and `close_file` each repeat a variant. `check_path` is
called by some public methods before `simple` and by `attrs`/`name` inside, so
whether a path is checked depends on which helper a method happens to use.
`symlink`, `rename` and others call `check_path` themselves. One forgotten call
would send an empty path to the server.
*Enforce:* make the path a `RemotePath<'_>` newtype, checked once at the public
boundary, that `Request` fields require. That is a type rule.

5.2 **Values from the server are checked in three places.** Most checking is in
`session::accept` ("fits"). `RemoteName::new` checks names in `read_dir_inner`,
after the session has accepted the reply. `fstat_if_possible` decides locally
that `FAILURE | OP_UNSUPPORTED` means "unknown". So an unknown server value
can get three different treatments, depending on which layer sees it first.

5.3 **The "forever" timeout policy** is covered in 1.5.

5.4 **Each driver has its own cleanup on the error path.** Blocking: `stop`
(kill, a reap thread if needed, an interrupt thread). Tokio: `abort` (drop
the pipes, `start_kill`, and rely on `kill_on_drop` and Tokio's reaper).
`last_words` relies on an `Abort` guard. These choices are documented, but the
"kill then reap" rule exists twice, in two forms.

---

## 6. Ambient dependencies

6.1 **The clock.** `Session` has no clock, which is good. But `Client`,
both drivers and `blocking::poll_until` read `Instant::now()` directly. No
timeout logic can be tested without waiting real time.
*Enforce:* a `Clock` passed into `Client::start`. A textlint can ban
`Instant::now` in `crates/straumr-sftp/src/` outside that one module.

6.2 **Randomness.** `temporary_name` takes its unpredictability from
`std::hash::RandomState`. That is an implementation detail of std, not a
documented random source. In current std, each thread seeds once, and every
later `RandomState::new()` increments `k0`. The two "random" halves of one name
therefore come from related keys. The workspace already rules for `getrandom`
in ws and http (ledger, WS rulings). This crate is a second source of
randomness. The temporary name also cannot be injected, so tests cannot predict
it.
*Enforce:* use `getrandom` here too (pure Rust, already in the lockfile), or a
generator handed in. A textlint can ban `RandomState` in `crates/*/src/`.

6.3 **Identifiers.** `Client::start` takes its id from a process-global
`static NEXT: AtomicU64`. The id is harmless, but it is global state.
`tests/common::Scratch` does the same with a pid plus a counter.

6.4 **The environment and the working directory.**
- `isolate_environment` reads `std::env::var_os` when `connect` runs.
- `SshConfigFile::User` and `File` pass the whole environment on.
- `absolute()` (`std::path::absolute`) resolves relative key, config,
  known-hosts and askpass paths against the cwd **when `connect` runs**, not
  when the setting is made. A process that changes directory between building
  the config and a reconnect starts using a different key.

*Enforce:* resolve the paths in the builder or in `validate()` (2.3), and take
the environment as an input to `command()`. A textlint can ban `std::env::`
outside one function.

---

## 7. Shared state and locking

7.1 **The blocking `State` is shared by three writers** (the reader thread, the
writer thread and the caller) under one mutex, and one condvar is notified with
`notify_all` for every change. That is sound by structure: one lock, and no I/O
under it.

`written` is updated in a separate lock acquisition for each 64 KiB part. Every
part wakes every waiter, including the reader thread waiting for room. That is
cheap, but there is no structure behind it.

7.2 **A thread or task can outlive its session.**
- The blocking stderr thread (`sftp-stderr`) is never told to stop. It ends
  when the pipe closes. The pipe can stay open after `ssh` dies, held by a
  `ProxyCommand` grandchild, as the `option` docs admit. The thread, and its
  `Arc<Mutex<Tail>>`, then live on.
- The `sftp-reap` thread waits without a time limit.
- The tokio stderr task, a detached `::tokio::spawn`, has the same lifetime
  problem. `tokio::spawn` also ties `from_process` to running inside a Tokio
  runtime context. That is documented only as "for processes its I/O driver".

*Enforce:* a test where a `ProxyCommand` keeps stderr open, and a check that
the thread or task count returns to its earlier level.

7.3 **Tokio keeps only one waker in `Tail`.** It holds the last waker
registered. That is fine while there is one poller, which `&mut self`
guarantees. The guarantee is structural.

7.4 **A transport trait contract that the blocking driver bends.**
`Transport::poll_deadline` says "otherwise `cx` is woken then, if the driver
can". The blocking driver returns `Pending` without arranging a wake-up. That
works only because `Client::local` always reaches a `Blocking` source or sink
that is `Ready` in the same poll. A future blocking source that returns
`Pending` would hang with the noop waker. The `run()` error saying "a blocking
operation did not finish" is the only guard.

---

## 8. Unbounded growth

8.1 **Thread and task leaks across many sessions.** The leaks in 7.2 and 4.2
build up once per session. A service that reconnects to a misbehaving server
on a schedule collects stuck threads with no limit.

8.2 **The outgoing buffer has no driver-level bound.** The session's output is
limited only indirectly: at most `MAX_OUTSTANDING` requests, each at most
`MAX_PACKET`, which is about 256 MiB per session. The tokio driver has no
`SEND_BUFFER` equivalent. A caller that issues many `write_at` calls cannot
reach it, since each call waits for its reply. A transfer with a raised
`window` and a server that states large write limits reaches about 128 MiB
(512 times about 255 KiB). So the bound exists but is large, and it is not
written down anywhere.

8.3 **`Decoder::feed`.** The receive buffer grows to whatever one `feed`
delivers, up to 1 MiB (blocking `RECEIVE_BUFFER`) or 64 KiB (tokio), plus one
unfinished packet. That is bounded.

8.4 **The rest is bounded:** `Tail` (16 KiB), `read_dir` (`max_entries` and
`MAX_LISTING`), `replies` (counted in `request`), and `close_abandoned`
(`CLOSE_RESERVE`).

---

## 9. Secrets or personal data in diagnostic output

9.1 **The `Command` returned by the public `SshConfig::command` carries the
password in plain text in its `Debug` output.** `set_askpass` sets the secret
as an environment variable on the `Command` (`command.env(prompt, value)`).
On Unix, std's `impl Debug for Command` prints environment changes (with
`env_clear` it prints them as an `env -i` prefix). So `{:?}` of that `Command`,
which is what a caller writes when logging what is about to run, prints the
password or passphrase. `command` is `pub`, and its docs invite inspecting the
result.
*Enforce:* return a wrapper with a redacting `Debug`, or make `command()`
`pub(crate)`. Add a unit test: `format!("{:?}", cfg.command(..))` must not
contain the secret.

9.2 **`SshConfig` derives `Debug`, including `options: Vec<(String, String)>`.**
Option values are free-form and may hold credentials (a `ProxyCommand` with a
token, for example). The struct also prints the user and the host. Only
`Secret` is redacted.

9.3 **`Secret` derives `PartialEq` (not constant-time) and `Clone`, and does
not zero itself on drop.** These are minor. The crate's model already accepts
that the secret sits in `ssh`'s environment.

9.4 **`Failure.message` includes `user@host`** (from the
`Permission denied` line) and server-chosen banner text. It is sanitized but
not redacted. That is acceptable, since the docs say so.

---

## 10. Code that is no longer load-bearing

10.1 **`wire::status::NO_CONNECTION` and `CONNECTION_LOST`.** They are public,
documented as "a server should not send it", and nothing in the crate reads
them. They are kept as protocol vocabulary. They are dead inside the crate,
but deleting them would change the public API.

10.2 **`Limits::handles`** is parsed and never used, though the client opens
handles. It is public, so it is only dead inside the crate.

10.3 **`open::APPEND`** is used by nothing in the crate, but it is caller
vocabulary for `open()`. That is fine.

10.4 **`#![allow(dead_code, ...)]` covers all of `tests/common/mod.rs`.**
It hides any helper that no test file uses any more. The workspace prefers
`expect` with a reason. A blanket `allow` is the one form that never reports
itself as stale.
*Enforce:* use `#[expect(dead_code)]` on each item that one test binary
skips. A textlint can ban `allow\(dead_code` in `crates/**/tests/`.

10.5 **The `Interrupt` type alias exists, yet `from_io` spells
`Option<Box<dyn FnOnce() + Send>>` out by hand.** The alias is private, so the
public signature cannot use it. Make it public, or drop it.

10.6 **The `block!` macro** only forwards to `run`. It exists to fit the
`$run:ident` slot of `shared_methods!`. It is load-bearing but adds an
indirection. A `$run:path` slot would let it go.

10.7 **`#[non_exhaustive]` is inconsistent.** `Auth` and `Error` have it.
`HostKeyPolicy` and `SshConfigFile` do not, though both are just as likely to
grow (a `Fingerprint` policy, for example). The difference is not explained
anywhere.

---

## 11. Where it assumes it runs, and what it touches

11.1 **Fixed program paths.**
- `/usr/bin/ssh` is preferred over `PATH`. A user who installed a newer OpenSSH
  (Homebrew, or a `~/.local` build because the distribution's is below 8.5)
  silently gets the system one. This degrades without any message.
- `printenv` is looked up only at `/usr/bin` and `/bin`. On NixOS and Guix
  neither exists, and password auth is refused with a clear message. That is a
  refusal, and the right kind.
- Windows: no `/usr/bin/ssh`, so `PATH` is used. `PATH` survives
  `isolate_environment`. That works.

11.2 **No OpenSSH version detection.** The 8.5/8.7 floor is in the docs only.
RHEL 8 ships 8.0. There, unknown options (`StdinNull`,
`ForkAfterAuthentication` before 8.7, `KnownHostsCommand` before 8.5) make
`ssh` exit, and the crate reports `Error::Connect` with "Bad configuration
option". That is a refusal, but it comes at connect time, under the wrong
variant, with no hint about the version.
*Enforce:* run `ssh -V` once per program path, cache it, and return
`InvalidConfig("OpenSSH x.y is older than 8.5")`.

11.3 **It writes to a file the crate does not own.** With
`HostKeyPolicy::AcceptNew` and no `known_hosts(...)`, `ssh` records the new key
in the user's `~/.ssh/known_hosts`, even in `Isolated` mode, because
`isolate_environment` passes `HOME` on. That file belongs to the user's
OpenSSH. The `AcceptNew` docs say "Accept and record it" but not where.
Such writes need either a required `known_hosts` path for `AcceptNew` (a type
rule: `AcceptNew(PathBuf)`), or a docs sentence that names the file.

11.4 **The temporary files of `upload_atomic`.** Each one is a dotfile,
`.straumr-<hex>.part`, in the target directory on the server. It is cleaned
up when possible, otherwise reported through `interrupted_upload`. The file
belongs to the caller's directory. That is acceptable, and it is documented.

11.5 **`HostKeyAlias` lowercases the host** (`to_ascii_lowercase`). That
matches OpenSSH's own lowercasing, so it is correct.

11.6 **Tests.**
- `Scratch` writes under `CARGO_TARGET_TMPDIR`, which cargo provides for
  exactly this. That is the right place.
- `openssh.rs` and `interop.rs` panic (`expect("these tests need ...")`) on a
  host without `sshd` or `sftp-server`, instead of skipping. On Windows they
  are `#[cfg(unix)]`.
- `World::new` runs `id -un` and `ssh-keygen`, and starts `sshd -i` with
  `UsePAM no` and `StrictModes no`. These are host assumptions, made
  explicitly, and they depend on OpenSSH being installed.
- `Scratch::new` deletes any existing directory with the same pid and counter
  before it starts. That is harmless.

---

## Other things noticed on the way

- **The `ConnectTimeout` truncation and zero** (1.5): a sub-second or
  fractional timeout is rounded down for `ssh`. This is a small bug.
- **The default `idle_timeout` (60 s) also bounds `close()`** ("killed if it
  does not end within the idle timeout"). The README says so. Shutdown
  therefore borrows a knob meant for something else.
- **`create_dir_all` treats `permissions: None` as "it exists, take the
  server's word"** and stops looking further up. A server that leaves out
  attributes can make `create_dir_all` succeed without creating anything. The
  following `open` then fails, and the error does not point back to this.
- **The download "changed" check compares only size and whole-second mtime.**
  It is documented. `Length::UntilEof` skips it entirely, which is also
  documented.
- **The wire codec's `Message::decode` accepts a VERSION message that has bytes
  after the version and an odd number of extension strings** only up to the
  point where `bytes()` fails. That gives the correct error ("ends early"),
  noted here only because it is the one decoder without an explicit
  `finish()`. The loop consumes everything, so it is correct.
- **The scope of the Tokio feature:** `tokio` pulls in `process` even for
  callers who only use `from_io`. That is minor.

---

## Enforcement summary (what could be made mechanical)

| Finding | Mechanism |
|---|---|
| 1.1, 1.2, 2.1 constants | one `limits.rs`, plus a textlint banning size literals and `const` outside it |
| 1.3 extensions | `Extension` type, plus a textlint banning `@openssh.com` outside `wire.rs` |
| 1.4 test codes | public `wire::kind`, plus a textlint on `tests/` |
| 1.8 driver parity | the methods in the macro, plus a method-list parity test |
| 1.10 OpenSSH copies | real-ssh tests for 1023 bytes and the prompt widths (cannot be held without OpenSSH) |
| 2.3 validation | a `ValidatedSshConfig` type that `connect` requires |
| 4.3, 4.5 error subjects | variant fields, plus a private transport `Step` enum |
| 5.1 path checks | a `RemotePath` newtype |
| 6.1, 6.2, 6.4 ambient | an injected `Clock`, `getrandom`; textlints on `Instant::now`, `RandomState`, `std::env::` |
| 7.2, 8.1 leaks | a thread or task count test with a sticky `ProxyCommand` |
| 9.1 Debug leak | a redacting wrapper, plus a unit test on the `Debug` text |
| 10.4 blanket allow | per-item `expect`, plus a textlint banning `allow(dead_code` in tests |
| 11.2 version | an `ssh -V` probe (enforced at run time only) |
| 11.3 known_hosts | `AcceptNew(PathBuf)` type |
| 3.1 logging | cannot be enforced until the workspace adopts a channel |
