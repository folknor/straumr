# Design reading: `test-kit`

Scope: `crates/straumr-test-support`, `crates/straumr-test-wait`, `crates/straumr-test-tls`,
`crates/straumr-family-tests`, and how other crates' tests, `straumr-test-http1`,
`straumr-test-ws` and `devtools/` use them or answer the same questions without them.
Read from code only. Nothing was built or run, so every "would" below is a reading.

The primitives in the kit are good. `end_of`, `look_until`, `when_woken`, `Peer`, `ClosedPort`,
`Connection::held` and `freed::search` each have one careful owner. The problems are around them:

- The kit owns the mechanism but not the decision, so crates re-decide things next to it.
- Contracts are carried in prose, or by the same `usize`, `&str`, `bool` or `Duration`.
- The crate boundaries follow Cargo's dev-dependency cycle rather than any subject.

## What I would do first

| # | Finding | Kind |
|---|---|---|
| 1 | `random::fill` gives seeds `2k` and `2k+1` the same stream, which halves two AES sweeps (A1) | bug in test evidence |
| 2 | `serve` in the proxy tests throws away every handler panic, and `stuck_goodbye.rs` does the same with tasks (B1) | bug in test evidence |
| 3 | `straumr-proxy/tests/no_descriptors.rs` has its own, weaker way to exhaust descriptors (B2) | drifted decision |
| 4 | Peer stderr is private in one place and printed in another (B3) | drifted decision, secrets |
| 5 | Documented limits are pinned as literals in two tests, neither of which ties the number to the prose (B4) | drift nothing catches |
| 6 | "Which crates are the test kit" is written out in a dozen lint rules, and two crates are missing (B5) | drifted decision |
| 7 | Regroup the kit by subject, in a directory of its own (C1, C2) | structure |

---

## A. Axes that should be types

### A1. Random streams: a bare `u64` that is seed, state and sometimes illegal (bug)

`straumr-test-support/src/random.rs` has four generators (`splitmix64`, `xorshift`,
`xorshift64_star`, `lcg`) over `&mut u64`, plus `fill(seed, out)`.

**The bug.** `fill` starts with `let mut x = seed | 1`, so seeds `2k` and `2k + 1` give
identical bytes. Callers sweep over consecutive seeds:

- `straumr-crypto/src/cipher/aes/mod.rs`, `aes_round_hardware_matches_software`: `for seed in 0..256`
  with `fill(seed, &mut st)` and `fill(seed ^ 0x5555, &mut rk)`. Both inputs collapse in the same
  pairs, so 256 cases are 128 distinct ones.
- Same file, `software_round_matches_bytewise_reference`: `0..512`. The first 256 replace `st`, but
  their round keys pair up. The last 256 are 128 distinct cases.
- Weaker cases, where length differs but content is a shared prefix: `cipher/aes/x86.rs`
  (`fill(n as u64, ..)`) and `cipher/gcm/mod.rs` (`fill(len as u64, ..)`, `fill(n ^ lo, ..)`).

The hardware and software rounds are still compared on 128 inputs, so this is lost coverage, not a
wrong pass. Nothing would ever say so.

**The same question is answered elsewhere.** What to do with seed 0 for a xorshift:

- `fill`: `seed | 1`, which merges half of all seeds.
- `xorshift`: a comment, "The state must not be zero".
- `devtools/fuzz-engine/src/mutation.rs`, `Rng::from_seed`: maps only 0, to `u64::MAX`, and has a
  test that consecutive seeds differ.
- `straumr-http-core/src/grammar/corpus.rs`, `straumr-ws/tests/async_model.rs` and
  `tests/support/soak.rs` wrap their own `Rng(u64)` around it.

**Shape.** One `Stream`, made only by `Stream::seeded(u64)`, that passes the seed through
`splitmix64`. That is a bijection, so distinct seeds stay distinct, and zero is handled inside. Give
it `word`, `below(NonZero)`, `byte` and `fill`. Delete the four free functions. The fuzz engine's
`Rng` should be this type, or say why its stream has to stay fixed for saved seeds.

### A2. `HandClock` identifies a wait by how long it has left

`HandClock::waits(left: Duration)` and `run_out(left, ready)` find "the" wait by an exact remaining
time. The doc states the condition: "That tells which wait it is, if every limit has another
length". Dozens of call sites across http, proxy, server, sftp and ws depend on it, and nothing
checks it. Two drivers that both arm 5 s satisfy each other's condition. `run_out` can then advance
the clock for the wrong wait and count itself as served. Defaults do coincide in this family
(5 s closing, 10 s opening, 60 s idle and keepalive), so changing a default can quietly change which
wait a test is about.

The other observations have the same weakness: `readings()`, `sleeps()` and `made()` are all
`usize`, and `sleep_after(than: usize) -> usize` takes and returns a sleep's number.
`sleep_after(clock.sleeps())` compiles and is wrong. It has to be `made()`.

`armed()` keeps the first 4096 entries and gives no sign that it stopped.

**Shape.**

- `SleepId`, with `clock.mark() -> Mark` and `clock.sleep_after(Mark) -> PendingSleep { id, end, ahead }`.
- `waits` returns the matching sleeps, and a `sole_wait(left)` that fails on two matches replaces
  most uses. Collisions then fail loudly.
- `armed()` returns a type that knows whether it is complete, or panics past the cap.

### A3. `Server`: the counted and the draining server are two types in one

`server.rs` holds `counted: bool` beside an `Option<usize>` in the thread, and the contracts differ:

- An uncounted server drains and may simply be dropped.
- A counted one must be `finish`ed, or its drop panics ("counted server dropped without finish").
- `serial` and `concurrent` give the handler a `Peer`, whose reads and writes are bounded.
  `counted` gives a raw `TcpStream` without any timeout.

So the family tests, the main user of `counted` through `tests/common::serve`, run handlers with
unbounded `peek`, `read_exact` and `head_so_far` (`dialling.rs`, `errors.rs`). A client that stalls
there is reported as "test server did not finish" and leaves the thread behind. The precise bound
that `Peer` gives is lost.

**Shape.** `Draining` and `Expecting` as two `#[must_use]` types, with only `Expecting::finish`
returning a result. All handlers take `Peer`. The one handler that needs a socket can call
`into_timed`.

A small related smell: the inner "test listener did not drain" and the outer "test server did not
finish" both run for one `patience()` from about the same moment, so which message appears is a race.

### A4. Preconditions on sockets that are only in prose

- `full::fill` and `full::arrived` take `&TcpStream` and need it to be **non-blocking**. On a
  blocking one, `peek` or `write` never returns. The time guard inside is asked only between calls,
  so the guard against hanging hangs. A `NonBlocking<'_>` borrow, made by one constructor that sets
  the mode, removes that.
- `Connection { held: bool }` with public fields says whether a refused write proves anything.
  Make it an enum (`Room::UntilRead`, `Room::MayReturn`), or let `held()` return a
  `HeldConnection`, so that only it offers "is still full".
- `Peer`'s doc says two times are kept apart, one for connecting and one for each read or write.
  `accept_within(listener, limit)` uses one `Duration` for both. `Peer::accept` leaves the listener
  blocking, while `accept_within` and `accept_until` leave it non-blocking. The accepting mode
  belongs in a `Listening` type that owns the `TcpListener`. That would also absorb the
  `bind("127.0.0.1:0")` plus `local_addr()` that nearly every socket test spells out, for which the
  server crate already has two helpers (`tests/support/bind.rs::Loopback` and `support::loopback`).

### A5. Names of host programs, tests and cases are strings

- `Tool` is looked up by `&str`, and an unknown name panics at run time ("undeclared host program").
  The list is closed, so an enum `HostTool` makes that impossible. `HostTool::ALL` with a
  "needed by the gate" property would also replace the second literal list in
  `host_peers_are_installed`.
- `child::enter`, `complete`, `command`, `run` and `observe` each take `(test, case)` as two
  `&str` of the same type. Every test repeats its own path as a literal, and four sites use
  `case = ""`. The protocol does catch a wrong name, since no start record comes, so this is noise
  and not a hole. A `child::Rerun` made by a macro from `module_path!()` and the function name would
  hold test and case and offer `isolated`, `with_env` and `steps`. Forgetting `complete` would then
  be impossible, because the type writes it when the work returns.
- `supervise` has `completes: Option<bool>`, which means three things: no protocol, must complete,
  must not complete. `observe(.., true)` at the call sites says nothing. Use
  `enum Ends { Completes, Dies, NoProtocol }`.
- In `sftp_contract`, `Role` is typed but the rest of the command line is not. `sftp_process.rs`
  pushes life, address and pause in an order that `src/bin/sftp_peer.rs::arguments` parses
  separately, and which roles need a callback is a `matches!` in the peer alone. Put the data into
  the roles (`Heir(Callback)`) and give one `Invocation` type both `to_args` and `parse`.

### A6. Dates

`UnixValidity` is a good type, and it is bypassed: `VALID_FROM`, `VALID_UNTIL`, `EXPIRED`,
`CHECK_AT` and `recent_check()` are bare `u64` seconds. Those are what `straumr-tls` imports and
converts again. `CHECK_AT` and `recent_check` hang on `UnixValidity` as associated items although
they belong to `FIXTURE` and `recent_validity()` respectively. Methods on a value
(`FIXTURE.ordinary_instant()`, `recent.just_issued()`) returning a `UnixSeconds` would tie each
instant to its interval.

### A7. Outcomes that exist only as prose

`Guard`, `Progress`, `watched`, `joined`, `eventually` and `Server` fail by panic text, and their
own tests match on substrings. That suits a test's end. It does not suit composition: three modules
in the kit and one in sftp each have a private `fn failure(..) -> String` that downcasts a panic
(`clock.rs`, `guard.rs`, `thread.rs`, `straumr-sftp/tests/suite/common/peer/tests.rs`).
The clock's `failed: Option<String>` is the same thing as state. A small `enum Hang { Work,
ThreadEnd, Interrupt, Condition }` rendered once would do, with one `panic_text`.

---

## B. Decisions made in more than one place

### B1. "Has the helper thread ended, and what becomes of its panic?"

The owner exists: `straumr_test_wait::end_of` bounds the wait, includes thread-local destructors,
and passes the panic on. Other answers:

| Site | Bound | Panic |
|---|---|---|
| `end_of`, `joined`, `watched`, `Server` | yes | reaches the test |
| `straumr-server/tests/support/mod.rs`, `Running::ended` | polls `is_finished`, then an unbounded `join` | reaches the test |
| `straumr-sftp/tests/suite/common/peer.rs`, `Peer::drop` | on a channel that hangs up when the work ends, then an unbounded `join`, so a stuck thread-local destructor hangs | reaches the test |
| `thread::spawn` with a bare `join().unwrap()` in family, http and other suites | none | reaches the test |
| `straumr-proxy/tests/support/mod.rs`, `serve` | never joined | **lost** |
| `straumr-family-tests/tests/stuck_goodbye.rs`, `tokio::spawn(serve(..))` | never awaited | **lost** |

The last two are defects. The proxy's `serve` has more than forty call sites. It starts a detached accept
loop with a detached thread for each connection. Its handlers contain `unwrap`s
(`http/forwarding.rs`, `until_gone`), and a failed one can only show indirectly, as whatever the
client then sees. A test that expects the client to fail can pass because the server broke. The
listener and its thread also outlive the test. In the same file, `proxy()` already uses
`straumr_test_support::Server::concurrent` and collects peer failures, so the file has both answers.

Asynchronous peers have the same split: `Peers` in `interrupted.rs` and `on_tokio::Peers` in sftp's
`common/peer.rs` are two supervised task sets with different ends. One is an explicit `finish` that
is silently skipped if it is not called. The other settles by construction.

**Owner:** `test-wait`. `joined` for threads, and a `Supervised` task set in the form of sftp's
`with_peers(|peers| ..)`, which cannot be forgotten. Migrate the proxy's `serve` to
`Server::concurrent`, returning a handle instead of a `SocketAddr`.

### B2. "What does a process without descriptors look like?"

Owner: `limits::without_descriptors`. It lowers the limit to 3, fills any free slot below it, proves
that `EMFILE` is reached, and restores on unwind. The http, server and family tests use it, the
first and last inside `child::isolated`.

`straumr-proxy/tests/no_descriptors.rs` calls `getrlimit` and `setrlimit` itself. Differences today:

- It does not fill descriptors 0 to 2, so a harness that closed stdin leaves a slot free and the
  test is about nothing.
- It proves no exhaustion.
- It does not restore the limit if the lookup panics.
- It does not isolate the process.

It should be `isolated` plus `without_descriptors`, like its neighbours.

### B3. "May the output of a peer program be printed?"

- `straumr-server/tests/tls/interop.rs`: never format either pipe, because "Even a failed key
  conversion can have written a PEM prefix to either pipe". It reports sizes only.
- `straumr_test_wait::child::checked`: "Never format its stdout", but it prints the first 1024 bytes
  of **stderr**. `HostProgram::checked` uses it for the OpenSSL ML-KEM and ML-DSA interop, which
  handles private keys, and puts all arguments into the label.
- `child::run` prints the whole `Output` with `{result:?}`. That is right for a re-run test.

These are two policies for one class of program, so one of them is wrong. Test keys are not
valuable, but this repository treats the rule as a rule. Make it a type: a peer's output comes as
`PeerOutput` with redacted `Debug`, and the caller asks for text explicitly.

### B4. "What do the documents say the defaults are?"

`family-tests/tests/settings.rs` (over a thousand lines) holds prose to code. So do tests inside the
crates, partly over the same lines of the same file:

| Table or claim | In the family test | In the crate |
|---|---|---|
| HTTP/2 settings table | second table of `guide_http_core` | `published_http2_settings_follow_the_effective_configuration` in `straumr-http-core/src/h2/conn/mod.rs`, **the same table row by row**, with its own `bytes` |
| `straumr-http` timeouts | `guide_http` | `settings_tables` in `straumr-http/src/client/defaults.rs` |
| `straumr-sftp` timeouts | `guide_sftp` | `settings_session` in `straumr-sftp/src/limits.rs` |
| proxy limits | `guide_proxy_limits` | `guide_proxy_resource_limits` in `straumr-proxy/src/tuning.rs` |

There are three renderers of byte counts, and they disagree: the client's writes "bytes" with
grouped digits and knows GiB, the other two write "B" and stop at MiB.

**The last row is a real gap.** `tuning.rs` compares constants with literals
(`assert_eq!(pac::SCRIPT_WORKERS, 64)`), and the family test looks for literals in prose ("64 script
workers with 16 MiB of stack each"). Neither ties one to the other. Change the constant and its own
test fails. Correct the literal there and everything is green, while the documents still say 64. The
neighbouring `settings_discovery_budgets` does it properly, by formatting the constant into the
phrase.

`guide_server` has the same hole on a smaller scale. `let workers = 256` stands for
`DEFAULT_MAX_WORKERS` and `SHARED_WORKERS`, which are private, so the test compares the guide with
its own number. The "1 day" rows are typed too, though next to an assertion on `MAX_WAIT`.

**Owner.** Each crate declares its settings once as data: name, value with unit, what it means.
`straumr-http/src/client/defaults/inventory` is already such a list. One renderer writes the tables
into marked regions of the guide, and one check compares. Private limits belong in the same
inventory. The copies then disappear, which is better than a test between them. As a first step,
move every "guide" test into the crate that owns the constants and share one `docs` module (table
reader, renderers, `contains_once`) from the kit.

### B5. "Which crates are the test kit?"

About a dozen lint rules in `brokkr.toml` exclude test crates by listing `straumr-family-tests`,
`straumr-test-support`, `straumr-test-tls` and `straumr-test-wait` (`wipe-owner`,
`thread-start-owner`, `process-kill-owner`, `panic-stop-owner`, `waker-owner`, `lock-owner`,
`lock-rank`, `checked-clock`, `real-clock-read`, `one-way-off`, `clock-owner`,
`unit-tests-no-sleep`). `tests-no-sleep` lists the same four as included.

They already disagree with the tree: **`straumr-test-http1` and `straumr-test-ws` are in none of
them**, so they are held to production rules and not to the rule for tests. It shows no error only
because those crates have no threads, clocks or locks yet. `test-clock-owner` and `real-clock-wait`
draw yet other lines.

**Owner:** the directory. See C1.

### B6. "What gives a test a process of its own?"

Three answers are in use, for the same reason (observer, rlimit, allocator, environment):

1. A test binary with one test, by comment: `close_timeout.rs`, `straumr-http/tests/dials.rs`,
   `established.rs`, `retired.rs`, `straumr-proxy/tests/purpose.rs`,
   `straumr-server/tests/no_threads.rs`, and others.
2. `child::isolated` within a binary.
3. Both at once: `entropy.rs`, `no_descriptors.rs`, `wiped_credentials.rs`.

In the first form a second test in the file breaks the first at random, and only a comment warns.
In the third, the separate binary buys nothing for the test that is isolated. The CI runs nextest,
which gives a process per test, so what breaks under one runner can pass under the other.

**Owner:** `child::isolated`, always. The binaries can then be merged, which removes link time and
the `#[expect(dead_code)]` that each partial use of a shared module needs. Only `#[global_allocator]`
truly needs its own binary, so `freed` and `counting` tests stay apart.

### B7. "Which I/O errors mean that the other side has left?"

| Site | Kinds |
|---|---|
| `family-tests/tests/common/mod.rs`, `allow_disconnect` | broken pipe, aborted, reset, not connected |
| `straumr-ws/tests/dial.rs`, `disconnected` | the same four |
| `straumr-proxy/tests/support/mod.rs`, `Peers::record` | those and `UnexpectedEof` |
| `devtools/bench/src/http/peer.rs`, `disconnected` | without `NotConnected` |
| `straumr-server/src/failure.rs`, `is_gone` | the four |
| `straumr-ws/src/driver/mod.rs` | end of file too, and aborted only with a code of the system |

They disagree. The production answers belong to other scopes, but they show what is missing: inside
this family a `ConnectionAborted` without a system code is a *timeout* in disguise
(`straumr_time::over`). Every test list accepts it as "the client left", so a server-side timeout in
a peer is excused as a disconnect. The question should have one function in `straumr-time`, beside
`over`, that knows this distinction. The kit's peers should use it.

### B8. "Which threads are ours, and what are they called?"

`straumr_diagnostics::ThreadRole` owns the names, with `name()` public and `PREFIX` private.
`straumr-test-support/src/roles.rs` has a second `ThreadRole` with three spelled-out names. More
literals:

- `"straumr-offload"` in `family-tests/tests/dialling.rs` and `straumr-http/src/tls/roots.rs`
- `"straumr-aside"` in `straumr-proxy/src/pac/script/names/tests.rs`
- `"straumr-lookup"` in `straumr-proxy/src/work.rs`
- `"straumr-http-"`, `"straumr-read"` and `"straumr-stderr"` in `devtools/bench`

Counting by `/proc/self/task/*/comm` is written twice, in `roles.rs` and in the bench's `procfs.rs`.

A renamed role makes `count()` return 0 and `current()` false. Tests that wait for "none left" would
pass. The module says each use must also observe a live thread, but nothing enforces it.

The copy is not needed: `test-support` depends on `straumr-time`, which already depends on
`straumr-diagnostics`. Only the `observer` *feature* has to stay optional, not the crate. Make
`ThreadRole::thread_name()` public in diagnostics, delete the second enum, and leave one function,
`live_threads(ThreadRole)`, in the kit.

### B9. "How is a child process bounded, reaped and heard?"

- `test-wait/src/child.rs`, `supervise`: `patience()`, keeps the last 128 KiB, drains to the end.
- `straumr-server/tests/tls/interop.rs`, `RunningPeer` and `exchange`: refuses above 1 MiB, counts
  the pipe readers in the deadline.
- `family-tests/tests/signals.rs`, `Reap` and `Reader::said`: 8 KiB, reads only after the exit. It
  also starts a hidden `#[ignore]` test with a command line of its own instead of `child::command`,
  so a rename of `the_child_reads` shows as "test peer did not connect".
- `devtools/bench/src/process.rs`, `Process`: kills on drop, records of 16 KiB.
- `devtools/fuzz-engine/src/watchdog.rs`: has its own reason, a checkpoint per input.

What is missing in the kit is a long-lived child with stdin, bounded output and a certain reap.
`supervise` only offers run-to-the-end, and its `steps` are a special case of a conversation. A
`child::Running` with `say`, `line`, `signal` and `finish` would serve signals, node and OpenSSL
peers and the bench, with one policy for caps and kills. If a descendant keeps a pipe open,
`supervise` currently fails with "waited for the end of child stdout". It should name the descendant
as the likely cause.

### B10. "When are test certificates valid, and what time is it?"

- `validity()` over the fixture dates exists three times: `straumr-test-tls`,
  `straumr-tls/src/test_dates.rs`, `straumr-tls/tests/support/dates.rs`. The unit-test copy is
  forced, since it needs the types of the crate under test. The integration-test copy is not:
  `straumr-http-core` and `straumr-ws` use `test-http1` and `test-ws` from their integration tests in
  just this way. `straumr-tls/tests` can use `straumr-test-tls`, and its `support::identity` belongs
  there too.
- "An ordinary moment within the fixture dates" has two answers: `CHECK_AT`, early 2026, and
  `HandClock::DATE`, the middle of the interval, about 2036.
- Family and server tests take certificates from `straumr_server::tls::Identity::self_signed`, which
  goes by the real clock (backdated a day, valid for 365 days). `ServerCertificate` uses the fixture
  dates. A default `HandClock` calendar is ten years past the first kind. That works only as long as
  no test combines them.

One `TestTime` should give the certificate dates and the clock that goes with them. The family tests
should use `ServerCertificate` unless `Identity::self_signed` itself is the subject.

### B11. "What does an SFTP server say?"

The version reply is spelled out in `sftp_contract.rs`, `interrupted.rs`, `sftp_peer.rs`'s test,
`straumr-sftp/tests/diagnostics.rs`, shell scripts, and several unit tests. Copies of nine fixed
protocol bytes are harmless. The framing decision is not: `straumr-sftp`'s `Seen::parse` accepts
messages up to `MAX_PACKET` (256 KiB), and `sftp_peer.rs` accepts up to 1 MiB with bare numbers for
the kinds. A client that sends more than the protocol limit fails one suite and passes the other.

The cause is a dependency edge. `sftp_peer` is a `[[bin]]`, and `straumr-family-tests` has only
`[dev-dependencies]`, which a binary cannot use. The crate is unpublished, so they can be normal
dependencies, and the peer can use `straumr_sftp::proto`.

### B12. "How hostile is hostile code?"

Wakers and payloads that panic are written anew in many places. The version in
`straumr-base/src/panics.rs` and `straumr-http/src/testing.rs` throws a payload that **panics again
when it is dropped**. That is the case production code has to survive, by
`straumr_base::panics::contain`. The `Worst` wakers in `straumr-tls/src/stream/reactorless.rs`,
`straumr-ws/src/tokio/split.rs`, `straumr-ws/tests/async_driver/panics.rs` and
`straumr-sftp/src/process.rs` throw plain strings. So tests of the same name ask less of TLS,
WebSocket and SFTP than of HTTP. A site there that caught the panic and simply dropped the payload
would pass.

Put `hostile::{Payload, waker()}` into `test-wait`, which every crate can use since it depends on
none, and let each crate test against the worst one. I would expect this to find something.

### B13. Smaller ones

- **Two enums held in step by reading their source.** `diagnostic_names.rs` parses Rust text to show
  that `ConnectStage` and `HttpDialStage`, `LimitKind` and `HttpLimit`, `TlsLimit` and
  `TlsFailureLimit` have the same names. That is the test-between-copies case. Generate both from
  one macro table in `straumr-diagnostics`, or re-export one enum. Then delete the test, which also
  breaks on formatting.
- **`PROXY_VARIABLES`** repeats `RouteSlot::variable()` and is held equal by a test in
  `straumr-proxy/src/target.rs`. `proxy_child` is used by the proxy and family tests alone, so it can
  live above `straumr-proxy` and ask it.
- **`patience`** is parsed in Rust and again by a regular expression in `scripts/check_workspace.py`.
  They agree now. The script could run the one test that reads it.
- **`patience()` against own times.** Several proxy tests keep `CONNECT_TIME = 10 s` for connectors
  on the system's clock and server tests have `PROMPT = 5 s`. `PROMPT` is documented and
  deliberate. A real-time connect limit equal to the default patience is not adjustable on a slow
  machine, where only the patience is raised.
- **Process-wide event capture.** Some fifteen test files write
  `static EVENTS: Mutex<Vec<Event>>` with `set_observer`, and each decides anew about a cap, about
  filters and about how the list is taken. `entropy.rs` caps at 32, most have none. The kit has only
  the per-thread `observed`. Add `observe_process()`, used within `isolated`.
- **Allocation counting** exists as `Counting`, `Heap` and the bench's `Counting`, with three
  definitions of what a reallocation is: an allocation in the first two, its own count in the bench.
  Numbers from tests and benches cannot be compared.

---

## C. Structure

### C1. Give the kit a directory

Move the test crates out of `crates/*` to `testing/*`, or `crates/testing/*`. The seam between
published code and test code is the most used distinction in the repository's rules, and it has no
expression in the tree. Path globs would then replace the lists of B5, and the package lists in the
sweeps can be derived.

### C2. Split by subject instead of by what Cargo allows

Today's split is an effect of one constraint: a crate's unit tests must not link a second build of
that crate. So `test-wait` depends on nothing, `test-support` stands on `straumr-time` and
`straumr-diagnostics`, and `test-tls` on `straumr-tls`. The layering is right. Within it,
`test-support` has become the place for everything else, and `lib.rs` (693 lines) holds host
programs, environment variables, the OpenSSL version rule, skipping, scratch directories, proxy
variables, FIFOs, process descriptors and one SFTP constant.

By level:

- **`test-base`** (now `test-wait`, no workspace dependency). Waiting, guards, threads, children,
  wakes and paused time. Also what is there by accident of history in `test-support` and needs no
  workspace crate: host programs, scratch, environment inputs, skipping, `limits`, `compiler`, hex,
  random streams, dates, allocation counting, `freed`, `ClosedPort`, `Connection`, `head`. Then
  `straumr-base`, `straumr-diagnostics` and `straumr-time` get them too, which today they cannot use.
- **`test-support`** proper. Clocks, `Peer`, `Server`, observed events and thread roles, which need
  `straumr-time` or `straumr-diagnostics`.
- **`test-tls`**. Certificates, and the machine's trust (see below). Also one pair of client and
  server configurations: `family.rs`, `interrupted.rs`, `stuck.rs`, `signals.rs` (three times) and
  `straumr-ws/tests/support/tls.rs` each build one.
- **`test-peers`**, new, above the finished crates. An HTTP origin, a CONNECT and SOCKS proxy (now
  in `straumr-proxy/tests/support`, and a second `tunnel` in the family tests), an SFTP server (now
  in sftp's `common/peer.rs`), and stream adapters.

One path for each item. At present `patience` is both `straumr_test_support::patience` and
`straumr_test_wait::patience`, by hand-kept re-exports that leave out `look_until` and `until`, for
which the kit itself then reaches around the facade.

### C3. Things owned by the wrong crate

- `HEIR_PAUSE` is part of the contract between `sftp_peer` and `sftp_process.rs`, but lives in
  `test-support`, because `straumr-sftp/src/limits.rs` compares it with its private
  `REAP_BACKOFF_MAX`. Export the bound from `straumr-sftp` behind its test surface, or move the peer
  beside the crate whose behaviour it tests. Only `sftp_process.rs` needs it.
- `machine.rs` and `pem.rs` reach upwards by path into `straumr-tls/testdata` and
  `straumr-crypto/testdata`, which are crates that depend on them. The macro `test_trust!` names
  `::straumr_tls` in a crate that does not know it. Shared fixtures should sit in the kit, and
  `test_trust` in `test-tls` as a function. `on_test_machine(name, ..)` together with an
  `assert!(is_test_machine())` at the use is a capability: let it hand a `TestMachine` to the
  closure, and let `system_trust` need one.
- The RSA test keys have two owners, `test_support::pem::RSA_2048` and `rsa_test_key_a()` in
  `straumr-crypto/src/test_util.rs`, a file that `straumr-tls` compiles a second time by path.
- `limbo_json`, `survey_hosts` and `survey_groups` serve `straumr-tls` alone. The WebSocket suite
  keeps its variables in its own `test_env.rs`, with a better `Setting` type. Take that type into the
  kit and leave each variable with its suite.

### C4. `HandClock` should be a product

Every public configuration here takes a `Clock`, so users of the crates need a clock that is moved
by hand as much as we do. Meanwhile `straumr-time` cannot use the kit's, since that depends on it,
and has five or six small ones (`Leaping`, `Manual`, `Slow` in `clock.rs`, a `Hand` each in
`sleeper.rs` and `timer.rs`).

Put it into `straumr-time` behind a `test-clock` feature. The tests of `straumr-time`, of all crates
and of applications then share one, and the documentation example `Stopped` becomes a use of it.
Certificate dates should be passed in rather than known to it. While moving it, separate three
things that are now one struct with flags: the hand, the policy for readings and sleeps (`step`,
`leaps`, `asked`), and the `run_out` mover threads.

About twenty `// own clock:` implementations remain in the tests. Many are "time moves when a sleep
is made", "at its first poll", "never", or "on the nth reading". A small policy enum
(`OnSleep::{Wait, LeapAtArm, LeapAtPoll, Never}`) would take most of them. `leaping()` has a trap
worth fixing on the way: it passes time without waking other sleeps that have become due.

### C5. `straumr-family-tests` is four things

1. Contracts between crates, its real purpose: `dialling`, `errors`, `entropy`, `interrupted`,
   `websocket_handoff`, `late_answers`, `stuck*`, `family`.
2. Tests of one crate that sit here for a technical reason: `sftp_process` ("a published crate could
   not carry" the peer binary), `close_timeout` (only `straumr-ws`), `wiped_credentials` (only
   `straumr-http`).
3. Documentation checks: `settings`, `proxy_variables`.
4. Source-text checks: `diagnostic_names`.

Group 2 goes to its crate, whose `tests` need not be published. Group 3 goes to the owners of the
constants (B4). Group 4 should cease to exist (B13). What remains can be one binary with modules and
`isolated` where needed. `tests/common/mod.rs` can then go: `dialling.rs` already has to excuse its
unused half, and its contents belong to `test-peers`.

In group 1 the matrix "every connector" is written three times: `ways` in `dialling.rs`,
`direct`/`unproxied`/`through` in `errors.rs`, `client_config` in `family.rs`. That is a domain
list. A new kind of connector or proxy scheme would be added to one and missed in the others. SOCKS
is in the first and absent from `errors.rs`, so "one event has one name whichever connector it comes
through" is not shown for SOCKS. Define `Route::ALL` once.

### C6. Four guards with overlapping duty

`Guard`/`guarded` (interrupt, then abort), `Progress` (abort on a stalled phase), `watched` (on
another thread, leaves it behind) and `eventually` all answer "this takes too long". They differ in
what may be borrowed and what is left behind, which is a legitimate choice, but the choice is spread
over five module comments. `Guard` and `Progress` have separate watchdog threads and separate ends:
`Guard` panics first and aborts later, `Progress` aborts at once.

One `Watchdog` with `on_late(Interrupt | Abort)` and optional phases would hold both.
`stuck.rs` defines local `guarded` and `arrived` that shadow the kit's names with other signatures.
Rename them.

---

## D. Other observations

- **Damaged comments.** In `freed.rs`, the SAFETY note in `dealloc` has lost the start of its second
  sentence ("... before freeing markers. / the caller's to read until ..."). It is a safety argument,
  so it should be whole. The first lines of `test-support/src/lib.rs` and the doc of `Freed` have
  run together too.
- **`head_so_far` hides timeouts.** It returns the bytes and drops the error. A peer that ran into
  its read limit is the same to the test as one whose client hung up. Callers that then assert on
  the prefix report the wrong thing. Return `Head`, or accept only an end or a disconnect.
- **`signals.rs`** declares `signal`, `pthread_self` and `pthread_kill` by hand with a literal signal
  number and `c_ulong` for the thread, and limits itself to two architectures for that. The workspace
  has `libc` as a dependency already, which would remove the guess about the types.
- **`compiler::check_sandy_bridge`** and `build.rs` run `rustc` when *any* user of `test-support` is
  built, for one test of `straumr-crypto`. They belong there, or in a crate of their own.
- **`ThreadRole::count` skips** instead of failing if `/proc` cannot be read. On Linux that is
  a broken host, which elsewhere (`lacking`) fails the test. Two policies for one question.
- **`observer` as a default feature** forces the workspace alias
  `straumr-test-support-unobserved` and an `extern crate .. as ..` in each root of the bench. With
  the observing part in a crate or module of its own, off by default, the alias goes.
- **`Scratch` in the fuzz watchdog.** `devtools/fuzz-engine/src/watchdog.rs` builds unique names from
  the process ID and the time, where the kit has a counter and exclusive creation. Harmless, but the
  same question.

## E. Looked at and left alone

- The re-exports of `test-wait` through `test-support` are not two decisions, only two names (C2).
- `straumr-test-http1`'s `reference` is an independent reading on purpose. It must not be merged
  with the parser it checks.
- `check_console` in the TLS interop and `Seen` in the SFTP peer look like candidates for the kit
  but have one user each.
- Repeated small wakers that only count, and repeated `AsyncRead` adapters from Tokio to
  `futures-io`, are duplicated code without a decision in it. A shared adapter in `test-peers` would
  be convenient, nothing more.
- The bench's peers and the test peers answer different questions, since the bench must not add
  cost. Only their rules for errors and processes should be shared (B7, B9).

## Suggested order

1. A1, B1 (proxy `serve`, `stuck_goodbye`), B2, B3. Small, and they repair evidence we rely on now.
   Expect failures to surface when the handler panics become visible.
2. B12 and B7. Raising the hostility and separating timeouts from departures may find product bugs.
3. C1 with B5, then C2 and C3 as one move. It is mechanical and touches most test files, so it
   should not be mixed with changes of behaviour.
4. C4 with A2, once the clock has its new place.
5. B4 with C5: the settings inventory, then dissolve what does not belong in the family tests.
