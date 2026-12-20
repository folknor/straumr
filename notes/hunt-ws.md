# Hygiene hunt: straumr-ws

Scope: `crates/straumr-ws/` (engine, handshake, dial, blocking and tokio
drivers, broadcast, keepalive, features, tests, Autobahn runner, fuzz
workspace). Read-only; nothing in the tree was changed. Nothing was built or
run. Precedent read first: `brokkr.toml` (textlints, manifest lint
inheritance, deps script) and `tests/budget_audit.rs`, which is this crate's
own instance of the kind of enforcement asked for (a textual test over
`src/` that every heap-growth site names its guard).

---

## 1. One value, one owner

**1.1 The response-head reading loop exists three times, and the copies have
diverged.** `blocking::connect_with` (`src/blocking.rs`), `tokio::connect_with`
(`src/tokio.rs`) and `dial::upgrade` (`src/dial.rs`) each read the server's
response head. Only `dial::upgrade` skips `1xx` interim responses (RFC 9110
section 15.2) and charges them against one `MAX_HEAD` budget. The other two go
through `HeadReader::client`, which hands the status to
`ClientHandshake::verify`, and that returns `NotSwitching(100)`. So the same
server, behind a proxy or front end that sends `100 Continue` or `103 Early
Hints`, works through `dial` and fails through `connect_with`. They also
disagree on what a refusal carries: `dial` returns `Refusal` with the status
and the headers (`retry-after`, `www-authenticate`), and `connect_with` returns
a bare `NotSwitching(status)` and throws the head away. The fix is to put
interim handling and refusal capture into `HeadReader::client`, or into a
sans-IO `ResponseReader` that all three drive, and to delete the loop in
`dial`. Enforcement: one test per driver that feeds `100` then `101` (a shared
table in `tests/common`). After that the only response-head parser is the
sans-IO one, and a new driver cannot skip it without failing that table.

**1.2 The request-head accept loop is written twice.** `blocking::accept_with`
and `tokio::accept_with` are the same loop line for line: read, call
`Acceptor::accept`, write the 101 or a best-effort refusal. Their docs have
already drifted. The tokio version says "There is no timeout on the peer's
request: wrap this in `tokio::time::timeout`", and the blocking version says
nothing about it, though its exposure is the same and worse (see 8.1).
`read_some` is also written twice. The blocking copy retries `Interrupted`.
The tokio copy has no need to. Both answer EOF as `UnexpectedEof`.
Enforcement: once the loop is a sans-IO step that both drivers call, there is
nothing left to diverge. Beyond that, no rule can hold this.

**1.3 The head read size is spelled three times.** `blocking::HEAD_CHUNK =
4096`, `dial::HEAD_CHUNK = 4096`, `tokio::STACK_READ = 4096`. The value also
sits beside `conn::INPUT_MIN = 4096` and `conn::MOVE_MIN = 4096`, which are
different knobs with the same number. Define one in `head.rs`. Enforcement: a
textlint banning `const HEAD_CHUNK` outside `head.rs` would work, but it is
cheaper to let 1.1 and 1.2 remove the sites.

**1.4 The control-frame size, 125/131, is spelled as literals beside the
constant that owns it.** `frame::MAX_CONTROL_PAYLOAD = 125` and
`frame::MAX_HEADER_LEN = 14` exist. The other spellings:
- `conn::WAITING_MAX = 131` and `conn::CONTROL_MAX = 131`: the same value
  under two names, both literals.
- `limits.rs` uses the literal `125` four times (`with_max_frame`,
  `with_send_frame`, their docs).
- `Limits::MIN_INPUT_BUFFER`'s doc restates "131 bytes" and "14 bytes".
- `Limits::with_max_output`'s doc says "may use 407 bytes more". 407 is
  `CONTROL_HEADROOM` (131+14+131+131), worked out by hand.

The copies agree today. The "407" in the doc goes stale the moment
`AUTOMATIC` changes. Use `MAX_CONTROL_PAYLOAD + 2 + 4` once, give
`CONTROL_HEADROOM` a public name, and have the doc point at it. Enforcement: a
crate-local textlint on `\b(125|131|407)\b` in `src/` outside `frame.rs`.
brokkr's `[[textlint]]` already supports this.

**1.5 `MAX_HEAD` is restated in prose.** `HandshakeError::HeadTooLarge`'s
`Display` hard-codes "exceeds 16 KiB" (`src/error.rs`). A doctest asserts
`ServerHandshake::MAX_HEAD == 16 * 1024`, so a change is caught there, but the
Display string is not. Either format it from the constant or drop the number.

**1.6 Refusal status lines have two writers in this crate and a third owner
next door.** `HandshakeError::write_response` (`src/error.rs`) holds one
status-to-reason table, and `write_refusal` (`src/policy.rs`) holds another,
larger one. Both write `content-length: 0` and `connection: close`. The
canonical reason table is in `straumr-http-core/src/status.rs`, and a copy of
that one is in `straumr-http/src/h1/status.rs`, which is outside this scope
but is the same smell. ws does not depend on http-core without `dial`, so it
keeps a copy. Answer: make `write_response` call `write_refusal`, so ws has
one writer. If ws stays free of http-core, a test can check that every status
ws writes matches http-core's reason phrase, which keeps the copies in step.

**1.7 Defaults restated in docs.** The `Keepalive` defaults are a 5 s close
timeout and a 60 s message timeout (`keepalive.rs`). They are restated as
"60 s by default" in the `lib.rs` crate docs. `Dialer::new()`'s doc says "30
seconds ... TCP keepalive after 60". Both are fine today, and both are
hard-coded drifting specifics of the kind `CLAUDE.md` says to reword. Make
them public constants (`Dialer::DEFAULT_TIMEOUT`) or link to the accessor.

**1.8 Two URL parsers, and the code already admits it.** `WsUrl::parse` (own
grammar in `url.rs`/`grammar.rs`) parses the URL, then `dial::http_url`
re-serialises it and re-parses it with `straumr_http::Url`, and compares host
and port to catch the case where "`Url` reads another host out of it than
`WsUrl` did". The check exists because two parsers can disagree on the same
input. It fails closed, which is good, but the failure arrives as
`InvalidRequest` (see 4.1), and the fuzz `url` target fuzzes only one side.
The dial path should parse once, with `straumr_http::Url`, and keep `WsUrl`
only as a thin scheme mapping over it. If `WsUrl` must stay standalone for
no-`dial` builds, add a differential fuzz target, `url_vs_http`, that checks
the agreement `http_url` assumes. The disagreement is then a test failure, not
a field error.

**1.9 sha1 and base64 are re-implemented.** `src/sha1.rs` and `src/base64.rs`
duplicate `straumr-tls/src/hash/sha1` and `straumr-tls/src/der/pem.rs`'s
`base64_*`. There is a reason: ws without `dial` does not depend on
straumr-tls, and that is what stops a plain ws user from building a TLS stack.
This is a duplication with a good answer, and nothing keeps the copies in
step. Fix: move both into a tiny shared leaf crate (or into
`straumr-http-core`, if that is already the low leaf) that tls and ws both
use. If it stays, the answer is shared RFC test vectors in both test suites.

**1.10 TCP keepalive 60 s is spelled in three crates.** `Dialer::new()`
(`keepalive: Some(Duration::from_secs(60))`), `straumr-proxy/src/connector.rs`
(the same) and `straumr-server/src/web/runtime.rs`. ws delegates sockets to
straumr-http, so the default belongs to straumr-http's socket layer, with
`Dialer` reading it.

## 2. Values nobody can find, change, or trust

**2.1 The tunables are scattered across private consts in five files, and
nothing lists them.** `Limits` is a good, central, documented answer for
per-connection budgets. Outside it, there are fixed private consts that are
really policy:
- `tokio::QUEUE = 64 KiB`: how far a `send` may run ahead of the transport.
  This is a back-pressure knob, independent of `Limits::max_output`.
- `tokio::BUDGET = 64`: transport calls per poll.
- `ending::SEARCH = 1 MiB` and `SEARCH_READ = 1024`: how much is read while
  waiting for the peer's Close.
- `conn::OUT_COMPACT = 64 KiB` and `AHEAD_FACTOR = 8`.
- `keys::OS_BATCH = 1024`.

`QUEUE` and `SEARCH` are the ones an operator would want. `QUEUE` should be
part of `Limits`, or a driver config. `SEARCH` is a peer-controlled amount of
reading on the close path. Enforcement: a rule that a non-`frame` `const`
whose value is a byte size lives in `limits.rs` is not mechanically clean. A
textlint on `const [A-Z_]+: usize = \d+ \* 1024` outside `limits.rs`
approximates it.

**2.2 Limits are silently clamped, not refused.** `with_max_frame(1)` yields
125, `with_send_frame(0)` yields 125, and `with_input_buffer` clamps to
256..1 MiB. All of this happens without a signal. `with_max_message(0)` is
accepted as 0, so message and frame are inconsistent: a `max_message` below
125 is legal, and a `max_frame` below 125 is not. A caller who typed `16 * 1204`
gets something different from what they configured, and never hears about it.
The builders are `const fn`, which is why they cannot return `Result`. A
`Limits::validate() -> Result<Self, InvalidLimit>`, called once by
`AcceptPolicy::with_limits` and `ClientHandshake::with_limits`, would turn a
typo into a refusal at setup time.

**2.3 The blocking driver's clock has no injection point.**
`blocking::WebSocket` holds `start: Instant` from `std::time::Instant::now()`,
and every deadline is `self.start.elapsed()`. The tokio driver uses
`tokio::time::Instant`, which `test-util` can pause. The blocking one cannot
be paused. As a result `tests/blocking_driver.rs` is real sleeps: 300 ms,
200 ms timeouts, 400 ms close windows, 120 ms slow writes. It also asserts
upper bounds that a loaded host misses ("took < 600 ms", "< 5 s"). This costs
check time (see `docs/check-time.md`) and makes tests flaky under the
`parallel` budget. The engine is already clock-free (`on_time(Millis)`). Let
the driver take a `Clock` (`fn now() -> Millis`) with a default of
`Instant`, and the blocking tests can run on virtual time like the tokio ones.

**2.4 Dial's "no deadline" fallback is a magic ten years.** In
`Dialer::open`, `checked_add(self.timeout).unwrap_or_else(|| now +
Duration::from_secs(10 * 365 * 86400))`. `with_timeout(Duration::MAX)` is the
only way to reach it, so the real answer is `Option<Duration>` in
`with_timeout`, and no deadline then means no `until` wrapper at all. As it
stands, `now + 10y` can itself overflow on some platforms (`Instant + Duration`
panics on overflow), so this "fallback" can abort the process.

## 3. One channel

The crate has no logging dependency and writes nothing to stdout or stderr in
`src/`. Every event is a returned error or an `Event`. That is consistent, and
for a library it is the right channel. Some consequences:
- Several significant events are visible only as a value that the caller may
  drop: an automatic Pong was suppressed, a keepalive Ping timed out, the
  close-timeout fired, or a refusal could not be written (`let _ =
  stream.write_all(&response)` in both accept loops). Nothing counts them.
  `Stats` (`message.rs`) exists. Adding counters for refusals written and
  failed, close timeouts and ping timeouts would give operators something
  without a logging dependency.
- `DialError` deliberately quotes neither the URL nor a header ("No message
  quotes the URL or a header"). This is the right default for secrets (9),
  but it means an operator line such as "connection failed: Connection
  refused (os error 111)" names no host. The caller has the URL, so this is
  acceptable, but say it in the doc: "add the host yourself". A `Stage` and
  the resolved `SocketAddr` would be safe to carry and actionable.
- `fuzz/src/main.rs` and `fuzz/src/engine.rs` `println!` directly, which is
  correct for a CLI tool.

## 4. Errors

**4.1 `HandshakeError::InvalidRequest` is a catch-all, and its Display is
wrong for most uses.** Display: "host, path, or origin is empty or contains
whitespace or control characters". It is also returned for:
- `write_refusal` with a status outside 400..=599 (`policy.rs`),
- `HeadReader`/`Acceptor` given a buffer shorter than last time,
- `dial`: a URL that `WsUrl` and `straumr_http::Url` read differently (1.8),
- `dial`: the handshake carries `proxy-authorization`,
- and the doctest shows `blocking::dial("http://...")` (wrong scheme)
  arriving as `InvalidRequest` too.

What reaches an operator, then, is a false description. Split it:
`InvalidScheme`, `ProxyCredentialToServer`, `ParserDisagreement`,
`BufferShrank` (a caller bug), and `InvalidStatus`. The enum is
`#[non_exhaustive]` already. Enforcement: a test that every variant's Display
is produced by at least one reachable path. Simpler: a review rule that a
variant is never returned from a site its doc does not name. That one cannot
be enforced mechanically.

**4.2 `dial` discards the error from `handshake.connection()`.**
`.map_err(|_| DialError::Invalid(HandshakeError::RandomUnavailable))`. Today
`connection()` can only fail from `Connection::try_client` (the RNG), so the
mapping is true. But it is enforced by nothing: `connection()` returns
`WsError`, and any new failure is relabelled as a random-source failure. Map
it by variant, or have `connection()` return `HandshakeError`.

**4.3 Refusal writes in the accept loops are best effort.** `let _ =
stream.write_all(&response)...` is documented ("the refusal is the error that
matters") and reasonable. It is listed here because it is swallowing, and the
two copies (1.2) must keep the same rule.

**4.4 Aborts.** `src/` has no `unwrap()` or `expect()` on input outside tests
and doctests. The exceptions are `base64.rs`'s `String::from_utf8(out).unwrap()`
(infallible by construction: the alphabet is ASCII, so it is fine but could be
`from_utf8_lossy` or an unchecked ASCII builder) and the `Instant + Duration`
in 2.4. The workspace lint set appears to deny `unwrap_used` in non-test code
(`.get(..n).unwrap_or(&[])` is everywhere), so the base64 one should be
checked against it.

## 5. Policy invented per call site

- **Head reading and interim handling** (1.1) is the clearest case: one rule,
  "skip 1xx, bounded by one head", exists at one of three sites.
- **Handshake deadlines.** `dial` has a budget from lookup to 101, and the
  `Stage` it ran out in. `blocking::accept`, `blocking::connect`,
  `tokio::accept` and `tokio::connect` have no deadline. The tokio accept
  says so; the others do not. The policy "the opening handshake has a
  deadline" belongs in the sans-IO `Acceptor` and `ClientHandshake` as
  `Millis` (the engine already speaks `Millis`), so every driver enforces it.
- **"Write all, then flush, WriteZero on 0"** is written three times:
  `tokio::write_all`, the `poll_fn` at the top of `dial::upgrade`, and
  `std::io::Write::write_all` in blocking. The two async copies are
  identical. Share one.
- **Timeout classification.** `error::is_timeout` (`WouldBlock` | `TimedOut`)
  is the single owner, and both `blocking.rs` and `Error::is_timeout` use it.
  This one is handled well.

## 6. Ambient dependencies

- **Clock:** see 2.3 for blocking. `dial` uses `std::time::Instant::now()`
  and `async_io::Timer` even under the tokio driver (`Driver::Tokio` still
  goes through `until` → `async_io::Timer::at`). A `tokio::dial` in a paused
  test runtime therefore runs on real time, which is likely why
  `tests/dial.rs` has `LIMIT = 20 s` and `SHORT = 200 ms` real waits.
  `async-io` also starts its own reactor thread ("async-io") on first timer
  use, inside a tokio process: a second, hidden reactor. The tokio dial path
  should use `tokio::time`. The blocking path could use a plain deadline
  passed to the socket's read and write timeouts.
- **Randomness:** `getrandom` is reached from `keys.rs` (mask pool) and from
  `handshake.rs` (nonce). Both have injection (`with_nonce`,
  `connection_with_seed`, `client_with_seed`), and the failure is typed
  (`RandomUnavailable`). This is good. `ClientHandshake::renewed()` inside
  `dial` always reaches the OS, so a dial cannot be made reproducible. That is
  acceptable, but it is the one path without a seed.
- **Environment, cwd:** none in `src/`. The fuzz engine writes `corpus/NAME`
  and `artifacts/NAME` relative to the cwd (`engine.rs`). `run_all.py` sets
  `cwd=HERE`, but `replay` and a direct `brokkr run` from elsewhere write
  wherever they are started. Resolve these against `CARGO_MANIFEST_DIR`
  (`env!` at build time) or the binary's own path.

## 7. Shared state and locking

`tokio.rs` is the only shared mutable state: `Mutex<Core<S>>` plus
`Wakers { Mutex<Slots> }`. It is reasoned out carefully, and the reasoning is
written down: the lock order is connection then wakers, no waker is called,
cloned or dropped under a lock, `polling`/`fired` defers wakes, and the
`drop(replaced)` comes after unlock. This is structural, and the comment
states the invariant. Observations:
- The lock order is a comment, not a type. Today every path goes through
  `drive`, so the order holds structurally, but `Turn::watch_read` takes
  `wakers.lock()` while `core` is held, through `drive`. It relies on that
  same order without restating it. A `drive`-only constructor for `Turn` (it
  is private already) is all the enforcement available. Say in `Turn`'s doc
  that it is only valid inside `drive`.
- `std::sync::Mutex` in an async driver: it is held only across synchronous
  poll calls, never across `.await` (the driver is poll-based and has no
  awaits inside the lock). Correct, but keep `clippy::await_holding_lock` on.
- Poison is ignored (`unwrap_or_else(PoisonError::into_inner)`). This is
  deliberate: a panicking user waker should not brick the connection. But a
  panic in the middle of `run` can leave `Core` half-updated and still in use.
  That deserves a sentence, or `phase = Ended` on a poisoned lock.

## 8. Unbounded growth

**8.1 The blocking accept has no handshake deadline (slowloris).**
`blocking::accept_with` reads until the head is complete, with no time bound.
The memory is bounded by `MAX_HEAD`, but the time is not: one peer that sends
a byte a minute holds a thread for as long as it likes, and a thread-per-
connection server built on `blocking::accept` can be exhausted by idle
sockets. The tokio version documents this; the blocking one does not. Fix in
the sans-IO layer (5).

**8.2** `tokio::QUEUE` bounds send-ahead and `Limits` bounds everything the
peer causes. `budget_audit.rs` enforces annotations on growth sites.
`buf.split_off(len)` in `dial::upgrade` and `Refusal { head: buf }` are moves,
not growth, so the audit is right to skip them. `PreparedMessage` broadcast:
the subscriber queues are the caller's, so a slow subscriber grows the
caller's queue, not ws's. Say so in the `PreparedMessage` doc ("bound your
queues; `max_output` bounds only the connection's").

**8.3** `budget_audit.rs`'s textual scan misses some forms: `Vec::extend`
through iterators named differently, `String::push` through `write!` into a
`String`, `.repeat(`, `.concat()`, `.join(`. `handshake.rs` builds strings,
and `format!` is covered but `write!(&mut string, ...)` is not. Add
`write!(`, `.join(`, `.concat(`, `.repeat(` to `GROWTH`.

## 9. Secrets in diagnostics

Handled deliberately and well. `ClientHandshake`'s Debug prints header names
only ("extra headers carry credentials"), `Refusal`'s Debug prints names only
("a value can be a cookie"), `DialError` quotes no URL (URLs carry userinfo
and tokens in the query), and `Dialer`'s Debug prints no policy. Gaps:
- `Refusal::headers()` and `header()` hand out raw values. That is by design,
  but `Clone + PartialEq` on `Refusal` means it is easy to put into a logged
  struct whose Debug is derived elsewhere. The Debug is the guard, and it
  holds.
- `ServerHandshake`'s Debug: check that it does not print `Cookie` or
  `Authorization` from the client's request. Servers log these. (I did not see
  a manual Debug impl for `ServerHandshake` in the grep; if it is derived over
  stored headers, that is a leak into server logs. Worth checking first.)
- Enforcement: a test that builds each public type with a sentinel secret in
  every header and URL field and asserts that the sentinel is absent from
  `format!("{:?}")` and `format!("{}")`. That is mechanical and cheap.

## 10. No longer load-bearing

- **`Accepted::consumed`** is always `bytes.len()`
  (`consumed: head_len + rest.len()`, and `rest` is all of `bytes[head_len..]`).
  The field says "all of them" in its own doc. It carries no information: a
  caller who passed `bytes` knows its length. Its existence suggests a time
  when the acceptor left trailing bytes. Dead as information; delete it.
- **`conn::WAITING_MAX` and `conn::CONTROL_MAX`**: two names for one value
  (1.4). One of them is redundant.
- **`HeadReader::server` and `HeadReader::client` both store `failed` and
  replay it.** Both public paths need this. It is live.
- **`autobahn/run.py` needs Python 3.12 or older (`lib2to3`, which was removed
  in 3.13).** The docstring says so, and `all.py` repeats `python3.12`. On any
  current distro default (3.13+), the Autobahn runner cannot run. It is not
  dead yet, but it is one OS upgrade from being dead, and nothing in the check
  runs it, so nobody will notice. `tests/autobahn.rs` is the cases
  transcribed into Rust and runs in the check. Decide whether `autobahn/` is
  still load-bearing next to it. If it is, vendor a minimal translator: the
  fixer list is seven entries.
- **`autobahn/node.mjs`**: a third harness (Node's built-in WebSocket client
  against the example, on fixed ports 19011/19012). Nothing references it
  from a check or a doc that I found. Check whether anything still cites it.

## 11. Host assumptions and writes

- **`fuzz/.cargo/config.toml` pins `target = "x86_64-unknown-linux-gnu"`.**
  On an aarch64 host (or on macOS), the fuzz workspace builds for a target
  that is not installed and fails to build. The pin exists to keep the sancov
  rustflags away from build scripts, which is a real reason. Answer:
  document the restriction in `fuzz/` or select the triple per host from
  `run_all.py`.
- **Fixed ports.** `autobahn/all.py` uses 19022 to 19025, and
  `autobahn/node.mjs` uses 19011 and 19012. Two concurrent runs, or anything
  else on those ports, collide. `all.py` also starts the server-under-test and
  then sleeps one second before connecting: a race on a slow host, and a
  wasted second on a fast one. The example could bind port 0 and print the
  port, as `run.py` already does in the other direction ("listening on ...",
  read with `readline`).
- **Writes.** The fuzz engine writes `corpus/` and `artifacts/` under
  `fuzz/`. Both are listed in `fuzz/.gitignore` and are the engine's own
  state, so they are owned, not borrowed. They are relative to the cwd,
  though (6). `fuzz/.gitignore` also ignores `/.brokkr`, which is brokkr's.
- **Timeouts as host assumptions.** The blocking tests' upper bounds (2.3)
  assume an unloaded host. Under `parallel = { budget = "cores" }` that is
  not given.
- **Windows.** `is_timeout` covers `TimedOut` for Windows read timeouts.
  Good, and it is detected, not assumed.

---

## Other things noticed

- **Possible panic:** `now + Duration::from_secs(10 * 365 * 86400)` in
  `Dialer::open` (2.4) panics when `Instant` addition overflows, which is
  exactly the case it handles, since the `checked_add` just failed. On
  Linux, `Instant` is a `Timespec` with an `i64` seconds field, so ten years
  fits. But the branch is reached only when `self.timeout` is enormous, and
  then the fallback is still the wrong design. Use `Option`.
- **`tokio::dial` runs on async-io timers** (6): `tokio::time::pause()` does
  not affect the dial deadline, and a second reactor thread starts. This is
  surprising for users who ask for "the tokio driver".
- **`DialError` source chain**: `Refused` and `Timeout` have no source, which
  is fine. `Invalid(InvalidRequest)` is misleading (4.1).
- **`run_all.py` has its own `TARGETS` list**, duplicating
  `fuzz/src/main.rs`'s `TARGETS` table. The binary already prints its targets
  when run without arguments. `run_all.py` should ask it (`brokkr run
  straumr-ws-fuzz --` with no arguments, then parse the list), or the binary
  should get an `all` mode. A target added to `main.rs` and not to
  `run_all.py` is never fuzzed by the "run all" script, silently.
  Enforcement: once one list reads the other, there is nothing to enforce.
- **`run_all.py` caps SECONDS at 120** (`MOST`), a policy written in the script
  rather than taken from brokkr's lock or timeout. Fine, but it is a second
  owner if brokkr has a run timeout.
- **`Limits` doc for `with_max_frame`** says "at least 125 bytes (the largest
  control frame)" and clamps. A `max_frame` of 125 combined with a
  `max_message` of 16 MiB means a 16 MiB message arrives in 134k frames, each
  paying header overhead. That is legal and harmless, but worth knowing.

## Enforcement summary (what could hold each fix)

| Finding | Mechanism |
|---|---|
| 1.1, 5 interim and deadline | shared driver conformance table in `tests/common`, one case per driver |
| 1.3, 1.4, 1.5, 1.7 literals | crate-local `[[textlint]]` on the literals outside their owning file |
| 1.6 reason tables | test that ws reason phrases match http-core's |
| 1.8 parsers | differential fuzz target `url_vs_http` |
| 1.9 sha1/base64 | shared leaf crate (structural), else shared vectors |
| 2.2 limits | `Limits::validate` called by every `with_limits` (type/signature) |
| 2.3, 6 clocks | `Clock` parameter on the blocking driver; tokio dial on `tokio::time` |
| 4.1 error variants | split variants; not mechanically enforceable beyond review |
| 8.3 audit gaps | extend `GROWTH` in `tests/budget_audit.rs` |
| 9 secrets | sentinel-secret Debug/Display test over every public type |
| 10 `consumed` | delete; nothing to enforce |
| 11 ports | bind 0 and print; nothing to enforce |
| fuzz target list | one list read by the other (structural) |
