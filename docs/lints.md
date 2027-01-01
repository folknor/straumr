# Lints and conventions

What `brokkr check` holds the tree to beyond compiling and passing its tests,
why each rule is there, and how to write an exception.

## The clippy and rustc lints

`[workspace.lints]` in the root `Cargo.toml` is the whole policy, and a
crate inherits it with `[lints] workspace = true`. The
`[manifest]` check `lints_workspace_required = true` in `brokkr.toml`
enforces workspace lint inheritance for every member. Run
`brokkr clippy --sweep all` to see the diagnostics of every crate with all features.

The clippy list has groups for style, error handling, async safety, type
safety and placeholders. The cast lints
(`cast_possible_truncation`, `cast_sign_loss`, `cast_possible_wrap`) matter
most here: a length that silently wraps in a parser is a protocol bug.
`unfulfilled_lint_expectations` is denied for the workspace, so a stale `#[expect]` fails.

Left out, on purpose:

- `match_same_arms`, `redundant_else`, `unnested_or_patterns` and
  `map_unwrap_or` are matters of taste.
- `unwrap_used`, `expect_used`, `panic`, `too_many_lines` and
  `cognitive_complexity` suit a binary. A library's tests and its
  proven-infallible internals are written with what they forbid. The exception is
  what a peer talks to: `crates/straumr-tls/src/lib.rs` denies `unwrap_used`, `expect_used`,
  `panic`, `unreachable`, `todo` and `unimplemented` for its modules `tls` and `stream`,
  `crates/straumr-pki/src/lib.rs` for its modules `ident`, `pki`, `x509` and `signature_registry`,
  and `crates/straumr-server/src/{web,streaming}.rs` and `crates/straumr-server/src/blocking/{park,outbox}.rs` for the
  application, the streaming connections and what parked ones rest on. All these modules deny the six lints
  when built for tests too. `keep-lints-in-test-builds` checks for conditional lint attributes that would
  exempt library code. `clippy.toml` leaves tests out of the first three. There is no such setting for `unreachable`. A test
  there says with `panic!` what it found. State there is held in a type that has what it needs, or its lack is
  an `Error`. The lints do not see an index out of range, a slice of the wrong length, an
  overflow or an `assert!`, nor what the functions of other modules and crates do.
- `print_stdout` and `print_stderr`: event logging goes through the optional
  adapter in `straumr-diagnostics`, which `diagnostic-facade-owner` guards.

Test macros go on their own `#[cfg(test)]` `extern crate` item.
`test-macro-imports` rejects a test-conditional `macro_use` inside `cfg_attr`.

The workspace check reads Cargo metadata for all targets, including optional dependencies.
It also follows production feature forwards for each published crate
with every feature except `h2` enabled (also omitting the client's `default` bundle).
None may turn on HTTP/2 in a dependency. The `http1` sweep runs the engines and
both drivers without the dual-protocol tools that would unify features.
It requires a test of the server that only exists with HTTP/2 off, and leaves out
the tests that the feature cannot affect. `straumr-dial` has no such feature: the names of both versions are
in every build, and whoever asks for a connection says what it can speak.
The `server-h2-http1-client` sweep also checks that enabling the engine through
the server leaves a client without `h2` usable.

Cargo unites the features that the crates of a build ask for, so a feature may only add. A public enum
with a variant behind one is `#[non_exhaustive]`, or a `match` over it would stop compiling where
somebody else turns the feature on. `scripts/check_features.py` looks for that in every published crate. It
does not see an enum that a macro declares.

Outside tests, `straumr-http-core` may use only `straumr-base` from the family, and base has
no family dependencies. The dependency rules keep `straumr-host` out of `straumr-http-core`,
`straumr-pki` and `straumr-crypto`, including their tests. All three can use the manual clock
and fixtures of `straumr-test-support`. Only the tests of `straumr-test-events` need host events.
Bench instruments cannot depend on that observer crate. The compiler probes live in
`straumr-test-compiler` so only the crypto tests need their build script.
The socket peers and system timer helpers live in `straumr-test-host`.

The `ws-without-proxy` rule keeps proxy connectors out of the WebSocket tests.
The family tests exercise them with both WebSocket drivers.

The workspace check resolves all feature combinations together except `pac` for
`straumr-proxy`. Neither that build, `straumr-ws` nor `straumr-dial` may pull in
`straumr-http`. The dependency rules also check the resolved graphs, including
development dependencies of `straumr-dial`. The crates above it export `straumr_dial` whole, and
`dial-names-have-one-home` refuses a `pub use` of a single item of it.

What ALPN calls a version of HTTP is known to `HttpProtocol` of `straumr-http-core`, and so is what a
selection means. `alpn-names-owner` refuses the constants of `straumr-tls` for them, and `alpn-literals-owner` the names as byte
strings, in the sources of the other crates and of the benches, outside tests. `straumr-tls` cannot use that crate. A test of `straumr-dial` holds the two together.

## The documentation

The `[rustdoc]` table in `brokkr.toml` has the gate run rustdoc over every build shape that
clippy sees, and any warning fails it: a link that leads nowhere, or one that names a target
which its text already finds. docs.rs builds with every feature on, but a user who builds
the pages does not have to, so a link has to hold in each shape. No page is excused. Two
things to know:

- An item behind a feature that the page itself does not need is named as code, without a link. The
  text is the same in every build that has the page: with `cfg_attr` it would be missing where somebody
  uses the item through another crate, or looks for the feature. `conditional-doc-text` in
  `brokkr.toml` finds such text if it is a plain literal. The README that a crate includes as its
  front page is no such text.
- A macro that expands in several modules gives its links by their full path. The text is then
  the last name alone, as in ``[`PartialWrite`](crate::Error::PartialWrite)``: a text that
  finds the item by itself makes the target redundant where the item is imported.

The release check, `scripts/check_release.py`, builds the pages of the published crates once
more, with every feature, and takes no exceptions.

## Options of connected sockets

macOS answers `EINVAL` to every `setsockopt` on a socket that is shut in both
directions. The peer can do that at any moment: by closing its end of a Unix
socket, or with a reset over TCP. Linux takes the option all the same, so code that
sets one and expects no failure works here and fails there now and then.

`disallowed_methods` is therefore denied, and `clippy.toml` lists the setters of
the standard library, socket2, rustix, Tokio and async-net. On dependency updates,
`scripts/check_deps.py` compares the public `set_*` declarations in the
tracked implementation files with the bans in both directions. Review the
file list if an implementation moves or starts generating methods. The
standard library is reviewed separately on toolchain updates. Descriptor
flags such as nonblocking mode are outside this socket option rule. So are the
options that are of no use on a connected stream, which the script names: those
that a listener sets before it binds, and those of datagram, raw and other sockets.

What to do instead:

- In a test, `straumr_test_host::Peer` is the other end of a connection. It keeps
  its timeouts beside the socket, so they can be set at any time, and its
  constructors set a small receive buffer or an end with a reset before they connect.
  A test never ignores the error, which would hide real faults.
- Outside tests, a timeout belongs to `straumr_host::socket::TimedSocket`, or to a driver with a
  clock of its own that waits with `straumr_host::socket::wait`. An option is set
  before the connect if there is one. On Apple systems `straumr_host::socket::set_option`
  reports `Applied::AlreadyOver` for documented refusals on a closed connection.
  The caller can still read buffered data and learn how the connection ended.
  A reset while setting linger and any error setting the TCP user timeout propagate.
- Whatever is left has an `#[expect(clippy::disallowed_methods, reason = "...")]` that
  says why a peer that has gone does no harm there, in a test for instance that it holds
  the other end itself.

Clippy reads only the nearest `clippy.toml`. That of `straumr-sftp`
repeats the list beside bans of its own, and the `workspace` script compares it with
the root's. It bans every open of a
local file but the one in `local::open_regular`, since opening a named pipe can wait for
ever. In `straumr-sftp` the process environment is read at SSH preparation.
What a local path means is decided once, where a `LocalPath` is made. The bans of
`std::env::current_dir` and `std::path::absolute` keep it so. The working directory is read
in that place alone, for a relative path without a base. The crate also bans `std::thread::sleep` and
`tokio::time::sleep` for session waits.

`reaper-without-keeper` keeps child supervision independent of the timer thread.
Processes are killed in `straumr_host::process` alone. The text rule
`process-kill-owner` finds the plain calls of `kill` elsewhere. A process that somebody
else has reaped must not be killed, since its number can belong to another one, and one
that a kill does not end has to be waited for and told of. One thread does that for every crate, whatever becomes of the session, the
lookup or the runtime that the process was started for.

## Clocks

Code that is given a clock goes by it alone: one read of the system's beside it, and a test
that moves the time by hand waits for ever. The text rule `real-clock-read` finds `Instant::now`,
`SystemTime::now` and `elapsed()` outside tests. A read that has to be the system's, as beside a wait
that the system does itself, says why in a comment `// real-time:` on the line above.

`real-clock-wait` asks the same of a wait with a limit: a sleep, Tokio's `timeout` and `interval`, a timer of
async-io, and a limited wait for a channel, a condition variable or a descriptor. A thread that waits by the clock
it was given has a `Sleeper` of `straumr-host`, which needs no comment. It is woken by a change under a lock, by its waker, or by
the clock. If it also has to look now and then, as at a process, that is a cap by the system's time,
and to read that takes a reason. What cannot be woken, such as a poll of a socket, waits in short steps and
says so. The rule goes by names. It sees neither a wait behind a function of ours, such as
`straumr_host::socket::wait`, which says what its callers owe, nor a time that is handed to the system as a setting.

The rule `clock-owner` keeps the clocks themselves in `straumr-host`: `SystemClock`, whose one timer thread
serves the whole process, and `TokioClock`.

A test moves `HandClock` of `straumr-test-support` by hand. The clocks in `straumr-test-host` use
the system timer to test a skew or a callback. Elsewhere `test-clock-owner` finds a clock in a test, and a comment `// own clock:` on the line above says what `HandClock` cannot do there.

A test that sleeps to show that something does not happen passes by mistake on a slow machine, and one that
sleeps so that something gets somewhere first can fail there. So a test moves its clock, or waits for a count,
a message or an answer: a peer of its own can say what it has got and hold its answer back.
`eventually` of `straumr-test-wait` looks again and again, and so does `eventually_async` on a runtime.

On a Tokio runtime whose time stands still, with everything in memory, time passes only once no task can go
on. `paused` of `straumr-test-wait` has what such a test needs: `pass` lets time pass, `within` limits work,
`settle` returns when nobody can go on, and `run` makes the runtime and guards it from outside, in real time.
The first three panic where the time runs. Tokio's own `sleep` and `timeout` in a test are therefore real
ones. Measure with Tokio's `Instant` there: the system's does not go along when the time is moved.

Tokio's `timeout` polls the work once more when the time is up. Work that was ready and that nobody woke passes
then, so such a limit shows no wake that is lost. `within` does not do that, and nor does `woken_within`, which is
the guard against a hang where the time of the runtime runs: both poll the work `when_woken`, which `straumr-test-wait` also has by
itself for any other runtime. `tests-no-bare-timeout` finds Tokio's own, whatever its time, and lets it pass with a
`// real-time:` comment.

The branches of Tokio's `join!` share a waker, so that whatever wakes one end of a connection polls the other
end too. `join_woken!` polls each by its own wakes, and `tests-no-bare-join` finds the other one. A comment
`// shared wakes:` on the line above says why one branch may poll its neighbour. No rule sees the same in a
`select!`, in an `or` of two futures, or in a loop that polls: where a wake is the point there, the branch is put into
`when_woken` by hand. Work that goes from one of these to the next is put into it before its first poll, since a new
`when_woken` polls once without having been woken.

`tests-no-sleep` and `unit-tests-no-sleep` find every sleep in the integration and the unit tests, and in the
crates that are only for tests. `tests-no-own-wait` finds a `recv_timeout`, a `park_timeout` or a `woken_within` that has
a time of its own, which is a sleep under another name. What nothing tells of, as that the system has handed on bytes
or that a thread waits at a socket, says so in a comment `// real-time:` on the line above. On a slow
machine such a test should rather prove less than fail. The comment is no leave to choose another guard against hanging.
The rules know the usual spellings and a sleep that is imported under another name, not one that is passed on in
a variable.

In `straumr-sftp` the [bans of clippy](#options-of-connected-sockets) take the place of the two rules on sleeps. They go by the path of
the function, whatever its name in the file, but see only what is compiled on the host. Each sleep there has an
expectation of its own with the reason, and `sftp-bans-have-no-module-wide-exception` finds one that
covers a module or a whole test.

A thread or task that a test starts and lets go can panic, or fail, and the test passes. So `joined`
waits for a thread, within `patience()`, and passes its panic on. The peers of a Tokio test are started
in `with_peers`, which ends only once every one of them has ended and was well. `supervised` does the
same without a time limit, for time that stands still. In the tests of `straumr-sftp` the server that a
test plays belongs to a `Peer`, or on Tokio to the `Peers` of its own `with_peers`, which rest on these.
`sftp-test-spawn-owner` finds every other thread and task there. One that is joined by hand says
where in a comment `// joined:` on the line above.

A test that only waits so as not to hang waits for `patience()`, which
[a variable](test-environment.md) sets for all of them. A limit under test, or one that must never be reached
beside it, is a number of its own, under a name that says what it is: were it to follow the variable, a
slow machine would test something else. `test-patience-owner` knows such waits by the names they had
before, and `test-agent-patience` finds a time that is written out for a whole request of ureq. The tests of the
server also have `PROMPT`, and `test-prompt-owner` keeps that name to them.

What a panicking caller can do is in `hostile` of `straumr-test-wait`: a waker that panics as it wakes and as it
is dropped, with payloads that panic when they are dropped. A test of code that runs the wakers or the
payloads of others uses these, since one that throws plain text does not find a payload that is let go carelessly.

`patience`, the guards, `with_peers`, `hostile` and `paused` are in `straumr-test-wait`, which depends on no crate of the workspace.
`check_workspace.py` holds it to that. The unit tests of `straumr-base` and `straumr-host` use it directly,
as do the helpers in `straumr-test-host`. Every test imports waits directly from `straumr-test-wait`.

`eventually` polls a condition whose probe always returns. `Progress` restarts its timer at each phase
and aborts an isolated process on a stall. A guard promises no more than it can do, since nothing in a process ends a thread that is stuck. `watched`
gives work on a thread of its own a time for all of it, up to the drop of its thread-local values. After that the
test fails, and the thread stays behind until the process ends. `guarded` is for work that borrows. It interrupts
the work, and if that does not help it aborts the process and says so, where the test would hang. `run_out` of
`HandClock` fails whoever goes by the clock if no wait comes that it is there for. An operation that waits for something
else needs one of the other two around it.

For hex fixtures use `straumr_test_base::from_hex` for an array of known
width and `from_hex_vec` for variable lengths or ASCII whitespace. Calling
them directly keeps length errors at the fixture. In unit tests under `src/`,
`test-hex-owner` checks for private byte decoders under the usual names and
for two-digit slices passed to `u8::from_str_radix`. Helpers that build
integers and the hex module in test support are outside the rule.

## Times that can be off

`one-way-off` rejects optional duration settings. Inherited limits use
`Option<Timeout>`. Only `Timeout::Off` disables the timer.

## Numbers that somebody chose

A limit, a default or an interval has one home in each of these crates, with the reason for it beside
it: `src/tuning.rs` in `straumr-http-core` and `straumr-server`, with `src/h2/tuning.rs` in the former for HTTP/2, and in `straumr-tls` `src/tls/limits.rs`
for the engines, `src/stream/limits.rs` for the drivers and `src/tls/keylog/limits.rs` for the writer.
Shared wire sizes live in `src/tls/limits/wire.rs`, below the codec. `tls-ureq-owner` keeps the dependency on ureq
inside the optional connector and its crate root. Trust limits live in `straumr-pki`, in the `limits.rs` of each module that goes by them. WebSocket keeps its public and private choices in
`src/tuning.rs`. `ws-tuning-owner` covers qualified durations, public declarations
and literal reservation hints. HTTP client defaults live in `src/limits.rs` and `src/tuning.rs`, socket defaults in
`straumr-dial/src/socket/tuning.rs` under `http-client-tuning-owner`. `straumr-sftp` has `src/limits.rs` and the rule
`sftp-limits-owner`, with `sftp-pools-owner` for the places of a shared pool, `straumr-proxy` and `straumr-host` have `src/tuning.rs` with `proxy-tuning-owner` and
`host-tuning-owner`. In `straumr-crypto` the thresholds between kernels are in `src/tuning.rs` and the work on
an RSA key in `src/rsa/work.rs`, by `crypto-kernel-tuning-owner` and `rsa-work-owner`. `http-core-tuning-owner`, `server-tuning-owner`,
`tls-limits-owner` and `pki-limits-owner` find a constant of a number or a time anywhere else in
them, and `http-named-times`, `http-named-sizes` and `http-named-defaults` one without a name in the
first two. What a format or a system gives stays where it is used, and is an exception in the rule.
The [guide](timeouts-and-errors.md#timeouts-and-limits-by-crate) lists what callers meet of them. The tests in
`straumr-family-tests/tests/settings.rs` and the script check `tls-evidence` hold it to the code.

## Layers of straumr-sftp

The modules of `straumr-sftp` are layers, in the order that its `lib.rs` gives. Up to `transport` each
uses only those before it, so the codec does not know the session, the session no client, and neither of them a
process or a runtime. `sftp-layer-proto`, `sftp-layer-session`, `sftp-layer-local`, `sftp-layer-ssh` and
`sftp-layer-process` hold them to it: each finds a path to a module behind its own, and any import from the
root of the crate, where everything can be had and no layer shows. Tests are left out. In the crate
`tests-in-modules` finds a test that stands between production items, as it does in `straumr-pki`.

## Layers of straumr-pki

`straumr-pki` has three layers, and its `lib.rs` says what each is for: documents, what they are worth, and
issuing. `pki-layer-documents` and `pki-layer-judgement` find a path to a later one, and the first also an import
from the root of the crate, which `pki-layer-root` finds in the files that are the roots of the first layer. Tests are left out, as they may have their certificates issued, and so are links in comments. The
rules go by paths, and do not see that `pki` gives `OcspResponse` the methods that judge it.
`pki-names-what-it-uses` finds a file outside of tests that takes all that its parent has with `use super::*`.

## Layers of straumr-tls

So are those under the engines of `straumr-tls`, in the order that `src/tls/mod.rs` gives: the names, the
codec, and the cryptography. `tls-layer-registry`, `tls-layer-names`, `tls-layer-codec` and `tls-layer-crypto`
find a path to a module of a later layer, an import from the root of the crate or of `tls`, where a name
does not show its layer, and a path over two parents, which nobody can read off. In the file that is the root of a
layer `tls-layer-root` finds every `super`, which is `tls` or the crate there. Tests are left out, since they ask
the codec what a configuration or an engine makes of it. The rules go by paths, and do not see an inherent method or constant
that a later layer gives to a type of an earlier one. So the preferred groups are constants of `tls/policy/groups.rs` and not of `NamedGroup`. Two identifiers of the codec are
excepted in `tls-layer-names`, and `error.rs`, which tells the faults of all layers, belongs to none.
What stands above the cryptography has no rule for its order.

## Layers of straumr-http-core

Its `lib.rs` gives their order: what both versions of HTTP share, `h1`, the owned request head, and `h2`.
`http-core-layer-shared`, `http-core-layer-h1`, `http-core-layer-head` and `http-core-layer-h2` find a path to a layer
that the file may not know, and an import of the whole crate, also as `super::super::*`. `h2` may not know `h1` either, but for
`h2/conn/forward_http1.rs`, which translates a request for a proxy. In the files that are the root of a layer
`http-core-layer-root` finds every `use super::`. Tests are left out, as they put a message through both. The rules go by paths, and
do not see a type of `h1` that comes in through a method.

## Layers of straumr-server

The application is above the streaming server, and that is above what both servers use, such as the admission, the
events, the endpoints and the poller. `server-application-boundary` finds a path to `web` or `router` in
anything else, and `server-streaming-boundary` one to `streaming`. The second holds for tests too. The callback server does not
know the streaming one, nor the reverse, but the streaming one drives the connections of `blocking/`. Neither rule sees
a type that comes in through a method.

`server-event-errors` has the errors in events wrapped in a `Reported`, so that the derived `Debug` of an event
shows no text of the application's. It goes by `io::Error` in the line of the field, and does not see one that is imported
under another name.

## Layers of straumr-ws

`straumr-ws` has four, and its `lib.rs` gives their order: what all share, the `engine`, the `opening`, and the
drivers. `ws-layer-shared`, `ws-layer-engine` and `ws-layer-opening` find a path to a later one, an import from
the root of the crate, and a path over two parents. The first holds for every file that its rule does not name as
belonging to a later layer, so a new one is held to it. In the engine nothing is visible to the crate alone, so
whoever writes a driver of his own has all that the two here have. In the files that are the root of a layer
`ws-layer-root` finds every `super`, a `pub(super)` among them, and `ws-names-what-it-uses` finds a `use super::*`
in the engine and the openings outside of tests. The rules do not see an inherent method that a later layer gives to a
type of the engine. `tests-in-modules` holds for the engine and the openings too.

What a peer or a send makes grow there is reserved by `src/memory.rs`, which asks for the limit first and wipes
what it gives up. `ws-growth-owner` finds the other ways to make memory grow, unless `// configured:` says on the line
above what bounds one without any peer, such as a list that the application sets. It knows calls by name, and does not
see memory that a function of another crate allocates, nor a conversion by `into`.

## Layers of straumr-proxy

The modules of `straumr-proxy` are layers too, in the order that its `lib.rs` gives. There is one rule
for each, `proxy-layer-words` to `proxy-layer-connector`, and it finds a path to a module of a later layer.
A file that no rule names is held to the first layer, so a new module gets its place in `brokkr.toml`.
What failed is told in the words of the first two, so `error` stands beside them: it names them, they name
it, and `proxy-layer-errors` finds the name of anything later in it.
`proxy-layer-protocols` also catches references to straumr-dial and the error and result
types of connections, routes and lookups. Conversions from those errors belong with
the connector. `tests-in-modules` applies throughout the proxy crate.

They go by the module that a path names. So `proxy-names-the-owner` finds whatever does not show it: an
item by way of the root of the crate, a `use` of several modules at once, all that a parent has, and a path over
two parents. In the files that are the root of a layer `proxy-layer-root` finds every `super`. Tests are left
out. The rules do not see a method that a later layer gives to a type of an earlier one.

`proxy-platform-owners` finds a `cfg` of an operating system in what opens connections and finds routes. Which
engine and which settings a system has is decided in `pac/engine`, `pac_source` and `system`.

## Base64 and the calendar

Both are in `straumr-base` and nowhere else. `base64-owner` finds a second alphabet, and
`calendar-owner` a second conversion between dates and days. The crate `base64` is
for tests, which check ours by it. In a build it only comes with the optional `ureq`.

## Locks

`lock-owner` allows the plain mutex of the standard library only where a panic with the lock held means
something, and a comment `// poison:` on the line above says what. Everything else is a `Ranked` of
`straumr-base`, or an `Exclusive` if nobody ever locks it and it is there to make a value `Sync`.

A `Ranked` is of a class that the crate's `src/locks.rs` declares with
`lock_classes!`, and with it the classes of the same crate that may be held when it is taken.
`lock-rank` keeps the plain locks, and the declaration of a class, out of the other files. In
builds with debug assertions, which the tests are, a lock that is taken out of order ends the
process with a message on standard error that names the locks. So does a lock that is taken with one
of another crate held, for which there is no permission, and a wait on a `Signal` with any lock held
but its own. A `Signal` belongs to the first lock that anybody waits with. Every build aborts
if another lock is used for that signal. The debug diagnostic makes one best-effort write
to standard error, which can block. `lock-emergency-output` confines this use of standard
error in the base crate to the lock checker. `panic-payload-owner` confines `mem::forget`
there to the panic handler, where a second panic payload can have a destructor that panics
again. `panics::retained_payloads` counts those cases without invoking another callback.

The same happens to code of others where a check stands before it. A new place that calls such code
asks `straumr_base::nothing_locked()` first, unless one of these does so already:

- The waker of a caller is kept as a `CallerWaker`, or cloned with `wakers::waker_of` and dropped
  with `panics::discard` or `let_go`, and woken with `wakers::wake` or `wake_all`. The wakes, `discard` and the
  drop of a `CallerWaker` keep a panic of it to themselves. `Waker::wake` would drop the waker as it unwinds,
  and the process ends if that panics too, so `waker-owner` finds each `.wake()`. A comment `// own wake:` on the line
  above says why one runs no code of others. `discard` and `let_go` are also for an error that may have a
  cause of somebody else's.
- All of these go through `straumr_base::ambient::foreign`, which takes the marks of the surrounding poll
  away for the call. So a task that a waker runs inline cannot have that poll taken for one that was put off, or
  tell it of an output that another stream has lost. Nor do the bounds of a blocking call around it hold in there, and no
  transport is kept from waiting: a logger with a socket of its own has the timeout of that alone. Whatever else runs code of others in the middle of a poll
  uses `foreign`, or `straumr_host::stream::apart`, which does not check the locks.
- `report!` and `emit` of `straumr-diagnostics` ask even if no observer is set, or the events are
  gathered to be told later. So no event is reported with a lock held.
- The timers of `straumr-host` and the `straumr_base::time` functions `now`, `unix`, `keeps_system_time` and `Arm::new`
  ask before calling an application's clock. Use those functions for direct calls. The text rule
  `checked-clock` looks for bare calls by name, except for known receivers with methods of the
  same name and the system clock. An arm checks polling and destruction too.
- A TLS connection makes every change of its engine within `foreign`, and drops it so: `Session` in `straumr-tls` owns
  the engine with all that it has of the application, and lends it only to be asked and to trade buffers, which calls nobody. So a signer, a certificate verifier, a key log
  and a source of randomness need nothing at the place that calls them. In return nobody feeds, writes to or drops a connection with a
  lock held. The check is made as the step begins, so a lock that an engine took by itself would need one of its own.
- A poll that wants to be called again wakes its task with `straumr_base::time::repoll`, which goes through
  `foreign` as well. `isolated-repoll` finds a direct `wake_by_ref`.

A lock that is held for code of others on purpose stays a plain one of the standard library, with a
comment `// unranked:` above that says why. The initialiser of a `OnceLock` or `LazyLock` is not
checked either.

## Randomness and cryptography

The dependency rules keep `straumr-crypto` out of the entire SFTP build, including its tests.
HTTP reaches it through TLS. Only HTTP tests may depend on it directly. The shared
`straumr_base::entropy` module supplies operating system randomness to both clients.

## unsafe

`unsafe_code` is set crate by crate in each `lib.rs`, not in the workspace
table. Crates without unsafe code use `forbid`. Crates with scoped
exceptions use `deny`. The exceptions
are `#[allow(unsafe_code)]` on the one module or item that needs it, each with
its `SAFETY` comments: CPU instructions, assembly, wiping memory, and calls into
the operating system that have no safe wrapper. [Security](security.md) says which
crate has which. A new exception is as narrow as those, never crate-wide.

The kernels of `straumr-crypto` have none, and the rule `crypto-unsafe-owners` keeps it so. A
CPU intrinsic that a kernel's features do not cover compiles only inside `unsafe`, so
without that the compiler finds it.

Wiping memory needs none of its own. `straumr_base::wipe` has safe functions whose stores the
compiler cannot leave out, and `Zeroizing` in the same module is a guard on top of them. The
rule `wipe-owner` refuses `write_volatile`, `write_bytes` and `black_box` anywhere else in the
sources, but for the few files that use them for another reason and one line with a comment `// opaque:` above it.

## Writing an exception

A lint that does not fit code that is right as it is gets
`#[expect(clippy::lint, reason = "...")]` on the narrowest item that needs
it: the statement or the function. `expect` rather than `allow`, so the
exception fails once it stops matching anything. The one wider scope is a
module whose whole job is what the lint objects to: the cast lints in the
`straumr-crypto` arithmetic modules (bignum, ec, mlkem, cipher, hash, ct, rng,
rsa, kdf, mldsa/poly), where taking the low bits of a `u128` product or reinterpreting a
mask is the algorithm. Those take a module-level `#![allow(..., reason = ...)]`
naming only the cast lints that file fires; `allow`, because a module's casts
can sit under `cfg(test)` or one architecture, where an `expect` would fire as
unfulfilled on the other build. Never on a crate. Protocol and parsing code
(TLS records, X.509, SFTP) gets no module scope: a length that wraps there is
a bug, so each cast is a `try_from` or a sited `expect` with its proof.
In ML-DSA, `no-module-wide-casts` exempts only `poly.rs`. The byte layouts in
`packed.rs` read keys and signatures, so that file forbids truncating
casts and the packer takes the low byte explicitly.

## Dependencies: deny.toml

The `deps` check runs `scripts/check_deps.py` offline against every repository
lockfile. It reads the repository policy in `deny.toml` and rejects unknown keys.
It checks the following rules:

- registries listed in `[sources] allow-registry` and repository path packages;
- wildcard policy for repository dependency declarations and duplicate-version
  policy per lockfile. Brokkr shows duplicate warnings in the check notes.
- no crate in `[bans] deny`: the C toolchain crates (`cc`, `cmake`,
  `pkg-config`), the C TLS and crypto stacks, the C compression libraries;
- no `-sys` crate and no `links` key, except the ones `[bans] pure-rust-sys` lists as pure
  Rust (`linux-raw-sys`, `windows-sys`: OS interfaces bound in Rust, with no
  C build). Each entry must occur in a lockfile.
- every licence expression satisfied by `[licenses] allow`, which lists only
  licences whose removal would reject a locked package, plus one per-crate exception each for `MPL-2.0` (the
  Public Suffix List data in `straumr-pki`) and `CDLA-Permissive-2.0` (the
  Mozilla roots in `webpki-root-certs`). An exception for a crate that has
  left the lockfile fails, so a stale one is removed.

The gate requires cached registry manifests for all locked packages, including
other targets, so it can verify every licence and `links` field offline. A new dependency with a new licence
is added to `allow` only after reading its licence, with the crate named in a
comment if only one crate needs it.

The `workspace` script compares dependency examples with the family version and
the README and CI toolchains with the minimum Rust version. It checks that the
workflows agree on nextest, that each job outlasts its combined step budgets
and that each nextest run has time to report after its global timeout.

A page of Markdown with an example in Rust has to be the documentation of some item, so that a doctest
compiles it. For the guides that is in the library of `straumr-family-tests`.

It also checks dependency inheritance, production
features that mention dev-only dependencies, that Tokio is optional in every published
crate and no default feature turns it on even through sibling features, that
`straumr-base` alone depends on `getrandom`, that a crate's own `clippy.toml` has the
root's list, that the two fuzz packages build and run alike, that the table in
[test environment](test-environment.md) has the variables that tests read, and that the sweeps with every
feature (`all`, `doctests`, `windows-all`, `macos-all`, and any other that names all
packages) list every package and feature.

The `fixtures` script compares the test data of `straumr-test-base`, `straumr-crypto`, `straumr-pki` and `straumr-tls` with their
lists of SHA-256 sums, and checks that each file has a Rust reference in its crate. The TLS refusal test reads the shared root.
For shared PEM files the reader in crypto spells out `straumr_test_base::pem::NAME`.
`test-pem-owner` keeps the paths in that module. The keys, deterministic streams and PSS
fixtures that other crates use come from `straumr-test-crypto`. `crypto-source-owner`
guards against compiling crypto source files again by path. Crypto unit tests keep their own
private helpers so their keys and traits belong to the build under test.
For both ML-DSA binaries it also checks the digest in the Rust tests against the
checkout's list by filename. This keeps the expected digest independent of
`STRAUMR_TEST_ROOT` even when the package omits the list. Whether the vectors are those of the
upstream projects is checked by hand, with the converters that
`crates/straumr-crypto/testdata/README.md` describes. The `script-tests` script runs the tests
of the scripts themselves.

## Other platforms

`brokkr check` lints for the host only. Code for another platform is
type-checked by hand when it changes, with `brokkr clippy --sweep NAME`:

- `windows` and `windows-all`, `aarch64`, `riscv64`: their targets have to be
  installed.
- `macos` and `macos-all`: cargo builds the standard library from source, so
  they need no installed target, but a nightly toolchain with `rust-src`. This
  is the real target, tests included, so every `cfg` for macOS is compiled.
- `wasm`: `wasm32-unknown-unknown`, for the crates that open no socket. Add
  `--lib`, since the tests need more of a system. It builds with the backend
  `unsupported` of `getrandom`, which always fails, so it shows that the crates
  compile and not that a host gives them random bytes. WASI has a backend in
  `getrandom` too, and nothing here checks it.

The `-all` sweeps are the ones that reach code behind a feature, such as system
trust. A clean sweep says that the code compiles and passes the lints. It does
not link or run anything, so it does not show that a declaration of a system
function is right.

## Text conventions

Read the `[[textlint]]` tables in `brokkr.toml` for the complete list. Each
rule keeps its rationale, paths, pattern and diagnostic together. Brokkr also
runs its default `gremlins` scan for typographic punctuation and invisible
characters. Script checks have their own `[[script_check]]` tables.

A match sees text, including comments and examples. Check the rule's paths
and pattern before changing a match. Use the named owner where one exists.
Where a rule accepts a line marker, copy its spelling and placement from the
rule and explain locally why the exception applies. A marker such as
`// held-peer` accompanies the corresponding Clippy exception. Keep a new
exclusion as narrow as the case that needs it and document it beside the rule.

Not adopted:

- A rule against emphasis in capitals. straumr quotes RFC 2119 requirement keywords (MUST,
  SHOULD, MUST NOT) throughout, and in a protocol stack those capitals are the
  specification's.
- A rule that `<{} bytes>`, which stands for hidden text, is formatted only by
  `Hidden` in `straumr-http-core` and its counterpart in `straumr-sftp`. It would find
  only a copy that prints the same. What does harm, a type that prints the text itself or
  its length in some other form, it cannot see. The redaction tests look at the output.
- A rule that versions of OpenSSH are written only in `ssh.rs` of `straumr-sftp` and in the
  READMEs. What `SshConfig` requires is stated there. The versions in `login.rs` are
  history: they say since when a line of the log has the form that is parsed next to them.
  A rule could not tell the two apart, or `10.0` from the start of an address.
- A rule against `elapsed() <` in `tests/suite/hostile.rs` of `straumr-sftp`, whose time limits run
  on a clock moved by hand. The tests beside it use the same bound rightly, to show that
  something did not wait in real time, and a rule for a single file would miss the same
  bound written in another way.

## Formatting

`rustfmt` defaults; there is no `rustfmt.toml`.
Run `brokkr fmt` before committing.
rustfmt finds the file of a `mod` in plain code and in `cfg_select!`, and not of one that is
an argument of a macro of ours: it skips that file and says nothing. So modules are declared
outside of such macros.

## Package file inventory

`python3 -IB scripts/check_package_files.py` is run before a release and is no part of
`brokkr check`: see [Releasing](../reference/releasing.md). It compares Cargo's release file lists
with the README, the other Markdown files, notices and licences of each crate, and its
copies of `LICENSE-MIT` and `LICENSE-APACHE` with those at the root. Every published crate
has to have a README and the two licences. `NOTICE` and `LICENSES/` are for a crate with
borrowed work, and one without has neither. Nothing that belongs to the repository alone
may be in a package. The workspace
check also requires dated copyright notices from copied licence texts to appear
in each crate's `NOTICE`.

A package holds what builds and documents the crate. Integration tests, test data
and their tools stay in the repository, by `exclude` in the manifest: they need
`straumr-test-support`, which is not published, and programs of the host. Unit tests
are in `src/` and so in the package, where most crates' do not compile. The fuzzers live
outside every published crate, under `devtools/`.

The release check, `scripts/check_release.py`, makes the packages and builds each from its
own contents. It takes minutes and is no part of the gate. It is no script check of brokkr
either, since those may not compile: see [Releasing](../reference/releasing.md).
