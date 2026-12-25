# Hygiene hunt: straumr-ws

Scope: `crates/straumr-ws` (sources, tests, examples, Autobahn scripts, README, manifest) and
`devtools/fuzz-ws`. Everything here comes from reading. Nothing was built, run or tested. Paths without
a crate are in `crates/straumr-ws`. Numbers in brackets are the questions of the brief.

What was looked for and not found, so that nobody looks again: no write to standard output or error in
`src/`, no read of an environment variable or a working directory, no file written, no path or home layout
assumed. `Debug` of messages, close reasons, targets, header values, nonces and offered subprotocols shows
lengths only. No peer input that I could follow reaches a panic. What a peer can make the engine hold is
bounded by `Limits`.

## A. Defects and wrong statements

### A1. The first example of the crate raises one of two limits, and does not get what it asks for [1, 2]

The client in the rustdoc of `src/lib.rs` dials Chrome's devtools and sets
`Limits::new().with_max_message(1 << 30)`. The frame limit stays at 16 MiB, so a message of 20 MiB in one
frame fails with `FrameTooLarge` and close code 1009. The rustdoc of `Limits` says itself why this
matters: "The frame and message defaults are equal because most peers send a message as one frame,
whatever its size". The rustdoc of `ClientHandshake::with_limits` raises the message limit alone as well.
`examples/autobahn.rs` raises both.

Two setters for what is one wish to nearly every caller, and the wrong half is silent until the first large
message. Move: let `with_max_message` raise the frame limit with it unless `with_max_frame` was called, or
hold the frame limit as `Option<u64>` that means "whatever the message may be". Then the pair cannot
contradict by omission. Enforced by: the type, plus a test that `with_max_message(n)` takes one frame of
`n` bytes.

The same shape on the way out: `max_output` (32 MiB) has to exceed the largest message sent, and nothing
says so before `OutputFull` on that message. `with_max_output(0)` makes a connection that can only close.

### A2. A ping interval of zero is a ping storm [2, 5]

`Keepalive::with_ping_interval` takes any `Duration`. With zero, `Connection::tick` finds a Ping due as soon
as anything has arrived. The Pong is an arrival, so it clears `ping_sent` and the next quiet read sends
another: one Ping for each round trip, for ever, at each end that is set up so. straumr-http has the same
setting as `Option<NonZeroDuration>`, a type that `straumr-time` made "for what is done again at that
interval". Move: take that type here. Enforced by: the type.

### A3. `docs/timeouts-and-errors.md` names a method that does not exist [1]

The table for straumr-ws has `Dialer::with_keepalive`. The method is `Dialer::with_tcp_keepalive`, and has
to be, since `Keepalive` is something else here. The row for `ProxyConnector::with_keepalive` is right,
which may be where it came from. Enforced by: compiling the names. The README of the crate is already a
doctest through `include_str!`. A `rust` block in the page with one call of each setting it lists, included
by a doc item in `straumr-family-tests`, would fail on a renamed method.

### A4. An empty `Host` list means everybody, an empty origin list means nobody [2, 5]

`AcceptPolicy::with_hosts(&[])` is accepted and `host_allowed` reads an empty list as "any".
`OriginPolicy::allow(&[])` is accepted and refuses every request with an `Origin`. Both are filled from
configuration in real programs. A list that comes out empty by mistake therefore turns the DNS rebinding
defence off without a word, while the other one fails closed.

Move: hold the rule as an enum (`Any`, `Only(list)`), let `with_hosts` refuse an empty list with
`ConfigError::InvalidHost`, and give "any" a loud name as `OriginPolicy::any_origin` has. Enforced by: the
type and one test for each list.

### A5. `require_protocol` without protocols refuses every client [2]

`AcceptPolicy::new().require_protocol()` builds, and every request then gets `ProtocolRequired`, whose text
is "none of the server's subprotocols was offered" and blames the client. This is a contradiction in the
settings that can be seen before the first client. Move: one call that takes the list and whether it is
required (`with_required_protocols(&[..])`), refusing an empty one. Enforced by: the signature.

### A6. "invalid or unoffered subprotocol" at three sites, wrong at two [1, 4]

`RequestRefusal::InvalidProtocol`, `ResponseRejected::InvalidProtocol` and `ConfigError::InvalidProtocol` in
`src/error.rs` share one sentence. It is right for the response. On the server the event is an offer that is
malformed, repeated or longer than 64, so "unoffered" cannot be true. In the configuration it is a name that is no
token or stands twice. Whoever reads the log of a server gets the client's sentence. Enforced by: a test that
no two enums share a sentence unless it is listed. `the HTTP head exceeds the opening byte budget` and
`missing Upgrade: websocket` are shared too, and right.

### A7. The random source fails, and the caller is told that it forgot a nonce [4, 6]

`ClientHandshake::new` turns a failure of the operating system's generator into `Self::template()`. The
first thing that fails then is `write_request`, with `ConfigError::MissingNonce`, "the handshake has no
opening nonce", which is the error for a mistake of the caller. The real cause was dropped.
`Connection::client` does the same with a connection that is `Closed` from the start. `Default` for
`ClientHandshake` calls `new`, so a `..Default::default()` draws entropy.

Both have a `try_` twin that reports. The infallible forms save a `?` and cost an extra state in the engine
(`Masks::Unavailable`, checked in `next_mask`, `check_can_send` and `Connection::client`). Move: remove
`ClientHandshake::new`, its `Default` and `Connection::client`, give the short names to the fallible forms, and
drop `Masks::Unavailable`. Enforced by: their absence.

### A8. The budget audit does not see the drivers in `src/dial.rs` [1, 8]

`tests/budget_audit.rs` requires a `// budget:` note at each place that grows the heap, "over `src/`, up to
each file's test module". It stops at the first line that starts with `#[cfg(test)]`. In `src/dial.rs` that is
the helper `Says`, which stands above `pub(crate) mod blocking` and `pub(crate) mod tokio`. So the blocking and
the Tokio stream, both production code, are not scanned at all. The sites there have their notes today, and
nothing holds them to it.

A second hole: `starts_fn` knows `pub`, `const` and `unsafe` before `fn`, not `async`. An `async fn` without a
note inherits the guard of the function above it. Move: stop only at `#[cfg(test)]` followed by `mod`, skip the
single item otherwise, and add `async `. Moving `Says` into the test module does for the first today. Enforced by: a check in
the audit that it reached the last production item of every file, for instance by requiring that a
`#[cfg(test)]` which ends the scan is followed by `mod tests`.

### A9. The rule for the idle timeout exists in four versions [1]

How far the idle timeout has to exceed the ping interval on the blocking driver:

| Where | Rule |
|---|---|
| `Keepalive::with_idle_timeout` | round trip, "add" the read timeout |
| `src/blocking.rs`, Timeouts | read timeout, write timeout "more than once even", and the answer |
| `README.md` | read timeout, the write timeout, a round trip |
| `docs/timeouts-and-errors.md` | read timeout, "write timeout(s)", a round trip |

The first is the one at the setter, and it leaves out the write timeout. Whoever follows it can lose a healthy
connection whose peer was slow to take a message. Nothing compares the two settings either: an idle timeout below
the ping interval is accepted, so the Ping never goes out and every quiet peer is dropped. See B2 for the
version in which the rule need not be explained.

### A10. The limit on the late search is stated as fixed in one driver [1]

The end of the module text in `src/blocking.rs` says "in at most 1024 reads and 1 MiB". `src/tokio.rs` has the
same sentence with "by default". The allowance is `Limits::close_search`, and 1024 is that divided by
`SEARCH_READ`, so with another allowance the first is false. The memory section of `src/tokio.rs` says "at
most 64 KiB of queued messages" where `Limits::send_ahead` decides. Link the setting and leave the number to it.

## B. Settings: who owns them and who can find them

### B1. What can be tuned, and what answers that question [2]

Public and in one place: `Limits` (eight), `Keepalive` (four), `Dialer` (timeout, TCP keepalive, address, clock,
entropy). Public, but on the stream: the read and write timeouts. Not tunable, each where it was first needed:

| Value | Where | What it decides |
|---|---|---|
| 16 KiB | `head::MAX_HEAD` | size of a request head, and of all response heads together |
| 32 KiB | `head::MAX_PARTS` | the same for a head handed over in parts |
| 64 | `ServerHandshake::MAX_PROTOCOLS` | offered subprotocols |
| 1024 | `ending::SEARCH_READ` | cost of a read in the late search |
| 64 | literal in `opening::permit` | calls to the stream per poll while opening |
| 64 | `tokio::BUDGET` | calls to the stream per poll afterwards |
| 64 | `dial::blocking::POLLS` | repeated polls of a stream that yields |
| 4096 | literal in `opening::receive` | read buffer of the opening |
| 4096 | `tokio::STACK_READ` | read buffer of an idle connection |
| 4096 | `recv::INPUT_MIN`, `recv::MOVE_MIN` | first input allocation, copy or move |
| 64 KiB | `send::OUT_COMPACT` | when written output is discarded |
| 8 | `memory::AHEAD_FACTOR` | how far reassembly runs ahead |
| 1024 | `keys::OS_BATCH` | masking keys per refill |

The three 64s are one policy, how much one turn may do, in three spellings, one of them bare. The two read buffers are one idea too.
`docs/timeouts-and-errors.md` lists every timeout of the crate. No page lists `Limits`, and no page or README
mentions `send_ahead`, `retain`, `input_buffer`, `close_search` or `send_frame`.

Move: a private `tuning.rs` (or the private half of `limits.rs`) with all of them, and a table of `Limits` beside
that of the timeouts. Enforced by: a text rule like `tls-limits-owner`, which this repository has for the TLS
engines: `^(pub(\(crate\))? )?const [A-Z_]+: (usize|u32|u64) =` outside the owner. Bare literals such as the
one in `permit` escape it, so the rule holds the named ones only.

### B2. A keepalive on the blocking driver does nothing until three other things are set [2, 5]

`Keepalive::with_ping_interval(30 s)` in a `ClientHandshake` given to `blocking::dial` is accepted and never
fires: `Stream` starts with `read_timeout: None`, and timers run only between reads. The same goes for the idle
timeout, the message timeout of 60 s that protects memory, and the close timeout of 5 s. Everything "on by default"
is off by default there. It is documented, in the module text, the README, the guide and on `dial`, which is
four places for a trap that the code could close.

The driver has all it needs. For a stream that can wait with a clock (`TimedSocket`, `dial::blocking::Stream`,
whatever has `straumr_time::Waits`) one read could be bounded by the earlier of the stream's own timeout and
`Connection::next_deadline`, tick, and go on. Then a `Keepalive` works by itself, a Ping is late by nothing, and
the rule of A9 shrinks to "above the ping interval plus a round trip". Only a bare `Read + Write` would keep today's
terms. That is a real change of the blocking pump, and the right one. Enforced by: a test in which the only
thing set is the keepalive.

### B3. The opening has a time limit only where it is asked for [2, 5]

Default for the opening handshake in the family: server 10 s, `Dialer` 30 s, HTTP client 10 s, proxy 9 s. In this
crate `accept`, `accept_with`, `connect` and `connect_with`, in both drivers, have none. The Tokio ones say so
at `accept`. The blocking `accept`, the shortest way to a server and the one the module text shows, does not say it
on its own page, nor does the client in `connect`. A silent peer keeps the thread.

Move: make the deadline a parameter of the plain functions (`Duration::MAX` or `Cutoff` for never) and drop the
`_until` pair, so that nobody gets the unbounded one by choosing the shorter name. Enforced by: the signature.

### B4. Defaults without a name, and restated [1]

- `Limits` names six defaults as public constants. The two later ones, `send_ahead` and `close_search`, are
  bare numbers in `Limits::new`.
- `Keepalive` names none. 5 s and 60 s are in `Keepalive::new`, its rustdoc, the table on `Keepalive`, the
  comment on `Default for Clock` in `conn/timers.rs`, `finish` in both drivers, `lib.rs`, `README.md`,
  `docs/timeouts-and-errors.md` and `docs/security.md`. `Dialer::DEFAULT_TIMEOUT` shows the shape.
- `Default for Clock` takes the close and message timeouts from `Keepalive::new()` and writes `Timeout::Off` for
  the other two by hand. If `Keepalive::new` ever switches Pings on, a plain `Connection` does not follow. It
  should call its own `set`.
- `Limits::DEFAULT_MAX_OUTPUT` is read twice for one connection: by `Limits::new` and by `Writer::new`, which
  keeps `max_output` a second time. `Connection::with_limits` keeps the two in step by calling `set_limit`. The
  queue could be given the limits per call, as `write_fragments` and `advance` are.
- `AcceptPolicy` holds `Option<Keepalive>`, `ClientHandshake` a `Keepalive`. `None` behaves as
  `Keepalive::new()` in every case, so the `Option` says nothing and `keepalive()` makes the caller handle it.

Enforced by: constants for the first two, with the numbers in rustdoc replaced by links. The last three by removing
the second copy.

### B5. A wrong limit is clamped, or refused without a reason [2, 5]

`with_max_frame(0)` becomes 125 and `with_input_buffer(1 << 30)` becomes 1 MiB, in silence. The `try_with_` twins
return `Option`, so the caller learns that a value was refused and not the bounds. straumr-http-core has only
`try_with_`, and its `InvalidLimit` names the limit, the value and the range. straumr-http validates at build. Three
crates, three answers to a limit that is out of range. Move: use
`InvalidLimit` or its like here and drop the clamping forms. Enforced by: only one form existing.

### B6. A refusal that straumr-http can read is a protocol error here [1, 5]

`straumr-http` reads HTTP/1.1 response heads of 64 KiB, and this client 16 KiB for all heads of the opening together,
with no setting. A server or CDN that answers the upgrade with a 401 or 403 and a large
`Content-Security-Policy` or many cookies gives `Error::Refused` with its status below that size and
`ResponseRejected::HeadTooLarge` above it, which is reported as "the server's answer breaks the rules". The number
of interim responses differs as well: the HTTP client counts them, this one only their bytes.

On the server side, `ServerHandshake::from_http` holds the retained text to `MAX_HEAD` whatever head the HTTP
server in front was configured to take. Move: a `max_head` in `Limits`, read by both sides, and passed to
`UpgradeHeadScan`. Enforced by: nothing mechanical for the relation between the two crates. A family test could
send one head of 20 KiB through both clients.

### B7. The client offers what its own server refuses [1]

`AcceptPolicy::check` never sees more than 64 subprotocols, since a longer offer is `InvalidProtocol`.
`ClientHandshake::with_protocols` takes any number. The same with the head: `write_request` has no upper
size, and the server stops at 16 KiB. The client could refuse both with a `ConfigError` before it dials.
`with_protocols` also differs between the two ends in what it refuses: the client's a repeated name, the server's not.

## C. One value, spelled in several places

### C1. 125, 123 and what follows from them [1]

`frame::MAX_CONTROL_PAYLOAD` is public and is 125. `frame.rs` still writes 125 in `header_len`, in `decode` and in
`encode_to_slice`. The longest close reason, 125 - 2, has no name: 123 stands twice in `conn/send.rs`, in
`Writer::close` and in `queue_close`. The second one cuts a longer reason at that byte, which could split a
character. It cannot be reached, since `close` has refused by then, so it should be an assertion.

`conn/send.rs` derives the room for automatic frames correctly: 276 for `AUTOMATIC`, 407 for the public
`Limits::CONTROL_HEADROOM`. Outside, both are typed: 407 in `tests/soak.rs` (three times), `tests/backpressure.rs`,
`tests/attacks.rs`, `tests/prop.rs` and twice in `devtools/fuzz-ws/src/main.rs`, and 276 in `tests/prop.rs` and the
fuzzer. `tests/memory.rs` allows 256 for the same thing.

Enforced by: a `MAX_CLOSE_REASON` constant and a text rule on `\b(407|276)\b` in the crate and the fuzzer. An
independent number in one test, as an assertion on the constant, is worth keeping.

### C2. The handshake's vocabulary [1]

`13`, `websocket`, `upgrade` and the five `sec-websocket-` names are literals in `client/request.rs`,
`client/verify.rs`, `server/request.rs`, `server/policy.rs`, `server/acceptor.rs`, `upgrade.rs`, `grammar.rs` and
`error.rs`. The version alone is written by the client, checked by the server, advertised in two 426 answers and
printed in an error. `grammar::reserved` compares the first 14 bytes with `sec-websocket-`, a number that
follows from the string beside it.

They cannot diverge by a protocol change. They can by a typo in a branch that compares and never matches, and the
compiler would not say so. Move: a `fields.rs` with constants, or a small enum with `for_name` as
`ReservedHeader` in straumr-http-core has, so that a match over it is exhaustive. Enforced by: a text rule for
`"sec-websocket-` in `src/` outside that file.

### C3. Two writers for a 101 and two for a 426 [1, 5]

- `Decision::write_response` writes the raw 101, `Decision::response` builds one for straumr-http-core. The second
  goes through `response_fields` and filters `upgrade` and `connection` out by name.
- `write_refusal` writes a 426 with both `connection` fields by hand, `RequestRefusal::response` builds one with
  `Response::upgrade_required`. Order and shape of the fields differ, the meaning does not.
- `write_response` also spells the status line that straumr-http-core makes from its registry, because
  `write_status_line` is private there.
- `RequestRefusal`'s rustdoc tells whoever uses another HTTP layer to add three headers to a 426, which is a
  fourth copy, in prose. There is `response_fields` for an acceptance and nothing like it for a refusal.

Move: let `RequestRefusal` have `response_fields` too, and let the raw writers iterate over them. Every path then
reads one list. Enforced by: a test that the raw bytes and the bytes that straumr-http-core writes for the
`Response` have the same set of fields, for both statuses.

### C4. Status numbers where there are names [1]

`status == 101`, `status != 101` in `client/verify.rs` and `status == 426` in `server/acceptor.rs`, with
`status::SWITCHING_PROTOCOLS` and `UPGRADE_REQUIRED` used two lines or one file away.

### C5. "HTTP/1.1 101" text and the errors of the dialer [1]

`DialError` and `Error` both write "the server answered {} instead of 101" and "the server's answer breaks the
rules". One wraps what the other says, and a third variant pair will drift. A `Display` helper on `Refusal` would own the first.

### C6. Base64, entropy and wiping are the crate's own again [1, 5]

- `keys::encode_base64` with its own alphabet. straumr-tls has an encoder for PEM and exports it, and three other
  crates use the `base64` crate. The check of the output size there is an `assert_eq!` at run time over a const
  generic, where a type for the two sizes that occur (16 to 24, 20 to 28) would need none.
- `keys::fill_entropy` calls the `getrandom` crate. The crate always depends on straumr-tls, whose `rng::OsRng` is
  public, and takes SHA-1 from it. So the two layers of one `wss` connection draw from two implementations, and on
  a target where one of them does not work half of it does.
- Six wipes of its own: `MaskGen::from_source`, `wipe`, `release` and `next_key` in `keys.rs`, `wipe_vec` in
  `conn/memory.rs`, `Drop for DeferredPong` in `conn/send.rs`. They differ: `release` and the failed refill in
  `next_key` fill with zeros and have no `black_box`, and `release` frees the memory in the next line, which
  is the textbook store that an optimizer removes.

The rustdoc of `Connection::wipe` gives the reason: "a guaranteed wipe needs volatile writes, which need
`unsafe`, which this crate forbids". straumr-tls exports `Zeroize` and `Zeroizing` with volatile writes, for a `Vec` with
its spare capacity too, and straumr-proxy uses them. The crate can have the guarantee without a line of
`unsafe`. The comment in `wipe_vec` is about speed, and a message buffer is wiped on every free, so measure:
theirs writes a word at a time.

Enforced by: a text rule on `black_box` in `src/`, one on `getrandom::`, and one on the alphabet.

### C7. The tests' own copies [1]

- Five global allocators in `tests/` (`soak`, `memory`, `read_into`, `connections`, `wipe`), four of them counters
  that differ in what they count. Four more in other crates. Each is `unsafe` code. `straumr-test-support` could
  have one counter as a macro or a type, and the list of `unsafe` in `notes/todo.md` would lose most of its test entries.
- Frame builders: `common::raw`, `frame_into` in `tests/memory.rs`, and `_header` in `autobahn/run.py`. The last
  has to be independent of the crate under test, and so does the first. The second can use the first.
- `devtools/fuzz-ws/run_all.py` is `devtools/fuzz/run_all.py` with another name in three places. The `brokkr.toml`,
  the `.gitignore` and `.cargo/config.toml` are the same but for a name and a directory. One script that takes the
  package from its directory would do. The cargo files have to be two, since cargo and brokkr read them by
  directory. Then `scripts/check_workspace.py`, which already compares the two `clippy.toml`, can compare these.
- `differential` in the fuzzer sets tungstenite's frame limit to `16 << 20`, which is `Limits::DEFAULT_MAX_FRAME`
  typed. If the default moves, the target reports a difference that is none.
- The revision of the Autobahn suite is in `autobahn/all.py`, which checks it, and in `docs/test-environment.md`. The
  document should point at the script.

## D. Diagnostics

Four events exist: `WsCloseTimeout`, `WsIdleTimeout`, `WsPongSuppressed`, `WsRefusalWriteFailed`.

### D1. The close timeout is reported by the wrong half [3]

`Connection::tick` reports `WsCloseTimeout` in two cases: this end's Close was not answered, and the last bytes
or the peer's EOF did not come in time. A driver never gets to the second. `Driver::silent` calls `watch` first,
and that calls `Connection::expire_transport`, which reports nothing and leaves a connection that `tick` is done
with. So with both drivers a final flush that runs into the deadline ends in `WsError::CloseTimeout` for the caller
and in no event. Somebody who drives the engine alone gets an event even for a client whose server just did not
close first, which the comment there calls no second error.

Move: report in `expire_transport`, if output was abandoned, and nowhere in `tick`. Enforced by: a test with an
observer that runs the same ending through the engine and both drivers. `straumr-family-tests` is the place, since the
observer is one for the process.

### D2. What is significant and silent [3]

- `MessageTimeout`. Its two siblings are reported. It is the one that says that a peer held memory.
- `AllocationFailed`: the system is out of memory and the connection is ended for it.
- `ReplyMaskUnavailable`, and any failure of an entropy source supplied by the caller. `fill_entropy` reports only for
  its own.
- A request refused by policy. `HostRefused` and `OriginRefused` are what an attack by DNS rebinding or across
  sites looks like, and what a forgotten name in `with_hosts` looks like on the first day. With
  `AcceptPolicy::upgrade` behind an HTTP server not even an error of a driver call is left, only the 403.
- A connection that failed by a violation of the peer. straumr-http reports the same as `HttpHeadRejected`,
  `HttpGoAway` and `HttpConnectionRetired`.

The caller gets all of these as errors, so nothing is lost to a program that logs them. The events exist for the
operator of one that does not. Move: `WsFailed { role, cause }` and `WsRefused { cause }`, with the
cause as an enum of the diagnostics crate. Both are single places: `Writer::fail` and `AcceptPolicy::check`.
Enforced by: an exhaustive match from `WsError` and `RequestRefusal` to that enum, so that a new variant has to choose.

### D3. Levels [3]

`WsRefusalWriteFailed` is `Warn`, and every scanner that hangs up after its request causes one. `WsIdleTimeout` is
`Debug`, and it is the loss of a connection that was up. `HttpPingTimeout`, its counterpart, is `Warn`. Turn the
two around.

### D4. No event says which connection [3]

None carries an identifier, or even whether it was a server's. Two hundred lines of `WsIdleTimeout` say that it
happens and not to whom. The server's events have an `id`. `Connection` could carry an optional number, given by whoever
makes it and printed by its `Debug`, and a server could pass on the one it has. Enforced by: nothing. A lint
cannot tell which event needs one.

### D5. The observer runs under the connection's lock [3, 7]

On Tokio every `report!` of the engine happens inside `drive`, with the `Mutex` of a split connection held. The
contract that an observer "must not call back into straumr" covers it. What it does not say is that a slow log
sink holds up the other half, and that a panic in a logger is caught in `drive` and ends the WebSocket. Collect the
event in the turn and report it after the unlock, as is done for wakers. Enforced by: a test whose
observer looks at the other half.

## E. Errors

### E1. Which rule the URL or the head broke is thrown away [4]

Rule 6 of `reference/error-model.md` says that errors "say which field broke which rule". `UrlError::InvalidUrl` stands
for an empty host, user info, a fragment, a bad port, a stray `%`, a space, a non-ASCII byte and a host like
`127.1`, and its text is "invalid WebSocket URL". Whoever pasted `wss://user:pw@host/` gets no hint that credentials
belong in a header, though `WsUrl::parse` documents just that.

`head::request_error` and `response_error` map every other `PeerError` of straumr-http-core to `MalformedHead` and
drop it: a bare LF, a folded line, a space before a colon and a bad method are one. `HeadTooLarge` covers too many
fields and says "byte budget". The `PeerError` has a sentence for each and quotes nobody. Move: carry it as the source
(`MalformedHead(PeerError)`), and split `InvalidUrl`. Enforced by: the variants.

### E2. A closure for entropy may return any `WsError`, and which one arrives depends on when [4, 5]

`Dialer::with_entropy`, `Connection::try_client_with_entropy` and their relatives take
`Fn(&mut [u8]) -> Result<(), WsError>`. A source can return `OutputFull`. What it returns is passed on while the
connection is made (`MaskGen::from_source`), and replaced by `RandomUnavailable`, or `ReplyMaskUnavailable`, when it
fails on a refill (`next_key` gives `None`). The `getrandom` error, which has a code, is dropped in both cases, and
straumr-http keeps it. The text "could not obtain masking keys" is also used where it was the nonce. Move: an
entropy error of its own with an optional source. Enforced by: the closure's type.

### E3. Out of memory is a refusal in one buffer and an abort in the others [4, 5]

`room` in `conn/memory.rs` reserves fallibly, and `AllocationFailed` promises a Close "instead of the process
aborting". That holds for reassembly. `OutputQueue::make_room` asks for up to `max_output` (32 MiB by default) with
`Vec::with_capacity`, which aborts. So do `Reader::spare`, `Reader::hold`, the copies in `poll_message` (up to the input
buffer, or a whole message if its buffer is less than half full) and `PreparedMessage`. The output is the likelier one: many connections with
slow readers and a broadcast. A send has an error path already, and `make_room` is called after `check_data_room`
and before anything is written, but for the later fragments of a message, which roll back. Enforced by: extending `budget_audit.rs` so that a site guarded by `max_message` or
`max_output` uses `try_reserve`. The existing test with `FAIL_ABOVE` in `tests/memory.rs` can cover the send.

### E4. The refusal of a request can be lost on its way [5]

`opening::accept` writes the refusal and returns the error, and the driver drops the stream. If input is left unread, the
system answers a close with a reset, and the client may lose the 431 or 403. For `HeadTooLarge` there is unread input
almost by definition. straumr-server has half-close and a bounded linger for this (`linger_timeout`, `linger_bytes`).
Here is no rule and no word on it. At least return the stream with the error, so that whoever owns the socket can end
it well, or shut down and drain within the deadline. Enforced by: a test that sends 20 KiB and expects to read a 431.
I have not run this, it follows from how TCP closes.

## F. Clocks and other things that production code should be handed

### F1. Three ways to give a time, by driver [5, 6]

| | Opening | Connection |
|---|---|---|
| Blocking | `Instant`, and `Instant::now` inside (`By::in_time`, `TimedSocket`) | `impl Fn() -> Instant` |
| Tokio | `&Cutoff`, with its clock | `Arc<dyn Clock>` |
| Dialer | `Arc<dyn Clock>` and a `Duration` | the same clock |

`blocking::accept_until` and `connect_until` cannot be given a clock at all, and `accept_with` drops to
`Instant::now` for the life of the connection. Only `from_upgraded_with_clock` can change that, after an opening done
by somebody else. So `tests/opening_responses.rs` and `tests/blocking_driver.rs` sleep 50 and wait 150 ms of real
time, while the Tokio tests of the same rules run on a clock moved by hand.

Move: `Cutoff` in both drivers. `TimedSocket` in straumr-time has to take a clock for that, which is that crate's
business and would help the HTTP server as well. Enforced by: `disallowed_methods` for `std::time::Instant::now`
in this crate, as `clippy.toml` does for socket options, with an `expect` on the one default.

### F2. The seeded generator lives in production for tests [6, 10]

`MaskGen::Derived`, a counter mode over SHA-1, is reached through the public `Connection::client_with_seed` and
`ClientHandshake::connection_with_seed`. In this repository only tests, doc examples and the fuzzer use them. The
rustdoc spends a paragraph on warning callers off a fixed seed, with examples that use one. The entropy closure does
the same job since it exists: a test passes one that counts. And as the larger variant of the enum it lies
inline in every `Connection`, servers included, whose size a test holds under 512 bytes.

These are public items, so no caller here proves nothing. The argument is that `try_client_with_entropy` replaces
them. Move: remove the variant and both functions, and give the tests a small deterministic closure in `common`. Enforced
by: their absence.

## G. Shared state

### G1. The clock and the stream are called with the connection locked [7]

`Core` is locked for the whole of `drive`, while `stream.poll_*`, `clock.now`, `clock.sleep_until`, polls of sleeps and
their drops run in it. All of that is code of the caller, the lock is a `std::sync::Mutex`, and a clock that looks at the
connection deadlocks. The rule against it is prose in three places (`Dialer::with_clock`,
`from_upgraded_with_clock`, and a comment on `Turn`). Wakers were moved out of the lock with care, and the
panicking cases are handled and tested, so this is a judgement and not an oversight.

What can be structural: `clock.now()` can be read before the lock is taken, and replaced sleeps can be collected and
dropped behind it, as the panic path already does with `timer`. That leaves the polls, which cannot leave.
Enforced by: a test clock that takes the other half's lock in `now` and in the drop of its sleep.

### G2. Lock order is a comment [7]

"Locks are taken in one order, connection then wakers" on `drive`, with `Wakers::forget` and `fire` relying on not
holding the first. Correct as read. If `Wakers::lock` took the `MutexGuard` of the core or a token for "not in a poll", the
order would be checked. Worth it only if this code is touched again.

## H. Growth

### H1. After a split nobody can see the counters that floods are judged by [8]

Peers can send empty fragments and Pings without end. The engine bounds memory and leaves the rate to the caller, for whom
`Stats` has counters "for metrics and rate limiting" and two ratios "that flag an abusive peer". They are reached
through `connection()`. `WebSocket::split` gives `RecvHalf` and `SendHalf`, and neither has `connection`, `stats`,
`limits` or `state`, nor is there a way to join the halves again. `split` is what the module text advises for every
server that sends much. The stream's `tls_peer` and `handshake` are out of reach as well.

Move: `RecvHalf::stats`, `state` and `with_stream`, and `reunite`. Enforced by: nothing but a test. Consider beside it a budget
in the engine for control frames and empty fragments, as the HTTP/2 engine has with `control_budget`. Today a
peer that sends whole empty fragments is stopped by the message timeout alone, and `Duration::MAX` lifts that.

### H2. A blocking connection keeps its buffers [8]

The Tokio driver frees idle buffers at each quiet read. `lib.rs` says of `release_memory` that "the async driver does
this by itself", and leaves it to the reader what the blocking one does: nothing. After one message each idle
blocking connection keeps the input buffer that it grew, up to 64 KiB, and up to `retain` for reassembly and
output each. At the least say so in the blocking module. Better, call `release_buffers` when a read times out.

## I. Secrets

### I1. The one place with a credential is the one that is not wiped [9]

`Connection` wipes every buffer a message was in, and a test scans freed memory for it. The `Authorization` or `Cookie`
of the opening gets nothing: `ExtraHeader::value`, the clones of `ClientHandshake` that `renewed` and
`opening::connect` make for each attempt, the growing `Vec` in `write_request` that leaves copies behind at each
reallocation, and `ClientOpening::request`, which lives until the opening is over. `straumr-proxy` keeps its credentials
in `Zeroizing`. On the server, `ServerHandshake::buf` can hold a token in the target or in a subprotocol, as its
own `Debug` notes, and the `bytes` in `opening::accept` hold the whole head with its cookies.

`MaskGen` has no `Drop`, so a client that is dropped, and not `wipe`d, leaves its keys. That matters little.

None of it reaches a log. Move: `Zeroizing<Vec<u8>>` for values and heads, with the request sized before it is written.
Enforced by: the scan in `tests/wipe.rs` with a marker in a header.

## J. No longer carrying anything

- `autobahn/node.mjs`: nothing runs it. `docs/test-environment.md` mentions it without a command, there is no
  program for it in `brokkr.toml`, and it needs a Node with a global `WebSocket`, which no check asks for. It is the only
  test against a browser-like client, so do not delete it: make it a test in `tests/`, with
  `straumr_test_support::require_peer("node")`, as `crates/straumr-server/tests/peers.rs` does for HTTP.
- `examples/connections.rs` is an instrument and no example: it reads `/proc`, counts ticks as 10 ms, takes
  source addresses beyond `127.0.0.1` and divides by a count that may be 0. It ships in the package. Its memory half is
  held by `tests/connections.rs`. The other instruments are in `devtools/bench` and run with `brokkr bench` under the
  lock. This crate has none there, and it belongs to them. On macOS or Windows it fails with "No such file".
- `examples/autobahn.rs` ships in the package too, and the script it works with is excluded from it.
- `exclude` in `Cargo.toml` and `REPOSITORY_ONLY` in `scripts/check_package_files.py` name
  `/proptest-regressions`. There is no such directory: the file is `tests/prop.proptest-regressions`, which `/tests`
  covers.
- `keys::os_seed` is a function for tests about itself: its only caller is `test_os_seed_two_draws_differ`.
- `MaskGen::from_os` turns an error into `None`, which its only production caller turns back into the same error.
- `CallRefusal::ControlTooLong` and `WsError::ControlTooLong` have one text and near-equal meanings. The
  codec reports a payload that is too long to write as the second, with a close code, though nothing was
  received, and `ControlPayload::new` as the first.
- The module text of `keys.rs` calls the operating system and a seed the "two key sources". There are three.

## K. Smaller things on the way

- `opening::accept` clones the whole `AcceptPolicy` for each connection, that is every allowed origin, host and
  protocol, only to give it to an `Acceptor`. `Acceptor` could borrow it, or the policy could share its lists.
- `ServerHandshake` holds 64 ranges of two `u16`, 256 bytes, for offers of one or two names.
- `Decision::write_response_with` writes the head, then splices the extra fields in before the last two bytes. With C3 done it is
  one loop.
- `Upgrade::recover` takes a `Box<dyn Any + Send>` from the HTTP server and finds out at run time whether it is a
  connection. If a route mixes up its states, the error says "expected WebSocket server connection" and
  nothing of what came. A typed `Reply::upgrade` in straumr-server would make the mistake impossible.
- `Dialer` hands `ClientLimits::default()` and no waits to its connector, so the delay between addresses and the
  pool for lookups cannot be set for a WebSocket.
- `WsUrl::connector_url` parses `http://example.invalid/` to have something to change. An `OriginHost` made
  from scheme, host and port would need neither the placeholder nor the four failures that are mapped to
  `InvalidUrl` after the URL was found valid. `ws://a../` is such a case: `WsUrl::parse` takes it and only the dialer
  refuses.
- `FrameHeader::with_rsv` is there "for an extension that defines them". The crate has none and refuses such frames. It is public
  and may be used.
- The fuzzer covers framing, handshakes, URLs and both drivers. It does not reach `connector_url`, nor
  `dial::blocking::Stream`, whose exchange of reads and writes is the most intricate code here, and it runs the blocking
  driver only over a stream without `Waits`.
- `blocking::WebSocket::shutdown` does not exist, so the closing advice differs by stream: `finish`, then
  `into_inner().shutdown()` for a dialled one, and something else for a `TcpStream`.

## What a rewrite would be

Two moves take most of the list with them.

1. **One settings object, checked once.** `Limits`, `Keepalive`, the opening's deadline and head budget and the clock are
   given at four places in three forms, and their relations (frame and message, idle and ping, read timeout and
   keepalive, message and output) are prose. A `Settings` with private fields and a `build` that refuses contradictions,
   taken by `AcceptPolicy`, `ClientHandshake` and `Dialer` alike, answers A1, A2, A5, A9, B1, B3 to B7 and F1.
2. **A blocking pump that waits until the engine's next deadline.** Then both drivers have the same contract, the keepalive
   works where it is set, and a page of the blocking module text goes away. That answers A9 and B2, and H2 on the way.
