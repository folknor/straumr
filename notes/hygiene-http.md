# Hygiene findings: HTTP client, server and WebSocket

Everything whose fix lands in `straumr-http-core`, `straumr-http`,
`straumr-server` or `straumr-ws`.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

## HTTP-001 - The HTTP/2 preface is defined twice, both public

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`preface.rs` has `H2_PREFACE`, `h2/frame/mod.rs` has `PREFACE`, the same 24 bytes
typed out twice. Both are used, sometimes in one function: `Connection::step`
checks the input with `is_h2_preface` (which reads `H2_PREFACE`) and then advances
by `PREFACE.len()`. `straumr-server` and its tests use the first name,
`straumr-http/src/session/http2.rs` and `devtools/fuzz` the second. The value
cannot change, so they will not diverge; what it costs is two names in the public
API for one thing. The length is restated as well: `try_with_max_head_bytes` has a
literal 24 ("the HTTP/2 preface") as its minimum, and
`UpgradeHeadScan::scan_lines` clamps to 24 twice.

Move: one constant, and `H2_PREFACE.len()` for the minimum.
Enforce: a textlint for `PRI \* HTTP/2` in `region = "code"`, excluding the owner.

## HTTP-002 - HTTP/2's initial values have no names

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`DEFAULT_MAX_FRAME_SIZE` is named. Its two siblings are not:

- 65,535, the initial window: `Config::stream_window` and `connection_window` (the
  lower clamp), `with_config` (`recv_window`, `send_window`), `send_preface` (three
  times) and `SettingValues::default`. Outside the crate:
  `straumr-http/src/client.rs` (the valid range), and `straumr-http/src/limits.rs`
  (the default of `h2_stream_window`; `H1_READ_AHEAD` has the same number for
  another reason).
- 4096, the initial HPACK table: `Config::new` (twice, for two different knobs),
  `with_config` (`Decoder::new(4096)`), `send_preface` (`!= 4096`),
  `SettingValues::default`, and `peer_max` in `Encoder::new`.

These sites mean different things. Three are "what the RFC says both sides start
at", which must never change; others are "our default", which somebody may tune.
Nothing in `Decoder::new(4096)` tells a reader which it is, except the comment
there. Whoever tunes `header_table_size` in `Config::new` by search and replace
breaks the connection.

`straumr-http` also restates the rule and not only the number: it checks
`65_535..=MAX_WINDOW` itself, because the core clamps in silence (see HTTP-020).

Move: `INITIAL_WINDOW_SIZE` and `INITIAL_HEADER_TABLE_SIZE` beside
`DEFAULT_MAX_FRAME_SIZE`, and `SettingValues::default()` built from the three.
Enforce: a textlint on `\b65_?535\b|\b4096\b` under `src/h2/`, `test_code = "skip"`,
like `tls-record-size-owner`.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*65,535 is written as a literal wherever the initial window is meant.*

`frame::MAX_WINDOW` and `frame::DEFAULT_MAX_FRAME_SIZE` have names, the initial window has none. The literal
is in `Config::derive`, in `ClientLimits::default`, in the rustdoc of `h2_stream_window`, and seven times in
the production code of the core's `h2/conn/mod.rs`. `H1_READ_AHEAD` is 65,535 as well, for no protocol reason
that is stated.

Repair: `frame::DEFAULT_WINDOW` in the core. Say of `H1_READ_AHEAD` that it is a size of our own.

Enforce: a textlint on `65_535` outside `h2/frame`.

## HTTP-003 - The parser's ceilings are copied into the HTTP/2 connection, where they are unwrapped

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`limits.rs` owns `HARD_CAP` (16 MiB). `Connection::with_config` writes
`16 * 1024 * 1024` and `65_536` out again and hands the results to four checked
builders with `.unwrap()`. `65_536` is a literal in both builders for field
counts, in the limits test, in `with_config`, in `UpgradeHeadScan::scan_lines`,
and in `straumr-proxy/src/handshake.rs`.

If someone lowers `HARD_CAP`, or the field ceiling, every HTTP/2 connection whose
`max_header_list_size` is over the new value panics in its constructor. The value
comes from the operator (`Http2::limits`). It cannot happen today.

Move: HTTP-004 removes all four copies. Failing that, `MAX_FIELDS` beside `HARD_CAP`.
Enforce: `unwrap` cannot stay if the constructor used is infallible.

## HTTP-004 - "A budget for a whole head" is worked out four times

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

Four places want the same thing, a `Limits` in which one byte count bounds the
head and no smaller default gets in the way, and each sets start line, header
bytes, field line and field count one by one:

| Site | How the count is bounded | What happens out of range |
|---|---|---|
| `UpgradeHeadScan::scan_lines` | `max_bytes.min(65_536)` | clamped to 24..=16 MiB |
| `Connection::with_config` | list size / 32 + 2 | clamped, then unwrapped |
| `HeadBuffer::request` / `response` | not at all, `Limits::new()` as it is | the size is capped at 32 MiB |
| `straumr-proxy/src/handshake.rs` `Limits::new` | 65,536 | `Error::InvalidLimit` |

The proxy needs four more calls. It pins `max_chunk_line`,
`max_chunk_extension_bytes`, `max_trailer_bytes` and `max_trailer_fields` back to
their defaults, because in `Limits` these follow the head budgets until they are
set. `straumr-http/src/client.rs` does not: raising
`ClientLimits::h1_response_head_bytes` to 16 MiB raises the trailer section, the
chunk extensions and the sum of the interim heads with it. `session/http1.rs` says
that it knows ("What it does not set follows them"). So of two callers that raise
the head budget, one treats "follows" as a hazard to undo and the other as given.

Move: `Limits::for_head(bytes)`, infallible or with one error, which sets the four
together and leaves the body's budgets alone. Reconsider the "follows" defaults
too: a chunk line that takes its limit from the start line has no reason beyond
history, and it is why the table on `Limits` has five rows that name another row.
Enforce: a textlint for `try_with_max_field_line` outside `limits.rs` would catch a
fifth copy. A type for "head budget" is stronger.

## HTTP-005 - `100-continue` is recognised in five places

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`interpret.rs` (received), `out/request.rs` (`is_continue`, a private helper, used
twice), `h2/conn/outgoing.rs` (spelled again, over the same `list_elements`), and
outside `straumr-ws/src/server/request.rs`. It is written as a literal by
`Request::expect_continue` and by `straumr-http/src/session/http2.rs`. They agree
today. The helper exists; it is private and behind the `client` feature.

Move: `fields::expects_continue(value: &[u8])` beside the other field rules, and a
constant for the token. Enforce: textlint on `"100-continue"`.

## HTTP-006 - The request line and the field line are written by hand in several places

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`wire::write_field` owns `name: value CRLF`. Beside it, spelled out:
`OwnedRequestHead::build` (`raw.rs`), `map_request` (`h2/conn/fields.rs`, three
times: host, the fields, cookie), `commit_response` for `date` and `HeadSource for
ResponseHeadRef` for `connection`/`upgrade` (`server.rs`), and in `straumr-ws`
three more (`client/request.rs`, two in `server/policy.rs`).

`method SP target SP HTTP/1.1` has four writers in this crate: `write_request`
(`client.rs`), `HeadBuffer::request` (`parse/parts.rs`), `OwnedRequestHead::build`,
`map_request`; `straumr-ws/src/client/request.rs` is a fifth, and
`Decision::write_response` there has the 101 status line as text although
`status::write_status_line` makes it (that function is private).

Each site validates first in its own way, which is what makes this more than
tidiness: that nothing can end its line early is a property of every one of the
writers and has to be argued for each. `Section` in `h2/conn/outgoing.rs` shows
the other way, a type that only a check can make.

Move: `wire::write_request_line` and `write_field` everywhere, and make the status
line writer public for `straumr-ws`.
Enforce: a textlint on `b": "` and `b" HTTP/1.1` in code outside `wire.rs`.

## HTTP-007 - Wire codepoints and their names are two lists

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`ErrorCode` and `FrameType` have the constants, and then `name()` matches on the
raw numbers again. `SettingId`'s `Debug` at least matches on the constants.
`FrameError::code` has `SettingValue { id: 0x4, .. }` for
`SettingId::INITIAL_WINDOW_SIZE`, and its test repeats `0x4` and `0x2`.
`receiving_head` reads the frame type at `const TYPE: usize = 3` although
`FrameHeader::parse` is the reader of that layout.

The same crate has the answer: `registry!` in `status.rs` makes constant, name and
text from one line. `straumr-tls` has `u16_id!` with the lint `tls-codepoint-owner`.

Move: one macro for the three. `FrameError::SettingValue { id: SettingId }`.
Enforce: the macro makes a name without a constant impossible.

## HTTP-008 - RFC 3986's character sets are written twice

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`build_target` and `is_host_char` in `grammar.rs` each list `sub-delims` and
`unreserved`. `grammar/class.rs` has a table for exactly this purpose with 32 bits
per byte, of which four are used. `h2/conn/priority.rs` lists the `tchar` set again
for its tokens, where `is_tchar(c) || matches!(c, b':' | b'/')` says it, and has an
own `skip_ows` that spells out SP and HTAB.

Move: `SUB_DELIM` and `UNRESERVED` bits in the class table. See HTTP-030 for the rest
of that table. Enforce: nothing cheap; the tests over all bytes catch divergence.

## HTTP-009 - Doc tables and texts of the HTTP core restate values

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- The table on `Limits` has every default as text, and the setters have every
  range as text (`16..=16 MiB`, `0..=65536`), beside the literals in
  `validate(...)`. The test has the ranges a third time, for six of eleven.
- `Config`'s docs state each default. "up to 32,768 of them" in `control_budget` is
  `MAX_UPDATES` in `budget.rs`, "the latest 256 streams ... twice as many" is
  `with_config`'s `late_cap`, "at least 200" and "at least 1000" are 2 and 10 times
  the 100 inside `per_stream`.
- `docs/security.md` has the same defaults again, by its own account.
- `PeerError::InvalidTransferEncoding` says "tolerate at most 16"; that is a literal
  in `interpret_response`.
- **Already wrong:** the message of `PeerError::ChunkExtensionsTooLarge` is "chunk
  extensions exceed the header byte limit for the message". The limit has been its
  own setting since `max_chunk_extension_bytes`. That text is sent to clients.
  `Decoder::ext_bytes` in `body.rs` has the same stale comment.
- `ResponseHeadRef::status` is documented as "`100..=599`; among the 1xx codes only
  `101`", which is the type's job now.

Move: for the defaults, doctests or `concat!` of constants; `Limits::new()` already
has doctests that would fail. Ranges could be associated constants, used by
`validate`, the test and `straumr-http`'s own checks.
Enforce: a test can hold docs to constants only if the docs are generated from
them. Fix the stale message by not naming what the limit is.

## HTTP-010 - No place answers what the tunables of the HTTP core are

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`limits.rs` looks like the place and has some of them. The rest:

| Value | Where | Reachable by a caller |
|---|---|---|
| smallest allocation 4096 | `buffer.rs` | no |
| body window 16 KiB | `limits.rs` | no |
| chunk size digits 16 | `body.rs` | no |
| empty transfer codings 16 | a literal in `parse/interpret.rs` | no |
| inline upgrade fields 16 | an array length in `parse/scanner.rs` | no |
| head room 64 for a synthetic head | a literal in `h2/conn/mod.rs` | no |
| remembered resets 256, factor 2 | a literal in `h2/conn/mod.rs` | no |
| floor of 100 streams, factors 2 and 10 | literals in `Config::per_stream` and its callers | only by setting the result |
| window updates per KiB, 16 MiB of them | `h2/conn/budget.rs` | no |
| adaptive window limit 16 MiB, first delay 100 ms, longest 10 s, growth at 2/3 | `h2/conn/bdp.rs`, three of four as literals inside functions | no |
| when an update is due, half a window | `credit_is_due` | no |
| HPACK integer length 4 | `h2/hpack/int.rs` | no |
| fields never indexed, "over half the table" | `h2/hpack/encoder.rs` | no |
| all HTTP/2 defaults | literals in `Config::new` | yes |

`straumr-tls` put its peer-facing bounds in `tls/limits.rs` with a lint
(`tls-limits-owner`), `straumr-proxy` has `tuning.rs`, `straumr-http` `limits.rs`.
This crate, which has the most of them that face a peer, has neither.

Move: `limits.rs` for everything that bounds a peer, HTTP/2 included, each with the
reason that is now in a comment or missing. Named defaults, so that `straumr-http`
can say `Config::new().get_max_header_block()` and not 64 KiB.
Enforce: the same textlint as in `straumr-tls`, for `^(pub.*)?const (MAX|MIN)_`
and for numeric literals in `Config::new`.

## HTTP-011 - The HTTP/2 `Config` can be written but not read, and its defaults are copied

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*
*`Config` can be written but not read.*

It has seventeen setters and one getter, `get_max_concurrent_streams`, which is also
the only name in the crate with a `get_` prefix. `Limits` has a getter for each.
So a driver cannot ask what the default is, or what its caller has set:
`straumr-http` copied the defaults (BUG-021), and `straumr-server` overwrites
`auto_release`, `connect_protocol` and `max_output` without being able to notice
that the caller had set them. It says so in the docs of `Http2::limits` instead.

Move: getters under the setters' names with `with_` on the setters, the shape of
`Limits`. For the three the server owns, a type without them would make the
documentation unnecessary.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*The HTTP/2 header bounds of the core are copied.*

`FIELD_BLOCK = 64 * 1024` and `SPARE_CONTINUATIONS = 32` in `session/http2.rs` are the defaults
`max_header_block: 64 * 1024` and `max_continuations: 32` of `straumr-http-core/src/h2/conn/mod.rs`. The
comment gives a reason for the first of its own; for the second it says "what the engine allows by itself",
which is a statement about the other crate. `docs/security.md` says that the client "allows a few more
frames", which holds only while the two agree.

Repair: getters on `conn::Config`, as `get_max_concurrent_streams` already is, and derive from
`Config::new()`.

Enforce: by reading instead of copying.

## HTTP-012 - The adaptive window can be on and do nothing

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`Config::adaptive_window(true)` needs `set_time` before each `feed`. Without it the
window stays where it was and nobody is told: `handle` just finds `self.now` to be
`None`. Both drivers do call it. A caller of the sans-IO engine gets a silent
performance fault.

Move: `feed(bytes, now)`, or `Config` without the switch and
`Connection::adapt(now)`. Then the missing clock does not compile.

## HTTP-013 - The resets and connection ends of HTTP/2 have no event of their own

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

Rapid reset, continuation flood, control flood and unread answers end a connection
as abuse (`is_abuse`). The core says it only in the returned error, which is right
for a sans-IO core as long as the drivers report it. The client maps all but one of
them to `ErrorKind::Protocol`. If BUG-023 is resolved by moving the event to the
engines, these belong to it.

## HTTP-014 - A refused outgoing field does not say which field

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

The builders remember the first error of a chain and give it back when the
response is sent, which can be in another module. What comes back is
`UsageError::InvalidHeaderValue`: "invalid field value or surrounding whitespace",
or `ReservedHeader`: "header is managed by the connection; use the builder method
instead". No name, although every one of these is found with the name in hand
(`check_field`), and names are not secret by the crate's own rule (`redact.rs`).
The same for `TrailerNotAllowed`, `TraceCredential` and, on HTTP/2,
`SendError::Field(Malformed::FieldValue)`. An application that sets eight headers
in middleware has to bisect.

This is the sharpest loss of context in the crate, and it is by design of the
type: `UsageError` is `Copy`.

Move: the field's index or name in the error (a `Box<str>`, not `Copy`), at least
from the two builders. The HTTP/2 `Section::check` has the index for nothing.
Enforce: the type, once the variant has the field.

## HTTP-015 - `PeerError` puts several events under one kind

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

The error model's first rule is one event per kind. Here:

- `HeadersTooLarge`: the header section, the trailer section, the sum of the
  interim heads, the whole head, and in `UpgradeHeadScan` a `max_bytes` of zero, a
  buffer that shrank, and limits that could not be built. The message is always
  "header section exceeds the configured byte limit".
- `TooManyHeaders`: header fields, trailer fields, and a caller's slice that was too
  short (`SliceSink`), which is no fault of the peer.

Three settings are behind the first, and the operator is told of one.
`straumr-http/src/session/http1.rs` can only map it to `ResponseHeadBytes`, also
when it was `max_interim_bytes`, although `LimitKind::InterimResponses` exists there
and is used for the count.

None of the limit errors has the limit or how far it was passed.
`FrameError::TooLarge { len, max }` does.

Move: `Limit { which: LimitKind, max: usize }`. `LimitKind` exists in `limits.rs`,
names every budget, has a `Display` with the setting's name, and is used only for
wrong settings today. The status follows from it.
Enforce: the type.

## HTTP-016 - The refusal text for the HTTP/2 preface is addressed to the wrong party

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`PeerError::message` is "static text safe for a refusal body", and
`Response::from_error` sends it. For `Http2Preface` it is "HTTP/2 connection preface
on an HTTP/1.1 connection: route it to an HTTP/2 engine or answer 505". That is
advice to the programmer, sent to the client. With `HeadErrors::Detailed`, the
default of `straumr-server`, it goes out.

Move: "this server speaks HTTP/1.1 here", and the advice stays in the docs of the
variant, where it is already.

## HTTP-017 - A frame that cannot be written is dropped without a trace

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`Connection::write_frame` ignores the result of `frame::encode`, and `send_preface`
and `grow_window` that of `settings_frame`. The comment says that an error would be
a bug "and writing nothing is the safe outcome". It is not for all of them: a
`HEADERS` that is not written after its block was encoded leaves both HPACK tables
apart, a lost `RST_STREAM` leaves the peer with a stream we forgot, and
`settings_unacked` has been raised for `SETTINGS` that never went out, so
`settings_acked()` stays false and a driver with a deadline ends the connection for
the wrong reason. No input that does it was found.

The bindings are called `_encode_result` and `_settings_frame_result`. With a plain
`let _ =` the workspace lint `let_underscore_must_use` would have fired. The lint is
avoided by a name; the same trick is in `straumr-server` (`_delete_result`,
`_try_with_result`).

Move: an encoder for frames we build ourselves that cannot fail (the checked
`encode` is for callers), or at the least `debug_assert!(result.is_ok())`, as
`refuse_oversized` does for its section, so that the fuzzers see it.
Enforce: a textlint on `let _\w+_result\b` in `src/`, which is what this spelling is
only ever used for.

## HTTP-018 - Text that is not UTF-8 or not in range becomes an empty string

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`Headers::next` (`name`), `method_str`, `target`, `origin`, `HttpDate::as_str`, and
`Span::get` for spans out of range all end in `unwrap_or("")` or `&[]`. Validation
has excluded each case, so this is a bug hidden rather than an error swallowed.
But `method()` on the same bytes uses `expect("validated method token")`. One
policy would do, and an empty `target()` going into a router is the worse of the
two outcomes. `ResponseHead::reason` is different: there the empty string is a
documented answer to a peer's non-UTF-8 text, but the caller cannot tell it from
"no reason".

Move: `debug_assert` in one helper for validated text, used by all of them.

## HTTP-019 - Error variants of the HTTP core that stand for several mistakes

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`UsageError::UpgradeNotOffered` is raised for a 101 that names something the client
did not offer, for `h2c` in a 101, for `h2c` in a 426 that offers nothing, and by a
client's `Request::upgrade("h2c")`, where nobody has offered anything yet. The
message has to list the cases. `InvalidState::IncompleteUpgrade` is used by
`h2::conn::ResponseHead::new` for a 101 or a tunnel on HTTP/2, which is "not on this
protocol" and not "incomplete".

Move: `DeprecatedProtocol` for `h2c`, and a variant for what HTTP/2 does not have.

## HTTP-020 - Out of range means three things, and one engine is only promised valid limits

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*
*Out of range means three things.*

- `Limits::try_with_*` refuses, with the range in the error.
- `h2::conn::Config` clamps in silence: six setters. `max_header_list_size`,
  `max_header_block`, `max_continuations` and `max_concurrent_streams` do neither, so
  a zero makes a connection that refuses everything, or that ends at the first
  request.
- `UpgradeHeadScan` clamps what it is given to 24 bytes and 16 MiB.

`straumr-http` refuses the same HTTP/2 values itself before it hands them over.
`straumr-server` does not, so `Http2 { limits: Config::new().stream_window(1000) }`
serves with 65,535 and no one is told, while the HTTP/1.1 limits beside it in the
same configuration would have been refused.

Move: `try_` setters for `Config` with `InvalidLimit`, the error that exists.
`InvalidLimit.supplied` and its range are `usize`, which fits.
Enforce: the signature. A clamp in a setter could be caught by a textlint for
`clamp(` in `Config`.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*`Settings` proves the HTTP/1.1 limits and only promises the HTTP/2 ones.*

`Settings` exists so that "starting HTTP/1.1 on a connection that has been made finds no limit it cannot
use". `H1Engine::new` takes `&Settings`. `H2Engine::new` takes a plain `&Config` and works out its
`conn::Config` for every connection again, with `u32::try_from(cfg.limits.h2_streams)
.expect("validated h2_streams")`. Nothing in the signature says that it was validated, and the tests in
`session/http2.rs` do build engines from a `Config` that was not.

The windows have the same split: `Config::derive` refuses what is outside `65_535..=MAX_WINDOW`, and the
core clamps the same range silently (`h2/conn/mod.rs`, `stream_window` and `connection_window`).

Repair: `Settings` holds both `h1::Limits` and `h2::conn::Config`, derived once. Make `h2_streams` a
`NonZeroU32`, which removes a check, an `expect` and a paragraph of rustdoc.

Enforce: by the types.

## HTTP-021 - A 1xx with `Content-Length` is accepted over HTTP/1.1 and resets the stream over HTTP/2

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

RFC 9110 section 8.6 forbids a server to send it. `body_framing` returns "no body"
for any kind that is not `Body` before it looks at the length, and the docs of
`ClientLeniency` name only the 204 as tolerated. On HTTP/2 the client resets
(BUG-024). A 204 with a length is accepted by both. So a server that puts
`content-length: 0` on its 103 works with one version. Either is defensible. That
they differ was apparently not decided: no HTTP/1.1 test has the case.

## HTTP-022 - Two functions make a head from parts, by different rules

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`HeadBuffer::request` / `response` and `OwnedRequestHead::build` both take a method,
a target and `(name, value)` pairs, write the HTTP/1.1 form and interpret it.

- `HeadBuffer` checks each field and makes the spans itself, without the scanner.
  Whitespace around a value is an error. It has one budget, given as a number, and
  no limit on fields or lines.
- `build` writes text and scans it. Whitespace around a value is trimmed. It has the
  full `Limits`.

Used by `straumr-ws` (the first) and by `straumr-server`'s in-process calls (the
second). `map_request` for HTTP/2 is a third with its own checks before the parser.
Which rules apply to a head that did not come over HTTP/1.1 depends on the crate it
came through.

Move: `OwnedRequestHead::build` with a reusable buffer covers `HeadBuffer`, which
is what sets that one apart. A response counterpart of `build` is missing and would
be needed.

## HTTP-023 - `Content-Length` is read three times

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`scan_fields`, `check_response` and `Section::check` each parse it and look for a
second one. Over HTTP/2 the same fault then has two names:
`Malformed::Http(DuplicateContentLength)` in a request and
`Malformed::ContentLength` in a response. The rule agrees in all three.

Move: a small accumulator (`ContentLength::add(value) -> Result`) used by the three.

## HTTP-024 - The client engine's caller parses frames again to learn what is arriving

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`straumr-http/src/session/http2.rs` has `Incoming`, which reassembles frame headers
from the bytes it has just fed to the core, to know which stream a partial `HEADERS`
or `DATA` belongs to. For the server's needs the core has `receiving_head()` and
`field_blocks()`. So there are two readers of the frame sequence, and the second has
to be kept in step with what the core accepts ("Only count bytes accepted by the
core, which alone validates the input").

Move: `Connection::receiving() -> Option<Receiving { stream, fields: bool }>` for
both, and `Incoming` goes, with the public need for `FrameHeader`, `flags` and
`HEADER_LEN` there.

## HTTP-025 - Body tokens come from a process-wide counter

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`BodyToken::issue` takes from a `static`. The reason is in the comment: a token must
not fit another connection, or the same one after a reset. It cannot be handed in
and has no effect that a test has to wait for. The one path that depends on it,
`BodyTokenExhausted`, cannot be reached by any test, so
`UsageError::InvalidState(BodyTokenExhausted)` and the "issue before emitting the
head" order in `write_request` and `plan_response` are untested.

The branch for targets without 64-bit atomics (a `Mutex<u64>`) is compiled by no
sweep: `aarch64`, `riscv64`, `windows*` and `macos*` all have them. It is also
alone. `straumr-http`, `straumr-server` and `straumr-sftp` use `AtomicU64` without
a condition. So the only users it serves are of this crate alone on such a target.

Move: drop the branch, or add a 32-bit sweep (`when = "off"`, like the others) and
decide it for the workspace. For exhaustion, an issuer with a settable start under
`cfg(test)`.

## HTTP-026 - Two invariants of the HTTP core rest on order

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

Nothing with a lock or a suspension is in this crate apart from HTTP-025. Two invariants
rest on order:

- `Connection::poll` relies on "a step that lends a part of the connection queues
  no event", with a `debug_assert`. `Step` and `Queued` are two types, so half of
  it is structural.
- `Response` keeps `upgrade: bool` beside the `connection` and `upgrade` fields in
  its block. `without_header` has to clear both fields and the flag, and
  `h2::conn::ResponseHead::new` filters the fields out by name, trusting that "the
  two only come from the builders". An `Option<Protocols>` in place of the flag and
  the two fields would make the pair one thing; `header_fields()` would then have to
  yield them.

## HTTP-027 - What still grows in the HTTP/2 engine

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

The budgets are thorough, and `Paid` in `budget.rs` is the model of a rule that
cannot be forgotten. Remaining:

- `late_cap` only grows. It follows the most streams ever open at once, times two,
  and never comes down, not in `shrink_idle_above` either. The entries are small
  and the peer's stream limit and the caller bound it.
- `recent_resets` is searched linearly for each late frame, `closing` as well. With
  `max_concurrent_streams` in the thousands this is thousands of steps for a frame
  that costs one unit of the control budget.
- `max_header_list_size` without an upper bound: BUG-022.
- With the adaptive window on, `stream_window` stops being a bound: every stream's
  window grows to 16 MiB, whatever was configured. It is documented. There is no
  setting for the ceiling (HTTP-010), so an operator with a memory budget can only turn
  it off.

## HTTP-028 - Wiping exists for one protocol of two, and no driver can turn it on

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`ServerConn::set_wipe` and `ClientConn::set_wipe` zero finished messages, and
`OwnedRequestHead::wipe` and `HeaderList::wipe` go with them. Tests cover growth,
compaction and drop.

- No caller outside this crate uses any of them. `straumr-server` and
  `straumr-http` have no setting for it. Whoever uses the servers or the client
  cannot have it.
- The HTTP/2 connection has no such setting. Credentials stay in `input`, `block`,
  `synth`, `list`, the HPACK tables and the decoder's scratch. `HeaderList::wipe` is
  called by nothing but its own test, and the engine's own list cannot be reached
  from outside.
- Two methods do it: `buffer::zero` fills and passes the slice to `black_box`;
  `HeaderList::wipe` passes each byte. `straumr-ws` has a third (`wipe_vec` in
  `conn/memory.rs`), `straumr-tls` a fourth with volatile writes. The TLS
  crate calls `black_box` best effort (`ct/barrier.rs`).
- `OwnedRequestHead::wipe` zeroes the bytes on request only, so a head dropped on an
  error path, or cloned, is not wiped. The docs say it. A type that wipes on drop
  would not need them to.

Move: decide whether this is a feature. If so, a setting on `Limits` or `Config`
that the drivers pass on, and the same for HTTP/2. If not, remove it: it costs a
branch in the buffer, two test hooks inside production functions
(`wipe_growth::inspect` in `spare` and `drop`), and gives a promise that no user of
the family can call in.
Enforce: one owner for "zero this" and a textlint on `black_box` in this crate.

## HTTP-029 - `Debug` of an authority shows it

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`redact.rs` says that `Debug` "shows no request target". `RequestParts` follows it
and hides the authority, with the comment "the authority and the path are the
target". `Authority`, `OwnedAuthority`, `HostPort`, `Host` and `Origin` derive
`Debug` and print the text. For `CONNECT` it is the whole target. It holds no user
information, since the parser refuses that. `straumr-ws`'s `WsUrl` shows its host as
well. So the rule and four types disagree, and either can be right.

Move: say in `redact.rs` that a host may be shown, and let `RequestParts` show it, or
write the impls. The rule is a comment today.
Enforce: `tests/redaction.rs` could format every public type with a marker in it. A
type missing there is what goes unnoticed.

## HTTP-030 - The redaction helper is copied by whoever needs it

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`Hidden` ("`<n bytes>`") is private. `straumr-ws/src/message.rs` has the same type
with the same name, `straumr-server/src/web/params.rs`, `conditional.rs` and
`multipart.rs` write the text themselves, `straumr-sftp/src/proto/codec.rs` too.
Inside this crate `ServerEvent::Body`, `ClientEvent::Body` and `body_debug` print
"5 bytes" without the brackets, where `h2::conn::Event::Data` uses `Hidden`.

Move: make `Hidden` public here for the HTTP crates and use it in the three places.
Enforce: a textlint for `\{\} bytes>` outside `redact.rs`.

## HTTP-031 - Copies of the upstream crates' old versions, kept as test references

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`grammar/parity_07.rs` (388 lines) holds "the http-net 0.7 grammar, copied
verbatim", and `mod old` in `date.rs` the 0.7 date formatter. The tests show that
the code taken from parse-net accepts what http-net 0.7 accepted. That was a
question of the move, which is done. Nobody runs 0.7.

As references they are weak: the old calendar is the same algorithm as the new one,
so a shared error would pass, and there is a day-by-day walk that is really
independent. For the grammar there is `tests/common/reference.rs`, written from the
RFC, plus the differential tests against `httparse`, and in `grammar.rs` a check of
every byte.

What would be lost: comparison over random field values, targets and hosts. Check
that `prop_reference` covers those, then delete. NOTICE needs no change, since
adapted code stays.

## HTTP-032 - The HTTP core refers to documents that are not here

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `memchr.rs`: "decision D-45".
- `date.rs`: "the section 7.9 equality test".
- `raw.rs` and `write.rs`: "Tier 3", with no tiers 1 and 2 anywhere.
- `raw.rs`, `write.rs`, `scanner.rs`: "a passport", in a dozen places including public
  docs. It is a concept of the original author's other crates. A reader of the
  published docs cannot know what it is.
- `server.rs`: "`respond` measured about 7% slower than in 0.4".
- `tests/`: `FR-19`, `NFR-4`, `E-128`, `T-31`, "spec section 11.2", "fixed in 0.9.2",
  "Before 0.10" throughout. This crate's version is 0.0.1.
- `date.rs`: "The civil calendar comes from `parse-net`" reads as if it were a
  dependency; the code is in the file.

Move: reword to what the code does, say "a pooled buffer" for passport.
Enforce: a textlint for `\b(?:N?FR|[DET])-\d+\b`, `passport` and `Tier \d` under
`crates/straumr-http-core`.

## HTTP-033 - Another crate's name is sent on the wire

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`SHUTDOWN_PING` and `BDP_PING` are `h2-net\0\x01` and `h2-net\0\x02`. Every peer
sees them, and whoever debugs a trace looks for a stack with that name.
`tests/alloc.rs` sends `server: http-net`. The values matter only in that they
differ from each other and from the probes' payloads, whose top byte is zero.

## HTTP-034 - The byte class table is what is left of a larger one

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`grammar/class.rs`: bits 0, 3, 4 and 14 of a `u32`, a public `Class` type with two
constants, one behind `cfg(any(test, feature = "client"))`, `contains` only under
`cfg(test)`, and lint exceptions (`allow(clippy::indexing_slicing)`) for a lint that
is not on in this workspace. The same `allow` is in `h2/hpack/huffman.rs` twice.
`docs/lints.md` asks for `expect` with a reason. The target characters have a table
of their own in `grammar.rs`.

Move: one `u8` table with token, field text, quoted text, hex, target, host, and
`is_*` functions; HTTP-008 with it.
Enforce: `clippy::allow_attributes` for this crate would find the stale ones.

## HTTP-035 - `core::` and `alloc::` in a crate that needs `std`

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`extern crate alloc` and `use alloc::vec::Vec` in most files, `core::fmt` beside
`std::fmt`, while `lib.rs` has no `no_std`, `error.rs` converts to `std::io::Error`,
`bdp.rs` uses `std::time::Instant`, and `method.rs`, `authority.rs` and `status.rs`
take `Vec`, `String` and `format!` from the prelude. It suggests to a reader that
`no_std` is supported or guarded. It is neither.

Move: `std` throughout, or a real `no_std` build with a sweep that holds it.

## HTTP-036 - Small leftovers in the HTTP core

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `date.rs`: `days_from_civil`, `civil_from_days` and `weekday_from_days` are `pub`
  in a private module and not exported. `unreachable_pub` is not enforced
  (`docs/lints.md`), so nothing says so. Many items in `h2/conn/budget.rs`,
  `h2/conn/client.rs` (`ClientStream`) and `server.rs` (`ServerStream`) are the same.
- `Decoder::step` in `body.rs` is `step_with` with a `bool` for a `TrailerMode` that
  exists. Its two callers have the bool from a setting; two conversions would do.
- `SettingValues::apply` is called only by its doctest; the connection has to use
  `set` one by one to see intermediate values.
- `ChunkedDecoder`, `ServerConn::write_head`, `respond_into`, `with_buffer`,
  `RequestHead::copy_into` and the stateless parsers have no caller in the workspace
  outside tests and fuzzers (`parse_request_head` is used by HTTP/2 inside). They are
  public API of a library and not dead for that. Listed since `ResponseHeadRef` costs
  a second path through `start_response` (`HeadSource`), with forced inlining, that
  only outside users can want.
- `ReservedHeader`'s `Display` is "reserved HTTP request header (HopByHop)": the
  `Debug` form of the enum in operator-facing text.

## HTTP-037 - A linearity test asserts a ratio of wall-clock times

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

None found in production code beyond HTTP-025. The crate touches no file, path, locale
or socket. `u32` offsets are justified by the budgets, and a test holds
`buffer_capacity` below `u32::MAX`.

In the tests: `tests/linearity.rs` asserts a ratio of wall-clock times (under 32,
expected 8, "21x measured at load 70"). This machine is shared and the check runs
binaries in parallel, so it is a test that load can fail. The property has exact
counters already: `Buffer::compacted` and `regrown` under `cfg(test)`, and
`test_shared_upgrade_scanner_advances_once_per_byte` counts positions. The second
test there prints its timings with `eprintln!`.

Move: count scanned bytes in a unit test and leave timing to `brokkr bench`.

## HTTP-038 - A private copy of the HTTP grammar in `forwarded.rs`

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`is_tchar`, `is_ows` and `trim_ows` are defined there, and
`straumr_http_core::grammar` exports all three. `straumr-proxy` uses the exported ones.
Beside it `RawPath::decode` in `params.rs` has its own hex digit, since the core's
`hex_value` is `pub(crate)`.

The file is adapted from serve-net and still speaks as that crate: "no field serve-net
reads", and `parse_v4_fast` claims that its accepted set stays the standard one, citing
the test `test_v4_fast_agrees_with_std`, which does not exist anywhere in this
repository. The claim matters, since the address decides whom to trust.

Direction: use the core's grammar. Drop `parse_v4_fast` (`Ipv4Addr` parses from ASCII
quickly enough for a header) or bring the test along.

Enforcement: a textlint for `fn is_(tchar|ows|token)\b` outside of
`straumr-http-core/src/grammar`.

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `straumr-server/src/web/forwarded.rs` has private `is_ows`, `trim_ows` and
  `is_tchar`. All three are public in `straumr_http_core::grammar`. In the same file
  a blank line is found with `trim_ascii`, which also removes CR, LF and form feed;
  the field rules leave those out before, so there is no difference in effect. It also
  speaks of "no field serve-net reads", another crate's name.

## HTTP-039 - `straumr-ws` has its own `OwnedAuthority`

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `straumr-ws/src/grammar.rs` `Authority<T>` has the fields and the `view` of
  `OwnedAuthority` here, one for one (`text`, `host: Host<usize>`, `port`,
  `empty_port`). Two implementations of "store the length of the name and slice
  again". If the generic text is needed, it belongs into `OwnedAuthority`.

## HTTP-040 - The server finds out again which method a response answers

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `straumr-server/src/exchange.rs` `hands_off` finds out the request's method again to
  ask `Status::hands_off`. `ServerConn` knows the method that a response answers also
  after a failure (`answer_method`), and `response_kind`. A
  `ServerConn::would_hand_off(status)` would replace the string comparison and its
  comment on failed CONNECTs.

## HTTP-041 - The connector trait has two entrances, and the simple one forgets the settings

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`Connector` has `connect(target)` and `connect_until(target, resolver, limits)`.

- `Tcp`, `Direct` and `Unix` each implement `connect` by cloning themselves and calling `connect_until` with
  `None` and `&ClientLimits::default()`. That is the same adapter three times.
- The default `connect_until` calls `connect` and names the other two arguments `_resolver` and `_limits`.
  A wrapper around `Direct` that implements only the required method therefore drops the resolver and the
  limits without a word. `Asked` in `tests/driver.rs` is such a wrapper.
- The test `driver_a_timeout_is_shared_only_if_it_is_the_connectors_own` has to write
  `unreachable!("the client brings a deadline")` for the entrance that the client never uses.

Repair: one method. Move the resolver, the DNS pool and the attempt delay into `Target`, which already
carries the address, driver, keepalive and deadline. A wrapper that passes the target on then passes
everything on. Offer the deadline race as a free helper for connectors that do not end by themselves.

Enforce: by the signature.

## HTTP-042 - A TLS policy that cannot work is found at the first `https` request

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

Nothing asks the connector whether it can be used. These are all known when the client is built:

- `PolicyBesideFactory`, a `TlsPolicy` with both a factory and a client policy.
- No root source compiled in, or `SSL_CERT_FILE` with a typo.
- A client policy that cannot be combined with the issuer rule or the EMS override.

Each comes as `ErrorKind::TlsSetup` on the first `https` request, which can be hours in for a client that
mostly speaks to a loopback service. `TlsPolicy::configured()` loads early for one constructor only.

Repair: `Connector::check(&self) -> Result<()>` with an empty default, called by `try_new` and `try_tokio`;
for `TlsPolicy` everything that needs neither a name nor a file. An explicit `preload` for the roots.
Make the first case unrepresentable: `with_client_policy` belongs to a builder that a factory does not have.

Enforce: the first case by types, the rest by tests of `try_new`.

## HTTP-043 - Setting names are strings beside the fields

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`derive` pairs `"limits.h2_streams"` with `limits.h2_streams` by hand for 14 entries. The string is API: it
is what `InvalidSetting::setting` gives. A renamed field keeps its old name in the error, and a pasted line
names the wrong one. The table in `tests/driver.rs` repeats all of the names, so it catches a wrong pairing
but not a check that is missing for a new field.

Repair: a macro that takes the path once and gives both the value and `stringify!` of it. Better still:
`NonZeroUsize`, `NonZeroU32` and `NonZeroDuration` for the six settings whose only rule is "not zero".
`IdlePool` and `Redirect` already do that, `max_connections_per_host` beside them does not.

Enforce: by the macro and the types. A destructuring of `ClientLimits` without `..` in `derive` makes a new
field fail to compile until somebody has decided about it.

## HTTP-044 - Nothing lists the tunables of the HTTP client or their defaults

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

The defaults live in four places, and each place is a mix of names and literals:

| Where | What |
|---|---|
| `limits.rs` | named constants for some; literals in `ClientLimits::default` for `h1_response_fields` 100, `h2_streams` 32, `h2_stream_window`, `h2_connection_window`, `buffered_body`, `connections` 256 |
| `client.rs`, `Config::default` | literals for four timeouts, the ping pair, the idle pool (60 s, 8), 64 connections per host |
| `socket/tuning.rs` | keepalive, connect timeout, attempt delay; the 16 DNS permits as a literal inside `DnsPool::default` |
| at the site | `PORT_TRIES` 3 in `socket/connect.rs`; `FIELD_BLOCK` and `SPARE_CONTINUATIONS` in `session/http2.rs`; the zstd window 24 and the yield after 16 reads in `decode.rs`; the 1 s Windows probe interval in `socket/connect.rs`; the 1 ms rearm timer in `socket/reactor.rs` |

The reader has it worse. No field of `Config` or `ClientLimits` says its default in rustdoc.
`docs/timeouts-and-errors.md` has the times, `docs/security.md` and the README a few of the sizes. I found no
document that gives `origins` (256), `connections` (256), `max_connections_per_host` (64),
`IdlePool::max_per_host` (8), `request_fields` (2048), `url_bytes`, `request_field_bytes`,
`h1_response_head_bytes`, `h1_response_fields`, `h1_read_ahead`, `wire_limit` or `body_limit` (2 GiB each).
The last two matter most: a caller who streams to memory has a 2 GiB ceiling and is not told.

`max_connections_per_host` is a pool limit in `Config`, while `connections` and `origins` are pool limits in
`ClientLimits`. Whoever looks for one does not find the other.

Repair: one module of named defaults for the crate, a "Default:" line on each public field, one table in the
README or `docs/`. Put the three pool limits into one struct with `IdlePool`.

Enforce: yes. A doctest on `Config` that asserts each default by value fails when a value changes without its
text. A textlint in the shape of `tls-limits-owner` can keep `const ...: Duration|usize|u32` out of the other
files.

## HTTP-045 - `BODY_BLOCK` is one constant with six meanings

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`limits.rs` calls it the "upper bound on bytes moved by one body read or pump operation". It is also:

- the size of the read buffer that every connection keeps (`pump`), and of each upload's chunk;
- the high-water mark of the output queue, over which no request is admitted and no upload goes on
  (`Session::take`, `Exchange::poll_upload`);
- the point at which a `Backlog` begins and ends (`Session::take`, `Session::written`);
- the refill threshold of the HTTP/1.1 pipe (`read_room`);
- the size of a chunk given to the caller (`Response::chunk_into`).

Raising it for throughput changes how long requests wait behind a slow peer and when they are refused.
Nobody who reads the comment would expect that.

Repair: separate names, equal today: `READ_BLOCK`, `UPLOAD_BLOCK`, `OUTPUT_HIGH_WATER`, `CHUNK`.

Enforce: not by a tool. Names are the enforcement.

## HTTP-046 - The 32 bytes that each field counts are spelled again

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`RequestPolicy::admit` in `client/policy.rs` does `.checked_sub(32)`. The core exports
`h2::hpack::FIELD_OVERHEAD` and `HeaderField::size()`, and `Config::derive` uses the latter for the least
response. The test beside it writes `64` for two fields.

The rustdoc of `request_field_bytes` does not say that 32 bytes are counted per field, although that of
`h2_response_header_list_size` does. With the default limits the overhead alone uses the 64 KiB budget at
2048 fields, so `request_fields` at 2048 can never be reached by fields that have a name. The two defaults
have been chosen without looking at each other.

Repair: `HeaderField::from((k, v)).size()`. Document the count. Pick defaults that both can bind.

Enforce: a unit test that a request can hit each of the two limits at their defaults.

## HTTP-047 - The scheme of a URL is decided again at nine places, by string

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`"http"` and `"https"` are compared in `client/policy.rs` (`well_formed`, `RequestPolicy::route`, the
downgrade check), in `transport.rs` (`Tcp::connect_until`, `Target::session`, `Target::origin_session`), in
`session/http1.rs` (`begin`), in `session/http2.rs` (`begin`), and in `straumr-proxy/src/http.rs`.
`straumr_http_core::WebScheme` exists and has the ports and the transport kind too.

What an unknown scheme does differs by site:

- `RequestPolicy::route`, `Tcp`, `Target::session`: `InvalidRequest::Scheme`.
- `H2Engine::begin`: anything but `https` is sent as `http`.
- `Target::resolve`: `DialError::Local(InvalidInput)` when there is no port, with the comment "Both schemes
  that get here have one".

`Target::session` checks the scheme and then calls `origin_session`, which checks it once more.

None of this is reachable wrongly through the client, since admission comes first. `Target` and `OriginHost`
are public, though, so a connector can be handed any scheme.

Repair: `OriginHost` parses the scheme once and gives `WebScheme` and a port that cannot be missing. The
matches become exhaustive, and the odd error in `resolve` goes away.

Enforce: by the type. A textlint on `scheme() ==|!=` holds the rest.

## HTTP-048 - Where name lookups and root loading run is decided by what other crates enable

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`offload::run` picks its thread pool by Cargo feature and not by driver: with `blocking` on it is the
`blocking` crate's pool, otherwise `tokio::task::spawn_blocking`. `straumr-proxy` and `straumr-ws` turn
`straumr-http/blocking` on unconditionally. So adding either of them to a Tokio-only application moves the
lookups and the root loading of its unchanged `Client::tokio` to other threads:

- The pool's size then comes from the environment variable `BLOCKING_MAX_THREADS`, read by the `blocking`
  crate, with 500 as its default and as the fallback for a value that does not parse. Tokio's
  `max_blocking_threads` no longer counts.
- A panic in the work is raised again in the caller with one pool and becomes an `io::Error` with the other.
- The pool is shared with every `Body::reader` of the process, which holds a thread for as long as its read
  blocks, and with the proxy's lookups. Enough stalled uploads delay all name lookups, see HTTP-052.

`Driver::default()` changes with the same feature: `Tokio` alone, `Blocking` as soon as somebody else enables
`blocking`. Tokio code that relies on the default would get sockets on the async-io reactor. In this
workspace only one test uses it.

Nothing in the README names `BLOCKING_MAX_THREADS` or says that the pool is shared.

Repair: pass the `Driver` or `Home` to `offload::run`. Remove `Default` from `Driver`. Document the pool.

Enforce: the first two by signature. An all-features test that a Tokio client offloads into its own runtime
holds the behaviour.

## HTTP-049 - `Duration::MAX`, `None` and "no timer" are three spellings of off

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

For one pair of settings: `ping_interval` is `Option<NonZeroDuration>`, where `None` and `MAX` both mean off.
`tcp_keepalive` is `Option<Duration>` with the same double, `ping_timeout` a bare `Duration`, and
`IdlePool::timeout` a `NonZeroDuration`. The rule for `MAX` is applied to the keepalive in `Client::acquire`,
in the WebSocket dialer, and once more in `socket::connect::prepare`.

Byte limits have three spellings as well: `WireBytes` for `wire_limit`, `DecodedBytes` for
`Request::decoded_limit`, `BufferedBytes` for `buffered_body`, but a bare `u64` for `Config::body_limit`,
which is the default of `decoded_limit`.

Repair: one `Limit` type for times in `straumr-time` whose only "off" is a variant. `Config::body_limit:
DecodedBytes`, or better the name `decoded_limit` in both places.

Enforce: by the types.

## HTTP-050 - An invariant that breaks does not say which one

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`Error::invariant()` has no argument and no source. Sixteen sites use it: the poisoned pool lock, an origin
missing from the pool (twice), an exchange that ends without a head or an error, a poisoned body buffer (twice), a decoder limit that was refused, an identity coding, a lost decoder state, a second
head, a `feed` that takes nothing, two states of a forward proxy, an unexpected client event, a missing
`ResponseEnd`, and an outstanding probe. The operator reads "the HTTP client broke an invariant of its own"
in all of them. The kind is documented as "A bug here", so the one thing that it is for is a bug report,
and the report cannot say where. No event is sent either.

The sites that wrap a cause (`not_begun`, `send`) are fine: they have a source.

Repair: `Error::invariant(Invariant::...)`, a plain enum as the source, or the caller's
`std::panic::Location` through `#[track_caller]`. Report it as an `Error` level event: today no event of the
client has that level.

Enforce: by the signature.

## HTTP-051 - `Inadmissible` throws the reason away

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`RedirectPolicy::next` admits the next request and maps any failure to
`RedirectStep::Refused(RedirectRefusal::Inadmissible)`. What is lost is exact: `InvalidRequest::UrlCredentials`,
`SchemePolicy`, `PinnedAddress`, `LimitKind::UrlBytes`, `RequestFields` and others. The rustdoc of the variant
lists the possibilities, so the caller can only guess. Raising a limit helps in one case and is wrong in
another.

Repair: keep the `Error` beside the refusal, on `Response`, or make the variant carry the
`InvalidRequest` or the `LimitKind`. Both are `Copy`, as `RedirectRefusal` is.

Enforce: by the type.

## HTTP-052 - A lookup that waits on this side looks like a slow resolver

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`socket::Waits` was made to tell whether a dial was waiting for this side (`Wait::Local`, a place in the
lookup queue), for the resolver or for the peer. The proxy uses it. `Target::resolve` and `Target::dial`, the
crate's own direct route, pass `Waits::default()`, which ignores the news.

So if 16 lookups hang in the system's resolver, which has no timeout and keeps its permit until it returns,
every later request of the process fails with `ConnectTimeout` and "looking up the host". There is no source
and no event. The operator looks at DNS for a host whose name was never asked for. The same goes for a full
`blocking` pool (HTTP-048).

Repair: hear the `Waits` in `Target::phase` and give the timeout a source, for instance
`DialError::Local` with "no place for a lookup". Report an event when a permit is not there at once.

Enforce: a test with a one-permit `DnsPool`, as `lookup_budget_is_shared_and_bypassed_for_loopback` has, that
goes through the client and checks the source.

## HTTP-053 - A connection that fails while idle tells nobody why

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

If nothing is under way when a pooled connection ends in an error, the pump puts the error into the `Bin`,
which only drops it, and reports `HttpConnectionRetired { reason: Failure }`. That covers a TLS alert, bytes
that nobody asked for on an HTTP/1.1 connection, a protocol violation of an HTTP/2 peer, and a reset. For
HTTP/1.1 the second is the sign of response smuggling or of a broken server, and it is exactly the case in
which no request exists that could carry the error.

A request that was queued gets it as the source of `ConnectionClosed`. An idle connection has none.

Repair: give `Retirement::Failure` what failed, as an enum of the `ErrorKind` classes with the peer's numeric
code. `HttpTlsFailed` and `ProxyRouteFailed` show that the diagnostics crate allows that much.

Enforce: a test with an observer, in a test binary of its own as `straumr-tls/tests/diagnostics.rs` has.

## HTTP-054 - The async client has no `send_within`

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`BlockingClient::send_within` ends a request at a caller's `Cutoff` and keeps the error whole: kind, stage,
`dispatch`, `unprocessed`. The Tokio client has the machinery (`Client::send_until` is async and private), but
the README and the guide send its users to `Cutoff::race`. That drops the request from outside, and with it
everything that is known about whether it was sent. A Tokio caller with an outer deadline cannot decide on a
retry, which is what `docs/timeouts-and-errors.md` tells them to use `unprocessed()` for.

Repair: make `send_until` public under the same name on both.

Enforce: not needed once it exists.

## HTTP-055 - The same class of failure is told with a cause at one place and without at the next

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

- `HttpDialFailed` has no field. It is sent at one place, `DialTicket::failed`, which holds the `Error`.
  `HttpTlsFailed` has the `io::ErrorKind`, `ProxyRouteFailed` a whole enum.
- `HttpGoAway` has no code, although `h2::ErrorCode` is a number and the module says that events can include
  "numeric protocol codes".
- `HttpPingTimeout` is a warning. The other timeouts (connect, head, idle, total) are no event at all.
  Neither is a request that is refused for `PoolFull`, the first thing to look for when a client is slow under
  load.
- `HttpRedirect` is sent for a redirect that is followed. One that is refused, which is the unusual one, is
  not reported.
- `HttpConnectionRetired` has no counterpart for a connection that was opened, so reuse cannot be computed
  from the events. An HTTP/2 client that is served by a fallback to HTTP/1.1 is not told either.
- `HttpTlsFailed` is sent for a session that could not be built, with `certificate: false`, and for a
  handshake that failed. It is not sent for one that the deadline ended, and does not say whether it was the
  proxy's or the origin's.

Repair: one method of this crate that turns an `Error` into its event, called where a request's failure is
settled (`Hop::failure`) and where a connection ends. Then every kind has one level and one form.

Enforce: an exhaustive `match` over `ErrorKind` in that method, and a textlint in the shape of
`diagnostic-facade-owner` that keeps `report!(..Http..)` in the owning file.

## HTTP-056 - Which bad bodies are reported depends on the coding and on the fault

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`HttpDecodeRejected` is sent at three places in `decode.rs`: trailing data after Brotli, trailing data after
zstd, and a zstd session that makes no progress. It is not sent for a corrupt gzip, Brotli or zstd stream, for
one that ends early, or for anything wrong with gzip, trailing data included. `Decoded::poll_read` is the one
place that every decoding error passes, and it reports nothing.

Repair: report there, once, with the coding and the `DecodeError` variant as fields. Remove the three.

Enforce: extend `only_a_complete_stream_in_a_complete_body_ends_well` with an observer count, or make `fault`
the only maker of such an error and report in it.

## HTTP-057 - The reason `PoolDropped` stands for several different events

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

The idle limit, `IdlePool::max_per_host`, uses it, so nothing shows that the limit is too low for the load. In `session.rs` it is also the reason of a pump that ends
with `Ok(())` while the connection is still open, and it is given for each eviction made to find room for
another origin or host. The last has an event only in the case of a whole origin (`HttpOriginsEvicted`, whose
`count` is always 1). A client whose `connections` or `max_connections_per_host` is too low evicts on every
request, and the log says that the pool was dropped.

Repair: `IdleLimit`, `EvictedForHost`, `EvictedForClient`, `PoolDropped`. Drop the constant `count`.

Enforce: `drain(reason)` already asks for one; `Drop for Entry` is where the reason is lost, so an
`Entry::retire(self, reason)` that the pool has to call.

## HTTP-058 - The lock order is prose in two files, for some of the locks

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`session/slots.rs` and `session/waiting.rs` both say "pool, slots, capacity, waiting". Not named there are
`Place::stage` and `Progress::record`, which are taken inside the capacity's lock, `LastWord`, which `next`,
`fail` and `close` take inside it too, and the lock of `Bin`. Many comments beside the code explain that a
waker, an error or a reader may not be dropped under a lock, and the code follows them everywhere I looked.
Nothing but review keeps it so: one reordered `drop` compiles and passes most tests.

Repair: a small `Ranked<T, const RANK: u8>` around `Mutex` that asserts in debug builds, through a
thread-local, that ranks only rise. The same thread-local answers "is any of our locks held?", which can be
asserted in `Calls::drop`, `Cause::drop` and `Guarded::drop`, where foreign code runs.

Enforce: that is the enforcement. A textlint can keep a bare `Mutex<` out of `client/` and `session/`.

## HTTP-059 - Whether an upload is complete is recorded twice

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`Progress` says of its `record` "One lock: facts from two moments could together say something that never was
so". Beside it is `upload_complete: AtomicBool`, public in the crate, written in `Progress::complete` after the
record and set directly in `Exchange::new`. For a request without a body the two disagree from the beginning:
the flag is true before the head has gone, while `dispatch` is not yet `Sent`. That is intended and explained
at the write, not at the field, whose name says something else.

Repair: a field of `Record`, with `complete` and `no_body` as its only writers, and a reader method for
`Response::upload_complete`.

Enforce: by privacy.

## HTTP-060 - Every blocking connection is a thread

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`Home::Thread` spawns one system thread for each connection, also for idle ones and for each single-use one,
so with `idle_pool: None` every request makes a thread. The default limit is 256 connections. That bounds it,
and `LocalKind::Thread` reports a failure. What is missing is a word about it: neither the README nor the
rustdoc of `BlockingClient`, `ClientLimits::connections` or `IdlePool` says that a pooled connection costs a
thread with the default stack. All threads have the same name, `straumr-http`, and without the number of SHR-005 a
stack dump of a stuck process does not show which is which.

Repair: document it, put the connection number into the thread's name, and consider one driver thread for all
connections of a blocking client. The pump is a future already, so a shared executor needs only `Home` to
change; readers of the caller run elsewhere already if they come through `Body::reader`.

Enforce: the shared driver by a test that counts threads.

## HTTP-061 - The memory of a client is bounded per connection only

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

Nothing gives the product. With the defaults and a fast peer: the HTTP/2 connection window may grow to
16 MiB, 256 connections, so 4 GiB of response data that callers have not read. That needs many slow readers
at once. `docs/security.md` gives the bound per connection. No setting bounds the sum, and a server program
that uses the client as a backend has no single number to set.

Repair: document the product. If a limit is wanted, a semaphore of bytes shared by the pumps, taken before a
window is raised (`adaptive_window`), costs nothing in the normal case.

Enforce: for the documentation, no.

## HTTP-062 - HTTP client tests wait for real time

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`tests/driver.rs` has `T = 70 ms` and sleeps for one to three of it in about a dozen places, some to let a
timer be armed and some to let the client notice something. `until` spins for up to 5 s and returns without a
word when the condition never came, so the test then fails somewhere else, if at all. The clock is injectable
and half of the file uses it.

Where the sleep stands for "the pump has seen this", there is no hook for it: nothing tells a test that a
connection has become idle or has left. The connection number of SHR-005 with an opened and a retired event would
be that hook.

Repair: `until` should panic with what it waited for. Move the deadline tests to the hand clock.

Enforce: a textlint on `thread::sleep` in the tests of this crate, with a marker for the exceptions, as
`no-kernel-timeouts` has.

## HTTP-063 - One `cfg` is written more than twenty times in the HTTP client's `lib.rs`

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`all(feature = "high-level-client", any(feature = "blocking", feature = "tokio"))` stands before nearly every
item, and `any(feature = "blocking", feature = "tokio")` before the rest. One item with the wrong one compiles
in the sweeps and is missing for somebody. The two dimensions are "is there a driver" and "is there a client".

Without a driver the crate builds and is empty but for the re-export of `straumr_tls`. A caller who turns the
defaults off and forgets a driver learns that from "cannot find `Client`".

Repair: two private modules, `driver` and `client`, each with one `cfg`, re-exported by two lines. Each item
states nothing. A `compile_error!` for `high-level-client` without a driver, which no valid setup has.

Enforce: by the structure; a textlint can count the predicate.

## HTTP-064 - A failed load of the configured roots is kept for the life of an HTTP `TlsPolicy`

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*A failed load of the roots is kept for the life of the policy.*

`TlsPolicy::configured_roots` in `crates/straumr-http/src/tls.rs` caches the result, "or its
error", for the policy and all its clones. An error that passes, such as too many open files at
the first connection, makes every later connection of that client fail until the process
restarts. It is documented and still an odd choice for a long-running client.

The default policy also loads at the first connection and not at startup, so a typo in
`SSL_CERT_FILE` shows only then. `TlsPolicy::configured()` exists for that and is optional.

Repair: cache only success, or try again after an error that is not `NotFound` or
`InvalidData`.

Enforce: by a test with a loader that fails once.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

- **42. A failed load of the configured roots is kept for the life of an HTTP `TlsPolicy`** (`configured_roots` in `straumr-http/src/tls.rs`). It
  is documented. A bundle that is being replaced at the first request makes that client useless until it is
  rebuilt, where straumr-proxy keeps a failed read of its settings for 30 s. Outside this scope. [5]

## HTTP-065 - Smaller findings in the HTTP client

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

- **`Settings` and the forward proxy.** `Config::validate` promises that settings are checked "for HTTP/1.1 and
  HTTP/2 alike", and `Protocol::Http2` with a forward proxy is refused with `InvalidRequest::Route` only after
  the connection is made (`session::spawn`). `Transport` could make the pair unrepresentable: an enum of
  `Origin { protocol }` and `Forward { proxy }`. The rustdoc of `Transport::forward` spends a paragraph on
  how to take that field out safely, which would go too.
- **`ErrorKind::Invalid` for a connector's mistake.** The same `Route` error is about the connector and not
  about the request, yet `Invalid` says "The request or the configuration cannot be used".
- **`Response::hop.stage`** is cloned into each response and is always `None` there.
- **`Drop` of `Slot` and `Slots::claim`** walk every held connection and take each one's lock, while the pool's
  lock is held. With 256 connections that is cheap; `ClientLimits::connections` has no upper bound.
- **`NOTICE`** describes borrowed code that is not in the published package, whose licence texts are. That is
  allowed by `scripts/check_workspace.py` and the file says so. If `tests/peer.js` is the last of it, replacing
  that file removes a notice, two licence files and a borrowed line.
- **The Windows rearm timer** in `socket/reactor.rs` reads `Instant::now()` directly. It is a workaround for
  the reactor and not a timeout, so it is right to ignore the client's clock. `notes/structural.md` has when it
  can go.

## HTTP-066 - `DEFAULT_UPLOAD_TIMEOUT` is one constant for two meanings

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`blocking::Config::body_timeout`
is the time for the *whole* body. `web::Config::upload_timeout` is the time for each
16 KiB. Both take their default from it (`lib.rs`), so whoever tunes one moves the
other. The reverse of duplication, with the same result. Fix: two constants, or the
literals in the two `Default` impls. Enforcement: none that is worth it; a test on the
defaults (see SHR-031) would show the coupling.

## HTTP-067 - `ACCEPT_RETRY` is also the default of the poller's retry, and other server defaults are spelled twice

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*`ACCEPT_RETRY` is also the default of `web::blocking::Server::poll_retry`.*

`ACCEPT_RETRY` is also the default of `web::blocking::Server::poll_retry`, a retry of
the poller and of deferred dispatch that has nothing to do with accepting. Same fix as HTTP-066.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*The thread and worker defaults.*

`worker_idle_timeout` is `Duration::from_secs(10)` in
`web/runtime.rs`, in `web/blocking.rs` and in `Threads::default` (`web/sync.rs`). Still
equal. One constant; the web hunter may have it as well.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*`16 KiB`.*

`16 KiB` is `exchange::BLOCK`, one owner in the code, but the figure is written out in
the rustdoc of `TransportConfig`, `web::Config` and `session_output`, in
`docs/timeouts-and-errors.md`, and in tests as `16384`, `16 * 1024` and `16 << 10`
(`tests/failures.rs`, `tests/web_alloc.rs`, `tests/filter.rs`). Tests cannot see a
`pub(crate)` constant. If the block is part of the contract, as the docs treat it, make it a
public constant, and docs and tests can name it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*Defaults spelled at more than one site.*

- Ten seconds for an idle worker: `Threads::default`, `blocking::Server::new`,
  `runtime::Server::new`, and the rustdoc "Idle threads end after ten seconds".
- 256 workers: `Workers::default`, the rustdoc of `App::max_workers`, that of
  `Reply::into_reader` ("256 of them") and `docs/security.md`. `Admission` has another
  256, which a comment on `Workers` has to explain is unrelated.
- `poll_retry` defaults to `crate::ACCEPT_RETRY`, so the accept backoff cannot be tuned
  without moving the poller's. The poller's tests use the same constant.
- 16 KiB (`exchange::BLOCK`) in prose: `lib.rs` (`write_timeout`), `web/blocking.rs`
  (`session_output`), `drive.rs` (three times), `mail.rs`, `docs/`. 1 MiB (`KEPT`) in
  `drive.rs`, `docs/security.md` and `docs/timeouts-and-errors.md`. 64 causes
  (`DEEPEST`) in the rustdoc of `Session`. 128 KiB (`2 * OUTPUT`) in `docs/security.md`.
- `tests/web_alloc.rs` has `const BLOCK: usize = 16 * 1024`, "a block of a response, as
  the server reads and writes one". The real one is `pub(crate)`. If the server's
  shrinks, the counters see no block at all, and the reuse test passes for nothing.

A test cannot import a private constant, so that copy needs a check instead: assert that
the first reply does allocate one block of that size. The defaults can be held by a named
constant each. Prose about a value is best worded without it where the value is not a
contract ("a block").

## HTTP-068 - Nothing answers what the tunables of the server are

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Nothing answers "what are the tunables of the server".*

They are in
`TransportConfig`, `ExchangeConfig`, `HeadTimeouts`, `Admission`, `TcpOptions`
(`lib.rs`), `blocking::Config`, `web::Config`, and as bare fields on the two web servers
(`worker_idle_timeout`, `poll_retry`, `session_output`, `listener`). Half of the defaults
are named constants at the top of `lib.rs`, the others are literals inside `Default`
impls. `docs/timeouts-and-errors.md` is the closest to a list, and `README.md` calls it
"every timeout and its default". Fact: that is not so. Missing are `worker_idle_timeout`,
`poll_retry`, `Admission::accept_retry` as a row (it is only an aside),
`accept_poll_interval`, `disconnect_poll_interval` and `linger_bytes`.

Besides these there are internal polling and pause intervals that only a reader of the code
finds: `time::retry` 1 ms, `stub` 50 ms, `endpoint::SAMPLE` 100 ms, `PACE` 10 ms,
`web/park.rs` 100 ms, `web/outbox.rs` 1 ms, `web/sync.rs` 50 ms, `web/drive.rs` 1 ms,
`PROBE_READS` 16, `DISCARD_BLOCK` 4096. Together they decide how fast a stop is noticed.
Fix: one module `limits.rs`/`tuning.rs` for all named constants and defaults of the
crate. Enforce: exactly as `tls-limits-owner` does, a textlint that forbids
`const X: Duration` outside that file.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*No answer to "what are the tunables", and the page that claims to be one is short.*

The README says that `docs/timeouts-and-errors.md` has "every timeout and its default".
Its server table lacks:

- `Server::worker_idle_timeout` (10 s), on both web servers.
- `blocking::Server::poll_retry` (25 ms).
- `App::request_timeout`, the only budget on a handler, on Tokio.
- The read timeout of a `blocking::Stream` (`READ_TIMEOUT`, a day).
- The values of `Admission::accept_retry` (25 ms) and `accept_poll_interval` (5 ms).

The settings themselves are in six places: `TransportConfig`, `ExchangeConfig`,
`Admission`, `web::Config`, the public fields of two `Server` types, and methods on `App`
(`max_workers`, `request_timeout`, `compress`). `max_workers` is on the app and
`worker_idle_timeout` on the server, though both are about the same threads.

Constants that are defined once, where they were first needed, and that nobody could
find or set:

| Constant | Where | Value |
|---|---|---|
| `KEPT` | `h2.rs` | 1 MiB of cancelled uploads per connection |
| `OUTPUT`, `ROUNDS` | `h2.rs` | 64 KiB, 32 |
| `KEEP` | `compress.rs` | 2 encoders per codec per thread, a few hundred KiB each |
| `PATIENCE`, `PAUSE` | `local.rs` | 1 s, 2 ms |
| `PAUSE` in `pause()` | `park.rs` | 100 ms |
| `Vec::with_capacity(1024)` | `park.rs`, epoll and kqueue each | events per wait |
| `[0; 512]` and `cap.min(512)` | `drive::drive` | first read of a head |
| `Crowd::MOST`, `EMPTY` | `blocking.rs`, `chunks.rs` | 32 |
| `DEEPEST` | inside `Failure::is_behind`, `outbox.rs` | 64 |
| `pairs.len() >= 16`, `8192` | `multipart.rs` | parameters of a field, bytes per read |

Not all of these should be settings. They should be in one `web/limits.rs`, as the TLS
engines have theirs.

Enforcement: yes, and the precedent is `tls-limits-owner` in `brokkr.toml`, whose pattern
can be repeated for `src/web/**`. For the docs table, a test or script that lists the
public `Duration` fields of the config types and requires each name on the page.

## HTTP-069 - `accept_poll_interval` and the branches for neither Unix nor Windows do nothing

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*`Admission::accept_poll_interval` is a public setting that no supported platform reads.*

Its one use, in `Listen::accept_loop`, is behind `#[cfg(not(any(unix, windows)))]`. The Tokio
listener never looks at it. On Linux, macOS and Windows a caller sets it and nothing says
that it is ignored. See HTTP-069 for why the branch itself is dead.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*The branches for neither Unix nor Windows.*

`Listen::accept_loop` (polling, with
`accept_poll_interval`), `retryable_accept` (`false`), and about ten `#[cfg(any(unix, windows))]`
around everything else, in this scope alone. What tells me it is dead: `blocking/endpoint.rs`
and `tls/stream.rs` use `rustix::event` and `straumr_time::sockets` without any such `cfg`,
the server needs a thread for each connection, no sweep in `brokkr.toml` and no workflow
builds such a target, and `docs/` names none. What is left would be WASI, which has no
threads by default. Remove the branches, the setting (HTTP-069) and the `cfg`s, and say
`compile_error!` for the rest, which is the enforcement.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*`Admission::accept_poll_interval` does nothing on any supported system.*

It is read once, in `accept_loop`, under `#[cfg(not(any(unix, windows)))]`. Its rustdoc
says "on drivers without a readiness poller", which reads like a property of a driver a
Unix user might have. Tokio ignores it as well. The same `cfg` carries a UDP `Bell` in
`park.rs`. No sweep in `brokkr.toml` compiles such a target, `docs/security.md` lists none
as tested beyond "WebAssembly", and the crate needs threads, sockets and `poll`, so I
doubt that one exists where it runs. What tells me it is dead is the `cfg`. What I did not
do is try to compile it.

Direction: remove the field, the loop and the UDP bell, and refuse such a target with a
`compile_error!`.

## HTTP-070 - No configuration of the servers is validated

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*No configuration is validated.*

`straumr_http::Config` has `validate()` and names the
setting at fault (`InvalidSetting`). The server has only two checks on
`cancel_on_disconnect`, in four call sites: `validate_simple` from `serve`,
from `serve_connection` and from `Stub::start_with_retention`, and a second rule
written out in `serve_with_context`. Neither error has a type or an accessor, only a
sentence. Everything else is accepted and fails on each connection:
  - `write_timeout` zero: no reply can be sent, and each connection ends with a timeout
    that is reported as if the client had been slow.
  - `HeadTimeouts::head` zero, `handshake_timeout` zero, `body_timeout` zero: every
    request, handshake or upload is refused, and the client gets the blame (408).
  - `connection_timeout: Some(ZERO)`: the queue silently has no capacity
    (`AdmissionQueue::new`) and every connection ends at once.

  For some, zero has a documented meaning (`linger_timeout`, `max_pending`,
  `max_connections`), which is a reason to have the others checked. `Server::bind(addr,
  config)` has both in its hand and returns `io::Result`, but the refusal comes from `serve`,
  after the port has been opened.
  Fix: `Config::validate() -> Result<(), InvalidSetting>` for all three server kinds,
  called by `bind`/`from_listener` and by each `serve`. Or use `NonZeroDuration`, which
  the crate already has for three intervals, so that zero cannot be written. The second is
  the enforcement.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*No configuration of the web servers is validated.*

`blocking::Config` has `validate_simple`, `straumr_http::Config` has `validate`.
`web::blocking::Server::serve` and `web::runtime::Server::run` check only that there is a
listener. What a typo does instead:

- `silence: Duration::ZERO`: every asynchronous reply breaks off after its head.
- `write_timeout: Duration::ZERO`: every reply fails, reported as the client's timeout.
- `App::max_workers(0)`: every synchronous route on Tokio, and on HTTP/2, is a 503 that
  nobody reports (finding HTTP-102).
- `heartbeat` over half of `silence`, and `session_output` under 16 KiB: changed without
  a word. Both are documented, neither is visible at run time.
- `Http2::limits`: three values that the caller can set are replaced in `Conn::new`. The
  rustdoc says so. The type could: a server-side wrapper without those three.
- An empty listener list on Tokio says "invalid listener range", the same as an
  overflowing `Server::listener`. The blocking server says "the server needs at least one
  listener".

Direction: `Config::validate() -> Result<(), ConfigError>` called by both `serve`s, with
`NonZeroDuration` for what may not be zero, as `heartbeat` and `poll_retry` have.

Enforcement: by type for the zeros, by one table-driven test for the rest.

## HTTP-071 - The two web servers have different TCP defaults and only one says why not

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`web::runtime::Server::new` installs `TcpOptions::RUNTIME` (60 s, 90 s).
`web::blocking::Server` has `None`, `None` for the same `web::Config`. `server.config = web::Config::default()`,
or any configuration built from that, silently drops the keepalive on the Tokio server too,
since its defaults are applied in `new` and not in the type. A dead peer of an idle upgraded
session is noticed on one server and kept on the other for as long as the session is quiet.
Documented in the table, but no reason is given anywhere. Decide one default. A test on
`Default` can hold it.

## HTTP-072 - A listener that dies says so only after the drain

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*A fatal accept error is told only after the drain, up to 30 s later.*

In
`Listen::serve` the error of `accept` is put aside, then come `stop.shutdown()`,
`stop.drained()`, and only then is it returned. Meanwhile the only event is
`ServerStopping { forced: false }`, the one of an orderly stop. The Tokio `run` does the
same. An operator sees a server that has stopped for no reason, and with a long
`drain_timeout` (`Duration::MAX` is allowed) or a session that stays, never hears why.
Fix: an event `ServerAcceptFailed { listener, kind }` and a `ListenerEvent` of that name at the
moment it happens. Hold it with a test in `tests/failures.rs`.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

In `web/runtime.rs`, `Server::run` leaves its loop with `break Err(e)` on an accept error
that is not retryable. It then reports `ServerStopping { forced: false }`, the event of an
ordinary stop, waits up to `drain_timeout` (30 s by default, for ever with
`Duration::MAX`), and only then returns the error. `Listen::serve` in
`blocking/listener.rs` does the same with `accept`'s result. Until then nobody is told
that the server has stopped accepting, or why. One failing listener of several also ends
all of them.

Direction: an event with the listener and the error at the moment of the `break`.

## HTTP-073 - Which listener it was is lost

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`accept_loop` returns the bare `io::Error` of
`bound.accept()`. A server on port 80, on 443 and on a Unix socket says "Bad file descriptor" and
no more. The index is in the variable `source` at that very line. The same in the Tokio
loop, and for `bound.prepare()?`.

## HTTP-074 - `ServerFailed` omits whose failure it was

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`ListenerEvent::Failure` has a
`FailureCause`, which `reference/error-model.md` calls the fact that is decided first hand.
`ListenerEvent::diagnostic` drops it and gives `phase` and `kind`. By the crate's own
argument (header of `failure.rs`) neither of these tells the client's connection from the
application's database. So with diagnostics alone nobody can count application failures, and
no level can be chosen (SHR-004: a client that left should be Debug, `Application` and
`Internal` Warn or Error). Fix: a payload-free `ServerCause` in the diagnostics crate, the
way `ServerPhase` is already shared.

## HTTP-075 - Two channels with different contents

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`docs/timeouts-and-errors.md` promises
that every `ListenerEvent` is also a diagnostic. The reverse does not hold and is not said:
an application that uses `with_events` never hears of `ServerPollWaitFailed`,
`ServerPollRegistrationFailed`, `ServerPollWorkerSpawnFailed`, `ServerEvicted`,
`ServerStopping` or `ServerDrained`. The first three are failures of its server. They
bypass `EventSink` and call `report!` themselves (`blocking/listener.rs`, `web/park.rs`).
Fix: everything goes through `EventSink::emit`. Enforce: textlint, `report!` in
`crates/straumr-server/src` only in `events.rs` and `stub.rs`.

## HTTP-076 - `ServerPollWaitFailed` means two opposite things

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

From `web/park.rs` it is a fault
that is retried. From `Listen::accept_loop` it is one that ends the server. The payload
(`kind`) is the same. See BUG-041 for the policy behind it.

## HTTP-077 - Significant things in the server that nobody reports

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

  - The first event that is dropped because the channel is full. There is a counter, but
    whoever does not poll it never learns that the log has gaps.
  - The end of a streak of accept failures. `AcceptRetry` is told once per streak, so
    after it an operator cannot tell a server that has recovered from one that has been
    deaf for an hour.
  - The start: which listeners, plain or TLS. `ServerAccepted` numbers a listener that no
    event has introduced.
  - An identity that has expired or is about to. `Identity::self_signed` lasts a year, its
    doc says that a process that lives longer has to renew it, and neither `Acceptor::new`
    nor a handshake says anything once that is overdue. As far as I read,
    `tls::Identity::new` does not look at the validity either. The clients see it, the server
    does not.

## HTTP-078 - `blocking::serve_connection` cannot say whom it serves

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

Its events carry the id zero,
listener zero and `Peer::InProcess`, whatever the socket is. With an accept loop of one's own, and
the one `EventSink` that its doc recommends for all of its connections, no event can be
assigned to a connection. `web::serve_connection` takes a `ContextInfo` for that. Fix:
take `ContextInfo`'s first three fields here too.

## HTTP-079 - The server's lists of its own error types are kept by hand and disagree

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*`Kept::told` and `Shown` are two lists of "our" error types, kept by hand. Fact: they differ.*

`Kept::told` and `Shown` are two lists of "our" error types, kept by hand. Fact: they differ. (`failure.rs`)

| Payload | `Shown` (full `Debug`) | `Kept::told` (survives sharing) |
|---|---|---|
| `BodyError`, `Cancelled`, `UsageError`, `Http2Error`, `ResetCause`, `NoPlace`, `NoWorker`, `tls::Error`, `Expired` | yes | yes |
| `PeerError`, `HandoffRefused`, `BufferedFinalRequired`, `Silent`, `IdentityError` | yes | no |
| `CutShort`, `WireTimeout` | no | no |
| TLS's `TransportError`, `straumr_time`'s `Over`, an `io::Error` in an `io::Error` (from `time::of_stream`) | no | no |

  What follows:
  - `Debug` of a failure below TLS, or of a timeout that ended a stream, shows a kind and
    nothing more, although every part of it is ours and follows rule 6 of the error model.
  - `&str` payloads of our own ("HTTP parser requested input without space", "unexpected HTTP
    head state", "the TLS handshake is not complete") are hidden the same way. These are
    invariants whose text is all there is.
  - Latent: a shared `CutShort` comes back as `Kept`, and `cut_short()` is false for it, so
    the server's own cut would be reported as a failure. The same goes for a `Cancelled` below
    TLS, which `time::cancelled` no longer finds. I found no path that shares either: a
    `CutShort` needs a connection that reads a head, and `blame` replaces the error once
    the connection is over. So it rests on the order of calls. The test
    `a_kept_error_is_recognised_the_same_whoever_holds_it` has six of the types and none
    of these.

  Fix: one trait or one enum `Ours` with "how to copy it" and "may be shown", implemented
  beside each type, and both functions ask that. Enforce: a macro that makes both lists
  from one, and the family test that already lists all public error types.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*The list of "our" errors is kept in two places that disagree.*

`Shown` (the redaction rule for `Debug`) and `Kept::told` (what keeps its payload when an
error is shared) in `failure.rs` each enumerate the crate's payload types. `Shown` knows
`PeerError`, `HandoffRefused`, `Silent`, `IdentityError` and `Kept`. `told` has none of
these. And neither knows `outbox::Failure`, the private payload of every error from a
parked session whose output failed. So the event for "a peer took nothing for the write
timeout" prints as `Error { kind: TimedOut }`, although the type is ours, has a sentence
and redacts its own cause.

Enforcement: yes. A private trait `Ours` implemented by each payload type, or one macro
table that both read. Today a new payload type compiles and is wrong in both.

## HTTP-080 - "The peer is gone" is three lists of `io::ErrorKind`, and they differ

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

  - `Driver::admitted` in `blocking.rs`: `ConnectionReset`, `ConnectionAborted`, `TimedOut`.
  - `failure::departed`: `BrokenPipe`, `ConnectionAborted`, `ConnectionReset`,
    `NotConnected`, and `UnexpectedEof`.
  - `failure::stands`: the first four of these.

  So an upload whose read says `NotConnected`, `BrokenPipe`, or something like "no route to
  host" still runs the application's handler and then tries to send a reply, where a reset
  ends the connection. Whether that is wanted for some of them is said nowhere.
  Fix: one function `is_gone(kind)` in `failure.rs`, with named exceptions at each caller.
  Enforce: textlint on `ErrorKind::NotConnected` outside `failure.rs`, with
  `Endpoint::end` as the one exception.

## HTTP-081 - `Driver::admitted` takes an error back out of an `Arc` with `expect`

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Arc::into_inner(e).expect("nobody
was told of it")` in `Driver::admitted` holds only because `collect` has made the `Arc` a few lines
before. If `collect` returned the `io::Error` and `BodyError` were made after the check,
there would be nothing to expect.

## HTTP-082 - Three private markers mean "a time ran out"

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Expired` (`time.rs`), `WireTimeout`
(`tls/stream.rs`) and `Over` (`straumr-time`), and `handshake_error` translates the second to the
first. Each has its reason, but which one a new wait should use can only be learnt by
reading all three. One table in the header of `time.rs` would do. No enforcement.

## HTTP-083 - `Router` and `App` panic on a bad route without naming it

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*The mirror: aborts on input of a caller.*

  - `Router::insert` panics on a bad pattern with "invalid route pattern" and "empty route
    parameter name", and `App` with "duplicate route" and "invalid rest capture". None
    names the pattern or the method, there is no `# Panics` in the rustdoc, and no
    `#[track_caller]`, so the location is a line in `router.rs`. An application that registers fifty
    routes at startup is told that one of them is wrong. Routes can also come from a
    configuration file. Fix: `try_insert -> Result<_, RouteError { pattern, reason }>`, and
    the panicking form over it with `track_caller`. `clippy::missing_panics_doc` would hold
    the documentation.
  - `/:id/:id` is accepted, and one of the two values is out of reach by name.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `App::route` panics on a bad pattern or a duplicate route, with
  "invalid route pattern" and no pattern in it. The input is the program's own, so a panic
  is right. The message should name the pattern: it is what the caller typed, not a
  client's secret.

## HTTP-084 - What `Stub` keeps to itself

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

The panic message in `Drop` says how many calls were
unmatched and the method of the first, but not that it says nothing of the target on purpose. The target is
what a test author needs. If rule 6 is the reason, point to `Stub::calls()` in the message.
And `Drop` waits with `stop.wait(Duration::MAX)`: a rule's closure that hangs makes the test
hang without a word about what it waits for. The condition for "all is well" is written twice,
in `verified` and in `Drop`.

## HTTP-085 - One bad listener ends all

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

Whatever is not on the list in `retryable_accept` ends the
accept loop, and with it every other listener of the server. An allow-list is a choice
that fails hard on whatever a system adds: Linux documents `EPERM` for `accept` when a
firewall forbids the connection, which is about one peer. Turn it around: only `EBADF`,
`EINVAL`, `ENOTSOCK` and the like end a listener, anything else backs off, and a
listener that has ended leaves the others alone and is an event. The existing test
`linux_retries_pending_errors_and_resource_pressure` has the place for it. The Winsock
codes there are bare numbers with no names; `windows-sys` is only a dev-dependency, so
comment each one or pin them in a Windows test.

## HTTP-086 - The accept loop, admission and drain exist twice

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Listen::accept_loop` and
`web::runtime::Server::run` share the data structures (`AdmissionQueue`, `Places`,
`AcceptBackoff`) and each write the policy around them: expire, evict, compute the next
wait from three sources, number a peer, admit or queue or reject, count, report, stop,
drain, cut. `reject` is the same function twice, with the two counters in
`ShutdownHandle` and in `AdmissionStats`. Differences visible now:
  - The blocking one runs up to one accept for each listener per turn, the Tokio one
    rotates. Both are fair, by separate code.
  - A blocking `serve` returns the number of survivors, the Tokio one returns `()` and
    tells it to diagnostics alone.

  The project has a sans-IO rule for protocols, and this is the same case: an
  `AdmissionCore` with "what happened" in, "what to do" out, and two thin drivers. That is
  a real rewrite, and the one that would pay most in this scope: findings HTTP-072, HTTP-073, HTTP-077, BUG-041
  and HTTP-085 each have to be fixed twice without it. Enforced by structure.

## HTTP-087 - "Cutting a handshake short is no failure" is decided twice

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

"Cutting a handshake short is no failure" is decided twice, with the same comment, in
`Server::serve_with_context` (`slot.stopping() || failed.cut_short()`) and in
`web/blocking.rs` (`phase != Handshake || !cut`). Both swallow *every* handshake failure
once a stop has begun, also a wrong ALPN list or `Failed::internal`. `Conn::blame` and
`settle` have been built to tell exactly that apart for heads. Move it to `Slot::failure`
or `Failed`, and let `stands` decide.

## HTTP-088 - `Router` has two policies behind a `bool`

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`insert` replaces a duplicate in silence and
takes `*rest` for a literal. `insert_app` panics on the one and captures the other. A
caller who moves from `Router` to `App` meets both. `Router` is public and used by nobody
but `App` and tests. There is no compatibility to keep, so give it the rules of `App`.

## HTTP-089 - The server treats Android as Linux in one place and not in another

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`retryable_accept` treats Android as Linux.
`TcpOptions::set` asks for `target_os = "linux"` alone, so `user_timeout_floor` does nothing on
Android, without a word, and the kernel has the option.

## HTTP-090 - `ShutdownHandle` has a public `Default`

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`ShutdownHandle` has a public `Default` (derived, and needed by `Events`). A handle
that belongs to no server compiles, and `shutdown()` on it does nothing and says nothing.
Fix: `pub(crate) fn detached()` in place of the derive.

## HTTP-091 - `Acceptor::set_identity` builds under the write lock

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

It holds the `RwLock` while it
builds three configurations and checks the signer. `Acceptor::connection` waits for that lock
in `read()`, on the connection's thread or, on Tokio, on the executor's. The comment there says
that building must not hold up a swap; here the swap holds up everybody who builds. The lock is
needed only so that two swaps do not lose each other's change. Fix: a `Mutex` for the
writers, build, then a short write.

## HTTP-092 - The server's defaults permit a lot of collected body at once

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`collection_limit` 1 MiB for 256 connections, with
a thread each. That is a documented product, but nobody multiplies it for the reader. A sentence
at `blocking::Config`.

## HTTP-093 - `Context::wait` wakes 200 times a second for each waiting handler

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Context::wait` wakes 200 times a second for each waiting handler, also when there is
nothing to look for. `disconnect_poll_interval` (5 ms) caps each `recv_timeout`,
whether or not `cancel_on_disconnect` is on. Off is the default, and then only a stop or an
abort can come, for which every other wait here takes 100 ms (`SAMPLE`,
`read_slice`). With 256 connections in a queue, which is what the module's own example is for,
that is some fifty thousand wake-ups a second for nothing. Fix: use `read_slice` if there
is no monitor. A test with a counting clock can hold it.

## HTTP-094 - `Debug` of a `ListenerEvent` prints the peer's address

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

prints the peer's IP address, which is personal data in many places, while the diagnostics omit it. The
rustdoc of `ListenerEvent` should say so, since the README's example is one step from
logging the whole event.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `ListenerEvent`'s `Debug` prints the client's address (`Peer`). The process-wide events
  leave it out on purpose. Whoever logs the first with `{event:?}` logs personal data.
  Worth a sentence in the rustdoc.

## HTTP-095 - `allow` stands in the server where the house rule is `expect`

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`docs/lints.md` says "`expect` rather than
`allow`". In scope: `Origin` and `Source::Unix` (`cfg_attr(not(feature = "web"),
allow(dead_code))`, no reason), `Endpoint::fd` and `Endpoint::poll_fd`
(`allow(dead_code, reason)`), `Router::resolve` (`allow(clippy::result_large_err)`, no
reason). The first two can be `expect` as they are. The textlint
`tls-no-allow-dead-code` has the pattern already and only covers `straumr-tls`.
Extend its `paths` to `crates/*/src/**`.

## HTTP-096 - The scale tests print and hardly check

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`scale_idle` and `scale_idle_blocking` are
there to say "what idle connections cost", and print RSS and threads without a bound, so a
thread for each idle connection would pass. They are `#[ignore]`, and no workflow and no
step of `reference/releasing.md` runs them. The command in the first one's `ignore` text
matches the second as well, if the filter goes by substring. Either assert (threads far
below the number of connections) and add them to the release steps, or make them benches
beside `http-idle`, which already measures an idle fixture.

## HTTP-097 - `wake_pair` needs a loopback interface on Windows

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`wake_pair` needs a loopback interface on Windows, and says so by failing `serve`
with the bare error of a bind or connect. It does try IPv6. Add what it was for.

## HTTP-098 - Socket settings that a host ignores without saying so

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`user_timeout_floor` off Linux, `keepalive` on Unix
sockets, a keepalive above 32767 s. All are in the rustdoc, none is told at run time. See SHR-011
and HTTP-089.

## HTTP-099 - A certificate whose key is in a device cannot be rotated

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Acceptor::with_config` takes a `HandshakeSigner` by way of `tls::Identity`, and its
rustdoc recommends that. `set_identity` takes the server's own `Identity`, which can only come from
PEM or DER: there is `From<Identity> for tls::Identity` and nothing the other way.
A stapled OCSP response cannot be renewed either: `set_identity` drops it, and there is no
`set_config`. For a server that runs longer than its certificate that means a restart.
Fix: `Acceptor::set_config(&ServerConfig)`, or `set_identity(impl Into<tls::Identity>)`.

## HTTP-100 - `README.md` lists the parts of `blocking::Config` as `transport`, `exchange` and `collection_limit`

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

It also has `admission`, `body_timeout`, `cancel_on_disconnect` and
`disconnect_poll_interval`.

## HTTP-101 - Every server test has a harness and patience of its own

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Each integration test has a harness of its own.*

`threads.rs`, `concurrency.rs`,
`disconnect.rs`, `tls.rs`, `http2.rs`, `making_room.rs` and `failures.rs` each have a
`start` or `serve` with a `Running` that stops a server, a `head` that reads to the empty line,
and their own `TIME` (3 s, 5 s, 8 s, 10 s for the same "it should have happened by now") and
`SHORT` (75, 100, 150, 200 ms). A slow host needs these changed one by one. Many of the
sleeps wait to show that something does *not* happen, which SHR-014 would replace. Move
`Running`, the reader and the two times to one `tests/support` module. A textlint for
`const TIME: Duration` in `tests/*.rs` holds it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*The same server under test is built five times.*

`Running` with `addr`, `stop`, `join`, an `ended()` that polls with a 5 ms sleep, and a
`start` or `start_with` are in `tls.rs`, `http2.rs`, `making_room.rs`, `threads.rs` and
`concurrency.rs`. `everywhere` with its panic collection is in `http2.rs` and
`making_room.rs`, nearly word for word. `enum Kind` is in three. The patience for "it
never happens" is `TIME` = 3 s, 5 s, 8 s or 10 s or `LONG` = 5 s or 10 s, and `SHORT` is
75, 100, 150 or 200 ms, by file. The bound of `ended()` is a literal 2 s in `tls.rs` and
`threads.rs`, and `TIME` in `concurrency.rs`.

Direction: `tests/support/` in this crate (as `straumr-ws` has one), or `Running` in
`straumr-test-support`, with one `PATIENCE` that a slow machine can raise in one place.

Enforcement: a textlint against `const TIME: Duration` and `struct Running` in
`crates/straumr-server/tests/*.rs`.

## HTTP-102 - Running out of capacity is silent on every path

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

These all answer 503, or refuse a stream, and report nothing to the `EventSink` or
to `straumr-diagnostics`:

- `Workers::run` in `sync.rs`: no permit under `App::max_workers`, so
  `return unavailable()`.
- `Offload::admit` in `sync.rs`: `NoWorker(None)`. `drive::furnish` maps that to
  `Unsent::Busy` with `map_err(|_| ...)`, and `stand_in` makes the 503.
- `sync::admitted`: reports only `NoPlace::NoThread`. `NoPlace::Full` and
  `NoPlace::TimedOut` pass without a word.
- `collected_route`: `if parallel.is_full() { return unavailable(); }`.
- `launch` in `sync.rs`: the `Err(_) => unavailable()` arm ("No worker ever ran it").
- `h2::Conn::request`: `self.places() >= self.max_streams` resets with
  `REFUSED_STREAM`. The neighbouring `Event::Rejected` arm does report its refusals.

Admission has `ListenerEvent::Rejected` and a counter (`AdmissionStats::rejected`)
for the same class of event one layer down. Here there is no event and no counter,
so an operator who sees 503s cannot tell `max_workers` from a `Concurrency` queue
from the application's own 503. `Reply::error()` is `None` too, on purpose, so a
logging layer cannot tell either.

Direction: one `ListenerEvent::Refused { id, peer, listener, limit }`, with an enum for
the limit (workers, concurrency full, concurrency timed out, streams), and a counter
beside `rejected`. Give `Reply` an accessor like `timed_out()` for it.

Enforcement: yes, by type. Make `unavailable()` take the reason and the `Whose`, and
make it the only constructor of a 503 in the crate. A textlint on
`SERVICE_UNAVAILABLE` in `src/web/**`, with one owner file, keeps it so. Four sites
spell it today: finding HTTP-104.

## HTTP-103 - "The system has no thread to give" has six policies

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

| Where | Report | What happens |
|---|---|---|
| `Listen::admit` (`blocking/listener.rs`) | `Failure`, `Phase::Spawn`, `Internal` | drops the peer, stalls the accept loop for `accept_retry` |
| `Poller::submit` (`park.rs`) | diagnostic only, `ServerPollWorkerSpawnFailed` | backlog, tried again after `poll_retry` |
| `Poller::call` (`park.rs`) | the same | hands it to the watcher, which tries at once |
| `sync::launch`, `Offload::admit` | `Failure`, `Phase::Spawn` | 503 |
| `Borrowed::poll_feed` (`web/blocking.rs`) | `BodyError::NoThread`, so `Failure` in `Phase::Body` | 503 |
| `Shared::keep` (`concurrency.rs`) | only if it came through `sync::admitted` | 503 |

The last row loses a failure. A handler that uses `limit.acquire().await?` goes through
`From<NoPlace> for Reply`, or through `From<io::Error> for Reply`, and both call
`sync::unavailable()` and drop the error. The comment on that impl says "nothing has
failed", which is untrue for `NoThread`. The host is out of threads, and nobody is
told. The rustdoc example of `Concurrency::acquire` is exactly this shape. `Kept::told`
keeps the payload only for it to be thrown away here.

The first event is in the bounded channel, the second only in the process-wide
diagnostics, so a consumer of `with_events` never hears that the poller cannot get a
thread.

Direction: report in `Threads::reserve`, which is where all but the first ask. Give
it a `Whose` (or a "none") and let it emit one event. The response policy can stay
different per caller; the report should not.

Enforcement: partly. If `reserve` reports, no caller can forget. That it stays the only
way to a thread can be held by a textlint on `spawn_named` with its three owners.

## HTTP-104 - Four constructors of the 503

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`sync::unavailable()`, `Unsent::stand_in` (`drive.rs`), `App::request_timeout`
(`runtime.rs`, with `.close()`), and `BodyError::status` for `NoThread`. They already
differ: the one in `stand_in` is `decorate`d explicitly since it is made after the
app, the one of `request_timeout` closes the connection. None offers a `Retry-After`, and
a caller has no place to add one: the choice is made in four places and exposed in
none.

Enforcement: the same as in HTTP-102.

## HTTP-105 - `ContextInfo::wait_stop` polls every 50 ms

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

On Tokio (`self.shutdown.is_some()`), `ContextInfo::wait_stop` in `sync.rs` loops over
`thread::sleep(50 ms)`. `Reply::events` tells its producers to use exactly this between
events, so each open event stream of a synchronous producer wakes a thread twenty times a
second for nothing. The step is a literal. The crate's named interval for looking for a
stop is `TransportConfig::read_slice`, which is configurable and 100 ms.

There is no need for a step: `block_on` of an `or` between `watch::Receiver::wait_for`
and the token's `Condvar` side, or one stop type for both servers (finding HTTP-106), waits
once.

## HTTP-106 - Two mechanisms for one stop

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`ContextInfo` has `shutdown: Option<watch::Receiver<bool>>` for Tokio and
`stop: Option<StopToken>` for the blocking server, and `stopping()` and `wait_stop()` or
them together. Application code that wants to await a stop has to know which server it
is on, since `StopToken` has no future. The comment in `wait_stop` ("A caller can supply
both kinds") exists only because of the two fields.

Direction: one `StopToken` with `stopping()`, `wait(timeout)` and an async `stopped()`.

## HTTP-107 - `ContextInfo::clocks` is overwritten without a word

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

It is a public field of a struct that the caller of both `serve_connection`s fills in.
`drive::drive` begins with `info.clocks = cfg.transport.clocks`. So a caller who sets
the clocks there gets the ones of the `Config`, and nothing documents that. The rustdoc
says only "The connection clocks, also used for handler deadlines".

Direction: make it a method, or let the driver own it. A private field with a getter
makes the wrong spelling impossible.

## HTTP-108 - The time rules of a body exist two or three times each

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- **Silence and heartbeat of a source**: `Socket::pull` (`drive.rs`), `Runs::source`
  for the Tokio `Socket` (`runtime.rs`) and `Runs::source` for `Page` (`h2/job.rs`).
  Each computes `Deadline::after(clock(), cfg.silence)`, filters `cfg.beat()` by
  `reader.beats()`, keeps a tick, calls `reader.beat()` and checks the deadline again
  after a ready poll. I found no difference in outcome, but the `drive.rs` test
  "a late heartbeat is still silence" covers one of the three.
- **16 KiB of upload progress per `upload_timeout`**: `UploadPump` (`exchange.rs`) with
  `window`/`full`/`progress`, and `Mail::deliver`/`read_deadline` (`h2/mail.rs`) with
  `waited`/`pace`/`progress`. The comment in `Inner` says "HTTP/1.1 counts in the same
  way", which is a promise between two files and nothing more.
- **16 KiB of output per `write_timeout`**: `h2::Stall`, a third copy of the same
  accounting, now for the other direction.

Direction: one sans-I/O `Pace { budget, spent, progress }` with `moved(n)`,
`watch(waiting, now)` and `end()` for the last two bullets (`Stall` is nearly that), and
one `Quiet { end, tick }` state machine with
`poll(now, ready) -> Beat | Silent | WaitUntil` for the first.

Enforcement: by type, once `Config::silence` and `Config::heartbeat` are read only by the
constructor of `Quiet`. A textlint on `\.silence\b` outside of it would do.

## HTTP-109 - The held-back last block is written five times

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

"Once the declared length is on the wire a late error cannot be told, so hold the last
block": `Sink` and the loop in `drive::answer`, `h2::job::answer`, `PipeWriter::join`
with its `left`, and `Chain`/`BodyReader` for the count. `drive::answer` and
`h2::job::answer` as a whole are two versions of one algorithm (hand-off check, head,
`furnish`, `stand_in`, body loop, trailers) over two sinks. They share `furnish`, `pull`,
`expect_eof`, `ended` and `stand_in` already.

They also differ in what they do with trailers on a buffered reply (HTTP/1.1 drops them,
HTTP/2 sends them), which is documented and must stay.

Direction: a body source that yields `Block { bytes, last }` with the length already
checked, consumed by both.

## HTTP-110 - Two goodbyes

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Socket::say_goodbye` in `runtime.rs` and `Conn::say_goodbye` in
`blocking/transport.rs` have the same steps: phase, `Closing::new`, shut the write side,
discard up to `linger_bytes`, `UnexpectedEof` is fine, any other error is a failure of
`Phase::Linger`, and a `LingerLimit` at the end. Only `Closing` is shared. The special
cases already sit in different places: an evicted connection is handled at the top of
one, and after the fact by `close()` in the other.

## HTTP-111 - Two implementations of the wake-up socket

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Bell` in `park.rs` and `AcceptWake` in `blocking/listener.rs`: a datagram pair on Unix, a
TCP pair on Windows, non-blocking, `send_wakeup`, and a drain loop of 64 reads into a
64-byte buffer. `wake_pair` and `send_wakeup` are shared, the rest is not.

Direction: `Bell` in `blocking/endpoint.rs`, used by both.

## HTTP-112 - Opening a TLS connection on Tokio is written twice

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

The closure in `Server::encrypted` (`runtime.rs`) and the `Tls` arm of `Accepted::open`
(`runtime/listener.rs`): `accept_any`, `Failed::wire`, `handshake.within`,
`end_before_answer`, `Ready { tls: Some(info) }`. The next thing that has to be done to a
fresh stream will be done to one of them. `end_before_answer` is the kind of call whose
absence nobody notices.

Enforcement: by making `Ready` constructible for TLS only from one function.

## HTTP-113 - The process-wide workers cannot be configured

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Threads::shared()` and the `static WORKERS` inside `Reply::into_reader` are fixed at
their defaults, 10 s idle and 256 at once. They serve everything without a server: both
`serve_connection`s, `App::exchange`, `App::call`, every `Concurrency`, and a reply that
went through no app. The rustdoc points to `Request::set_threads`, but the two
`serve_connection`s overwrite that: `drive` sets `req.threads = Some(threads.clone())`
from `Threads::shared()`, and neither takes a `Threads`. `Concurrency::on` has the
injection point, and it is private and used by one test.

Direction: a `Threads` (and an event sink, and a stop) in one `Driver` or `Host` value
that every `serve_connection` takes.

## HTTP-114 - A file that cannot be read is an error without a file

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Directory::serve` ends with `Err(error) => error.into()`. For a file with the wrong
permissions the operator gets `Failure { phase: Handler, cause: Application }` and
"Permission denied (os error 13)", with no name and nothing to look for. The error model
(rule 6) keeps paths out of errors, with an exception for SFTP. Something has to give:
the raw path is the client's own, so its length and the coding tried (`.gz` sibling or
the file itself) can be told at least, and an accessor on the reply can hold the rest,
as errors elsewhere do.

## HTTP-115 - Failures around the Unix socket path are swallowed

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `SocketFile::drop`: `drop(prepare(&self.path))`. A path that stays behind says nothing.
  It happens if the server has given up its privileges after the bind, for one.
- `PathLock::take` returns `None` for "cannot create", "file system has no locks" and
  "somebody has had it for a second" alike, and the caller goes on without. That is the
  documented policy. That it happened is worth a diagnostic, since the race it guards
  against is then open.
- `PathLock::drop` ignores a failed removal of the lock file.

There is no event for any of this in `straumr-diagnostics`.

## HTTP-116 - Refusing any `content-encoding` is a rule nobody wrote down

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`App::dispatch` answers 415 if the header is there at all, before routing. That covers
`content-encoding: identity`, a GET, a path that does not exist (415 instead of 404), and
a handler that wants the encoded bytes, such as a proxy or an object store. The tests
(`reject_bombs_before_admission`) show that it is meant against decompression bombs, but
this crate decompresses nothing. It is not in the rustdoc of `App`, `route` or `Config`,
nor in `docs/`, and cannot be turned off.

Direction: a policy per route or app, `identity` let through, and routing first.

## HTTP-117 - A thread is started under the lock of a `Concurrency`

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Turn::poll` holds `shared.line()` while `shared.keep(&mut line)` calls
`Threads::reserve()`, which may spawn a thread. This is polled on the executor of an
async handler, and everybody else who acquires or gives back a place, on any thread,
waits for that spawn. The comment explains why the two have to be one step. A `kept`
state of "being started" would do that without holding the lock across the call: reserve
first, then lock, and give the reservation back if somebody was faster. `Reserved` was
made for that.

## HTTP-118 - The server's socket is lent and given back by promise

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `Direct::link` is an `Option<Socket<Transport>>` that `exchange` takes and puts back.
  Six sites say `expect("returned by the exchange")`.
- `Socket::stream` in `runtime.rs` is an `Option` for the time after HTTP/2 lets go. Nine
  sites say `expect(HELD)`.
- `furnish` takes `reply.offload.take().expect("set by Next::run")`, a promise between
  `drive.rs` and `app.rs`.
- `Source` can be in four states, and `reader()`, `launch()`, `work()`, `drain()` and
  `launch_empty()` each have an `unreachable!` for the ones that must not be there.
- `Exec::advance` and the future it polls talk through a `ParkCell`: whoever returns
  `Pending` has to have left an `Ask`, or means "only wake me". Nothing checks that. The
  failure mode is a connection that sleeps on.

All of these hold as far as I could follow them. They are held by the order of calls. A
violation is a panic in the middle of a connection, or a hang.

Direction: for the first two, states in the type (`Idle(Link)`, `Lent(Lease)`), with the
operations only on the first. For `Source`, separate `Unstarted` and `Started`.

Enforcement: `brokkr.toml` has the precedent, `tls-engine-no-expect-set`, which forbids
`expect("... set ...")` in the TLS engines for just this reason. The same rule fits
`src/web/**` once these are gone.

## HTTP-119 - The ids of two servers collide

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

Every server counts its connections from one, and the blocking server its listeners from
zero with no counterpart to `runtime::Server::listener`. Sharing one `App` between
servers is supported and in the README. Their `ServerFailed { id, listener }` cannot be
told apart in the process-wide diagnostics, and neither can `req.info.id` in the app's own
log.

Direction: one process-wide counter for ids, or a server number in `Whose`. The offset
for listeners on both servers.

## HTTP-120 - The diagnostics of the web layer have no test of their own

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

I found no test that names `ServerEvicted`, `ServerRequestTimeout`,
`ServerPollRegistrationFailed`, `ServerPollWaitFailed` or `ServerPollWorkerSpawnFailed`.
The observers in
`tests/runtime.rs` and `tests/conformance.rs` are there for panics and failures.

## HTTP-121 - `Sys::wait` takes an `Option` that is always `Some`

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`timeout: Option<Duration>` in all three backends of `park.rs`. The one production
caller passes `Some(timeout)`, and so do the tests. Beside it, the kqueue backend caps
the time at `MAX_WAIT` itself, and the other two get their cap from `timespec`. `plan`
has already capped it for all three.

## HTTP-122 - The same list of eight systems three times in `park.rs`

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

The `cfg` of the kqueue module, the negated one of `fallback`, and the one of the alias.
The comment says that a gap or an overlap fails to compile, which is true, and only on
the target concerned, and none of the BSDs is compiled here. So this copy has a reason
and a weak guard. `cfg_select!`, or a `build.rs` that sets one `cfg` (which
`build-scripts-set-no-rustc-env` does not forbid), makes it one list.

## HTTP-123 - The entity tag of a file on disk is its device, inode and time

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`local_tag` in `files.rs` formats `dev-ino-len-mtime-nsec` into the `ETag`. Two
consequences on hosts that differ:

- Replicas behind one address, a container whose overlay gives new numbers, or a volume
  mounted again give other tags for the same bytes, and every client downloads anew. That
  is silent. `open_release` is the documented way out, but `open` does not mention it.
- It tells every client the inode and device numbers. Little, but not something a static
  file server has to say.

On Windows the tag has creation time, write time and size. A replacement that keeps all
three, as an unpacked archive can, is the same tag for other bytes.

Direction: hash the fields (that settles the second point), and say in `open`'s rustdoc
what `open_release` is for.

## HTTP-124 - The two `bind`s for Unix sockets share their code and copy their contract

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`runtime::Local` and `blocking::Server::bind_unix` have the same nine lines of rustdoc
about the parent directory, the lock file and the error kinds, with the lock's name and
the wait of one second in them (`.NAME.straumr-lock` and `PATIENCE` in `local.rs`). A doc
link to one place would do. The lock file itself is written beside the socket, in a
directory that must be the server's own, so it is where it should be.

## HTTP-125 - Smaller findings in the web layer

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `reference/error-model.md` says that the driver takes the mark of an expired budget off
  "whatever a stream returns (`time::of_stream`)". On Tokio only `Inlet::poll_stream` does.
  `Socket::write`, the flush, the shutdown in `say_goodbye`, and `poll_write` and
  `poll_flush` of the HTTP/2 `Line` do not. I found no path on which that changes an
  answer, since only reads lead to a 408, but the document says more than the code does.
- `sync::Workers` changes its limit through an atomic with `Relaxed`, while
  `App::max_workers` takes `&mut self`. Either the limit is fixed once the app is shared,
  and a plain field, or it can change while serving, and the method could say so with
  `&self`.
- `Session`'s and `Stream`'s rustdoc explain the order of failures of a parked session
  in prose that only the tests in `threads.rs` hold. That is fine, but it is one of the
  places where a table in `reference/` would be easier to keep true.
- `multipart::Limits` (50 MiB a part, 52 MiB in all) works beside the `BodyLimit` of the
  route, and the smaller wins without either knowing. `total` has no use unless the route
  is wider.
- `Preferences`, `EntityTag` and the range parser are each the only implementation of
  their rule in the workspace as far as I saw, and `cors::preflight` and `multipart` use
  the core's `is_token` and `list_members`. `forwarded.rs` is the exception.

## HTTP-126 - The rule for the idle timeout exists in four versions

*From `ws`; paths relative to `crates/straumr-ws/`.*

How far the idle timeout has to exceed the ping interval on the blocking driver:

| Where | Rule |
|---|---|
| `Keepalive::with_idle_timeout` | round trip, "add" the read timeout |
| `src/blocking.rs`, Timeouts | read timeout, write timeout "more than once even", and the answer |
| `README.md` | read timeout, the write timeout, a round trip |
| `docs/timeouts-and-errors.md` | read timeout, "write timeout(s)", a round trip |

The first is the one at the setter, and it leaves out the write timeout. Whoever follows it can lose a healthy
connection whose peer was slow to take a message. Nothing compares the two settings either: an idle timeout below
the ping interval is accepted, so the Ping never goes out and every quiet peer is dropped. See HTTP-129 for the
version in which the rule need not be explained.

## HTTP-127 - The limit on the late search is stated as fixed in one driver

*From `ws`; paths relative to `crates/straumr-ws/`.*

The end of the module text in `src/blocking.rs` says "in at most 1024 reads and 1 MiB". `src/tokio.rs` has the
same sentence with "by default". The allowance is `Limits::close_search`, and 1024 is that divided by
`SEARCH_READ`, so with another allowance the first is false. The memory section of `src/tokio.rs` says "at
most 64 KiB of queued messages" where `Limits::send_ahead` decides. Link the setting and leave the number to it.

## HTTP-128 - The WebSocket crate's tunables have no list

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-129 - A keepalive on the blocking driver does nothing until three other things are set

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Keepalive::with_ping_interval(30 s)` in a `ClientHandshake` given to `blocking::dial` is accepted and never
fires: `Stream` starts with `read_timeout: None`, and timers run only between reads. The same goes for the idle
timeout, the message timeout of 60 s that protects memory, and the close timeout of 5 s. Everything "on by default"
is off by default there. It is documented, in the module text, the README, the guide and on `dial`, which is
four places for a trap that the code could close.

The driver has all it needs. For a stream that can wait with a clock (`TimedSocket`, `dial::blocking::Stream`,
whatever has `straumr_time::Waits`) one read could be bounded by the earlier of the stream's own timeout and
`Connection::next_deadline`, tick, and go on. Then a `Keepalive` works by itself, a Ping is late by nothing, and
the rule of HTTP-126 shrinks to "above the ping interval plus a round trip". Only a bare `Read + Write` would keep today's
terms. That is a real change of the blocking pump, and the right one. Enforced by: a test in which the only
thing set is the keepalive.

## HTTP-130 - A WebSocket opening has a time limit only where it is asked for

*From `ws`; paths relative to `crates/straumr-ws/`.*

Default for the opening handshake in the family: server 10 s, `Dialer` 30 s, HTTP client 10 s, proxy 9 s. In this
crate `accept`, `accept_with`, `connect` and `connect_with`, in both drivers, have none. The Tokio ones say so
at `accept`. The blocking `accept`, the shortest way to a server and the one the module text shows, does not say it
on its own page, nor does the client in `connect`. A silent peer keeps the thread.

Move: make the deadline a parameter of the plain functions (`Duration::MAX` or `Cutoff` for never) and drop the
`_until` pair, so that nobody gets the unbounded one by choosing the shorter name. Enforced by: the signature.

## HTTP-131 - WebSocket defaults have no name, and are restated

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-132 - A wrong WebSocket limit is clamped, or refused without a reason

*From `ws`; paths relative to `crates/straumr-ws/`.*

`with_max_frame(0)` becomes 125 and `with_input_buffer(1 << 30)` becomes 1 MiB, in silence. The `try_with_` twins
return `Option`, so the caller learns that a value was refused and not the bounds. straumr-http-core has only
`try_with_`, and its `InvalidLimit` names the limit, the value and the range. straumr-http validates at build. Three
crates, three answers to a limit that is out of range. Move: use
`InvalidLimit` or its like here and drop the clamping forms. Enforced by: only one form existing.

## HTTP-133 - A refusal that straumr-http can read is a protocol error here

*From `ws`; paths relative to `crates/straumr-ws/`.*

`straumr-http` reads HTTP/1.1 response heads of 64 KiB, and this client 16 KiB for all heads of the opening together,
with no setting. A server or CDN that answers the upgrade with a 401 or 403 and a large
`Content-Security-Policy` or many cookies gives `Error::Refused` with its status below that size and
`ResponseRejected::HeadTooLarge` above it, which is reported as "the server's answer breaks the rules". The number
of interim responses differs as well: the HTTP client counts them, this one only their bytes.

On the server side, `ServerHandshake::from_http` holds the retained text to `MAX_HEAD` whatever head the HTTP
server in front was configured to take. Move: a `max_head` in `Limits`, read by both sides, and passed to
`UpgradeHeadScan`. Enforced by: nothing mechanical for the relation between the two crates. A family test could
send one head of 20 KiB through both clients.

## HTTP-134 - The WebSocket client offers what its own server refuses

*From `ws`; paths relative to `crates/straumr-ws/`.*

`AcceptPolicy::check` never sees more than 64 subprotocols, since a longer offer is `InvalidProtocol`.
`ClientHandshake::with_protocols` takes any number. The same with the head: `write_request` has no upper
size, and the server stops at 16 KiB. The client could refuse both with a `ConfigError` before it dials.
`with_protocols` also differs between the two ends in what it refuses: the client's a repeated name, the server's not.

## HTTP-135 - 125, 123 and what follows from them

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-136 - The vocabulary of the WebSocket handshake is spelled at every site

*From `ws`; paths relative to `crates/straumr-ws/`.*

`13`, `websocket`, `upgrade` and the five `sec-websocket-` names are literals in `client/request.rs`,
`client/verify.rs`, `server/request.rs`, `server/policy.rs`, `server/acceptor.rs`, `upgrade.rs`, `grammar.rs` and
`error.rs`. The version alone is written by the client, checked by the server, advertised in two 426 answers and
printed in an error. `grammar::reserved` compares the first 14 bytes with `sec-websocket-`, a number that
follows from the string beside it.

They cannot diverge by a protocol change. They can by a typo in a branch that compares and never matches, and the
compiler would not say so. Move: a `fields.rs` with constants, or a small enum with `for_name` as
`ReservedHeader` in straumr-http-core has, so that a match over it is exhaustive. Enforced by: a text rule for
`"sec-websocket-` in `src/` outside that file.

## HTTP-137 - Two writers for a 101 and two for a 426

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-138 - WebSocket code writes status numbers where there are names

*From `ws`; paths relative to `crates/straumr-ws/`.*

`status == 101`, `status != 101` in `client/verify.rs` and `status == 426` in `server/acceptor.rs`, with
`status::SWITCHING_PROTOCOLS` and `UPGRADE_REQUIRED` used two lines or one file away.

## HTTP-139 - "HTTP/1.1 101" text and the errors of the dialer

*From `ws`; paths relative to `crates/straumr-ws/`.*

`DialError` and `Error` both write "the server answered {} instead of 101" and "the server's answer breaks the
rules". One wraps what the other says, and a third variant pair will drift. A `Display` helper on `Refusal` would own the first.

## HTTP-140 - Copies in the tests, the fuzzer and the Autobahn scripts of `straumr-ws`

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-141 - Significant WebSocket events that are silent

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-142 - The observer runs under the WebSocket connection's lock

*From `ws`; paths relative to `crates/straumr-ws/`.*

On Tokio every `report!` of the engine happens inside `drive`, with the `Mutex` of a split connection held. The
contract that an observer "must not call back into straumr" covers it. What it does not say is that a slow log
sink holds up the other half, and that a panic in a logger is caught in `drive` and ends the WebSocket. Collect the
event in the turn and report it after the unlock, as is done for wakers. Enforced by: a test whose
observer looks at the other half.

## HTTP-143 - Which rule the URL or the head broke is thrown away

*From `ws`; paths relative to `crates/straumr-ws/`.*

Rule 6 of `reference/error-model.md` says that errors "say which field broke which rule". `UrlError::InvalidUrl` stands
for an empty host, user info, a fragment, a bad port, a stray `%`, a space, a non-ASCII byte and a host like
`127.1`, and its text is "invalid WebSocket URL". Whoever pasted `wss://user:pw@host/` gets no hint that credentials
belong in a header, though `WsUrl::parse` documents just that.

`head::request_error` and `response_error` map every other `PeerError` of straumr-http-core to `MalformedHead` and
drop it: a bare LF, a folded line, a space before a colon and a bad method are one. `HeadTooLarge` covers too many
fields and says "byte budget". The `PeerError` has a sentence for each and quotes nobody. Move: carry it as the source
(`MalformedHead(PeerError)`), and split `InvalidUrl`. Enforced by: the variants.

## HTTP-144 - A closure for entropy may return any `WsError`, and which one arrives depends on when

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Dialer::with_entropy`, `Connection::try_client_with_entropy` and their relatives take
`Fn(&mut [u8]) -> Result<(), WsError>`. A source can return `OutputFull`. What it returns is passed on while the
connection is made (`MaskGen::from_source`), and replaced by `RandomUnavailable`, or `ReplyMaskUnavailable`, when it
fails on a refill (`next_key` gives `None`). The `getrandom` error, which has a code, is dropped in both cases, and
straumr-http keeps it. The text "could not obtain masking keys" is also used where it was the nonce. Move: an
entropy error of its own with an optional source. Enforced by: the closure's type.

## HTTP-145 - Three ways to give a time to `straumr-ws`, by driver

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-146 - The seeded generator lives in production for tests

*From `ws`; paths relative to `crates/straumr-ws/`.*

`MaskGen::Derived`, a counter mode over SHA-1, is reached through the public `Connection::client_with_seed` and
`ClientHandshake::connection_with_seed`. In this repository only tests, doc examples and the fuzzer use them. The
rustdoc spends a paragraph on warning callers off a fixed seed, with examples that use one. The entropy closure does
the same job since it exists: a test passes one that counts. And as the larger variant of the enum it lies
inline in every `Connection`, servers included, whose size a test holds under 512 bytes.

These are public items, so no caller here proves nothing. The argument is that `try_client_with_entropy` replaces
them. Move: remove the variant and both functions, and give the tests a small deterministic closure in `common`. Enforced
by: their absence.

## HTTP-147 - The clock and the stream are called with the WebSocket connection locked

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Core` is locked for the whole of `drive`, while `stream.poll_*`, `clock.now`, `clock.sleep_until`, polls of sleeps and
their drops run in it. All of that is code of the caller, the lock is a `std::sync::Mutex`, and a clock that looks at the
connection deadlocks. The rule against it is prose in three places (`Dialer::with_clock`,
`from_upgraded_with_clock`, and a comment on `Turn`). Wakers were moved out of the lock with care, and the
panicking cases are handled and tested, so this is a judgement and not an oversight.

What can be structural: `clock.now()` can be read before the lock is taken, and replaced sleeps can be collected and
dropped behind it, as the panic path already does with `timer`. That leaves the polls, which cannot leave.
Enforced by: a test clock that takes the other half's lock in `now` and in the drop of its sleep.

## HTTP-148 - The lock order of the WebSocket driver is a comment

*From `ws`; paths relative to `crates/straumr-ws/`.*

"Locks are taken in one order, connection then wakers" on `drive`, with `Wakers::forget` and `fire` relying on not
holding the first. Correct as read. If `Wakers::lock` took the `MutexGuard` of the core or a token for "not in a poll", the
order would be checked. Worth it only if this code is touched again.

## HTTP-149 - After a split nobody can see the counters that floods are judged by

*From `ws`; paths relative to `crates/straumr-ws/`.*

Peers can send empty fragments and Pings without end. The engine bounds memory and leaves the rate to the caller, for whom
`Stats` has counters "for metrics and rate limiting" and two ratios "that flag an abusive peer". They are reached
through `connection()`. `WebSocket::split` gives `RecvHalf` and `SendHalf`, and neither has `connection`, `stats`,
`limits` or `state`, nor is there a way to join the halves again. `split` is what the module text advises for every
server that sends much. The stream's `tls_peer` and `handshake` are out of reach as well.

Move: `RecvHalf::stats`, `state` and `with_stream`, and `reunite`. Enforced by: nothing but a test. Consider beside it a budget
in the engine for control frames and empty fragments, as the HTTP/2 engine has with `control_budget`. Today a
peer that sends whole empty fragments is stopped by the message timeout alone, and `Duration::MAX` lifts that.

## HTTP-150 - A blocking connection keeps its buffers

*From `ws`; paths relative to `crates/straumr-ws/`.*

The Tokio driver frees idle buffers at each quiet read. `lib.rs` says of `release_memory` that "the async driver does
this by itself", and leaves it to the reader what the blocking one does: nothing. After one message each idle
blocking connection keeps the input buffer that it grew, up to 64 KiB, and up to `retain` for reassembly and
output each. At the least say so in the blocking module. Better, call `release_buffers` when a read times out.

## HTTP-151 - The credentials of a WebSocket opening are not wiped

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Connection` wipes every buffer a message was in, and a test scans freed memory for it. The `Authorization` or `Cookie`
of the opening gets nothing: `ExtraHeader::value`, the clones of `ClientHandshake` that `renewed` and
`opening::connect` make for each attempt, the growing `Vec` in `write_request` that leaves copies behind at each
reallocation, and `ClientOpening::request`, which lives until the opening is over. `straumr-proxy` keeps its credentials
in `Zeroizing`. On the server, `ServerHandshake::buf` can hold a token in the target or in a subprotocol, as its
own `Debug` notes, and the `bytes` in `opening::accept` hold the whole head with its cookies.

`MaskGen` has no `Drop`, so a client that is dropped, and not `wipe`d, leaves its keys. That matters little.

None of it reaches a log. Move: `Zeroizing<Vec<u8>>` for values and heads, with the request sized before it is written.
Enforced by: the scan in `tests/wipe.rs` with a marker in a header.

## HTTP-152 - Code and files of `straumr-ws` that no longer carry anything

*From `ws`; paths relative to `crates/straumr-ws/`.*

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

## HTTP-153 - Smaller findings in `straumr-ws`

*From `ws`; paths relative to `crates/straumr-ws/`.*

- `opening::accept` clones the whole `AcceptPolicy` for each connection, that is every allowed origin, host and
  protocol, only to give it to an `Acceptor`. `Acceptor` could borrow it, or the policy could share its lists.
- `ServerHandshake` holds 64 ranges of two `u16`, 256 bytes, for offers of one or two names.
- `Decision::write_response_with` writes the head, then splices the extra fields in before the last two bytes. With HTTP-137 done it is
  one loop.
- `Upgrade::recover` takes a `Box<dyn Any + Send>` from the HTTP server and finds out at run time whether it is a
  connection. If a route mixes up its states, the error says "expected WebSocket server connection" and
  nothing of what came. A typed `Reply::upgrade` in straumr-server would make the mistake impossible.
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

## HTTP-154 - Two moves that would settle most of the WebSocket findings

*From `ws`; paths relative to `crates/straumr-ws/`.*

Two moves take most of the list with them.

1. **One settings object, checked once.** `Limits`, `Keepalive`, the opening's deadline and head budget and the clock are
   given at four places in three forms, and their relations (frame and message, idle and ping, read timeout and
   keepalive, message and output) are prose. A `Settings` with private fields and a `build` that refuses contradictions,
   taken by `AcceptPolicy`, `ClientHandshake` and `Dialer` alike, answers BUG-045, BUG-046, BUG-048, HTTP-126, HTTP-128, HTTP-130 to HTTP-134 and HTTP-145.
2. **A blocking pump that waits until the engine's next deadline.** Then both drivers have the same contract, the keepalive
   works where it is set, and a page of the blocking module text goes away. That answers HTTP-126 and HTTP-129, and HTTP-150 on the way.
