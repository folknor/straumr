# Hygiene hunt: http-core

Scope: `crates/straumr-http-core`, all of it. From reading at 91a6f8c. Nothing was
built, run or measured. Paths are relative to `crates/straumr-http-core/src/`
unless they name a crate. "Enforce" says what could hold the fixed version.

Read in full: every production file, the crate's docs, manifest and NOTICE.
Read in part: the test modules inside `src/` and the suites under `tests/`
(`common/mod.rs` and `linearity.rs` whole, the others by search). Callers in the
other HTTP crates were read where they use, copy or work around something this
crate owns.

What was looked for and not found is at the end.

---

## 1. Values with more than one owner

### 1.1 The HTTP/2 preface is defined twice, both public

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

### 1.2 HTTP/2's initial values have no names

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
`65_535..=MAX_WINDOW` itself, because the core clamps in silence (see 5.1).

Move: `INITIAL_WINDOW_SIZE` and `INITIAL_HEADER_TABLE_SIZE` beside
`DEFAULT_MAX_FRAME_SIZE`, and `SettingValues::default()` built from the three.
Enforce: a textlint on `\b65_?535\b|\b4096\b` under `src/h2/`, `test_code = "skip"`,
like `tls-record-size-owner`.

### 1.3 The parser's ceilings are copied into the HTTP/2 connection, where they are unwrapped

`limits.rs` owns `HARD_CAP` (16 MiB). `Connection::with_config` writes
`16 * 1024 * 1024` and `65_536` out again and hands the results to four checked
builders with `.unwrap()`. `65_536` is a literal in both builders for field
counts, in the limits test, in `with_config`, in `UpgradeHeadScan::scan_lines`,
and in `straumr-proxy/src/handshake.rs`.

If someone lowers `HARD_CAP`, or the field ceiling, every HTTP/2 connection whose
`max_header_list_size` is over the new value panics in its constructor. The value
comes from the operator (`Http2::limits`). It cannot happen today.

Move: 1.4 removes all four copies. Failing that, `MAX_FIELDS` beside `HARD_CAP`.
Enforce: `unwrap` cannot stay if the constructor used is infallible.

### 1.4 "A budget for a whole head" is worked out four times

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

### 1.5 The HTTP/2 block budgets have to fit the list size, and only the client knows

`max_header_block` (64 KiB) and `max_continuations` (32) bound the same section as
`max_header_list_size`, before it is decoded. If the list size is raised alone, a
head that the setting allows ends the *connection* with `ENHANCE_YOUR_CALM`
(`HeaderBlockTooLarge`), and `is_abuse()` is true, so a gate may count it against
the address.

`straumr-http/src/session/http2.rs` found this out and derives both from the list
size, with its own copies of the core's defaults (`FIELD_BLOCK`,
`SPARE_CONTINUATIONS`) and a comment on why. `straumr-server` passes the caller's
`Config` through (`Http2::limits`, `Conn::new` in `web/h2.rs`). An operator who
sets only `.max_header_list_size(256 * 1024)` gets a server that advertises
256 KiB and drops the connection of a client that sends 100 KiB of fields without
Huffman coding. The docs of `max_header_list_size` promise "answered `431` ... and
the connection goes on".

This is a divergence in fact between the two drivers.

Move: `max_header_block: Option<u32>` and `max_continuations: Option<u32>`,
derived from the list size when unset, as the three budgets that follow
`max_concurrent_streams` already are (`per_stream`). The client's two constants and
its computation then go.
Enforce: a test over list sizes, that a literal block of exactly that list size is
accepted with only that setting changed.

### 1.6 A list limit above 16 MiB is accepted, advertised, and then not kept

`Config::max_header_list_size` takes any `u32` and `send_preface` advertises it.
The request is then parsed with `synthetic_bytes`, capped at 16 MiB. A section
between the two is refused as `Malformed::Http(HeadersTooLarge)`, that is with
`PROTOCOL_ERROR` as malformed, and not with the `431` that the setting documents.
It needs a caller who sets that much, and `max_header_block` as well (see 1.5) or
a section that HPACK compresses well. The list would also hold up to that size
decoded: the doc comment gives the memory cost of every other setting and not of
this one.

Move: cap the setting at what the parser takes. Enforce: 1.4, if the constructor
gives back the effective value.

### 1.7 Default ports, and three enums for the scheme

`scheme.rs` owns `Transport::default_port()`, and `straumr-ws/src/url.rs` uses it.
`same_authority` in `h2/conn/fields.rs` has its own `80`/`443`, and so does
`Scheme::default_port` in `straumr-proxy/src/proxy.rs`. That proxy crate already
uses `WebScheme` and `Transport` in `target.rs`.

Under it are the types. `h2::conn::Scheme { Http, Https }` repeats
`WebScheme::{Http, Https}`, with its own `as_str`, and `map_request` matches the
names itself and does not call `WebScheme::parse`. `straumr-http/src/session/http2.rs`
turns `url.scheme() == "https"` into one and everything else into `Scheme::Http`.
Admission keeps other schemes out before that, but the branch is an else for
"not https" where a refusal was owed.

Move: `RequestParts` and `Event::Request` take `Transport`, or a `Scheme` that has
`From<Transport>` and `transport()`; delete the two port tables.
Enforce: a textlint for `=> 80|=> 443` outside `scheme.rs`.

### 1.8 `100-continue` is recognised in five places

`interpret.rs` (received), `out/request.rs` (`is_continue`, a private helper, used
twice), `h2/conn/outgoing.rs` (spelled again, over the same `list_elements`), and
outside `straumr-ws/src/server/request.rs`. It is written as a literal by
`Request::expect_continue` and by `straumr-http/src/session/http2.rs`. They agree
today. The helper exists; it is private and behind the `client` feature.

Move: `fields::expects_continue(value: &[u8])` beside the other field rules, and a
constant for the token. Enforce: textlint on `"100-continue"`.

### 1.9 The request line and the field line are written by hand in several places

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

### 1.10 Wire codepoints and their names are two lists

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

### 1.11 RFC 3986's character sets are written twice

`build_target` and `is_host_char` in `grammar.rs` each list `sub-delims` and
`unreserved`. `grammar/class.rs` has a table for exactly this purpose with 32 bits
per byte, of which four are used. `h2/conn/priority.rs` lists the `tchar` set again
for its tokens, where `is_tchar(c) || matches!(c, b':' | b'/')` says it, and has an
own `skip_ows` that spells out SP and HTAB.

Move: `SUB_DELIM` and `UNRESERVED` bits in the class table. See 9.3 for the rest
of that table. Enforce: nothing cheap; the tests over all bytes catch divergence.

### 1.12 Doc tables and texts that restate values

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

---

## 2. Values nobody can find, change or trust

### 2.1 There is no place that answers "what are the tunables"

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

### 2.2 `Config` can be written but not read

It has seventeen setters and one getter, `get_max_concurrent_streams`, which is also
the only name in the crate with a `get_` prefix. `Limits` has a getter for each.
So a driver cannot ask what the default is, or what its caller has set:
`straumr-http` copied the defaults (1.5), and `straumr-server` overwrites
`auto_release`, `connect_protocol` and `max_output` without being able to notice
that the caller had set them. It says so in the docs of `Http2::limits` instead.

Move: getters under the setters' names with `with_` on the setters, the shape of
`Limits`. For the three the server owns, a type without them would make the
documentation unnecessary.

### 2.3 The adaptive window can be on and do nothing

`Config::adaptive_window(true)` needs `set_time` before each `feed`. Without it the
window stays where it was and nobody is told: `handle` just finds `self.now` to be
`None`. Both drivers do call it. A caller of the sans-IO engine gets a silent
performance fault.

Move: `feed(bytes, now)`, or `Config` without the switch and
`Connection::adapt(now)`. Then the missing clock does not compile.

---

## 3. Diagnostics

### 3.1 The one event of this crate is reported for the wrong things and not for the right ones

`grammar::field_value_error` is the only `report!` in the crate, with
`HttpHeadRejected`. It is called when a *field value* has a forbidden byte.

Not reported: every other reason a head is refused. Bare LF, bad names, folding,
over-long lines and sections, too many fields, missing or doubled `Host`,
conflicting framing, bad targets and versions. Those are the ones an operator
looks for, the smuggling shapes first of all. HTTP/2 heads are never reported at
all, for a bad value either: `check_value` goes past this function.

Reported although no head was rejected:

- outgoing fields of our own caller, through `check_field_parts`: any
  `Response::header`, `Request::header`, `validate_field`. So `Proxy` configuration
  (`straumr-proxy/src/proxy.rs`), a trailer in `straumr-server/src/web/reply.rs`
  and an extra header in `straumr-ws/src/grammar.rs` report a rejected head when the
  application passed a bad value;
- the public predicate `is_field_value`, which only asks;
- trailers, and `OwnedRequestHead::from_parts`.

It has probably followed the one function that was easy to instrument.

Move: report where a peer's message is refused, in `ServerConn::fail`,
`ClientConn::fail`, the stateless parsers' callers and `Connection::fail` /
`reset_for_peer`, and nowhere in `grammar`. Give the event the reason, a number or
a small enum as `ServerFailed` and the TLS events have; `Event` may carry protocol
codes. Or remove the event: a sans-IO core that returns the error has told its
driver, and `straumr-server` reports `ServerFailed` with the phase. As it is, the
two overlap for a few kinds of fault out of many.
Enforce: a textlint that forbids `straumr_diagnostics` in `src/grammar*` and
`src/fields.rs`; a test with an observer that feeds one input per `PeerError` and
expects one event each, and none for a refused `Response::header`.

### 3.2 The resets and connection ends of HTTP/2 have no event of their own here

Rapid reset, continuation flood, control flood and unread answers end a connection
as abuse (`is_abuse`). The core says it only in the returned error, which is right
for a sans-IO core as long as the drivers report it. The client maps all but one of
them to `ErrorKind::Protocol`. If 3.1 is resolved by moving the event to the
engines, these belong to it.

---

## 4. Errors

### 4.1 A refused outgoing field does not say which field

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

### 4.2 `PeerError` puts several events under one kind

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

### 4.3 The refusal text for the HTTP/2 preface is addressed to the wrong party

`PeerError::message` is "static text safe for a refusal body", and
`Response::from_error` sends it. For `Http2Preface` it is "HTTP/2 connection preface
on an HTTP/1.1 connection: route it to an HTTP/2 engine or answer 505". That is
advice to the programmer, sent to the client. With `HeadErrors::Detailed`, the
default of `straumr-server`, it goes out.

Move: "this server speaks HTTP/1.1 here", and the advice stays in the docs of the
variant, where it is already.

### 4.4 Interim heads over HTTP/2 with a `content-length` get the wrong reason

`check_response` returns `Malformed::Status` for an informational head that has a
`content-length`: "the status is missing or not allowed there". The status is fine.
`Malformed::ContentLength` says "forbidden, invalid, repeated ..." and is what the
sending side (`Section::response`) uses for the same thing. The test
`informational_heads_forbid_content_length` checks only that there is a rejection.

### 4.5 A frame that cannot be written is dropped without a trace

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

### 4.6 Text that is not UTF-8 or not in range becomes an empty string

`Headers::next` (`name`), `method_str`, `target`, `origin`, `HttpDate::as_str`, and
`Span::get` for spans out of range all end in `unwrap_or("")` or `&[]`. Validation
has excluded each case, so this is a bug hidden rather than an error swallowed.
But `method()` on the same bytes uses `expect("validated method token")`. One
policy would do, and an empty `target()` going into a router is the worse of the
two outcomes. `ResponseHead::reason` is different: there the empty string is a
documented answer to a peer's non-UTF-8 text, but the caller cannot tell it from
"no reason".

Move: `debug_assert` in one helper for validated text, used by all of them.

### 4.7 Variants that stand for several mistakes

`UsageError::UpgradeNotOffered` is raised for a 101 that names something the client
did not offer, for `h2c` in a 101, for `h2c` in a 426 that offers nothing, and by a
client's `Request::upgrade("h2c")`, where nobody has offered anything yet. The
message has to list the cases. `InvalidState::IncompleteUpgrade` is used by
`h2::conn::ResponseHead::new` for a 101 or a tunnel on HTTP/2, which is "not on this
protocol" and not "incomplete".

Move: `DeprecatedProtocol` for `h2c`, and a variant for what HTTP/2 does not have.

---

## 5. Policy per call site

### 5.1 Out of range means three things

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

### 5.2 The limits on a head differ by protocol version

The same server, with its defaults, for the same request:

| | HTTP/1.1 | HTTP/2 |
|---|---|---|
| fields | 100 | as many as fit into 16 KiB at 32 bytes each, near 500 |
| one field line | 8 KiB | 16 KiB, the whole list |
| target | 8 KiB | 16 KiB |
| sum of the interim heads (client) | 16 KiB | 16 heads of a full list each |

And `ExchangeConfig::limits` does not reach HTTP/2 except for `max_body`
(`straumr-server/src/web/h2.rs`). An operator who lowers `max_headers` to 30
because the application cannot cope with more has a limit that every client can
step over by negotiating `h2`. `Http2::limits` is a separate setting, and it has no
field count at all.

The parser that enforces them is the same, `map_request` runs `parse_request_head`
with `Limits`. `with_config` builds these so that they never bind.

Move: `Config` takes a field count, or the connection takes the driver's `Limits`
for the parts the two versions share. `max_interim` is already read from
`Limits::new()`, which shows the intent.
Enforce: a family test that sends the same heads over both versions and expects the
same verdicts for equal settings.

### 5.3 A 1xx with `Content-Length` is accepted over HTTP/1.1 and resets the stream over HTTP/2

RFC 9110 section 8.6 forbids a server to send it. `body_framing` returns "no body"
for any kind that is not `Body` before it looks at the length, and the docs of
`ClientLeniency` name only the 204 as tolerated. On HTTP/2 the client resets
(4.4). A 204 with a length is accepted by both. So a server that puts
`content-length: 0` on its 103 works with one version. Either is defensible. That
they differ was apparently not decided: no HTTP/1.1 test has the case.

### 5.4 Two functions make a head from parts, by different rules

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

### 5.5 `Content-Length` is read three times

`scan_fields`, `check_response` and `Section::check` each parse it and look for a
second one. Over HTTP/2 the same fault then has two names:
`Malformed::Http(DuplicateContentLength)` in a request and
`Malformed::ContentLength` in a response. The rule agrees in all three.

Move: a small accumulator (`ContentLength::add(value) -> Result`) used by the three.

### 5.6 Two answers to "does this field hold a credential"

`fields::is_credential` finds `auth`, `cookie`, `token`, `key`, `secret` and others
anywhere in a name, and decides what is marked sensitive and what is never indexed.
`fields::trace_credential` is an exact list of three, and decides what a `TRACE`
may carry. So `x-api-key` is a credential when it is compressed or shown and not
when it would be echoed by the peer. The docs say that callers must see to the rest
themselves. All three sites that refuse (`Request::header`, `Section::request`,
`straumr-http`'s admission) use the same short list, so it is consistent, and the
question is only why the wide one was not taken. The comment there, "redacting a
harmless field is cheaper than printing a secret", fits TRACE as well: nobody loses
much by a `TRACE` without `x-session-id`.

Also `set_sensitive(true)` by the application is not looked at for `TRACE`.

### 5.7 The client engine's caller parses frames again to learn what is arriving

`straumr-http/src/session/http2.rs` has `Incoming`, which reassembles frame headers
from the bytes it has just fed to the core, to know which stream a partial `HEADERS`
or `DATA` belongs to. For the server's needs the core has `receiving_head()` and
`field_blocks()`. So there are two readers of the frame sequence, and the second has
to be kept in step with what the core accepts ("Only count bytes accepted by the
core, which alone validates the input").

Move: `Connection::receiving() -> Option<Receiving { stream, fields: bool }>` for
both, and `Incoming` goes, with the public need for `FrameHeader`, `flags` and
`HEADER_LEN` there.

---

## 6. Ambient dependencies

### 6.1 Body tokens come from a process-wide counter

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

### 6.2 RFC 850 dates use a fixed window

`HttpDate::parse_date` puts two-digit years into 1970 to 2069, "for compatibility
with existing callers". RFC 9110 section 5.6.7 asks a recipient to read a year that
appears more than 50 years in the future as the past, which needs the current time.
The two agree on the split only while 50 years from now ends in 2069, which was in
2019. Since then `-70` is 1970 here and 2070 by the RFC. The effect is small (a `Retry-After` or `If-Modified-Since` in a format that
nobody has to send any more). The reason given is one this project does not accept:
there are no existing callers to be compatible with.

Move: take `now`, as every other time in this crate is handed in, or say that the
window is ours and why.

No other ambient access was found: no clock, no environment, no randomness.

---

## 7. Shared state

Nothing with a lock or a suspension is in this crate apart from 6.1. Two invariants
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

---

## 8. Growth

The budgets are thorough, and `Paid` in `budget.rs` is the model of a rule that
cannot be forgotten. Remaining:

- `late_cap` only grows. It follows the most streams ever open at once, times two,
  and never comes down, not in `shrink_idle_above` either. The entries are small
  and the peer's stream limit and the caller bound it.
- `recent_resets` is searched linearly for each late frame, `closing` as well. With
  `max_concurrent_streams` in the thousands this is thousands of steps for a frame
  that costs one unit of the control budget.
- `max_header_list_size` without an upper bound: 1.6.
- With the adaptive window on, `stream_window` stops being a bound: every stream's
  window grows to 16 MiB, whatever was configured. It is documented. There is no
  setting for the ceiling (2.1), so an operator with a memory budget can only turn
  it off.

---

## 9. Secrets

### 9.1 Wiping exists for one protocol of two, and no driver can turn it on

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

### 9.2 `Debug` of an authority shows it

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

### 9.3 The redaction helper is copied by whoever needs it

`Hidden` ("`<n bytes>`") is private. `straumr-ws/src/message.rs` has the same type
with the same name, `straumr-server/src/web/params.rs`, `conditional.rs` and
`multipart.rs` write the text themselves, `straumr-sftp/src/proto/codec.rs` too.
Inside this crate `ServerEvent::Body`, `ClientEvent::Body` and `body_debug` print
"5 bytes" without the brackets, where `h2::conn::Event::Data` uses `Hidden`.

Move: make `Hidden` public here for the HTTP crates and use it in the three places.
Enforce: a textlint for `\{\} bytes>` outside `redact.rs`.

---

## 10. Code that carries nothing

### 10.1 Copies of the upstream crates' old versions, kept as test references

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

### 10.2 References to documents that are not here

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

### 10.3 The other crate's name on the wire

`SHUTDOWN_PING` and `BDP_PING` are `h2-net\0\x01` and `h2-net\0\x02`. Every peer
sees them, and whoever debugs a trace looks for a stack with that name.
`tests/alloc.rs` sends `server: http-net`. The values matter only in that they
differ from each other and from the probes' payloads, whose top byte is zero.

### 10.4 The byte class table is what is left of a larger one

`grammar/class.rs`: bits 0, 3, 4 and 14 of a `u32`, a public `Class` type with two
constants, one behind `cfg(any(test, feature = "client"))`, `contains` only under
`cfg(test)`, and lint exceptions (`allow(clippy::indexing_slicing)`) for a lint that
is not on in this workspace. The same `allow` is in `h2/hpack/huffman.rs` twice.
`docs/lints.md` asks for `expect` with a reason. The target characters have a table
of their own in `grammar.rs`.

Move: one `u8` table with token, field text, quoted text, hex, target, host, and
`is_*` functions; 1.11 with it.
Enforce: `clippy::allow_attributes` for this crate would find the stale ones.

### 10.5 `core::` and `alloc::` in a crate that needs `std`

`extern crate alloc` and `use alloc::vec::Vec` in most files, `core::fmt` beside
`std::fmt`, while `lib.rs` has no `no_std`, `error.rs` converts to `std::io::Error`,
`bdp.rs` uses `std::time::Instant`, and `method.rs`, `authority.rs` and `status.rs`
take `Vec`, `String` and `format!` from the prelude. It suggests to a reader that
`no_std` is supported or guarded. It is neither.

Move: `std` throughout, or a real `no_std` build with a sweep that holds it.

### 10.6 Small ones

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

---

## 11. Platform assumptions

None found in production code beyond 6.1. The crate touches no file, path, locale
or socket. `u32` offsets are justified by the budgets, and a test holds
`buffer_capacity` below `u32::MAX`.

In the tests: `tests/linearity.rs` asserts a ratio of wall-clock times (under 32,
expected 8, "21x measured at load 70"). This machine is shared and the check runs
binaries in parallel, so it is a test that load can fail. The property has exact
counters already: `Buffer::compacted` and `regrown` under `cfg(test)`, and
`test_shared_upgrade_scanner_advances_once_per_byte` counts positions. The second
test there prints its timings with `eprintln!`.

Move: count scanned bytes in a unit test and leave timing to `brokkr bench`.

---

## 12. Copies in the crates above of what this one owns

For the hunters of those crates; listed because the fix is often here.

- `straumr-server/src/web/forwarded.rs` has private `is_ows`, `trim_ows` and
  `is_tchar`. All three are public in `straumr_http_core::grammar`. In the same file
  a blank line is found with `trim_ascii`, which also removes CR, LF and form feed;
  the field rules leave those out before, so there is no difference in effect. It also
  speaks of "no field serve-net reads", another crate's name.
- `straumr-ws/src/grammar.rs` `Authority<T>` has the fields and the `view` of
  `OwnedAuthority` here, one for one (`text`, `host: Host<usize>`, `port`,
  `empty_port`). Two implementations of "store the length of the name and slice
  again". If the generic text is needed, it belongs into `OwnedAuthority`.
- The civil calendar is in `date.rs` and in `straumr-tls/src/x509/time.rs`, with the
  same names. `straumr-tls` cannot depend on this crate, so a copy is forced as
  long as there is no lower home. Both depend on, or could depend on, a small crate:
  `straumr-time` is under `straumr-tls` already, though its subject is timeouts.
  Nothing keeps the two in step; each has its own tests.
- The ALPN names: `http/1.1` is owned by `straumr-tls` (`ALPN_HTTP_11`), `h2` is
  spelled in `straumr-tls` (private `H2`), `straumr-server` (`ALPN_H2`) and
  `straumr-http` (`transport.rs`). The crate with the HTTP/2 engine has no constant
  for the protocol's name.
- `straumr-server/src/exchange.rs` `hands_off` finds out the request's method again to
  ask `Status::hands_off`. `ServerConn` knows the method that a response answers also
  after a failure (`answer_method`), and `response_kind`. A
  `ServerConn::would_hand_off(status)` would replace the string comparison and its
  comment on failed CONNECTs.

---

## Looked for and not found

- Writes to standard output or error in production code; environment variables;
  exit codes.
- A panic on a peer's input. `unwrap`, `expect` and `unreachable!` in production
  paths rest on checks made before. The ones that depend on configuration are in 1.3.
- Field values, targets, reasons or bodies in an error text or in `Debug` of a
  message, an event, a frame, an HPACK list or table. Exceptions are in 9.2.
- An account that a peer can avoid: every branch of `Connection::handle` returns a
  `Paid`.
- Dependencies that are not used: `http` and `straumr-diagnostics` both are, the
  second for the one line of 3.1.

## If only some of it is done

The findings with a wrong or surprising behaviour today are 1.5 (raising the header
list size of a server is not enough and ends connections), 3.1 (the event), 4.3 (the
text sent to clients), 5.2 (limits that HTTP/2 steps over), and the stale message in
1.12. The rest is about what the next change will cost. The structural ones that
remove several others are `Limits::for_head` (1.3, 1.4), a limit error with
`LimitKind` (4.2, 1.12), one file of tunables with a lint (2.1, 1.2), and `Config` in
the shape of `Limits` (2.2, 5.1, 1.5).
