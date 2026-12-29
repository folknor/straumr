# Design reading: `server-web`

Scope: `crates/straumr-server/src/web.rs` and the application side of `src/web/`, with its tests. Paths
below are relative to `crates/straumr-server/src/web/` unless they start with `crates/` or say `src/`.

This is from reading only. Nothing was built or run, so every behaviour below is derived from the code.
Where I am unsure, I say so.

## Summary

The local reasoning in this code is careful. Upload budgets, filter chains, panic handling and
negotiation all hold up. The weaknesses are at the joints:

1. **`Response` states a body it may not have, and `Reply` repairs that at run time.** This is the root of
   `InvalidReply`, several `DriverFault`s, a silently discarded body and a 500 for a documented `HEAD`
   recipe. It deserves a rewrite. (S1)
2. **Connection coordinates are bare numbers with a zero sentinel**, although a proper `ConnectionId`
   already exists one crate down. (T1)
3. **"There was no room" has two answers.** An upload that finds no thread gets the 503, but it is not a
   refusal, and a `Refusal` passed on as an `io::Error` becomes a 500. (D1)
4. **Facts about HTTP representations have no owner.** Content coding, media type, byte range and
   validator strength are each decided at several sites, some in other crates. One result is that
   straumr's own client can never resume a download from straumr's own `Directory`. (D2, D3, D4, D5)
5. **Credentials are plain strings.** Our own examples compare bearer tokens with `==`, and Basic passwords
   are not wiped. (T2)
6. **The message types depend on the drivers.** `reply.rs`, `filter.rs` and `request.rs` import from
   `drive`, `blocking`, `runtime` and `sync`. The flat folder hides that. (S2)

### Defects and surprises that can be acted on alone

| # | What | Where |
|---|---|---|
| B1 | A handler that answers `HEAD` with `Response::new(OK).content_length(n)`, as the documentation of `Response::new` in http-core advises, gets a 500 (`InvalidReply::MissingProducer`), because `From<Response> for Reply` refuses any response without body bytes | `reply.rs`, `crates/straumr-http-core/src/out/response.rs` |
| B2 | `Reply::stream`, `reader`, `writer`, `chunks` and `tokio` take a `Response` and silently drop a body it already has | `Reply::body` in `reply.rs` |
| B3 | `Refusal` is public, `Clone` and an `Error`, but `From<io::Error> for Reply` recognises only `NoWorker` and `NoPlace` inside. A `Refusal` passed on in an `io::Error` becomes a 500, and there is no `From<Refusal> for Reply` | `reply.rs`, `refusal.rs` |
| B4 | `BodyError::NoThread` gives a 503 that `Reply::refusal` does not know of | see D1 |
| B5 | `Directory` sends only weak tags, so `If-Range` can never match and `If-Match` with a tag always gives 412 | see D5 |
| B6 | The refusal of `request_timeout` on blocking servers looks only at the served app. An inner app with a deadline, reached through `call` or `call_blocking`, passes unnoticed | see D7 |
| B7 | The bearer examples compare secrets with `!=`, and two of them turn a malformed or repeated `Authorization` into "no credentials" | see T2 |
| B8 | `Directory::serve` does not validate `mime`, while `Embedded::new` does. A bad value is a 500 for every request instead of an error at setup | `files.rs`, `files/disk.rs` |
| B9 | Any reply with a weak `etag` is excluded from compression | see O2 |
| B10 | The router allocates for every route in the table on every request | see O1 |

---

## 1. Axes that should be types

### T1. Connection, listener and stream numbers

`ContextInfo` (`request.rs`) has `id: u64` and `listener: usize`. `Request::stream_id` gives `Option<u32>`.
The same three, with `peer`, are repeated field by field in:

- `Whose` in `src/events.rs`
- most `ListenerEvent` variants (`Rejected`, `Failure`, `Panicked`, `LingerLimit`, `Refused`,
  `PollRegistrationFailed`, `TaskPanicked` and others)
- `Door`, the admission `Places`, `park.rs`, and the public field `listener` of both servers

`straumr_diagnostics::ConnectionId` already exists: opaque, non-zero, with `next()`.
`next_connection_id()` in `src/events.rs` takes one, flattens it with `.get()`, and every reporter rebuilds
it with `ConnectionId::inherited(id)`. **Zero means "no connection"**, which only a comment says. The cost
reaches applications: every WebSocket example writes `core::num::NonZeroU64::new(req.info().id)`. That is
in three examples in `reply.rs`, in `examples/async_server.rs`, and throughout the tests.

Proposal:

- `ContextInfo::id: Option<ConnectionId>`, with the type re-exported. `straumr-ws` takes the same type, and
  the conversion disappears from every handler.
- `ListenerId(usize)`, minted by the servers. Per-listener trust hangs on this number (the documentation
  of `ContextInfo::listener` says so), so mixing it up with another `usize` is a security mistake.
- `StreamId` from http-core instead of `u32`.
- One struct `Coordinates { connection, listener, peer, stream }` inside `ContextInfo`, `Whose` and each
  event variant. `ContextInfo::whose`, `Request::whose` and the long struct literals in `Whose::*` then
  mostly vanish.

### T2. Credentials

`headers::bearer` returns `&str`, and `Basic` has `pub user: String` and `pub password: String` with a
derived `PartialEq`. Consequences:

- The examples in `routes.rs` (two), `reply.rs` and `sync.rs` check
  `headers::bearer(..) != Ok(Some(key))`, or match on `Some("secret")`. That is a variable-time comparison
  of a secret, and applications will copy it.
- `basic()` decodes into a `Vec`, moves that into a `String` and copies out two more. None is wiped. The
  comment notes that the head keeps the login in Base64, but that is no reason to leave three more copies.
  `straumr_base::wipe::string` exists, and `straumr-proxy` keeps the same data in `Zeroizing`
  (`crates/straumr-proxy/src/auth/credentials.rs`). So **the client side wipes a password that the server
  side does not**.

Proposal: `Bearer<'a>` and `Basic` with private contents, an opaque `Debug`, no `PartialEq`, and
`matches(&self, expected: &[u8]) -> bool` in constant time. An explicit `expose()` serves lookups.
Constant-time equality is in `straumr-crypto`, which this crate has only with `tls` or `files`. Either move
the plain byte comparison to `straumr-base`, or make the dependency unconditional for `web`.

Related: `FieldError` has no conversion into `Reply`, so each application decides what a malformed or
repeated `Authorization` means. Our examples already differ. `reply.rs` answers 401, while the examples in
`values.rs` and `extract.rs` use `.ok().flatten()`, and the latter goes on with the user `"nobody"`. An
`authorization` outcome with the variants `Absent`, `Refused(FieldError)` and `Given(..)` would make that
visible.

### T3. The body limits that are not `BodyLimit`

`BodyLimit` is used well for routes and readers. Beside it:

- `CollectionLimits::bytes: u64` (`routes.rs`) is wrapped in `BodyLimit(..)` at every use: four times in
  `extract.rs` and once in `Body::receive`.
- `multipart::Limits { parts: usize, header: usize, part: u64, total: u64 }` has two pairs of siblings that
  can be swapped without a complaint. `part` and `total` differ by 4% by default, so a swap would pass most
  tests.

Proposal: `BodyLimit` for `bytes`, `part` and `total`, and small types for the count and the head size.

### T4. Media types

A media type is a `&str` or bytes everywhere, and each user has its own idea of validity:

| Site | What it accepts |
|---|---|
| `media::declared` | one field, two tokens, well-formed parameters |
| `Reply::compress_for` | first field, UTF-8, `str::trim` (Unicode whitespace), lower case, no token check |
| `Compression::worth_compressing` | whatever comes out of that, `"nonsense"` and `""` included |
| `Embedded::new` | any non-blank field value |
| `Directory::serve` | anything, unchecked (B8) |
| `Part::raw_content_type` | the raw text, honestly named |
| `Reply::json`, `sse::MEDIA_TYPE` | literals |

`field::essence` says in its comment that callers choose their own whitespace and validation policy. That
is the problem, stated. Outside the scope, `crates/straumr-http/src/resume.rs` and
`crates/straumr-proxy/src/pac/script/document.rs` split on `;` by hand for the same purpose.

Proposal: `MediaType` in http-core with `kind()`, `subtype()`, `suffix()`, `parameters()` and constants for
the well-known ones. `Embedded` and `Directory` take one, `worth_compressing` takes `&MediaType`, and the
parser in `media.rs` moves there.

### T5. Entity tags and their strength

`Asset::etag` is a `&'static str`. `Embedded` parses it and then stores the string **and** the parsed tag
side by side, and `files::Meta` carries both on (`tag`, `parsed`). `Publication::tag` formats a string,
which `Directory::find` parses again, with a failure path that cannot happen. `EntityTag` borrows and
cannot be written out, which is why.

Also, the check for a strong tag in `Embedded::new` is
`parse(..).filter(|_| !asset.etag.starts_with("W/"))`, although `EntityTag::strong` exists for exactly
this and the client uses it.

Proposal: an owned `ETag` that can be formatted, and a separate `StrongETag`. `Asset` takes the strong one,
and `AssetError::InvalidStrongTag` goes.

### T6. The wall clock as a loose argument

`Directory::serve(&head, raw, mime, now: Option<SystemTime>)` and `conditional::plan(.., now)` ask the
caller for `req.info().clocks.time()`. The compiler accepts `Some(SystemTime::now())`, which bypasses the
injected clock, and `None`, which silently disables a date form and the bound on `Last-Modified`.
`Embedded::serve` takes only the head, so the two kinds of files have different signatures for one job.

Proposal: `serve(&self, req: &Request, ..)` for both, and `conditional::plan` on a type that a request
gives. As an escape hatch, use a named `WallTime` that only `Clocks` mints.

### T7. Zero as "none of them"

Three error fields count from one and use zero for something else:

- `part` in `ContentError::Multipart` and `BodyError::MultipartLimit`: zero is "before the first delimiter".
- `FileError::component`: zero is the root.
- `JsonPosition::column`: zero is "ahead of the first".

A caller that branches has to have read the comment. Use `enum FormPlace { Preamble, Part(NonZeroUsize) }`
and the like.

### T8. Bools that name a kind

- `ContentError::Json { malformed: bool, .. }` and `Path { malformed: bool }`: an enum
  `Fault { Malformed, Unexpected }`. `is_malformed` then has one source.
- `App::cors: bool` and `App::has_deadline: bool`: see S3 and D7.
- `Rule { singleton: bool, quoted: bool }` in `forwarded.rs` is private and clear enough.

### T9. Failures that say too little to branch on

- `Directory::open` and `open_at` return a bare `ErrorKind::InvalidInput` for a relative root, a relative
  base, an absolute child and a Windows prefix. Four mistakes, one value, and no text at all. "The document
  root is not a directory" exists only as prose. A `RootError` fits beside `AssetError`.
- `InvalidReply::SettledErrorTooLarge` is not an invalid reply but a limit that a filter exceeded. It sits
  in that enum because there was no better place. A caller matching on `InvalidReply` to find programming
  mistakes gets a size limit as well.
- What became of a request is spread over `Reply::timed_out()`, `refusal()`, `error()` and
  `upload_failure()`, with no statement of which can occur together. A logging layer has to ask four
  questions in the right order. The private `Trouble` holds six fields for it. One
  `Reply::outcome() -> Outcome<'_>` (`Answered`, `Failed(..)`, `Refused(..)`, `TimedOut`), with the upload
  failure beside it, would do. It would also separate `error` from `spoiled`, which `error()` merges
  although `drive::tell` reports them in different phases.

### T10. `forwarded` does not know `Peer`

`Policy::resolve(&head, peer: IpAddr)` needs an IP address. `ContextInfo::peer` is a `Peer`, which can be
`Unix`. A reverse proxy on a Unix socket is the most natural trusted proxy there is, and for it the
application must invent an address, presumably loopback, and then trust that address in its predicate. Take
`Peer`, and let the trust decision be made on it. `Policy::new` could then also be tied to a `ListenerId`
(T1), since the documentation demands one policy per listener.

---

## 2. Decisions made in more than one place

### D1. "There was no room for this request"

The question is which failures are a lack of capacity, which status they get, and who is told.

| Site | Answer |
|---|---|
| `failure::NO_CAPACITY` | 503. Its comment says that the web layer says so with `Reply::refused` alone, which keeps the reason |
| `Reply::refused` | 503 with a `Refusal` |
| `From<NoWorker>`, `From<NoPlace>` for `Reply` | call `refused` |
| `From<io::Error> for Reply` | downcasts to `NoWorker` and `NoPlace`, not to `Refusal` |
| `BodyError::status` for `NoThread` | 503, **without** a `Refusal` |
| `BodyError::cause` for `NoThread` | `FailureCause::Internal` |
| `Reply::compress_for` | builds `capacity_response()` and sets `trouble().refusal` by hand |
| `drive::Unsent::stand_in` | makes a refusal, reports it, takes only its response |
| `dispatch::Next::run`, `App::serve` | report a refusal found on a reply |

**They disagree already.** "The system gave no thread" is a refusal with a `Refused` event if a worker or a
queue timer needed it, and an `error()` with a `Failure` event if the upload needed it. The documentation
of `ListenerEvent::Refused` states that exception, so it is known, but the comment at `NO_CAPACITY`
contradicts it. A layer that alerts on `reply.refusal()` misses it, and `Refusal` as an `io::Error` is a
500 (B3).

Reporting is also duplicated: three sites must remember to call `whose.refused`, and
`UploadState::claim_refusal` exists to remove the repeats.

Owner: `refusal.rs`. Give `Refusal` a variant for uploads, `Refusal::of(&io::Error)` as the only
recogniser, `From<Refusal> for Reply` as the only constructor, and let `BodyError::NoThread` turn into that.

### D2. "Is this content in a coding?"

| Site | Rule |
|---|---|
| `request::is_coded` | any list element other than `identity`, empty fields do not count |
| `Reply::compress_for` | the field exists at all |
| `dispatch::Endpoint::call` | `is_coded`, unless the body is known to be empty |
| `media::uncoded` | `is_coded`, also for an empty body |
| `coding` in `crates/straumr-http/src/decode.rs` | parses every element, unknown or several are "pass on" |
| `is_identity` in `crates/straumr-http/src/resume.rs` | exactly one field that is `identity` |
| `crates/straumr-proxy/src/pac/script/document.rs` | splits on `,` by hand, `identity` and empty do not count |

Disagreements today:

- A reply with `content-encoding: identity`, or an empty one, is "coded" for `compress_for` and is not
  compressed, while the same field on a request means "not coded".
- For a request with an empty body and `content-encoding: gzip`, the route says yes and `req.json()` says
  415. Tests hold this in place on purpose (`no_reader_takes_a_coding_for_the_content`), but it is one
  question with two answers inside one request.
- An empty field is "no coding" on the server and in the PAC reader, and `ResumeError::ContentEncoding` in
  the client.

Owner: http-core, beside `ContentCoding`. For example `ContentCodings::of(fields) -> { None, One(coding),
Other }`, over the shared list splitter. Better still, see S4: the coding is a property of the body.

### D3. "What may be done to bytes that something describes?"

`compress_for` has a list of fields that rule out a change: `etag`, `last-modified`, `content-range`,
`digest`, `content-digest`, `repr-digest`, `content-md5`. The same knowledge appears as:

- advice to applications in the documentation of `filter_body` and `without_header`
- a proxy rule for trailers in `Reply::trailers` ("compression skips replies with pending trailers because
  a digest may describe the original bytes")
- `decode` in `crates/straumr-http`, which changes the bytes in the other direction and removes only
  `content-length` and `content-encoding`, leaving digests and `etag` as they were

So the client hands out a decoded body beside a `content-digest` of the encoded one, and the server treats
that combination as forbidden. I do not claim that this is a bug, because the client may mean to show what
was received. But it should be one stated rule. Owner: `crates/straumr-http-core/src/fields.rs`, as a
classification of field names, with `Reply::without_representation_fields()` for layers.

### D4. Byte ranges

`conditional::ByteRange` (server) and `Span` in `crates/straumr-http/src/resume.rs` are the same type with
the same invariant, one stored as start and count, the other as start and exclusive end. `bytes a-b/n` is
formatted in `files.rs` and in `resume::upload`, `bytes */n` in `files.rs` and `resume::probe`, and parsed
in `resume.rs`. The unit and its case rule are in `conditional::range` and in `resume::byte_range`.

`ByteRange` also cannot be used well by an application. `conditional::plan` is public so that a handler can
serve its own representation, but the mapping of a `Plan` to status and fields is private in
`files::Meta::plan`. Everybody who uses `plan` decides again that a 416 needs `content-range: bytes */n`,
that a 304 keeps `etag` and `vary`, and that a 206 has `accept-ranges`.

Owner: a `range` module in http-core for the types and both field forms, and a public
`Representation { meta, .. }.answer(&req, |range| body)` in the server that `Embedded`, `Directory` and
applications all use.

### D5. "How strong is this validator?"

- `Embedded::new` insists on a strong tag.
- `Publication::tag` always writes a weak one: for a SHA-256 of all the bytes, and for a release that is
  documented as immutable.
- `conditional::plan` accepts only strong tags for `If-Range` and `If-Match`.
- `crates/straumr-http/src/resume.rs` refuses to build a resumed download without a strong tag.

Together these mean that no download from a `Directory` can be resumed with `If-Range`, that
`accept-ranges: bytes` is advertised all the same, and that `resume::download` cannot be used against our
own server at all. Each piece is defensible: the file could change in place between the hash and the read.
Nobody decided the sum.

Options for `Directory`: a strong tag for `Release`, whose contract is immutability. For `Local`, a strong
tag as well, since the documentation already demands atomic replacement and the handle that was hashed is
the one that is sent. A file edited in place would break that, which is a contract the documentation can
state. If weak is really wanted, do not send `accept-ranges`.

### D6. "What does a negotiated answer have to say?"

`Vary: Accept-Encoding` is written by `files::Meta::plan`, `coding::refusal`, `compress_for` through
`app::vary`, and the capacity branch of `compress_for`. Only one goes through `vary`, which avoids repeats.
The 406 copies the `vary` of the reply it replaces, and the 503 a few lines below **does not**: it sends
`Accept-Encoding` alone, although `Vary: Origin` or `Accept-Language` may have been there. A cache is
unlikely to keep a 503, so the effect is small, but this is exactly the kind of drift to expect here.

Owner: `coding.rs`, with one `Negotiated` that knows the preferences, adds the field and makes both the 406
and the 503. `app::vary` has nothing to do with `App` and should live there too.

### D7. "May this app be served where nobody can interrupt it?"

`App::request_timeout` (`runtime.rs`) sets `has_deadline`, `App::check_blocking` (`drive.rs`) reads it, and
two servers call that before serving. An inner app reached with `App::call` or `call_blocking` is not asked,
and neither is `call_blocking` on the app itself. The layer then runs `within` on a thread where the
documentation says that the deadline cannot be kept. The flag records how an app was built, but the
constraint belongs to the place where the layer runs.

Better: `Next` knows whether its driver can interrupt it (it has the `Leave` and the clock already). The
timeout layer asks there and fails with a typed `InvalidSetting`. The check at setup stays as an early
warning.

### D8. The cap on automatic collection

`Body::receive` applies the collection limit of the route itself. The `Json` and `Form` extractors read it
out of the body and pass it back in, four times. The `Multipart` extractor does it a fifth time.
`Request::json(cap)` and the others ignore it, as documented. A new extractor that forgets it is unbounded
up to the route limit, and nothing would notice.

Let `Body` own it: `collect(Cap::Route)` or `collect(Cap::Bytes(limit))`, with `Cap` a required argument.

Two further copies of one decision here:

- The default collection limit is taken from the *wire* limit `crate::Limits::new().max_body()` in
  `routes.rs` and again in `src/blocking.rs`. It is a number in its own right and belongs in `tuning.rs`.
- `CollectionLimits::tighten` takes the minimum of each field of `multipart::Limits` by hand. A new field
  there would be forgotten in silence. It should be `multipart::Limits::tighten`, destructuring both sides.

### D9. Which reply a failure gets

`BodyError::status` is a good single table, but it is not the whole answer. `reply::unreadable` adds
`accept-encoding: identity` for one variant. A handler that writes `Response::new(error.status())`, the form
used in the examples of the callback server, loses that field. Beside it, `cors::preflight` maps a
`FieldError` to 400, `media::declared` maps the same type to 415 through `DeclarationError`, and
`FieldError`, `CookieError` and `WalkError` have no mapping to a `Reply` of their own.

The typed errors also all pass through `io::Error` on their way to `Reply::error`, and are found again by
downcasts, in `From<io::Error> for Reply`, `Failed::handler` and `h2::job::learned`. That is a type erased
and recovered within one function call in the case of `PathError`, `NoValue` and `ContentError`.

Proposal: `BodyError::response()` as the only source, and an internal
`enum HandlerError { Body(..), Refused(..), Rewrite(..), Value(..), Path(..), Other(io::Error) }` behind
`Reply::error`, with a public view that can be matched.

### D10. "Is this a retrieval?"

`conditional::plan` has `matches!(method, GET | HEAD)`, `files::method_refusal` uses `MethodSet`, and
http-core has `fallback_method`, `announce_empty` and `Kind`. `QUERY` is registered in
`crates/straumr-http-core/src/method.rs`, but `plan` answers a matching `If-None-Match` on it with 412, and
`announce_empty` says that an empty `QUERY` needs no `Content-Length`. Both are worth checking against the
specification of `QUERY`, which I did not have at hand. The method table is where such answers belong.

---

## 3. Structure

### S1. `Response` and `Reply`: separate the head from the body

This is the change with the largest payoff.

`straumr_http_core::Response` holds status, fields and *either* bytes *or* a promise of framing without a
body (`content_length(n)`, `chunked()`). That suits the sans-IO engine. The web layer builds
`Reply { response, body: ReplyBody, beside }` on it, and the two halves have to agree. They are kept in step
by constructors, by `debug_assert!`s ("it is buffered"), by the swap with `invalid_response()` whenever a
builder method needs the value, and at the end by the driver. What this costs today:

- `InvalidReply::{MissingProducer, InvalidHandoff, SwitchingStream}`: all are run-time 500s for something the
  signature could rule out.
- `DriverFault::{MissingSource, MissingBody, HandoffMismatch}`, for the case that they disagree anyway.
- B1: the promise without a body is legitimate in answer to `HEAD`, and is refused.
- B2: `Reply::stream(Response::text(..), ..)` compiles, and drops the text.
- `Beside::undeclared` and `Reply::answers`, which exist only because "nothing was said of a body" gets lost
  once a filter is added.
- The length is worked out by `Streamed::declared`, `Streamed::length`, `Reply::length` and `Owed::of`, each
  matching on `OutgoingBody` with its own idea of the remaining variants.

Shape to aim for:

```rust
struct ResponseHead { status, fields, close }       // no body, no framing

enum ReplyBody {
    Unsaid,                                         // Response::new: HEAD learns nothing
    Whole(Bytes),
    Promised(u64),                                  // only for HEAD, no source
    Stream { source: Source, declared: Option<BodyLength>, chain: Option<Chain> },
    Handoff(Upgrade),                               // made from a SwitchHead or a CONNECT success
}
```

- `Response` remains as "head and whole body", the thing handlers return, without `chunked` and
  `content_length`.
- `Reply::stream` takes a `ResponseHead`, which has no body to lose.
- `Reply::takeover` takes what `Response::switching_protocols` returns, a type of its own, so
  `InvalidHandoff` and `SwitchingStream` cannot be written.
- Framing is *derived* from `ReplyBody` in one function, for HTTP/1 and HTTP/2.

This crosses into `crates/straumr-http-core/src/out/response.rs` and the drivers. It is a real rewrite and
I would do it. Much of the defensive code in `reply.rs`, `stage.rs` and both `answer` functions exists for
this one missing distinction.

### S2. The folder does not show the layers, and the dependencies run upwards

`web/` is a flat list of about forty files in which `cors.rs` sits beside `epoll`. In it, the message types
depend on the machinery that runs them:

- `reply.rs` imports `Upgraded` and `BLOCK` from `drive`, `blocking::{Stream, Session, Notify}`,
  `runtime::Stream`, `sync::{Offload, Workers, Ambient, pipe, terminal}` and `blocks::Owed`.
- `filter.rs` takes `BLOCK` from `drive` (it is `crate::tuning::BLOCK`) and `terminal` from `sync`.
- `request.rs` contains `Connection`, `Mode`, `Pending` and `Reporting`, which only drivers use, and
  `is_coded`, which is about header fields.
- `conditional.rs`, `coding.rs`, `cors.rs`, `forwarded.rs`, `headers.rs`, `media.rs` and `field.rs` need
  nothing but http-core. They are pure functions of a request head.

A grouping that follows the seams:

```
web/
  app/        App, Routes, Route, Next, rewriting, dispatch, registration of every kind of handler
  message/    Request, Reply, Body, Values, Params, trailers, builder
  content/    coding, compress/, media, decode, multipart, conditional, files/, sse
  policy/     cors, forwarded, headers (credentials and cookies)
  body/       filter, blocks, chunks, producer, stage         (what a body is on its way out)
  serve/      drive, h2, park, runtime, blocking, sync, concurrency, outbox, local
```

with the rule that `message`, `content` and `policy` may not name `serve`. What stands against it now is
short: `Upgrade` (S5), `Home`/`Offload`, `BLOCK`, `terminal`, and the driver half of `request.rs`.

`content/` without `files` and `compress` is sans-IO and just as useful to `src/blocking.rs` and the stub
server, which have no negotiation, no conditional requests and no media type check today because these are
behind the `web` feature. The grammar parts (`MediaType`, ranges, codings, preferences) belong in http-core,
which already owns `EntityTag`, `HttpDate` and `ContentCoding`. The current cut puts the types in the core
and the rules about them in one of their consumers.

### S3. `App` is assembled from five files, and its settings are special cases

`App` has inherent methods in `app.rs`, `sync.rs`, `compress.rs`, `runtime.rs` and `drive.rs`. Its fields
are `routes`, `rewrites`, `cors: bool`, `has_deadline: bool`, `compression` and `workers`, and `App::serve`
is a hand-ordered sequence: rewrite, expectation, preflight, dispatch, settle, compress, report the
refusal, decorate. The order is right and well documented, but it lives in one function body with `#[cfg]`s
between the steps, and part of it (`decorate`) must be repeated by whoever makes a reply without the app:
`drive.rs` twice and `h2.rs` once.

- Make the outer steps a list of `Envelope`s with two hooks, `before(&head) -> Option<Reply>` and
  `after(Reply, &Remembered) -> Reply`, plus a mark saying whether the step also applies to answers the
  server makes itself. CORS and compression become two of them, the drivers call
  `app.finish_own_answer(response)`, and a second CORS policy does not need a second bool.
- `permissive_cors()` as a `bool` has room for one policy. If CORS stays, it wants a
  `Cors { origins, methods, credentials, .. }` that decides preflight and actual response together. They
  are now two functions that agree on `*` by each having the literal.

**Registration.** There are four kinds of handler (`route`, `blocking_route`, `sync_route`,
`collected_route`), each with a `try_` form, and all eight exist on `App` and on `Routes`: sixteen methods,
the first eight forwarding. With `typed` and `typed_blocking` the kinds multiply once more, which is why
`collected_route` needs the manual `req.body = body.into()` that the extractor documentation shows. Make
the kind a value instead:

```rust
routes.add(Method::POST, "/sum", LIMIT, collected(&few, typed(&state, sum)))?;
```

with `impl IntoHandler` for async closures and constructors `blocking(f)`, `limited(&few, f)` and
`collected(&few, f)`. One `add`, one panicking form, and `App` exposes `routes()` instead of forwarding.
`collected` then can put the received body back for a typed handler itself.

### S4. A request's head and body disagree by design

`Request { pub head, pub body }` lets a layer replace either. The comments keep warning about it ("the
`content-length` that a handler finds in the head may be that of another one"). Whether content is coded is
read from the head, whether it is empty from the body, its length from the body, its type from the head. A
layer that decodes has to edit `content-encoding`, `transfer-encoding` and `content-length` by hand and then
assign the body, which takes twenty lines of example in `Route::any_content_coding`.

Move the facts about the content to the content: `Body` carries its length (as now), its codings and its
media type, taken from the head once by the driver. `Request::replace_content(body, codings)` changes body
and head together. `Route::any_content_coding`, `media::uncoded` and `media::declared` then ask the body,
and D2 has one answer inside a request. A builder for layers that *do* want a mismatch can keep the raw
fields.

### S5. `Upgrade` lists every driver

`reply::Upgrade` has the variants `State`, `Tokio`, `Takeover` and `Session`, one per way that some driver
can take a connection, and each `Wire::takes` accepts one or two and gives back the rest, which ends in
`HandoffRefused` and a 500 on the first request. An application written for one server and moved to another
finds that out in production.

It cannot be known at registration what a handler will return. But a route can *say* that it upgrades:
`Route::upgrades(kind)`, or a handler constructor `takeover(f)` in the scheme of S3. Servers can then refuse
at setup, as they already do for `request_timeout`. The `State` variant is a protocol between
`Reply::upgrade` and `serve_connection` over `Box<dyn Any>`. A type parameter on a `Handoff<T>` key would
give the caller its type back.

### S6. Files doing several jobs

- **`reply.rs`** (1397 lines): the reply type, the classification of errors into statuses, the policy for
  failed uploads (`settled`, `answer_upload`, `settle`), trailers and their driver-side reader (`Closing`),
  the way a writer that declared nothing is checked (`run_empty`), the sources of a body and where they run
  (`Source`, `Home`), and upgrades. The upload policy alone is worth a file: it is the subtlest rule in the
  layer (`replaced`, `deliberate`, `kept`), and its state is spread over `Trouble` and two callers.
- **`request.rs`**: public type, driver assembly, content-coding check.
- **`routes.rs`**: owns `CollectionLimits`, which is about bodies.
- **`app.rs`**: owns `vary` and the `Task` alias that many other files of the layer use.
- **`files.rs`** and `files/disk.rs`: the generic part (`Meta`, `Delivery`, `method_refusal`) is mixed with
  `Embedded`, and `disk.rs` begins with `use super::*`.
- **`src/failure.rs`**: `BodyFormat`, `Format`, `ContentError`, `MultipartLimit`, `MultipartProblem`,
  `JsonPosition`, `FieldError` and `DeclarationError` are types of the web layer that live at the crate root
  because `BodyError` holds them. The callback server can produce none of the content variants. A
  `BodyError` that is only about receiving (`Timeout`, `TooLarge`, `Peer`, `Io`, ..), wrapped by a web-level
  `ContentFailure`, would let `src/blocking.rs` return an error whose every variant can happen there.

### S7. Blocking mode is state on the body, restored by two guards

`Body::mode` is set for good by `blocking()`, for one call by `receive` (with a `Restore` guard), and for one
call by `Multipart::wait` (with a `Blocks` guard). There is a test that cancelling restores it. The mode is a
property of *a read*, and `Feed::poll_feed` already takes it as an argument. Pass it down from
`Body::read(buf, mode)`, let `BlockingBody` and the two `_blocking` paths say `Blocking` and `AsyncRead` say
`Async`, and the field, both guards and the test go.

### S8. Test layout

`tests/suite/main.rs` says that tests which own process state run separately. By that rule
`tests/routes.rs`, `tests/router.rs`, `tests/content_coding.rs` and `tests/in_process.rs` would belong in
the suite: none of them starts a server or touches process-wide state that I could find.

- `tests/suite/web.rs` pulls in `tests/web/*.rs` by `#[path]`, and those start with `use super::*`, so the
  imports and three helpers of one file are the environment of eight others.
- `tests/content_coding.rs` is about codings of *requests* and `tests/web/coding.rs` about codings of
  *replies*. Neither name says so.
- `tests/web/admission.rs` also holds handoffs, panics, shutdown and worker limits. `tests/web/requests.rs`
  holds sessions, events, the router, JSON and status conversions.
- Building a `RequestHead` by feeding a `ServerConn` is written out in `compress.rs` (six times),
  `conditional.rs`, `headers.rs`, `media.rs` and `tests/suite/web.rs`. `Request::build` or
  `OwnedRequestHead::build` does it in one line. This is mere repetition and harmless, but it shows that the
  test code has not taken up the newer API.

If S2 is done, give tests the same folders as the source.

---

## 4. Performance and other observations

### O1. The router

`Router::resolve` in `src/router.rs` (outside the scope, but it is what routing in the web layer is) walks
all routes, and for each one builds a `Vec<Specificity>` that gets its first entry with the empty segment
before the first slash. That is at least one allocation per registered route for every request, matching or
not, plus one for each candidate with captures. `web_alloc.rs` measures layers and connections, always with
a handful of routes, so it does not show.

The specificity is a constant of the pattern. Compute it at registration, keep the routes sorted, collect the
allowed methods on the way, and build captures only for the winner. A tree of segments is the same work and
also makes lookup independent of the number of routes.

### O2. Weak tags rule out compression

`compress_for` leaves any reply with an `etag` alone, because the tag describes the bytes. That holds for a
strong tag. A weak one says that two representations are equivalent, and nothing here ever accepts a weak tag
for a range or `If-Match`. A JSON API that adds weak tags to save traffic therefore loses compression. Ask
`EntityTag` for its strength. (`last-modified` deserves the same thought: `conditional::plan` never accepts
a date in `If-Range`, though other servers and caches do.)

### O3. `Directory` reads the whole file for each request

`Publication::Local` hashes the selected file for every GET, HEAD, range and 304. This is documented. For a
large file and small ranges it is quadratic work for the client's convenience, and it is an easy way to make
the server read. Conditional and range requests are where a validator should *save* work. A small cache keyed
by device, inode, size, `mtime` and `ctime` in full resolution would keep the guarantee that the test
`equal_timestamps_and_sizes_do_not_identify_a_publication` is after, since `ctime` cannot be set back. The
platforms without one can go on hashing.

### O4. `Vary: Origin` on a constant answer

`App::decorate` adds `Vary: Origin` to every reply, although `permissive_origin` sends
`access-control-allow-origin: *` whatever the `Origin` was. The answer does not vary, and shared caches keep
one copy per origin for nothing. If this was meant for a policy that echoes the origin, it belongs to that
policy (S3).

### O5. Mistakes in a `Path<T>` show up at the first request

`PathError::Route` means that the route and the type do not fit. `extract/path.rs` separates that carefully
from a bad value, and much of it (number of captures, their names, a scalar for two captures) depends on the
pattern alone. If `typed` handlers were registered as values (S3), registration could run each argument's
`check(&Pattern)` and fail at startup, where a duplicate route already does. `Request::param("id")` has the
same problem without any types: a typing mistake in the name is a `None` that examples `unwrap`.

### O6. Smaller things

- `FileError::tail_bytes` is shown by `Debug` and `Display` but is private, while its siblings are public.
- `EncoderPool` reuses `Deflater`s without clearing `buf` and `lits`, so up to about 160 KiB of the last reply
  stays in memory for as long as the encoder is idle. Nothing can read it out through the encoder (`valid`
  bounds every match), but the comment on `Idle` says that the next start removes what is left, and `reset`
  clears only the hash table. Correct the comment, or wipe if replies count as secrets.
- `Compression::worth_compressing` is a plain `fn` pointer, so a list read from a configuration cannot be
  used. An `Arc<dyn Fn>` costs nothing here.
- `RequestBuilder` takes its default limits from a whole `web::Config::default()`.
  `ExchangeConfig::streaming().limits` is the thing meant.

---

## 5. What I looked at and would leave alone

- `filter.rs`, `blocks.rs`, `producer.rs`: one owner each for the length that is owed, for the terminal
  outcome and for the flush rule.
- `BodyBudget` as the only counter of an upload across routes and apps. The repeated `enter` in `Next::run`
  is one answer confirmed at each door.
- `coding::Preferences`: `Unasked` against `Weights`, the permutation asserts and the shared use by files and
  compression are what the other representation facts should look like.
- `files/disk/component.rs`: names are decoded once into a `Component`, and only that can be opened.
- `forwarded.rs`: strict, bounded, no fallback between fields. Only its input type is wrong (T10).
- `sse.rs`: `Prefix` and `Lines` model the byte order mark and the CR/LF cases without a loose flag.
- `Values` and `NoValue`: typed, with a clear statement of whose fault a missing one is.

## 6. Suggested order

1. **B1, B3, B7, B8** and the `CollectionLimits::tighten` part of **D8**: small and independent.
2. **D1**: one owner for refusals. Contained in `refusal.rs`, `reply.rs`, `failure.rs`.
3. **T1**: identifiers. Mechanical, wide, and easier before anything else moves.
4. **T4, T5, D2, D4, D5**: media type, tags, codings and ranges into http-core, with the client and the PAC
   reader as users.
5. **S1**: head and body of a reply. Do it before S2, since it removes much of what would otherwise be moved.
6. **S3, S4, S5** on the new types, then **S2** and **S8** as the last step.
