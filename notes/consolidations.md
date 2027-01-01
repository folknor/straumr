# Consolidations from the design hunt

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

One decision that is answered in more than one place. The unit of an entry is the question.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## CON-022 - Bound RFC 6979 retries and distinguish them from entropy failures

In `crates/straumr-crypto/src/rng/hmac_drbg.rs`, `rfc6979` only stops a permanently
refusing callback at the DRBG reseed interval. Give signing its own attempt limit
and report exhaustion separately from a failed draw. Test the always-refused case
alongside the existing zero-component retry test.

## CON-030 - Distinguish damaged CRL boundaries in crypto

In `straumr-crypto/src/der/pem/blocks.rs`, give the private two-family classifier a CRL family
and let consumers distinguish a relevant boundary, a definitely unrelated block and damage that
cannot be attributed. Check both labels on a mismatch and include unsupported CRL labels in
refusals. In `straumr-pki/src/x509/bundle.rs`, count the first and third kinds as CRL candidates.
Keep reporting uncertain damage until it can be ruled out. Omitting a list can leave an issuer
unchecked. Test a broken key, an unreadable label and both orders of a mismatched key and CRL.

## CON-032 - Structural equality for public keys

In `straumr-crypto`, give `RsaPublicKey`, `EcPublicKey` and `AnyPublicKey` value
equality and replace DER comparisons where that is what callers need. Include
the restriction in equality of PSS keys. The relation in
`straumr-pki/src/x509/cert.rs::certifies` accepts a plain RSA key against
either of two mutually incompatible PSS restrictions, so it cannot itself be equality.
Keep this compatibility rule separate from distrust of the underlying key material.

## CON-033 - Expose OCSP response admission to the signature budget

Give `straumr-pki/src/x509/ocsp/response.rs` an internal `admit_signature` like that
of CRLs. In `pki/ocsp.rs::authenticate`, use the admitted response for the
verification after charging. The response currently owns its signed envelope
privately, so the policy check before charging is repeated inside
`verify_signature_with_policy`. Preserve the distinction between a mismatched key
and an unchecked algorithm.

## CON-044 - One signature admission rule for platform and built-in links

In `straumr-pki/src/signature_registry/mod.rs`, retire `check_verified_link` in
favour of `check_chain_signature` after settling its additional explicit-parameters
requirement. The SHAKE identifiers fix their parameters, and the crypto layer
already excludes restricted PSS keys. TLS system trust requires the public chain
profile, which does not enable SHAKE. The difference under an opt-in policy is
tested in `system/path.rs`. Update that test and the matrix in
`signature_registry/resolve.rs` together. Keep the partial platform reader's
refusal of unreadable issuer keys.

## CON-046 - Centralize exact extra-root matches on native paths

In `straumr-pki/src/system`, let one collection own extra roots and their digest
index. Share the exact DER match and path-ending lookup between `machine.rs`
and both native decision modules. Keep digest hits subject to DER equality,
and keep the distinction between a leaf pin and authority to issue in
`TrustAnchor::grant`. A supplied path already binds both endpoints and excludes
repeats before the path judge treats a single entry as an exact match.

## CON-049 - Carry the platform path size proof across the binding boundary

In `straumr-pki/src/system`, the Windows and macOS bindings meter before
copying but return vectors that forget the result. Have them build bounded
paths that `MachinePath` and `Presentation::supplied` can consume without
metering again. Windows needs one aggregate bound across all simple chains.
Keep the count check before byte checks for known lists, preserve peer
positions and check untrusted paths from other sources. The peer pool
and the platform-selected path have separate allowances.

## CON-050 - Where does the registry's part of a domain end, and who owns that?

*Hunter `tls-trust`; paths relative to `crates/straumr-pki/src/`.*

With the `public-suffix` feature, `registry_suffix` answers for both users. Without it there are two answers: the
last label (`pki/public_suffix.rs`), and "at least three labels" (`domains` in `crates/straumr-proxy/src/pac/wpad.rs`,
whose doc comment still places the list in `straumr-tls`).

The proxy decides by its *own* feature flag (`cfg!(feature = "public-suffix")`). If another crate enables
`straumr-pki/public-suffix` and the proxy's flag is off, the list is compiled in and the proxy still uses the
heuristic. The two uses are security boundaries of the same kind.

*Owner:* `registry_suffix` should say how it knows (`Listed(&str)` or `Implicit(&str)`), and callers decide what an
implicit answer is worth. See also this entry.

`registry_suffix` is public API of `straumr-pki`, included with `#[path]` by `pki/identity.rs`, and used by
`straumr-proxy` for WPAD. It takes a `DnsName` and knows nothing of TLS. It and `ident.rs` belong together, in a
small crate or in a `names` module of `straumr-pki`. The MPL-licensed table would then also be isolated in one place.

## CON-082 - Is this an upgrade, and to what?

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- Request, received: `scan_fields` + `interpret_request` (`upgrade_token && upgrade_offer && Http11`).
- 101, received: `UpgradeOffer::switches_to_offered` lists `Connection` and `Upgrade` again itself.
- WebSocket request: `Listed` in `straumr-ws/src/opening/grammar.rs`.
- WebSocket response: `ClientHandshake::verify_http`, again by itself.

**They disagree** on malformed lists. For `Connection: a b, upgrade` the core says that it is an upgrade and ws refuses it. On
versions, the core reads `HTTP/1.2` as 1.1 by policy (`parse_version`), and ws refuses it with `wire_minor() != 1`, while
RFC 6455 asks for "at least 1.1". `RawHead::wire_minor` exists only for that check, so the policy is owned twice.

`scan_fields` already computes `upgrade_token` for responses too, and drops it. Keep it in `ResponseInfo`.

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

http-core's `scan_fields` sets `upgrade_token` and `upgrade_offer`, and `RequestHead::is_upgrade` combines them. `ServerHandshake::numbered` re-reads `Upgrade`, `Connection` and `Expect` with
`Listed` under a stricter rule (one malformed member spoils all). A list that passes it always satisfies the lenient one, which a test holds. The strictness is a deliberate choice, but it is about HTTP lists, not WebSocket.

`Expect: 100-continue` without a body is a real difference: http-core reports `expects_continue() == false`, as meaningless, and this crate refuses with 400 `UnexpectedBody`. The facts exist in http-core but are not
exposed. Expose them there (`connection_options` well-formed, expectation present) and make this function one list of rules over accessors. The field loop with a dozen locals would go.

The version rule differs as well: http-core reads `HTTP/1.2` to `HTTP/1.9` as 1.1, as its own documentation says, while `numbered` and `verify_http` go to `raw().wire_minor()` to refuse them. RFC 6455 section 4.2.1 asks for
"HTTP/1.1 or higher", so for requests http-core's reading seems the right one.

**Refusals of openings with an HTTP version of 1.2 to 1.9** seem stricter than RFC 6455 for requests (this entry).

## CON-084 - "Must the connection close because the body was not read?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`ServerConn::response_persistence` decides `CloseReason::UnreadBody`. `Exchange::before_reply` in the server decides the
same from its own upload state and calls `set_keep_alive(false)`, so the reason becomes `Disabled`. The server has cause to
ask separately (the parser runs ahead of the application), but it has no way to tell the engine why. An engine call that
takes a `CloseReason` would keep it.

## CON-086 - "What happens when the caller's buffer got shorter?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`UpgradeHeadScan::follow` starts over. The openings of `straumr-ws`, which drive it outside of tests, only ever append, so
nobody needs that contract.

`UpgradeHeadScan` also refuses a bare CR earlier than `LineScan` does, which its documentation admits changes the error by
arrival. `sections.rs` needs `early_bare_cr` and a branch per case to model that. Either `LineScan` should do it for
everybody, or nobody should.

## CON-105 - Content coding in the HTTP client when resuming a download

In `crates/straumr-http/src/resume.rs`, a present Content-Encoding must be a
single field equal to identity. In `decode.rs`, the decoder walks the list
elements of all the fields, ignoring identity and empty elements.

Check whether resuming a download needs the stricter spelling. If it does,
document why and cover the difference in tests. Otherwise the predicate
`straumr_http_core::ContentCoding::is_coded` over the shared list splitter
already answers whether any coding changes the bytes. Keep the separate
checks for unknown and stacked codings when choosing a decoder.

## CON-106 - What is a byte range?

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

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

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

*Byte ranges.* `resume.rs` parses and writes `Content-Range` and `Range`,
`straumr-server/src/web/{conditional,files}.rs` does the opposite halves, each with its own span
type and number parser. Client and server each decide what a range means. A `ContentRange` and a
`ByteRange` in `straumr-http-core` would own it, next to `EntityTag`, which both sides share.

## CON-121 - Sharing the HTTP/1.1 upload steps

In `crates/straumr-server/src`, `exchange::UploadTime` covers both decoding
and delivery. `UploadPump` decides the next parser step, the deadline for a
read or Continue and the classification of a failed read.

What remains separate is how the web drivers advance between those steps.
Compare `streaming/drive.rs` (a channel to the reader) and `streaming/blocking.rs` (the
connection lent to the reader). Both keep a count of decoded bytes left,
decide when to gather more, and account for time spent waiting. The first
charges a successful wait and distinguishes a read that never waited. The
second charges even a failed wait and uses `ReadOrigin::Waited` for both.
No difference on the wire has been demonstrated.

Consider moving that bookkeeping into the pump while keeping the mechanics
of lending and delivering in the drivers. A synchronous handler can hold
the only thread on the blocking server.

## CON-127 - "What may be done to bytes that something describes?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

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

## CON-128 - "What does a negotiated answer have to say?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

Group the preferences and construction of the 406 and 503 in one `Negotiated` in `coding.rs`.

## CON-130 - Which reply a failure gets

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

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

## CON-131 - "Is this a retrieval?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`conditional::plan` has `matches!(method, GET | HEAD)`, `files::method_refusal` uses `MethodSet`, and
http-core has `fallback_method`, `announce_empty` and `Kind`. `QUERY` is registered in
`crates/straumr-http-core/src/method.rs`, but `plan` answers a matching `If-None-Match` on it with 412, and
`announce_empty` says that an empty `QUERY` needs no `Content-Length`. Both are worth checking against the
specification of `QUERY`, which I did not have at hand. The method table is where such answers belong.

## CON-132 - What does the 101, and the refusal, look like? Two renderers each, held in step by a test

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- 101: `Decision::write_fields` (raw) and `Decision::response` (`opening/server/upgrade.rs`, as a `Response`).
- Refusal: `write_refusal` (`opening/server/error.rs`) with `fields::refusal_fields`, and `RequestRefusal::response` (`opening/server/upgrade.rs`).

`raw_and_http_responses_agree` compares them for a handful of values. That is the pattern of two copies with a test between them. It takes `retry-after`,
which only one side has, and any future field, on faith. `ResponseFields { next: 2 }` in `end_to_end` relies on the number of entries in `fields::SWITCH`.

Owner: build one `Response` and let http-core serialize it, with an entry point that does not need a `ServerConn`. Both raw writers then disappear, and with them
`fields::Size`, `SWITCH` ordering tricks and several `expect`s. Also, "advertise WebSocket" follows from `status == 426` (`fields::required`), not from the
cause, so any caller of `write_refusal(426)` gets it. That should be a property of the refusal.

## CON-138 - Is a frame header legal? Decoder and encoder each have the rules

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`FrameHeader::decode` and `FrameHeader::encode_to_slice` list the same rules (final control frames, 125 bytes, 2^63 - 1) with two sets of errors. The documentation promises that they are the same. With STR-234 the encoder cannot
be given an illegal header, and only the decoder decides. The 125 is applied in `ControlRef::new`, `decode`, `encode_to_slice` and, less two as `MAX_CLOSE_REASON`, in `CloseFrame::new`.

## CON-140 - Which subprotocol lists are valid, and which was chosen?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Uniqueness and syntax are checked in `Offers::insert`, again in `Subprotocol::list` with a `HashSet`, and once more by http-core's `upgrade_tokens`, whose failure cannot happen then. `SubprotocolOffer::new` checks the count before
`Offers::insert` does.

The result of the negotiation has six shapes: `Selection { span, token }`, `Negotiated { selected: Option<Span> }`, `Decision::protocol() -> Option<&str>`, `Upgrade::selected_protocol()`, which *parses it back out of the rendered response*,
`SelectedProtocol(String)` on the client, and `OpeningResponse::Opened { protocol: Option<&str> }`. One owned, redacting `Subprotocol` type should be the offer entry, the server's preference and the selection for both roles.

## CON-141 - How long is a header line?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`with_origin` and `with_header` in `opening/client/request.rs` add `name.len() + 4 + value.len()` by hand. http-core owns that as `wire::field_line_len` (`pub(crate)`). `with_protocols` in the same file shows the better way: set the value, then call `minimum_size()`.

## CON-146 - How long does a reader wait for the last answer, as the fuzz oracles see it?

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`devtools/fuzz-ws/src/losses.rs`, `openings.rs` and `pump.rs` define `ANSWER = 1_000`, `SECOND = 1_000`, `TURN = 64 + 1` and `TURNS = 3 * 64 + 1`. The comments name `straumr_host::stream::LAST_ANSWER_TIME`, which is public and could be used. An oracle may be independent on purpose, but then a changed constant looks like a driver bug.

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`straumr_host::stream::LAST_ANSWER_TIME` is public. `losses.rs` (`ANSWER`), `pump.rs` (`ANSWER`) and
`openings.rs` (`SECOND`) each restate it as `1_000`, each with a comment that names the constant. One
restatement would be a deliberate independent expectation. Three in one crate is a copy. Put one in
`line.rs`, either derived or deliberately literal.

## CON-183 - Remaining settings inventories and guide generation

The HTTP client inventory and the rustdoc reader in client/defaults.rs still
list fields beside the implementation. Consider generating field documentation
and guide tables from the settings declarations. WebSocket and proxy settings
still have cross-crate checks in family-tests/tests/settings.rs.

The two HTTP core tables now have a single check in straumr-http-core/tests.
Server, HTTP, proxy, SFTP and signer checks use their owners' values and
share the test kit's table and unit rendering.

## CON-192 - Who reads the patience of the tests, and which times follow it?

*Hunter `test-kit`; paths relative to `crates/`.*

- **`patience`** is parsed in Rust and again by a regular expression in `scripts/check_workspace.py`.
  They agree now. The script could run the one test that reads it.
- **`patience()` against own times.** Several proxy tests keep `CONNECT_TIME = 10 s` for connectors
  on the system's clock and server tests have `PROMPT = 5 s`. `PROMPT` is documented and
  deliberate. A real-time connect limit equal to the default patience is not adjustable on a slow
  machine, where only the patience is raised.

## CON-194 - Is a reallocation an allocation?

*Hunter `test-kit`; paths relative to `crates/`.*

**Allocation counting** exists as `Counting`, `Heap` and the bench's `Counting`, with three
definitions of what a reallocation is: an allocation in the first two, its own count in the bench.
Numbers from tests and benches cannot be compared.

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`alloc.rs` and `straumr-test-support/src/counting.rs` are two counting allocators. They answer different questions (all threads and size classes against one thread), so this is a duplicate of code and
not of a decision. Leave it, but use one definition of whether a reallocation is an allocation: `counting.rs` counts it as one, `alloc.rs` does not. Figures from tests and benches with the
same name do not agree.

## CON-196 - How is a scratch directory named?

*Hunter `test-kit`; paths relative to `crates/`.*

**`Scratch` in the fuzz watchdog.** `devtools/fuzz-engine/src/watchdog.rs` builds unique names from
the process ID and the time, where the kit has a counter and exclusive creation. Harmless, but the
same question.

## CON-199 - Who states the longest fuzz run, the names of targets and the version of the rules?

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `MAX_SECONDS = 120`: `cli.rs`, `fuzz_runner.py`, and as text in the help ("1-120"). The two constants
  are held together by a comparison in `inventory`, so this is a pair kept in step by a check. The engine
  already prints the value, so the runner could just take it. It also uses its copy to validate **old**
  rows of the log, so lowering the limit makes the history malformed.
- What a valid target name is: `target.rs::check_targets` and `fuzz_runner.py::valid_name`, both with the
  reserved words `minimise` and `replay`, which are a third time in the dispatch of `cli::main`. With real
  subcommands (`run NAME`), no name is reserved and the rule can go.
- The version `RULES = 3` and the file `rules`: two copies compared at run time. Read the file.

## CON-201 - HTTP/2 frame builders outside straumr-test-support

straumr-test-support::http2 owns the frame reader, writer and names. Each of these still builds
frames by itself: `frame` in crates/straumr-http/tests retired.rs, replay.rs, protocols.rs and
driver.rs, devtools/bench http_client/peer_h2.rs and server/load/h2.rs, and
devtools/fuzz-ws/src/pump.rs.

## CON-202 - Smaller decisions of the fuzzers with two owners

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `LONGEST_HELLO` in `tls_handshake.rs` stands for two limits of `straumr-tls` that happen to be equal:
  `MAX_CLIENT_HELLO` in `hear`, and `MAX_HS_PEEK` in `run` (`talk.undecided > LONGEST_HELLO`). If either
  moves, one use is wrong. Two constants.
- `path.rs::RUNGS = 10` and `reference.rs::INTERMEDIATES = 9` say the same thing. Derive the first.
- Whether output is lost, and who found out, is tracked by `Wire` (`lost`, `after_loss`) and again by
  `tls_stream::World`, `line.rs::Inner::call` and `server.rs::Line`, since `Wire` does not say it per
  call. `Answer` could carry it.
- When a side can go on: `Wire::next` mixes input and room, so `line.rs::Inner::next` takes `full` out of
  the wire, asks, and puts it back, and `server.rs` works the room out by comparing `full.until`. Give
  `Wire` a `next(Way)`.

## CON-205 - Keep legacy fixture directory names distinct from key identities

The instruments identify loaded keys consistently, and the signature workload shares its
scheme and key table with Lua. The fixture generator still has historical names like rsa
and ecdsa for directories and deterministic seed inputs. Those names cannot be changed
as report labels without changing the generated files. Separate seed and directory
identifiers from key identities in the generator, and check the PKI fixture-specific
issuer and subject expectations against the generated manifest.

## CON-206 - Who may sign with a key, and how an identity is loaded

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Five loaders: `crypto.rs::Identity::load`, `tls_stream.rs::Party::load`, `http_client.rs::identity`, `pki/web.rs`,
`server/load/serving.rs::identity`. The question they each answer is "which keys may be a TLS identity here": the first takes ML-DSA, the
second to fourth refuse it, the last leaves it to `Identity::from_der`. The related question, whether the issuer's P-256 key is acceptable, is
answered in `manifest.rs` (`p256_issuers`, for CRL fixtures only), hard-coded in `pki.rs::chain_verify` and `pki/web.rs`, set in `crypto.rs`,
`negotiation.rs`, `tls_stream.rs`, and forgotten in BUG-167. Owner: `TlsFixture { root, leaf, key, client .. }` with `client_policy()` and
`server_policy()`, the only way to a config in a bench.

## CON-207 - When two in-memory sessions are done

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`crypto.rs::handshake` (until both are complete; the callers then add two more passes themselves in `tls_bulk`, or none in `tls_handshake`
and `tls_key_exchange`), `crypto/negotiation.rs::Exchange::run` (until neither has more to say), `tls_stream.rs::handshake` (the same, and then checks
completion), `pki/web.rs::Server::handshake` (until both are complete). So `tls-handshake` leaves whatever follows the handshake unsent and
uncounted, while `tls-negotiation` includes it. Both call the result a whole handshake, and both report allocations and time for one.
Whichever is meant should be decided once and named.

## CON-209 - Whether a run is isolated, and by what

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Each workload calls `network::own` or `isolate::enter` at a place of its own choosing. There are two mechanisms for one question: an environment
variable with the old namespace id against `--map-current-user --keep-caps`, and an argument `--inside` against `--map-root-user`. Whether TCP
means isolation is decided per workload: `ws/messages.rs`, `ws/handshake.rs` and `tls_stream/data.rs` test `transport == "tcp"`. The evidence is the string
`linux_net` or `linux_net_mount`. A run that is not isolated says nothing, so an old record and one that needs no network look alike. Some workloads validate
after the re-exec (`http-body`, `http-callers`, `ws-handshake`), others before. Owner: an `Isolation` value on the registry entry, applied by the runner, always
reported (`none` too).

## CON-210 - Whether a thread has ended, and how `/proc/*/stat` is read

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`procfs.rs::task_file` says a task is gone if its directory is, and reports any other error. `server/idle.rs::switches` treats *every* failed read as "the
thread ended while we looked", so a permission or format problem silently shortens the list from which `voluntary_switches` and the thread counts
are made. `procfs::stat_ticks` and `switches` also split `stat` around the name in two different ways. `resident_kib` exists twice with different integer types
(`procfs.rs` `usize`, `server/load/stats.rs` `u64`), and `tls_stream/idle.rs::Resident` reads the same file a third way. Owner: `procfs::Task { id, started, ticks,
switches }` and one `Memory` sample.

## CON-211 - Facts of the crates copied into the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Each of these is a decision of a measured crate, restated:

- compression from 256 bytes: `MIN_LENGTH` in `http-compress.lua`, while `http/compress.rs` reads `Compression::default().min_length`. The script calls it
  a rule both "work out each by itself". It is still a copy: a new default in the crate fails good runs in Lua only;
- 1 MiB connection window: `server/load/upload.rs::CONNECTION_WINDOW` and `server-upload.lua`;
- 128 workers: `server/load.rs::MAX_WORKERS`, a literal in `server-reply.lua`, `max = 128` in TOML three times;
- 100 streams (`MAX_STREAMS`, TOML three times); 256 remembered resets (`peer_h2.rs::RECORDS`), reset budgets in the prose of `http-cancel.lua`;
- pool retention of one second: `callers.rs::UNDECIDED` and `expected_dials`; the script notes that a change must be repeated in the instrument;
- 16 shared lookups (`proxy/open.rs::SHARED`), 9 s connector limit (`down.rs::MAX_DEADLINE_MS`), 3 s lookup (`settings.rs::MAX_LINGER_MS`);
- thread names as evidence: `straumr-http-`, `straumr-read`, `straumr-stderr`. `sftp/open.rs` says these are deliberately independent, and they
  are checked before use, so I would leave them.

Where the crate can expose the number (`Compression` already does), the instrument should read it and put it into the record as a `knob_`, as
`server-idle` does with `idle_buffer_bytes`; the script then compares against the record and holds no copy. This also survives `--commit` runs of
revisions with other values, which literals in a script do not.

## CON-212 - Fixture facts written in several places

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- "few is 3 names, many is 100": `fixtures/web.rs` (twice), `manifest.json`, `web-verify.lua::DNS_NAMES`. The instrument is not told which was asked for and
  accepts either (`pki/web.rs`: `names != names_few && names != names_many`), so only the Lua constant notices the wrong leaf.
- a listing page has 100 names: `sftp/server.rs::PAGE` and `/ 100` in `sftp-list.lua`.
- the body `ok`, the `Content` pattern of 251 bytes in five variants, `x-bench-*` fields: duplicated code only, harmless.

## CON-213 - What is a valid reply

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Five hand-written readers judge HTTP/1.1 replies: `server/load/h1.rs`, `http/reply.rs::Client`, `server/idle/peer.rs`, and as origins `http_client/peer_h1.rs` and
`proxy/peer.rs`. They disagree on what they accept. `load/h1.rs` takes any case of a header name and refuses double framing; `http/reply.rs` wants the exact lower-case line;
`idle/peer.rs` looks for a substring and would not see a second `content-length`. Writing them apart from the crates is right (see BUG-172). Writing them apart from each
other is not. `crates/straumr-test-http1` already owns a reference parser for this purpose, and no bench uses it. The two HTTP/2 framings (`http_client/peer_h2.rs`,
`server/load/h2.rs`) and three HPACK string writers (`http/hpack.rs`, `http_client/heads.rs`, `load/h2.rs`, the last with BUG-174) are the same case: one small
independent `wire` module for peers.

## CON-214 - Who computes quantiles, and records latencies?

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common::rank` is one owner for the rank, which is good. Around it: per mille in `common`, percent in `tls_stream/connect.rs::percentile` and
`ws/peer.rs::percentiles` with a `* 10` each; exact vectors in `http_client`, `tls_stream` and `ws`, a histogram accurate to 1/64 in `server/load/stats.rs`; an empty
sample is left out in three of them and reported as 0.0 by the histogram. One `Latencies` with storage reserved before the window (fixing BUG-170), and with
its resolution in the record.

## CON-215 - Whether `sftp-server` can be run

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Eight scripts carry the same `preflight` that starts it with `-h` and only looks at `start_error`; `sftp/open.rs::sftp_server` uses `executable()` and has its own search path. The
instrument's answer is the one that counts. If the early refusal is worth keeping, it belongs in `benches/lib/sftp.lua`, as the rest of what they
share does, together with the `--clock tokio` and `--sftp_server` rules that six scripts repeat.

## CON-220 - The layers of crates are explained once for each crate

`docs/lints.md` has a section for each crate whose modules are layers (`straumr-sftp`, `straumr-pki`, `straumr-tls`,
`straumr-http-core`), with nearly the same explanation each time: what the textlints find, that tests are left out, and
what the files that are the root of a layer may not say. One section with a table of crates and rules, and each crate's
own exceptions, would do.
