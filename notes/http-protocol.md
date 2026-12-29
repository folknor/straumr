# HTTP messages and engines, shared by client and server

Work on what HTTP means and how it is written: methods, statuses, fields, codings and tags that client and server both judge, the grammar and engines of HTTP/1.1, and frames, HPACK and the connection of HTTP/2. It lands in `straumr-http-core` and, where a rule has several owners, in the crates above it that have a copy.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# Rules with several owners

## MSG-001 - Which empty requests get a length of zero is written three times

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`client.rs::write_request`, `straumr-http/src/session/http2.rs` and `straumr-server/src/web/build.rs` each pick POST, PUT and PATCH for an explicit length on an otherwise empty request. They agree today. This is distinct from whether a method admits a body, and from explicitly requesting a streamed length of zero. Give the core a predicate on `&Method` for this one default. Exercise empty requests through all three builders in a family test and lint the repeated three-method match outside the owner.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**In agreement today.** `client.rs::write_request`, `straumr-http/src/session/http2.rs::begin` and `straumr-server/src/web/build.rs::RequestBuilder::body` each pick POST, PUT and PATCH to announce zero for an otherwise empty request. Explicit framing remains a separate input. `write_request` and `h2/conn/outgoing.rs::Section::request` also independently identify TRACE and CONNECT as bodyless sends. HTTP/1's CONNECT writer rejects even an explicit Length(0), while incoming `interpret_request` and HTTP/2 allow a zero length. Preserve direction and protocol as named policy differences.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

A second method table answers whether empty content warrants explicit length. Core `client.rs::write_request` chooses a zero-length encoder for POST, PUT and PATCH on an empty body. `session/http2.rs::begin` independently retains zero Content-Length for those three. They agree. `session/http1.rs::begin` delegates empty framing to the core, so its omission of a header there is no third answer.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

Three answers agree on POST, PUT and PATCH. HTTP/1 goes through `straumr-http-core/src/client.rs::write_request` and its private method kind. `session/http2.rs::H2Engine::begin` matches HTTP methods directly. `straumr-server/src/web/build.rs::RequestBuilder::body` has its own array to simulate the client. Put the implicit empty-length policy on the core method classification and expose a query taking a method. Keep explicit H1 length and chunking choices distinct. A method addition should require deciding this alongside its other method properties.

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Protocol-specific empty bodies.** HTTP/2 explicitly generates length zero for empty POST, PUT and PATCH. HTTP/1 leaves framing unspecified for every empty body. This is an actual difference in adapter input. Put the method choice and expectation eligibility in one request framing plan with explicit protocol exceptions, and test emitted heads for both protocols, including a zero-length reader after preflight.

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Empty request framing has three owners.** `build.rs::RequestBuilder::body`, `straumr-http-core/src/client.rs` and `straumr-http/src/session/http2.rs` all single out POST, PUT and PATCH for a zero length on an empty ordinary request. They agree today. Put the method predicate in HTTP core and compare the three paths over the built-in methods and an extension method. Keep the explicit streaming length distinction in the HTTP/1 encoder.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`build::RequestBuilder::body`, `straumr-http-core/src/client.rs::write_request` and `straumr-http/src/session/http2.rs::begin` each spell POST, PUT, PATCH. They agree for ordinary empty buffered requests. Core HTTP/1 separately handles an explicitly length-declared stream. Put the default for an empty buffered request in core method semantics and use it from all three. Keep protocol restrictions and explicit stream promises at the respective writers.

## MSG-002 - The list of known methods is written three times, and QUERY is in none

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`Kind` declaration order, `from_bytes` and `REGISTERED` repeat the same nine methods. `precise_membership_and_allow` checks positions for entries in the array. It cannot catch a method absent from all three. QUERY still works in `MethodSet`, but takes extension storage and sorts with extensions in `write_allow`. The storage and order distinction matters to callers reading "registered methods in registry order."

Generate the classifier, built-in list and bit positions from one declaration. Assert the bit count fits and test Allow ordering with QUERY and a lexically earlier extension. A local test cannot discover every new upstream associated constant. Keep an explicit list of which methods deserve a fast path and review it on dependency updates.

## MSG-003 - Which redirect a status is gets decided in the core and again in the client

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Redirect semantics are spread between the core and client.** Core `Status::is_redirect` lists 301, 302, 303, 307 and 308. `RedirectPolicy::next` independently selects 303 except HEAD and 301/302 for POST by number. A new recognized code implicitly preserves the method and body. Give the core a redirect classification and match it exhaustively in the client. Test every status against POST, HEAD and a method that normally preserves the body. Similarly use core `PARTIAL_CONTENT` in `Download::length` and derive the expected status in the explanation of `ResumeError::Status` from it.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

Core `status.rs::Status::is_redirect` lists 301, 302, 303, 307 and 308. `RedirectPolicy::next` converts back to u16 and partitions that list into POST rewrites, non-HEAD rewrites and the implicit remainder. Today they compose correctly. A new recognized status gets preserve-method-and-body behavior without a decision by the client. These are two projections of one classification. Have core return an optional redirect kind (301/302, see-other, preserve), derive membership from it, and exhaustively match it in the client's method policy. Keep the choice to rewrite POST in the client.

The rewrite bit then drives several consequences in `next` including cross-origin body checks, selection of a body, removal of representation fields, method and Expect. Make the result a transition carrying either the preserved request content or a GET with no content. Preserve today's refusal ordering, including malformed Location before the hop budget and cross-origin body before unreplayability. The repeated `well_formed` at admission checks the same parser and determines a different refusal context. It is a useful recheck.

## MSG-004 - The grammar of an entity tag is written on either side

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Strong tag syntax has two implementations.** `resume::tag` and `straumr-server/src/web/conditional.rs::EntityTag::parse` express the same opaque byte set by exclusion and inclusion respectively. The server also recognizes weak tags. The client API takes a string even though the parser and response comparison use bytes, so a valid non-UTF-8 opaque value cannot round-trip through that API. Put the borrowed parser in HTTP core and require a strong tag when building a download. Test every byte inside quotes, weak prefixes and a tag containing a non-UTF-8 byte.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

A strong validator belongs in a byte-backed type. `tag` and `single` operate on bytes but the public functions require &str and Download stores String. A quoted tag containing a lone byte 0x80 passes the byte predicate and cannot be supplied through that API. The non-ASCII test uses UTF-8 é, which does not exercise this difference. Accept a checked HeaderValue and compare exactly. Construct sized and unsized pins in one operation instead of modifying an Option through unwrap. Preserve the exact end-of-body check in BodyBudget independently of response head validation.

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Entity tag syntax lives on either side of HTTP core.** `conditional.rs::EntityTag::parse` and `straumr-http/src/resume.rs::tag` independently check the quotes and opaque octets. They agree for strong tags. The resume client needs only strong ones, and the server also uses weak ones. Put the borrowed byte parser and strength in core, with a strong-only accessor. Check all 256 possible interior bytes, weak prefixes and empty tags on both paths. Keep the special list walk in `conditional::tags` since backslashes there are literal.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`conditional::EntityTag::parse` and `straumr-http/src/resume.rs::tag` independently spell the opaque-byte grammar. The strong subset agrees, including high bytes and literal backslash. Put the byte parser and strong refinement in HTTP core. Keep resume's exact pin check and conditional list parsing local. `conditional::plan` passes a field name and an independent strong bool to `tags`, while If-Range calls `matches` with true directly. Bind If-Match, If-None-Match and If-Range to their own comparison and cardinality rules. The existing choices are correct for the policies in this code. A generic quoted-string list walker would change opaque-tag semantics.

## MSG-005 - Which codings exist, and in what order, is listed by hand

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`straumr-http-core/src/coding.rs` manually lists variants, ALL, token spellings and an alias. `decode::ACCEPTED_CODINGS` reverses ALL and removes identity. `coding` accepts one known nonidentity coding, `decoder` separately constructs it, and `report` maps the coding again. They agree today. Client advertisement order depends on a shared enumeration order. Adding a variant to the enum and exhaustive matches can still omit it from ALL. The advertised-token test starts from the same list and cannot see the omission.

Generate the core vocabulary, canonical token, aliases and enumeration together. Own client support separately with an exhaustive conversion to optional decoder kind and an explicit preference order checked for completeness and uniqueness. Let that kind construct its adapter and identify the diagnostic coding. Identity then cannot reach the decoder's invariant branch. Preserve pass-through for unknown and stacked codings and the stricter independent resume rules.

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Identity and preference order.** `../web.rs::is_coded` and `reply.rs::unreadable` spell identity independently of `ContentCoding::Identity.token()`. `coding.rs` uses the order of core's `ContentCoding::ALL` for ties, discriminants for indexes and a separate `UNASKED` order for a missing field. The orders intentionally differ. The array lengths alone would allow a duplicated entry or an omitted enum variant. Use the token accessor for input and the 415 hint, make order a named negotiation policy and test that both orders are permutations and every coding round-trips at its index. Preserve `tests/content_coding.rs` and `tests/web/coding.rs` distinctions between absent, empty, excluded and unknown.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`straumr-http-core/src/coding.rs` gives each coding a discriminant by declaration order and separately lists `ContentCoding::ALL`. `coding::weights` writes exact entries by discriminant but builds the final array with `ALL.map` in enumeration order. `Preferences::accept` and `ranked` read that array by discriminant. They agree today. Reordering ALL to change tie preference alone would assign some clients' weights to different codings. Equal array lengths prove neither identity nor uniqueness. `ContentCoding::parse` also searches ALL, and `straumr-http/src/decode.rs::ACCEPTED_CODINGS` reverses it for the client offer.

Give core one exhaustive coding definition with token, aliases and a typed coding-indexed container. Generate enumeration from that definition. Keep tie order and absent-field order as named server preferences with compile-time permutation checks, and make client offer order explicit. `UNASKED` deliberately differs from ties. Use a bounded thousandths type for qualities and resolve exclusions once. Derive acceptance and ranking from the same effective preferences, including the unasked case.

## MSG-006 - Rules on statuses and bodies are copied into the web layer

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Response status rules are copied in the web layer.** `reply.rs` checks 101 independently in conversion and stream construction, 101 or a 2xx in handoff, and 204, 205 or 304 in `filter_body`. HTTP core already owns `response_kind`, `must_be_empty` and `Status::hands_off` in `status.rs`. The early checks lack a method, so they can only judge eligibility. Expose status-only predicates there and keep final method-aware validation. Exhaustively compare filter and handoff eligibility with core for all final statuses, including HEAD and CONNECT in the final checks.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Reply::filter_body` excludes 204, 205 and 304 by number and upgrades by body variant. `Reply::from(Response)` and `Reply::body` each special-case 101. `Reply::handoff` spells 101 or 2xx. Core `status::response_kind` and `must_be_empty` already encode those distinctions with the method. The results agree for valid ordinary replies. Expose a method-independent content capability and a handoff candidate classification derived from core semantics. `Status::has_complete_representation` alone would also exclude 206, which the generic filter currently leaves to its caller. Keep `drive::answer` and `h2/job.rs::answer` checking the actual exchange. Driver support is a separate question.

## MSG-007 - That GET serves HEAD is decided twice

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`router.rs::Router::resolve` implements the fallback when choosing a handler. `straumr-http-core/src/method.rs::MethodSet::allows` does it for membership and hence `write_allow`. `web/files.rs` uses the set. These agree today. `../tests/router.rs::get_only_route_allows_and_advertises_head` checks both surfaces. Put the ordered eligible methods on Method in HTTP core, or provide a method match returning Exact, Fallback or None there. Derive both membership and handler choice from it. Preserve the router's path precedence before method exactness. A literal GET currently beats a parameter HEAD for the literal path.

## MSG-008 - A trailer is checked by the same two steps in two places

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Trailer validation is the same two-step procedure twice.** `reply.rs::Trailers::field` and HTTP core `fields::check_trailers` both prefer TrailerNotAllowed over `validate_field`. The web builder needs to remember the first error immediately and core must also serve callers supplying raw slices. Have both call a public single-trailer check in core. Test a forbidden name with an invalid value and multiple bad fields for error precedence.

## MSG-009 - What makes a valid target is spelled in several places

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`wire.rs::upgrade_get`, `grammar/authority.rs::OriginForm::parse` and the origin arm of `parse/interpret.rs::check_target` share slash and target-character requirements. OriginForm also accepts an asterisk. Use a checked path-and-query type inside the wider form and require it for GET. Test that the asterisk remains available to OPTIONS only in method-aware writers.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`TargetForm::classify/check_target`, `OriginForm::parse`, `wire::upgrade_get`, `h2/conn/fields.rs::map`, `h2/conn/outgoing.rs::Section::request` and the slash check in `straumr-http/src/transport.rs` distribute the slash and OPTIONS-only asterisk rules. They largely agree when combined. The public OriginForm alone accepts more than the GET writer. Centralize path and asterisk recognition, then project allowed forms by method and protocol. Keep HTTP/2 extended CONNECT's separate mapping.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`src/router.rs::is_path` used by pattern parsing and `App::rewrite`, and `straumr-http-core/src/raw.rs::OwnedRequestHead::set_path` spell leading slash, absence of query and target character validation independently. `App::rewrite` and `set_path` also separately recognize origin and absolute forms. They agree. Core should expose a checked request path and a target-form capability. Keep checking intermediate rewrites before the next callback and final installation against the head's size limits. The empty-to-root convention belongs to App. The repeated checks serve different purposes, the definitions of validity should be one.

## MSG-010 - Which field names have a special role is listed in several places, one of them a mask of lengths

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`parse/interpret.rs::scan_fields` has seven field names, a hand-built bit mask of their lengths and a separate upper bound of 17. The seven lengths match today. A new branch can compile and never run if its length misses the mask. Proxy handling also infers which name matched from its length. Generate the filter and dispatch from a field enum or remove the prefilter. Test every declared spelling in mixed case against the unfiltered classifier, including the proxy-only case. An exhaustive match then makes adding a recognized name require a decision.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`parse/interpret.rs::scan_fields` has a hand-written length mask, maximum 17, string comparisons and a second length check to tell Proxy-Connection from Connection. The mask currently covers the recognized names. A new comparison can compile while its length is silently skipped. `fields.rs::ReservedHeader::for_name` and the web RequestBuilder independently identify Content-Length and Transfer-Encoding as framing. `check_request_field`, `interpret_request` via scan_fields and `raw::validate` recognize Host and check uniqueness. A static field-name classification in `fields.rs` should generate the length dispatch and return a known role or Other. Project the overlapping properties independently. Transfer-Encoding is both framing and hop-by-hop. Keep the existing shared HOP_BY_HOP and trailer predicates as one decision each, and keep the independent validation of foreign storage.

## MSG-011 - How urgent a stream is has no type, and three places treat a wrong value differently

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Urgency has no range-bearing type.** `conn/priority.rs` admits 0 through 7 and exposes a public `u8`. In `straumr-server/src/web/h2.rs` initial admission clamps to 7, updates assign directly, and scheduling indexes arrays of length 8. Events from the current parser are in range. Represent urgency as a checked value with a count and an index conversion. Use that for admission, updates, turns and queues. Test all legal values and the default on invalid input. The public incremental flag reaches the core caller, even though this scheduler uses only urgency.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

FrameHeader.len is a 24-bit length, max_frame_size is a negotiated ceiling with a different minimum, Priority.weight is the wire byte, and `conn/priority.rs::PriorityParams.urgency` is a public u8 despite the parser's 0 through 7 domain. Give urgency a checked type with a scheduler index. The web driver clamps it on admission, assigns it directly on updates, and converts it to an index in the scheduler. Parsed updates are in range today. Keep incremental separate from the old PRIORITY weight.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Conn::track` clamps initial urgency to 7, `digest` directly assigns updates, and `fill` indexes eight buckets. The core parser in `straumr-http-core/src/h2/conn/priority.rs` accepts 0 through 7 and otherwise defaults the member to 3. Valid parsed events agree. An arbitrary public `PriorityParams` can carry any u8. Put a bounded urgency with a bucket count and index in the core and pass it unchanged. The scheduler currently ignores incremental and rotates equals. Document that as scheduler policy.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Priority range is represented three ways.** HTTP core's `h2/conn/priority.rs` parses urgency in 0 through 7 and defaults invalid values. `h2.rs::track` clamps to 7, later priority updates assign directly, and `Conn::fill` indexes arrays of eight using the value. A hypothetical out-of-range value would be handled differently at all three sites. The parser currently bounds it. Make urgency a checked core type with an index and a count used by turns and queues. Test initial priority and updates against the same table. This is a wire range, outside the chosen-number lint's purpose.

## MSG-012 - A web host is checked for its dots in two crates

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`OriginHost::from_url` and `straumr-ws/src/url.rs` each reject a lone dot and a double final dot. The latter explicitly wants the same decision even without dialing. `OriginHost::tls_name` then strips a dot, while TLS `ident.rs::ReferenceName::parse` has its own root normalization. Put the web-host shape rule on HTTP core's parsed host view. Keep TLS identity normalization with ReferenceName. Preserve URL canonicalization, the `from_parts` host comparison, and the loopback policy's separate check of a physical pin. Those checks establish different facts.

## MSG-013 - The last second that HTTP can write is written twice, and a leap second can go past it

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`date.rs::HttpDate::MAX_SECONDS` and `straumr-tls/src/x509/time.rs::Time::LAST_UTC_SECOND` both say 253402300799. Both crates use straumr-base's calendar. HTTP clamps formatting there and TLS has tests for the next year. Move the calendar endpoint or a const calculation to the shared calendar and keep each format's policy local. Test the preceding, last and following seconds against independent date strings. The day length also appears as 86400 and 86_400 in the two directions in date.rs. Share a calendar conversion constant where doing those calculations.

There is a related asymmetry in HTTP alone. The parser maps a leap second at the end of a day to the next midnight. At the end of 9999 that is MAX_SECONDS + 1. The rolling two-digit year calculation also permits a year after 9999 when supplied a clock near the ceiling. Formatting clamps either value. Document the distinction between a parsed Unix time and a printable HTTP date, and test these boundaries with the already injected clock. Avoid silently changing the accepted date language.

# Heads of HTTP/1.1

## MSG-014 - A response is parsed without knowing its request

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`parse/interpret.rs::interpret_response` takes a method classification and a separate `proxy_connection: bool`. `client.rs::RequestPlan` carries that bit, the method, a list of offers, an upload and mutable persistence. The public one-shot and upgrade scanners take just a Method. There is no value a caller can pass to say that this GET used absolute form. Nor can a caller tell from the type of a parsed 101 whether anyone checked the offer.

Make a small copyable `ResponseContext` from the checked request, with method semantics and a named route (direct, absolute-form proxy, CONNECT). Allow explicit construction for parsers without the original request. Give owned construction, stateless scanning, upgrade scanning and the queue the same input. Keep the current request's write progress and negotiated offers in the live exchange. Distinguish an indicated hand-off on a parsed head from an authorized transition of the engine. The stateless parser can legitimately report an indication without knowing anything about the upload. Preserve the distinction between the head's persistence and the connection's cumulative restrictions.

## MSG-015 - The facts of a head can be separated from its bytes and then contradict them

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`raw.rs::RequestHead::copy_into` hands out two mutable vectors and a separate HeadFacts. `OwnedRequestHead::from_parts` validates structure and accepts changed values while preserving the earlier semantic facts, explicitly documented. By contrast `set_headers` rescans and reinterprets. This is a maintenance cost even for trusted pooling. Every change to the scanner's structural rules has another implementation in `raw.rs::validate`.

Move the reusable vectors into an opaque storage object. Let copying seal it with the facts and let clearing consume that state. Route imported or edited bytes through the existing scanner and interpreter. Enforce through ownership and compile-fail tests. Retain the raw span and round-trip tests. No in-tree server use of the detached pair turned up, which alone cannot establish that a published API is dead.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

* `raw.rs` exposes a copyable `HeadFacts`, two independent vectors, and public spans. `OwnedRequestHead::from_parts` checks layout, method kind, target boundaries, version and Host, but explicitly trusts content length, framing, persistence, upgrade and expectation facts. For example, changing one decimal digit of a valid Content-Length in the copy can leave `header("content-length")` and `content_length()` reporting different numbers. `Request::forward_from` uses the cached framing. This is a documented trusted-copy contract, not a finding about the wire parser. The interface gives the same resulting type to an intact copy and to independently mutable parts.
* Let a pool supply empty storage to a copy operation returning an opaque, indexed head. Moving or recycling the allocation need not expose mutable bytes alongside reusable facts. Consuming it for edits should invalidate the index. Importing arbitrary bytes should scan and interpret them under explicit limits. Keep a separate raw layout checker only if callers actually need diagnostics about foreign offsets. `set_headers` already demonstrates transactional reinterpretation. `set_path` instead carries a list of every offset to shift. Put relocation on the indexed target and field section, or rebuild the index on mutation.

## MSG-016 - The scanner of upgrades relies on the length of a buffer that it does not own

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`parse/scanner.rs::UpgradeHeadScan::follow` uses length as its only observation of buffer continuity. The append-only contract is on the caller. Equal or longer replacement storage can reuse completed spans and the cached length. A scanner owning its prefix, or an append interface over caller-supplied storage with exclusive access, would express the invariant. Keep the ability to interpret a completed scan for several methods, which the scanner tests explicitly exercise.

## MSG-017 - A head of one direction has empty parts for the other

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`RawHead` uses empty spans for the other direction's start-line parts. `Span::get` also returns empty for an invalid range. Give a validated head a `StartLine::Request { method, target, version }` or `Response { version, status, reason }`. Keep fallible foreign offsets separate. Store the end offset already known at scan completion. `raw::head_len` currently searches for the final field's LF again on raw view and copy paths.

## MSG-018 - The parts of an authority can be paired with another text

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`grammar/authority.rs::StoredHostPort::view` is public and takes an unrelated string. For a registered name it slices to the saved length directly. A shorter string panics. A different string of sufficient length supplies new name bytes alongside old port metadata. An IP uses the stored address regardless of the string. The internal uses in OwnedAuthority and `straumr-ws/src/server/request.rs` pair it with the original storage. The signature does not require that pairing.

Keep metadata private inside an owner of the validated backing storage and range, or reparse at a public detached boundary and return a typed failure. Bounds checking alone cannot establish identity. Enforce with private fields and a compile-fail test for constructing a mismatched view, plus round trips for both backing stores.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`grammar/authority.rs::HostPort` has public `Option<u16>` and `empty_port: bool`. Both a port and an empty port can be asserted together. `StoredHostPort::view` can pair a saved host length or IP and port with arbitrary text, even slicing past the end of a shorter string. `OwnedAuthority` already keeps the pairing private. The WebSocket server's `server/request.rs` stores the two separately too.

Use a wire authority with a parsed host range and a port of absent, empty or digits. Narrow it separately to a concrete endpoint with a numeric port when possible, then to a CONNECT endpoint with an explicit port where required. Preserve the intentional wider grammar of `grammar::is_host_value` (including empty Host, IPvFuture and percent escapes) and the stricter endpoint rules of `Host::parse`. Keep stored indices private to the owner of the text. Expose typed conversion failures for absent host, unsupported host form, missing or empty port and numeric overflow where a caller must choose how to proceed. Today `RequestHead::authority` folds those applicable failures and absence into None. Empty ports survive even a successful conversion, so HTTP transport and WebSocket policy check the flag again.

## MSG-019 - The form of a target is thrown away and found again

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`OriginForm::parse` accepts an asterisk. `CheckedTarget` stores a form and an optional pair of offsets. `RequestInfo` flattens those into form, target, authority and origin, with authority-form itself used as the origin for CONNECT. Replace that product with variants for origin path and query, asterisk, absolute URI with component ranges, and authority. Give `set_path` a path without query and `wire::upgrade_get` a slash-led origin target. Retain the checked form in `out/request.rs::Request` instead of throwing it away and classifying again on send.

## MSG-020 - The exact minor version is lost, and a failed request gets invented values

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`parse_version` maps every nonzero HTTP/1 minor to Http11. `straumr-ws/src/client/verify.rs::verify_http` needs `head::is_http11` on raw bytes. Preserve the exact wire minor beside a projection to HTTP/1.0 or HTTP/1.1 behaviour. Similarly, `ServerConn::fail` substitutes GET and HTTP/1.0 when recovery fails. A partial start-line result should distinguish unknown from observed and centralize the fallback for error replies.

## MSG-021 - The state of the transfer codings is a set of flags

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`parse/interpret.rs::FieldFacts` combines `te_seen`, a count, last-chunked and other-coding flags. Use a transfer coding accumulator with states absent, present without chunked, final chunked (with or without predecessors), chunked followed by another coding, and repeated chunked. Keep syntax and empty-member accounting separate. Decide admissibility at section end so the present error precedence, metadata exceptions and tunnel behaviour survive. Replace `Option<ResponseKind>` plus the independent scan policy booleans with a request or response interpretation context. Derive the empty-coding budget, tunnel exception and proxy rules from that context.

## MSG-022 - Host and Expect are kept in fields that can hold too little or too much

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

For Host use absent or one span and a recorded duplicate failure if precedence requires postponement. For Expect preserve **both** known and other members. `tests` and the example on `RequestHead::has_unknown_expectation` allow them together. An expectation summary should distinguish what was seen from whether the version and framing make a wait meaningful. The outgoing `Continue::{Absent,Header,Wait}` is already a useful separate decision.

## MSG-023 - A port is searched for three times

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`grammar::is_host_value` finds bracket and port boundaries, `HostPort::parse` splits them again and `check_target` locates a nonempty CONNECT port by searching back for a colon and excluding a closing bracket. The syntax and endpoint checks have different purposes. The boundary of the port is one fact. Use the wire authority above for all three.

## MSG-024 - A header that is not text reads like one that is missing

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

Both `parse/request.rs` and `parse/response.rs` implement header_str with a first-value lookup and UTF-8 conversion through `.ok()`. Missing and present non-UTF-8 fields read alike. The byte accessor preserves the distinction and the convenience behavior is documented. Give both views a shared fallible text lookup returning Result<Option<&str>, Utf8Error>. Test absent, empty, non-text and repeated values. No need to put the bytes into an error.

# Writing and state of HTTP/1.1

## MSG-025 - Two writers of CONNECT each decide what is allowed

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`ClientConn::send_connect` validates the authority again, loops over Host and fields, recognizes a continue expectation, checks admission, refuses a pipeline and constructs a sent proxy plan. `Request::connect`, `Request::header` and `write_request` separately establish those facts. The borrowed path needs an arbitrary Output and avoids constructing a field block. That storage distinction need not decide admission or expectations. Keep a single request planner taking the method, checked target, accumulated field facts and body description. Have both emitters consume it. Compare the common subset for admission, errors, bytes, outstanding count and subsequent response handling. Preserve the borrowed path's allocation tests.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**Agreement protected by a comparison test.** `Request::connect/new/header` then `ClientConn::send_request/write_request` and the direct `ClientConn::send_connect` share the low-level checks. They separately arrange Host, aggregate Expect, account for field size, reject a continue wait without content, reject pipelining and construct the plan. `client/tests.rs::a_connect_without_a_request_is_the_same_connect` compares bytes, first errors and subsequent state across six starting conditions. Keep the test. Introduce a request planner over a borrowed field source and the existing indexed builder. Give it a single ordered validation and admission procedure followed by infallible emission to Output. The direct path can still borrow all fields and compute a reservation without allocating a Request.

## MSG-026 - What an upgrade token is has two owners

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`grammar.rs::is_upgrade_protocol` combines protocol syntax and exclusion of h2c. `fields.rs::check_upgrade_protocol` repeats both decisions to supply distinct errors. Make the boolean a projection of one checked classification. Test the individual protocol decision separately from the deliberately different handling of empty or invalid list members.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`grammar::is_upgrade_protocol` and `fields::check_upgrade_protocol` agree on product syntax and h2c exclusion. One returns a bool, the other an error. `protocol_matches` itself excludes h2c again. Give a checked protocol token a fallible constructor and make offer filtering and outgoing diagnostics projections of it. Keep filtering malformed offers distinct from refusing any malformed selected member.

## MSG-027 - Client and server compare an offer and a selection differently

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**Different by direction.** `grammar::protocol_matches(chosen, element)` permits a bare selection against a versioned offer. `RequestHead::offers` and `ServerConn::response_persistence` use that direction. `client.rs::UpgradeOffer::switches_to_offered` tries both orders. With a bare websocket offer and websocket/13 selection the client accepts and the server would decline to generate it. `src/client/tests.rs::test_switching_protocols_must_name_an_offered_protocol` explicitly requires that acceptance. `parse/interpret.rs` tests the asymmetric predicate and `server/tests.rs` exercises a bare selection. This may be intended receiver latitude. Make it explicit in one relation with typed Offer and Selection arguments and a direction, and preserve the stricter sender rule. Keep WebSocket-specific verification separate.

## MSG-028 - The line of 100 Continue is written by hand

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`status.rs` generates the 100 line from the registry. `ServerConn::send_continue` writes the whole line and terminator literally. The `http-continue-owner` rule matches the hyphenated expectation. The `http1-line-owner` pattern matches a separator or a request-line suffix. Neither catches that status literal. Use `write_status_line` with CONTINUE and append the empty line. Forbid literal HTTP/1.1 status lines outside the registry in production. Compare the actual continue output with the registry line plus CRLF.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`ServerConn::send_continue` and `send_informational` independently require an active HTTP/1.1 exchange and idle response writer. Both agree. Put the common eligibility on the exchange, keeping the extra body-progress gate for 100. `send_continue` writes its own literal status line while the registry already produces it. The generic interim writer should be able to render the checked 100 internally without exposing 100 as a public InterimStatus.

## MSG-029 - Which responses are interim is decided in several ways

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`status.rs` separates FinalStatus (including 101), InterimStatus (102-199) and the dedicated 100 path. `Status::is_informational` correctly includes all three kinds of 1xx. `ClientConn::poll_head` checks hand-off first and then 100 inside informational handling. `straumr-ws/src/client/verify.rs::verify_http` separately excludes 101 before skipping informationals. Both agree. Give Status an exhaustive HTTP/1 disposition returning Continue, Interim(InterimStatus), Switch or ordinary final. Keep the numeric class for callers asking that different question. Use the same projection to derive the subsets.

## MSG-030 - The close field and an empty length are written in several places

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

The close field occurs in `client.rs::write_request`, the server response writer and `status.rs::write_refusal_head`. The refusal also embeds a zero length separately from `wire.rs::push_framing`. Give wire.rs the fixed fields or their emitters and check exact output, including the intentional absence of the terminating blank line from the refusal helper. A text rule can exclude wire.rs and test fixtures.

## MSG-031 - The size of a field line is computed in several places, partly without a check

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`wire.rs::field_line_len` measures separators using byte strings. `headers.rs::FieldBlock::push` checks the sum plus four, then derives spans with two-byte adjustments. `remove` reconstructs the offsets again. `send_connect` separately checks the aggregate against the u32 ceiling. The helper performs ordinary addition before the caller's checked addition, and the final CONNECT reservation adds the request line and terminator without a checked sum. A u32 offset bound also differs from the maximum Vec byte capacity on 32-bit hosts. This is caller-supplied output sizing, separate from peer input limits.

Have a checked wire layout return the total and relative spans, used for reservation, emission and compaction. Check representability for the chosen sink before mutating it. Test length arithmetic on synthetic lengths at usize, isize and u32 boundaries without allocating those buffers. Property-test measured length and spans after removals against actual emitted bytes.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`headers.rs::FieldBlock::push/remove` knows four bytes of overhead, two bytes before the value and two after. `wire::field_line_len/write_field_parts` and `ClientConn::send_connect` rely on that exact canonical layout. They agree. Have the canonical writer return the spans it emitted and expose checked sizing from that same layout. This also removes the assumption that any FieldBlock can be compacted in canonical form.

## MSG-032 - A limit is passed on every call and has one value

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

The `limit` parameter on FieldBlock push and push_upgrade has one production value in the tree. Request, Response and LowercaseFields pass usize::MAX, leaving only the u32 clamp. Smaller arguments exercise real failure and atomicity tests in headers.rs. Preserve that injection point. Make the ordinary ceiling a property of the block or give production one constructor and tests a bounded constructor. A signature without a per-call limit enforces this. I found no reason to delete the rollback path.

## MSG-033 - A response head can say things that do not go together

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`write.rs::ResponseHeadRef` allows any final status with an optional unparsed string, a close bit and any body. `Response<S>` gives interim responses the final body's setters and `close` too. `send_informational` rejects streamed or nonempty bodies but silently ignores close. Use a fields-only interim response, a switch with one checked selection, a 426 with a nonempty checked list, and an ordinary final response. Put the 100 operation on the exchange as today. The same checked head should have borrowed and owned field sources.

## MSG-034 - A planned response keeps its encoder and its body apart

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

In `server.rs::HeadPlan`, `Option<Encoder>` and `BodyPlan` can disagree. Commit silently treats a stream without an encoder as sent. A plan should contain a wire announcement and one delivery variant, suppressed, inline bytes due, or stream carrying its encoder and token. A head-only raw write currently marks the response sent and increments `requests_served` before the caller writes the raw bytes. Keep that efficient path but return an explicit obligation with its length or bytes. Preserve HEAD metadata, the difference between unspecified and explicitly empty bodies, and a zero-length stream that still requires completion.

## MSG-035 - The body decoder returns its progress in two ways

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`body.rs::Decoder::step` returns a Step and writes framing consumption through a separate mutable integer. Data, trailers and framing refer to different ranges of the same input. Return a single step with the consumed prefix and the range to lend, including the error path's consumption if needed. Give the standalone decoder an explicit terminal failure state. Today `ChunkedDecoder::decode` relies on the caller dropping it after error.

## MSG-036 - Which trailers may end a body is decided on both sides

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`ClientConn::end_body_with_trailers` and `ServerConn::end_body_with_trailers` each select allowed encoders, validate, emit or finish, and then transition their own state. They agree for length and chunked. The server validates and discards trailers for a close-delimited HTTP/1.0 fallback. Put that distinction in `Encoder::finish_with_trailers`, retaining validation before output and keeping the connection-specific success transitions outside. On input, both `poll_body` implementations filter forbidden fields and suppress an empty filtered event. Put that policy in the shared reporting path. Standalone `ChunkedDecoder` intentionally locates raw trailer bytes and needs a separate projection.

## MSG-037 - The preset for one head has another range than its name says

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`Setting::HeadBytes.bounds()` ends at twice HARD_CAP. `Limits::for_head` first accepts that range, then applies the same input to HeaderBytes, FieldLine and InterimBytes. Its actual maximum is HARD_CAP. The test `one_budget_for_a_head_leaves_the_body_alone` confirms the first value above that comes back labelled HeaderBytes. The preset also forces StartLine to HARD_CAP, so even a 16-byte preset leaves the default chunk line at 8192. The rustdoc's general description of lower body budgets is easy to read too broadly.

Expose the intersection as the preset's own range, identify the supplied preset in its error and document the chunk-line exception. Derive the range from the constituent bounds. Check both endpoints, the adjacent failures and the resulting dependent settings. Keep the wider independent combined setting.

## MSG-038 - Two fixed limits are reported as faults of syntax

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`body.rs::chunk_size` uses the same None for no digits and more than MAX_CHUNK_DIGITS, including a longer run of leading zeroes. `grammar.rs::transfer_codings` and `parse/interpret.rs::scan_fields` collapse exhaustion of EMPTY_CODINGS into InvalidTransferEncoding along with grammar failures. Both thresholds are named in tuning.rs. Neither can be identified from the returned error. The guide's default table covers the adjustable budgets. The error model distinguishes exceeding a local bound from malformed input.

Keep the same refusals and peer text. Give the fixed ceilings typed reasons carrying the bound, distinct from request-side prohibition of empty elements. Carry those through `straumr-http/src/session/http1.rs::peer_kind`, whose fallback currently classifies unknown limits as Protocol. Exercise the last accepted and first refused counts, including totals across fields, and assert the outer kind and inner reason. Derive the digit ceiling from u64 width or assert at compile time that the shift accumulator supports the configured width. `wire.rs::push_hex` separately sizes its array at 16.

## MSG-039 - A refused field loses its position

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`out/request.rs` keeps an error and a separate rejected_field. `out/response.rs` boxes a Fault with both. Both expose rejected_field_index but the sending APIs return UsageError alone. `straumr-http/src/session/http1.rs` builds a temporary head and passes the error to not_begun without reading the index. The caller cannot recover it from that temporary. Borrowed response fields, CONNECT and trailers have no builder to consult. `http_types.rs::collect` likewise loses the current position on a map conversion error. A map capacity refusal and an already oversized HeaderList have the same message.

Use one structured field failure with section, insertion or input index and cause. Label generated fields separately from application positions. Return it from the writer and preserve it through the outer source chain. Expose a way to finish validation before dispatch for reusable messages. Leave connection-dependent checks at admission. Test the second of several fields through the public error chain, including removal after a sticky failure and a generated Host. Check that diagnostics contain no value. Keep oversized input distinct from map capacity.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`fields::ReservedHeader` already describes why a request field is reserved. `check_field` takes a bool and returns the unit `UsageError::ReservedHeader`. Retain the role and field position in the failure. The two builders already track the first rejected position separately, in `Request` and `Response::Fault`. A caller receiving just the send error loses it. Likewise avoid mapping any future `PeerError` to InvalidHeaderValue by wildcard in `check_field`. Give field validation its own small exhaustive error set.

## MSG-040 - Local refusals and refused upgrades do not say which rule they broke

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`error.rs::UsageError` combines duplicate and malformed Host, a forbidden trailer name and an incompatible encoder, and multiple causes of InterimNotAllowed. The latter's Display lists HTTP/1.0, a final response and a started body, but `send_continue` also refuses a second continue before any body arrives. ReservedHeader recommends a builder method even for managed names without a corresponding setter. Use reason enums like the existing InvalidState and InvalidHead, with exhaustive formatting and one assertion per refusal path. Explain ownership of the managed field without promising a setter. These are local errors. The core's no-report rule should remain in place.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`PeerError::UnexpectedUpgrade` covers incomplete upload, absent Connection option, no selection, invalid selection and unoffered protocol. `UsageError::InterimNotAllowed` merges wrong version, final already started, already continued and body started or finished. Use nested reason enums without retaining field values. `BodyLengthMismatch` loses whether a write exceeded the remainder or finish came early. `BodyLength::consume/finish` know the remainder and attempted size.

## MSG-041 - The status of a refusal has a type that also allows successes

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`PeerError::status` and `OverLimit::status` only return refusals but expose `FinalStatus`, which includes 101 and successes. Return the existing `RefusalStatus` and widen at response construction. Replace the wildcard 400 with explicit groups so a new peer failure requires a decision. Keep `straumr-server/src/exchange.rs::HeadErrors::response` as the owner of deliberate suppression and masking for the empty-error policy.

## MSG-042 - A remaining budget travels apart from its name

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`LineScan::within_head` receives a number and a function naming the limit, and `advance` assembles two such pairs for bytes and counts. Bind each remaining budget to its original `OverLimit` at the getter and distinguish byte budgets from field counts. Make the operation selecting the tighter budget preserve today's tie precedence. Keep explicit overrides distinct from inherited limits. `limits/tests.rs` exercises this difference. `BodyLimit` is a useful precedent.

## MSG-043 - The identity of a body comes from one counter of the process

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`body.rs::BodyToken::issue` uses a function-local static AtomicU64. Request and response planning both issue tokens, including preparations a caller can abandon. Tests cannot choose the starting point or depend on numeric order. Relaxed atomic increment is sufficient for allocation of distinct values before wrap. The source explicitly accepts wrap on lifetime grounds. A target lacking 64-bit atomics cannot compile this implementation. `straumr-base/src/lock.rs` also uses AtomicU64, so a portability promise needs checking across crates. Sandy Bridge supports it.

Keep cross-connection uniqueness, including across reset and replacement. A counter per connection alone loses that property. Isolate issuance behind a shared identity allocator with a testable counter and an explicit supported-target check or locked fallback. Test interleaved connections, abandoned preparations, reset and the chosen exhaustion semantics. Use a target build to enforce portability. There is no evidence of a current race or need for a clock or random source.

## MSG-044 - What a message means depends on modules of one protocol

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

`status::response_kind`, `must_be_empty` and `OutgoingBody::announce` are a good nucleus. Both protocols already call them. Keep 205 sender emptiness separate from receiver framing, as `tests/connection_control.rs` explicitly verifies. Likewise the 304 framing fields allowed by ResponseKind and the narrower capabilities of the high-level builder are different questions. The single scanner's fast and resumed field paths both use `field_line`. These are examples to preserve.

Move method, target, field roles, status, announcement and common head views into a message layer within http-core. Keep HTTP/1 line framing, connection persistence, preface recognition and transfer coding below it. At present HTTP/2 imports `write::Announced` from a module implementing ServerConn methods, `http_types.rs` routes generic map collection through HTTP/2 HeaderField, and `limits.rs` depends on frame and HPACK constants while estimating HTTP/2 list room from HTTP/1 line costs. Move the shared borrowed field including sensitivity above both protocols. Put protocol-specific bounds with the protocol and the conversion budget with the mapper that incurs it. Preserve a common public configuration error vocabulary.

## MSG-045 - An HTTP/2 request is written as HTTP/1.1 text and parsed again

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

The largest payoff is `h2/conn/fields.rs::map`. It renders an HTTP/1.1 request, joins cookies, creates a Host, sometimes invents chunked transfer encoding, maps extended CONNECT to GET, allocates slots, parses the rendering, then copies it to an owned head. The true method, scheme and protocol travel separately. `straumr-server/src/web/h2.rs::request` uses that rendering's framing and expectations. Build a common indexed head directly from validated sections with explicit body extent, original method, application projection and provenance. Keep a deliberate HTTP/1 rendering adapter for callers that require raw text. Account for both the HTTP/2 list and the existing rendered limits before accepting a mapped message. Preserve duplicate checks, cookie joining, authority agreement, error precedence and the distinction between open DATA and a tunnel. Removing the intermediate rendering must not remove the interpreter's checks.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Split `conn/fields.rs` into shared field rules, request-form validation, HTTP/1 projection and response planning. Keep reusing the HTTP/1 parser while separating the projection from the actual request identity. Long term, extract the common interpretation and limit operations from the HTTP/1 parser so the projector can build an owned head from checked parts without serializing, scanning and copying a temporary HTTP/1 message. Require the same host checks, cookie joining, synthesized framing, field order and first-limit results before removing the current round trip. Keep `outgoing::Section`'s validate-before-encoding boundary. Its refusal tests verify that a failed send leaves even pending HPACK size updates untouched.

## MSG-046 - Storage, preparation and state of an exchange share modules

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

Split `headers::FieldBlock` into canonical outgoing lines and a complete indexed head. Share the read-only field view. Move owned request and response construction, copying and editing together. Today `raw.rs` owns most request lifecycle operations and stateless parsing, while `parse/response.rs` owns the response equivalents and the raw response projection. Keep `LineScan` and its sinks, move the public upgrade adapter beside the stateless adapters, and keep shared line interpretation independent of storage.

Move `client.rs` request preparation and offer matching out of the receive loop. Put unfolding with the response scanner so the frozen per-head leniency decision and scanner reset travel together. In `server.rs` put response planning, HeadSource and commit with the writer. Keep the borrowed `PreparedResponse` exclusivity guarantee. Let an active exchange own the response phase and input delivery state, with explicit terminal states for a failed request still entitled to a reply and a closed reader still finishing a write. Today `poll`, `progress`, `response_version` and commit each inspect different combinations of request phase and a parallel response phase. Keep the legitimate full-duplex cases. In particular, decoder read completion, delivery of RequestEnd, wire completion of a fixed upload and the caller finishing a token are four distinct events.

Put the pinned body range, decoder and trailer scanner behind one receive operation shared by both engines. `ServerConn::behind`, `commit_response`, `Decoder::step` and the standalone adapter currently have to know when a delivered trailer section still occupies input. A single operation should expose the next unread range after any pending release. Keep the buffer's amortized compaction and the small-body window behaviour covered by `buffer.rs` tests.

# Requests and responses in HTTP/2

## MSG-047 - The form of a request, CONNECT above all, is lost on the way in and out

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

* `conn/client.rs::RequestParts` admits a method, mandatory scheme, authority, optional path and four independent marks. A classic CONNECT has to invent a scheme, omit a path and remember a port. A normal request can lose its path just because `OriginForm::parse` failed. The two meanings of None meet in `conn/outgoing.rs::Section::request`. Introduce checked forms for ordinary requests (including an OPTIONS-only asterisk) and classic CONNECT with a port-bearing authority. Keep the existing Authority, OriginForm, Method and Scheme as ingredients. An invalid path should fail construction. A classic CONNECT should have no scheme or path slots.
* On input `conn/fields.rs::map` changes extended CONNECT to GET for the HTTP/1 projection. `Mapped` carries the wire kind, optional scheme and optional protocol separately. `server.rs::request_block` saves the kind on Stream, protocol on ServerStream and passes the projection and scheme through Step to ReceivedRequest. The latter's own comment asks callers to look in the raw fields before authorizing by method. Expose a request enum with an explicit extended CONNECT arm containing a checked protocol token, scheme, authority and path. Make obtaining the GET projection an explicit operation on that arm. Carry the same form into stream response policy. The current web driver forces connect_protocol(false) in `straumr-server/src/web/h2.rs`, so its extraction of just request.head is currently consistent with that choice.

## MSG-048 - A response head is prepared for a method and sent on any stream

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`conn/response.rs::ResponseHead::new` takes a method independently of the stream subsequently passed to send. A head prepared for HEAD can advertise a nonzero representation length and intend to end immediately. Applied to GET, that plan fails only at send. A GET plan applied to HEAD can say has_body while send returns Ended. The special opens_tunnel check covers the most consequential mismatch and has a dedicated regression test. Prepare against a stream's response context, or cache only method-independent fields and resolve the plan at send. Keep the explicit unknown-method refusal mode of without_content. Today `OversizedHead::method() == None` is flattened to Kind::Other on the stream, so the raw send_headers route can still start a body where the web driver deliberately suppresses it. Decide this once in the stream context.

## MSG-049 - That a field is never to be indexed is a mark apart from the field

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Model never-indexing as a property of the value that moves. `RequestMarks::received` has to recover four booleans, including the union of host and :authority marks, and callers have to pair these with the correct values again. Use marked pseudo-values as StatusField already does for status. Provide a forwarding projection that selects regular fields, removes host and preserves the marks and repeated fields together. Keep explicit policy for newly generated fields. The forwarding tests in `conn/client/tests/forwarding.rs` demonstrate both the required semantics and the manual assembly cost.

## MSG-050 - Which target goes with which form of CONNECT is decided in several places

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`fields::map`, `fields::over_budget` and `outgoing::Section::request` each decide which target goes with CONNECT. The first two separately choose GET length and path for extended CONNECT. The latter sends only ordinary and classic forms. The ordinary asterisk restriction is also in `../parse/interpret.rs::check_target`. Share a form descriptor that can project both exact bytes and a measured line from incomplete evidence. Preserve the deliberate use of the extended form for measurement even when negotiation is off. Keep HTTP/1 grammar validation of the projection.

## MSG-051 - What a head may say about its end and length is decided on each side

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`fields::check_response` and `Section::response` independently exclude 101. Client response_block and Section::response independently forbid informational END_STREAM and a final end with a positive required body. `../status.rs::response_kind`, must_be_empty, `../write.rs::OutgoingBody::announce` and ResponseFraming::new already own useful parts. Put HTTP/2 status eligibility and the final framing decision around those owners in one typed head plan. Make direction explicit. Outgoing 204 refuses Content-Length, incoming 204 parses a valid length but requires zero content. Successful CONNECT ignores received length and forbids sending one. The 205 empty-content restriction is deliberately sender-only in status.rs. These are real asymmetries to preserve, not evidence that one side should blindly adopt the other's checks.

## MSG-052 - Client and server prefer different faults in trailers

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Trailer policy has multiple orderings.** `conn/server.rs::receive_trailers` checks missing END_STREAM before an oversized list. `conn/client.rs::response_block` checks list size first. Thus a section failing both produces different reasons. Both also independently check the declared length and invoke the common field filter. The server additionally reproduces the HTTP/1.1 scanner's line, section and count precedence in `fields::check_trailer_limits`. Define a common trailer decision with explicit role-specific checks and decide tie precedence once. Test simultaneous faults in both directions and compare server refusals with the HTTP/1.1 scanner. Preserve the deliberate asymmetry between refusing forbidden outgoing fields and dropping otherwise valid received ones.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

DATA length checks live in handle and send_data. Completion with trailers checks the totals again in send_trailers, response_block and `server.rs::receive_trailers`. Use a remaining-length transition with separate offer, commit and finish operations. The two receive paths already disagree on precedence. An oversized trailer section lacking END_STREAM yields OverLimit on the client and TrailersWithoutEnd on the server. Server-only HTTP/1 trailer limits are an additional intentional step. Put shared trailer sequencing and precedence in one validator parameterized by the role's field and budget rules. Keep the send prohibition and receive filtering of forbidden trailer fields distinct.

## MSG-053 - Two copies of the scanner's budgets have to break ties alike

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`fields::check_trailer_limits` and `../parse/scanner.rs::advance` both choose the smaller line/section budget, favor the section on that tie, reserve the final CRLF and then check field count. `fields::over_budget` separately mirrors advance_start_line and within_head's start-line tie. These agree in the code read. Extract a shared line-budget object accepting measured lengths or scanner progress. The scanner should retain ownership of incremental byte parsing. `fields.rs` tests already exercise first-failure ordering.

## MSG-054 - Mapping fields relies on a count made by hand

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Field mapping relies on a hand-counted impossibility.** `conn/fields.rs::map` sizes slots as list length plus two and calls `unreachable!` on `FewSlots`. Its argument is the current synthesis of host and chunked framing. The rendering duplicates the exact chunked line from `../wire.rs::push_framing`. Use that writer and have the rendering count emitted fields or own a growable parser workspace. Keep an unexpected shortage distinguishable from a peer error. Test the maximum additions with and without cookies and a supplied host. The peer-facing panic lint described in `docs/lints.md` does not cover this module. No actual shortage was established.

## MSG-055 - An incomplete field list looks like a complete one

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Return a complete section or an oversized summary. Today HeaderList::iter and get expose a stored prefix in either case, and every semantic consumer must remember is_oversized. `../http_types.rs::TryFrom<&HeaderList>` explicitly refuses incomplete lists. Make completeness a prerequisite for that conversion and for field_priority, response validation and forwarding. Distinguish received accounting size from visible fields after retain filters trailers. Keep the connection fatal on an HPACK error, since a partly changed table cannot be rolled back by clearing the list.

## MSG-056 - The decoder of HPACK knows the fields of a request

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`hpack/mod.rs` knows LostMethod, FirstMethod, Measured, Lost, NAME_ROOM, :path, :authority and :protocol. decoder.rs gives :method extra Huffman room. Their only HTTP use is to recover enough of an oversized request for `fields::over_budget` and OversizedHead::new. Responses and trailers pay for this request-specific knowledge too. Make decoding report complete fields or measured names and values to a bounded collector. Give a server request collector ownership of which prefixes and lengths it needs, including how much text to preserve. Keep table insertion, eviction, integer and Huffman validation running through the entire block even after the list is full. Keep the existing bounded scratch and dynamic-name reuse. A collector must never require expanding every oversized string.

# Streams and connections of HTTP/2

## MSG-057 - The state of a stream is a set of flags and options

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Stream<S>` combines peer_ended, local_ended, request_length, response, sent and received. `data_length(request: bool)` uses None for unmeasured content, a tunnel and an absent response. Callers must first exclude the last case, and pass opposite booleans on read and write. Use independent send and receive halves with phases awaiting head, content with a remaining length or unmeasured, tunnel and ended. Carry the method-dependent response state separately until the final head. Distinguish a pending CONNECT from content of length zero. A successful CONNECT changes the open halves together and must preserve an already ended half. Keep the cases in `client/tests/connect.rs` and `server/tests/extended_connect.rs`, especially the 2xx that already ends the server half.

## MSG-058 - Sending data returns a number with several meanings

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Replace `send_data(..., end_stream: bool) -> Result<usize, SendError>` with a typed offer and outcome recording accepted bytes, whether the end was committed and whether to await writability. Zero today covers a blocked nonempty write, a no-op and a successfully queued empty end. For partial writes check the entire offer against the remaining length as today, then debit only the accepted prefix. Split SendError::Body into content forbidden, length exceeded, premature end and continuation expectation without a body. StreamError::BodyLength also loses whether the total exceeded or fell short. Most errors here already have typed causes. These distinctions are currently lost even by walking the source chain.

## MSG-059 - What proves that a peer did nothing is combined in two places

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Queued::Reset` and `Event::Reset` pair ResetCause with an independently supplied unprocessed bool. Make a client refusal carry evidence constructed only from a qualifying peer decision and a response history with no head. Preserve the actual GOAWAY that excluded the stream. A local error and a server-side reset should have no way to mint that evidence. The session can still add its independent knowledge of dispatch and redirects.

The RstStream and GoAway arms of `Connection::handle` independently combine s.response.is_none() with R::untouched. Client::untouched checks interim == 0, Server::untouched always returns false. Both paths agree and `only_a_refusal_without_any_head_says_that_nothing_was_done` exercises them. Move this predicate and the qualifying causes to one response-history transition. Keep the session's Record::unprocessed check in `straumr-http/src/session/pipe.rs`. Its dispatch evidence covers unsent work the core never saw.

## MSG-060 - A request over its limit is a status and a receipt in one value

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`ServerStream::oversized` is both a status restriction and a receipt for a reset debit. `R::charged` translates one into the other. Use an admitted request or a refusal carrying the limit, known method and prior debit. Replace the nested Result in request_block with explicit admit, answer over-limit, and reject-before-admission outcomes. `budget.rs::Paid` is useful as a required return value, but any handler may call Paid::by(Bound::Stream) without consuming a stream transition. Let the operation that consumes a one-time entitlement return the receipt. Keep Ledger as owner of replenishment and spending.

## MSG-061 - What follows a rejected section is chosen in several places

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`conn/error.rs::StreamError::code` already maps Fields(TooManyStreams) to REFUSED_STREAM, Fields(OverLimit(Interim)) to CANCEL and other field errors to PROTOCOL_ERROR. `server.rs::request_block` chooses REFUSED_STREAM and PROTOCOL_ERROR itself for refuse. `client.rs::response_block` chooses CANCEL itself for give_up. Its ordinary reject closure and `mod.rs::field_block` for tunnel headers each queue Rejected and then call reset_for_peer. Server trailers instead arrive through reset_for_peer alone. The code choices agree, including the distinction between interim count and cumulative interim bytes. The server test `a_refused_section_has_the_code_that_its_rejection_documents` checks agreement but cannot enforce it for future reasons.

Give a typed rejection disposition the only mapping to code and event sequence. Separate unopened refusal, answerable oversized request, and failure of an open exchange. Make refuse and give_up consume that disposition with no independent code parameter. Preserve explicit application resets. A client currently gets Rejected followed by Reset for most field errors, Rejected alone for excessive interim count. `straumr-http/src/session/http2.rs::poll` maps both event kinds to ExchangeEvent::Failed. Prefer one terminal event with reason and reset origin together. Keep the connection-wide ResetsSpent ordering tested in the budget suites.

## MSG-062 - Budgets lose their size and are listed several times, and two limits of the client become one

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Budget errors lose the effective budget.** `ConnErrorKind` uses four unit variants for block bytes, continuations, control credit and unread answers. The same four appear in `code`, `is_abuse` and the HTTP adapter's mapping, whose catch-all means a new budget can quietly become a protocol error. The stream-level `OverLimit` described in `reference/error-model.md` already carries the setting and value. Put a typed budget reason on the connection error with its effective maximum, rate where applicable, and stream when known. Derive classification and wire code from it. Test each with nondefault limits through the driver. An application closing with the same wire code must remain distinct.

**The client merges encoded block bytes with decoded list size.** `straumr-http/src/session/http2.rs::poll` maps `HeaderBlockTooLarge` to `LimitKind::ResponseHeaderList`. The source still distinguishes them, as the error docs explain. The top-level display and `straumr-diagnostics::HttpLimit` do not. A small configured list can still have a 64 KiB block allowance, and the former refusal can leave other streams running while the latter ends the connection. Give block bytes a separate variant through the diagnostic boundary. Exercise both paths and assert the event, source and connection outcome. Separate public and diagnostic types can keep their dependency boundary with an exhaustive conversion test.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`ConnError::code` and `ConnError::is_abuse` each list ContinuationFlood, HeaderBlockTooLarge, ControlFlood and OutputBacklog. The client's H2Engine::poll separately enumerates the same group for limit reporting, with a protocol fallback. The four agree today. Introduce ConnErrorKind::Budget with those four reasons and derive the common classification and wire code there. Do not infer the classification from the numeric code, since an application close can supply that code too. Preserve the exact budget in the adapter. It currently merges compressed block bytes and decoded list size into ResponseHeaderList, distinguishable only via the source. Likewise the adapter treats any non-Interim over-limit response as a list limit. Use a response-specific limit type. Include actual limit and observed count where available, as OverLimit already does for the configured bound.

## MSG-063 - A backlog is described as a fault of the peer

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**A backlog observation is presented as a cause.** `ConnError::Display` says the peer does not read answers. The engine sees only outstanding positions relative to `consume_output`. Scheduling or a stalled local writer can leave the same queue. Report the observed count and limit, as the client text already describes waiting answers. Test the wording and fields with an intentionally undrained output. Keep reporting in the drivers, where connection identity is available.

## MSG-064 - What a frame may do on a stream is worked out in different orders

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Connection::is_idle` does its own parity test, `StreamId::is_client_initiated` supplies parity to request_block and update_priority, and those two compare against last_peer_stream independently. response_block, request_block, late_data, stream_error and the RstStream and WindowUpdate arms combine idle, excluded, recently reset, possibly forgotten, closed and open in different orders. They generally agree on identity. Their actions legitimately vary by frame and role, including client-only forgotten IDs. Put identity classification in a stream index and give each frame an exhaustive match on that result. Preserve decoding of complete field blocks before exclusion so the HPACK table stays synchronized.

## MSG-065 - The first frame and a continuation are checked on two paths

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Frame ordering checks are duplicated across success and stream failure.** `frame_step` handles `Decoded::StreamError` with first-SETTINGS and continuation checks. `handle` performs their counterparts for ordinary frames. The first branch assumes that a stream error can never be an acceptable continuation or first settings frame. That holds for the current decoder. Give a decoded item one admission step before dispatch, retaining the distinction between frame, stream and connection errors. Extend `stream_errors_cannot_precede_initial_settings` and the continuation interruption tests into a matrix for both roles and both decoded outcomes.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

The preface and continuation gates are written twice in frame_step's Decoded::StreamError path and handle's normal path. They agree for the stream faults currently emitted. Route both through one sequencing check on the decoded envelope. Carry frame kind with a stream fault. Today stream_error reconstructs WINDOW_UPDATE from ZeroIncrement and treats the remaining idle faults as frame errors. A new recoverable codec error would silently enter that second case.

## MSG-066 - Stream numbers use zero and out-of-range values as marks

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Keep StreamId for the 31-bit wire space including zero. Add nonzero stream IDs for stream-only frames and a client-initiated ID for the live map and scheduling. Represent WINDOW_UPDATE's target as connection or stream and its increment as a checked positive 31-bit value. Leave GOAWAY's last ID and priority's dependency able to name zero. Restrict masking to wire extraction. `next_stream` uses an out-of-range u32 to mean exhausted and `last_peer_stream`, `forgotten`, `last_writable` use zero sentinels. Use an allocator with an exhausted state and typed optional cursors.

## MSG-067 - Credit, content and wire length are plain numbers in pairs

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Separate wire DATA octets (including padding), content octets and credit. `Stream::take` returns two u32s in parked, held order. release returns both to the stream and only held to the connection, discard returns only held to the connection. Name that result and let a receive-credit object implement park, take, release, discard and retire. Keep signed send windows for settings reductions. Use distinct initial capacities, current balances and positive increments. `Config::get_reset_budget` and get_control_budget also return interchangeable pairs whose rates have different denominators.

## MSG-068 - Two orders of the engine are the same integer

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Ordered<T>` indexes both reset sequence numbers and absolute output byte positions as u64. Parameterize the order key. Use OutputEnd for consumed, ended_at, acknowledgments, answer positions and closing slots, a different sequence for reset_order and a block ID for Receiving::Fields. Rename ended_at to last_output_end since informational heads and partial DATA update it too. Keep relative buffer offsets such as begun separate.

## MSG-069 - Whether there is room for data is computed twice

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Connection::has_data_room` and send_data separately compute whether another payload byte fits. next_writable and the stream WindowUpdate arm each combine output room, connection credit and Stream::take_writable. They agree on the one-byte threshold. Let the output queue quote writable payload capacity and one scheduler claim a waiting stream. Empty ends and control frames deliberately bypass the DATA budget.

## MSG-070 - A client's own limit on streams has no single place

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Role-dependent settings look uniform.** `Config::try_max_concurrent_streams` is server admission, and on a client sizes budgets and reset history. Its comment says the three budgets alone, while `with_config` also uses it for `late_cap`. `ClientConn::send_request` checks only the peer limit. The pooled client separately stores `cfg.limits.h2_streams` in `H2Engine::limit` and passes it into the core config in `straumr-http/src/client.rs`. The two currently agree by construction from the same input. The direct client has no equivalent local admission bound. Split local admission from budget sizing and let one effective admission function serve both the pool and opening a stream. Preserve the ability to choose different values deliberately. Test before and after peer SETTINGS and with a local cap below the peer's. Existing tests such as `many_streams_given_up_at_once_are_all_remembered` rely on the distinction.

## MSG-071 - A new stream is set up twice

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Role-specific state is initialized twice.** `conn/client.rs::send_request` and `conn/server.rs::request_block` each construct a full `Stream` with the same window sources, credit counters, write flags and end bookkeeping. The roles differ in which half is ended, how method and length are learned and what is in `role`. Put the shared initialization behind one constructor taking role-specific opening information. A private module owning the fields can enforce it. Test both directions with asymmetric windows and preexisting peer settings.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Give the stream index admission and retirement. Today send_request and request_block duplicate initial window and accounting setup. close_if_done, give_up, reset, peer RST and GOAWAY removal all release held credit and decide independently whether to remember late frames, retain a closing slot, count an answer or emit an event. These outcomes legitimately differ. Make retirement consume a stream and a typed reason and return the actions together. Preserve Ordered's two indexes and wire-order retirement despite reverse request completion. Put the client allocator and server pending-priority/slot state on the corresponding roles.

## MSG-072 - The budget of a field list is set again for each block

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Field list setup repeats work with no second policy.** `with_config` sets the list budget and `field_block` writes the same value before every decode. Neither clearing nor idle shrinking changes the budget. The only live config mutations in the engine are the two windows. Keep the connection's list budget fixed at construction and test it across multiple blocks and idle shrink. The standalone `HeaderList::set_budget` remains useful. Likewise `field_block` moves the entire block out and back although decode takes disjoint fields and borrows the block immutably. Direct field borrowing removes the restoration obligation. The analogous move in `step` currently serves a different purpose because the handler takes the whole connection.

## MSG-073 - The growth of the window depends on which poll is called

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Adaptive growth is coupled to the polling method.** `poll_at` opts into growth up to `WIDEST_WINDOW`, `poll` supplies no time and can abandon an active sample. The client adapter always calls `poll_at`. A caller can select a small starting window but cannot give the estimator a smaller ceiling while retaining timed polls. The web server has its own on/off choice. Keep time injectable and put disabled versus adaptive with a ceiling in the connection policy, with the client and server explicitly choosing it. Test identical clock traces with growth disabled, a small cap, unequal initial windows and the default. The delay constants already live in tuning and tests advance supplied instants without sleeping. The two stable samples before backing off in `Bdp::hold` are a separate unnamed threshold alongside the deliberately local growth ratios. Name that threshold and test the precise transition.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Resolve Config into immutable local policy and role-specific startup settings. Put changing advertised windows in flow state. grow_window currently mutates config, mixing the initial choice with the adaptive result. Give fixed and adaptive operation an explicit choice. Switching between poll_at and poll can abandon an outstanding sample. Keep the supplied clock and sans-IO contract.

## MSG-074 - Cleaning up while idle rests on a guess about the standard library

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The claim that all chosen numbers have one home has another exception.** `conn/ordered.rs::root` estimates an empty tree as eleven entries. This encodes a standard library implementation detail and omits node overhead. `Ordered::shrink_idle_above` estimates just the map when deciding about the map and its position set. The effective retention threshold shifts with layout, toolchain and target. The effect is silent retention or extra allocations. Prefer a policy about retaining empty indexes with no dependency on node size, or name the estimate in tuning and describe it as approximate. Test the decision at zero and at a generous threshold. An exact portable node size cannot be enforced through the collection API.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`ordered::root` also bakes in an estimate of the standard library's node size. Treat this as a retention heuristic and put trimming next to each store.

## MSG-075 - Heads that nobody drains grow the output without a limit

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Output has no general byte ceiling.** The documented `max_output` is a DATA allowance. `write_section` builds the complete encoded block and copies it to the output. `send_head` allows repeated informational responses without consuming the final response slot. `max_interim` is enforced on receipt only. A direct application producing interim heads without draining can grow output indefinitely on one stream. A single large application head also sets the high-water mark of two buffers. The unread-answer count is not a byte budget. Add a local outgoing section limit and explicit backpressure for queued sections before changing HPACK state, reserving room for mandatory protocol output. Test a stalled sink and resumption, including a pending table size update. This concerns the public core producer contract. It does not establish that the web driver produces such a sequence.

## MSG-076 - Settings allow sizes that a 32-bit host cannot hold

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The advertised setting range assumes wide allocations.** `Setting::HeaderBlock` and `Setting::Output` allow `u32::MAX`. A contiguous byte vector on a 32-bit target cannot represent that capacity. `append_block` and the output writers grow ordinary vectors. Even on wider targets the settings are no guarantee of available memory. Validate representability with framing overhead at configuration time, and use fallible reservations where a refusal is required. Test arithmetic with a supplied synthetic address-space ceiling and run the boundary checks on a 32-bit build if supported. A check cannot promise available physical memory. The defaults are much smaller.

## MSG-077 - A failed write of a frame goes unnoticed in a release build

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Internal encode failures disappear in release builds.** `send_preface`, `grow_window` and `write_frame` retain a `Result` only for `debug_assert!`. Subsequent state updates can count an unwritten SETTINGS or answer. The values inspected are checked or constructed to fit today. This is a maintenance hazard, not evidence of a current failing frame. Separate validated internal writes from fallible public frame construction, or carry a terminal internal error to the driver before committing counters. Enforce with typed constructors and a text rule for encoder results used only by debug assertions. Check that `MAX_DEBUG` plus the GOAWAY fixed payload always fits the minimum peer maximum.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`Connection::write_frame`, send_preface and grow_window rely on debug assertions for fallible encoding. In a release build an unexpected encoding failure would let the state transition proceed without its bytes. Make internally prepared frames infallible to append or propagate the failure before committing the corresponding accounting. Keep the public raw codec fallible.

## MSG-078 - One module owns every part of a connection

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`conn/mod.rs` owns configuration and its tests, preface, framing, role dispatch, output retirement, stream lifecycle, credit, shutdown, HPACK scratch, event borrowing and scheduling. The role trait delegates headers and priority but leaves R::CLIENT branches throughout. Every client also has server projection scratch, pending priorities and closing slots. Every server has a client stream allocator and partial-output tracking. Moving methods into more impl files alone would leave the same coupling.

Make an input cursor own feed, partial-frame observation and deferred consumption of borrowed DATA. Have a field-block assembler own the stream, end flag, sequence, bytes and continuation count together. Currently collecting and block can vary independently. A separate decoder context can borrow the assembler's finished bytes. This removes the need to take the whole input out of self in step and the block out in field_block.

Give an output queue ownership of frame boundaries, started units, capacity, consumed positions and pending answer positions. Record indivisible HEADERS-through-CONTINUATION units when written. Today consume_output reparses its own bytes via unit_end to discover which prefix must survive client failure. A head cursor with occasional compaction also avoids moving the entire suffix on every short write. Retain client truncation versus server flush behavior and the partial-output tests in client/tests/budgets.rs.

Retain a small conductor that runs one transition and lends its result. Today Step, Queued and Event encode overlapping vocabularies, especially Writable, with conversion in next_event and Queued::into_event. Partition borrowed payloads from owned notifications and make client and server event sets exhaustive for their drivers. Both adapters currently have catch-all branches for irrelevant events that would also swallow a new relevant one.

## MSG-079 - A probe counts as delivered although it may still be queued

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Move probe tracking into a component with distinct normal, shutdown and adaptive purposes. Keep the Bdp growth policy separate. Queue position and delivery evidence are different states. Today ping and shutdown record written(), which includes queued bytes, and handle promotes matching acknowledgments without consulting consumed. The public acknowledged contract describes peer-read progress and the server's confirmed uses it to decide when it can finish. Model queued, handed to transport and acknowledged separately, and state precisely what the driver can rely on. The existing acknowledgment order test consumes the output before checking either order.

# Frames, settings and HPACK

## MSG-080 - What a frame's number means is written in several directions, and its size is refused in two places

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The same frame size refusal is built twice.** `frame/mod.rs::check` and `frame/settings.rs::settings_frame` independently clamp to the 24-bit maximum, convert a host length, saturate the reported length and construct `FrameError::TooLarge`. They agree. Use a checked payload-length constructor that both writers need to build a frame header. The SETTINGS entry width is separately 6 in payload validation, length, iterator splitting, size hint and serialization. Derive it once from the id and value widths. Test both writers at the same size boundaries and verify the iterator's remaining count after each item.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`h2/mod.rs::codepoints!` owns names and constants only. In `frame/mod.rs`, Frame::kind and parse independently map variants to numbers in opposite directions. Frame::stream, check's on_stream set and parse's need_stream/need_connection calls know the target rules. parse and check separately decide self-dependency, zero increments and priority-update target zero. check_push is already shared. Frame::payload_len, flow_len, parse/unpad and encode separately know the fixed widths and padding overhead. Flag extraction and flag emission are separate matches with fallbacks on emission. Existing round trips and `test_encode_refuses_what_decode_refuses` cover examples. I saw no present mismatch in the shared shapes.

Apply the pattern from 80782dea here. Keep open wire numbers, convert once to KnownFrame or an opaque unknown value that cannot name a known frame. Generate the forward and reverse association from the same rows with duplicate patterns denied. Give each known payload a typed target, flag codec and measured writer. Require exhaustive dispatch for known frames. Keep error scope explicit, including the deliberate difference between self-dependency inside HEADERS and standalone PRIORITY. A wildcard should be confined to classifying a genuinely unknown wire number.

## MSG-081 - A known setting with a bad value disappears on one path

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**An invalid known setting disappears through one public path.** `SettingValues::set` returns silently when `SettingId::check` fails. `Settings::from_payload` and `settings_frame` report the offending id and value. Ignoring unknown extensions is distinct from ignoring an invalid known value. The connection already iterates checked settings. Expose a fallible raw setter and an internal application function taking a validated pair. Test all three paths against one table of valid, invalid and unknown cases. For repeated parameters preserve the connection's intermediate evictions and window peaks. A snapshot's last value alone cannot replace that processing.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

In `frame/settings.rs` the setting rows, SettingId::check, SettingValues fields, Default and set are independent. In `conn/mod.rs` send_preface, grow_window and handle's Settings branch know advertisement, role, evolution and effects. `error.rs::FrameError::code` independently knows the exceptional initial-window fault. They agree on the current known values. A newly named setting can pass the wildcard check, be silently ignored by set, and have no negotiation behavior. Even today public set silently ignores a bad known value just as it ignores an unknown ID, and public SettingValues fields allow bypassing validation.

Decode to typed ordered changes with an unknown arm. Associate each known ID with its value domain, default and failure classification. Require explicit application and advertisement decisions. Keep local policy in `../limits.rs::Setting::bounds` distinct from legal peer values, especially a peer's zero initial window. Fold a frame in order into pending settings and effects. Preserve peak initial window and minimum table size across duplicates. The connection currently computes the minimum and replays it and the final value into Encoder::set_peer_max_size, which computes another minimum across blocks. One reusable table-size change accumulator can express both time spans. Keep the intermediate-limit and rebound tests.

## MSG-082 - The sizes of list entries and smallest frames are computed by hand

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**List accounting has a second implementation in constants.** `hpack/table.rs::ENTRY_OVERHEAD` feeds `hpack::FIELD_OVERHEAD` and `HeaderField::size`. `Limits::field_list_size` encodes it again in 28 per line, 36 per cookie and 198 for five pseudo-fields, then repeats 28 in `PSEUDO`. Its 5 for a shortest line, 2 for a cookie separator, scheme width and CONNECT to GET adjustment also depend on the rendering in `conn/fields.rs::map` and `../wire.rs`. These agree today. The tests mostly repeat the arithmetic. Derive the costs from const field and line sizes, the pseudo-field names and the actual separator. Keep the independent numerical examples and add a property comparing actual list sizes with the bound for representable heads and trailers, subject to the three documented exceptions. The constant-name exceptions in `brokkr.toml` permit these copies.

**Two minimums are hand-computed.** `Setting::bounds` uses 42 for the smallest response list and 10 for a DATA frame carrying a byte. The respective owners are `HeaderField::size` on a three-digit status and `frame::HEADER_LEN + 1`. `a_setting_is_taken_or_refused_and_never_changed` already compares the list minimum with an actual field. Use those expressions in production and exercise the minimum output by sending a byte. This also keeps `has_data_room` in step with the builder.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

HeaderField::size, table Entry::size, insert, insert_with_name_of and decoder's oversized accounting use the same name plus value plus overhead formula. FIELD_OVERHEAD already aliases ENTRY_OVERHEAD. `../limits.rs::field_list_size` encodes it indirectly as 28, 36 and the pseudo-field allowance, and Setting::bounds encodes the minimum :status as 42 and smallest nonempty DATA frame as 10. Derive these from const measurements and frame::HEADER_LEN. Leave independent literal expectations in tests.

## MSG-083 - Three entry points of HPACK treat a table that is too large differently

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The public HPACK entry points disagree about excessive sizes.** `Encoder::new` silently caps a local limit at `int::MAX_TABLE_SIZE`. `Decoder::new` and `set_max_size` take any `usize`. The connection rejects an excessive encoder or decoder setting with `InvalidLimit`. The encoder cap is documented, but callers moving between layers get three contracts. Use a checked local table-size type across them. Keep the peer's advertised allowance separate, since taking the lesser of it and local capacity is intentional. Test the last representable size and the next without allocating either table in full.

## MSG-084 - The encoder can write lengths that the decoder refuses

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The integer limit is one-sided for strings.** `hpack/int.rs::decode` allows four continuation octets. `encode` writes as many as its argument requires. The table cap accounts for the five-bit prefix, but `hpack/encoder.rs::string` has no corresponding check on the chosen literal length. A seven-bit prefix can represent at most 127 + 2^28 - 1 under this decoder policy. The standalone encoder can produce strings its sibling refuses. The connection's incoming list limit does not validate outgoing fields. Either give both sides a common supported integer domain or explicitly document and type the directional difference. Check lengths before `Encoder::begin` consumes pending updates. Integer boundary tests need no large strings.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`hpack/int.rs::decode` bounds continuation bytes, while encode accepts arbitrary usize. Encoder::new caps table updates but string lengths have no corresponding check. At sufficiently large raw string lengths the standalone encoder can produce an integer outside its own decoder's domain. This concerns the standalone API and unusually large local fields. The normal connection list limits are much lower. Make the supported integer domain explicit at preparation time, before changing the encoder table.

## MSG-085 - One field of the encoder has no reader

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**One private field has no behavioral reader.** `hpack/encoder.rs::Encoder::peer_max` is initialized and assigned in `set_peer_max_size`. Both computations read the local variable or argument. The current maximum comes from the table and pending changes come from `pending`. Only derived Clone and Debug carry the stored value along. Remove it unless its diagnostic value is intentional, in which case make that purpose explicit. The existing repeated-settings and HPACK rebound tests exercise the necessary state. A source rule can ban the field, but review is better suited to distinguishing diagnostic state from redundant storage. The public `SettingValues` snapshot, by contrast, has users outside this engine and includes advisory values by design.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

Encoder.peer_max is assigned but the effective table maximum and pending pair do the operational work.

## MSG-086 - Matches in the table and truncated strings are unnamed pairs

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`hpack/table.rs::find` returns Option<(usize, bool)> for exact vs name-only hits. Zero is an absent literal name index and an invalid indexed field. Use a nonzero index and an explicit match kind. In `hpack/decoder.rs`, `(Src, usize)` can denote a complete string or just a retained prefix plus full decoded length. Make completeness explicit so a truncated name cannot be used as a full name. Replace `Encoder.pending`'s pair by a low-water mark and final size with a single observe operation.

## MSG-087 - The static table and the Huffman table are each written twice

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`hpack/tables.rs::STATIC` and static_names independently specify every static name's index range. `table.rs::test_static_names_match_the_table` ties them together at test time. Generate both from grouped rows with computed offsets and counts. Keep independent RFC vectors. The Huffman CODES and LENGTHS arrays are also parallel. The encoder uses both while canonical builds the long decoder from lengths and each group's first code. Move the canonicality, completeness and EOS assertions from test-only coverage into constant evaluation, or generate codes from lengths and keep the independent reference in tests.

## MSG-088 - Encoder and decoder each choose tags and prefixes

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`hpack/encoder.rs::field` and `decoder.rs::decode` separately choose representation tags, integer prefix widths and indexing behavior. begin and decode also know the size-update tag, with another recognition in the required-shrink check. These agree. Use a representation enum with integer prefix and table effect, including separate literal-without-indexing and never-indexed variants. Keep credential policy on the encoder side. The decoder's literal-name branch and Table::get also independently split the static and dynamic index spaces. Return a typed lookup with origin so the dynamic name can survive eviction without a second classification.
