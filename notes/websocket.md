# WebSocket

Work whose fix lands in `straumr-ws`: openings, frames and messages, timers, and the blocking and Tokio drivers. Defects are in `bugs.md`.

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

# Openings

## WSK-001 - A handshake is a template in one place and one opening in another

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Template and live opening share one type.** In `client/request.rs` the optional nonce lets a template reach write or verification before MissingNonce is returned. The key getter returns an empty string in that state. The stream helper in `opening::connect` clones a borrowed handshake including its nonce, while `ClientOpening::numbered` renews the nonce on each use. The documentation asks for a fresh choice per connection. `try_with_entropy` supplies the nonce only, and following it with `ClientOpening::new` selects OS masks. `ClientOpening::with_entropy` instead draws both. Split reusable options from a single opening that owns its nonce, expected answer and mask source. Let the stream drivers take options and instantiate them once per attempt. Keep an explicit supplied-nonce constructor for wire tests. Enforce by signatures, a compile-fail template example and a recording entropy source across two openings. The existing OS convenience constructors can select the default at the outer boundary.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The same handshake type means two different things.** Both standalone `connect_with` paths borrow an already numbered nonce-bearing handshake, clone it in `opening::connect` and use `ClientOpening::new`. The caller must supply a fresh one each time. A template fails here. Dial accepts the same type, renews it on every call and ignores any supplied nonce. Standalone `connect` draws from the OS before creating the default deadline. Standalone masking goes through `ClientHandshake::connection` even if the caller supplied entropy for the nonce. Dial has a source for both and starts timing before preparation. Make reusable options and a prepared opening distinct, consume the prepared opening, and share the source-aware preparation path with dial. Test fresh draws, their order, failure propagation and elapsed preparation time through all three entry points. The existing dial draw test is a useful starting point.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`client/request.rs` puts `Option<([u8; 24], AcceptKey)>` in a cloneable configuration. Absent means an empty string from `key`, a configuration error when writing, a response rejection when checking, and no impediment to `connection`. A present pair may be copied into several requests. The blocking API even asks callers to make a new handshake each time.

Use cloneable client options, a validated encoded opening key and a non-cloneable pending request. Generate the key when starting an attempt, derive its expected response there, and make the explicit supplied-nonce constructor an alternative at that boundary. `keys.rs::is_opening_key` and construction from a nonce should yield the same key type. Keep the general hash helper separate if useful. Bind the response reader to the pending request for its lifetime. Currently `HeadReader<ResponseRejected>::client` takes a fresh handshake argument on each call while retaining the interim byte count and scanner. A final accepted result should carry settings and selection. A refusal should end that attempt. Preserve the high-level opening's useful guarantee that mask initialization can fail before any request is sent.

**When is a fresh challenge generated?** `dial.rs` uses `ClientOpening::numbered`, as does `with_entropy`, and renews even an already keyed handshake. `opening::connect` clones its argument into `ClientOpening::new`, which uses the existing pair. Both blocking and Tokio direct connections take that path. A template works for dialing and fails for direct connect. Reusing a keyed argument repeats the key on the direct path. Let client options start one attempt in all adapters, and reserve an already keyed attempt for explicit one-shot use.

## WSK-002 - The protocol that the server chose is thrown away after the answer

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

In `server/policy.rs`, `AcceptPolicy::judge` picks a protocol in server preference order and returns a borrowed `Decision`. That is the last place the chosen protocol exists as a distinct fact on the server. `ServerHandshake::accept` writes the decision and returns only a connection. `Acceptor::finish` returns the response bytes, connection and original request. Both driver accept paths return the socket and original request. `AcceptPolicy::upgrade` returns a response and connection. The original request describes what was offered. For offers "a, b" and preferences "b, a", its first protocol is "a" while the wire says "b". A caller has to inspect the response or repeat selection with the same preferences. Even `tests/handshake.rs::test_driver_opening_debug_omits_wire_values` obtains a decision again after accepting.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

client/verify finds a member of the offered grammar::Subprotocol list and immediately projects to &str. ClientOpening::feed copies it to String. opening::drive_client, dial::Opened and both drivers then pass Option<String> and public tuples. Carry a SelectedProtocol minted by verification and expose it on a named opening result. Give it redacted Debug. The existing internal Subprotocol derives Debug over the string. Do not expose that representation by accident.

## WSK-003 - A connection can be made from a policy that never judged the request

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`AcceptPolicy::connection(&ServerHandshake)` can be called without checking, with a different policy from the one that checked, or repeatedly with the same diagnostic number. The convenience paths do call the check. The problem is what the public composition API asks the application to remember. Make the result of checking a grant carrying settings, connection identity, accept key and selected protocol. Give that grant the response writers and a consuming handoff. Return negotiated metadata alongside the connection in all three adapters. A compact selection can be an index into the request's stored offers while borrowed, then an owned validated token when the request is dropped. Keep the existing redaction of protocol values.

## WSK-004 - An upgraded connection is recovered by a downcast

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Upgrade::recover` downcasts an arbitrary box to a connection and checks only role. A wrong type and a client connection both give InvalidInput with the same prose. A separately constructed server connection also fits. Box a private accepted-server state at the HTTP boundary and recover that exact type. Give wrong state a typed error, preserving it as a source if the host needs I/O errors. Keep explicit bare connection constructors for applications implementing their own opening.

## WSK-005 - An acceptor can go on after its end

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Reader lifecycle is partly conventional.** HeadReader::read remembers shrinking input and parse errors. Its growing-buffer contract and reset after success rely on the caller. Acceptor::accept applies policy after read, so a policy rejection is outside that stored failure. In contrast ClientOpening::feed consumes its connection on any terminal answer. Give the public incremental server opening the same terminal state and a chunk-taking interface, or consume the reader on completion. Test repeat calls after success, syntax failure and policy refusal with event counts. Keep explicit repeated calls to AcceptPolicy::check observable as the guide specifies.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Repeated calls to `Acceptor::accept` on the same complete buffer can mint multiple connections with one ID. `HeadReader::read` remembers errors only and HTTP core's `UpgradeHeadScan::scan` returns its cached complete length. Policy rejection happens outside the sticky error wrapper too. The one-connection contract is presently a caller obligation. Give the acceptor a terminal state, matching `ClientOpening::feed`, and keep the resettable scanner as a different abstraction.

## WSK-006 - A connection number of zero means two things

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Identifiers are allocated at several depths.** Acceptor::with_policy asks diagnostics directly, ServerHandshake::numbered and Connection::with_endpoint normalize zero through conn::numbered, and the stream drivers allocate before calling numbered constructors. The HTTP upgrade path already accepts a caller ID. Pass a nonzero connection identifier through the internal constructors and resolve an optional external number once at each public boundary. Keep the diagnostics allocator as the sole generator. Extend tests/diagnostics.rs to assert continuity through a successful opening and later failure as well as the existing policy cases.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Replace the zero sentinel in `conn::numbered`, the numbered constructors, `Acceptor`, `ServerHandshake`, `OutputQueue` and `upgrade` with a generated or inherited connection identity. The dialing path already has a typed ID and calls `.get()` to discard it. Keep "no connection" for entropy diagnostics separate from "allocate a number".

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Dialer::prepare unwraps ClientConnection.id with get(). Both accept adapters obtain u64 from next_connection_id. conn::numbered treats zero as allocate, while reports::deferred::Counts::deliver uses zero for lost attribution. Report::EntropyUnavailable ignores the number altogether. Use a nonzero connection identity from straumr-diagnostics, an explicit fresh-or-provided input at construction, and attributed or aggregated events at reporting. Convert to the existing event representation at the edge. This prevents passing an overflow sentinel back into a constructor as an instruction to mint a new identity.

## WSK-007 - An opening request that is too large is found late

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Configured request size is discovered late.** Each `with_header` validates syntax and copies the name and value. Protocols and origin are copied too. Only `write_request` counts the combined request, after `renewed` or `opening::connect` can already have cloned it. A fixed configuration too large for any target can survive setup. The count is available but RequestTooLarge carries neither actual nor allowed bytes. Finalize a reusable template with a checked fixed cost, then add authority and target cost per request. Preserve the existing two-pass guarantee that output is unchanged on refusal. Test a lowered budget after adding headers, and the exact fit and one-byte-over cases. Separately, `Decision::write_response_with` validates extra fields but has no size budget. Those fields are caller supplied. Offer a bounded response writer using the same counting sink and test atomic refusal.

## WSK-008 - The client sends targets that the server refuses

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**The two sides have different target policies.** `url.rs::test_url_parts` explicitly preserves a path starting with two slashes. `ClientHandshake::emit_request` uses HTTP core's upgrade_get, which accepts it. `ServerHandshake::numbered` explicitly refuses that form for routing reasons. This is a real interop difference with a documented server rationale. Preserve the server rule. Give callers a shared strict target check for locally compatible requests and a paired test showing what a general URL can represent versus what this server accepts. A general-purpose URL parser may need to retain the wider grammar.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Target and authority disagree today.** `WsUrl::read` checks target characters, constructs a slash when needed and keeps a double slash. `ClientHandshake::emit_request` delegates to HTTP core's `wire::upgrade_get`, which requires a leading slash and valid characters. `ServerHandshake::numbered` additionally refuses a leading double slash even for origin form. The URL test explicitly accepts `ws://a//x%20y` and `tests/handshake.rs::test_server_target_origin_form_only` explicitly refuses a double-slash target. The agreement test `core_target_rules_apply_to_urls_writers_and_external_headers` covers other characters. Keep the server restriction. Give the WebSocket opening target a constructor refining HTTP core's `OriginForm`, which also permits an asterisk. Apply the same restriction to emission, or expose the more general outbound policy explicitly. Never silently collapse slashes.

## WSK-009 - Schemes are parsed twice, and dialing changes what a URL may be

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Scheme parsing and error attribution are duplicated.** WsUrl compares ws and wss itself, then dispatches transport through HTTP core's WebScheme. WebOrigin already calls WebScheme::parse. WsUrl also rescans percent escapes after is_target_chars fails, and reparses a host prefix to distinguish invalid port from invalid authority. The rescans own a second explanation of grammar failures. Have core return typed parse reasons with boolean helpers derived from them, and narrow WebScheme to the WebSocket pair by conversion. Preserve the malformed versus unsupported distinction in URL tests. Default ports already come from Transport.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`WsUrl::parse` also spells ws and wss independently of HTTP core's `WebScheme::parse`. The answers agree. Parse there and exhaustively narrow to WS schemes, preserving the malformed versus unsupported distinction. Move the optional `OriginHost::from_parts` conversion to dial preparation. Today enabling dial adds a connector-specific acceptance step to a URL parser and stores a second representation. I found no concrete pair of differing connector outcomes.

## WSK-010 - A setting for a missing origin can have no effect, and an empty list means everybody

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Origin settings have a silent no-op.** `OriginPolicy::any_origin().allow_missing(false)` still permits a missing Origin on a valid host. This is documented. All three constructors repeat true for allow_missing. Model the presence rule independently of the matching rule, or expose the setter only where effective. Check the full presence-by-rule matrix. Also make the type-level documentation about null and web schemes explicitly describe the matching rules, since Any accepts a present value without WebOrigin parsing.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`AcceptPolicy` uses an empty host list for unrestricted hosts and a separate required flag beside protocols. `OriginPolicy` combines a rule and a flag whose setter silently ignores false for Any, explicitly tested in `test_origin_policy_missing_origin_follows_flag`. Use unrestricted or nonempty host list, optional or required nonempty preferences where required, and a missing-origin rule only on policies that support it. Make the unconditional behavior visible in the API. Preserve the distinction between known transport and proxy deployment. `OriginPolicy::permits` always assumes the latter, so it cannot predict the outcome of a policy pinned to TLS. Expose an endpoint-aware query or a clearly scoped proxy query.

## WSK-011 - What a valid list of protocols is gets decided three times

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Offer validation has separate owners.** Subprotocol::list validates token syntax and uniqueness with a set. The client separately checks MAX_PROTOCOLS, the request parser implements syntax, uniqueness and capacity using a fixed array, and emit_request copies into another fixed array with zip. A server preference list need not fit the offer limit. Use a bounded offer type for the client and a borrowed equivalent with shared insertion checks on input. Keep preferences separate. Check duplicate tokens across fields, exact capacity, overflow and round-trip order. This also removes reliance on an earlier length check to prevent zip truncation.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**What constitutes a valid protocol list?** `grammar::Subprotocol::list` validates token syntax and uniqueness for both configurations. `ClientHandshake::with_protocols` adds the wire count cap. `ServerHandshake::numbered` independently checks token syntax, duplicates, capacity and the present-but-empty case across fields. `emit_request` builds another fixed array and `verify_http` searches the offered strings. The overlapping answers agree. Build a shared offer accumulator over borrowed tokens with a bounded count and exact comparison, then produce owned configuration or spans. Keep preference lists independent of the per-request offer cap. A server can support more than a client offers. Keep response selection singular.

## WSK-012 - Which fields make an upgrade is supplied twice

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Which fields mean an upgrade?** Both `ServerHandshake::numbered` and `ClientHandshake::verify_http` supply the Connection field name, required member and validation function to `Listed::read`. They agree. Give that combination a constructor or dedicated collector. Keep the request Upgrade list and response's single websocket value distinct, as exercised by the mixed-list and single-answer tests. HTTP core's `RequestHead::upgrade_protocols` filters malformed members. Substituting it directly would lose the strict list check. Likewise `head::is_http11` checks the exact spelling because HTTP core's `Version::Http11` includes higher minors. Keep that check. Use named singleton collectors for key, version, origin, accept and selected protocol instead of count plus last value plus independent flags. Preserve the order of refusals.

## WSK-013 - Errors of the opening's settings leave out what was wrong

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Errors omit useful configuration context.** Empty required list, duplicate, invalid token and excessive client offer all yield InvalidProtocol. Bad host and origin lists lack an entry index. check_extra merges reserved names and rejected syntax. `head::request_error` and response_error collapse byte, start-line and field-line limits into HeadTooLarge while a field-count limit retains the HTTP error. Preserve reason, index, budget and observed length where available, with stable broad classifications for status and diagnostics. Follow InvalidLimit's existing model. Assert classification and printable context without including field contents, tokens or host names.

## WSK-014 - Buffers of the opening grow by two copies of one rule

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Opening buffers duplicate capacity and allocation policy.** `opening::accept` and `client/opening.rs::ResponseBuffer::feed` both double a WipedVec by allocating a Vec and moving into it. The server allows a read beyond the budget to keep following frames, the client caps copying and borrows the suffix. Preserve those different ownership requirements in a shared bounded, fallible grow operation. Both currently use infallible with_capacity. Refusal::new and the handshake WipedText also allocate infallibly. A bounded size still permits process termination on allocator exhaustion. Test fallible growth and cleanup with the existing allocator harness, including the case where the preferred capacity alone fails. A growth lint can constrain constructors but cannot verify the correct bound by itself.

## WSK-015 - The answer to an opening is rendered twice

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Two response representations are required.** `upgrade.rs` filters Connection and Upgrade twice because the HTTP response writer owns them. Raw writers supply them directly. The refusal adapter branches on UnsupportedVersion while fields::refusal_fields branches on status 426. They agree today. Derive both from one response description with a typed upgrade kind and separate end-to-end fields. Extend raw_and_http_responses_agree beyond the existing plain success and unsupported version to selected protocols and all refusal status classes. The request writer, response iterator and refusal fields also repeat the upgrade pair, and the Origin name is repeated in reservation, emission and parsing despite fields.rs. Use one pair and one field constant, with independent wire fixtures.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Which response needs upgrade fields?** `RequestRefusal::status` maps UnsupportedVersion to 426. `fields::refusal_fields` tests the status, and `server/acceptor.rs::write_refusal` writes those fields after HTTP core's refusal head. `upgrade.rs::RequestRefusal::response` independently tests the original variant, chooses `Response::upgrade_required` and filters two names. A new cause mapping to 426 would miss that branch. On success `Decision::write_fields` and `ResponseFields::next` supply the status and pair, while `Decision::response` selects `Response::switching_protocols` and filters the same pair. HTTP core's `FieldBlock::push_upgrade` already owns the pair for structured responses. Answers agree semantically today. Raw 426 has separate Connection close and upgrade lines, which are list members. Build one reply description with status, upgrade intent, close intent and additional fields. Let the two renderers encode that description without filtering names. Check equivalent parsed fields and disposition, including Retry-After for custom refusals.

## WSK-016 - Host and path travel as two strings

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

The host and path pair goes through blocking/handshake, tokio/handshake, opening::connect and ClientOpening as two &str values. Dialer::prepare extracts the corresponding authority and target from WsUrl and hands them on separately from the HTTP origin. Use one validated request destination with named accessors, constructible from a WsUrl or explicit validated parts for a supplied stream. Preserve the wire authority including an explicit port and the exact request target. Keep an address override distinct from identity.

## WSK-017 - Policy, reading and driving of an opening are mixed

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Organize opening around offer, judgment and handoff.** Move origin and authority comparison out of `server/policy.rs` into policy-specific types, and reply rendering out of that file into the shared reply description. Keep `server/request.rs` responsible for HTTP-to-opening interpretation and compact storage. Replace unlabelled ranges in the packed string with named spans, including the selected offer. Preserve the single allocation. Keep `head.rs` focused on incremental input, with direction-specific state for cumulative interims or a request budget. Put refusal header storage with the refusal. The raw budget and an externally parsed head's HTTP limits deliberately have different owners, as tested by `a_head_from_an_http_layer_has_the_limits_of_that_layer`.

**Move transport work to a shared driver module.** Root `opening.rs` handles polling, cutoffs, fairness, loss, shutdown and discard. `client/opening.rs` is a chunk-consuming protocol engine. The server's equivalent buffer growth currently lives in the transport loop. Give the server a chunk-consuming opening alongside its growing-buffer API. Preserve leftovers, the cumulative response budget, bounded refusal drain and the rule that a late refusal can explain output loss while a late success cannot restore a failed write. Keep the shared driver for both runtimes. The permanently Pending self-waking branch in `drive_client` depends on an enclosing deadline race. Make that dependency explicit in the outcome or enclosing operation.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Give opening adapters one completion contract.** blocking/handshake::accept_by and tokio/handshake::accept_until both allocate identity, interpret Unopened, run refusal and return the original request error. opening::accept and refuse already own the protocol. Move that completion match alongside them, retaining the outer deadline race around acceptance and the separately capped best-effort refusal. Blocking checks success with in_time and Tokio uses Cutoff::race, which rechecks success after polling. Those checks serve different execution mechanisms. Keep them. Split error.rs by call, opening, engine and driver ownership, with a single redacted presentation boundary.

# Frames and messages

## WSK-018 - Raw headers and checked ones are one type

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Keep a raw header inspection API. Give the engine a checked header with a data start, continuation or final control, a canonical length form, and role-checked masking. Today `FrameHeader` has independently mutable fin, RSV, opcode, mask and length. The internal encoder skips the public validation. `Fragments::new` takes every opcode, `raw_control` takes every opcode and any slice, and `append_frame` takes the header and body independently. Derive length from the body on send. Restrict fragmentation to data and let the endpoint supply masks. A three-bit RSV value and the connection's requirement of zero are distinct checks.

## WSK-019 - Control messages can hold data

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`ControlPayload` already bounds owned Ping and Pong. Carry its borrowed equivalent through `Event`, automatic replies and manual sends. `Received::Control(Message)` can hold text or binary. `Polled::Close(Message)` can hold a Ping. Use a control-only enum and carry a close payload directly in the terminal result. Represent data as text or bytes until the encoding boundary instead of a kind and unrelated byte slice.

## WSK-020 - A close can have a reason without a code, and a code that may not be sent

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`CloseCode::new` admits every integer. `CloseFrame` and `OwnedCloseFrame` admit reporting codes and unbounded reasons. `Writer::close` accepts an optional code beside a reason, although its only no-code caller passes an empty reason. `ReasonWithoutCode` is consequently unreachable through today's public calls. Use empty or status with a bounded UTF-8 reason, distinguish a wire status from a reported outcome, and authorize initiation separately from echo. `parse_close` currently uses None for both an empty Close and an inconclusive prefix, and can return a frame for a valid but unfinished prefix. Its prefix caller correctly discards success. Split prefix validation from completed construction so only the latter can produce a frame.

## WSK-021 - No message, a closed connection and a failed allocation read alike

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Owned delivery conflates absence and failure.** Event::to_message returns None for NeedInput, Closed, invalid manually built controls and failed data allocation. The internal poll_message path recovers the distinction by matching other variants first. detach_message returns None on allocation failure and stores a flag for a later poll. `advance_output` also stores that reader flag if moving a deferred Pong into output fails, after failing the writer immediately. Return Result<Option<_>, _> for optional copies and detachment, and a Result from advancement, with one connection-owned terminal error if delayed delivery is needed. Test direct and driver use with a failing allocator and assert one failure event. ControlPayload::new and owned_close still use infallible small allocations. A fixed-size owned control representation would remove that difference.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Event::to_message` folds need-input, closed, invalid caller-built control and failed data allocation into None. `detach_message` similarly conflates an absent loan with failed allocation, reporting the latter on a later poll. Return a fallible conversion on a message event and a fallible optional detach. For reusable delivery, have the parsed data carry the loan location directly. `poll_into` currently recovers it from a side slot with an unreachable branch.

## WSK-022 - What an opcode, a length and a mask mean is written several times

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Wire tables repeat the same values.** Opcode's conversions and control classification, header_len, decode and encode_header_into encode overlapping tables. CloseCode's named constants, sendable ranges, reporting-only values and private/registered ranges overlap too. They currently agree on the inspected boundaries. Derive the opcode projections from one declaration, use named length tags and derive MAX_HEADER_LEN from the longest masked encoding. Express the close predicates in terms of the assigned constants and ranges. Keep the role-specific 1010 initiation rule in Writer::close distinct from echo. Exhaustively check all opcode bytes and close code values against independent tables and keep the existing header property tests. `tests/common/mod.rs::raw_into` deliberately needs an independent wire spelling to construct arbitrary frames. Preserve that independence.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Opcode identity and class.** `frame.rs` defines the forward and reverse tables plus `is_control` and its complement. `conn/send.rs::MessageKind::opcode` maps starts. `conn/recv.rs::poll_inner` maps the other way, treating the remaining control as Close and the remaining data start as Binary. `Reader::has_message_end` classifies the opcodes again for lookahead. `Fragments::next` and `Writer::send_fragment` choose continuation for automatic and caller-directed splits respectively. These agree for the six opcodes. The wildcard arms give a new opcode old semantics without requiring a decision. Use one declaration of wire nibble and semantic kind, generating both conversions with duplicate patterns denied. Match exhaustively over Start(MessageKind), Continue and Control(ControlKind). Require every control to define delivery and effect on an in-progress message. Keep independent literal wire examples as tests.

**Canonical length.** `header_len` chooses widths by magnitude, `FrameHeader::decode` chooses widths by marker and independently checks minimal magnitudes, and `encode_header_into` maps header byte counts back to markers with a default long arm. They agree. Introduce inline, short and long length forms with marker, width and legal range. Decode the marker, read its bytes and compare with the canonical form for the value. Use the same form in sizing and encoding. Keep early refusal of impossible control headers before waiting for extended bytes. `Fragments::encoded_len` and iteration also separately describe splitting. Derive a full-piece count and final-piece length once, including the empty frame, and retain constant-time sizing. Derive `PreparedMessage::largest_frame` from that plan instead of independently taking the minimum. `tests/backpressure.rs::exact_fragment_budgets_match_prepared_and_masked_wire` is useful evidence of current agreement.

**Masking and reserves.** `OutputQueue::frame_size` and `write_fragments` infer masking by comparing the role. `next_mask` matches the endpoint, `send_prepared` separately excludes clients, and receive matches role and mask presence. Present answers agree. Give the endpoint a directional wire format for sizing and emission and a peer-format check. `CONTROL_MAX` belongs to framing because input compaction also uses it. `AUTOMATIC` in send uses MAX_HEADER_LEN to mean the entire largest keepalive Ping. This works because the timestamp in `tick` is eight bytes and a masked short header is six, coincidentally the 14-byte maximum header. Derive that term from the actual Ping payload and frame size. Keep the partial Pong, latest Pong and final Close terms explicit. The reservations test checks the resulting numbers.

## WSK-024 - Which errors close with which code, and how they are reported, is listed twice

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**One error classification is maintained twice.** WsError::close_code and Report::failed group the same engine failures for wire and observer purposes. Report::failed accepts the whole enum then uses unreachable for call refusals and transport deadlines. Writer::fail relies on callers to keep those out. Separate a closed set of engine failures carrying both projections and accept only that type at fail. Exhaustive matches and a table checking status, event cause and count would enforce this. The existing early return on an already closed phase prevents reporting a latched failure twice.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Close status and failure disposition.** `close.rs` has named constants, allowed ranges, reporting-only ranges and two application ranges. `parse_close` consumes the wire predicate. `Writer::close` adds the server initiation restriction for 1010. `Writer::peer_close` can echo that code via `queue_close`. The difference is deliberate in `protocol_contract_only_client_initiates_extension_close` and the Autobahn cases. Encode it as an operation on a classified status. `Writer::fail` independently excludes only ABNORMAL from `WsError::close_code`. Today that is the only reporting-only result in the mapping. Make the mapping return a wire reply or report-only outcome, eliminating that special case.

`error.rs::WsError::close_code` and `reports.rs::Report::failed` repeat the protocol-failure group. `Writer::fail` accepts errors the latter declares unreachable. `unsent` and `reply_mask_failed` distinguish local failure from failure of an owed reply after the fact. Use a closed engine-failure type with one exhaustive disposition giving diagnostic class and possible wire action. Preserve distinct frame and message diagnostics even though both map to 1009. Give local encoding its own construction error. Today oversized control encoding gives a local refusal with no close code, whereas local fragmented control, bad RSV value and overlong data length give errors mapping to 1002. This is a real discrepancy in error provenance, even though the raw encoder itself never sends a Close.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

WsError::close_code and Report::failed independently enumerate the same protocol-error family and distinguish invalid text, size, EOF, mandatory mask, allocation and timer failures. Writer::fail decides whether a status actually goes on the wire. Error::fmt uses absence of a code as the classification of a refused call. Report::failed has an unreachable arm for local errors and transport deadlines. The current classifications agree. They project different details, for example two size failures share a status but have different diagnostics.

Define a closed engine failure kind with exhaustive projections to reporting status, optional sendable Close and WsFailure. Give Writer::fail only engine failures. Keep call refusals and transport deadlines outside that input. Preserve the precise original error as payload. This is the opportunity closest to 80782dea. reports::deferred::counters already generates both accumulation and replay with an exhaustive match. No need for another registry of counters.

## WSK-025 - Handing over input in bulk copies it again and again

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Whole-read input is caller bounded.** `feed_all` and Reader::hold retain unread bytes plus the whole new slice, even above input_buffer. Repeated handoff without draining can keep growing and copying that suffix. This is documented for feed_all. Acceptor::finish implicitly uses it for all bytes following the request, irrespective of the head budget. The built-in opening loop limits the read to STACK_READ. Give the server sans-IO result a borrowed leftover like Opened, and let bounded feed report the consumed count. Make any grow-to-fit adapter explicit at the call site. Test a small configured input window with a large suffix and measure retained capacity. Keep tests/feed_all.rs as a behavioral comparison.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Separate bounded input from caller-owned bulk handoff.** `feed_all` intentionally escapes the input window. `Reader::hold` allocates exactly unread plus rest and copies the unread prefix. Repeated bulk appends without polling can therefore recopy the whole accumulated input on every call. `Acceptor::finish` also takes the entire leftover slice while the client returns a borrow. Offer symmetric leftover handoff and make bulk ownership explicit. Keep normal driver reads bounded. `PreparedMessage::is_empty` asks whether encoded frames are empty, which never happens even for empty data. Name wire size and payload emptiness separately.

## WSK-026 - Prepared messages have no bound, and is_empty is never true

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Config and prepared data are bounded by their callers.** PreparedMessage::encode allocates for the entire encoded input then converts the Vec to Arc storage. The supplied Limits governs fragment size. Queue room is checked only in send_prepared. Where callers expect bounded preparation, expose a fallible constructor with an explicit encoded-byte ceiling checked before allocation. Verify exact-size, over-budget and empty payloads. The current is_empty can never report true. Fragments starts with Some(data) even for empty data and always emits at least a header. The doctest records this. Rename len to encoded_len and use payload_len for application emptiness. This is evidence of a constant predicate, not proof that no external consumer calls it.

## WSK-029 - One assignment is overwritten at once

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**One redundant write in request packing.** In ServerHandshake::numbered the assignment of the token end to offered.end is immediately overwritten by the comma end. The push itself is necessary. Compute the range from the initial and final buffer lengths instead. Test empty, single and multiple protocols across fields. A data-flow lint can catch overwritten stores where it understands the side effects. I found no basis to declare a whole public module or feature unused.

## WSK-030 - Receiving has several responsibilities in one place

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

3. **Separate session state from the byte queue.** Today the reader obtains limits from `writer.queue`, the connection obtains role and ID there, phase is on Writer, and an allocation failure during output advance is latched in Reader. Put immutable identity, current settings, phase and pending terminal error in session state. Split borrows between reader storage and a send capability over session and queue so `poll_split` stays possible. Keep transport flush evidence in the driver. `Phase`, `Drain` and `transport_end` already express why a closed parser and a finished transport differ.
4. **Give the queue ownership of its tail transitions.** `pong_at` is a one-based optional offset, `data_end` separates counted bytes from the automatic suffix, and a deferred boxed reply holds a mask, array and independent length. Queueing, replacement, commit, partial advance, compaction, withdrawal and reset each maintain parts of that relationship. Encapsulate the replaceable suffix and bounded deferred reply, with one operation to rebase offsets. Keep the contiguous output slice and transactional rollback on mask failure. An earlier automatic suffix becomes counted when a caller frame commits. The property that automatic frames take no room specifically starts from an empty queue. Preserve that qualification.
5. **Divide receive by responsibility.** Extract an input window owning position, filled extent, promotion and outstanding loans. Put the frame cursor and reassembly into a data receiver whose text variant owns the UTF-8 carry. Keep the complete-frame borrowing path and moving or swapping large buffers as delivery strategies over the same completion result. Isolate control effects from delivery. Move general wiped storage out of `conn::memory` because opening buffers, extra headers, refusal values and handshake text all depend on it. Keep growth claims with reassembly. HTTP core's internal FieldBlock is not directly interchangeable with wiped refusal storage. Preserve order, case, arbitrary field bytes and wiping on growth.

## WSK-031 - Settings leave Limits as plain numbers

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Limits` already hides its fields. The more useful type boundary is where they leave it. Separate incoming frame ceiling, message ceiling, outgoing fragment size, encoded queue bytes and head budgets by direction. `Budget::head` can currently be invoked on a frame budget. `Option<NonZeroU64>` for the receive frame ceiling means "follow message size with a control floor" or "fixed". Give that relationship a name. Preserve live replacement and the rechecks in `poll_inner` for a frame already begun and UTF-8 bytes already held. Those are necessary rechecks.

# Timers

## WSK-032 - A keepalive that could not be sent looks as if none was due

A failed Ping is visible to the caller of on_time, but the drivers still need a nonterminal diagnostic with the connection number for allocation and mask failures. EntropyUnavailable alone has no subject.

## WSK-033 - When the engine wakes is projected in one place and decided in another

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`conn/timers.rs::next_deadline` projects close, idle, Ping, message, partial frame and write dates. `tick` separately chooses eligible timers and orders effects. `check_progress`, `before_read`, `start_progress`, `progress_overdue`, `ProgressTimer::{deadline,observe}`, and `Reader::{needs_message_input,observe_message,in_partial}` distribute the identity and activity tests. In particular start uses in-message while observation needs missing input. Observation can cache a scan, projection on Unchecked repeats it. `has_message_end` walks the unread headers separately from parsing. Its question is whether enough bytes are buffered, so it need not perform role checks or validate text. Keep it side-effect free with respect to protocol acceptance.

Have the reader publish one progress snapshot with separate message and frame generations and a buffered, waiting or idle state. Today two interchangeable saturating statistics counters double as generations. Cache lookahead by input revision and cursor, so repeated deadline queries do not rescan unchanged bytes. Have a timer plan yield deadlines and the action due at each. Preserve the first-observation rule, close before idle before message before Ping, and the driver's opportunity to parse buffered data. Keep write retry an explicit action. `write_deadline` checks flush wait or outstanding bytes, `write_overdue` checks just the stored date, and `output_stalled` ends a wait on a failed retry. A write wake and a timeout verdict are deliberately different. A projected close before the first tick also differs deliberately from an armed date. Preserve `CloseTimer::Running` across setting changes.

## WSK-034 - Milliseconds are rounded in several ways

The last-instant probe in ending::elapsed still assumes a microsecond advances the platform clock. Share the saturation decision with straumr_time::Deadline and retain the last-instant test in tests/async_driver/timers.rs.

## WSK-036 - Points, intervals and deadlines have one type

The drivers still store their own clock and origin. Share the translation of elapsed samples to Deadline, keeping Duration::MAX as off at configuration boundaries and as an overdue sample in ending::elapsed.

## WSK-038 - A running timer can be set in two ways

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Two ways to reconfigure an active timer.** `Connection::with_keepalive` is documented for before use but remains callable on a live value. It changes the delays while retaining silence, progress and Ping history. `set_keepalive` takes a time and restarts those histories. Both preserve a running close deadline. Put initial settings on a builder and leave the timed operation on the live engine. A type boundary can enforce this. Retain the reset and fixed-close tests in `tests/keepalive.rs`.

## WSK-039 - When a close starts its deadline depends on who sent it

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Writer::close changes phase. tokio::Item::queue explicitly starts the clock for feed and Sink, Driver::handshake does so for finish, Driver::close relies on drain calling watch, blocking::queue relies on the next pump sample, and connection_mut permits a much later first observation. Driver::hold, watch and Connection::start_driver also handle independently encountered closing states. Clock::start_ending already owns the one-shot latch. The decision still scattered is which instant to latch.

An explicit close uses the sample before queueing, a blocking send of Message::Close samples again after queueing, and a raw queued Close may wait until the next driver call. A custom clock or a slow mask refill makes the distinction observable. Have one driver enqueue transition record the chosen sample for all accepted local Closes. Keep observation of a peer Close and initial adoption separate. Use an explicit start-versus-resume operation for blocking::close, the Tokio close future's started flag, idempotent Sink::poll_close and finish. Preserve the rejection of a second explicit close. The reserved-close test in async_driver/timers.rs pins acceptance rather than reservation as the start.

## WSK-040 - Tokio has a second copy of the logic of an alarm

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

blocking::bound and Core::poll_sleep both convert from the driver origin to Deadline. Tokio additionally implements arming, early wake, lagging sleep and rearming alongside straumr_time::Alarm::poll. Both use Deadline::wake. Alarm accepts a ready final sleep directly, whereas Core checks now and can spend more turn budget if a sleep reports early. Core also keeps an earlier timer for two changing interests. Share the one-sleep observation primitive in straumr-time, leaving the two interests, interrupt checks, budget and wake selection in Tokio. Replacing the loop with a single opaque wait would lose those properties.

# Drivers

## WSK-041 - The engine can be exchanged behind its driver

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**A blocking caller can replace the engine under its driver.** `WebSocket::connection_mut` hands out the entire Connection for queuing fragments. A safe assignment can change the ID, role and limits while `Driver::new`'s search allowance, held outcome, dirty flag, failed write and time origin remain. Direct calls to advance output or poll input can also bypass driver bookkeeping. Offer a borrowing queue interface with fragmentation and close operations. Require consumption of the wrapper to take over the engine. Enforce the boundary by signature and test queued fragments, the first close deadline and output left after a partial write.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

blocking::WebSocket::connection_mut goes further. It hands out a replaceable Connection while Driver retains search allowance, dirty, delivery, abandonment, close_out and the clock origin. Even ordinary direct polling can consume a Close behind the delivery machine. mem::replace can put a new open connection behind Delivery::Ended or an earlier write failure. Similarly get_mut permits direct stream work while a flush is owed. The useful operations described in the code are queueing, fragments and setting socket options.

Give handshakes a fresh, single-use upgrade result containing connection, negotiated metadata and the unread tail, with an explicit constructor for an external upgrade. Consume that result once to start the clock. For actual driver handoff transfer the entire live state with its time origin. Offer a constrained queueing borrow along the lines of conn/send::Sender, extended for fragments and guarded by Driver::sendable. Keep read-only observations and consuming extraction. Make any raw stream intervention explicit about loss of driver guarantees. This also gives one place to start the close timer for a queued Close.

## WSK-042 - A connection with a history can be given to a driver with a new clock

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Both from_upgraded_with_clock constructors take any Connection, a slice and a clock. Driver::new feeds the slice, calls Connection::start_driver and initializes fresh delivery, search and output state. The drivers establish a new origin. start_driver records zero but preserves prior timer history. Clock::now is monotone through max, and a running close deadline stays fixed. For instance a connection previously ticked at Millis(60000) with last input at that time and a five second idle rule can go into a driver starting at zero. Its idle deadline can be 65000 on the new scale. The constructors carry no proof that these times have the same origin. A previously advanced output queue also says nothing about an outstanding transport flush.

## WSK-043 - What is requested from the transport and what came of it are loose values

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

ending::Step uses the error channel of an outer Result for a normal request. Request::Read combines max and discard, then each pump derives limited again from max.is_some() to return to Driver::read. Discard with a limit has no intended meaning. Exchange is impossible on Tokio, Wait impossible at the blocking pump boundary, and Shutdown impossible in blocking::pump. Driver::offer returns the entire Request type and blocking::both_ways treats everything except Flush as Write. ReadFeedback::Recalled reaches an unreachable arm by contract. Bytes(0) means re-enter the engine after an empty read_buf, whereas an actual zero read is Eof.

Use a Step with Done and Need, an OutputOp with Write and Flush, and a ReadPlan with Frame, Search(nonzero allowance) and Discard. Carry that plan through the completion so the engine charges the right search exactly once. Separate no buffer available from a transport result. Keep recall as a return from the blocking adapter. Represent a blocking exchange and a poll registration as adapter-specific ways to wait on interests. A new kind of output must require an answer in both_ways.

Attempts currently mixes three axes.

* The call's purpose is expressed by finishing, flush_stream, receiving and reply. Some change as the operation proceeds. Model the original operation and the current direction separately.
* The wait mechanism is blocking plus bounded, or implicit pollable via Default. In blocking/handshake, By::new and connect_by take adjacent alone and bounded booleans. The actual choices are an ordinary punctual opening, a deadline that overrides socket waits, and a best-effort opening over arbitrary I/O. The returned socket's with_bounded_reads is selected again by the outer wrapper. Pass a policy carrying the capability and derive the opening bound and installed probe from it. Preserve BoundedIo::bounded as a per-call question for generic streams.
* Evidence about waits is spread across write_pending, write_timeout, stuck, cut, begun, asked and shutdown: Option<Poll<io::Result<()>>>. A previously stuck exchange and the latest write result can coexist. Model the persistent exchange token separately from the latest completion. Use straumr_time::Way instead of write: bool in Driver::limit and blocking::bound. Return a named limit with an explicit last-attempt policy instead of (Millis, bool). Keep the close-wins-ties rule and shutdown's exceptional last attempt visible.

## WSK-044 - Whether reads are bounded is said twice

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Bounded reading is asserted twice.** Blocking `connect_with` and `connect_until` pass true to `connect_by` for the opening and separately map its result through `with_bounded_reads`. `accept_by` and blocking dial also install the latter by hand. `connect_over` deliberately omits both. These paths currently agree. `By::new` also accepts adjacent booleans for excluding the stream timeout and trusting its bounds. Use a typed opening mode and a bounded constructor that carries the capability through handoff. Preserve the dynamic check after `get_mut`. Exercise failed writes before and after upgrade for every constructor.

## WSK-046 - The unit of the budget for a poll differs by phase

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The units of that budget already differ.** In `tokio.rs::Core::pump` one spend can buy both a shutdown returning NotConnected and a flush. `opening.rs` resets the count in separate poll functions for sending, receiving and ending output, which can run in the same outer poll. The tuning comment says stream calls per turn. Pick the boundary explicitly. Pass a remaining allowance through the phases if the bound is per poll, and use a counting adapter across phase transitions, including the fallback flush. Pure write tests cannot establish this bound.

## WSK-047 - Failures of cleanup are dropped

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Cleanup results vanish at multiple boundaries.** After a refusal, blocking `poll_end_output` drops the TLS goodbye result and gives only the socket result. `opening::goodbye` discards the end result and treats discard read errors like EOF. `refuse` ignores expiry of that work. The original refusal rightly wins, and a failed refusal write already has an event. There is no evidence of which later cleanup step failed. Similarly `DialIo::drop` intentionally gives an eligible abandoned stream one poll and ignores its outcome. Keep bounded cleanup and the primary error. Return a small cleanup outcome internally and report actual failures with phase, kind and ID, separating expected cancellation and exhausted budgets. Test via the refusal and dial-goodbye scripted peers, including no close of unflushed output and no callback that can propagate a panic from Drop.

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Secondary failures have inconsistent visibility.** Writer::fail ignores the result of queue_close to preserve the original error. The timer documentation promises a queued Close for idle and message expiry, though an already closing connection or failed enqueue need not produce one. In opening.rs, told reports a refusal write failure, while refuse and goodbye discard deadline expiry, end-output failure, discard error and byte exhaustion. Preserve the primary failure. Record secondary outcomes once through the existing reporting channel, distinguishing normal EOF from exhaustion, and qualify the Close documentation. Test with a scripted stream and allocator and check the original caller error plus the secondary event. No need to log every malformed opening, which the guide explicitly excludes.

## WSK-048 - What an error lets the caller do is not said

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Error::is_timeout is a test of two I/O kinds. It covers a resumable blocking operation, an opening with no socket left, and a recalled read that says nothing about silence. A terminal stream timeout is instead wrapped by straumr_time::over, and protocol deadlines are typed WsError values. A timed-out send has already accepted the message. Retrying the send can duplicate it. Expose a typed interruption with a continuation such as retry read, flush accepted output, resume teardown, or opening expired. Preserve the original error and distinguish is_recalled and ended_by. Keep protocol deadlines terminal.

## WSK-049 - An aborted driver looks like any stream error

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Driver::abort fabricates io::Error::other("a poll of the connection panicked"). Shared::reserve on a retired parked core gives a bare Other. A caller on the surviving half cannot reliably distinguish retirement from an arbitrary stream error. Add a driver-aborted outcome, shared by immediate and deferred paths. Preserve the original unwind, a held peer Close and the first real failure. tests/async_driver/panics.rs exercises exactly these ordering constraints.

## WSK-051 - An I/O error does not say which operation it was

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

`Error::Io` and `DialError::Io` cannot distinguish a read, write, flush or shutdown with the same underlying error. Even `Driver::abort` says a poll panicked when `Shared::clock_failed` retired an idle core from a setter. Use typed operation and abort-origin fields, preserving the original io::Error for TLS inspection and source traversal. Assert the operation for identical injected kinds and the setter case. Keep the existing Shown redaction tests.

## WSK-052 - Which work remains at the end is decided in three places

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Driver::abort, finish and end also each decide whether lingering work remains from read_done, abandoned and expiry. abort uses remembered expired and finished because it cannot consult a possibly panicking clock. Have one teardown state compute remaining obligations from recorded evidence, with time observation as a separate transition. Keep the distinction between blocking finish, which leaves transport ownership to the caller, and shutdown.

## WSK-053 - Splitting relies on a sequence spread over three types

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The split handoff relies on a sequence spread over three types.** `Access::poll` takes the core, begins waker registration, runs outside locks, resolves deferred admission, restores the core and calls finish. `Shared::clock_failed` has a separate retirement and publication sequence. Parked and Core both carry panic state, admission moves between them across split and reunite, and Slots tracks polling separately. Ranked locks check ordering but cannot prove that all exits publish, clear Encoding and wake both sides. Use one checkout guard with explicit retirement and publication, moving callbacks and destructor work outside the lock. Exercise the existing panic, reentrant setter, resplit and wake model tests against every transition. I did not find a ranked guard held over await or a blocking transport call.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Separate Tokio checkout from the protocol turn.** Access::poll currently checks out the box, registers a waker, consumes a deferred error, runs user code, encodes another task's reservation, handles panic, applies settings, publishes observations, retires timers, releases wakers and delivers diagnostics. Shared::clock_failed repeats part of abort and publication. Core and Parked each hold an Admission, although only a completed refusal should cross reunite and split. Use a checkout object with one publication path for normal return, interruption and unwind. Store only an optional completed refusal on the whole socket. Keep Vacant, Waiting, Encoding and Failed in the shared reservation owner, retaining allocation reuse for a failed encoding. Replace the side plus Option<Message> plus arbitrary closure convention with explicit receive, send and reserve operations. Preserve the Parked then Slots lock order, and run clocks, sleeps, entropy, drops, wakes and reports outside locks. Preserve the distinction between contention, a transport wake during a read, and a keepalive rearm in tokio/wakers.

## WSK-054 - A queued message can hold much more memory than its size

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**One queued item has no capacity bound.** `Shared::reserve` tests encoded length or close reason length and retains the caller's entire Message, including spare allocation, while the core is checked out. The module documents this. It bounds item count and wire size, leaving retained memory dependent on the application's allocation. Refusal also drops the owned message inside reserve while the caller still holds Parked. Use a capacity-bounded representation prepared outside the lock, or account for capacity explicitly and return refused ownership outside the guard. Test large spare capacity with a small payload and a parked receiver. This is caller-provided storage, not a growing queue of peer messages.

## WSK-055 - The driver has no module for what it still owes

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Replace ending.rs with a driver module organized around obligations.** Keep the shared sans-IO pump. Give it separate owners for accepted output through flush, delivery of the last message and first owed error, post-loss listening, and transport completion. Ending itself currently only counts late-search bytes. Keep that allowance with receive search. Put the timer epoch and conversion beside conn/timers and keepalive. Make the output state distinguish queued, accepted but unflushed, flushed and abandoned while permitting a dirty prefix and queued suffix together. Keep the parser phase in conn/lifecycle. Its role-sensitive transport_end is already a useful single decision. Feed it actual drain evidence from the driver.

# Dialing

## WSK-056 - Errors of a dial lose its number

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The dial ID disappears on failure.** `Dialer::prepare` obtains a DialContext number and gives it to ClientOpening. HTTP can emit HttpTlsEstablished under that number. `establish` returns plain Response, Refused or a source-less Upgrade timeout and drops the context. The caller cannot correlate these with concurrent attempts. Carry an optional attempt ID beside the error reason from context creation onwards, including route rejection. Keep pre-parse errors unnumbered. Test two interleaved attempts against the observer, without including URLs, credentials or response bodies.

## WSK-057 - Trust and routing look independent and are not

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Dialer::with_tls installs Direct and removes any connector. with_connector replaces that trust choice. This is documented in code, but the builder presents routing and trust as independently composable. Make choosing Direct(policy) or an external connector one operation, with trust configured on its owner. Keep connector.check and per-target work separate.

## WSK-058 - The stage of a timeout is spelled again

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

DialError::Timeout permits Upgrade with a connector source and Resolve without one. The actual constructors always pair Upgrade with None and a connector timeout with Some. Use UpgradeTimeout and ConnectorTimeout carrying the HTTP error and derive the stage from that error. Stage re-spells ConnectStage::Dial as Connect and maps Pool, absent and future stages to Connector. Preserve an unknown stage explicitly. The HTTP enum is non-exhaustive. The current mapping loses information, though a normal direct WebSocket dial does not go through the pool.

## WSK-059 - Errors are passed as the whole enum where a few can occur

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

dial::opening_error receives the broad Error and has to declare Request and Closed unreachable. Use a client preparation error and a final client response error. Keep repeated feed after completion a separate misuse result. Similarly Driver::give_up accepts any Error and assigns everything except Io and Protocol(WriteTimeout) to GiveUp::CloseTimeout. Its callers know whether the cause is transport loss or expiry. Pass that fact directly and select the outward explanation separately.

## WSK-060 - Dialing owns more than dialing

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Keep dialling narrow.** dial.rs owns configuration, HTTP target construction, the upgrade guard, a Tokio wake relay, metadata transfer and error translation. Move the relay to the Tokio dial adapter and the guard beside the HTTP Duplex opening adapter. Represent DialIo's owned clean, request outstanding, failed and transferred states directly. Its Drop must retain the single best-effort close only on a usable stream with no outstanding request, including cancellation and wrong-route return. Keep route destruction after stream disposal. Put io, tls_peer and origin_handshake in one common connected stream value consumed by either adapter. Keep the blocking wait bridge with TransportWaits, Watch and its wake counter separate from WebSocket policy. Its suspended exchange and last attempts are real transport concerns.
