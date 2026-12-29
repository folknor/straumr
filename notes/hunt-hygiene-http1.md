# HTTP/1 hygiene hunt

Static review of the working tree. Paths below start at `crates/straumr-http-core/src` unless qualified. I followed the public interfaces into callers, tests, the locked `http` source, the documentation and the build rules. No builds, tests or fuzz runs. Statements about behavior below follow from the source.

## Method and field policy

### Two answers for QUERY

`method.rs` assigns nine spellings to `Kind`. `Kind::is_idempotent` lists six. `client.rs` uses this for `RequestPlan::pipelinable` and separately excludes CONNECT, which already fails the predicate. The public `Method` comes from `http` 1.6.0 in Cargo.lock. Its `src/method.rs` recognizes QUERY, includes it in `is_safe` and therefore in `is_idempotent`. In the core QUERY becomes Other and fails the pipeline check. In `straumr-http/src/client/policy.rs`, `repeats` sees an idempotent method under the opted-in stale connection policy. The other replay conditions still apply. The high-level HTTP/1 engine itself has a limit of one outstanding request.

Store the idempotence decision from the exact method when planning the request. Keep pipeline restrictions on uploads, handoffs and persistence separate. If the smaller set is intended, name and document it as an explicit pipeline allowlist. Test both directions of pipeline admission with QUERY, a mixed-case extension and the existing methods. Keep replay tests independent so extending pipeline support cannot grant replay.

### Method registry order is a third list

`Kind` declaration order, `from_bytes` and `REGISTERED` repeat the same nine methods. `precise_membership_and_allow` checks positions for entries in the array. It cannot catch a method absent from all three. QUERY still works in `MethodSet`, but takes extension storage and sorts with extensions in `write_allow`. The storage and order distinction matters to callers reading "registered methods in registry order."

Generate the classifier, built-in list and bit positions from one declaration. Assert the bit count fits and test Allow ordering with QUERY and a lexically earlier extension. A local test cannot discover every new upstream associated constant. Keep an explicit list of which methods deserve a fast path and review it on dependency updates.

### Empty request framing has three owners

`client.rs::write_request`, `straumr-http/src/session/http2.rs` and `straumr-server/src/web/build.rs` each pick POST, PUT and PATCH for an explicit length on an otherwise empty request. They agree today. This is distinct from whether a method admits a body, and from explicitly requesting a streamed length of zero. Give the core a predicate on `&Method` for this one default. Exercise empty requests through all three builders in a family test and lint the repeated three-method match outside the owner.

### A dispatch optimization duplicates the field vocabulary

`parse/interpret.rs::scan_fields` has seven field names, a hand-built bit mask of their lengths and a separate upper bound of 17. The seven lengths match today. A new branch can compile and never run if its length misses the mask. Proxy handling also infers which name matched from its length. Generate the filter and dispatch from a field enum or remove the prefilter. Test every declared spelling in mixed case against the unfiltered classifier, including the proxy-only case. An exhaustive match then makes adding a recognized name require a decision.

### The two CONNECT writers share pieces of a plan

`ClientConn::send_connect` validates the authority again, loops over Host and fields, recognizes a continue expectation, checks admission, refuses a pipeline and constructs a sent proxy plan. `Request::connect`, `Request::header` and `write_request` separately establish those facts. The borrowed path needs an arbitrary Output and avoids constructing a field block. That storage distinction need not decide admission or expectations. Keep a single request planner taking the method, checked target, accumulated field facts and body description. Have both emitters consume it. Compare the common subset for admission, errors, bytes, outstanding count and subsequent response handling. Preserve the borrowed path's allocation tests.

### Upgrade grammar and serialization are paired in several places

* `grammar.rs::is_upgrade_protocol` combines protocol syntax and exclusion of h2c. `fields.rs::check_upgrade_protocol` repeats both decisions to supply distinct errors. Make the boolean a projection of one checked classification. Test the individual protocol decision separately from the deliberately different handling of empty or invalid list members.
* `wire.rs::upgrade_get`, `grammar/authority.rs::OriginForm::parse` and the origin arm of `parse/interpret.rs::check_target` share slash and target-character requirements. OriginForm also accepts an asterisk. Use a checked path-and-query type inside the wider form and require it for GET. Test that the asterisk remains available to OPTIONS only in method-aware writers.
* `headers.rs::FieldBlock::push_upgrade` and the borrowed `HeadSource::write_fields` in `server.rs` independently spell and order the Connection and Upgrade pair. Both currently agree. Supply one iterator over the pair to both sinks, retaining rollback in the fallible sink. Check parity for 101 and 426 with additional fields and preserve the partial-capacity rollback test.

## Wire output and budgets

### Status and connection lines bypass their owners

`status.rs` generates the 100 line from the registry. `ServerConn::send_continue` writes the whole line and terminator literally. The `http-continue-owner` rule matches the hyphenated expectation. The `http1-line-owner` pattern matches a separator or a request-line suffix. Neither catches that status literal. Use `write_status_line` with CONTINUE and append the empty line. Forbid literal HTTP/1.1 status lines outside the registry in production. Compare the actual continue output with the registry line plus CRLF.

The close field occurs in `client.rs::write_request`, the server response writer and `status.rs::write_refusal_head`. The refusal also embeds a zero length separately from `wire.rs::push_framing`. Give wire.rs the fixed fields or their emitters and check exact output, including the intentional absence of the terminating blank line from the refusal helper. A text rule can exclude wire.rs and test fixtures.

### Field dimensions and storage bounds

`wire.rs::field_line_len` measures separators using byte strings. `headers.rs::FieldBlock::push` checks the sum plus four, then derives spans with two-byte adjustments. `remove` reconstructs the offsets again. `send_connect` separately checks the aggregate against the u32 ceiling. The helper performs ordinary addition before the caller's checked addition, and the final CONNECT reservation adds the request line and terminator without a checked sum. A u32 offset bound also differs from the maximum Vec byte capacity on 32-bit hosts. This is caller-supplied output sizing, separate from peer input limits.

Have a checked wire layout return the total and relative spans, used for reservation, emission and compaction. Check representability for the chosen sink before mutating it. Test length arithmetic on synthetic lengths at usize, isize and u32 boundaries without allocating those buffers. Property-test measured length and spans after removals against actual emitted bytes.

The `limit` parameter on FieldBlock push and push_upgrade has one production value in the tree. Request, Response and LowercaseFields pass usize::MAX, leaving only the u32 clamp. Smaller arguments exercise real failure and atomicity tests in headers.rs. Preserve that injection point. Make the ordinary ceiling a property of the block or give production one constructor and tests a bounded constructor. A signature without a per-call limit enforces this. I found no reason to delete the rollback path.

### The one-head preset has a different range from its namesake

`Setting::HeadBytes.bounds()` ends at twice HARD_CAP. `Limits::for_head` first accepts that range, then applies the same input to HeaderBytes, FieldLine and InterimBytes. Its actual maximum is HARD_CAP. The test `one_budget_for_a_head_leaves_the_body_alone` confirms the first value above that comes back labelled HeaderBytes. The preset also forces StartLine to HARD_CAP, so even a 16-byte preset leaves the default chunk line at 8192. The rustdoc's general description of lower body budgets is easy to read too broadly.

Expose the intersection as the preset's own range, identify the supplied preset in its error and document the chunk-line exception. Derive the range from the constituent bounds. Check both endpoints, the adjacent failures and the resulting dependent settings. Keep the wider independent combined setting.

### Fixed limits disappear into syntax errors

`body.rs::chunk_size` uses the same None for no digits and more than MAX_CHUNK_DIGITS, including a longer run of leading zeroes. `grammar.rs::transfer_codings` and `parse/interpret.rs::scan_fields` collapse exhaustion of EMPTY_CODINGS into InvalidTransferEncoding along with grammar failures. Both thresholds are named in tuning.rs. Neither can be identified from the returned error. The guide's default table covers the adjustable budgets. The error model distinguishes exceeding a local bound from malformed input.

Keep the same refusals and peer text. Give the fixed ceilings typed reasons carrying the bound, distinct from request-side prohibition of empty elements. Carry those through `straumr-http/src/session/http1.rs::peer_kind`, whose fallback currently classifies unknown limits as Protocol. Exercise the last accepted and first refused counts, including totals across fields, and assert the outer kind and inner reason. Derive the digit ceiling from u64 width or assert at compile time that the shift accumulator supports the configured width. `wire.rs::push_hex` separately sizes its array at 16.

### Settings metadata and published defaults

`limits.rs` spreads a setting across Setting, its Display match, bounds, LimitKind, the setting mapping, the over macro's getter, status and message. Exhaustive matches cover missing arms but a pairing with another getter of the same type compiles. The builder tests cover endpoints. The diagnostic test samples three errors. Declare the mapping once and generate a test per limit with distinguishable effective values. Preserve multiple reasons per setting and settings with no peer refusal.

The guide necessarily repeats the public defaults. `straumr-family-tests/tests/settings.rs` already compares its rows with getters. That check cannot establish the prose about inheritance. In particular, lowering only max_head_bytes leaves the separate header, start-line and dependent trailer, extension and interim getters alone. The last sentence below the table in `docs/timeouts-and-errors.md` should name the separate settings that lower other budgets. Extend `limits/tests.rs` with a combined-only change and a matrix of unset, explicitly lower and explicitly higher dependent values. A test can enforce the behavior. Prose still needs review.

## Errors, ownership and diagnostics

### Detached endpoint metadata relies on the caller returning the original text

`grammar/authority.rs::StoredHostPort::view` is public and takes an unrelated string. For a registered name it slices to the saved length directly. A shorter string panics. A different string of sufficient length supplies new name bytes alongside old port metadata. An IP uses the stored address regardless of the string. The internal uses in OwnedAuthority and `straumr-ws/src/server/request.rs` pair it with the original storage. The signature does not require that pairing.

Keep metadata private inside an owner of the validated backing storage and range, or reparse at a public detached boundary and return a typed failure. Bounds checking alone cannot establish identity. Enforce with private fields and a compile-fail test for constructing a mismatched view, plus round trips for both backing stores.

### Head facts have a similar lifetime contract

`raw.rs::RequestHead::copy_into` hands out two mutable vectors and a separate HeadFacts. `OwnedRequestHead::from_parts` validates structure and accepts changed values while preserving the earlier semantic facts, explicitly documented. By contrast `set_headers` rescans and reinterprets. This is a maintenance cost even for trusted pooling. Every change to the scanner's structural rules has another implementation in `raw.rs::validate`.

Move the reusable vectors into an opaque storage object. Let copying seal it with the facts and let clearing consume that state. Route imported or edited bytes through the existing scanner and interpreter. Enforce through ownership and compile-fail tests. Retain the raw span and round-trip tests. No in-tree server use of the detached pair turned up, which alone cannot establish that a published API is dead.

### A rejected field has a position until the error leaves the builder

`out/request.rs` keeps an error and a separate rejected_field. `out/response.rs` boxes a Fault with both. Both expose rejected_field_index but the sending APIs return UsageError alone. `straumr-http/src/session/http1.rs` builds a temporary head and passes the error to not_begun without reading the index. The caller cannot recover it from that temporary. Borrowed response fields, CONNECT and trailers have no builder to consult. `http_types.rs::collect` likewise loses the current position on a map conversion error. A map capacity refusal and an already oversized HeaderList have the same message.

Use one structured field failure with section, insertion or input index and cause. Label generated fields separately from application positions. Return it from the writer and preserve it through the outer source chain. Expose a way to finish validation before dispatch for reusable messages. Leave connection-dependent checks at admission. Test the second of several fields through the public error chain, including removal after a sticky failure and a generated Host. Check that diagnostics contain no value. Keep oversized input distinct from map capacity.

### Some local refusals omit the decision that failed

`error.rs::UsageError` combines duplicate and malformed Host, a forbidden trailer name and an incompatible encoder, and multiple causes of InterimNotAllowed. The latter's Display lists HTTP/1.0, a final response and a started body, but `send_continue` also refuses a second continue before any body arrives. ReservedHeader recommends a builder method even for managed names without a corresponding setter. Use reason enums like the existing InvalidState and InvalidHead, with exhaustive formatting and one assertion per refusal path. Explain ownership of the managed field without promising a setter. These are local errors. The core's no-report rule should remain in place.

### Convenience conversion hides why a header has no text

Both `parse/request.rs` and `parse/response.rs` implement header_str with a first-value lookup and UTF-8 conversion through `.ok()`. Missing and present non-UTF-8 fields read alike. The byte accessor preserves the distinction and the convenience behavior is documented. Give both views a shared fallible text lookup returning Result<Option<&str>, Utf8Error>. Test absent, empty, non-text and repeated values. No need to put the bytes into an error.

### Read accounting silently clamps driver mistakes

`buffer.rs::commit` takes the minimum of the reported count and available space. Both connections document this and the unit test fixes the behavior. Drivers get no signal when the count is inconsistent. Return a local usage error without advancing on an excessive count, or issue a borrowed writable region with a consuming checked commit. Require handling the result and test that the prior buffered input survives a rejected count. Retain the bound in all cases.

### Diagnostic size is independent of redaction

`headers.rs` formats every remaining field, header value length and list element length. `write.rs::ResponseHeadRef` implements another complete field list. `parse/scanner.rs` derives Debug for UpgradeHeadScan and UpgradeFields, including all inline slots even when unused and the spill vector on larger heads. A caller logging one parser can get many thousands of spans. Request heads also show the complete method token. These are formatter costs when requested by a caller. I found no direct log emission or demonstrated credential disclosure in the reviewed formatters.

Use a common bounded list formatter and show scan progress, field count and outcome for the upgrade scanner. Bound individual displayed tokens too. Test formatted size with long names, many fields and a fresh scanner alongside the existing sentinel checks in `tests/redaction.rs`. A lint can forbid derived Debug on the storage types. It cannot prove arbitrary custom formatting safe.

## Ambient state, host assumptions and time

### Body identity is process-wide

`body.rs::BodyToken::issue` uses a function-local static AtomicU64. Request and response planning both issue tokens, including preparations a caller can abandon. Tests cannot choose the starting point or depend on numeric order. Relaxed atomic increment is sufficient for allocation of distinct values before wrap. The source explicitly accepts wrap on lifetime grounds. A target lacking 64-bit atomics cannot compile this implementation. `straumr-base/src/lock.rs` also uses AtomicU64, so a portability promise needs checking across crates. Sandy Bridge supports it.

Keep cross-connection uniqueness, including across reset and replacement. A counter per connection alone loses that property. Isolate issuance behind a shared identity allocator with a testable counter and an explicit supported-target check or locked fallback. Test interleaved connections, abandoned preparations, reset and the chosen exhaustion semantics. Use a target build to enforce portability. There is no evidence of a current race or need for a clock or random source.

### The four-digit calendar endpoint is spelled twice

`date.rs::HttpDate::MAX_SECONDS` and `straumr-tls/src/x509/time.rs::Time::LAST_UTC_SECOND` both say 253402300799. Both crates use straumr-base's calendar. HTTP clamps formatting there and TLS has tests for the next year. Move the calendar endpoint or a const calculation to the shared calendar and keep each format's policy local. Test the preceding, last and following seconds against independent date strings. The day length also appears as 86400 and 86_400 in the two directions in date.rs. Share a calendar conversion constant where doing those calculations.

There is a related asymmetry in HTTP alone. The parser maps a leap second at the end of a day to the next midnight. At the end of 9999 that is MAX_SECONDS + 1. The rolling two-digit year calculation also permits a year after 9999 when supplied a clock near the ceiling. Formatting clamps either value. Document the distinction between a parsed Unix time and a printable HTTP date, and test these boundaries with the already injected clock. Avoid silently changing the accepted date language.

## Tests and independent copies

### Server tests disappear in the default feature set

Cargo.toml has no default features. `tests/linearity.rs`, `tests/head_only.rs` and `tests/prop_httparse.rs` each gate the entire suite on client despite using the server surface. The workspace gate enables client, which can mask the omission. Remove those gates and follow the per-test pattern in `tests/upgrade.rs` for mixed suites. Require the three named server tests to be discovered in a default-feature test inventory. A successful build of an empty test binary cannot enforce that.

The linearity test compares header results and checks there are over 200. Its assertions would also pass for repeated full rescanning. Keep it as a split-equivalence test and measure work with a test-only examined-byte counter if it is to guarantee linearity. A deterministic bound across sizes and splits is enforceable without wall time.

### Some test comparisons use presentation as state

`tests/head_only.rs::after` compares formatted poll results and persistence. Redacted events can display alike when their data differ. `tests/prop_stateless.rs::request_facts` and response_facts build positional strings from many accessors, including raw bytes. The latter comparisons depend on formatting choices even where the values are available. Use owned comparable observations with named fields and explicit event variants. Keep formatting assertions in redaction and error-text tests. Exhaustive conversion forces a decision on new event variants.

### Independent parsers must retain independent rules

`tests/common/reference.rs` deliberately duplicates the body default, field count, digit count, forbidden trailer vocabulary and grammar. The differential tests and fuzz targets share this file. Calling production parsing functions from the oracle would defeat the comparison. The current defaults agree. `tests/trailers.rs` enumerates the reference list against both writers and the reader. That direction alone cannot catch every new production-only exclusion.

Keep the oracle independent. In a separate test compare MAX_BODY and MAX_FIELDS to the actual default getters for both heads and trailers. Exercise the digit boundary on each implementation. Check the forbidden list in both directions through a test-only inventory of the production union. Keep explicit contract examples in `limits/tests.rs` and `tests/rfc_cases.rs` where a changed default should fail. Derive ordinary near-limit fixture sizes from getters where the number is incidental, such as the near-16-KiB head in `tests/prop_roundtrip.rs`.

### Shared differential harness code has split

`tests/prop_httparse.rs` and `tests/prop_httparse_response.rs` repeat trim_trailing_ows, the edit operation generator with the same 3-to-1 sampling choice, mutate and the 8192-case budget. The line shapes and allowed disagreements do differ. Move the common machinery into a test module parameterized by the side's corpus. Keep the two verdicts explicit. Share a named case profile across the other 8192-case suites only if their budgets are meant to change together. Test the common edits with fixed inputs. A duplicate-definition lint can enforce the module boundary.

`tests/common/mod.rs` allows dead_code across the module tree because different integration binaries and fuzz targets consume subsets. That also hides a helper once its last consumer goes away. Compile one combined consumer with dead-code checking or split the harness by consumer and narrow allowances. Check fuzz imports before deleting anything. The blanket allowance alone proves no individual helper dead.

## Scope checks with no additional finding

The tuning move in 75be4664 is visible in tuning.rs, the bounds and getter tests, and the brokkr rules for numbers, head budgets, wire lines and diagnostics. The reviewed engine paths take time as input where needed, retain bounded input buffers and field spans, and bound pipeline depth and interim accounting. Caller-owned output vectors and explicitly streamed bodies have different owners. I found no independent unbounded peer queue, environment resolution, filesystem write, working-directory dependency, host topology probe, direct standard-stream output, lock across blocking work or suspension, or reason to add engine logging. The drivers own the reporting channel as described in the error guide. No external service, timed run or host-specific behavior was exercised.
