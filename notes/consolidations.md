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

## CON-140 - Which subprotocol lists are valid, and which was chosen?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Uniqueness and syntax are checked in `Offers::insert`, again in `Subprotocol::list` with a `HashSet`, and once more by http-core's `upgrade_tokens`, whose failure cannot happen then. `SubprotocolOffer::new` checks the count before
`Offers::insert` does.

The result of the negotiation has six shapes: `Selection { span, token }`, `Negotiated { selected: Option<Span> }`, `Decision::protocol() -> Option<&str>`, `Upgrade::selected_protocol()`, which *parses it back out of the rendered response*,
`SelectedProtocol(String)` on the client, and `OpeningResponse::Opened { protocol: Option<&str> }`. One owned, redacting `Subprotocol` type should be the offer entry, the server's preference and the selection for both roles.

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

## CON-201 - HTTP/2 frame builders outside straumr-test-support

straumr-test-support::http2 owns the frame reader, writer and names. Each of these still builds
frames by itself: `frame` in crates/straumr-http/tests retired.rs, replay.rs, protocols.rs and
driver.rs, devtools/bench http_client/peer_h2.rs and server/load/h2.rs, and
devtools/fuzz-ws/src/pump.rs.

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

## CON-220 - The layers of crates are explained once for each crate

`docs/lints.md` has a section for each crate whose modules are layers (`straumr-sftp`, `straumr-pki`, `straumr-tls`,
`straumr-http-core`), with nearly the same explanation each time: what the textlints find, that tests are left out, and
what the files that are the root of a layer may not say. One section with a table of crates and rules, and each crate's
own exceptions, would do.

## CON-221 - Who issues numbers that must not be given twice?

`straumr_base::ids::Numbers` is a namespace whose numbers never come back. Beside it, these count with a
`fetch_add` that wraps:

- `Errand::new` in `crates/straumr-proxy/src/work.rs`, which promises an owner like no other.
- `WorkerId` in `crates/straumr-server/src/threads.rs`, by which the pool names a live worker. A test helper also
  reads the counter as the count of threads started.
- `LocalFault` order in `crates/straumr-sftp/src/process/failure.rs`, a `u32`.

A wrap is very far off. What there is to decide is that one owner says what running out means.
