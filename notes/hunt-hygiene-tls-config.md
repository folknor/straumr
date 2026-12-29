# Hygiene hunt - tls-config

Read-only review of the working tree. Paths below are under `crates/straumr-tls/src/tls` unless qualified. Test names are evidence in source. I ran no builds or tests. The findings are unranked.

## What survives configuration

### A server can install a verifier that will never run

`config.rs` gives both builders the same `certificate_verifier`, `crls` and `verification_time` setters. `ServerSettings::resolve` accepts them without `client_auth`. `connection/translate.rs` even installs the callback in `ServerCommon.core`. But there is no client chain to check. `Connection::server` separately filters the verifier by the presence of client auth before asking whether it blocks. `tests/configs.rs::a_blocking_verifier_is_announced_by_both_roles` explicitly expects this inactive configuration to build. `ServerConfig::client_policy` returns none. Debug can consequently show a configured verifier and CRLs even when neither participates.

Put the server's peer checks on `ClientAuth`, including the callback, so the same optional object governs asking, checking and scheduling. Keep the clock shared where other consumers need it. If flat setters remain, reject orphan settings at build with a named conflict. Test absent, optional and required auth with a counting verifier, including rebuilding through `to_builder`. Optional auth still legitimately skips a client that sends no certificate.

### Trust is selected once and then split back into independently meaningful fields

`trust.rs::ServerAuth` owns a useful sum type. `ClientEngines::new` projects it through `roots`, `chain_status`, `name_check` and a separate verifier match. Missing roots become an empty store. Both platform and dangerous mode become `Unchecked`. Dangerous mode carries `NameCheck::Required` even though `requires_name()` is false, because exemption and absence of a check have different meanings. `Connection::client` still asks the original trust about the name. `ClientCommon::requests_ocsp`, `server_verification` and `ClientConfig::server_policy` interpret different subsets. The existing projections agree on their intended meanings. Their types allow combinations that the builder cannot express.

Compile one engine trust enum with roots in the built-in case, a mandatory delegate in the platform case and explicit unchecked mode. Let it answer the name, OCSP, policy and verification questions. Keep the exemption distinct for callbacks. Exhaustive matches plus the mode matrix in `tests/options/verification.rs` and `trust.rs` can enforce the correspondence. The current exhaustive destructuring catches added fields but permits ignored ones.

### Platform incompatibilities have six causes and one answer

`ClientSettings::check_trust` folds a second verifier, nonempty CRLs, pinned time, a different chain signature policy, an issuer restriction without path visibility and a CRL request with TLS 1.3 into `PlatformVerifierConflict`. Its text says only "other trust settings". The resolved version and the platform's ability to report a path both matter. The same settings can therefore give different answers on different hosts, as described in `docs/tls-trust.md`. A builder without trust cannot check this part yet, quite reasonably.

Return a typed conflict naming the setting and, when relevant, the missing capability or effective version. Have one ordered validator used by check and build. Extend `tests/configs.rs::a_platform_verifier_goes_with_public_chains_only` and the platform tests to pin the reason for each combination and precedence for several conflicts. No host details or certificate contents need printing.

### Several other builder refusals lose a known subject

- `ConfigError::Alpn` merges empty names, names over 255 bytes and an excessive client total. The text about fitting a hello also serves the server, which sends only a selection. Have `codec/extension.rs` return an indexed length error or a total with the applicable maximum. Use a validated list for both roles with the aggregate check on the client only. Test the two name boundaries and the aggregate boundary, including `ServerConfig::with_alpn`.
- `IdentityChainTooLarge` omits the framed size and `MAX_OWN_CHAIN`. `StaplesTooLarge` covers a single CRL, a TLS 1.2 status message and the combined TLS 1.3 extension block. The last can fail only when building the config. Carry the container, measured size and maximum out of the existing size helpers. Test the same OCSP size with TLS 1.2, 1.3 and both, and the combined boundary. Keep DER out of diagnostics.
- `Requested::versions`, `groups`, `suites` and `first_shares` discard which entry failed via `any`. `NotInProfile` names the setting alone. Retain the first offending code or index, keeping the existing first-fault rule. Test with a valid prefix and two different bad entries. For `AlgorithmId::from_str` and `SignaturePolicy::try_permit` the only answer to a misspelling is the X.509 error `UnsupportedAlgorithm`. Give configuration parsing its own error with the expected vocabulary from `AlgorithmId::ALL`, leaving the caller to identify the input field. Test that every registered name parses and that an unknown name is never echoed.

### One private default and one version order each have two owners

`policy.rs` spells the same pair, `Secp384r1MlKem1024` and `P384`, in both roles' `private()`. A one-sided change would break the default pair. Define it once on `Profile`. Keep the independent exact offer and `private_ends_meet` tests. Public group lists intentionally differ by role.

`plan.rs::Wanted::suites` enumerates TLS 1.3 then 1.2 and later filters by wanted versions. `config.rs::Versions::each` already owns this order. Even `ServerPlan::of_defaults` in tests uses the latter. Iterate `self.versions.each()` for defaults and leave explicit suite ordering alone. Test default suite order for each version set and retain `the_last_call_orders_the_suites`. Both copies agree today.

### Two representations of the client offer stay alive

`ClientEngines` keeps an Arc of `ClientPlan` and an Arc of `Offer`. `Offer::of` copies five lists and expands the version set. The connection keeps the second for a possible refusal, which can outlive the engine. That lifetime requires ownership, but both views could share one immutable allocation. Make the offer the plan's owned public view with accessors for the wire representation, or share the list storage. Preserve `policy/tests.rs::an_offer_is_what_the_hello_says` and `tests/configs.rs::a_refusal_of_the_offer_says_what_was_offered`. Those are meaningful independent checks against drift. An allocation test can guard the cost separately.

## Identities and signers

### Resolution repeats work that identity construction already did

`Identity::checked` stores the parsed leaf key. Yet `Identity::schemes` asks `SigningKey::leaf_form` for the chain again. For RSA and external keys, `crypto/sign.rs::leaf_rsa_form` clones the DER, opens the certificate and reads the key again, falling back to `Other` on errors. `Requested::versions_for` computes scheme vectors to ask whether they are empty. `EngineIdentity::new` computes both vectors again, even for disabled versions. `identity.rs::each_certificate_of_an_identity_is_read_strictly_once` measures the strict reader during construction. It does not cover this later, different reader.

Derive the form from the checked key and compile each enabled signing list once into the resolution result. Let version filtering and engines consume that result. Keep synthetic key-only fixtures separate. A signature requiring the parsed leaf instead of DER enforces the boundary. Count reads across check, build and engine creation and retain the restricted-key and external-signer tests.

### Local chain processing has a byte budget but no separate work budget

`Identity::checked` bounds framed bytes, then `shown.rs::read_chain` collects one parse result per entry. `ShownChain::of` scans the whole list for every readable certificate, verifies candidate links and stores every matching index. `forbidden_by` also uses linear membership in the growing path list. The amount of temporary storage and work is poorly described by `MAX_OWN_CHAIN`. This is finite, supplied by the application, and distinct from the peer verification budgets in `x509/limits.rs`. The 64-entry receive limit mentioned on the constructor is no limit on this path.

Give construction explicit entry and link-work budgets in `limits.rs`, checked before allocating the parse table and while building links. Return a distinct configuration error on exhaustion. Index candidates by name and track visited positions directly. Use counters in tests to verify the boundaries without timing, including repeated certificates and alternative issuers. Keep support for peers with different receive limits explicit.

### External scheme lists and requested suites retain caller-sized storage

`Identity::with_signer` stores the entire vector returned by `schemes()`, as does the manual external variant. `crypto/sign.rs::SigningKey::schemes` filters without deduplicating. `EngineIdentity` clones the key and keeps filtered vectors. Separately, `Requested::suites` deduplicates but reserves `only.len()` even though the set of suite IDs is small. These are application inputs. There is no accumulating peer cache here.

Normalize external schemes once in preference order against the registry, retaining one of each usable code. Reserve by the supported inventory for suites. Test repeated and unsupported entries, stable first preference, and bounded resulting lengths and capacities. A private validated list type can enforce this for both ways of installing a signer.

### A documented signing failure is role dependent

`identity.rs::SigningKey::External` promises a failed handshake when no offered scheme matches. `opts.rs::EngineIdentity::negotiate` documents the distinction correctly. The TLS 1.3 client in `conn/client.rs` forms no signed answer on a miss. With optional client authentication the handshake can complete without a client certificate. The server needs a matching scheme to authenticate itself. Point the public contract at the role-specific behavior. Pair `tests/signing.rs::server_external_signing_rejects_disjoint_schemes` with optional and required client-auth cases asserting both completion and the peer identity seen. Prose accuracy still needs review.

### LocalSigner accepts a key it cannot use

`signer.rs::LocalSigner::new` accepts `SigningKey::External`, documents misuse, reports nonlocal, provides no public key and offers an empty list. A caller can get as far as policy resolution and receive `IdentityNotPermitted`. The constructor already knows the cause. Use an in-process key type or a fallible conversion with a dedicated error. A compile-fail example or constructor test can enforce this. Keep manual signing available through its own path.

### Inaccessible non-Unix readiness has a success implementation

`Readiness` has only a Unix constructor and a private descriptor there. On non-Unix the public type has no public constructor, yet `wait_timeout` ignores the duration and returns `Ok(true)`. This is unreachable via normal external construction today. It is no evidence of actual readiness. The documented driver path uses `None` and `SignerPause`. Make the non-Unix representation uninhabited and dispatch by an empty match, keeping the portable API. Check non-Unix compilation and exercise pending signers without a token in the Windows lane. Unix `poll_until_ready` already takes a clock and a poll function and has scripted interruption and deadline tests.

## Limits and their published meanings

### The 4 MiB table entry is not an output memory ceiling

`docs/timeouts-and-errors.md` describes pending output as bounded at 4 MiB. `limits.rs::MAX_PENDING_OUTPUT`, `Connection::send` and `HANDSHAKE.md` specify the narrower rule. An empty queue can take one larger application write. The handshake is separate too. The large OCSP case in `tests/configs.rs` explicitly asserts a server flight over 2²⁴ bytes. A driver sizing buffers by the table will underestimate what `pop` can return.

Describe the nonempty-queue threshold, one-write exception and handshake scope in the table. If callers need bounded memory, expose a chunked send with a consumed count and a separate bound for draining handshake output. Keep atomic retry semantics explicit. Check the qualifying text in `scripts/check_tls_evidence.py`, which currently checks only the numeric row prefix. Test empty and partly filled queues separately.

### RSA policy sizes sit outside both limits inventories

`src/signature_registry/mod.rs` owns `DEFAULT_MIN_RSA_BITS` at 2048 and `SignaturePolicy::MAX_RSA_BITS` at 8192. Neither owner lint in `brokkr.toml` covers this directory. The ceiling repeats `straumr_crypto::rsa::RsaPolicy::GENERATION.max_bits` with a compile-time equality assertion. The direction of dependencies prevents crypto reading the TLS policy. TLS can read the crypto value directly if equality is the contract, or retain the assertion for independently chosen limits. The default floor also matches generation today but governs a separate decision. The CT log floor in `x509/sct.rs` is explicitly independent.

Put chosen verification limits in the trust inventory, keep the public associated constant as its projection, and extend `tls-trust-limits-owner` and the guide checks to the registry. Preserve the generation assertion and size boundary tests. Check the 2048 claims in `policy.rs`, `docs/security.md` and `docs/tls-trust.md` against the public policy. Avoid coupling the log policy to profile tuning.

### Published polling values escape the documentation check

`SIGNER_FIRST_PAUSE`, `SIGNER_LONGEST_PAUSE` and `SIGNER_PAUSE_PART` are the runtime owners. `src/stream/signing.rs` repeats 50 microseconds, 10 milliseconds and an eighth in prose and in an independent sequence test. The guide repeats them too. The test pins actual behavior, but the evidence script checks `SIGNER_LISTEN_BYTES` alone among signer settings. Its duration reader handles seconds. The owner lint also misses `NonZeroU32`.

Extend the evidence reader to the two smaller units and the nonzero divisor, check the complete polling row and rustdoc, and include nonzero integer types in the lint. Keep the numeric sequence as an independent regression oracle. These copies currently agree.

### A sizing assertion carries its own record geometry

The final early-data assertion in `limits.rs` spells 63 and 16 independently of `MIN_RECORD_SIZE_LIMIT - 1` and `crypto::AEAD_TAG_LEN`. The earlier quiet-byte assertion already has a local `wire` helper using the tag constant. Share the const calculation and name the representative 16384-byte early-data allowance separately. The allowance is an assumption about tickets issued elsewhere. Its equality to a full plaintext fragment today does not establish that they must move together. Retain the compile-time inequality. Likewise check the 16384 and 16385 in `fault.rs::RecordRule` text against the protocol constants with formatting tests.

### Limits lose their value on the error path

`Bound::accept` returns only the tag. `TlsLimit::Display` reconstructs most fixed maxima, but `CertificateMessage` cannot recover the configured bound, `WriteKeyRecords` cannot recover the selected bound, and both early-data variants omit even the fixed budget. `error/tests.rs::a_limit_says_which_it_is` explicitly expects no number for these. `straumr-diagnostics/src/tls.rs` points readers back to TLS for the sizes.

Keep the stable tag for aggregation and carry the actual maximum with the error from the bound or budget owner. Include the measured amount where available without overflowing a counter. Test two configured certificate limits, both early-data cases and different record limits. Keep independent numeric expectations for published defaults where intentional.

### Two limit enums must agree across a dependency boundary

`error.rs::TlsLimit::diagnostic` translates 16 same-named variants to `straumr_diagnostics::TlsFailureLimit`. Diagnostics owns class and level while TLS owns wire alerts and display. Diagnostics cannot depend back on TLS. The exhaustive match protects additions on the TLS side. A wrong same-class target or a diagnostics-only addition need not break that match. The diagnostic test samples ClientHello, while the larger limit test checks kind, alert and text. The current names line up.

Use a shared inventory in the lower crate or a build check comparing both variant sets and every mapping. Keep separate tests for class and wire alert. The analogous independent ordering in `signature_registry/scheme.rs::SCHEMES` already has compile-time coverage, uniqueness and family checks against the algorithm inventory. Preserve those checks because preference order and registry membership serve different purposes.

## Diagnostics and state

### Certificate location is retained but absent from ordinary error text

`refusal.rs::CertificateError` keeps certificate position, OCSP entry, alert and judgement. Debug shows them. Display prints only the reason after a generic prefix, and `Error::diagnostic` passes the judgement and cause without the two positions. A caller printing a cause chain cannot distinguish which entry the verifier reported. Add available numeric positions to the owning display and structured event, describing them as the attempted path evidence documented by `position()`. Test absent, equal and differing positions and keep the foreign-cause and no-repetition tests. No names or certificate bytes are needed.

### Offer refusal prints a long list while omitting the actual first shares

`error.rs::OfferRefused::fmt` always prints every version, group, suite and handshake scheme. Two offers differing only in first shares render identically for the same initial alert. The structured offer retains shares and certificate schemes. `Error::diagnostic` reduces the refusal to the alert code, losing even whether a retry occurred. Keep a short default summary with retry information and expose detailed formatting of the full offer including first shares. Test two offers with identical supported groups and different shares, plus cookie and group retries. A length test can bound default output. Readability itself needs review.

### Signing request Debug emits all bytes

`connection/mod.rs::SignatureRequest` derives Debug for a public, freely constructible message vector. Normal requests contain padding, context and a transcript digest. This is neither a private key nor a raw transcript. It is still a connection-specific value and a long byte dump, and callers may supply arbitrary contents. I found no automatic event printing it. Follow `CertChain` and print the scheme and length only. Test a sentinel vector in both Debug formats.

### A pending operation and its engine have separate owners

`Connection` holds `active_sign` outside `Session`. `abort`, `forget`, `feed`, `close`, `provide_signature` and `drive_signer` each implement part of the take, restore or drop protocol. In particular a failed or unwinding transition must leave no resumable operation, even if dropping the engine or the operation panics. The existing `connection/signer_tests.rs` panic and goodbye cases are valuable evidence of the intended ordering. I found no failing case in those paths.

Move the operation into the live session state and take that state as a unit for transitions. Return an operation only in a live pending state. Keep terminal observations in `Remains`. Make cancellation and restoration consequences of the transition type and retain the panic tests in both roles. Similarly `ClientSelector` has an engine enum, a commit flag and an optional downgrade, and `ServerSelector` has independent pending and resolved options. Encode selecting and selected states in variants and preserve the opening tests for same-read resolution and failure. No lock is required for this exclusively borrowed state.

### An early alert silently discards a fallible result

`connection/select.rs::ServerSelector::end_with` drops the result of `codec::write_record`. Today's two-byte alert fits both length checks in `codec/record.rs`, so this loses no reachable encoding error today. Use an infallible fixed-size plaintext alert encoder with a compile-time size check, or make the failure explicit without replacing the original handshake error. Keep the one-alert and early-close assertions in `connection/opening_tests.rs`. A narrow text rule can flag discarded record-write results.

## Checks with no further finding

I found no production environment lookup, filesystem write, working-directory assumption, direct stdout or stderr channel, or shared mutable lock in these paths. Clock and entropy defaults enter through `Common` and both builders permit injection. Unix readiness measures real system waits behind a scripted helper. Key-log enablement uses the diagnostics channel at build. Ordinary connection failures are returned to the driver that knows the connection identity, consistent with `reference/error-model.md`. The severity and I/O kind share the diagnostics classification. I found no evidence for deleting older version identifiers used to describe wire input, or for treating test-only hostile identities as production configuration switches.
