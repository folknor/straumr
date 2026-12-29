# TLS connections: configuration, handshake, records and streams

Work whose fix lands in the part of `straumr-tls` that holds a connection: what a configuration means, the engines of TLS 1.2 and 1.3, signing, the streams over them, key logs and the ureq connector. Certificates and trust are in `certificates.md`. Older entries are in `hygiene-tls.md`.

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

# Configuration and policy

## HND-001 - A server accepts a verifier that will never run

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`config.rs` gives both builders the same `certificate_verifier`, `crls` and `verification_time` setters. `ServerSettings::resolve` accepts them without `client_auth`. `connection/translate.rs` even installs the callback in `ServerCommon.core`. But there is no client chain to check. `Connection::server` separately filters the verifier by the presence of client auth before asking whether it blocks. `tests/configs.rs::a_blocking_verifier_is_announced_by_both_roles` explicitly expects this inactive configuration to build. `ServerConfig::client_policy` returns none. Debug can consequently show a configured verifier and CRLs even when neither participates.

Put the server's peer checks on `ClientAuth`, including the callback, so the same optional object governs asking, checking and scheduling. Keep the clock shared where other consumers need it. If flat setters remain, reject orphan settings at build with a named conflict. Test absent, optional and required auth with a counting verifier, including rebuilding through `to_builder`. Optional auth still legitimately skips a client that sends no certificate.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

On the other side, replace `Option<ClientAuth>` plus `required: bool` with disabled, optional and required, with the last two carrying the anchored policy and certificate limit. `conn/peer.rs::Demand` and `CertificateRequested` already model part of this distinction. Bind the additional client verifier to the enabled cases. Today `Connection::server` filters the blocking hint on presence of client auth while the verifier lives elsewhere even when unused.

## HND-002 - The choice of trust is taken apart on its way to the engine

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`trust.rs::ServerAuth` owns a useful sum type. `ClientEngines::new` projects it through `roots`, `chain_status`, `name_check` and a separate verifier match. Missing roots become an empty store. Both platform and dangerous mode become `Unchecked`. Dangerous mode carries `NameCheck::Required` even though `requires_name()` is false, because exemption and absence of a check have different meanings. `Connection::client` still asks the original trust about the name. `ClientCommon::requests_ocsp`, `server_verification` and `ClientConfig::server_policy` interpret different subsets. The existing projections agree on their intended meanings. Their types allow combinations that the builder cannot express.

Compile one engine trust enum with roots in the built-in case, a mandatory delegate in the platform case and explicit unchecked mode. Let it answer the name, OCSP, policy and verification questions. Keep the exemption distinct for callbacks. Exhaustive matches plus the mode matrix in `tests/options/verification.rs` and `trust.rs` can enforce the correspondence. The current exhaustive destructuring catches added fields but permits ignored ones.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`tls/trust.rs` already has the right starting sum type in `ServerAuth`. `connection/translate.rs::ClientEngines::new` flattens it into roots (an empty store when absent), `ChainStatus`, `NameCheck` and an optional verifier in `EngineCommon`. Platform and dangerous both become `Unchecked`. The distinction survives in the installed verifier and the original config. An additional verifier can also be present with dangerous trust. Looking for a callback cannot recover the original choice.

Carry a compiled server verification plan with three variants through `opts.rs` into `conn/peer.rs::server_verdict`. Built-in owns an anchored store and name rule, delegated owns a mandatory verifier and name rule, explicitly unchecked permits an absent name. Keep an additional check only on variants allowing one. Derive the public built-in policy, OCSP request rule, required name, callback blocking hint and evidence of built-in checks from that plan. Preserve the distinction between explicitly exempt names and dangerous trust with no exemption. A subsequent `verify_server_with` cares about it.

## HND-003 - Six conflicts with a platform verifier have one answer

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`ClientSettings::check_trust` folds a second verifier, nonempty CRLs, pinned time, a different chain signature policy, an issuer restriction without path visibility and a CRL request with TLS 1.3 into `PlatformVerifierConflict`. Its text says only "other trust settings". The resolved version and the platform's ability to report a path both matter. The same settings can therefore give different answers on different hosts, as described in `docs/tls-trust.md`. A builder without trust cannot check this part yet, quite reasonably.

Return a typed conflict naming the setting and, when relevant, the missing capability or effective version. Have one ordered validator used by check and build. Extend `tests/configs.rs::a_platform_verifier_goes_with_public_chains_only` and the platform tests to pin the reason for each combination and precedence for several conflicts. No host details or certificate contents need printing.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`ClientSettings::check_trust` reduces six reasons to `PlatformVerifierConflict`. Return the incompatible setting or a set of them. The candidates are an extra verifier, CRLs, pinned time, nonpublic chain policy, issuer restrictions without a reported path and a stapled CRL request in a plan containing TLS 1.3. Report against the resolved versions as today.

## HND-004 - A refused ALPN list does not say what was wrong

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`ConfigError::Alpn` merges empty names, names over 255 bytes and an excessive client total. The text about fitting a hello also serves the server, which sends only a selection. Have `codec/extension.rs` return an indexed length error or a total with the applicable maximum. Use a validated list for both roles with the aggregate check on the client only. Test the two name boundaries and the aggregate boundary, including `ServerConfig::with_alpn`.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`ConfigError::Alpn` loses whether the name was empty, too long or the offer too large. Return index and length or total and budget, without logging protocol bytes. `Http2NeedsTls13` also covers a fix within TLS 1.2. Carry which baseline prerequisites are missing.

## HND-005 - A chain or a staple that is too large is refused without its size

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`IdentityChainTooLarge` omits the framed size and `MAX_OWN_CHAIN`. `StaplesTooLarge` covers a single CRL, a TLS 1.2 status message and the combined TLS 1.3 extension block. The last can fail only when building the config. Carry the container, measured size and maximum out of the existing size helpers. Test the same OCSP size with TLS 1.2, 1.3 and both, and the combined boundary. Keep DER out of diagnostics.

## HND-006 - A refused list of versions, groups or suites does not say which entry failed

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Requested::versions`, `groups`, `suites` and `first_shares` discard which entry failed via `any`. `NotInProfile` names the setting alone. Retain the first offending code or index, keeping the existing first-fault rule. Test with a valid prefix and two different bad entries. For `AlgorithmId::from_str` and `SignaturePolicy::try_permit` the only answer to a misspelling is the X.509 error `UnsupportedAlgorithm`. Give configuration parsing its own error with the expected vocabulary from `AlgorithmId::ALL`, leaving the caller to identify the input field. Test that every registered name parses and that an unknown name is never echoed.

## HND-007 - Why an identity fits no version is not told

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`Requested::versions_for` collapses all identity exclusions into `IdentityNotPermitted`. Preserve a per-version reason such as unavailable signing mode, chain ineligible for TLS 1.2 or no permitted leaf scheme. `chain_member_in_tls12(...).unwrap_or(false)` currently loses even the difference between unreadable evidence and a recognized incompatible algorithm. Keep the certificate index. Preserve the existing first-fault rule for explicit policy narrowing.

## HND-008 - The private profile is written once for each role

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`policy.rs` spells the same pair, `Secp384r1MlKem1024` and `P384`, in both roles' `private()`. A one-sided change would break the default pair. Define it once on `Profile`. Keep the independent exact offer and `private_ends_meet` tests. Public group lists intentionally differ by role.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`ClientPolicy::private` and `ServerPolicy::private` independently choose the same P-384 hybrid and P-384 authentication. Move the pair to `Profile`.

## HND-009 - Whether a profile has RSA is predicted beside the profile

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`Profile::has_rsa` independently predicts the contents of `Profile::signatures`, supplied by `SignaturePolicy::modern` and `PrivateAuthentication::signatures`. They agree today. The prediction gates whether `Requested::min_rsa_bits` even records a floor. Derive RSA membership from permitted operations before size filtering, or record the floor unconditionally while keeping irrelevant settings out of policy equivalence. Do not infer membership from a currently feasible RSA size range. A floor above the supported ceiling intentionally removes RSA.

## HND-010 - The order of the versions is written twice

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`plan.rs::Wanted::suites` enumerates TLS 1.3 then 1.2 and later filters by wanted versions. `config.rs::Versions::each` already owns this order. Even `ServerPlan::of_defaults` in tests uses the latter. Iterate `self.versions.each()` for defaults and leave explicit suite ordering alone. Test default suite order for each version set and retain `the_last_call_orders_the_suites`. Both copies agree today.

## HND-011 - The client's offer is kept twice

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`ClientEngines` keeps an Arc of `ClientPlan` and an Arc of `Offer`. `Offer::of` copies five lists and expands the version set. The connection keeps the second for a possible refusal, which can outlive the engine. That lifetime requires ownership, but both views could share one immutable allocation. Make the offer the plan's owned public view with accessors for the wire representation, or share the list storage. Preserve `policy/tests.rs::an_offer_is_what_the_hello_says` and `tests/configs.rs::a_refusal_of_the_offer_says_what_was_offered`. Those are meaningful independent checks against drift. An allocation test can guard the cost separately.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Keep the original request for `to_builder`. Replacing a server identity must restore possibilities removed by its predecessor, as `tls/tests/configs.rs::a_replaced_identity_starts_from_the_policy` demonstrates. Keep the client planner's joint search semantics. Its independent small-domain oracle in `plan.rs::every_choice_of_a_server_is_acceptable` is particularly valuable.

Move `Resolved`, the compilation part of `connection/translate.rs` and the immutable engine options into a configuration compiler. Let its output own the executable offer, verification plan, identity capabilities and per-version projections. The client also retains separate vectors for public offer and plan, and clones ALPN into common options. Use a read-only offer backed by the plan. Keep server ALPN independently replaceable as `with_alpn` permits.

## HND-012 - Planning of signatures takes an input made for something else

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`Wanted` takes a supposedly duplicate-free group slice, optional suite slice and borrowed policies. `CertificateRequestPlan::new` fabricates a `Wanted` with no groups to get its signature methods. Give signature planning a small input of its own. Represent TLS 1.2 requests with certificate types and one scheme list, TLS 1.3 requests with handshake schemes and optional nonempty certificate advice. Today a TLS 1.2 request computes separate advice it cannot send.

## HND-013 - An empty list and an omitted extension are told apart in two places

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`policy.rs::Offer::of` and `codec/extension.rs::certificate_schemes` independently translate an empty list to omitted extension. The latter serves both client engines and the TLS 1.3 server request. They agree. Move presence into the plan as optional nonempty advice, consumed by the encoder and the public offer. The other list copies in `Offer::of` are projections, not independent decisions. Keep `policy/tests.rs::an_offer_is_what_the_hello_says` as an independent wire check.

## HND-014 - Two values can mean one code, and no type holds only the versions that are spoken

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`version.rs::wire_ids!` permits two values with the same encoding. For example `ProtocolVersion::Unknown(0x0304)` encodes as TLS 1.3 but fails the profile membership test and registry lookup. `AlertDescription::Unknown(48)` and `UnknownCa` also compare unequal. Use a private numeric representation with named constants and canonical decoding, or make the unknown payload constructible only for unassigned numbers. Separately introduce a closed supported version for planning and engines. Keep the wider wire type at decode and diagnostic boundaries. `Versions` already expresses the nonempty set well.

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Wire identifier macros repeat the known-number rule.** `codec/primitives.rs` has separate `signature_schemes!` and `extension_types!` expansions for constants and `from_codepoint` alongside shared `wire_id!`. The distinction worth keeping is their display vocabulary and radix. Factor the common expansion, retain the two renderers, and test known and unknown display plus round trips. A macro enforces identical lookup behavior. Whether two display forms are useful requires human review.

## HND-015 - A version that is not supported gets a different default in each place

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

More generally unsupported versions have inconsistent fallback meanings. `EngineIdentity::negotiate` and `CertificateRequestPlan::new` take the non-1.2 branch, the record methods count no inner byte, and `AlgorithmId::tls_scheme` rejects such versions. This is a domain discrepancy, not a reachable negotiated legacy version. A closed version type removes all three defaults.

## HND-016 - Modules of the configuration do several jobs

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Leave engine construction, RNG adaptation and downgrade adoption in connection code. Move `translate::Platform`, `issuer_unknown` and the self-signed explanation beside trust delegation. Move `PeerCertificates` and its verification entry points beside peer evidence. Move size types next to their bounds. Split the stream scheduling constants in `limits.rs` from protocol and buffering bounds, retaining the cross-bound compile-time assertions. `config.rs` should describe requests, validated configurations and builders. It currently also implements peer verification, version sets, size arithmetic and most configuration error rendering.

# Identities and signing

## HND-017 - An identity is resolved again and again after it was checked

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Identity::checked` stores the parsed leaf key. Yet `Identity::schemes` asks `SigningKey::leaf_form` for the chain again. For RSA and external keys, `crypto/sign.rs::leaf_rsa_form` clones the DER, opens the certificate and reads the key again, falling back to `Other` on errors. `Requested::versions_for` computes scheme vectors to ask whether they are empty. `EngineIdentity::new` computes both vectors again, even for disabled versions. `identity.rs::each_certificate_of_an_identity_is_read_strictly_once` measures the strict reader during construction. It does not cover this later, different reader.

Derive the form from the checked key and compile each enabled signing list once into the resolution result. Let version filtering and engines consume that result. Keep synthetic key-only fixtures separate. A signature requiring the parsed leaf instead of DER enforces the boundary. Count reads across check, build and engine creation and retain the restricted-key and external-signer tests.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`crypto/sign.rs::leaf_rsa_form` reparses the leaf, then `leaf_permits` chooses the RSA family and checks PSS restrictions. `Identity::schemes` filters the result through `SignaturePolicy::permits`, whose `operation` uses `signature_registry/algorithm.rs::Operation::fits` with the parsed leaf. Both implement the family and restriction rule for handshake PSS. They agree for the registered TLS operations on checked leaves. `LeafRsaForm::Other` covers unrelated cases including no parseable certificate, and standalone signing deliberately allows either form.

Make the registry own certified operation compatibility. A signing source supplies preferences and intrinsic capability, then the registry binds those to the parsed leaf under the policy. Keep the standalone key case explicit. `Requested::versions_for` and `EngineIdentity::new` also both run `Identity::schemes` for the same configuration. That is repeated computation of one answer. Retain the first result instead. Do not merge chain PSS parameter resolution, handshake PSS restrictions and final verification of returned signature bytes. They answer different questions.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/sign.rs::leaf_rsa_form` reparses DER with a legacy size policy inside `Identity::schemes`, which already has the parsed leaf. `leaf_permits` repeats the RSA form and restriction rules in `../signature_registry/algorithm.rs::Operation::fits` for handshake schemes. They agree on the active RSA handshake forms. The generic matches differ for SHAKE PSS on an unrestricted PSS key, a case outside the handshake scheme set. `LeafRsaForm::Other` conflates a non-RSA key, no leaf and parse failure, and has different meanings in standalone and installed signing. Use the registry's handshake operation on the installed leaf, then intersect with local signing capability. Keep the actual signing and verification checks. Invalid synthetic identities belong in test fixtures.

## HND-018 - What an identity can do in each version is not a value

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Have identity resolution produce an optional TLS 1.2 capability containing a direct key, its authentication family and a nonempty preference list, and an optional TLS 1.3 capability containing its signing source and a nonempty list. Require at least one for a configured identity. Bind them to the checked leaf. Keep a real leaf mandatory in production. Today `Identity::leaf_key`, `EngineIdentity::leaf` and the missing-leaf branch in `check_own_signature` exist for test identities.

## HND-019 - Which keys and certificate types do TLS 1.2 is decided in many places

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`Identity::sig_kind` classifies the certified public key. `ServerPolicy::resolve` passes that to `ServerPlan::new`, which filters suites. `conn/server12.rs::ServerConfig12::sig_kind` classifies the signing key again and the ClientHello path filters the configured suites again, allocating a candidate vector. `conn/peer.rs::key_matches_sig_kind` and `crypto/sign.rs::key_fits_ecdhe_ecdsa` classify the remote leaf for the same family relation. `conn/client12.rs::answer_to` maps the signing key to certificate type, while `CertificateRequestPlan::certificate_types` maps the scheme families to those same bytes. `SigningKey::supports_signing_version` separately names the two direct variants usable in 1.2.

The classifications agree on usable production 1.2 identities. They differ on an external signer with an RSA or EC leaf, for which the leaf has a family but the signing key supplies none. Version filtering currently makes that difference unreachable in 1.2. Make a TLS 1.2 authentication family own the leaf relation, certificate type and scheme-family conversion. Derive the local capability once and hand the already compatible suites to the server. Keep checking the actual peer leaf and actual offers. The duplicate is the independent family definition, not checking a peer. Test-only `ServerPlan::of_defaults` intentionally admits every suite irrespective of the key and currently benefits from the late filter. Replace that fixture before removing the filter.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`identity.rs::Identity::sig_kind` and `conn/peer.rs::key_matches_sig_kind` plus `crypto/sign.rs::key_fits_ecdhe_ecdsa` classify public keys. Both RSA forms are RSA and only ECDSA is ECDSA. `ServerConfig12::sig_kind` classifies the private signer again. `crypto/sign.rs::supports_signing_version` and `client12::answer_to` repeat the RSA/ECDSA local capability set. `plan.rs::CertificateRequestPlan::certificate_types` maps the scheme families back to the same two certificate type codes that `answer_to` selects. These agree for supported local keys. An external signer with an RSA leaf can have an RSA family while having no TLS 1.2 signing capability. Preserve both axes.

Own the family projection on `SigKind` from an actual public key, the certificate type on that family, and local capability on the prepared signer. `ServerPlan::new` already filters suites by family. `server12::on_client_hello` allocates a fresh filtered candidate list from a second classification. Production should carry the resolved compatible suites. The test-only `ServerConfig12::from_key` uses a plan of defaults, so make that constructor resolve the family too. The peer's proof against the negotiated suite is an independent obligation and stays.

## HND-020 - The work of judging one's own chain is bounded by bytes alone

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Identity::checked` bounds framed bytes, then `shown.rs::read_chain` collects one parse result per entry. `ShownChain::of` scans the whole list for every readable certificate, verifies candidate links and stores every matching index. `forbidden_by` also uses linear membership in the growing path list. The amount of temporary storage and work is poorly described by `MAX_OWN_CHAIN`. This is finite, supplied by the application, and distinct from the peer verification budgets in `x509/limits.rs`. The 64-entry receive limit mentioned on the constructor is no limit on this path.

Give construction explicit entry and link-work budgets in `limits.rs`, checked before allocating the parse table and while building links. Return a distinct configuration error on exhaustion. Index candidates by name and track visited positions directly. Use counters in tests to verify the boundaries without timing, including repeated certificates and alternative issuers. Keep support for peers with different receive limits explicit.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

That all-pairs work occurs during local identity construction, before the loop in `Identity::checked` finishes cheap checks. The byte bound is not a count bound. Index candidate issuers by the same name equality, retain original positions, and avoid repeating verification for identical certificates. Keep the tolerant treatment of unreadable non-leaf entries. This is local configuration cost, not a claim about remote chain processing.

## HND-021 - The order of a chain can change which signature schemes an identity needs

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`ShownChain::of` tests every ordered certificate pair for name equality and verifies matching pairs, recording every successful signer. `forbidden_by` searches alternatives among authorities, while `schemes` takes the first matching signer without that filter. For PSS, two matching issuer certificates carrying the same RSA public numbers under different SPKI forms can imply different TLS 1.2 scheme names. Reordering such entries can change the list required by `client12::answer_to`. This is a source-level order dependency, untested here. Specify how ambiguous issuers affect disclosure of a client identity and test both permutations, an absent issuer and a non-authority namesake. Keep the separate questions of local chain policy and what the server requested.

## HND-022 - Lists of schemes and suites from the application are kept at their full size

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Identity::with_signer` stores the entire vector returned by `schemes()`, as does the manual external variant. `crypto/sign.rs::SigningKey::schemes` filters without deduplicating. `EngineIdentity` clones the key and keeps filtered vectors. Separately, `Requested::suites` deduplicates but reserves `only.len()` even though the set of suite IDs is small. These are application inputs. There is no accumulating peer cache here.

Normalize external schemes once in preference order against the registry, retaining one of each usable code. Reserve by the supported inventory for suites. Test repeated and unsupported entries, stable first preference, and bounded resulting lengths and capacities. A private validated list type can enforce this for both ways of installing a signer.

## HND-023 - LocalSigner takes a key that it cannot use

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`signer.rs::LocalSigner::new` accepts `SigningKey::External`, documents misuse, reports nonlocal, provides no public key and offers an empty list. A caller can get as far as policy resolution and receive `IdentityNotPermitted`. The constructor already knows the cause. Use an in-process key type or a fallible conversion with a dedicated error. A compile-fail example or constructor test can enforce this. Keep manual signing available through its own path.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`tls/identity.rs` gives `Identity` a `SigningKey` and a separate optional signer. `External { schemes }` can mean a manual request, a device with an operation, or a local key wrapped by `LocalSigner`. The last case returns false from `Identity::is_external` but still excludes TLS 1.2. That is intentional and documented in `ConfigError::IdentityNotPermitted`. Locality, automatic driving and ability to sign synchronously inside an engine are different facts. `LocalSigner::new` even accepts the manual variant, then reports no schemes and cannot sign. The misuse is explicitly documented in `tls/signer.rs`.

* Make a local private key an enum of just the three real keys. Take that in `LocalSigner::new`. Give an identity a signing source with direct, manual and callback variants. Keep the advertised order with the latter two and the callback only with the last. Locality can remain a callback property. A driver requiring automatic signing should take a configuration checked for that capability once.

## HND-024 - Readiness on systems other than Unix always succeeds

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Readiness` has only a Unix constructor and a private descriptor there. On non-Unix the public type has no public constructor, yet `wait_timeout` ignores the duration and returns `Ok(true)`. This is unreachable via normal external construction today. It is no evidence of actual readiness. The documented driver path uses `None` and `SignerPause`. Make the non-Unix representation uninhabited and dispatch by an empty match, keeping the portable API. Check non-Unix compilation and exercise pending signers without a token in the Windows lane. Unix `poll_until_ready` already takes a clock and a poll function and has scripted interruption and deadline tests.

## HND-025 - A request to sign is copied to see whether there is one

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

The engine returns `Option<(SignatureScheme, Vec<u8>)>` and the connection turns it into a `SignatureRequest`. Return a borrowed request from the engine and make an owned copy only for callers taking it away. `Connection::provide_signature` currently materializes the request merely to ask whether it exists. Distinguish waiting for a manual answer from an active device operation in the driving state. Preserve the ability to supply an answer manually after driving. Keep the final check against the engine's own message and leaf.

## HND-026 - A device that signs reports any TLS error

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`HandshakeSigner::start_sign` and `SignOp::resume` accept the whole TLS error vocabulary as their failure type. `SignerFailure::of` then wraps everything except an existing signer failure. Return a signer-specific failure with a source directly. Preserve the difference between a device failure and an invalid answer found by the engine.

## HND-027 - The role of the signer, the randomness and the key travel as loose arguments

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/sign.rs::certificate_verify_content(server: bool, transcript_hash: &[u8])` has four production call sites in `conn/client.rs`, `conn/server.rs` and both peer proof paths in `conn/peer.rs`. Use a signer role and a transcript digest. `SigningSeed::reserve` and `SigningKey::sign` pass optional randomness separately from the key. Represent a prepared client signer as deterministic local, seeded local or external. Keep scheme, signed content and the selected identity in a single pending signature operation. The existing check of the returned signature against the leaf remains essential.

# What reaches a verifier

## HND-028 - The evidence about a peer has fields of both roles

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Give `config.rs::PeerCertificates` a role-specific payload. The constructions in `server_verdict` and `client_verdict` show precisely which fields each needs. A client's evidence has time, no server name or staples and chain verification. A server's evidence has the name context, staples, built-in verdict and possibly no time. This removes `peer_is_server`, the two wrong-role `InappropriateState` exits, and the bool round trip from `NameCheck` through `name_exempt` back into `verify_server_with` and `translate::Platform::verify`. Keep the judgement attached across re-verification.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`PeerCertificates` carries a role bit, optional name and exemption bit. `conn/peer.rs` converts `NameCheck` to a bool, `system/machine.rs::Server` stores it and `connection/translate.rs` reconstructs the enum. Carry a server role containing its name and `NameCheck` versus a client role. Retain the validated `CheckedTime` and pool bound at the machine boundary. A server with an exempt name still needs the name for OS trust settings.

## HND-029 - Positions, entries and judgements are plain integers of one type

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

In `refusal.rs`, certificate position, OCSP entry and judgement are interchangeable integers within their respective widths. Use distinct certificate and entry indices, and an opaque judgement ID shared with diagnostics. The two indices can genuinely differ for a repeated certificate. Preserve equality independent of judgement. Keep the chosen alert distinct from the normalized outbound fatal alert. A chosen internal error and a closure code rewritten to internal error have different verifier outcomes.

## HND-030 - Which errors mean that a verifier could not answer is decided in stages

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`VerifierError::from(AlertDescription)` constructs a refusal even for internal error. `conn/peer.rs::run_certificate_verifier` interprets a refusal that explicitly chose internal error as unavailable. `CertificateError::with_alert` canonicalizes code aliases, `chose_internal_error` consults the chosen value, and `alert` uses `AlertDescription::for_abort` to substitute for closure codes. This is a staged conversion with a real difference between raw and settled outcomes. Give the conversion one named owner in `refusal.rs` and expose a settled verdict to the engine. Do not derive it from the outbound byte. The tests in `refusal.rs` and `tls/error/tests.rs` already discriminate many of these cases.

## HND-031 - A new reason for a refusal silently gets the alert for a bad certificate

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

I would keep `Error::diagnostic`, `Error::alert` and `Error::alert_tls12` separate. Attribution, wire response and the single TLS 1.2 certificate-required exception are different questions. `into_io` correctly consumes the diagnostic class. One smaller maintenance gap is `From<Fault> for CertificateError`, whose catch-all silently gives new reasons bad-certificate. Require an exhaustive default-alert decision beside the reason definition, while retaining explicit verifier overrides.

# Hello and choice of version

## HND-032 - The offer is built twice and described again to judge the answer

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Two recipes for the common ClientHello.** `conn/client.rs` and `conn/client12.rs` each build the groups, handshake and certificate scheme lists, prepend SNI, convert the ALPN list to a temporary vector of slices, add the record limit and decide where to add the OCSP request. Both also specify the legacy version and empty session ID. The TLS 1.2 compatibility trio already has two orders. The mixed offer puts extended master secret before renegotiation info and the pinned offer reverses them. I found no dependency on that order. The pinned offer takes OCSP from `Offer12`, the mixed one from the common settings. Build an ordered offer from the resolved plan with explicit slots for version, shares, private CRL request and retry cookie. Have it return both bytes and advertised capabilities, including the facts needed by `SentHello`. Keep the existing version-specific ordering if intentional. Restrict the common constructors to this builder and compare decoded common fields for pinned, spanning and retry offers. Keep an independent byte fixture where order matters.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

* In `conn/client.rs`, `Offered` holds suites, groups, extension identifiers, exchange, random, signing reservation and round. `SentHello` is a second description for handoff, with schemes copied from the plan at handoff. `conn/client12.rs` projects that again into `Offer12`, dropping most extension identifiers. A fresh TLS 1.2 client makes its own version of the same evidence. A list of extension numbers cannot say which ALPN names, limit, session ID or signing choices were sent.
* Have the encoder return the encoded message and a private, immutable offer together. Store values used for checking responses, including an optional TLS 1.2 offer, alongside the transcript initialized from those bytes. Share immutable config lists when they are exactly the wire lists. The retry operation consumes the first offer and replaces only the allowed fields. Keep the wire ordering. A TLS 1.2 adoption consumes the old-version part and the uncommitted transcript. This removes the need for `MissingEmsOffer` as a production handoff check. Retain the actual peer echo check.

`Client13::hello` in spanning mode and `Client12::hello` independently choose point formats, EMS and renegotiation signaling, and conditionally include SNI, ALPN, a limit and OCSP. The SNI and OCSP predicates have single owners already. The extension sets agree for shared features. The EMS and renegotiation ordering differs, and the spanning limit may be 16,385 while the pinned TLS 1.2 limit is clamped. Those are distinct wire offers. `ClientConnection12::adopt_sent_client_hello` checks EMS and remembers OCSP from the sent list. `client12::on_server_hello` reconstructs SNI, ALPN and limit availability from configuration and assumes point formats and renegotiation. TLS 1.3 uses the sent identifiers with `check_responses`. Put eligibility in the sent offer, and keep body validation and version-specific echo requirements in the response reader.

Within TLS 1.3, `on_server_hello` and `on_hello_retry_request` each decide that the session ID must be empty, test suite membership and resolve a first selection as TLS 1.3. They agree. Move those decisions to the offer's server-selection operation. Keep the different error ordering for version selection, repeated retry, record boundary and a changed pinned suite. The existing `selects_tls13` is already one answer.

## HND-033 - Whether the client has committed to TLS 1.3 is inferred from fields for reports

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn/client.rs::on_server_hello` and `on_hello_retry_request` settle the record alert policy and separately publish suite or retry. `Round` controls whether a handoff is possible. `Observations::committed_to_tls13` infers commitment from either field. `connection/select.rs::ClientSelector::feed` consults that inference on success and failure, then keeps a separate boolean for feeding and resolving. `connection/engine.rs::EngineReport::version` reconstructs the version from the suite or retry again. These agree for the current provisional client. The comment on `Observations` that it is for reporting alone is misleading in this path. A change to reporting can change replay and buffering.

Make selection a transition carrying an undecided opening, a committed TLS 1.3 state or a TLS 1.2 handoff. Derive alert policy, report and retention of replay state from the transition. Preserve the commitment even if a later message in the same feed fails. The suite pinned at retry and the suite reported to a caller are distinct facts today. The server publishes a suite at retry, the client records the retry and holds the suite privately until ServerHello. Decide that reporting contract explicitly.

## HND-034 - The choice of a version is kept in flags and options, and so is a signature under way

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Connection` holds `active_sign` outside `Session`. `abort`, `forget`, `feed`, `close`, `provide_signature` and `drive_signer` each implement part of the take, restore or drop protocol. In particular a failed or unwinding transition must leave no resumable operation, even if dropping the engine or the operation panics. The existing `connection/signer_tests.rs` panic and goodbye cases are valuable evidence of the intended ordering. I found no failing case in those paths.

Move the operation into the live session state and take that state as a unit for transitions. Return an operation only in a live pending state. Keep terminal observations in `Remains`. Make cancellation and restoration consequences of the transition type and retain the panic tests in both roles. Similarly `ClientSelector` has an engine enum, a commit flag and an optional downgrade, and `ServerSelector` has independent pending and resolved options. Encode selecting and selected states in variants and preserve the opening tests for same-read resolution and failure. No lock is required for this exclusively borrowed state.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`ServerSelector` stores pending and resolved options and relies on `feed_engine` calling `resolve` even on error. Until then its observation methods still report an unopened server. `ClientSelector` combines a boxed engine enum, a committed flag, optional downgrade and replay buffer. It forwards much of the engine trait only while waiting for a choice. A new default trait method can silently do nothing in a selector.

Represent opening, choosing on the client, running and ended as owned states. Make a feed step return the successor together with success or failure, including a chosen engine that failed on the rest of the same read. Store replay bytes and downgrade only in the undecided client state. Keep `Session::advance`'s take-before-callback behavior and install remains before dropping user-owned objects. Make the active signing operation part of the live state so `feed`, `close`, `abort`, `forget` and manual completion do not each have to manage its removal and drop order. Preserve draining queued alerts after failure and suppression of output on a peer alert.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Give the opening its own lifecycle.** Move the protocol part of `connection/select.rs` beside `conn/opening.rs`. Let the public connection own factories and session lifetime. Replace the client replay buffer with a first-flight reader retaining the exact handshake, unread tail, budget and deferred record facts. A handoff must retain enough information for TLS 1.2 record versions, pre-selection alerts, bytes behind ServerHello and the distinction between a partial and deciding read. Passing only a parsed ServerHello would lose those facts. This removes the second full feed and decode on adoption. Preserve the cases in `connection/opening_tests.rs` for a large deciding read, an error in the same read, close before selection and deferred version checks.

## HND-035 - What a connection was observed to do is kept in two shapes

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`HandshakeInfo` has independently writable version and suite even though `EngineReport::version` derives the former from the latter once chosen. Make it an immutable established result with version derived from suite. Represent a pending retry separately from a chosen suite. `Connection::handshake_info` currently can answer none after the complete flag if any of several optional fields or the group conversion is missing. Convert once when establishing, preserving the partial observations available before completion and after failure.

Separate copyable observations from owned or borrowed variable-size evidence. `Remains::of` currently fills an `EngineReport<'static>` with empty placeholders and `Remains::negotiated` patches the borrowed fields back in. Share one observation structure between live and ended views and own only the evidence allowed to survive. Keep the engine and traffic secrets out of that snapshot.

## HND-036 - An early alert discards a result that can fail

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`connection/select.rs::ServerSelector::end_with` drops the result of `codec::write_record`. Today's two-byte alert fits both length checks in `codec/record.rs`, so this loses no reachable encoding error today. Use an infallible fixed-size plaintext alert encoder with a compile-time size check, or make the failure explicit without replacing the original handshake error. Keep the one-alert and early-close assertions in `connection/opening_tests.rs`. A narrow text rule can flag discarded record-write results.

## HND-037 - The client's opening is read into parts that the caller must keep together

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

In `conn/opening.rs`, `Opening::read` returns a free-standing `DecodedHello`. Later `into_buffers(self, wire, offer)` takes both the bytes and the decoded result back from the caller. Its index arithmetic relies on that exact buffer and its offer being returned. `Opened` pairs them only afterwards. Have the server reader own the unread tail and yield an indivisible ready opening containing the pending raw handshake, parsed view, record facts and budget. Only that value should be able to start an already-opened engine. Keep the trailing bytes for the chosen engine to judge.

## HND-038 - The peeker depends on a prefix that nobody may change

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`peek.rs` has a different contract. `ClientHelloPeeker::feed` relies on an unchanged growing prefix and on being discarded after a result. Offer a chunk-consuming inspection cursor returning a consumed count and a terminal routing result. Keep the one-shot borrowed API. A caller needing to replay the original bytes can still retain them. A routing result proves only SNI and ALPN framing. `codec/extension.rs::parse_server_name` checks UTF-8 and framing and explicitly leaves DNS policy to others. An offered host should have a distinct type from a reference identity. Preserve that distinction through `ClientHelloInfo`, observations and `Connection::peer_server_name`. Redacted Debug is worth keeping.

## HND-039 - The limit on records is announced in two ways

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Two ways to announce one setting.** Both TLS 1.3 roles pass `RecordSizeLimit::bytes()` to `ext::record_size_limit`, both TLS 1.2 roles pass `announced(TLSv1_2)`. The existing `announced` already covers both and the current results agree for 1.3. Make the encoder accept a limit and the version of the announcement. A spanning hello uses the 1.3 rule. Confine arbitrary integer encoding to the codec and test fixtures, including `test_wire_record_limit`. The signature enforces ownership. Keep `a_record_size_limit_is_announced_as_its_version_has_it` and cover both endpoints at the upper endpoint.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`RecordSizeLimit::{announced,send_cap,accepts_inbound}` each decide the TLS 1.3 inner byte adjustment. `limits.rs::MAX_RECORD_SIZE_LIMIT` defines the maximum with that byte. TLS 1.2 client and server writers use `announced`, while the 1.3 paths can use the configured bytes directly. These agree on supported versions. Introduce a version-specific record budget with an advertised protected plaintext bound and a derived unpadded content room. Check received length against the former including padding. Preserve the intentional different treatment of large peer values in the client and server extension parsers.

## HND-040 - ALPN names are checked, taken apart, built again and checked again

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**ALPN is validated, then reconstructed and revalidated.** `config.rs::ClientSettings::resolve` calls `codec/extension.rs::{alpn_names,alpn_fits}`. Both clients later call `try_alpn_protocols`, which separately checks nonempty names up to 255 bytes and counts their length prefixes again. The aggregate bounds intentionally differ. The client reserves room for other extensions and the wire encoder only needs room for the vector. A server selects a single name. Store a checked client offer with its encoded extension at resolution and give server preferences a checked name type. Keep the wire capacity and local policy separate. Restrict the unchecked encoder and exercise 0, 1, 255 and 256 bytes, the two aggregate boundaries and a long server preference list. This also removes two temporary allocations on retry for the slice list and re-encoding of unchanged names.

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Keep ALPN names opaque. Give a validated name a 1-255 byte invariant, a server preference list its existing semantics, and a client list the additional aggregate bound. `AlpnList` covers only the server today. Do not apply the ClientHello budget to a server list. Distinguish default shares, explicitly empty shares and selected shares in the client request. The empty choice is meaningful.

## HND-041 - Which extensions are known, where they may be and who reads them is answered apart

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`codec/primitives.rs::extension_types!` names the extensions. `codec/extension.rs::places` repeats the known set with an unknown fallback. The current named entries appear covered. Omitting a new entry would give `check_request` unknown-extension behavior. `codec/offer.rs::OfferedHello::parse` separately indexes inputs, while `DecodedHello::decode` handles versions. `client::on_encrypted_extensions` and `on_certificate` rely on the intersection of placement and what the builder can offer, with `InternalFault::UnreadExtension` as their fallback. `peer::parse_certificate_request_13` and `codec/handshake.rs::validate_new_session_ticket` have different rules for extensions sent independently. Legal placement, local support and an obligation to decode are separate columns.

Generate the known identity and exhaustive placement match from one registry. Give each accepted response context a closed set of decoded cases, including an explicit ignored case where appropriate. Keep the unasked-cookie exception, private CRL handling, unknown request extensions and the ordered raw bytes needed for retry. A universal eager decoder would change which error wins and what peeking requires.

## HND-042 - A hello has booleans and an unbounded session ID where the protocol has three cases and 32 bytes

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`codec/offer.rs::DecodedHello` has two booleans for three compression cases. Use `OnlyNull`, `IncludesNull`, `NoNull`. Keep the deferred version parse result. Peeking and version selection intentionally ask different questions. `ClientHello` and `ServerHello` also expose a bare session ID vector despite the 32-byte bound in `read_session_id`. A bounded ID with an explicit empty value can supply both echo comparison and compatibility mode.

## HND-043 - A key share is a pair of a group and bytes, and a second retry is not ruled out by a type

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

A key share is repeatedly a pair of a wire group and bytes. `codec/offer.rs::KeyExchange` exposes two vectors after checking their relationship. `crypto/kex/tls13.rs` stores group tags beside `Reserved` and `Sent` values that already imply a group, and returns a pair of vectors from the server. Keep unknown wire groups through ordering checks, then select a supported group with its associated share or a typed request for a missing share. Derive the local tag from the key. Use separate client and server share types and an opaque shared input consumable by the schedule. `ClientExchange::retry(&mut self, Option<Group>)` currently relies on the caller's round to forbid a second retry. Make the first exchange consumable into a retry exchange.

## HND-044 - The length of a binder and the kind of a retry are not named

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

In `codec/extension.rs::check_client_pre_shared_key`, `OfferedHello::identities` and `conn/server.rs::Ch1Immutable`, the second member of `(Vec<u8>, usize)` means binder length. Name it and give it the checked wire range. Keep identity order and multiplicity. The snapshot needs a length compatibility test, never a claim that the PSK or its hash was authenticated. Replace `selected_group` and optional cookie at the retry boundary with cookie-only or group-with-optional-cookie. The code already rejects the empty combination. The observation `RetryRequest::Group` loses whether a cookie accompanied the group.

## HND-045 - What a group means is spread over many mappings

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`groups.rs` has `ALL`, `from_wire`, `to_wire`, a separate reverse search in `from_codepoint`, names and several classification matches. Wire constants live in `codec/primitives.rs`. `crypto/kex/ecdhe.rs::Curve::of` recognizes the three classical exchanges. `crypto/kex/tls13.rs::Reserved::new` and `answer` each recognize the two hybrid codes and choose their classical component. `NamedGroup::signing_curve` supplies the planner's curve mapping and `conn/peer.rs::admits_signing_curve` supplies the reverse for the engines.

They agree on the five local groups. The peer relation includes P-521, which has a wire name but no local exchange. Retain that asymmetry. A hybrid containing P-384 is also distinct from a listed plain P-384 signing curve. Use one registry row per known group with a wire code, name, optional local exchange description, allowed versions and optional certificate curve. Generate both conversions and the complete local list, with compile-time uniqueness as in 80782dea. Match exhaustively on the exchange description in both KEX roles. Keep role preference and default sharing as policy. `groups.rs::codepoints_and_names_round_trip` cannot catch a new variant omitted from the very list it iterates.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`groups.rs::NamedGroup::{ALL,from_wire,to_wire,in_tls12,is_hybrid,signing_curve}`, `crypto/kex/ecdhe.rs::Curve::of`, `crypto/kex/tls13.rs::{Reserved::new,answer}`, and `conn/peer.rs::admits_signing_curve` encode overlapping mappings. TLS 1.2 adoption filters by `in_tls12`, then `Ephemerals::try_generate` filters by `Curve::of`. Server key exchange uses the latter and can report `UnsupportedGroup`. They agree for the implemented groups. P-521 is a real distinction here. A peer can name it for certificate signing even though no local P-521 exchange is offered. Keep a wire-to-signing-curve relation wider than the supported exchange set.

Hybrid component order is separately expressed by `Reserved::share`, `ClientExchange::agree`, `answer` and the two combination helpers. The X25519 hybrid puts the KEM first and the P-384 hybrid puts the curve first throughout. Use one closed exchange description per supported group with a typed layout for each direction and the combined input. Generate both wire mappings and require exhaustive client and server operations over the supported kind as in 80782dea. Leave preference, private profile and default first shares as policy. Keep the independent share layout checks in `conn/tests/key_shares.rs` and the OpenSSL scenarios outside the registry.

# Handshake messages and keys

## HND-046 - The check that lengths fit is separate from the writing

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Length proofs get lost between checks and writing.** `codec/handshake.rs::ClientHello::try_encode` checks session, suite and extension lengths and then calls an equally accessible `encode` that assumes they fit. `check_extension_lengths` manually counts the headers written by `encode_extensions`. The three `codec/mod.rs::with_len_*` helpers assert after the closure writes. The comment about structurally enforced bounds overstates what an arbitrary closure and `Vec` guarantee. The incoming session ID has a separate 32-byte field bound in `read_session_id`, while the outgoing prefix check only asks whether it fits 255. Both client constructors currently send an empty ID. I found no public caller panic from this distinction. Make the production entry point fallible, keep unchecked fixture construction test-only, and use a bounded session ID and checked length-prefixed writer that owns both counting and emission. Preserve specific field errors. Enforce through visibility and types, with exact-fit and one-over tests for individual fields and aggregate blocks.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`codec/mod.rs::with_len_u8/u16/u24` assert on overflow. Outgoing ALPN names, session IDs, extension blocks, signatures and staples mostly travel as unchecked vectors after validation elsewhere. Give locally emitted fields checked sizes and make larger containers calculate their length from the same framing used to encode. Keep the tighter configured ALPN budget separate from the wire maximum. I saw no reason to remove the final assertions.

## HND-047 - The header of a handshake message is written by hand in several places

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**The codec has several handshake writers.** `codec/handshake.rs::encode_handshake` already owns type, u24 length and capacity for Finished and other messages. Both hellos and `codec/handshake12.rs`'s server and client key exchange, certificate request and ServerHelloDone still write the type and length themselves. Even the empty ServerHelloDone repeats the four-byte capacity. `crypto/hash.rs::replace_with_message_hash` builds another header using 4, 254 and two zero bytes. The synthetic message belongs only in the transcript. Give it a dedicated codec constructor without adding it to accepted messages. Route the variable-sized writers through the common encoder. Keep the fixed array for KeyUpdate, derive its length from `HANDSHAKE_HEADER_LEN + 1` and compare it to the common encoder for both flags. Extend `tls-engine-handshake-framing` beyond `conn/` to catch hand-built headers in crypto and the codec outside the owner. Allow explicit fixture bytes and retain the independent transcript example, adding the other hash width.

## HND-048 - The TLS 1.2 key exchange parameters are serialized twice

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**TLS 1.2 parameters are serialized twice.** In `codec/handshake12.rs`, `signed_message` and `ServerKeyExchange::encode` both write named curve, group and length-prefixed point. They agree today through two different sequences of primitive calls. The randoms go only in the signing input and the signature fields only in the message. Give the shared segment one writer or one encoded value used by both. Test byte equality of the segment in the two outputs across supported groups, alongside the independent `signed_message_layout` example.

## HND-049 - Empty messages are checked in two places

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Empty messages have two validation owners.** `conn/client12.rs::check_hello_request` checks the empty body and constructs a field error in the engine. `codec/handshake12.rs::ServerHelloDone::decode` does the equivalent in the codec. HelloRequest itself only exists under `cfg(test)` as an encoder. Give the codec a shared empty-body decoder parameterized by message and keep the response decision in the client. Test both message names and exact error fields for an extra byte. A typed decoder makes this enforceable.

## HND-050 - The levels of an alert have two number tables

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Alert levels have two number tables.** `error.rs::AlertLevel` fixes Warning and Fatal at 1 and 2. `codec/alert.rs` casts those discriminants on output and matches literal 1 and 2 on input. They agree. Generate the conversion from one declaration or compare against the named discriminants. Keep the exhaustive byte test with independent wire expectations. The version-specific classification already has a single owner in `InboundAlertPolicy`.

## HND-051 - The names of handshake messages for diagnostics are a second list

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`HandshakeMessage::of` in `fault.rs` lists the codec's raw `hs_type` constants again with an unknown fallback. A new constant can lack a diagnostic name. Generate the constants and decoding from one message registry, retaining the shared ServerHello and retry type byte. The current test samples the mapping. Likewise the X.509 OID uniqueness check in `signature_registry/mod.rs::an_oid_names_one_algorithm` is runtime test coverage where TLS scheme overlap already has compile-time coverage. Keep the independent spelling and verification vectors even if uniqueness moves to compilation.

## HND-052 - A received message has a kind, a body and raw bytes that are not tied together

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`codec/handshake.rs::hs_type` is a module of bytes. `conn/engine.rs::Received` has independently accessible kind, body and raw bytes. `read_handshake` returns the first body's slice, while `Received::read` keeps the entire argument as raw. Today `HandshakeReassembly::pop` supplies exactly one message. Make that guarantee local by yielding an exact framed message from reassembly, with a private constructor, a wire kind including unknown values and body and transcript views of the same extent. Keep the distinction between a wire ServerHello and its later interpretation as a retry. Synthetic message_hash belongs only in the transcript.

## HND-053 - A TLS 1.2 suite and a TLS 1.3 suite have one type

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/suite.rs` already has a good single row per supported suite. Its result loses information again. `SuiteParams` is a bundle of independently constructible fields, `sig_kind: Option<SigKind>` doubles as the version, `lookup_tls12` and `lookup` return the same type, and `KeySchedule::new` takes any supported ID. Generate `Suite12` with a required authentication family and `Suite13` with its schedule parameters from those rows. Let the common public ID project to one of them. Carry them into `Hello12`, `Asked`, `Round::Retried`, server plans and the schedule. Generate uniqueness checks for wire codes at compile time. `implemented_suites_round_trip_and_partition_by_version` currently exercises the reverse lookup.

## HND-054 - The TLS 1.3 key schedule can be used in any order, and both roles write it down

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

* `crypto/schedule.rs::Secret` carries digest width and wipes on drop. It also represents a transcript digest, chaining secret and exporter master. `KeySchedule` permits both transitions repeatedly, and every leaf method at every stage. `TrafficSecret` permits Finished and update operations in either epoch. `conn/completion.rs::PeerFinished<P>` proves the peer's identity and Finished together, but its TLS 1.3 constructor accepts either side's traffic secret. `Established::server13` accepts two interchangeable boxed secrets and a boxed generic secret.
* Replace the mutable sequence with a constructor taking a TLS 1.3 suite, exchange result and transcript through ServerHello. Return handshake keys named by sender and a continuation consumed at server Finished. That yields named application keys and an exporter master. Derive the transcript digest through the suite-bound transcript. Restrict Finished operations to handshake keys and updates to application keys. Make the server flight's write-key installation and transfer of its live sequence an explicit move. Preserve the current short lifetimes and boxed storage. Do not retain a whole schedule to simplify field access.

`client::on_server_hello` and `server::start_flight` independently establish the handshake schedule, include ServerHello and derive and log both handshake secrets. `client::on_finished` and `server::Signing::finish` independently enter master, snapshot through server Finished and derive and log both application secrets and exporter. They agree. Put both transitions in the schedule described above. Leave sending versus verifying Finished, the timing of each write epoch and the peer proof in the roles. TLS 1.2's shared `Keys12::derive` demonstrates the useful boundary.

## HND-055 - The two randoms of TLS 1.2 can be swapped

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn/keys12.rs::Hello12` pairs the randoms, then `Keys12::derive` unpacks them in opposite orders for `crypto/prf.rs::master_secret` and `crypto/aead12.rs::derive_pair`. `prf::key_block`, `prf::tls12_exporter` and `codec/handshake12.rs::signed_message` take same-sized sibling inputs. Pass one named pair with purpose-specific serialization. Return `Pair12` directly from expansion. Give `Keys12::finished` and `verify` a sender, since the current `prf::Label` also admits master-secret and key-expansion labels. Keep the macro that automatically reserves handshake labels against exporter use.

## HND-056 - A chain and its OCSP responses are two lists that go by position

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`ServerCertificates`, `Stapled` and `completion::Shown` rely on positional correspondence between a chain and a separate OCSP vector. TLS 1.3 builds one slot per entry, TLS 1.2 builds zero or one, and missing trailing slots mean absence. Make a presented chain own that relationship from `codec/certificate.rs::CertificateList` onward. Provide iterators and indexed views for PKI and reporting. Keep the CRL attached to the leaf and preserve the distinction between an empty client answer, a missing required certificate and an empty server list.

## HND-057 - The exporter gives one error for several causes, and takes an empty context for none

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The protocol faults already have useful structured fields. The largest remaining loss I saw is state compressed to `Error::InappropriateState`. In `connection/mod.rs::tls_exporter`, `connection/session.rs::live`, `conn/engine.rs::tls_exporter` and `conn/completion.rs::Established::export`, an ended session, an unfinished handshake and completed TLS 1.2 without EMS all reach the same result. Only the unfinished case might become exportable by driving the handshake. Return a typed unavailability reason while preserving availability-before-argument precedence and untouched output. Likewise distinguish unsupported TLS 1.2 key updates from a closed writer and a pending handshake. Preserve the existing typed argument and limit errors.

There is a separate API loss in `Keys12::export`. It converts an empty slice to absence. `prf::ExporterInput` already distinguishes absent from present-empty and `tls12_exporter_branches_and_determinism` exercises the distinction. The public API documents its convention, so this is an expressiveness gap. Expose an explicit context choice and define its TLS 1.3 projection once.

## HND-058 - The nonce layout of a TLS 1.2 suite is decided twice

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Separately, TLS `crypto/aead12.rs::fixed_iv_len` and `RecordCrypter12::new` independently classify both AES variants as four-byte explicit-nonce salt and ChaCha as twelve-byte XOR IV. They agree. The assertion in `new` checks the first answer. The second match constructs the actual representation. Put length and binding on one TLS 1.2 nonce layout selected once per algorithm.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/aead12.rs::fixed_iv_len` and `RecordCrypter12::new` independently partition AES-GCM and ChaCha into four-byte salt and twelve-byte XOR IV. `derive_pair` slices by one answer and construction copies by the other. They agree, with an assertion and `wrong_iv_length_panics` documenting the seam. Give a TLS 1.2 nonce layout ownership of fixed length, typed construction and explicit expansion. Keep the independent key-block and capture vectors. The cap check during planning and the check during sealing serve different purposes and should both remain.

## HND-059 - Framing, offers and proof share modules

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Separate framing, offer semantics and proof.** Move TLS 1.3 CertificateRequest framing out of `conn/peer.rs` beside its encoder, as TLS 1.2 already does. Move retry cookie framing out of `client::on_hello_retry_request` into the codec. Keep the ordered retry snapshot and negotiation choices in the hello layer. Split `peer.rs` into presented credentials, evaluation of trust and callbacks, and proof of possession. Preserve `Judgement` boundaries, the single clock reading and verifier ordering exercised by `conn/tests/authentication.rs`. The codec currently imports PKI count and size limits directly. Pass the shared certificate bounds through a small common interface and still check before copying or parsing entry extensions.

## HND-060 - What a handshake state waits for is spread over four matches

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Let the state describe its next input.** The four `Side::on_message` matches, `certificate_due`, `hears`, `unsigned` and the manually paired `Received::require(kind, due)` encode parts of the same turn. A new state can compile with the generic message limit and the default permission to hear a message. Give each state an exhaustive input description with its allowed kinds, diagnostic expectation, certificate bound and signing suspension. Project reassembly policy and diagnostics from it. Keep state-specific precedence, including TLS 1.2 HelloRequest, optional status, a first CertificateRequest, and the saved certificate bound on cancellation. A complete message and the first byte of a forbidden message both matter.

# Records

## HND-061 - How large a record gets is computed in several places

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Record expansion is computed in multiple places.** `crypto/aead.rs` sizes the encrypted fragment with one inner type and the tag. `conn/record13.rs::send_application_data` and the compile-time `wire` calculation in `limits.rs` both add the header to that expression. The early-data assertion in limits spells the tag as 16 and the small fragment as 63, while the neighboring assertion uses the named tag and minimum limit. The numbers agree. Define a const unpadded wire-size calculation, use it for queue accounting and both assertions, and keep the independent workload size of the early-data example explicit. Compare predicted and emitted byte counts at fragment boundaries with and without updates. Retain literal lengths in independent wire vectors.

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

The final early-data assertion in `limits.rs` spells 63 and 16 independently of `MIN_RECORD_SIZE_LIMIT - 1` and `crypto::AEAD_TAG_LEN`. The earlier quiet-byte assertion already has a local `wire` helper using the tag constant. Share the const calculation and name the representative 16384-byte early-data allowance separately. The allowance is an assumption about tickets issued elsewhere. Its equality to a full plaintext fragment today does not establish that they must move together. Retain the compile-time inequality. Likewise check the 16384 and 16385 in `fault.rs::RecordRule` text against the protocol constants with formatting tests.

## HND-062 - A failure of output is latched by convention in both record layers

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Output failure is a convention across two record layers.** `conn/engine.rs::RecordLayer` exposes an infallible handshake emit followed by a separate check. Both record layers keep an `Option<Error>`, clone the first error in nearly identical checks and decide individually when to record it. TLS 1.2 uses assignment in plain output, insertion in encrypted handshake output and `inspect_err` on close. TLS 1.3 records failures in its emit helpers. A new flight has to remember where the deferred check happens, especially outside `end_drain`. Put first-error retention and queued bytes behind a common writer, with fallible emits or a flight object whose successful finish is required to advance state. Keep version-specific protection and close rules separate. Enforce by hiding mutable output and requiring the finished result. Use the existing seal failure and write-cap fixtures to check the first error survives subsequent operations on both versions.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Make a flight's result explicit.** `engine::send` updates a transcript and invokes a void `emit_handshake`. Both layers latch errors and callers choose checkpoints for `check_write_error`. The TLS 1.2 client stages messages for signing, the TLS 1.3 client uses `hash_with`, and the TLS 1.3 server can queue part of a flight before suspension. Give each flight a fallible append and an explicit finish or suspend result. Only a successful final append should authorize the relevant transition. Preserve the first write failure, queued prefixes that really went out, and the separate all-or-nothing application write contract. Keep `PeerFinished` and private `Established` construction as the final proof boundary.

## HND-063 - Nobody learns whether a fatal alert was queued

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**A fatal alert request has no outcome.** `Records12::send_alert` drops the result of `emit_alert`. The 1.3 implementation can return early after close or a prior error and otherwise can retain an emission failure. `Engine::abort` and `fail` cannot distinguish queued, suppressed and failed. Their comments say the alert is queued. Keeping the original failure primary is right. Make the secondary outcome available to the connection owner, including for explicit abort, and qualify the API documentation. A small must-use outcome plus tests for successful queueing, already closed and writer failure can enforce this. Keep reporting at the existing connection or driver boundary with role and failure class. Avoid a second engine log, payloads and names.

## HND-064 - The rule for empty records is described in different units

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**The empty-record reset is described at different granularities.** `conn/records.rs::ReceiveBudget::handshake_fragment` resets the empty run on a fragment, and both record layers call it. `limits.rs` says fragment, the crate's `HANDSHAKE.md` says handshake message, and the guide's Empty records row gives only the count and kind. This is distinct from the quiet counter's complete-message rule. State the reset unit consistently and distinguish the two counters. Test the counter transition directly. Number checks in `published_limits_match_the_engines` and `scripts/check_tls_evidence.py` cannot establish the meaning of the prose. A generated table can carry the unit, with prose still reviewed.

## HND-065 - The two directions of protection share their keys through options

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Make the two directions of record protection own their keys.** In `record13.rs` the read crypter lives in `ReadEpoch`, the write crypter in an option on `ConnectionCore`, application secrets in another optional structure, and the server's active write secret spends time in `server::Flown`. `install_application` takes an optional write secret and checks only that some writer exists. Model read and write epochs separately, with each application direction owning its secret and live crypter. Keep the request/reply state between them. A client awaiting an external signature can already read application records and follow updates while withholding delivery. A server can already have switched its writer while waiting for proof. Neither state is captured by one established flag. Preserve `Engine::take_received_into` as a delivery gate and the sequence continuity tested in `record13/tests.rs`.

## HND-066 - Whether a KeyUpdate answers ours is decided twice

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn/record13.rs::next_message` matches the entire encoded no-request update while `traffic.asked` to exempt it from the quiet budget. `receive_key_update` decodes the body and consumes `asked` to decide whether to exempt it from the consecutive count. They agree on well-formed replies. A simultaneous request clears the outstanding request but counts against both budgets. Classify once against the pre-message state as reply, request or unsolicited update. Let the budget inspect the classification before dispatch and commit the transition only at the existing processing point. Preserve the current charge for malformed messages and the no-refund behavior at the limit. The iterator in `updates_for_write` already gives sizing and emission one schedule.

## HND-067 - At the limit of quiet records the two versions prefer different alerts

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn/record12.rs::alerts` charges each complete alert before classification. `conn/record13.rs::receive_alert` and `conn/opening.rs::Opening::read` classify first and charge only continuation. **These disagree today.** `conn/tests/phases.rs::the_last_alert_at_the_quiet_limit` explicitly expects a peer fatal alert in TLS 1.3 and a local quiet-limit error in TLS 1.2. That changes both the reported reason and whether the engine attempts a fatal reply. Keep the distinction explicit in a shared inbound alert operation taking the policy and budget. Decide separately whether to change the tested precedence. TLS 1.2 split and coalesced alert framing remains local. `InboundAlertPolicy::Unversioned` already derives continuation from the two version policies.

## HND-068 - What counts as an opening record is checked in three ways

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Opening::read` records a foreign major for deferred TLS 1.2 judgment. `record12::FirstFlight::takes` independently specifies major 3 for a client's first flight. They agree on the predicate. Share the predicate and keep deferred judgment for a spanning server. `Opening::read` and `record13::next_message` also check interruption and plaintext length at different points. The former asks for plaintext framing up front, the latter uses general framing then checks a complete non-application fragment. TLS 1.2 has its own alert assembly and no general interruption rule like TLS 1.3. These differences matter to incomplete input and first-error order. Do not collapse all three into one unconditional check.

# Streams

## HND-069 - What a read brought in, and who has counted it, is not in a type

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream.rs` has three paths called `feed`, `fed` and `take_in`. An ordinary read goes through `drive::receive` and `feed`, which handles EOF and charges the quiet counter. In a handshake `exchange` charges first, returns the unit variant `Next::Input` and leaves the bytes in `Shaking.storage`. The next call takes them through `take_in`, or straight to `Connection::feed` in the async verifier job. Input beside a signer goes through the same latter paths **without** a prior charge, deliberately. The bound there is on wire bytes since the connection started. The assertion in `tls/limits.rs` explicitly allows a final chunk beyond the listening threshold.

There is no type difference between already charged, exempt, and unaccounted input. The storage is independently mutable, empty also means EOF, and `fed<T>` even accepts a closure that ignores the connection and substitutes a result from elsewhere. The maintenance risk is moving a feed between threads or phases and silently changing what counts.

Give the read planner a private `QuietBudget` with methods for room, acceptance and reset on obtaining plaintext. Have it issue a normal read or a signer read with bounded storage. Completing that read produces EOF or a nonempty accepted input, consuming the right to charge it. A signer read can only be made through the listening check. Move the accepted buffer into the verifier job and return a named completion containing connection, reusable storage and result. Use the same completion handler inline. This also removes the obligation to remember that an empty slice passed to the stream means truncation while an empty engine feed is a different operation.

## HND-070 - The threshold for listening beside a signer lets a whole read pass

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`listens` tests the total before the read. Both `blocking::await_signer` and `asynchronous::await_signer_async` can then offer all of `DRIVER_READ_CHUNK`. The 512 KiB in `HANDSHAKE.md` and the guide is a threshold for starting another read. The last read can take the total up to a chunk minus one byte beyond it. The compile-time sum in `tls/limits.rs` and the upper bound in `tests/sides/handshake.rs` already allow this. The two drivers separately decide how much room that boolean grants.

Have one method return a byte count and document the overshoot next to the published number, or clamp to the remaining room if a strict ceiling is wanted. Test both drivers at one byte below, at and above the threshold, including a connection fed before construction. Extend `scripts/check_tls_evidence.py` to check the qualification as well as the number.

## HND-071 - One number sets the budget of a poll and several other things

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`ASYNC_POLL_BUDGET` is 32. In `asynchronous.rs` it sets the number of reads per open poll, steps per handshake poll, extra interrupted attempts per direction, and the number of deferred looks **across polls** after lost output. The last use in `look_again` changes when a caller gets the terminal error. It is absent from the constant's description. `tests/sides.rs::ONCE` also translates the retry budget into a count of attempts and handshake tests subtract one to get steps again.

Name the cross-poll policy independently in `tls/limits.rs`. Give steps, reads and retries explicit units even if they share a scheduling default. Exercise unequal small values in tests, checking both the self-wake and the final error. Keep `tls-limits-owner` and add a check that the scheduling constant is used only by the scheduling code.

## HND-072 - Successful short writes have no budget

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`drive::send_queued` and `tell_peer` both continue as long as a write accepts anything. `Again` charges interruptions only, and `Turn::step` is outside the loop. A transport accepting a byte at a time can do as many calls in one poll as there are queued bytes, including a flight inherited from another driver. This is finite work, but the handshake step count gives no useful bound on those calls. The final alert loop also independently implements partial progress, zero writes and flushing.

Share a queue pump with an explicit mode for best-effort final output. Charge successful calls against a per-poll allowance, preserve the suffix, and arrange a wake for resumable output only. Test a short-writing transport for the number of calls, progress across polls and the original failure on the final attempt. Preserve the independent opportunity to read when writing stalls.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`Polled::turn`, `Again` and `Turn::step` bound different work even though they share ASYNC_POLL_BUDGET. Successful short writes in `send_queued` and `tell_peer` consume no such budget. With an always-ready transport accepting a byte per call, a poll can perform as many calls as there are queued bytes. This is a scheduling observation from the loops, with no timing measurement. If a bound on calls is desired, account for successful writes separately, preserving the final alert's no-extra-wake rule and the distinction between PutOff and Nothing.

## HND-073 - The wait for a signer has two results and loose arguments

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream/signing.rs::Awaited` allows neither, either or both results. All four combinations are useful. Keep that product. The weak part is `input: Option<usize>` beside a separate buffer and a separate decision about whether reading was allowed. In `blocking::await_signer` an excessive count with room becomes a prose-only InvalidInput error, while **any** count with no room is silently ignored by the filter. An empty read request and a read that returned EOF should be distinct by construction.

Pass a disabled input or a writable input slot that records its own filled prefix or EOF. Let the callback mark it through a checked method, with a typed count error carrying offered and reported lengths. Keep an unfilled slot for the server's early return after a time slice. Make the signer's result a separate ready or failed event. This would simplify `straumr-server/src/tls/stream.rs::Wire::await_signer`, which currently infers permission from slice length and writes the count elsewhere. Keep a failure of the wait operation distinct from a failure of the signing device. Both currently travel in nested `io::Result` values whose meaning depends on the nesting order.

Represent the ongoing wait as a descriptor or an absolute next attempt. The blocking loop's pair of optional readiness and optional deadline permits both or neither, and the missing deadline becomes a zero pause. Construct the plan once from `Step::WantSigner` and the handshake's `SignerPause`. Project the remaining duration for a blocking callback and a sleep or a readiness job for async.

## HND-074 - The two drivers each order the news of the signer and of the peer

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`blocking::shake_hands` and `asynchronous::shake_hands_async` independently allocate backoff, interpret every `Next`, and convert a failed signer wait via `signer_lost` and `unsigned`. `blocking::await_signer` and `asynchronous::await_signer_async` each decide to take available peer input before acting on a simultaneous signer result. They agree, including when the peer ends the handshake. The async path has to save the result across an awaited verifier job. The tests `a_blocking_wait_hears_an_alert_beside_the_signer`, `an_alert_beside_a_signature_ends_the_handshake` and `input_beside_a_signature_loses_neither` sample this agreement.

Put the ordering in `Shaking`. A completed wait supplies both events. Pending input processing owns the saved signer result until the input succeeds or ends the handshake. Only then may it resume or fail the signer. Keep the difference in scheduling. The default blocking constructor waits solely for the signer, the server callback can also hear the socket, and the async adapter polls both. The async single attempt on Interrupted beside a ready signer has its own test and should survive.

Also narrow the saved `Shaking.step`. `shake` extracts WantSigner early, but `exchange` still accepts any `Step` and classifies everything except Complete and WantRead as Again after a successful send. A new step would silently join that group. Exhaustively translate Step into signer wait or a pending exchange with an explicit continuation after drain. Preserve the saved exchange across a stopped write, as exercised by `a_handshake_finishes_what_the_transport_has_stopped`.

## HND-075 - The options of a read allow combinations that make no sense

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`read_plain` accepts `sends: bool`, an `Answer` and a port with `BLOCKS`. The actual calls are blocking normal, blocking past output, async waiting for an answer, and async offering the answer once. The independent arguments admit combinations such as awaiting a reply that the read may never send. Store the async preference as an enum instead of translating `end_first` on every poll. Have each driver construct only its valid read modes, with named projections for offering output, waiting after loss and handling EOF.

Replace `eof` and `answering` with a read phase such as delivering, end with reply to attempt, and end reported without further reader involvement. Keep the engine's receipt of close separate. Decrypted bytes can still precede the end. Also keep the distinction between asking for a close, sealing it, delivering it and shutting down the underlying transport. `Goodbye::Said` means sealed even while bytes remain in `WireQueue`. This matters to `lost_output`, which intentionally excludes an undelivered goodbye. An output failure while answering can leave `answering` true on blocking reads even though `output_owed` is permanently false. A terminal transition should retire that obligation explicitly.

## HND-076 - A caller cannot tell what kind of failure a stream had

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream/failure.rs` preserves causes carefully with `Failure`, `Latch` and `TransportError`. The public view loses information. `Panicked` is private, `Other` is shared with unrelated failures, and the only specific public description of an earlier panic is its text. A locally refused write after close is a bare BrokenPipe, indistinguishable by kind from a failed transport write. An operation refusal and a latched failure can even report the same TLS error.

Expose a borrowed stream failure view with local closure, earlier panic, TLS refusal and lower I/O, and a separate per-direction status for whether more operations are possible. Give a local BrokenPipe a private recognizable payload. Keep ordinary I/O kinds, original OS codes and the single-layer rule for nested TLS. A failure view cannot deduce whether an operation is retryable from the error alone. The stream owns that fact. Keep the first cause in each direction and preserve buffered plaintext ahead of failure.

## HND-077 - Which side may write after a close is worked out again by the stream

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`tls/conn/record12.rs::send_application_data` rejects either close. The TLS 1.3 counterpart in `record13.rs` checks local close and write keys, and `receive_alert` leaves the local side open on a peer goodbye. `stream.rs::peer_close_ends_writes` reconstructs the rule from negotiated version, treating everything except TLS 1.3 as requiring a reply and ending writes. `writes_open` and `reached_end` consume that one reconstruction. They agree for the current versions. The independent decision is the version interpretation, not the repeated observation of close at different times.

Have the record implementation report a peer-close disposition through the existing observed connection interface. Preserve it in `tls/connection/session.rs` when the engine is given up. Derive the engine's write gate and the driver's response obligation from the same disposition. The driver still owns when it can send the reply and how to report BrokenPipe. In particular the async waiter change detector should consume the same write status. A new version should require an explicit choice.

## HND-078 - Whether queued bytes may still go out after a failure is decided in several places

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`tls/connection/mod.rs::feed_engine` discards engine output on a peer alert. `stream.rs::tells_peer` recognizes peer alerts again, also excluding truncation and quiet overflow. `drive::told` checks whether output was usable before the feed. `tells_unsigned` and `drive::unsigned` separately exempt ManualSignatureRequired for drive failures. `Connection::drive_signer` knows when this is manual signing and when a device actually failed. The decisions agree in the ordinary paths. The second peer-alert check has a real job because previously popped ciphertext and a pending flush are invisible to the engine. Simply deleting that check would change behavior.

Have the connection return a failure disposition alongside the typed error on internal feed and drive paths. Distinguish abandoning queued traffic from permitting a final ordered send. Stream-generated failures such as truncation can explicitly choose no send. Consume the disposition for both queues, retaining the independent transport usability check. Today `told` converts to I/O and downcasts to recover policy, and `unsigned` assumes every future drive error except one wants a send. Neither the presence of queued bytes nor the text of a failure establishes that permission.

## HND-079 - When a write counts as accepted is written twice, and an alert is an attempt that is documented as a fact

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`drive::tell_peer` deliberately discards secondary failures, as tested by `an_alert_that_does_not_arrive_changes_nothing`. The constructor documentation in `src/stream.rs` says the peer is told `internal_error` unconditionally. By contrast, the post-accept drains in `drive::send` and `blocking::request_key_update` discard a result because a permanent failure has already been latched and a retry retains the suffix. The two accepted-output paths spell out that ordering separately.

Document the alert as an attempt. If delivery information is needed, expose a secondary outcome by operation and error kind only, preserving the original error. Give accepted output one helper for the final drain and test both call sites against a partial write, a retry and a permanent failure. A source rule can confine discarded drain results to that helper.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`drive::send` and `blocking::request_key_update` independently check writability, drain earlier output, submit work to the connection and ignore the return of the subsequent drain once accepted. They agree. A later failure is still latched, and repeating the submission could duplicate work. Put that boundary in one pump operation taking an explicit application write or key update and returning its receipt. Preserve zero-length write behavior and the different contract of `finish`, which records close intent before draining. `a_close_and_a_key_update_are_taken_once` and the accepted-count integration tests are useful constraints.

## HND-080 - The state of a stream is changed far from where it lives

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

Keep `Port`, `Stop`, `WireQueue` and the shared order of operations in `drive.rs`. Factor a handshake controller out of the async and blocking constructors. Move established direction transitions, first failures, close obligations and the predicate for forgetting secrets together. Currently `failure.rs` is both error encoding and a second implementation block for session lifetime. `forget_if_over` depends on calls from feed, close and latch transitions. Have the transition owner derive a named status before and after a change, with projections for forgetting, waking and reporting. Keep two clean goodbyes exportable and a failed, fully ended session forgotten. The existing tests for failed reads followed by close and panic during destruction make these real constraints.

Split `asynchronous.rs` by responsibility. The Tokio and futures-io adapters already share the right mechanism. Separate those adapters, polling and interruption budgets, split-task wake coordination, and handshake job execution. `attend` computes a three-boolean tuple for change detection and indexes a waiter array by enum discriminant, then destructures the same array in reader-writer order during panic recovery. A named pair indexed through an exhaustive Side method and a named observable status would remove the positional contract. Replace the independently mutable `reader`, `alone` and `last_words` flags with explicit output contexts for shared progress, writer-only transport operations and a final best-effort alert. Preserve the distinction tested by `only_the_writer_hears_of_a_flush_or_a_close_of_the_transport`. An async explicit flush can be abandoned and must not pay for a later flush. Its difference from the blocking flush is deliberate.

## HND-081 - The wait for a signer uses the system's clock also if one is given

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`blocking::await_signer` computes and rechecks the deadline with `Instant::now`. `new_awaiting` delegates the wait but cannot delegate elapsed time. The server's `src/tls/stream.rs::await_signer` uses its supplied clock for the handshake deadline and the driver's real remaining pause for the device. Async `wait_for_signer` hardwires `SystemClock`. These are deliberate real-time exceptions. A test advancing the connection clock cannot advance the device schedule. The blocking test `what_comes_beside_a_signer_is_bounded` compares resume and piece counts while real time passes.

Give a handshake one signer schedule with an injectable monotonic clock, defaulting to the system clock independently of the application deadline. Use the same schedule for the blocking remaining time and async sleep. Test early input, interruption and exact expiry with `HandClock`. Keep real descriptor tests for the OS boundary. The existing clock rules can confine real-time exceptions to that adapter.

## HND-082 - Two default implementations have no user

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

The private `Load` and `Refusals` in `crew.rs` derive `Default`. `Checks::new` constructs the load explicitly for static initialization and calls `Refusals::new`. The direct timeline test also calls `new`. There is no default construction of either in the module or its tests. Remove the unused derives and let the const constructors own initialization. The feature builds catch a missed caller. Preventing a new unused derive would take review or a semantic lint.

# Key logs

## HND-083 - Which secret is logged under which name depends on the order of arguments

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

The literal labels already live together on `dyn KeyLog`. The duplicated decision is the ordering of derived values passed to them. `tls/conn/client.rs` and `server.rs` each construct handshake and application arguments separately. The client's application arguments are application, read, exporter. The server's are read, write, exporter. They agree. `tls/conn/tests/keylog.rs` checks pairwise equality. A common swap on both sides would pass, and the TLS 1.3 test checks the random's hex length without comparing it to the ClientHello.

Have `tls/crypto/schedule.rs` return named handshake and application bundles from the respective derivations. Have one projection of each bundle into log records before the engine assigns local read/write roles. Keep the timing of the calls in the engines and keep the schedule free of sink I/O. TLS 1.2 already has one call in `conn/keys12.rs`. Test the mapping with distinct known values per field and the actual client random in addition to the loopback check.

## HND-084 - A key log takes any text and any bytes

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`KeyLog::log` accepts arbitrary text and bytes. `keylog_line` writes the text verbatim. Even a line break or a wrong master-secret length is representable by a direct caller. Use a borrowed record with closed variants for TLS 1.2 master, handshake traffic by side, initial application traffic by side, and exporter. Project to NSS labels in one exhaustive formatter. Borrow the existing secret types internally, expose only a read-only view with private construction and avoid secret-bearing Debug. Keep the exact reservation and wiping tests.

## HND-085 - A key log has no limit, no state to ask for and loses its failures

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`file_keylog` appends and flushes indefinitely. The caller chooses the path, but the convenience sink has no byte allowance, rollover, stop signal or error accessor. With no diagnostics listener a full volume silently loses records. `TlsKeyLogFailed` carries only the I/O kind. A simultaneous write and flush failure reports only the write, and a different error during the same failure streak is suppressed. The rearm test inspects a private flag without asserting emitted events. Make storage policy explicit, support a bounded stop with counters and an opaque sink identifier, and expose status independently of logging. Test the event sequence for flush-only failure, repeated failure, recovery and exhaustion. Keep labels, secrets, paths and foreign error text out of the event. Retention time and ownership of rotated files belong to the application.

## HND-086 - The permissions of a key log file are written several times

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

Unix `open_private` spells mode 0600 at creation and chmod, and `check_private` spells it again alongside an error string. Give the mode one owner and derive the text. Keep independent tests of the actual permission bits. A narrow lint can cover production literals. The existing numeric lint skips inline arguments.

## HND-087 - A refused key log file is an error of plain text

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

Both platform files build free-form `io::Error::other` messages for the same refusal classes. Windows tests `nNumberOfLinks != 1` but says more than one even for zero. Windows `GetFileType` collapses every non-disk result into a regular-file refusal. The preliminary symlink metadata error is ignored on both platforms in favor of the final open. Keep that probe advisory, preserve OS errors when available and expose a common operation and refusal enum with one renderer. Test zero, one and multiple links and failed metadata probes with injected results.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`file_keylog`, the Unix helpers and Windows `verbatim`, `check` and `Descriptor::grants_only` reduce most policy refusals to `io::Error::other` with prose. Supply a typed path-free refusal for symbolic link, wrong file kind, changed entry, wrong owner, link count, mode, unsupported permissions and unacceptable ACL, with Windows path-specific cases. Keep OS call failures distinct. The operator can then decide whether naming a fresh file helps. Unix deliberately tightens an existing file and Windows refuses a permissive existing ACL. Keep those policies separate. The pre-open symlink message and handle checks, and the Unix ownership checks before and after chmod, are deliberate rechecks.

## HND-088 - A refused key log file can leave a new file or changed permissions

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

Unix opens or creates and changes an existing file's permissions before the final mode check. Windows opens or creates before checking volume capabilities and the descriptor. A failed result can therefore leave a new empty file or changed mode. Neither backend owns the parent directory. State these effects in the API and distinguish create-new from append-existing. Test failures after creation and after permission changes. Avoid deleting an existing caller file on failure. For examples use an explicitly supplied application-owned private directory instead of the relative `keys.log` in module rustdoc. I found no automatic production write into build output or tool caches.

## HND-089 - Windows codes of the key log are plain numbers, and a test can pass without its subject

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The Windows effective token pseudo-handle is a literal -6 with a header reference. The Windows symlink test repeats error 1314 also found in `straumr-server/tests/web/static_files.rs`. Use the binding's privilege error or a shared test helper. Keep a Windows impersonation test for token selection and check a named pseudo-handle against the SDK where available. The current tests depend on icacls, persistent ACLs and hard-link support. A missing symlink privilege takes the explicit skip path, so a test listed as passed can have skipped its core assertion. Require at least one capable Windows job and record the capability.

## HND-090 - The documentation offers stderr as a place for a key log

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The module lists stderr as a possible writer. That would send raw key material to an ordinary diagnostic stream if copied by an application. Remove that suggestion and show a dedicated private sink. A documentation lint can guard examples, while a generic caller-provided Write can always choose its own destination.

# The ureq connector

## HND-091 - The connector's errors do not say which handshake failed

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`connector/failure.rs::below` recursively returns the inner `Failure::view` for TLS through TLS. `UreqFailure::Peer` and `Local` carry no indication of which handshake failed. The same ambiguity applies to lookup and dial errors. The original URL cannot identify a redirect destination or distinguish a proxy. `on_handshake` reports only completed handshakes. The connector documentation acknowledges this. Also, the locked ureq implementation has an empty `impl std::error::Error for Error`. Although the internal `Failure::source` is tested, normal source traversal starting at ureq's outer error cannot reach it.

Preserve known layer, nesting and stage on the marked payload, with an explicit unknown role for custom chains. Offer a public error view with access to the cause. Test identical refusals at proxy and origin, as well as a reader's unrelated error, through both the direct and body APIs. Keep ureq's special timeout handling and truncation protection. `of`, `of_body` and `below` recurse on arbitrary wrapped I/O errors. Walk iteratively or impose a depth budget with an unknown fallback. Test deep synthetic wrappers. Do not search arbitrary foreign source chains for a TLS error.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`Wire::read/write`, `reported`, `failure::below` and `UreqFailure::of/of_body` each interpret part of a nested ureq, I/O and TLS error. There are two distinct decisions. A read timeout can go back to ureq for control flow. A failed whole-block write cannot be retried. A wrapped write-side `Await100` stays a stream failure for ureq even though `below` can expose the timeout to diagnostics. Preserve that difference. Give the bridge an internal classification carrying the operation and whether the stream ended, with separate projections for ureq and the caller. Keep `TlsFailureClass` as the owner of peer/local/truncation and retain the conservative treatment of foreign errors. A foreign raw TLS-looking payload is weaker evidence than a nested connector's own failure. The tests in `connector/failure.rs` already encode this.

## HND-092 - The observer's data prints the peer, and a callback can block or panic

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`Secured` derives Debug over `ReferenceName`, which prints DNS names or IPs, and port. An observer formatting it can record internal destinations and proxy identities. This is opt-in callback data. The process diagnostics already have a compact `HandshakeInfo::diagnostic`. Make default Debug use that summary and let observers access the name explicitly. Test DNS and IP markers. The observer runs inline before the last deadline check. A callback that blocks cannot be interrupted by that check, and a panic unwinds through the request. Document the panic contract and test it alongside the existing simulated clock test. A time check alone cannot enforce callback termination.

## HND-093 - The connector repeats the port and the scheme rule of ureq

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`TlsConnector::connect` defaults the observed port to 443. `straumr-http-core/src/scheme.rs` and ureq's private `util.rs` have the same number. TLS has no HTTP-core dependency. Keep an adapter constant or move the workspace default into a common lower layer. Test the observer with an omitted and explicit port against the resolver's effective address. `named` also repeats ureq's current `ConnectionDetails::needs_tls` HTTPS predicate because the resolver has only a URI. Pin equivalence for the supported schemes with a constructed details object. The unversioned transport interface makes dependency-update tests particularly useful.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`connector.rs::named` decides by HTTPS scheme for the resolver and dialler. `TlsConnector::connect` asks `ConnectionDetails::needs_tls`, which in the locked ureq 3.6.1 source also compares the scheme to HTTPS. They agree on scheme. An existing TLS transport separately makes another wrap unnecessary. The early checks before lookup and dial are useful, and all three sites already use `reference_name` for the syntax. Give this adapter one URI projection to plain or HTTPS with a checked reference name, and test its agreement with the upstream predicate on dependency upgrades. Preserve the pre-lookup rejection, IPv6 brackets and the distinction between proxy and target.

## HND-094 - The time that is left has three separate parts

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`Wire::remaining` owns elapsed-time subtraction for the ureq clock and its special instants. The adapter cannot just restart the timer with each transport call. Keep the injected clock and verify zero, exact expiry, reversal and non-exact instants. The existing measured test covers elapsed time and observer cost. `Secure::stream` uses an unranked Lock only to meet Sync and accesses it via `get_mut`. There is no held lock across transport I/O here. A private exclusive-access wrapper exposing only mutable access could make that invariant structural.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`Wire` stores clock, start and `NextTimeout` separately. Give the budget constructors for an already-running connection attempt and a new transport operation. Preserve the final check after the observer and charge all pieces of a write and flush to the same operation. Keep ureq's clock and sentinel semantics. The connect-budget test in `tests/ureq_projects.rs` exercises the important difference.

## HND-095 - Choice, configuration and transport of the connector are one module

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Separate the ureq resolver/dialler and configuration from the transport bridge. Keep `Secure::is_open` checking buffered plaintext, TLS reuse state and buffered underlying input together. They are independent layers of evidence. The large project tests mix HTTP features with transport invariants. Group the latter by connection budget, pooling, error provenance, and continuation after a 100 wait. Keep proxy nesting and the real request tests across the boundary.
