# Hygiene hunt: tls-trust

Scope: `crates/straumr-tls/` `src/x509/`, `src/der/`, `src/tls/pki/` (with the
PSL data and generator), `src/roots.rs`, `src/system/`,
`src/signature_registry.rs`, `tests/pki.rs`, `tests/limbo.rs`,
`tests/limbo-policy.txt`, `tests/system.rs`.

Coverage: I read `roots.rs`, `system/{mod,decide,windows}.rs`,
`pki/{store,search,crls}.rs`, the entry points and helpers of `pki/verify.rs`
(lines 1-560 and 1205-1490), `public_suffix_list.py`, `tests/limbo.rs` and the
end of `tests/pki.rs`. The rest I covered with targeted greps: limits, env,
clock, output, dead_code, critical-extension checks and key-usage bits. I did
not read in full the bodies of `x509/cert.rs`, `x509/ocsp.rs`, `x509/crl.rs`,
`policy.rs`, `sct.rs` or `signature_registry.rs`, nor `system/tests.rs` or
`tests/system.rs`.

Enforcement available today: `brokkr.toml` holds only the feature sweep and
the test parallelism. It has no text or structural rules, so every
"enforceable by" below means a new rule: a test, a `const` plus a grep check in
the gate, or a type.

---

## 1. One value, one owner

**1.1 Peer-chain size limits are spelled twice, as bare literals.**
`tls/pki/search.rs:136-138` uses `MAX_CERTIFICATE_ENTRIES`, `128 * 1024` and
`512 * 1024`. `system/decide.rs:101-108` ("the limits of the built-in
verifier") re-spells the same three as `64`, `128 * 1024` and `512 * 1024`.
The entry count in decide.rs is a literal rather than the constant, so changing
`pki::MAX_CERTIFICATE_ENTRIES` silently splits the Windows path from the
built-in one. `128 * 1024` is also the value of `conn/common.rs:29
MAX_HANDSHAKE_REASSEMBLY`, but by coincidence, not by reference.
Fix: one `ChainLimits` (or three `pub(crate) const`s) in `pki/mod.rs`, with
`check_size` and `Search::verify` both calling one `check_chain_size(chain)`.
Enforceable by structure (a single function) and by a test that feeds both
paths a chain one over each limit.

**1.2 The "may this root issue?" rule exists twice.**
- `store.rs:150-162` (`is_ca`, `may_issue`, `pinned`).
- `system/mod.rs:163-183` (`Extra::parse`). Its own doc comment says "The same
  rule as in `RootCertStore`".

The two are equivalent today. That holds by care, not structure: v1/v2 without
basicConstraints may issue, v3 without it may not, keyUsage must carry
keyCertSign. They also spell the keyCertSign bit differently:
`verify::KU_KEY_CERT_SIGN = 0x04` (`verify.rs:37`) against
`x509::KeyUsageBits::KEY_CERT_SIGN.0` (`extension.rs:109`).
Fix: one `fn anchor_may_issue(&Certificate) -> Result<bool, _>` in `pki/store.rs`
that `Extra::parse` calls. Delete `KU_DIGITAL_SIGNATURE`, `KU_KEY_CERT_SIGN` and
`KU_CRL_SIGN` in `verify.rs:35-39` in favour of `KeyUsageBits`.
Enforceable by a grep rule that bans `0x80`/`0x04`/`0x02` key-usage literals
outside `extension.rs`, or by making key usage a `KeyUsageBits` newtype end to
end, so `u16 & 0x04` stops type-checking.

**1.3 The leaf profile is implemented twice, and the copies have already diverged.**
- `search.rs:114-122` (`Search::candidate`, leaf branch) refuses a leaf with
  nameConstraints, policyMappings, inhibitAnyPolicy, or keyCertSign without CA.
- `verify.rs:1382-1402` (`platform_leaf`) refuses CA:TRUE, nameConstraints or
  any keyCertSign. It does **not** refuse policyMappings or inhibitAnyPolicy.

So one leaf is judged differently by the platform route and by the built-in
route. This is a fact, not a prediction. Fix: one
`fn check_leaf_profile(&Certificate, purpose)` used by both. Enforceable by a
table test that runs each leaf shape through both functions and requires the
same verdict.

**1.4 The system clock is read in five places.**
- `verify.rs:374 system_now`
- `conn/client.rs:584 system_now`
- `conn/client12.rs:670 system_now`
- `connection.rs:143`
- `conn/mod.rs:2450`

They all do `SystemTime::now().duration_since(UNIX_EPOCH)` and then
`Time::from_unix`. Their fallbacks differ: `client.rs:4055/4104` fall back to
`Time::from_unix(0)`, while `verify.rs` fails closed. The handshake files are
outside this scope, but the duplicate in scope is `verify.rs`. Fix:
`Time::now() -> Option<Time>` in `x509/time.rs` as the only reader, and a
`clock: &dyn Clock` (or `fn() -> Option<Time>`) on `Config`, so that tests and
the `verification_time` override use the same injection point.
Enforceable by a text rule: `SystemTime::now` may appear only in
`x509/time.rs`, outside tests.

**1.5 The Windows revocation budget is stated twice.** `windows.rs:24
REVOCATION_MILLIS = 5_000`, and the `SystemTrust` doc at `system/mod.rs:30`
says "at most five seconds in total". Per the documentation rule, reword the
doc to refer to the constant ("a fixed total budget, see
`REVOCATION_MILLIS`"), or make the constant public and link it. A doc test
cannot hold this; only the rewording can.

**1.6 The anchor-certificate fingerprint is computed by two routes.**
`store.rs:134` and `store.rs:243` call `crate::hash::sha256(cert.to_der())`.
`search.rs:267` calls `cert.sha256_thumbprint()`. They are equal today. Use one
(`sha256_thumbprint`) everywhere. Enforceable by grep, or by making
`TrustAnchor::cert_sha256` a `Fingerprint` newtype that only
`Certificate::fingerprint()` produces.

**1.7 Extension-count caps differ by format, with no stated reason.**
`cert.rs:47 MAX_CERT_EXTENSIONS = 64`, `crl.rs:81 MAX_CRL_EXTENSIONS = 32`,
`csr.rs:24 MAX_REQUESTED_EXTENSIONS = 64`, `cert.rs:30 MAX_POLICY_ENTRIES =
256`, `sct.rs:43 MAX_SCTS = 32` (public), `verify.rs:1215 MAX_RDN_ATTRS = 8`,
`policy.rs:41 MAX_POLICY_TREE_NODES = 1000`. Each is defined once. They belong
to finding 2.1 (no place lists them). The 32 against 64 split between CRL and
certificate extensions should either be justified in a comment or unified.

## 2. Values nobody can find, change, or trust

**2.1 The path-search work budget is bare numbers inside the algorithm.**
- `search.rs:41`: `>= 64` signature/CRL verifications.
- `search.rs:209,226`: `> 512` expansions.
- `search.rs:292`: `> 32` closures.
- `verify.rs:43`: `MAX_CHAIN_LEN = 10`.
- `policy.rs:41`: 1000 policy-tree nodes.

The first three have no name at all, and nothing anywhere lists the DoS budget
of the verifier. Someone tuning against a real enterprise PKI (many
cross-signs) has to read `walk` to find them, and a test cannot lower them to
exercise `PathLimit` cheaply. Fix: a `PathBudget { signatures, expansions,
closures, depth, policy_nodes }` struct with a `const DEFAULT`, held by
`Search`, overridable in tests, and documented next to `MAX_CERTIFICATE_ENTRIES`
in `pki/mod.rs`. Enforceable by structure: the magic numbers vanish from
`search.rs`, and a grep check for numeric literals in comparisons in
`search.rs` can keep it that way.

**2.2 An `SSL_CERT_FILE` that is set but wrong is accepted silently.**
`roots.rs:194-232`: when `SSL_CERT_FILE` names a missing file, it is recorded
in `skipped`. `into_result` (`roots.rs:120-137`) still returns `Ok` as long as
any hashed directory yielded a root. On Debian `/etc/ssl/certs` always does. A
typo in the operator's override, or a mount that is missing in a container,
therefore produces a process that trusts the distro store instead of the
operator's bundle. Nothing surfaces this unless the caller inspects
`NativeRoots::skipped` or `SystemTrust::skipped()`. Go fails closed here
(it does not fall back once `SSL_CERT_FILE` is set). Fix: if the env-named
file (or a dir named by `SSL_CERT_DIR`) cannot be read, `into_result` returns
`Err(NotFound)` naming the variable and the path. Enforceable by a unit test on
`load` and `into_result` with `first_file_only: false`, which is the
env-override case.

**2.3 The environment is read at the moment of use, on every call.**
`Sources::from_env` runs inside every `add_native_roots*`, `configured()` and
`SystemTrust::new()` call, so two configs built at different times can see
different stores. That matters if the process mutates its env, or with tests.
The resolution rule (empty counts as unset, `SSL_CERT_FILE` disables the
fallback list, `SSL_CERT_DIR` replaces the dir list) lives only here, which is
good. `straumr-proxy` and `straumr-http` should be checked for any second
reader of `SSL_CERT_*` (I found none with grep). Fix: keep the single owner,
and expose `Sources` (or a `NativeRootsSource`) publicly so callers can read
the env once at startup and hand it in. Enforceable by a grep rule:
`SSL_CERT_` appears only in `roots.rs`.

**2.4 `RootCertStore::verify_server` hard-codes `SignaturePolicy::modern()`
and no CRLs** (`verify.rs:1444-1450`). This is a third, hidden policy source
beside `Config::signature_policy`. A caller who lowered `min_rsa_key_bits` on
their config gets a different verdict from this convenience method. Either
take a `&SignaturePolicy`, or document that it is a fixed profile.

## 3. One channel, one implementation

**3.1 straumr-tls has no diagnostic channel, and trust decisions are never
observable.** No `log` or `tracing` crate is used in `src/tls/pki`,
`src/system` or `roots.rs`. Grep matched `log::` in `tls/mod.rs` and
`tls/config.rs` only through `keylog::`. That is a defensible choice for a
library, but it means that:
- skipped roots are reported only through the struct a caller has to ask for;
- path-search failures collapse to one `Error` variant, and `remember()` in
  `search.rs:307` picks which of several failures to keep, discarding the rest;
- Windows verdicts lose the raw `dwError`/`dwErrorStatus`, because
  `decide::alert` maps them to an alert and discards the code.

Someone debugging "why is this chain refused" has no subject: no certificate
subject, no issuer, no position. Fix: a `VerifyReport` (or an optional
`&mut dyn FnMut(Event)` observer on `Config`) that records each candidate
rejection, the CRL decision and the platform code. The error-shaping today is
ad hoc per call site. Not mechanically enforceable beyond "errors carry a
report" as a type.

**3.2 Test output goes to stderr.** `roots.rs:455,467`, `tests/pki.rs:373,376`
and `tests/limbo.rs:97,102` use `eprintln!`. That is acceptable in tests and
noted for completeness.

## 4. Errors

**4.1 A missing clock reports as `CertificateExpired`.**
`verify.rs:243` (`verify_chain_with_crls`) and `verify.rs:369`
(`verify_client_chain`) use `ok_or(Error::CertificateExpired)` when no time is
available. An operator whose clock is before 1970 is told that the peer's
certificate expired. A dedicated `Error::NoClock` (or a reuse of something
honest) is owed.

**4.2 Most failures shed their subject when mapped to `BadCertificate`.**
`.map_err(|_| Error::BadCertificate)` appears throughout `store.rs`,
`search.rs`, `verify.rs`, `crls.rs` and `system/mod.rs`. Every DER parse
failure, bad extension and policy refusal becomes the same unit variant. Two
examples:
- `RootCertStore::add_der` failing in `native::add_file` produces the reason
  string "bad certificate" (via `Error::to_string`). The reason ("nameConstraints
  unparseable", "unknown critical extension 1.2.3") is lost.
- `SystemTrust::with_extra_roots` (`system/mod.rs:73-77`) returns
  `InvalidInput(BadCertificate)` without saying *which* of the supplied roots
  failed, or why (not self-issued, or did not parse).

Fix: carry an index and a reason through `Extra::parse`, and give
`x509::Error` a `Display` the TLS error wraps rather than replaces.

**4.3 CRL candidates are skipped silently.** In `check_revocation`
(`verify.rs:449-479`), each CRL skipped for a disallowed algorithm, a missing
cRLNumber, being out of date or a bad signature is `continue`d with no trace.
The final verdict is a bare `BadCertificate`, which cannot be told apart from a
malformed certificate. This is fail-closed and correct, but it gives an
operator who installed a stale CRL nothing to act on. It ties to 3.1.

**4.4 `CrlStore::crls_with_issuer` swallows a parse error**
(`crls.rs:96`, `.unwrap_or(false)`). `add_der` already validated the issuer, so
this is unreachable in practice, but it should be `expect`-free and explicit:
cache `issuer_der` at insertion, as `digests` already is.

**4.5 `oid.rs:54` `.expect("OID first sub-identifier overflows u64")`** sits in
production code. Check whether its input can come off the wire. If the OID
parser reaches it with attacker bytes, a panic is owed a refusal instead. The
encoder side is fine if its input is static only.

**4.6 The Windows verifier turns a client-side configuration mistake into
`InternalError`.** `windows.rs:60-63`: a missing `server_name`, or use as a
client-certificate verifier, gives `FAILED` (InternalError) on the wire, with
no distinguishable error locally. `system/mod.rs:40-42` says misconfiguration
fails at `Connection::client`. If that is so, this is a second, later guard.
Confirm it is unreachable, or map it to a clear local error.

## 5. Policy invented per call site

**5.1 There are four critical-extension allowlists.**
- `verify.rs:1287 check_critical_extensions_recognized` (certificates, with a
  `policy_processing` flag).
- `x509/ocsp.rs:1097 check_responder_critical_extensions`. Its doc says it
  "replicates" the first. It already differs: it adds `ocsp-nocheck`, refuses
  nameConstraints and refuses the policy extensions.
- `x509/ocsp.rs:1000 reject_unknown_critical_exts` (response extensions).
- `x509/crl.rs:~600-650` (CRL and entry extensions).

Each is justified per object type. The duplication is the *certificate*
allowlist in two crates of the module tree: it was copied because the
original is private to `tls::pki` and returns `tls::Error`. Fix: move the
certificate allowlist to `x509` as a `CertProfile` (a set of OIDs, chosen by
role: chain CA, leaf, OCSP responder, anchor) with one function, so each
caller states its role instead of re-listing OIDs. Enforceable by a test
iterating every OID constant against every role.

**5.2 Signature checking under a policy is implemented twice.**
`verify.rs:499 verify_cert_against_issuer` and `x509/ocsp.rs:1068
verify_cert_signature_with_policy`. The doc of the second says "Mirrors" the
first, and they already differ: the OCSP copy skips `check_key(issuer_key,
policy)`, so the RSA size and curve gate is not applied to a delegated
responder's issuer key at this step. There is a third, inline variant for CRLs
in `check_revocation` (`verify.rs:453-461`), which also skips `check_key`.
Fix: one
`fn verify_signed_under(policy, issuer_key, sig_alg, verify: impl FnOnce)` in
`signature_registry` or `x509`, used for certificates, CRLs and OCSP alike.
Enforceable structurally: `permits_certificate` has one caller.

**5.3 The verify entry points multiply.** `verify.rs` has `verify_chain`,
`verify_chain_with_crls`, `verify_chain_with_crls_verified`,
`verify_chain_for_purpose`, `verify_chain_with_policy`,
`verify_chain_with_crls_for_purpose` and `verify_client_chain`, plus
`Config::verify_server_path`, `Config::verify_server_chain`,
`Config::verify_client_chain` and `RootCertStore::verify_server`. All of them
end in `verify_chain_inner`, each with a different defaulting of `now`, CRLs,
purpose and options. The clock rule alone has three variants: `Option` passed
through, `ok_or(CertificateExpired)`, and `.or_else(system_now)` first. Fix:
one `ChainRequest { roots, crls, time: TimeSource, policy, purpose, options }`
builder and one function. This is a rewrite worth doing: the clock-fallback
divergence in 4.1 and 1.4 lives in this fan-out.

## 6. Ambient dependencies

**6.1 The clock** (see 1.4): `verify.rs:374` reaches `SystemTime` directly.
The `verification_time` override exists, so tests can pin the time, but
production fallbacks are scattered.

**6.2 The environment and filesystem in `roots.rs`**: `Sources::from_env` is
already separated from `load`, which takes a `Sources`. That is the right
shape. Only the public API cannot hand in a `Sources` (see 2.3).

**6.3 Windows uses the current time and the account's stores implicitly.**
`windows.rs:218-231` passes null for the time and the engine. This is
documented (`system/mod.rs:40-42`). It is also why `verification_time` cannot
apply there.

## 7. Shared state and locking

**7.1 `RootCertStore::mozilla()`** (`roots.rs:12`) is a `OnceLock` holding a
fully parsed store, cloned on each call (cheap: `Arc`). It is fine
structurally.

**7.2 `CERT_CHAIN_CACHE_END_CERT`** (`windows.rs:227`) asks CryptoAPI to cache
end-entity chains process-wide in the default engine, across verifications.
The doc at `windows.rs:1-4` says that "every handle is opened and released
within one verification", which is true of handles but not of this cache. A
distrust or revocation change between handshakes may be masked by the cache.
State the choice, or drop the flag.

**7.3 `search::Work` keys its CRL cache by `ptr::from_ref(crl).addr()`**
(`search.rs:53`). The CRL's address is safe only because the `CrlStore`
outlives the `Search`, and because `merged_with` builds the store before the
search, not during it. This is correct today by call order. A content key
(the CRL digest already stored in `CrlStore::digests`) would make it
structural.

## 8. Unbounded growth

**8.1 The distrust lists are unbounded `Vec`s with linear `contains`**
(`store.rs:199-220`). They are caller-fed, so this is low risk. Every
`check_distrust` call (once per candidate certificate) hashes the full
certificate DER whenever any distrust entry exists.

**8.2 `CrlStore` and `RootCertStore` have no size cap.** `crls_with_issuer` is
a linear scan over all CRLs for every certificate on every path, and
`anchors_with_subject` is a linear scan over all anchors. The Mozilla bundle
has roughly 150 anchors and a hashed `/etc/ssl/certs` can hold far more. That
is a performance smell rather than a DoS, since the inputs are
operator-controlled. Stapled CRLs per connection (`merged_with`) are
peer-controlled. Check that the handshake bounds how many a peer may staple.
That lies outside this scope, but the store accepts any number.

**8.3 `native::load` reads every hashed file in every dir without a size cap**
(`roots.rs:250`). A huge or FIFO file named like `00000000.0` blocks or
exhausts memory. These are operator-owned paths, so the risk is low. A
`metadata().len()` cap and an `is_file()` check would cost nothing.

## 9. Secrets or personal data

Nothing found. Error reasons carry paths (`Skipped::path`), not certificate
contents. The test `eprintln!`s print hostnames and issuer CNs only.

## 10. Code that is no longer load-bearing

**10.1 Stale `#[allow(dead_code)]` markers** in `verify.rs`:
- `verify_chain` (line 218) is not dead: `RootCertStore::verify_server` calls it
  (`verify.rs:1445`), so the allow is stale.
- `verify_chain_with_crls_verified` (253) is used only by the `#[cfg(test)]`
  `leaf_issuer`.
- `verify_chain_for_purpose` (291) is called only by `verify_chain`.
- `verify_chain_with_policy` (310) is called only from `policy.rs` tests
  (`policy.rs:616,702`).

All four are re-exported from `pki/mod.rs:24-25`. The "useful for tests /
future internal callers" comments are the tell. Fix: make the test-only ones
`#[cfg(test)]` and delete the rest when 5.3 lands. Enforceable with
`#![deny(dead_code)]` and no blanket allows (a grep rule against
`allow(dead_code)` in `pki/`).

**10.2 `#[allow(dead_code)]` markers in `x509` and `der`.**
- `x509/cert.rs:575` and `cert.rs:788` are plain `#[allow(dead_code)]`.
- `cert.rs:644`, `cert.rs:1004`, `cert.rs:1026` and `x509/name.rs:190` are
  `#[cfg_attr(not(all()), allow(dead_code))]`. `not(all())` is always false, so
  the attribute never applies and is pure noise. A previous edit probably
  neutralised it. Delete these.
- `der/mod.rs:349` is a plain `#[allow(dead_code)]`.

Each needs a check of whether anything calls it.

**10.3 `PolicyOptions` is public with no public consumer.** `tls/mod.rs:46`
re-exports `PolicyOptions`, but no public API accepts one: `Config` has no
setter, and grep finds no `policy_options`. Production always passes
`PolicyOptions::none()`. So "RFC 5280 §6.1 policy processing with user inputs"
is reachable only from tests, and a downstream user can construct the type and
do nothing with it. Wire it into `ConfigBuilder`, or make it `pub(crate)`.

**10.4 `RootCertStore::clone_store` and `CrlStore::clone_store`**
(`store.rs:287`, `crls.rs:85`) are "compatibility shims" identical to
`Clone::clone`. Their callers are in `connection.rs` and `tests_options.rs`.
Delete them and use `.clone()`.

**10.5 A stale doc reference.** `store.rs:72` refers to
`RootCertStore::with_embedded_roots`, feature `embedded-roots`, and `cacrt`'s
blocklist. None of those exist in the workspace (grep finds the comment only).
The real sources are `mozilla()` (webpki-roots) and `native()`. Reword it.

**10.6 `#[cfg_attr(not(any(windows, test)), allow(dead_code))] issues`**
(`system/mod.rs:159`). On non-Windows, `Extra::issues` is computed and
discarded. `Extra::parse` runs anyway for validation. This is fine, but on
Linux `with_extra_roots` then ignores `issues` and calls `add_der`, which
recomputes it (see 1.2).

**10.7 A doc mismatch:** `RootCertStore::native` is documented as "The
installed Linux system store alone" (`roots.rs:22`), while `load` serves the
BSDs and macOS too.

## 11. Host assumptions and writes outside owned locations

**11.1 A unit test writes into cargo's `target/`.** `roots.rs:367-374`
(`scratch`) does `CARGO_MANIFEST_DIR/../../target/test-native-roots/<name>`,
then `remove_dir_all` and `create_dir_all`.
- It assumes the crate sits two levels below a workspace whose target dir is
  `target/`. With `CARGO_TARGET_DIR` set, or when built as a packaged crate,
  it writes beside the registry source or outside the tree.
- `target/` belongs to cargo. `cargo clean` destroys it mid-run, and nothing
  reviews what is left there.
- Two test processes (brokkr `parallel`) running `skips_and_reports` would
  collide on the same fixed name.

Use `env!("CARGO_TARGET_TMPDIR")`, which is cargo's designated scratch area for
tests and is only available to integration tests. Or keep the data in memory:
`load` could take a `&dyn Fs` or bytes. Enforceable by a grep rule against
`"target/` and `../../target` in sources.

**11.2 The PSL generator documents a download into `target/`.**
`public_suffix_list.py:12-16` tells the operator to write
`target/public_suffix_list.dat`. It is the same cargo-owned directory. It is
harmless but survives or vanishes with `cargo clean`. Pipe it in (`- ` as stdin)
or name a project-owned directory such as `research/` or `data/`. The
generator itself writes only beside itself (`OUT`). Separately, the generated
file records the input SHA-256 but not the upstream commit, so "how stale is
the PSL" is answerable only by re-downloading. Record the commit or date it was
fetched at. A brokkr check could compare the recorded commit against the
upstream head and warn, but it cannot fail the build offline.

**11.3 The Unix trust paths are hard-coded** (`roots.rs:153-182`), which is
inherent and documented. On an unlisted distro the result is `NotFound`, which
is a refusal, so this is fine. macOS ignores keychain trust (documented), which
is a silent degradation: admin-removed roots stay trusted. That is the
significant one. Worth surfacing at runtime (see 3.1), not just in docs.

**11.4 `tests/pki.rs:382` shells out to `openssl s_client`** from an ignored
interop test. It assumes `openssl` is on PATH, plus network access. The test is
`#[ignore]`d, so this is acceptable. Gate it or skip with a clear message
instead of `unwrap()` on spawn.

## Other things noticed

- **`tests/limbo.rs:13` discards `add_pem` failures for trusted certificates**
  (`let _ =`). A root the store refuses (for example an unparseable
  nameConstraints) is silently dropped, and the case then fails as
  "unknown issuer" for a different reason than intended. The pinned
  `limbo-policy.txt` reasons may therefore describe the wrong cause. Record the
  refusal in the outcome instead.
- **`tests/limbo.rs:68` panics on unset `LIMBO_JSON`** with a bare `unwrap()`.
  It is behind `#[ignore]`, but use `expect("set LIMBO_JSON, see README")`.
  `limbo-policy.txt` parsing (`limbo.rs:73-79`) panics with no line number on a
  malformed line.
- **`Search::verify` sorts by anchor presence after deduplication.** The
  duplicate check at `search.rs:145` compares full DER against every candidate,
  which is O(n²) over at most 64. That is fine.
- **`decide::verdict`** accepts a supplied root only if `report.chains == 1`. A
  CTL-backed path with an extra root will therefore be refused rather than
  forgiven. That is probably intended, but it is not covered by a comment.
- **`verify.rs:3519 unreachable!()`** is in test code (it sits after line 1500).
  Fine.
