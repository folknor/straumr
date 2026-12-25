# Hygiene hunt: tls-trust

Scope: `crates/straumr-tls/src/tls/pki/`, `roots.rs`, `system/`, the tests `pki.rs`,
`system.rs`, `limbo.rs` with `limbo-policy.txt`, and `docs/tls-trust.md`. Followed outward
into `tls/config.rs`, `tls/conn/peer.rs`, `tls/connection/translate.rs`, `x509/limits.rs`,
`x509/crl.rs`, `x509/ocsp.rs`, `ident.rs`, the diagnostics crate, `straumr-http/src/tls.rs`
and `straumr-proxy/src/pac/wpad.rs`.

All of it is from reading. Nothing was built or run. The unit tests of
`name_constraints.rs`, `revocation.rs` and `verify.rs` were not read, and those of
`system/tests.rs` only in part. Paths are relative to `crates/straumr-tls/src` unless they
start with `crates/`, `docs/` or another top-level folder.

"Enforce" says whether the repaired version can be held mechanically, and by what.

## Wrong or misleading answers

### 1. `RootCertStore::mozilla()` drops a constraint that Mozilla puts on a root

Mozilla trusts "TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1" only for names under `.tr`.
That limit is imposed by the root program and is not in the certificate.

What I compared, in the cargo registry:

- `webpki-roots` 1.0.12 has the root with `name_constraints: Some(..)`, a permitted dNSName
  subtree `.tr`. It is the only entry there with a constraint.
- `webpki-root-certs` 1.0.12, the version in our `Cargo.lock`, has the same root as a full
  certificate. Its DER has three extensions: subject key identifier, key usage and basic
  constraints. No name constraints.

`RootCertStore::add_webpki_roots` takes that DER through `add_der`, so the anchor is
unconstrained. The built-in verifier therefore accepts a certificate below this root for any
name, where the data that `webpki-roots` publishes allows `.tr` alone. This holds for
`mozilla()`, `configured()` and the default `TlsPolicy` of the HTTP, proxy and WebSocket crates.

Nothing says so. `docs/tls-trust.md` calls the source "consistent across machines; ignores
local enterprise CAs and OS distrust lists". The test `mozilla_bundle` accounts for every root
by fingerprint and does not look at constraints.

Repair: a table of imposed constraints by SHA-256 fingerprint in `roots.rs`, applied when the
bundle is loaded. `TrustAnchor` already has `constraints`, which the search enforces. The
installed bundles (`native()`) can have the same gap for any root whose limits live outside
the certificate; there it can only be documented, or the same table applied by fingerprint.

Enforce: yes, by a test. Take `webpki-roots` as a dev-dependency, match its anchors to ours by
subject and key, and require equal constraints. A new imposed constraint upstream then fails
the gate.

### 2. The WPAD search reaches a registry, because "is this a public suffix" cannot answer the question

`public_suffix::is_exception` explains that for `city.kawasaki.jp` the public suffix is
`kawasaki.jp`, "which `is_public_suffix` cannot tell when it is asked about the parent alone".
The matcher in `identity::dns_name_matches` therefore asks a third question,
`is_exception(host)`, beside `is_public_suffix(suffix)` and `is_public_suffix(host)`.

`crates/straumr-proxy/src/pac/wpad.rs` uses only the public `is_public_suffix`. Its comment
says "the search never reaches a public suffix". Its test pins
`domains("pc.city.kawasaki.jp") == ["city.kawasaki.jp", "kawasaki.jp"]`, so the machine asks
`wpad.kawasaki.jp`. By the module's own account that is one step too far. The two users of one
rule have diverged.

The host name under a wildcard rule is normally held by the registry, so the practical risk
is small. The API invites the mistake all the same.

Repair: export the question callers have, for instance `registry_suffix(host) -> &str`
(the longest matching rule, exceptions applied), and build both callers on it. Keep
`is_public_suffix` private or drop it.

Enforce: by the signature, once the partial question is not public.

### 3. `is_public_suffix` answers "no" for a name in the wrong form

The rustdoc asks for "ASCII, any case, no trailing dot". Nothing checks it. `co.uk.` and a
name in Unicode both give `false`, which means "not a suffix, go ahead". Every other matcher
in the crate normalises a trailing dot first (`ident::strip_trailing_dot`). `wpad.rs` had to
know this and maps to ASCII beforehand.

Enforce: by a type. Take `&DnsName`, which is ASCII, lowercase and without a dot by
construction. That also removes a `to_ascii_lowercase` allocation per question.

### 4. `SystemTrust::from_sources` widens trust on Windows without a word

A caller who names a bundle and an empty list of directories asks for exactly those roots. On
Unix and macOS that is what it gets, and a source that cannot be read is an error. On Windows
`SystemTrust::build` does `let _ = sources;` and trusts the whole machine store. A path that
does not exist succeeds there too.

It is documented ("on Windows there are no files to read and both are ignored"), but the
result is broader trust than was asked for, on one platform only, and
`docs/tls-trust.md` recommends this constructor to setuid programs as the safe choice.

On macOS the same constructor swaps the verifier: `from_sources(None, None, ..)` reads
`/etc/ssl/cert.pem` where `new()` asks the keychains. The arguments look like "the usual".

Repair: refuse a named source on Windows with `InvalidInput`, or split the type: one that asks
the platform and one that reads files. The built-in half is then just a `RootCertStore`.

Enforce: by the split, which leaves nothing to ignore. Otherwise by a Windows unit test.

### 5. Running out of signature checks is reported as a bad signature

`OcspResponse::check_with_issuer` in `revocation.rs` counts down from
`VERIFY_LIMITS.signatures` and answers `OcspCheckError::InvalidSignature` at zero. The path
search goes to some length to keep the two apart ("Running out of it is told as such: it says
nothing about the response"). The public entry points `check_for_cert*` say the opposite of
what happened.

Enforce: give `OcspCheckError` a limit variant. The type of `charge` then decides.

### 6. The allowance for signatures is not shared where a platform decides

`docs/tls-trust.md` lists "64 signature verifications, including CRLs and OCSP responses". On
Windows and macOS `system/staples.rs` calls `check_for_cert_with_options` for each pair of the
path and each entry the peer sent with that certificate, and each call starts a fresh count of
64. A server can send one certificate many times, each with a response that names many
responders. The size of the `Certificate` message bounds it, not the budget.

It also parses the two certificates again for each response (`says_revoked`).

Repair: one `SignatureWork` for the whole judgement, as in the search.

Enforce: a test that counts, as `SignatureWork::spent` allows for the built-in path.

### 7. The search can trade a reason it has for "too much work"

`Work::refuse` says: "That no work is left to look for a better reason takes nothing from one
that was found." At the end of `search_anchors` the test for a self-signed leaf runs
`work.signature(..)?`. If the allowance is exactly used up, the `?` returns
`Limit(Signatures)` and drops the recorded `InvalidSignature`, `RejectedIssuerCandidate` or
`UnknownIssuer`. It stays a refusal; only the reason is wrong.

Repair: `if let Ok(Ok(())) = work.signature(..)`.

Enforce: a test with a spent allowance.

## Values nobody can find, change or trust

### 8. The age of the trust data is recorded nowhere, and nothing asks for a refresh

Two tables age: the Public Suffix List and the Mozilla roots.

- `public_suffix_list.rs` states a revision and a digest. Neither its header nor `NOTICE` nor
  the generator has a date. The upstream file in the repository carries none, so the generator
  cannot add one.
- `reference/releasing.md` says "Bring the dependencies up to date if they should be". It
  mentions neither the suffix list nor `webpki-root-certs`. The caret requirement also lets a
  dependent keep an old bundle.

So a release can go out with a list of any age, and nobody is told.

The way to refresh has a trap. The documented command pipes the current list. The generator
knows a revision only from `KNOWN_REVISIONS`, by digest, so a new list gives a table without a
revision line, and the operator has to find the commit by hand, add it to the script, and
generate again. The test then demands `NOTICE` as well. That is one value in three hand-kept
places, held together by `provenance_agrees_with_notice_and_generator`.

Repair: let the script fetch by commit, take revision and commit date as arguments, write
both to the header, and rewrite the `NOTICE` lines. `KNOWN_REVISIONS` can then go. Add both
tables to the release procedure.

Enforce: yes. `scripts/check_release.py` can fail if the recorded date is older than a chosen
number of days, and compare the locked `webpki-root-certs` with the newest one in the index.
An ordinary gate should not depend on the calendar.

### 9. A hand edit of the suffix table passes the gate

The table says "@generated, do not edit". The only check of its contents is `--check` with an
input that is not vendored, which no script or workflow calls. The unit tests check that the
arrays are sorted and that the header agrees with `NOTICE`. A rule removed by hand, or lost in
a merge, is not noticed.

Enforce: yes. Have the generator write the SHA-256 of the data below the header, and let the
existing test recompute it. The crate has `sha256`.

### 10. The date on which the default issuer policy has to change is only prose

`IssuerPolicy::accept_p256()` is the default. The rustdoc in `issuers.rs` and
`docs/tls-trust.md` both say that Chrome and Firefox stop accepting P-256 authorities on
2027-03-15 and that the default "will change". That is less than three months away. No open
item in `notes/todo.md` names it. I did not look in `bz`.

The date is spelled twice, and `docs/tls-trust.md` adds "defaults to ... in `0.0.1`", a version
number that will go stale.

Enforce: partly. The release check could refuse a release after that date while the default
still accepts. When to change it is a decision.

### 11. The budgets of trust have several homes

- `x509/limits.rs`: the path and parse limits.
- `tls/limits.rs`: calls itself "every bound the TLS engines and drivers place on what a peer
  may send".
- `tls/pki/revocation.rs`: `STAPLE_MAX_AGE`, 24 hours.
- `system/windows.rs`: `REVOCATION_MILLIS`, 5 seconds.
- `roots.rs`: `MAX_HASHED_FILE_BYTES`, declared inside a function.

The textlint `tls-limits-owner` covers `conn/` and a few files, and leaves out `tls/pki`,
`roots.rs` and `system/`. Somebody who asks what can be tuned about trust finds no list. The
guide lists the search budgets but leaves out the policy tree (1000 nodes), the entries of a
policy extension (256) and the attributes of an RDN (8), each of which can refuse a chain.

Two of these numbers are related and nothing says so to the compiler.
`VERIFY_LIMITS.certificate_bytes` and `MAX_HANDSHAKE_REASSEMBLY` are both `128 * 1024`. The
first can only bind outside a handshake, and `chain_bytes` of 512 KiB is never reached in one.

Repair: one module for trust with every bound and its relations. Generate the section of the
guide from it, or check the numbers against it by a test.

Enforce: extend the paths of `tls-limits-owner`, plus `const _: () = assert!(..)` for the
relations, as `tls/limits.rs` does already.

### 12. The five seconds for revocation on Windows cannot be changed or seen

`REVOCATION_MILLIS` is a private constant. A caller with a handshake limit of two seconds
cannot lower it, and one behind a slow proxy cannot raise it. `CertGetCertificateChain` cannot be
interrupted, so this is the only bound on that wait. The rustdoc of `SystemTrust` says
"an accumulated timeout" without the value. Only the guide gives it, as a second copy.

macOS has no such bound at all: `SecTrustEvaluateWithError` may fetch intermediates for as long
as it likes. The rustdoc says it "can block" and gives no duration.

Repair: a setting on `SystemTrust` with this default.

Enforce: no, beyond having one constant that the docs link to.

### 13. How the two variables are resolved has no test, since the environment cannot be handed in

`native::Sources::from_env` reads `std::env::var_os` directly. The rules in it decide whom a
process trusts:

- an empty variable counts as not set;
- each variable replaces only its own half of the sources;
- a value of `SSL_CERT_DIR` with only empty entries (`:`) counts as set and names no directory.

The first and third differ: `SSL_CERT_DIR=` gives the usual directories and `SSL_CERT_DIR=:`
gives none. `listed_dirs` is tested, and `with_overrides` is, but not the step between. The
comments in `Sources` and the three public docs state the rules in prose.

Repair: `Sources::resolve(lookup: impl Fn(&str) -> Option<OsString>)`, with `from_env` as its
one caller. Decide whether `:` means "none" or "not set".

The variable names are also spelled in `RootsError`'s messages and in `from_env`. Constants
would do.

Enforce: by a test of the resolver, and a textlint that allows `"SSL_CERT_` in one place. The
current `test-environment-owners` rule knows only `STRAUMR_`.

### 14. A failed load of the roots is kept for the life of the policy

`TlsPolicy::configured_roots` in `crates/straumr-http/src/tls.rs` caches the result, "or its
error", for the policy and all its clones. An error that passes, such as too many open files at
the first connection, makes every later connection of that client fail until the process
restarts. It is documented and still an odd choice for a long-running client.

The default policy also loads at the first connection and not at startup, so a typo in
`SSL_CERT_FILE` shows only then. `TlsPolicy::configured()` exists for that and is optional.

Repair: cache only success, or try again after an error that is not `NotFound` or
`InvalidData`.

Enforce: by a test with a loader that fails once.

## Diagnostics

### 15. Installed roots that are left out are reported to nobody

| Source | What is left out is told by |
|---|---|
| `mozilla()` | a `Warn` event with a count |
| `add_webpki_roots` | the return value |
| `add_native_roots_reporting`, `_from` | the return value |
| `add_native_roots`, `native()`, `configured()` | nobody |
| `SystemTrust` | `skipped()`, which no code in the workspace calls outside a test |

The rows without an answer are the ones the default policy uses. If one certificate of the
bundle is broken, say the company's own CA, `configured()` succeeds without it, and what the
operator sees is `UnknownIssuer` at some server. A bundle of which one root out of 140 loads
counts as success too.

Files in a directory whose names are not `c_rehash` names are not even in the report:
`names.retain(..hashed)` drops them silently. Somebody who points `SSL_CERT_DIR` at a folder
with `corp-ca.pem` gets no hint.

Repair: an event `TlsInstalledRootsSkipped { count }` at the same level as the bundled one,
sent from `native::load`, and a skip reason for a named directory without any hashed file.
Events carry no paths by the rule of the diagnostics crate, so the count has to do, and the
report keeps the paths.

Enforce: a test with the observer. `#[must_use]` on `NativeRoots` and `WebpkiRoots` would catch
a caller that drops a report.

### 16. The same class of event is loud in one place and quiet or missing in another

- A bundled root that is unusable is `Warn`. An extra root of the caller that is unusable
  (`TlsExtraRootRejected`) is `Debug`, and is also returned as an error, so it is told twice.
- A refusal by Windows has an event with the policy code and the status bits. A refusal by
  macOS has none, although `macos_decide::verdict` holds the same kind of code.
- The checks after a platform's verdict (`system/path.rs`: weak algorithm, issuer policy,
  revoked by staple) report nothing. This is the case an operator most needs explained: the
  system accepts the server and we do not.
- The leaf checks before it (`verify::platform_leaf`) report nothing either.
- The built-in search reports `TlsPathVerificationFailed`. A name that does not match, and a
  stapled CRL that cannot be read, are decided after it in `conn/peer.rs` and give no event.

The last point leaves dead variants. `CertificateReason::diagnostic` is called only in
`search.rs`, on reasons that arise there. So `CertificateRejection::NameMismatch`, `StapledCrl`
and `Verifier` can never reach an observer.

Repair: one report, where the final `Error::Certificate` of a judgement is made
(`judge_server` and `judge_client`), whatever refused it. The events inside the search stay as
detail.

Enforce: once there is one place, a test that sends each kind of refusal through it.

### 17. Events about trust name no subject

- `TlsCrlSkipped(reason)` says why a list was skipped and not which. A store with thirty lists
  gives thirty equal lines. `CrlId` is at hand.
- `TlsPathVerificationFailed(reason)` has no position, though the `Fault` beside it does.
- No event of the search can be tied to a connection. In a process with many, the lines of two
  handshakes mix.
- One refused chain can give an event for each candidate edge, up to the 512 expansions.

Enforce: by the shape of the variants, once they have the fields.

### 18. A platform error says that memory ran out or that the caller erred, with one sentence

`PlatformError::operation` is a function name in most cases and a description in others ("the
server name as a wide string", "reading the path the system chose"). The accessor's rustdoc
says so. Since it is a `&'static str`, a caller can only compare text.

`wide()` and `filetime()` fail for inputs that belong to this side, a name or a clock, and
become "the system's certificate check failed at ...". The system was not asked.

Enforce: an enum for the operation, with the cases on our side as variants of their own.

## One rule, several implementations

### 19. Both platform verifiers begin with the same checks, already in another order

`windows::check` and `macos::Verifier::accepted_path` each check the size of the chain, that
the peer is a server, that there is a name, and that there is a time. `Platform::verify` in
`translate.rs` has checked the name before either.

They differ by now:

- Windows checks role, name, size, time. macOS checks size, role, name, time. So a chain that
  is too large on the wrong role gives different errors.
- Windows reports `TlsPlatformNameMissing`, macOS does not. `translate.rs` reports it as well,
  under a comment that says it cannot be reached.
- The bounds of the time differ: macOS takes years up to 9999, Windows what fits an `i64` of
  ticks.
- `supplied` is written out twice, word for word. The trait has a default that says `false`.

Repair: `Platform` builds a value with the chain, name, time and staples already checked, and
hands that to `PathVerifier`. The extras can live beside it, and `supplied` with them.

Enforce: by that type. A verifier that gets a `&ReferenceName` and a `&Time` cannot forget them.
The event can then be deleted.

### 20. "Is this a P-256 issuer" is asked in two ways

`issuers::is_p256` takes a key. `system/path.rs::refused_issuer` has its own `matches!` on
`AnyPublicKey::Ecdsa(key) if key.curve() == CurveId::P256`. The rule is mandatory from a known
date on, and the two verifiers have to agree on it.

`refused_issuer` also treats a key it cannot read as "not P-256" and passes it. That is safe
only because `judge` asks `refused_algorithm` first, which refuses such a key. The order is
kept by a chain of `or_else` and a comment about which reason says more, not about safety.

Repair: `IssuerPolicy::permits(key, anchor_sha256)` as the one method for both, and one pass
over the authorities that decodes each once and yields a key or a refusal. Today `Parts::of`
runs up to four times for a certificate.

Enforce: by the types, if the issuer rule can only be asked with a decoded key.

### 21. The policy for a platform's path is chosen in three places

`system/path.rs` names `SignaturePolicy::modern()` twice and `system/staples.rs` uses
`SignaturePolicy::default()`. They are the same now. `translate::Platform` holds the resolved
policy too, for telling a self-signed leaf. `check_trust` in `config.rs` refuses any policy
whose chains differ from the public ones, which is why the constant is right.

If the default ever changes, or the conflict rule is relaxed, the three part ways.

Repair: hand `Platform::policy` to `judge` and use nothing else there.

Enforce: by the signature.

### 22. PEM is split in `roots.rs`, beside the decoder

`native::add_file` has its own `BEGIN` and `END`, its own rule for where a block may start, and
then calls `der::pem_decode` for one block. `RootCertStore::add_pem` and `CrlStore::add_pem`
take exactly one block and refuse a document with two.

So nobody can load a bundle of private CAs from a string. The natural call,
`add_pem(bundle)`, fails with "the trust anchor is not a usable certificate", caused by a bare
PEM error. The tolerant reader exists and is out of reach unless the bundle is a file.

The hunt of `tls-x509` lists the scanners of markers (its item 22). From this side the wish is
a public `add_pem_bundle(&str) -> report`, on the one iterator over blocks that `add_file` would
use as well.

Enforce: a textlint on `-----BEGIN ` outside `der/pem.rs`.

### 23. How a certificate is shown by its fingerprint is written twice

`SkippedRoot`'s `Display` and the test `mozilla_bundle` both format a SHA-256 as hex by hand.
`RootCertStore::distrust_cert_sha256`, `distrust_spki_sha256` and
`IssuerPolicy::only_private_p256` take a bare `[u8; 32]`, so a hash of a key can be passed where
that of a certificate is meant. Both compile, and the wrong one silently distrusts nothing.

Repair: `CertSha256` and `SpkiSha256` with `Display` and `FromStr`.

Enforce: by those types.

### 24. The limit of 825 days on macOS is known to three test files

`crates/straumr-tls/tests/system.rs`, `system/tests.rs` and the tests of
`crates/straumr-http/src/tls.rs` each build "valid from yesterday for 90 days" and explain it
with macOS. `straumr-test-support` is the place for it. That crate would have to return plain
Unix seconds, so as not to depend on `straumr-tls`.

Enforce: no, short of review.

## Unbounded growth

### 25. A `CrlStore` can only grow, and growth ends in refusing everybody

`CrlStore` has `add`, `add_der` and `add_pem`, and nothing that replaces or removes. Unlike
`RootCertStore::add_anchor`, it takes the same list twice. The rustdoc says the store "is not
capped" since it comes from the application.

An application that refreshes its lists by adding the newest one to a store it keeps, as the
API suggests, has this problem:

- Old lists fail on their date before the signature check, so they cost little.
- Lists that overlap in time, or that were added twice, each cost one of the 64 signature
  checks, for each issuer key.
- With more than about 60 current lists for one issuer the search ends in
  `Limit(Signatures)`, which is final. Every peer below that issuer is refused.

The tests in `issuers.rs` rely on that effect: they add 62 copies of one list. A stapled CRL
equal to a configured one is also paid for twice (`merged_with`).

Repair: keep, for each issuer, at most the lists that are not byte-equal, and add
`replace(crl)` or `retain`. By RFC 5280 a higher `cRLNumber` from the same issuer and scope
supersedes a lower one, but the number is not authenticated until the signature is checked, so
dropping by number has to wait until then or be the caller's explicit choice.

Enforce: a test that adding a list twice leaves `len()` as it was.

### 26. A bundle is read whole, whatever its size

`native::load` reads the bundle with `std::fs::read`. A file in a hashed directory is checked
to be a regular file and capped at 1 MiB. The bundle has neither rule: `SSL_CERT_FILE` at a
device or a pipe reads without end or waits for ever, and the number of files in a directory
is not capped either. The operator is trusted here, so this is about a typo and not an attack.
The two readers simply differ.

`read_hashed_file` asks `metadata(path)` and then opens the path again. A swap between the two
gets past the check. Open first and ask the handle.

Enforce: `std::fs::read` can go on the `disallowed_methods` list for this crate's production
code, with one capped reader.

## Errors

### 27. What a stapled response could not tell is lost on a platform path

`staples::says_revoked` gives `false` if the certificate, the issuer or the response cannot be
parsed, if the signature fails and if the response is stale. The module says that "whatever
cannot be verified is left to the platform", which is a decision. But the built-in verifier
refuses a peer for the same response, and nobody can see that ours was skipped. One case is
ours alone: an issuer that Windows accepts and `Certificate::from_der` does not, for some
detail of encoding, switches off the check that this module exists for.

`path.rs` avoids this by reading only the parts it needs. `staples.rs` could use
`check_for_cert_with_issuer_info`, which needs only the name and the key of the issuer.

Enforce: return `Checked | Unverifiable(reason)` in place of `bool`, and report the second.

### 28. Two branches in the CRL check say what cannot happen

`check_revocation` maps an unreadable `nextUpdate` or `thisUpdate` to "undetermined" with `?`,
which leaves the loop at once. All other faults of a list `continue` to the next. If the
branch could be reached, one bad list would hide another that revokes.

It cannot: `CertificateRevocationList::from_der` reads both times on its way to the
extensions. So the branches are dead, and read as if the policy were different here. The same
goes for the errors of `signature_algorithm` and `crl_number` in part.

Repair: keep both times, the algorithm and the number in the parsed value. The accessors then
do not fail, and the list is not parsed again for each certificate of each handshake.

Enforce: by those signatures.

### 29. The message about Windows is chosen by `cfg!(windows)` and the rule by `cfg!(unix)`

`FILES` and `DIRS` are empty wherever the target is not Unix. `RootsError::NotInstalled`
explains itself only on Windows. On another target without known places, such as wasm, it says
"no root certificate bundle or directory installed", as if one could be. `configured()` has a
third sentence for the same fact. One predicate, "this platform has no known places", would
serve all three.

Enforce: by a constant, with `cfg!` nowhere else in the file.

## Code that carries no weight

### 30. Production never has a policy requirement, and tests run another verifier

`pki/policy.rs` begins: "used to decide whether a validated certification path satisfies a
caller-supplied policy requirement." No caller can supply one. `PolicyOptions` is
`#[cfg(test)]`. Outside tests `PolicyState::new` fixes the four inputs at "no requirement", and
`user_set` is always `None`, so most of `has_acceptable_policy` is unreachable.

The machinery itself is needed, since a CA can demand a policy. The user set is not.
Worse for confidence, `Verifier` and `PolicyState::new` have an extra field and an extra
argument under `cfg(test)`. What the unit tests exercise is not what ships.

Repair: decide. Either offer the inputs in `CertificatePolicy`, which some closed networks
need, or drop the user set and test with constraints in certificates alone.

Enforce: a textlint against `#[cfg(test)]` on a parameter or a field in `tls/pki`.
`CheckTime::Skip` is a third switch of the kind: it turns off validity checks and exists only
in tests.

### 31. Blanket `allow`s in `pki/mod.rs` that nothing needs

Four `#[allow(unused_imports)]` sit on `CrlStore`, `RootCertStore`, `MAX_CERTIFICATE_ENTRIES`
and the helpers from `verify`. All are used: the first two are public API, the third in
`codec/certificate.rs`, the last in `conn/peer.rs`, `translate.rs` and `config.rs`.
`docs/lints.md` asks for `expect` with a reason.

Enforce: widen `tls-no-allow-dead-code` to `unused_imports`, or deny
`clippy::allow_attributes` where modules do not need the documented exception.

### 32. Comments that describe something else

- `identity.rs`: the comment on `wildcard_over_public_suffix_matches_nothing` begins with the
  text of another test, about `inet_aton` forms and empty labels. That one now has none.
- `identity.rs`: several comments speak of a "CN matcher". The common name authenticates
  nothing any more.
- `roots.rs`: `Sources::first_file_only` says "the first that exists". The code takes the first
  that can be read, and the test for unreadable places depends on it.
- `roots.rs`: the rustdoc promises to load "the way OpenSSL and Go find them" and then only
  files with hashed names. As far as I remember, Go reads every file of the directory. I have
  not checked it against its source. The guide repeats the claim.
- "PKI-3" in the tests of `policy.rs` and "MEDIUM:" in those of `identity.rs` are labels from
  some list of findings that the reader does not have.

Enforce: only the labels, by a textlint.

## Tests and their environment

### 33. The comparison with x509-limbo runs only if somebody remembers

`docs/security.md` names the corpus as evidence. `compare_limbo` is `#[ignore]`, no workflow
runs it, and `reference/releasing.md` does not mention it. The 36 pinned divergences and 16
pinned refusals can go stale without a sign.

The revision is in `NOTICE` and in `docs/test-environment.md`, and the SHA-256 in the latter
alone. The test does not check what it is given, so another revision of the corpus shows up as
"unexpected" cases rather than as the wrong file.

Repair: the test holds the digest and compares it first. A workflow fetches the file by commit
and runs it, or the release procedure has the step.

Enforce: yes, by the workflow, and a test that the revision in `NOTICE` and in the doc agree, as
for the suffix list.

### 34. Test variables outside the owner

`LIMBO_JSON`, `SURVEY_HOSTS` and `SURVEY_GROUPS` are read straight from the environment in
`crates/straumr-tls/tests/limbo.rs` and `pki.rs`. The table in `docs/test-environment.md` has
none of them; the text below mentions the first, and the other two are nowhere but in the
`#[ignore]` reason and a comment. The textlint `test-environment-owners` misses them, since they
lack the `STRAUMR_` prefix.

`survey` unwraps `SURVEY_HOSTS`, so a forgotten variable panics with `NotPresent` and no hint.

Enforce: name them `STRAUMR_...`, and the rule applies.

### 35. Tests that take the host as it is

- `native_bundle` reads the machine's bundle and the developer's `SSL_CERT_FILE`. It passes
  with nothing checked if there is no bundle, and fails for a wrong variable in the shell.
- `system_trust_replaces_roots`, `tests/system.rs` and the tests of HTTP, proxy and WebSocket
  that call `SystemTrust::new().unwrap()` need an installed bundle on Linux. A minimal container
  fails them with "no root certificate bundle". `docs/test-environment.md` lists the programs the
  tests need and not this.
- `system_public_hosts` and `pki_public_hosts` are ignored by default, which is right.

Repair: tests that are not about the machine use `from_sources` with a scratch bundle.

Enforce: a textlint on `SystemTrust::new()` in tests, with the few that mean it marked.

### 36. Windows and macOS decisions are tested here against codes typed by hand

This is mostly done well: `decide.rs` compares its codes with `windows-sys` at compile time.
`macos_decide.rs` cannot, as there are no bindings, and all its `OSStatus` values, the
encoding `0x0800_0100`, the seconds from 1970 to 2001 and the last second of year 9999 are
literals, the last three without a name. A wrong one turns "revoked" into an unnamed code.

The keys that `SecTrustCopyExceptions` uses ("SHA1Digest", "SSLHostname" and so on) are Apple's
undocumented ones. If a release of macOS renames one, the exemption of the name starts to
refuse and an unknown issuer loses its reason. Both fail closed. Only the macOS workflow, started
by hand, would show it.

Enforce: a macOS-only test that asks `SecCopyErrorMessageString` for each code and compares the
symbolic text. Name the three literals; the year 9999 belongs in `x509/time.rs`, which has the
same number in a test.

## Looked for and not found

- **Aborts on a peer's input.** The `expect`s and indexing in production code of the scope rest
  on checks beside them. The one `debug_assert!(false)`, for an explained path that holds, falls
  through to the refusal in a release build.
- **Shared mutable state.** The stores are values behind `Arc` with copy on write. The one
  static is a `OnceLock` in `mozilla()`, and it reports outside the initialiser.
- **The clock.** Every judgement takes its time from the handshake. `verification_time` is the
  only place that asks the configured clock, and it fails closed without one. Windows and macOS
  are given the same instant.
- **Personal data.** Errors and events of the scope hold no name, path or subject. Paths are in
  `Skipped`, on purpose, and the reason is documented there.
- **A second reader of `SSL_CERT_FILE` or `SSL_CERT_DIR`.** `roots.rs` is the only one in the
  workspace. The other crates all go through `RootCertStore` or `SystemTrust`.
- **Writes outside the places it owns.** The scope writes no files.
