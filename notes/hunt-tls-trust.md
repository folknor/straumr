# Design reading: `tls-trust`

Scope: in `crates/straumr-tls/src` the modules `tls/pki/`, `tls/trust.rs`, `roots.rs` with `roots/`, and
`system/`, and in `crates/straumr-tls/tests` the files `limbo*`, `pki*`, `system.rs` and
`abandoned_checks.rs`. I followed questions into `tls/conn/peer*`, `tls/config*`, `tls/refusal.rs`,
`tls/opts.rs`, `tls/shown.rs`, `x509/`, `signature_registry/`, `straumr-diagnostics` and `straumr-proxy`.

This was read, not run. Nothing was built or tested. Of the larger test files (`verify/tests*`,
`policy/tests*`, `name_constraints/tests*`, `revocation/*tests.rs`, `roots/native/tests.rs`,
`system/tests/{issuers,verdicts}.rs`) I read parts, or only the list of test names. Paths below are relative
to `crates/straumr-tls/src` unless they start with `crates/` or `tests/`.

## Summary

The checks are sound where I followed them. I found no wrong accept. What is wrong is mostly about shape:

1. **There is no single "question about a server".** Name, name check, time, staples and role travel as
   options and flags. Five places unwrap them again and do not agree on the error (B1).
2. **"What must hold of a leaf" and "what must hold of a link" are each answered in several places**: search,
   platform path, unchecked mode. They already differ (B2, B3).
3. **`x509`, `signature_registry`, `tls::pki` and `tls` depend on each other in a circle.** The PKI is a layer
   of its own that is not cut out. I recommend a big move: a `straumr-pki` crate (C1).
4. **`IssuerPolicy` and `SignaturePolicy` are one decision kept in two values.** They are re-validated at every
   use, with an `assert!` in each handshake (B4).
5. **`roots.rs` is four modules in one file**, its report type can represent states that cannot happen, and it
   carries 42 lines that name the `system-trust` feature, nearly all of them `cfg` attributes (A5, C4).
6. **Indices, digests and booleans** are raw almost everywhere inside, although typed ones exist at the edge (A1
   to A4).

Defects that can be fixed on their own are in section D. The ones an operator or a user would notice:

- D1: adding an unrelated CA to a store can make a pinned server fail.
- D2: a revocation that has been shown is reported as "work limit" when the signature allowance runs out.
- D3: diagnostics call a certificate that is not yet valid `Expired`.
- D4: CRL admission differs by the method used to add the list.

---

## A. Facts that should be types

### A1. Positions: seven index spaces, all `usize`

`ChainIndex`, `OcspIndex` and `CrlIndex` exist in `straumr-diagnostics/src/ids.rs`. The public
`CertificateError` uses the first two. Inside, everything is `usize`, and the conversion happens only in
`From<Fault> for CertificateError` (`tls/refusal.rs`).

| Meaning | Where it is a bare `usize` |
|---|---|
| entry in the peer's chain | `Fault::position`, `Staple::first`, `Occurrence::first`, `Presentation::first_sent`, `IssuerView::position`, the `position` parameter of `check_revocation` |
| entry whose OCSP response it is | `Fault::ocsp_position`, `Staple::entry`, `StapleVerdict::entry`, `StapleChecks::check(entry, ..)` |
| certificate inside an OCSP response | `StapleVerdict::signer: Option<usize>`, where `None` means "the issuer" |
| height on a platform's path | `CandidateId::Platform(usize)`, the closure `identity(height)` in `verify_chosen` |
| extra root | `TlsSystemDetail::SettingsPresent::index` and `SettingsFailed::index` |
| issuer, numbered within one search | `issuer: usize` in `TlsPathRejected`, `TlsCrlSkipped`, `TlsStapleSkipped` |
| PEM block | `SkippedPem::index`, `PemCrls::skipped`, `Skipped::index` (see B8) |

These are adjacent and can be swapped without a compile error:

- `Fault::stapled(reason, position, entry)`
- `SignatureWork::staple_skipped(entry, child_index, ..)`
- `Trail::staple_skipped(index, child_index, ..)`
- `authenticate_staple(entry, signer: Option<usize>, ..)`

In one enum, `TlsSystemDetail`, the field `index` means a chain entry in `IntermediateOmitted` and an extra root
in `SettingsPresent`.

*Proposal.* Use `ChainIndex` and `OcspIndex` from `Presentation::new` onwards, so only that constructor mints
them. Give the events the same types, plus `ExtraRootIndex` and `IssuerOrdinal`. Replace `signer: Option<usize>`
by `CandidateSigner` or a key derived from it.

Related: `system/windows/decision.rs` has its own `ChainIndex`, which means "which simple chain in the
`CERT_CHAIN_CONTEXT`". `windows/binding.rs` uses it (`decide::Refusal::place`) in the same functions as
`crate::tls::ChainIndex`. Rename it `SimpleChain`.

### A2. Digests can be minted without saying of what

`CertSha256(pub [u8; 32])` and `SpkiSha256(pub [u8; 32])` (`roots.rs`) have public fields and no constructor from
the thing they digest. So `CertSha256(sha256(x))` is written out in `store.rs` (twice), `presentation.rs`,
`system/machine.rs`, `system/path.rs` and `roots.rs`, and any `x` compiles. A user has to do the same for
`distrust_cert_sha256` or `IssuerPolicy::only_private_p256`, and `Certificate::sha256_thumbprint` returns
`[u8; 32]`.

`SpkiSha256` also has two meanings:

- the digest of the SPKI *as encoded* (`check_distrust_spki`, `Pair::issuer_digest`),
- the digest of the *canonical re-encoding* (`IssuerKey::canonical_spki`, `KeyId`).

`check_distrust_spki` depends on the difference, and only comments say so.

`Trail::issuers: Vec<[u8; 32]>` (`judgement.rs`) takes certificate fingerprints from `SearchDetail` and SPKI
digests from `staple_skipped`, and hands out one numbering for both. They do not collide today, because a
platform search emits only the second kind. Nothing enforces that.

*Proposal.* Add `CertSha256::of_der`, `SpkiSha256::of_der` and `from_bytes`, and make the fields private.
`Certificate::fingerprint()` should return `CertSha256`. Make `KeyId` the digest of a canonical key and not a
wrapper around `SpkiSha256`. Let `Trail` key on an enum.

### A3. Booleans that stand for a role

- **`exact: bool` and `self_issued: bool`** in `TrustAnchor::grant(exact, self_issued)`, and `allows_extra(exact)`,
  which hard-codes `self_issued = true` because "platform extras are checked on admission". That check belongs in
  a type. Better still, the question should not reach the caller. If the leaf *is* the anchor, `self_issued` is a
  property of the anchor. Decide it in `TrustAnchor::new` and store one of `Issuer`, `IssuerAndPin`,
  `SelfIssuedPin`, `ExternalPin`. Then `grant` needs only "is this the leaf itself", `issues()` is a match, and
  `allows_extra` disappears.
- **`explains: bool`** in `Work::refuse` and `Fault::remember_search`. `Phase { Search, Explain }` exists. Every
  call of `refuse` in `search.rs` (six) turns it into a bool with `matches!(route.phase, Phase::Explain)`. Pass `Phase`.
- **`supplied: bool`** in `platform_leaf(der, name, check, supplied)`. The caller in `trust.rs` passes `false`
  with a comment. Pass a two-variant enum, or the matched `&Extra`.
- **`BoundIssuers { unrestricted: bool }`**, whose field `search_anchors` also reads directly (see B4).
- **`ClientAuth::new(roots, required: bool)`**, public. `Required` and `Optional` would say it at the call site.
- **`Server::import(index, separate_responses: bool, ..)`** and `response_forwarded: Option<bool>`, a tri-state
  whose three meanings are in a comment. Use `ResponseRoute { None, WithEntry, Separately }`.
- **`Report { chains: usize, length: usize, .. }`** in `windows/decision.rs`: two adjacent counts of different
  things. All that is asked is "one simple chain?" and "is the leaf also the end?".

### A4. The platform's code is typed in one place and lost in the other

`system/failure.rs` has `PlatformCode { Windows(u32), MacStatus(i32), MacEvaluation(isize), OtherDomain(isize) }`.
It is used only when a call *failed*. When the platform *refuses*, the code becomes
`CertificateReason::Verifier { code: Option<i64> }` (`pki/error.rs`), and `TlsSystemVerdict::MacOsRefused`
carries `Option<i64>` too. A caller who wants to branch has to know which OS produced the number, and
`with_reason` drops it wherever a closer reason is found. `CertificateReason::Verifier` should carry
`Option<PlatformCode>`.

In the same file, `PlatformOperation` lists CryptoAPI and Security.framework calls together with four things that
are no calls: `Length`, `ServerName`, `VerificationTime`, `ReadPath`. `PlatformError`'s `Display` already branches
on three of them. Better:

```rust
enum PlatformError {
    Call { call: PlatformCall, code: Option<PlatformCode> },
    /// We could not put the question.
    Input(UnaskableInput),
    /// The answer was not laid out as documented.
    Answer(UnreadableAnswer),
}
```

`macos/decision.rs` also has a bare `-67671` in the match of `verdict`, while every other code there has a name.
Because it has none, `status_codes_match_security_headers` does not check it. Trust-settings domains are bare
`u32` (`USER`, `ADMIN`, `SYSTEM`), in the event as well.

### A5. `NativeRoots` can say contradictory things

`roots.rs`, `NativeRoots`, has `accepted`, `loaded`, `rolled_back`, `stopped: Option<SkipReason>`, a private
`source_error: Option<(RootSetting, usize, Arc<io::Error>)>`, `summary` (which has `aborted: bool`) and `skipped`.
Only a few combinations occur:

- `source_error` is set only together with `stopped`, and it re-encodes the same reason as an `io::Error`.
- `aborted` equals `stopped.is_some()`.
- `rolled_back != 0` implies `stopped` and `accepted == 0`.

`outcome()` works the real state out by precedence, and `#[must_use]` tells callers to ask it.

`SkipReason` holds two vocabularies: why an *entry* was skipped (`Pem`, `Refused`, `TooLarge`, ...) and why the
*load* stopped (`LoadLimit`, `RequiredSource`). The second kind never appears in `skipped`.

*Proposal.*

```rust
enum RootLoad { Committed(LoadReport), RolledBack { why: LoadStop, report: LoadReport } }
enum LoadStop { Limit(RootLimit), Required(RootSetting), Unreadable { setting, ordinal, cause } }
```

with `SkipReason` for entries only. `outcome()` and most of `RootsError` then fall away.

### A6. Failures that lose their type on the way out

- **`CertificatePolicy::verify_server_chain`, `verify_server_path` and `verify_client_chain` return
  `tls::Error`.** Only `Error::Certificate` can come out: `verify_server` and `verify_client` produce nothing else,
  and name and time are parameters. The limbo harness has a `Verification::Failed(Error)` arm for the impossible
  rest (`tests/limbo/run.rs`). Return `CertificateError`. Inside `pki`, return `Fault`.
- **`SystemTrust::new` and `with_extra_roots` return `io::Result`** with `ExtraRootError` or `RootsError` boxed in
  the payload, to be found by downcast. `RootCertStore::native` does the same, while its sibling
  `RootCertStore::configured` returns `RootsError`. Use a `SystemTrustError { Extra(..), Roots(..) }` and keep
  `From<..> for io::Error`.
- **`StoreError` is one enum for two stores.** A `RootCertStore` never returns `Crl`, and a `CrlStore` returns
  nothing else (it could return `CrlError` directly). Split it.
- **Acceptance says nothing.** The offline checks return `()`. Which anchor the path ended at, and whether any
  revocation evidence was consulted, is known in `PathState` and thrown away. An operator who asks "did my CRL
  count?" can learn it only from a refusal.

### A7. Staples as a parallel list

`Stapled::ocsp: &[Option<Vec<u8>>]` is matched to the chain by position and may be shorter.
`ServerCertificates` keeps the same pair of lists, and `Presentation::new` checks that the second is not longer.
If it is, the answer is `CertificateReason::Limit(PathLimit::CertificateCount)`: a programming error reported as
the peer sending too many certificates. One list of `Entry { der, response }` cannot get out of step.
`CertificateList` (`tls/codec/certificate.rs`) already reads the message that way and then takes it apart.

`CertChain` ("nonempty") is taken apart to `&[Vec<u8>]` before the verifier, so `check_chain_size` tests for
emptiness again. Let `Presentation::new` take entries that are nonempty and within the limits, and have the
public offline functions build one.

### A8. Smaller ones

- `SearchDetail::PathRejected { issuer: [u8; 32], anchor: bool }` could take the `Issuer` it came from.
- `Work::edges` and `Work::refused`, and `SignatureWork::crls`, are `Vec`s of tuples searched linearly. They are
  small maps with a compound key.
- `CandidateId::at_height(height, presented)` is called as `at_height(index, Some(index))` in `search`, where the
  first argument is ignored. Two constructors would say what is meant.
- `CaRole` has the variants `Leaf` and `OcspResponder`. It is a certificate's role, not a CA's: `CertRole`.

---

## B. Decisions made in more than one place

### B1. "What is this server to be judged as, and can it be judged at all?"

The facts are: role, name, whether the name counts, time. They leave the engine as `PeerRole::Server(ServerEvidence
{ name: Option, check, verification, stapled, time: Option })` and are unwrapped by:

| Site | Name missing | Time missing | Not a server |
|---|---|---|---|
| `Connection::client` (`tls/connection/mod.rs`) | `MissingServerName` | - | - |
| `server_verdict` (`tls/conn/peer/evaluate.rs`) | `MissingServerName` | `NoVerificationTime` | - |
| `PeerCertificates::verify_with` (`tls/config/evidence.rs`) | same | same | branches |
| `Platform::verify`, `Opaque` arm (`tls/trust.rs`) | same, then wrapped | not looked at | `InappropriateState` |
| `Server::of` (`system/machine.rs`) | same, then wrapped | same, then wrapped | `InappropriateState` |

They disagree in what a caller sees. Without a clock, the built-in verification fails with
`Error::NoVerificationTime`. Under `SystemTrust` on Windows and macOS the same configuration fault goes through
`From<Error> for VerifierError` and arrives as `Error::VerifierUnavailable` with the real error as its source.
So the same program matches different variants on Linux and on Windows. The test
`without_a_clock_no_certificate_is_blamed` fixes that behaviour for verifiers of the caller's, where it is
reasonable. For the system's own verifier it is an accident of using the same trait.

*Cause.* `VerificationPlan` (`trust.rs`) is a proper enum, and `server_verdict` never matches it. It asks
`roots()`, `verifier()`, `names()` and `established()`, which flatten it to options. The crate's own platform
adapter (`struct Platform`) then has to implement the public `CertificateVerifier` trait and recover the facts
from `PeerCertificates`.

*Owner.* One `match` in `server_verdict`:

```rust
match &common.verification {
    Builtin { rules, name, extra } => ..,
    System  { machine, rules, name } => ..,   // no trait, no Option
    Opaque  { verifier, name } => ..,
    Unchecked { extra } => ..,
}
```

over a `ServerQuestion { entries, name: NameRule, time: &Time, judgement }` made once. With
`NameRule { Match(&ReferenceName), Exempt(&ReferenceName) }`, the pair (`name`, `NameCheck`) and
`ServerIdentityCheck` (which spells "no name" both as `PathOnly` and as `Named(_, Exempt)`) go away. So does the
unused `_issuers` parameter of `VerificationPlan::compile`. `ServerAuth` and `VerificationPlan` have the same
three cases, each with its own `roots()` and names accessor. After this only one is needed, plus the compiled rules.

### B2. "What must hold of a leaf, whoever judges its path?"

The header of `verify.rs` says `check_leaf_profile` is that. It is one part of the answer. The whole answer is
assembled three times:

| Check | Built-in: `candidate` + `check_leaf_profile` | Platform: `platform_leaf` | Unchecked and platform: `leaf_key` in `evaluate.rs` |
|---|---|---|---|
| decode, key usage forbidden for the key | yes | yes | yes |
| key admitted for `Use::Handshake` | yes | no (`leaf_key` does it) | yes |
| critical extensions, profile | yes | yes | no |
| **serial number positive** | **yes** | **no** | no |
| distrust list, validity | yes | the platform's | no |
| CA only as exact anchor | `start` | inline | no |
| name | after the path | before the path | no |

They already differ: a leaf with serial number zero is `InvalidSerial` in the built-in verification. On a path that
the machine trusts by itself nothing here refuses it. On a path to a *supplied* root on the same machine it is
refused again, since `verify_chosen` goes through `candidate`.

`platform_and_builtin_leaf_profiles_agree` in `verify/tests.rs` is a test that holds the copies in step. It covers
the profile and not the serial number, so it does not show the difference.

The leaf is also strictly decoded twice before the platform is asked (`leaf_key`, `platform_leaf`), and a third time
after it: in `verify_chosen` if it accepted for a supplied root, or in `Platform::explained` if it knows no issuer.

*Owner.* A `JudgedLeaf<'a>` made in one constructor in `pki`, with a parameter for what somebody else decides
(validity, distrust), used by the search, by `verify_chosen` and by the platform adapters. Whether serial zero
counts on a machine path is then a visible choice.

### B3. "Does this link between two certificates count?"

Two answers in `signature_registry/mod.rs`: `check_chain_signature` for links that we verify, and
`check_verified_link` for links that a platform verified. A test in `system/path.rs`
(`shake_signatures_count_under_a_plain_rsa_key_alone`) asserts that they *disagree* about SHAKE signatures under a
PSS-only key.

The outcome is translated to a reason twice as well: in `Verifier::check_edge` (`search.rs`) and in
`refused_signature` (`system/path.rs`). These differ in whom they blame:

- `check_edge` lays `DisallowedKey` to the *issuer*.
- `refused_path` hands every reason from `refused_signature` to the *child* (`about(server, reason, der)`).

I see no way to reach this today: it takes an admitted key whose modulus has no room for the signature, and a
platform verifier requires the public profile with its 2048 bits. Only that distant condition keeps the two in step.
A difference that can be reached: an issuer key that cannot be parsed is `Malformed` or `RejectedIssuerCandidate`
in one and `DisallowedKey` in the other. The documentation of `CertificateReason::DisallowedKey` admits that.

*Proposal.* On a machine path, verify the links. All certificates are there, their number is bounded, and
`verify_chosen` already does it for supplied roots. A link we cannot verify is refused today anyway, as
`UnsupportedAlgorithm`. Then `check_verified_link` and `refused_signature` go, and one function answers
"admit and verify this edge" with the position included. If the cost is not wanted, make "can this key make this
signature" a step of its own that both callers share.

### B4. "May an issuer have a P-256 key?"

`SignaturePolicy` and `IssuerPolicy` both answer it, so they have to be reconciled. `IssuerPolicy::resolve` does
that, and is called from `Requested::resolved_issuers`, `CertificatePolicy::with_signature_policy`,
`with_issuer_policy`, in an `assert!` in `CertificatePolicy::configured`, and in an `assert!` in
`Trust::resolved`. The last runs in **every handshake**. `lib.rs` denies `clippy::panic`, `unwrap` and `expect` in
`tls` so that nothing panics there, and a plain `assert!` passes that lint.

The rule itself is a three-variant enum that is asked through six predicates: `below`, `needs_exception`,
`restricts`, `refuses_p256_always`, `permits_p256_below`, `BoundIssuers::refuses`. `search_anchors` also reads the
field `unrestricted`. `plan.rs` and `config.rs` use two more of them.

*Owner.* A `ChainRules { signatures, issuers }` whose constructor resolves the pair, once. `EngineCommon`,
`CertificatePolicy`, `Trust`, `Verifier`, `VerificationPlan` and `Machine::verify` carry that one value in place of
two that have to agree. Both asserts vanish. The issuer rule becomes `rules.issuer(anchor) -> IssuerRule` with one
method.

### B5. "Is this certificate one of ours, exactly?"

"The leaf is the pinned anchor" is computed as:

- a closure `exact` in `search_anchors` (`child.id == leaf.id` and equal fingerprints),
- again in `try_anchor`,
- `path.len() == 1` in `verify_chosen`,
- `Machine::is_extra_leaf` (digest map, then DER),
- `report.length == 1` in `windows::decision::verdict`,
- `extra.der == leaf` in `macos::decision::anchors`.

"The path ends at this extra root" is a DER comparison in both `decision.rs` files and a digest comparison in
`Presentation::supplied`.

They agree, since each works on the same bytes. The owner should be an `Extras` collection in `system/extra.rs`
that has the list and its digest index (now a parallel `BTreeMap` in `Machine`) and offers `exact(der)` and
`ending(path) -> Option<&Extra>`. For the search it is the `grant` of A3.

### B6. "Is this evidence current, and may undated evidence vouch?"

| | CRL (`check_revocation`) | OCSP (`check_current` in `x509/ocsp/verify.rs`) |
|---|---|---|
| at exactly `nextUpdate` | current (`Time::current_through`, inclusive) | stale (`Bound::Excluded`) |
| without `nextUpdate` | revokes, never vouches | vouches for 24 hours |

Both are documented, each in its own file. Nothing puts them side by side, and the difference at the last second is
not explained. `Window` (`x509/time.rs`) is the shared mechanism, and the policy should be next to it: one
`EvidenceWindow` with a rule for undated evidence per kind.

The question is asked a third time for the server's own configuration (`StapledCrl::is_dated` in
`ServerIdentity::stapled_crl`).

### B7. "Which CRLs may enter a store?"

`CrlStore::refresh` requires `check_admission` (a readable algorithm and a number). `add_der`, `add_pem`,
`add_all_pem` and `add` do not. `StapledCrl::from_der` says that it is "what admits a staple", but its other caller,
`ServerIdentity::stapled_crl`, adds `check_admission` and `is_dated` on top.

So the answers disagree today. See D4 for the effect. *Owner:* an `AdmittedList` type that is the only thing a
`CrlStore` holds, made by one function that states what is required. The undated case is then a property of the
value and not a second check.

### B8. "Which blocks of a PEM text count, and how are they numbered?"

Three loops: `RootCertStore::add_all_pem` and `file::decode`, both over `Certificates`, and
`CrlStore::add_all_pem` over `pem_blocks`. The numbers in the reports mean different things:

- `SkippedPem::index` and `Skipped::index` count *certificate blocks*.
- `PemCrls::skipped` counts *all blocks in the input*.

In a file with a certificate, a CRL and a broken CRL, "2" is the right number for the CRL store, and the same file
read for roots numbers differently. Blocks whose label cannot be read are an entry of the report for CRLs, and for
roots only the reason of a text with no certificate at all.

*Owner:* one iterator in `straumr-crypto`'s `der` (or `x509`), generic over the wanted label, that yields a typed
`BlockIndex`, with one report type.

### B9. "Is an unknown issuer really a self-signed server?"

`CertificateReason::can_explain_as_self_signed` (severity below `SelfSigned`: unknown issuer, invalid signature,
exact anchor required, rejected candidate) with the check at the end of `search_anchors`, and
`issuer_unknown` + `Platform::explained` in `trust.rs`.

They differ in the reasons they start from, which is partly forced. A visible gap: on macOS `errSecNotTrusted`
without a readable exception record gives `Verifier { code: Some(..) }` with the alert `UnknownCa`. `issuer_unknown`
accepts only `Verifier { code: None }`, so a self-signed server is reported as an opaque code there and as
`SelfSigned` everywhere else.

*Owner:* a function in `pki` that takes the leaf and a "could not find an issuer" outcome, used by both.

### B10. "How grave, whose fault, which alert, what name?" for a `CertificateReason`

Five exhaustive tables over the same 33 or so variants: `severity`, `concerns_one_certificate`, `Display`,
`diagnostic` (all `pki/error.rs`) and the alert (`tls/refusal.rs`), plus `source`. A sixth is in the limbo harness
(`is_no_answer`: is this a verdict on the certificate, or did the verifier give up?), and that one has a wildcard.

The compiler forces an answer in the five, so this is not a hidden drift. But the class of a reason
("no issuer", "rejected candidate", "path fault", "evidence", "revoked", "gave up") is the real decision, and it is
encoded as a `u8` whose order is compared. A `ReasonClass` enum with the order derived from it, and `gave_up()` as
public API, would carry most of the tables. Callers want the last one: "retry with a larger limit" and
"refused" are different actions.

The order is also decided separately in `system/path.rs`: revocation, then key, then signature, then P-256 issuer,
by control flow. And `StapleRejection` is a second, finer vocabulary for bad staples than the one the built-in
verification has: a stale response is `NotCurrent` when a machine path passes over it, and only `OcspCheck` when the
built-in verification *refuses the server* for it. The more serious event says less.

### B11. "Is the pool of certificates within limits?"

`Collection` is the shared meter, which is good. The loop around it is written in `check_chain_size`,
`Presentation::supplied`, `check_path_size` (`system/path.rs`), `Path::certificates` (Windows), `evaluated`
(macOS) and `CertificateList::decode`. Within one platform verification a path is metered when it is copied, again
in `MachinePath::new` or `supplied`, and for supplied roots again in `verify_chosen`.

These are re-checks of one answer and not a defect. They are there because the result is a `Vec<Vec<u8>>` that
forgets it was checked. Let `Collection` *build* the list (`push(der)` and `finish() -> BoundedPath`). The bindings
then return `BoundedPath`, and the later loops go.

### B12. "Where does the registry's part of a domain end?" without the list

With the `public-suffix` feature, `registry_suffix` answers for both users. Without it there are two answers: the
last label (`public_suffix.rs`), and "at least three labels" (`domains` in `crates/straumr-proxy/src/pac/wpad.rs`).

The proxy decides by its *own* feature flag (`cfg!(feature = "public-suffix")`). If another crate enables
`straumr-tls/public-suffix` and the proxy's flag is off, the list is compiled in and the proxy still uses the
heuristic. The two uses are security boundaries of the same kind.

*Owner:* `registry_suffix` should say how it knows (`Listed(&str)` or `Implicit(&str)`), and callers decide what an
implicit answer is worth. See also C3.

### B13. Whether to ask for OCSP, and whether a response can be judged

`ClientCommon::requests_ocsp` decides by the *store* (`RootCertStore::has_issuer`). `check_completed` decides by
the *path* (`Grant::ExternalPin`). This is where D1 comes from.

---

## C. Structure

### C1. The PKI is a layer and should be a crate

The module edges go in circles:

- `x509/ocsp/verify.rs` and `x509/cert` tests use `tls::pki::profile::CaRole`, and `profile.rs` has an
  `impl CaStatus` for the `x509` type.
- `x509/signed.rs`, `SignatureBudget::new`, reads `tls::pki::limits::VERIFY_LIMITS`.
- `x509/limits.rs` holds `DETAILS` (diagnostics of the path search), `ROOT_LOAD_*`, `EXTRA_ROOTS` and
  `REVOCATION_FETCH` (Windows), none of which is about parsing.
- `x509/partial.rs` exists for `system/` alone.
- `signature_registry` takes `SignatureScheme` from `tls::codec` and is used by `x509`.
- `tls/pki/verify.rs` takes `NameCheck` from `tls::config`, which re-exports it from `tls::trust`, which uses
  `tls::pki`.
- `tls/pki/store.rs` calls `crate::roots::imposed_names` through a function pointer in `Origin::BUNDLE`, and
  `roots.rs` calls `RootCertStore::admit` with `Origin::BUNDLE`.
- `tls/pki` returns `tls::Error`, `ConfigError` and `PolicySetting`.

Yet nothing in path validation needs TLS. `CertificatePolicy` is an offline API, and limbo tests it as one.

*Recommendation: a big move.* A crate `straumr-pki` with

```
names/       DnsName, ReferenceName, host comparison, public suffixes
x509/        documents (as now)
signature/   registry and policy, without TLS schemes
path/        profile, rules, presentation, search, judge, constraints, policies
revocation/  CRL store, OCSP evaluation, evidence windows
trust/       RootCertStore, distrust, anchors
roots/       bundle, PEM, installed files
system/      Windows and macOS
```

`straumr-tls` keeps `Trust`, `ClientAuth`, the mapping to alerts, the scheme code points and the handshake's use of
it all. What has to be cut:

1. `pki` returns its own refusal type, and `CertificateError` with its alert is built in `straumr-tls`.
2. `SignatureScheme` and `find_by_tls_scheme` stay in TLS, as a table over `AlgorithmId`.
3. `IssuerPolicy::resolve` gets its own error in place of `ConfigError`.
4. `NameCheck` moves down, as the `NameRule` of B1.

What this buys: the direction of dependencies is checked by the compiler, a certificate tool does not compile two
handshake engines, and the proxy no longer depends on a TLS crate for a list of suffixes. If a crate is too much
now, do the four cuts inside `straumr-tls` and move `pki`, `roots` and `system` beside `x509`. The cuts are most of
the value.

### C2. `search.rs` does five jobs

1300 lines: the state and budget of a search (`Work`, `SignatureWork`), RFC 5280 path state (`PathState`),
discovery (`Discovery`), the walk, and the judgement of a finished or foreign path (`start`, `step`, `check_edge`,
`check_completed`, `verify_chosen`).

The seam is already visible: `verify_chosen` uses `start`, `step` and `check_completed` without any searching. So
split into:

- `judge.rs`: "does this path hold", with `PathState`, edges, staples and issuer rule. The search and the platforms
  both use it.
- `search.rs`: which paths to try, in what order, within which bounds.
- `work.rs`: budgets and memo tables. `SignatureWork` is used by `revocation.rs` and `platform_staples.rs`, and
  `name_constraints.rs` takes the whole `Work` for one counter.

`search_anchors` is the hardest function in the scope. It finds paths, and when it fails it runs a second,
differently ordered search to find out *why* (`Phase::Explain`), because the first one leaves out what the issuer
policy forbids. In that phase `Outcome::Holds` "cannot happen" and is a `debug_assert!`. Split it into
`find_path(..) -> Result<Path, Findings>` and `explain(findings) -> Fault`, where the second cannot return an
accept by its type.

### C3. Public suffixes are owned by the wrong module

`registry_suffix` is public API of `tls::pki::identity`, included with `#[path]` twice, and used by
`straumr-proxy` for WPAD. It takes a `DnsName` and knows nothing of TLS. It and `ident.rs` belong together, in a
small crate or in the `names` module of C1. The MPL-licensed table would then also be isolated in one place.

### C4. `roots.rs` is four modules

It has: the fingerprint types, the limits Mozilla imposes (`imposed_names`), PEM loading, the bundled roots, and
*all* report and error types of the installed roots with their `Debug`, `Display` and `Error`. The code that fills
those reports is in `roots/native/`. That split is why 42 lines name the `system-trust` feature.

*Proposal.* `fingerprint.rs`, `bundle.rs` (webpki, `imposed_names`), `pem.rs`, and `installed/` with its reports,
the whole module gated once. `native.rs` starts with four items before its `use` lines, and `transaction.rs` calls
back into `load_with`, which calls `transaction::run`. Merging the budget, the reader and the transaction by
responsibility would remove both.

`RootCertStore` has inherent `impl` blocks in `store.rs` and `roots.rs`. The store therefore *knows* its sources
(`mozilla`, `native`, `configured`, `add_native_roots*`). Turn it around: a source loads *into* a store
(`MozillaRoots::load`, `RootPlan::load`), and the store knows only certificates and grants.

`Origin(fn(CertSha256) -> Option<NameConstraints>)` is a function pointer with two values. Make it
`enum Origin { Operator, Bundle }`.

### C5. The platform code: good seam, too many gates

The split into `binding.rs` (unsafe) and `decision.rs` (pure, tested on any host) is right, and so is
`PathVerifier`. What disturbs:

- **One condition is written out everywhere:** `all(feature = "system-trust", any(windows, target_os = "macos",
  test))` in `pki/mod.rs`, `verify.rs`, `search.rs`, `store.rs`, `presentation.rs`, `judgement.rs`, `trust.rs`,
  `x509/ocsp/verify.rs` and `signature_registry`. Put everything the platforms need from `pki` into one module
  `pki/platform.rs` (it would hold `platform_leaf`, `supplied_path`, `SuppliedPath`, `StapleChecks`, `Pair::platform`
  and the two `Judgement` methods) and gate that once.
- **`Extra` has fields that exist per platform**, and `Extra::from_input` contains `drop(der)` and
  `let _ = validity` to silence the others. `validity` serves only the check for an expired pin in
  `macos::decision::anchors`. That check looks redundant: if macOS accepts because of the pin, `verify_chosen`
  checks the leaf's validity at the same time. Without it the only change should be the reason, in the case that
  macOS refuses by itself. It needs a run on macOS to confirm.
- **`Backend::BuiltIn` and `Backend::Platform` in one `SystemTrust`:** on Linux it is a `RootCertStore` with a list
  of skipped files. `Trust::installed` exists only for it. Fine as public API, but it could be
  `Trust::roots(..)` directly.

### C6. State apart from behaviour

- `SubjectAltNames` is an `x509` type and its `verify_hostname` is implemented in `pki/identity.rs`. The same goes
  for `CaStatus::permits` in `profile.rs`. Both are methods on somebody else's type, and each is a rule of the
  verifier. Make them functions of the verifier, or move them down.
- `name_constraints.rs` holds `name_key`, `dn_rdns` and the string preparation of RFC 4518, which the CRL store uses
  too. That is comparison of distinguished names, and belongs with `x509::Name`. As it stands `crls.rs` depends on
  name constraints for no reason of its own.
- The comparison of hosts has three standards: `ReferenceName::parse` for the host of a mailbox,
  `ComparableHost::parse` for that of a URI, `is_plain_host` for constraints. A mailbox at `-a.example` is refused
  under any mail constraint and a URI at `-a.example` is compared. Both fail closed, but nobody chose the
  difference. `ComparableHost` should be the only input of `host_in_subtree`, and it should carry the stripped
  trailing dot, which is now stripped in `dns_in_subtree`, `host_in_subtree`, `email_in_subtree` and
  `uri_names_host` separately.

### C7. Two things called `Trust`, and other names

- `tls::Trust` (public: whom a client trusts) and `tls::pki::Trust` (internal: rules for one check). With C1 and B4
  the second becomes `Rules`, which also absorbs `revocation::Rules`. That one has the same fields plus the time.
- `CrlStore::has`, `push` and `add` against `RootCertStore::admit`, `insert`, `merge` and `add_anchor`: one
  operation, two vocabularies.
- `pki::Collection` says nothing. It is a meter: `PoolMeter`.

### C8. A second copy of the X.509 fault vocabulary

`pki/rule.rs` translates every variant of `x509::Fault`, `Error` and the crypto errors to a parallel set of enums
in `straumr-diagnostics` (`certificate.rs`), and `CertificateReason::diagnostic` does the same to
`CertificateRejection`. The matches are exhaustive for our own types, so drift is caught there. The crypto families
end in `_ => Other`, so a new variant there silently loses its name.

The cost is that each new fault is written three times, and that the copy is *coarser* in places where it matters
(D3, B10). Alternatives: move the closed vocabulary down so that both crates use the same enums, or let the event
carry a small trait object or `&'static str` pair (`field`, `rule`), which is what `names()` finally yields.

### C9. Tests

- **`tests/abandoned_checks.rs`** has nothing to do with trust. It tests the limits of the thread crew in
  `stream/crew`. Its place is beside `tests/drivers.rs`.
- **`tests/pki.rs`** mixes five subjects: loopback certificates, PS256 and JWT assertions, RSA key generation checked
  by OpenSSL (both `straumr-crypto`), a differential test of path validation, and live surveys of public servers
  with their own SMTP client (`pki/visit.rs`). Only the differential and the mutation test are about PKI.
- **`tests/limbo.rs`** has over 800 lines that test the comparison harness itself. That is worth having, and would be
  clearer as a unit of its own beside the harness.
- **`pki/issuers.rs`** has about 500 lines of tests, and half of them are about the order and the budget of the
  search. They sit there because the issuer rule was the occasion. They belong to the search.
- **At least seven builders of a small PKI:** `Party` in `issuers.rs`, `Party` in `search/tests.rs`, `Pki` in
  `system/tests.rs`, another `Pki` in `revocation/ocsp_tests.rs`, `Ca` in `tls/tests`, `Graph` in `tests/pki.rs`,
  `Fixture` in `tests/limbo.rs`, plus the `build_*_chain` functions. As copies they are harmless. But each new test
  of a rule starts by choosing one, and none of them can express staples, CRLs, constraints and odd encodings
  together. One declarative builder would let most tests be tables.
- The tests of the built-in search and those of `verify_chosen` check the same rules on different inputs. With C2
  every rule could be run through both entry points from one table, and that would replace the "agree" tests.

---

## D. Defects and surprises

### D1. Adding a root can make a pinned server fail

A store with only a pin (a server certificate that another CA issued) does not request OCSP
(`requests_ocsp` → `has_issuer()` is false), and the server is accepted. Add any issuing CA to the same store, also
one that has nothing to do with this server. Now the client sends `status_request`. If the server staples, the path
over the pin is refused in `check_completed` with `OcspRefusal::NoIssuer`, and there is no other path. The server
that was trusted is refused, *because more was trusted*.

A pin for an internal server beside `RootCertStore::mozilla()` is the ordinary way to get there. The tests
(`a_staple_on_a_pinned_leaf_needs_its_ca`, and the table before it) cover the pin alone and the pin with *its own*
CA, not the pin with a stranger's.

RFC 6066 is the reason given: a response that was asked for has to satisfy. But the client asked for a sake that
does not concern this path. Options:

- Let an exact external pin stand on its own: a response nobody can judge is told in the diagnostics and does not
  refuse. A readable response that says revoked needs a decision.
- Or do not request OCSP if the store has any external pin.

I prefer the first. Trust grants should add up.

### D2. A shown revocation is lost to the work limit

`check_staples` remembers a revocation before it returns `Limit` ("What an earlier response has shown is known all
the same"). `Work::refuse` then calls `remember_search(limit, explains)`, which protects the earlier fault only if
`explains` is true. In the ordinary phase `remember` compares severities, and `Limit` (7) beats `Revoked` (6). The
peer is refused either way, but with `Limit(Signatures)` and `bad_certificate` in place of `Revoked` and
`certificate_revoked`.

The test `a_revocation_outlives_the_allowance` passes because it uses `refuse_p256`, where the path is walked in the
explaining phase. With the default policy the same chain takes the other branch. Found by reading, so confirm it
with that test under `IssuerPolicy::accept_p256()`.

The platform path does better: `StapleChecks::check` returns on the first revocation. I would put `Revoked` above
`Limit`: running out of work cannot make a proven revocation less true.

### D3. "Not yet valid" is told as `Expired`

`CertificateReason::diagnostic` maps `Expired`, `NotYetValid` and `OutsideValidity` to
`CertificateRejection::Expired`, which has no other variant. A wrong clock on the client is the common cause of
`NotYetValid`, and the event sends the operator to the server's certificate. `UnsupportedCritical` loses its OID and
`RejectedIssuer` its nested reason in the same way.

### D4. CRL stores: two gaps

- Through `add_der` or `add_all_pem` a list without a number is accepted without a word. It can never count
  (`check_revocation` skips it), but it *names its issuer*, so from then on every certificate of that issuer is
  `RevocationUndetermined`. `refresh` refuses the same list up front. An operator should learn it when adding the
  list, not from failed handshakes.
- A numberless list that is signed and current and names the certificate is passed over, and if another usable list
  of the issuer does not name it, the certificate is accepted. For undated lists the opposite was chosen, with the
  argument that refusing them "would forget what they do revoke". The test `a_crl_counts_by_its_number` shows that
  the case of a single list is deliberate. The one with a second, usable list deserves the same thought. If
  admission requires a number (B7), the question disappears.

### D5. Work per handshake on platforms with many extra roots

`with_extra_roots` admits up to 4096 roots. On Windows each handshake opens a new store and adds all of them. On
macOS each handshake makes a `SecCertificate` of every root that may issue and asks for its trust settings in up to
three domains: thousands of system calls for each connection. The Windows memory store with the extras, and the
macOS certificate objects, could be made once in `Machine::new`. Only the settings have to be read anew.

### D6. Smaller observations

- `SystemTrust::skipped()` returns `report.skipped`, which is only a sample of at most 64, and the total count is
  dropped with the report. The accessor does not say so.
- `RootCertStore::add_all_pem` lifts Mozilla's limits from a root that a bundle has added before. That is
  documented and reported (`relaxed`), but only here: `add_der` and `add_pem` discard the `Admission`.
- `check_leaf_profile` reports a leaf with `keyCertSign` and no CA status as `ForbiddenKeyUsage(KeyCertSign)`, and a
  leaf that is a CA as `ExactAnchorRequired` later. The error for the most common mistake ("I pointed the server at
  a CA certificate") therefore depends on where it was found.
- `BoundIssuers::refuses`, `needs_exception` and the `Explain` phase exist for one curve. If the rule is ever to
  cover another algorithm (RSA below some size, or everything classical), the enum `P256` has to be opened up. A
  rule stated as "which keys may issue below this anchor" would make that data.

---

## E. Order in which I would do it

1. The defects D1 to D4. Each is small and can be tested by itself.
2. `ChainRules` (B4), and `ServerQuestion` with one `match` on the verification (B1). They remove the asserts, most
   `Option`s and one whole layer in `trust.rs`.
3. The types of A1 to A3, from `Presentation` inwards, with one list of entries (A7).
4. `judge.rs` out of `search.rs` (C2), one leaf constructor (B2), and one judgement of links (B3). After this the
   platform and the built-in verification share every rule by construction.
5. `roots/` by responsibility with a two-state load result (A5, C4).
6. The four cuts of C1, and then the crate.

Steps 2 to 4 make 6 mostly mechanical. Doing the crate first would freeze the wrong interfaces.

## F. What should stay

- The memo tables keyed by the canonical key (`IssuerKey`, `KeyId`), and `AdmittedCrl`, which binds the cache key to
  the verifier.
- One allowance of signatures for chain, CRLs and OCSP, with "ran out" kept apart from every verdict.
- `Grant` as the answer to what an anchor is good for, and `SuppliedPath` as a proof that a platform's path is one.
- `Finalizer` as the consuming handle that tells a judgement once.
- `CheckedTime`, `NameOnly` and the split of `binding` and `decision`.
- `policy.rs`, which keeps one row of the tree and has the full tree in the tests to compare with.
- Loading installed roots into a staged store and publishing it only when complete.
- The limbo ledger, which holds the reasons and not only the verdicts.
