# Splitting straumr-tls

Rewritten 2026-12-25 after a reading of the source and four rounds of argument with
a second reviewer (Codex, `write-l4`). It replaces a proposal that was written from the notes
alone. Nothing was built or measured for it. The counts are of a tree that others were editing,
so they are approximate. What is a guess is marked **guess**.

## Verdict

**Yes: two crates, `straumr-crypto` below `straumr-tls`. Not three.**

It is worth doing for what it does to the code, and not for the reasons first given. It is also
closer than it looks. Most of the gain in understanding comes from redesigning the
interface inside the one crate (slices 1 to 5 below). The second crate then adds three things
that one crate cannot have:

- **The compiler holds the direction.** Module privacy keeps TLS out of the insides of the
  cryptography, but nothing keeps the cryptography from using TLS. That has happened: the
  random generator returns a trait of `tls`, the curves and RSA take identifiers from `x509`,
  and the JOSE code has an error of `x509`. A text rule can discourage it, by text and not by name.
- **Each half builds and is tested while the other is broken.** Today a half-finished
  handshake engine stops the vectors of AES from compiling.
- **The cryptography can be used and optimized alone**, with a build profile of its own.

**What would change the verdict.** If slice 7 needs a much larger public interface than slices
1 to 5 have designed, the line is wrong. Stop there and keep one crate: slices 1 to 5 stand on their own.

## The six questions

| Will it be easier to... | Answer | Evidence |
|---|---|---|
| **maintain** | Better | The lower half has few reasons to change with the upper: of 189 commits to `src`, 55 touched both, 42 only the lower, 92 only the upper. (Five days of history, so weak evidence.) About 73,000 of 175,000 lines leave the crate, 22,000 of them generated tables. The unsafe code that stays in shipped `straumr-tls` is the two platform verifiers. Worse: one more crate to release. |
| **trace** | Same | The same calls in the same order, with one step into another crate. |
| **understand** | Better | One sentence says where a thing is: a key, how it is written down and what it computes is below; whom to trust and what is said on the wire is above. Mostly earned by slices 1 to 5. |
| **debug** | Same | A fault in a primitive can be reproduced without TLS. Observing one through a real handshake needs a special build. |
| **test** | Better for each half, same for the gate, worse across the border | Each suite runs alone. The full gate still runs every vector, so it does not get shorter. A handful of tests look from TLS into the private state of a primitive, and `cfg(test)` does not reach a dependency: they need the probe of slice 6. |
| **optimize** | Slightly better | A build profile for the arithmetic alone and a shorter loop on a kernel. No kernel gets faster by moving, the benches exist already, and generic code can still be compiled in the crate that uses it. |

## What was wrong in the first proposal

- **It does not solve straumr#87 by itself.** Without `dial`, `straumr-ws` takes two things from
  `straumr-tls`: SHA-1 for the accept key, and `tls::Error::of`, twice in `drive_client`
  (`src/opening.rs`). The second is a question about TLS errors and does not move with the
  cryptography. See slice 9.
- **Hardly anybody needs the primitives without TLS.** Only `straumr-ws` does, for SHA-1.
  `straumr-http-core` and `straumr-sftp` want wiping and nothing else. `straumr-proxy` uses the
  digests and the random generator, but needs TLS too.
- **The knots are fewer than the table said.** Shipped code below reaches up for three things:
  the identifiers in `x509::oid`, the trait `tls::EntropySource`, and `AnyPublicKey` with
  `x509::Error` in `rsa/jose.rs`. `rsa/codec.rs`, `ec/boxed.rs` and `rsa/mod.rs` name the upper
  types only in comments, and `cipher/gcm/fused_x86.rs` only in a test.
- **A pure move is not possible, and would be the wrong thing.** `x509/pubkey.rs` has methods
  on `HashId` and `BoxedEcPublicKey`, which Rust forbids across crates. Making public whatever the
  compiler asks for would publish barriers, padding arithmetic and the whole cipher module.
- **No further decision is needed on `der`, the registry and the key types.** See the next section.

## The line

| `straumr-crypto` | `straumr-tls` |
|---|---|
| `cipher`, `hash`, `kdf`, `rng`, `ec`, `rsa`, `mldsa`, `mlkem`, `bignum`, `ct`, `cpu`, `zeroize` | record layer, key schedule, engines, drivers, connector |
| the traits and sources of randomness, `EntropySource` included | the configuration that picks a source, `ConfigRng` |
| `der`, PEM, PKCS#8, PBES2, and `algorithm_oid`: the identifiers that the cryptography or its key formats use, those of the signature algorithms that `signature_registry` supports, and what both sides name, tests included | `x509::oid`: the identifiers of extensions, names, policies and revocation, and those of algorithms that only certificate code names, to check a grammar or to refuse them |
| a new module `keys`: `AnyPublicKey`, `AnyPrivateKey`, their loading options, SPKI, PSS parameters and restrictions, an error for each of the two | `CertSigner`, `KeyUsage`, identities, certificates, CRLs, OCSP |
| what a key can do: parse it, sign, verify, whether a signature fits its modulus | what is allowed: `signature_registry`, `SignaturePolicy`, TLS code points |
| `jose`, on top of `keys`: PS256 | path validation, roots, platform trust, `ident` with `idna` |
| Wycheproof, ACVP and the tests of the kernels | protocol vectors, interop, tests across the border |

Why this line and not a simpler one:

- **The key types go down with the keys.** With only the single keys below, half of a public
  key's encoding would be read in each crate. The Wycheproof tests for ECDH, X25519, ECDSA
  and RSA read their keys through `AnyPublicKey`, so they would lose their place.
- **The registry stays up whole.** It maps TLS versions and code points to algorithms and knows
  what a chain and a handshake permit.
- **The identifiers are divided.** If all went down, a new certificate extension would mean a
  change to the cryptography.

### The interface

Operations, and not the present `pub(crate)` items made public. The full list is in the handoff of slice 5:

- An AEAD with its key types: key, 96-bit nonce, detached tag, seal, open. It gives the
  input back unchanged if the tag is wrong. Which kernel runs, CBC and nonces of other lengths stay private.
  TLS keeps nonces, sequence numbers, record limits, framing and alerts.
- A constant-time search for the last byte that is not zero, for the padding of TLS 1.3. The
  compiler barriers stay private.
- A digest result that can be held in `Zeroizing`, and a MAC over several parts.
- A question to an RSA key whether a given signature fits.
- PSS with a given salt, for issuing certificates, whose blinding still takes fresh randomness.
- Both encodings of an EC key as SPKI, plain and compressed. The distrust list of
  `RootCertStore` compares both, in shipped code.

`AnyPublicKey`, `AnyPrivateKey`, `CurveId`, `PssParams`, `PssRestriction` and `PublicKeyError` are not
`#[non_exhaustive]`. Across a crate it forces a wildcard arm on every match, and a new kind of key would
then silently get the answer for "anything else", such as "no forbidden usage", and a new fault of
one no category of its own in `x509::Error`.

## Why not three crates

After this split `straumr-tls` has about 100,000 lines: 47,000 for certificates and trust
(`x509`, `tls/pki`, `signature_registry`, `roots`, `system`, `ident`) and 53,000 for the
protocol. A crate for the first part is a respectable idea with much of the same benefit, and the
imports that stand in its way are few. The objection is what the line would run through:

- Path search itself decides by handshake rules: it admits the leaf under `Use::Handshake` and
  the others under `Use::Chain`, while other paths are still open.
- `conn/peer.rs` merges a stapled CRL, hands OCSP answers to the search by position, exempts names and
  orders refusals. Which side does what, and when, affects the result. All of that would become a
  public contract.
- The platform verifiers implement traits of the TLS configuration and answer with alerts.
- 61 of the 147 commits to these two parts touched both, against 55 of 189 at the crypto line.

| For a PKI crate | maintain | trace | understand | debug | test | optimize |
|---|---|---|---|---|---|---|
| | mixed | slightly worse | slightly better | mixed | better alone, harder jointly | slightly better |

Size is no reason, and neither is it that nobody uses certificates without TLS: that is nearly as true of the
cryptography. What decides is that cryptography can state its contract
without knowing its caller's decisions, and the path search cannot yet.

These changes are worth making inside `straumr-tls` anyway, and are **not part of the schedule**:
one description of each algorithm with the lookup by TLS scheme kept apart (CRY-033), a path result and refusal
of its own instead of `tls::Error`, `Trust` and the check of a client chain moved from
`conn/peer.rs` to `tls/pki`, and the platform verifiers parted from the configuration builder. After them, ask
again whether a reader can understand the contract of path validation without reading the
connection. If so, a third crate is a good idea.

## The alternative that was rejected

One crate, with the same redesign, the modules under `crypto`, `pub(in crate::crypto)` for their insides
and a text rule for the direction. It gives nearly all of the understanding, needs no probe and
adds nothing to a release. It is the fallback if the split stops at slice 5. It lacks the three gains named
under the verdict.

## Schedule

Seven agents, one after the other, and one more for slice 9, which can be left out. Each starts without
context, so give it this whole file and the number of its slice.

No slice runs a bench, and none is held to a speed. The owner decided so: optimizing straumr has not
started, so there is no baseline that a number could be compared with.

**Before the first:** the work under way in `straumr-tls` and in the crates that depend on it is finished
and committed, `brokkr check` is green, and nobody else edits `straumr-tls` until slice 7 is done. Slice 7
touches manifests and callers in nearly every crate, so it needs the tree for itself.

**For every slice:**

- Work on main, commit named paths, never push or publish. `brokkr check` passes on the commit.
- Behaviour does not change unless the slice says so. A verdict, an error or an order of checks
  that changes is a defect of the slice. If a fault turns up that was there before, file it with `bz`.
- No compatibility re-exports, no second copy of an implementation, no rewrite of a kernel, no
  entry of the hygiene notes solved on the side.
- No test is weakened or dropped. Account for each one that moves or is renamed.
- Update the documents that the change makes false. Correct the paths and names in this file that the slice changes.
- At the end, add to "Handoff" below: first and last commit, contracts changed, tests moved,
  renamed or given another `cfg`, checks run with results, and what is left for which slice.

### Slice 1: evidence, and the registry resolves signatures

Done, see "Handoff".

### Slice 2: the module `keys`

Done, see "Handoff".

### Slice 3: the last references upward

Done, see "Handoff".

### Slice 4: the AEAD and the padding

Done, see "Handoff".

### Slice 5: the rest of the interface

Done, see "Handoff".

### Slice 6: tests on their side, and the probe

Done, see "Handoff".

### Slice 7: the move

- **Covers, in one commit:** `crates/straumr-crypto` with its sources, vectors and tools; callers in all
  crates and `devtools`; `straumr-proxy` takes the digests from it, and the feature
  `legacy-digests` goes along; `pub use straumr_crypto;` in `straumr-tls`, as the family does
  for whole crates that are in its signatures.
- **And what goes by path or name:** `NOTICE` and `LICENSES/` divided by what each crate holds; `CPU.md`; README and doctests;
  text rules, sweeps and package lists in `brokkr.toml`; `[profile.dev.package]`, which needs an entry
  for the new crate, as `"*"` leaves out members of the workspace; `scripts/check_vectors.py`,
  `check_tls_evidence.py`, `ci_required_tests.py`, which name `straumr-tls`; the workflows; the bench
  report of kernels; the fuzz targets; the tables in `AGENTS.md` and `README.md`; `docs/`,
  `reference/releasing.md` and `CHANGELOG.md`. The import that a wasm host provides is called
  `straumr_tls.random_get` and gets the name of the new crate.
- **Not:** make an item public because the compiler asks for it. It is either on the list of slice 5, or
  belongs to the other side. `#[doc(hidden)]` is no way out. If the list grows by more than a few
  items, stop, take back your own uncommitted changes and report: that is evidence against the split.
- **Done when:** the gate and `brokkr check --script release` pass (the second on the clean tree after the commit);
  the clippy sweeps `windows-all`, `macos-all`, `aarch64` and `riscv64` pass or their absence is reported;
  the crypto suite runs by itself; no test is missing against slice 6.

### Slice 8: left out

It was to compare the speed of the commits before, between and after these slices, and is void for the reason at the
head of this schedule. That the same kernels run is checked by the tests that slice 6 keeps. The number stays
empty, since the slices are cited by number.

### Slice 9, optional: straumr-ws without straumr-tls (straumr#87)

Nothing depends on it. Leave it out if the time or the answer is lacking.

- **Covers:** SHA-1 and wiping from `straumr-crypto`, and `straumr-tls` no longer a dependency
  without `dial`.
- **The open point:** after a failed write the driver reads once more for a reply. The check
  of the write error for TLS seems redundant for our own `TlsStream`, whose own failures never have
  one of the three kinds that lead there. Pin that with a test. The check of the read error is needed: the alert of a peer
  has to win over a broken pipe, also for a caller who brings a `TlsStream` without `dial`.
- **First candidate:** a small error type in `straumr-diagnostics` that means "the peer
  itself gave a reason", returned by `source()` of the two TLS errors for an alert. `straumr-ws`
  looks at the payload and that one step. Its weak point: a signer or verifier of the application can hand the same
  type on as its own cause. The agent may choose another way.
- **Acceptance,** blocking and on Tokio, after a failed write: an alert or a refused offer of the peer is
  reported; so is a complete HTTP refusal. The original write error is reported for a local TLS
  failure, a failed signer or verifier with any cause, an alert of a TLS session under another one,
  a plain `InvalidData`, and a 101.
- **Not:** hide the check behind `dial`, match text, or walk the chain of causes.
- **Done when:** the table holds and a build without `dial` has neither `straumr-tls` nor `idna`. If no way passes, take
  only SHA-1 and wiping, and say so in straumr#87.

## Afterwards

The hygiene entries whose code moves are not solved by this, and are easier in the new crate:
randomness (CRY-001, CRY-004 to CRY-006, SHR-002), kernels (CRY-015, CRY-025, CRY-030, PERF-001), constant time and
wiping (CRY-027, CRY-057), big integers (CRY-065, where `bignum` can become mostly private), RSA
(CRY-047, CRY-060, CRY-066), curves (CRY-068 to CRY-072), shape (CRY-056, CRY-059, CRY-067). Their paths
change with slice 7. Entries that meet the border: BUG-016, CRY-033, TLS-001, TLS-002, TLS-005, TLS-008, TLS-022, TLS-023.
SHR-001 (a base crate) and wiping in `straumr-http-core` and `straumr-sftp` (SHR-024) are questions
of their own: neither crate should depend on all of the cryptography only to wipe a buffer.

## Decisions

Taken here, so that the schedule can run. Each can be changed before the slice it concerns.

- The name `straumr-crypto` (slice 7). Whether it is free on crates.io was not checked. It matters only at the next release.
- The crate is published, since `straumr-tls` is, and documented as usable by others. Most of its modules are public API today.
- `straumr-tls` re-exports it whole and none of its modules (slice 7).
- The probe is a `cfg` and no feature (slice 6).

For the owner alone: publishing, and whether slice 9 runs.

## Handoff

### Slice 1

**A is `5d254ba`**, with a clean tree. `brokkr check` passed on it: 5232 tests, 18 ignored. The tests of
`straumr-tls` that ran there are in `crypto-split-tests-A.txt` beside this file, one to a line: lane,
package, binary, name. `crypto-split-tests.py` makes the same list, and the counts below, from the
log of any later full `brokkr check --timings`. It refuses a log whose tests in `all` differ from
the last timings. It counts every other lane named `tls-` or `crypto-` as the library of
`straumr-tls`, which slices 6 and 7 may have to change, and leaves the lines out of doctests, so the
six of the README look alike.

| Lane `all`, by module | Tests |
|---|---|
| `bignum` 88, `cipher` 68, `cpu` 7, `ct` 24, `der` 52, `ec` 102, `hash` 43, `kdf` 13, `mldsa` 16, `mlkem` 36, `rng` 37, `rsa` 112, `zeroize` 9, `wycheproof` 58 | 665 |
| `signature_registry` 31, `ident` 1, `roots` 27, `system` 29, `connector` 8, `stream` 76 | 172 |
| `x509`: `cert` 69, `crl` 26, `csr` 17, `extension` 18, `mldsa_tests` 6, `name` 18, `ocsp` 42, `privkey` 10, `profile_tests` 1, `pubkey` 7, `sct` 9, `serial` 1, `sigalg` 4, `signer` 1, `time` 15 | 244 |
| `tls`: `codec` 44, `config` 1, `conn` 244, `connection` 180, `crypto` 55, `error` 4, `groups` 3, `identity` 4, `keylog` 8, `limits` 1, `peek` 10, `pki` 170, `plan` 7, `policy` 11, `refusal` 5, `shown` 3, `signer` 5 | 755 |
| Integration: `alloc` 1, `diagnostics` 1, `drivers` 18, `openssl` 17, `pki` 5, `system` 4, `ureq_projects` 28 | 74 |
| **All** | **1910** |

Lane `doctests` has 24. `tls-portable-cpu` and `tls-sandybridge-cpu` have the same two each,
`cpu_profile_tier` and `tls_gcm_dispatch`. Not in the list, since no lane runs them, are these 15
with `#[ignore]` in the sources, of which a run of the crate counts 14: `gen_ed25519_base_table`, `gen_p256_gen_table`, `generate_p384_table`,
`rfc7748_iterated_million`, `signing_trace`, `all_coefficients`, `decoder_mutations`,
`native_bundle`, and in `tests/` `public_https`, `public_versions`, `compare_limbo`,
`pki_public_hosts`, `survey_of_p256_issuers`, `survey_of_key_exchange` and `system_public_hosts`.
All of this is Linux on x86-64. What only other platforms compile is not in it.

**Commit:** one, the one that adds this section.

**Contracts:** `AnyPublicKey::signature_algorithm(&alg)` is `signature_registry::resolve(&key, &alg)`, and
`AnyPublicKey::verify(&alg, msg, sig)` is `signature_registry::verify(&key, &alg, msg, sig)`, both in
`signature_registry/resolve.rs`. The answers are the same. The old documentation implied that an entry
accepts the pair it was found for. Some refuse the key, and the new documentation says so.

**Tests:** these are new, and each passed on the old methods before anything moved:

- `signature_registry::resolve::tests::every_key_and_identifier_has_its_answer`
- `signature_registry::resolve::tests::a_policy_judges_the_pair_that_was_resolved`
- `tls::pki::verify::tests::a_key_of_another_kind_is_refused_by_the_verification`
- `system::path::tests::shake_signatures_count_under_a_plain_rsa_key_alone`

`rsa_pss_key_dispatches_only_to_matching_pss_entries` and `ec_spki_roundtrip_and_verify` moved from
`x509::pubkey::tests` to `signature_registry::resolve::tests`. Their calls changed, and the first takes the
public key from the fixture and no longer rebuilds it. For the lower side there is a new `x509::pubkey::tests::ec_spki_roundtrip`. That makes 1915 in `all`.

**Checks:** `brokkr check -p straumr-tls -p straumr-fuzz` passed on the finished code, with 1944 tests. The full
gate passed before the commit, on a tree that also held finished work on other crates. No bench was run.

**Left for others:**

- Slice 6: `keys/public.rs`, then `x509/pubkey.rs`, names the registry in no test either.

### Slice 2

**Commit:** one, the one that adds this section.

**Contracts:**

- `keys` has `AnyPublicKey`, `AnyPrivateKey`, `Pkcs8ReadOptions`, `PssParams` and `PssRestriction`, which were in
  `x509`. `jose` is a module at the root, above `keys`, with `Ps256Signer` and `Ps256Verifier`, which were in
  `rsa`. **whistle uses both**, so slice 7 moves them for it once more, and the changelog has to say so again.
- There are two errors and not one, since only the private side knows of passwords. `PublicKeyError` is closed, and
  `From<PublicKeyError> for x509::Error` in `x509/mod.rs` maps it one to one. After slice 7 that `match` still needs
  no wildcard. `PrivateKeyError` is `#[non_exhaustive]` and converts into nothing.
  `x509::Error` lost `PasswordRequired` and `Decryption`. What `straumr-server` boxes behind an `IdentityError`
  is a `PrivateKeyError` now.
- The PSS codec is on `PssParams` and knows nothing of parameters that are absent. `from_spki_der` says
  that they mean no restriction, and `SignatureAlgorithmIdentifier::from_der` refuses them.
  `sigalg::uses_broken_hash` has its own reader on purpose, for what the codec refuses.
- `HashId::oid` and `from_oid` are in `hash`, both SPKI encodings of an EC key in `ec/boxed.rs`, `algorithm_identifier` in
  `der`, `spki_key_bits` in `keys`. `CertSigner` has `TryFrom<&AnyPrivateKey>`, and `KeyUsage::forbidden_for(&key)` was
  `AnyPublicKey::forbidden_usage`.
- The five types are closed. Where a kind of key decides something, every kind is written out. `matches!`
  and `let ... else` are left where the question is whether it is this one kind.

**Tests:** moved with their files and unchanged but for the error type: the six of `x509::pubkey::tests` to `keys::public::tests`, the ten of
`x509::privkey::tests` to `keys::private::tests`, the four of `rsa::jose::tests` to `jose::tests`. New, and passed on the old code
before anything moved:

- `x509::sigalg::tests::keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent`
- `x509::mldsa_tests::an_unreadable_key_usage_is_a_fault_of_mldsa_issuers_only`
- `an_unusable_private_key_keeps_its_cause` in `tests/errors.rs` of straumr-family-tests, with the old error type
- one more case in `jose::tests::a_key_that_is_unfit_makes_no_verifier`

`keys::private::tests::a_refused_envelope_says_why` also looks at `source()`. That makes 1917 in `all`.

**Checks:** `brokkr check -p straumr-tls` passed after the move with 1945 tests, as many as before it: the 1917, the
doctests and the two lanes with a CPU mask. A full gate then had every test of this crate, of the benches, of the fuzz
targets and of `tests/errors.rs` pass, on a tree in which other agents were at work. Its two failures were in unfinished work
on straumr-server. After the last small edits clippy and the tests they touch passed. A later unscoped
`brokkr check` passed, on a tree that held this slice and other finished work, and the `windows-all` and
`macos-all` clippy sweeps of it were clean. No bench was run.

**Left for others:**

- Slice 3: `keys` and `jose` name `x509::oid` and nothing else above, tests included. The text rule
  `no-module-wide-casts` covers `keys/`.
- Slice 5: these cross the border already and are `pub(crate)`: `PssParams::decode` and `encode`, `keys::spki_key_bits`,
  `der::algorithm_identifier`, `BoxedEcPublicKey::compressed_spki_der`, `ParameterSet::oid` (also in a constant) and `from_oid`,
  and the macro `hash::with_digest!`, which `signature_registry/rsa.rs`, `tls/crypto/sign.rs` and `x509/signer.rs` use.
- Entries of the hygiene notes and of `bugs.md` that say `x509/pubkey.rs`, `x509/privkey.rs` or `rsa/jose.rs` mean `keys/public.rs` and
  `keys/pss.rs`, `keys/private.rs` and `jose.rs`.

### Slice 3

**Commit:** one, the one that adds this section.

**Contracts:**

- `algorithm_oid` is a module at the root with 32 of the 86 identifiers, values unchanged. It is not called `oid`, since
  many files above need both tables and would otherwise have to rename one. The other 54 stay in `x509::oid`, which is a file of its own now.
- What stays above though it names an algorithm: the three prefixes `PKCS1_ARC`, `OIW` and `DIGESTS`, `DSA_WITH_SHA1`,
  `ECDSA_WITH_SHA1`, and nine under `cfg(test)`. All have users above only. ECDSA over SHA-1 can be computed below. That
  no certificate may use it is decided above, so its identifier is there. `ID_ED25519` went down as a name, since a test of `keys` uses it.
- `EntropySource` is in `rng` and unchanged. `ConfigRng`, which reports the failure, stayed.

**Text rules:** `tls-crypto-names-nothing-above` for code and `tls-crypto-docs-point-at-nothing-above` for links and paths in
comments, both without tests. Every file of `src` counts as lower unless it is excluded. `test_code = "skip"` follows
`mod` lines, so a file that is a test only through one elsewhere is recognized: `rsa/tests/boxed.rs` and
`wycheproof/pq.rs` pass with a reference upward. Seen to fail, with code that only Windows would compile: a
wrapped group under `super` with another name, `super::tls as t`, a comment inside the path with `r#tls`, a name that `lib.rs` hands on, `bench.rs`,
`rng/host_fill.rs`, code after a test module, a link to a module and to a name of the root, and a link in `#[doc = ..]`.
Seen to pass: the word in a comment inside a permitted import. `tls-oid-owner` fails in `x509/mod.rs` now, which it exempted before.

**Tests:** none is new, renamed, moved or given another `cfg`. The list is that of slice 2, 1917 in `all`.

**Checks:** a full `brokkr check` passed, 5403 tests, on a tree in which other agents were at work, and `crypto-split-tests.py` lists the same
1917. `macos-all` is clean. `windows-all` fails in a test of straumr-server that another agent had under way, and
nowhere else. The documentation of straumr-tls builds without a warning. No bench was run, as no code that computes changed.

**Left for others:**

- Slice 5: these cross the border as `pub(crate)`: `rng::platform_source`, called by `tls/config.rs`. All of `algorithm_oid` is public.
- Slice 6: drop `test_code` from both rules. Two places name something above: `tls_records_use_the_fused_kernel` in
  `cipher/gcm/fused_x86.rs`, and `deterministic_pss_issuance_does_not_repeat_the_blinding` in `rsa/tests/boxed.rs`.
- Slice 7: both rules go, since the compiler does it. If the split stops before that, their weak point is
  the list of names that `lib.rs` hands on from above: nothing notices one that is missing.

### Slice 4

**Commit:** one, the one that adds this section.

**Contracts:**

- `cipher` has `Aead`, `AeadAlgorithm` and `AeadKey`, in `cipher/aead.rs`, beside `Nonce96`, `AeadTag` and `AeadError`. All are
  `pub` in a module that is still private, so slice 7 only opens the module. `Gcm`, `Cbc`, `ChaCha20Poly1305`, `Aes128` and
  `Aes256` are `pub(crate)`, for PBES2 and the vectors.
- `Aead` and `AeadKey` do not show what is inside. `Aead::open` says what the two ciphers had said: the buffer comes back as it was,
  but must be private while this runs. A key is made as zeros and filled in place, as before. A constructor that takes a closure was turned
  down: it proves no more, and hands the filled key out of one more function.
- `AeadAlg` of `tls/crypto/suite.rs` stays, for what TLS decides about an AEAD, with `algorithm()` and `of()` to go
  down and up. One enum for both was turned down: TLS would have to state limits for whatever AEAD the lower crate may get.
- The scan is `ct::last_nonzero`, in `ct/last_nonzero.rs`, and returns an `Option`. Its code did not change. It is `pub(crate)`, since
  `ct` is public already. The TLS 1.3 record layer makes `UnexpectedMessage` of `None`.

**Beside the operation** `tls` names one more thing of `cipher`: `aes_gcm_accelerated`, by which it ranks the suites when no list is
configured. The first plan had missed it. It is no method of `AeadAlgorithm`, since for ChaCha20-Poly1305
neither answer would mean anything. Of `ct::barrier` nothing above names anything. Both were looked up in the source, and no rule
keeps it so before slice 7.

**Tests:** seven moved from `tls::crypto::aead::tests` to `ct::last_nonzero::tests` with their names, the four `last_nonzero_*` and
`ct_padding_strip_no_padding`, `_with_padding` and `_zero_byte_in_content_still_finds_last_nonzero`. `ct_padding_strip_empty_signals_error`
moved and is `ct_padding_strip_empty_finds_nothing`. `ct_padding_strip_all_zero_signals_error` stayed, since it asserts the
alert, for an empty record too. New, and those of the record layer passed on the old code before anything moved:

- `a_refused_record_keeps_its_bytes_and_its_number` in `tls::crypto::aead::tests` and in `tls::crypto::aead12::tests`
- `tls::crypto::aead::tests::the_first_fault_of_a_record_decides`
- `tls::crypto::suite::tests::a_suite_and_its_algorithm_name_each_other`
- `cipher::aead::tests::each_algorithm_is_its_cipher_and_a_refused_message_is_restored`

Three older ones look at the sequence number as well, or at which of two faults comes first. That makes 1922 in `all`.

**Checks:** `brokkr check -p straumr-tls` passed on the finished code with 1950 tests: the 1922, the doctests and the two lanes with a
CPU mask. The clippy sweeps `aarch64` and `riscv64` found nothing in this crate, and failed in straumr-proxy, where another
agent was at work. The commit waited for a full `brokkr check` that passed. No bench counts here, for the reason at the
head of the schedule.

**Left for others:**

- Slice 5: these are on the list of what crosses: the six types above, `aes_gcm_accelerated` and `ct::last_nonzero`.
- Slice 6: `tls_records_use_the_fused_kernel` still stands below and makes records.
- Slice 7: `pub mod cipher`, and `pub use` for `last_nonzero` in `ct/mod.rs`.

### Slice 5

**Commit:** one, the one that adds this section. It is the last of slices 1 to 5.

**How the list was made.** `crypto-split-border.py` beside this file adds an example that is compiled from the modules above
alone, against the library. To an example the library is another crate, so the compiler names whatever
crosses the border and is not public. With `--closed` it finds the items below and no others. With the items made public, which
the script does for the time of the run, the upper half compiles against the lower one without an error or a warning. That covers Linux on
x86-64 with all features. The files that only Windows and macOS compile were read: they name `hash::sha1`,
`hash::sha256`, `der::Reader`, `der::Error` and `keys::AnyPublicKey`, all public. Tests were not covered then, and are since slice 6.

**What crosses and is not public yet.** All of it stays `pub(crate)` until slice 7, with documentation meant for the public.

| Item | Who needs it, and why it is this |
|---|---|
| `cipher`: `Aead`, `AeadAlgorithm`, `AeadKey`, `Nonce96`, `AeadTag`, `AeadError` | The record layers and the key schedule. The operation, with no cipher in it |
| `cipher::aes_gcm_accelerated` | The order of the suites if none is configured |
| `ct::last_nonzero` | The padding of a TLS 1.3 record |
| `Hmac::mac_parts` | The PRF of TLS 1.2, which keys once and computes many MACs over several parts |
| `hash::with_digest!` | The registry, the handshake signatures and `CertSigner` get from a `HashId` to a function that is generic over the digest. A function cannot do that, since it would take a generic closure |
| `BoxedRsaPublicKey::fits_pkcs1v15`, `PssSpec::fits` | The registry and the choice of a scheme leave out what a short modulus has no room for |
| `PssSpec::sign_with_salt` | `CertSigner`, whose signatures come out the same every time |
| `RsaPolicy::GENERATION` | An assertion at compile time that holds `SignaturePolicy::MAX_RSA_BITS` to what key generation makes |
| `PssParams::decode`, `encode` | The parameters stand in the `AlgorithmIdentifier` of a signature as in that of a key |
| `keys::spki_key_bits` | Key identifiers, and the issuer's key hash of OCSP, are digests of these bytes |
| `rng::platform_source` | The configuration has to know whether there is a source, to ask for one if not |
| `ParameterSet::oid` (`const`), `from_oid` | The registry, the handshake signatures and `CertSigner`: ML-DSA has one identifier for keys and signatures |
| `BoxedEcPublicKey::compressed_spki_der` | The distrust list of `RootCertStore` |
| `BoxedEcdhPrivateKey::curve` | The key exchange has to know the group of its own share. The other two key types have it in public |
| `der::algorithm_identifier` | `CertSigner`: the identifiers with `NULL` or without parameters |
| `der::encode_unsigned` | The two counts of `policyConstraints`, each an `INTEGER` under an IMPLICIT tag |
| `der::is_canonical_oid` | The identifiers in a `registeredID` and an `otherName`, which may have an arc beyond 64 bits. `parse_oid` refuses those |
| `der::is_canonical_bit_string` | A `BIT STRING` whose last bits are unused, which the readers of keys refuse |
| `der::integer_magnitude` | A serial number, of which equal ones have to compare equal |
| `der::unsigned_u32` | `pathLenConstraint` and the counts of policies: one that is too large counts as the largest, one that is no DER is refused |
| `Reader::only_sequence` | Nearly every structure of X.509: one `SEQUENCE` and nothing behind it |
| `Reader::read_set_of`, `read_tagged_set_of` | Names, and the attributes of a request, which are under an IMPLICIT tag. They hold the order that DER prescribes |
| `Reader::skip_unknown` | The value of an `otherName`, which may have a high tag number. It is passed over with its form checked |

The ten of `der` were looked at one by one. Each asks a question about DER and none knows of X.509, and a second reading of DER
above would be worse. `parse.rs` and its neighbours keep what is about certificates.

**What crosses and is public already:**

- `algorithm_oid`, all of it.
- `der`: `Reader`, `Error`, `tag`, `parse_oid`, `oid_tlv`, `pem_decode`, `pem_encode`, and the writers `encode_bit_string`, `encode_boolean`, `encode_context`,
  `encode_enumerated`, `encode_integer`, `encode_null`, `encode_octet_string`, `encode_oid`, `encode_sequence`, `encode_string` and `encode_tlv`: certificates are DER.
- `keys`: `AnyPublicKey`, `AnyPrivateKey`, `PssParams`, `PssRestriction`, `PublicKeyError`: the keys of certificates.
- `ec`: `BoxedEcPublicKey`, `BoxedEcdsaPrivateKey`, `BoxedEcdsaSignature`, `BoxedEcdhPrivateKey`, `CurveId`, `Error`, `x25519`; `mlkem`, both sizes
  of the three types; `mldsa`: `ParameterSet` and `PrivateKey`: signatures and key exchange.
- `rsa`: both keys, `PssSpec`, `PssSalt`, `PssHasher`, `Mgf1Scheme`, `ShakeScheme`, `RsaPolicy`, `Error`: the entries of the registry, and which sizes a use allows.
- `hash`: `Digest`, `IdentifiedDigest`, `HashId`, `Hmac`, `HmacKey`, the hashers and the functions `sha1` to `sha512`; `kdf`: `Prk`, `hkdf_extract`, `hkdf_expand`:
  transcripts, the key schedule, fingerprints.
- `rng`: `EntropySource`, `RngCore`, `CryptoRng`, `RngError`, `OsRng`, and `HmacDrbg` for the salt of `CertSigner` and the nonces of handshake signatures.
- `ct::ConstantTimeEq`, and at the root `Choice`, `SharedSecret`, `Zeroize`, `ZeroizeOnDrop` and `Zeroizing`.

**Contracts:**

- There is no type for a wiped digest. `Digest::Output` and `Digest::Block` are `Zeroize`, so `Zeroizing<D::Output>` is one.
  `DigestBuffer` and `Zeroizing::digest` are gone. `mac_parts` returns the bare output, as `mac` and `finalize` do: a tag is
  public in many uses.
- `PssSpec::fits` and `fits_pkcs1v15` say what the modulus has room for and nothing of safety. `rsa_fits` in the
  registry says which salt a use demands and what a restriction asks. Verification does not call either, so no
  refusal comes earlier than it did.
- `PssSpec::sign_with_salt` takes the salt and not a generator, so there is none that could blind. It blinds as `sign_pkcs1v15`
  does. `x509/signer.rs` derives the salt as before, and the signatures are the same bytes.
- `BoxedRsaPrivateKey::public_key` returns a reference, since the question whether a signature fits is one to the public half.
- The events are `RsaBlindingCacheBusy` and `RsaFault`, with the same levels.
- `PssParams::encode` writes a trailer other than 1, which `decode` refuses. That was so and is documented now.

**Tests:** none moved, was renamed or got another `cfg`. Many take `.clone()` behind `public_key()`, or lose a `&` before it. New, of which the
first three ran on the old code before anything changed: it gave the digests that the first one expects, and passed the other two:

- `x509::signer::tests::pss_issuance_gives_the_signatures_it_always_gave`
- `x509::signer::tests::pss_issuance_says_that_a_key_is_too_small`
- `rsa::pss::tests::signing_asks_its_source_in_order`
- `rsa::pss::tests::a_given_salt_is_signed_with_if_it_fits`
- `rsa::pss::tests::the_shortest_modulus_for_a_signature`

That makes 1927 in `all`.

**Checks:** `brokkr check -p straumr-tls` passed on the finished code with 1955 tests: the 1927, the doctests and the two lanes with a
CPU mask. The clippy sweeps `windows-all`, `macos-all`, `aarch64` and `riscv64` are clean. The commit waited for a full `brokkr check` that passed.
No bench was run.

**Left for others:**

- Slice 6: `sign_with_salt` lets `deterministic_pss_issuance_does_not_repeat_the_blinding` be asked below, without a `CertSigner`.
- Slice 7: open what the first table names, which is `OPEN` in the script, in the module and in the `pub(crate) use` that hands it on.
  `with_digest!` needs `#[macro_export]`, which also puts it at the root of the crate. The modules above that write
  `crate::zeroize::` (`tls/crypto/sign.rs`, `tls/secret.rs`, `tls/keylog.rs`) take the names from the root, so
  `zeroize` stays private. The table has 32 names, and the plan had foreseen all kinds of them but `RsaPolicy::GENERATION` and
  `BoxedEcdhPrivateKey::curve`. Measure "much larger" against that.
- `crypto-split-border.py` and this list go once the compiler does the work.

### Slice 6

**Commit:** one, the one that adds this section.

**Shape.** What needs a look from above into the cryptography is in one integration target, `tests/probe.rs`, on the
public API. Each exercise there runs twice: as an ordinary test with what can be seen from outside, and with `straumr_probe` under
the probe. The lower side has unit tests of its own over the same internal functions. An integration target does not get
`cfg(test)` in the library, so nothing in it passes by accident. After slice 7 the target stays where it is, and
`src/probe.rs` moves with the cryptography.

**Contracts:**

- `src/probe.rs`, behind `cfg(straumr_probe)`: `gcm_at_every_level` with `GcmBlocks`, `at_level`, `assert_fresh_blinding` and
  `rsa_key_without_primes`. Each function stands beside what it looks into, and slice 7 has to declare the cfg in the new crate's lints,
  which it inherits. With `straumr_bench` as well nothing compiles.
- `GcmBlocks` counts by tier and direction the nonempty runs and the blocks, in fixed cells: the hook runs before an open has armed
  its rollback, so it may not panic or allocate. The probe walks the levels by itself, once for each distinct set of features. It
  compares every token with a set worked out without the detector's cache, and fails if the suite asked the detector nothing.
- Hex and the streams of numbers are in `straumr-test-support` (`from_hex`, `from_hex_vec`, `random`). `HmacDrbg::fixed` is
  `test_util::drbg`. `src/test_util.rs` uses the public API alone, so slice 7 gives each crate a copy, or has one of
  them hand it out. `rsa::fixtures` is private to `rsa`, and nothing above generates small keys.
- Three keys are files: the two of 1024 bits that the tests of `tls/tests/options.rs` generated, byte for byte, and
  `rsa2048_composite_factor.pem`, which every reader takes and which signs nothing. `tools/rsa/composite_factor.py` makes it.
  The small ones are read under the default policy, whose floor is 1024, and not under `LEGACY`.
- Both text rules have no `test_code` any more.

**Tests that moved, were renamed or divided:**

| Before | Now |
|---|---|
| `cipher::gcm::fused_x86::tls_gcm_dispatch` | Records of both versions: `full_records_arrive_in_both_versions`, and under the probe `tls_gcm_dispatch`, in `tests/probe.rs`. Below: `cipher::gcm::fused_x86::a_long_message_takes_the_stitched_kernel_of_each_level`, with the check of `STRAUMR_EXPECT_XMM` |
| `rsa::boxed` `deterministic_pss_issuance_does_not_repeat_the_blinding` | The same name under the probe, over whole certificates, and `issuing_with_pss_is_repeatable`. Below: `a_named_pss_salt_does_not_name_the_blinding` |
| `tls::tests::profiles::mldsa87_fragmented_mutual_authentication_after_retry` | The same name in `tests/probe.rs`, with the same matrix |
| `tls::tests::profiles::mldsa_on_baseline_and_avx2_without_aes` | The same name under the probe |
| `tls::conn` `a_client_whose_own_key_fails_shows_no_certificate` | The same name in `tests/probe.rs`, with the key of a composite factor. The case of before, a key without primes: `a_client_with_a_wrong_key_without_primes_sends_the_alert_alone` under the probe |
| `tls::crypto::sign::tests::a_wrong_rsa_signature_is_not_handed_out` | Stays, with the key of a composite factor. A key without primes is refused below, in all four paddings: `a_key_without_primes_and_a_wrong_exponent_signs_nothing` |

New beside these: `a_composite_factor_signs_nothing`, `an_observation_sees_what_did_not_happen`, `keys::pss::tests::a_salt_length_is_read_in_its_only_encoding`,
`the_suites_offered_do_not_vary` and, under the probe, `a_level_ends_with_what_ran_under_it`. `x509::sigalg::tests::pss_salt_length_has_one_encoding` stays
above, since it reads an `AlgorithmIdentifier`.

That makes 1933 in `all`: 1922 of the 1927 with their names and places, and 11 others, all in the table or named above. The two lanes with a mask have two each as
before, `tls-probe`, `tls-probe-portable-cpu` and `tls-probe-sandybridge-cpu` the same five.

**What runs differently:**

- What the probe sees ran in the native build before and runs in one for the baseline CPU now, since its flags take the place of the
  owner's. No lane has the probe with `-Ctarget-cpu=native`. The dispatcher asks the CPU at run time in either.
- The two lanes with a mask look at the AEAD, and the two masked ones of the probe at the records of TLS.
- One conjunction is divided: no primes, together with SHA-384, SHA-512 or PKCS#1, through `SigningKey::sign`. The paddings are run on
  `rsa`, the mapping of the error on `SigningKey::sign`, and a key without primes through both versions of the protocol.

**The checks were seen to fail:** a 256-bit tier that opens with the 128-bit kernel fails `tls_gcm_dispatch` and the lower test, and blinding
without fresh entropy fails the probe. Without the check of the private operation, a key without primes fails the lower
tests alone, since `SigningKey::sign` verifies its RSA signatures once more. This machine has no AVX-512, so the ZMM tier ran nowhere.

**CI:** each of the three workflows builds and runs `tests/probe.rs` with the cfg, in a target directory of its own, and
`ci_required_tests.py` takes the kind of the report, `workspace` or `probe`. Its lists are by platform and architecture. Its check of
the sources holds the names in `tests/probe.rs`, in the three lanes and in the lists to one another. No workflow was started.

**Border.** `crypto-split-border.py` compiles the unit tests of the upper modules too. A deliberate reference to something private failed. So did one
real one, `bool::from(Choice)` in `tls/secret.rs`, which only tests of the lower half have, and which is `declassify` now. The upper
half then compiled, tests included, with the items of slice 5 and no others.

**Checks:** A full `brokkr check` passed on the finished code. The clippy sweeps `windows-all`, `macos-all`, `aarch64` and
`riscv64` are clean, and so are `windows`, `macos` and `riscv64` with `--env "RUSTFLAGS=--cfg straumr_probe"`, which no lane runs. No test
was run on another platform. No bench was run.

**Left for others:**

- Slice 7: `scripts/ci_required_tests.py`, the three `tls-probe` lanes and the workflows name `straumr-tls`, whose target `probe` stays. `rustflags`
  reach every crate, so the cfg reaches `straumr-crypto` as a dependency. The testdata of RSA is read by both halves. `crypto-split-tests.py` counts every
  other `tls-` lane as the library of straumr-tls.
