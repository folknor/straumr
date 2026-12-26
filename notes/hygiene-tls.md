# Hygiene findings: certificates, trust and protocol of straumr-tls

Everything whose fix lands in `straumr-tls`, or in the DER of `straumr-crypto`: X.509,
trust, the protocol engines, the configuration, the drivers and the ureq
connector.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

Since then the cryptography has become `straumr-crypto`. Where an entry gives paths relative to
`crates/straumr-tls/src/`, those of `algorithm_oid`, `bignum`, `cipher`, `cpu`, `ct`, `der`, `ec`, `hash`,
`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.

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

## TLS-001 - An `Oid` type that holds its DER body

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Identifiers travel as `Vec<u64>`, `&[u64]` and `&'static [u64]` everywhere. That one choice causes findings BUG-010 and BUG-012, and costs:

- a caller's list of numbers can be one that has no encoding, so encoding it panics (BUG-010);
- an identifier with an arc beyond `u64` cannot be represented, so a sound certificate is refused (BUG-012);
- every extension, name attribute and algorithm that is read allocates a `Vec<u64>` only to be compared.

Move: `Oid(Cow<'static, [u8]>)` or similar, compared by bytes, made by a `const fn` from arcs (so a bad constant is a
compile error), by a fallible constructor from a caller's arcs, and by `is_canonical_oid` from the wire. `arcs()` becomes
an `Option` or an iterator for display. `Extension::oid`, `KeyPurpose`, `PolicyOid`, `NameAttribute::arcs`,
`UnsupportedExtension`, `SignatureAlgorithmIdentifier`, `OcspSingleResponse::hash_alg_oid` and `PrivateKeyInfo::alg_oid`
all take it. Enforce: by the type.

Bench: COVERED - `brokkr bench --iterations 1 x509-parse --case all --build allocations --count 100`, kv.allocations_per_op; the time is the wall of `brokkr bench x509-parse --case cert-leaf-read,crl` and `brokkr bench crl-ingest --size 5k-random,5k-reasons`. BUG-010 and BUG-012 are not shown.

## TLS-002 - One reader each for "signed object", "Extensions" and "AlgorithmIdentifier"

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Certificate`, `CertificationRequest`, `CertificateRevocationList` and `OcspResponse` each have their own `from_der`
envelope check, `from_pem`, `to_pem`, `parts()`, `signature_algorithm_oid`, `signature_algorithm`, and a verify function.
Below that there are eight walkers of `Extensions` (TLS-003) and about ten readers of an `AlgorithmIdentifier` (TLS-005). They have
drifted apart in what they refuse. Move: a borrowed `Signed<'a> { tbs, algorithm, signature }`, an
`Extensions<'a>` reader that owns framing, emptiness, duplicates and the count limit, and an
`AlgorithmIdentifier<'a> { oid, parameters }`. The four types become thin. Enforce: a text rule that
`read_default_false_boolean` is called in the one module that owns `Extensions` is enough to catch a ninth walker.

Bench: PARTLY - `brokkr bench x509-parse --case all` and `brokkr bench crl-ingest --size 5k-random,5k-reasons`, wall, and kv.allocations_per_op with `--build allocations`; in context `web-verify --staple all`. Missed: the reader of certification requests, and what each reader refuses.

## TLS-003 - Eight walkers of `Extensions`, which no longer agree

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

| Where | Duplicate refused | Empty refused | Count limit | Trailing bytes refused |
|---|---|---|---|---|
| `Certificate::read_extensions` | yes | yes | 64 | yes |
| `CertificationRequest::walk_extension_requests` | yes | yes | 64 | yes |
| `CertificateRevocationList::validate_extensions` | yes | yes | 32 | yes |
| `CertificateRevocationList::each_entry` | yes | **no** | 32 | yes |
| `CertificateRevocationList::crl_number` | relies on the third | | | |
| `ocsp::reject_unknown_critical_exts` | **no** | **no** | **no** | yes |
| `OcspResponse::nonce` | **no**, first wins | **no** | **no** | **no** |
| `sct::rebuild_tbs_without` | **no** | drops the field | **no** | partly |

The comments in the first four explain at length why a duplicate must be refused ("two parsers that disagree on which copy
wins"). The two of OCSP, also a signed object, do not do it: a response with two nonces is accepted, and `nonce()` returns
the first. `nonce()` calls neither `ext.finish()` nor `outer_ext.finish()`. `checked_status` calls `responses()` first,
which covers the trailing bytes but not the duplicates; a direct caller of the public `nonce()` gets neither. The CRL walkers
compare allocated `Vec<Vec<u64>>`, the other two borrowed bytes. Move: the rewrite in TLS-002. Enforce: see TLS-002.

Bench: PARTLY - `brokkr bench crl-ingest --size 5k-random,5k-reasons` (the two differ only by an extension on each entry) and `brokkr bench x509-parse --case crl,ocsp,cert-leaf-read`, wall, and kv.allocations_per_op with `--build allocations`. Missed: `nonce()`, `crl_number()`, `rebuild_tbs_without` and requests; no input has a duplicate or an empty list.

## TLS-004 - The builders of extensions silently make values that no reader takes, or drop what they were given

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

All functions in `extension.rs` are infallible, so they have nowhere to say no:

- `basic_constraints(false, Some(n))` drops the path length without a word;
- `extended_key_usage(&[])`, `certificate_policies(&[])`, `policy_mappings(&[])`, `name_constraints(&[], &[])` and
  `policy_constraints(None, None)` encode what `parse_extended_key_usages`, `parse_certificate_policies`,
  `parse_policy_mappings`, `parse_name_constraints` and `parse_policy_constraints` call malformed.
  Of the family only `key_usage` documents its case;
- `crl_distribution_points` and the constraints of `name_constraints` write any `&str` under an IA5String tag. A `subjectAltName` is
  checked before signing, these are not;
- `policy_mappings` takes `anyPolicy`, which the reader refuses.

"The extensions are the caller's own affair" is said on `issue_with_extensions`, but these are our own typed builders, not
raw bytes. Move: return `Result`, or take types that cannot be empty (`CaStatus` instead of `(bool, Option<u32>)` already
exists and rules out the first). Enforce: signatures, plus one round-trip test per builder.

Bench: N/A

## TLS-005 - A dozen readers of `AlgorithmIdentifier`, and one unknown curve with two names

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Read separately in `SignatureAlgorithmIdentifier::from_der`, `sigalg::algid_oid`, `uses_broken_hash`,
`checked.rs::read_opaque_algorithm`, `keys/pss.rs::decode_hash_algid`, `from_spki_der_with_rsa_policy`, inline in
`ocsp.rs::read_single_response`, `PrivateKeyInfo::parse`, `ParameterSet::read` in `mldsa/encoding.rs`, and three places in
`pbes2.rs`. `algid_oid` does not call `finish` on anything, so it accepts bytes behind the element.
`PssParams::decode` and `sigalg::pss_uses_broken_hash` read the same `RSASSA-PSS-params` twice; there the second copy has
a reason (it has to understand what the first refuses), and nothing but the comment keeps the two in step.

Written separately in `der::algorithm_identifier`, `ocsp::ocsp_hash_algid` (the same function with `null_params = true`),
`BoxedRsaPrivateKey::to_pkcs8_der`, `ParameterSet::algorithm`, `encode_curve_private_key`, the X25519 arm of `to_spki_der` and
`pbes2::encode_pbkdf2_algid`.

The divergence that a user sees: a public key on a curve that is not supported is `Error::UnsupportedAlgorithm`
(`from_spki_der_with_rsa_policy`), and a private key on the same curve is `Error::Ec(Malformed)`, because
`CurveId::from_ec_parameters_der` maps an unknown OID to `Malformed` (documented there). `AnyPrivateKey::from_pkcs8_der` promises
the opposite: "An algorithm this crate does not support ... yields `Error::UnsupportedAlgorithm`, in the envelope as in the
key". Whoever loads a secp256k1 key is told that it is damaged. Move: the rewrite in TLS-002, and an `Unsupported` variant in `ec::Error`.
Enforce: a test over the unsupported curves whose OIDs `x509::oid` already has under `cfg(test)`, for both halves.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*An unsupported curve is "unsupported" in a certificate and "malformed" in a key.*

`AnyPublicKey::from_spki_der` answers an EC key on an unknown curve with
`UnsupportedAlgorithm`. `CurveId::from_ec_parameters_der` answers the same OID
with `ec::Error::Malformed`, and all private key parsers go through it. So loading
a well-formed secp256k1 or Brainpool key file says "malformed elliptic-curve
encoding", and the operator looks for damage in a file that is fine. If the same
curve is written with explicit parameters, the answer is a third one,
`InvalidInput`.

Add `ec::Error::UnsupportedCurve`, return it from all three, and map it to
`UnsupportedAlgorithm` in `x509`. A table test over the curves in
`testdata/ec-explicit` and their OIDs, for both parsers, would hold it.

`BoxedEcdsaPrivateKey::from_pkcs8_der` has the same fault for a key of another
type: an RSA key gives `Malformed`.

Bench: PARTLY - `brokkr bench x509-parse --case cert-leaf-read,ocsp`, `brokkr bench key-load --key all` and `brokkr bench cert-issue --work prepare`, wall, and kv.allocations_per_op with `--build allocations`, for the cost of common readers and writers. Missed: the error for an unsupported curve, which is no measurement.

## TLS-006 - `Error::Malformed` says nothing, some two hundred times

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`grep` counts 239 lines with `Error::Malformed` over the nine files of certificates, CRLs, CSRs, names, OCSP and SCTs, tests
included. It carries no field, no rule and no position, and `Display` is "malformed X.509 structure". So a refused peer is
`CertificateReason::Malformed(Some(Malformed))`, the diagnostic event is `CertificateRejection::Malformed`, and an operator learns
that something in 2 KB of DER is wrong. Rule 6 of `reference/error-model.md` says of our errors: "They say which field broke
which rule." This one does not. It is a unit variant, so the information is lost where it is known. The comments at the sites
already hold the text.

Move: `Malformed(Fault)` with a closed, `Copy` enum of rules ("empty subjectAltName", "duplicate extension", "notBefore after
notAfter", "explicit FALSE", ...). It holds no text of the peer's, so rule 6 stays intact, and tests could pin the reason
instead of "is malformed", which today passes for the wrong cause as well. Enforce: by the type, as a unit
`Malformed` no longer exists.

Bench: N/A

## TLS-007 - Variants that name another event than the one that happened

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Error::UnsupportedAlgorithm` ("unsupported X.509 algorithm") also stands for:

- an unknown critical extension in an OCSP response (`reject_unknown_critical_exts`). A certificate gives
  `UnsupportedExtension` with the arcs for that, a CRL `CrlError::UnsupportedExtension`, and `OcspCheckError` has
  `ResponderCriticalExtension` for the responder's certificate. A test for CRLs even pins that "the reason never speaks of an
  algorithm". For OCSP it does;
- an unknown `responseType` in `basic_response_der`;
- an unknown SCT version in `sct::parse_one_sct`.

`Error::NameMismatch` ("X.509 certificate host name mismatch") and `Error::Expired` ("outside its validity period") are, in this
crate's sources, only made in `identity.rs`: the first for a string that is no host name, the second for a validity that ends before
it begins. Nothing was matched and nothing has expired. (`tls::pki` has reasons of its own for the real events.) So both variants
have lost their event. `straumr_server::tls::Identity::self_signed` passes them on to whoever types a wrong name.

`Certificate::verify_signature_with_policy` turns a refusal by the policy into `Error::Verification`, "signature verification
failed", although no signature was checked. `OcspResponse::verify_signature_with_policy` tells the two apart. The CRL has
no such method and its rustdoc sends callers off to write their own rules. Rule 4 of the error model: "could not check" is not "refused".

Move: variants for the real events, and drop the two. Enforce: not mechanically, but finding TLS-006's enum removes most of the
temptation.

Bench: N/A

## TLS-008 - Readers of EC and ML-DSA keys drop the cause of a failure

*From `tls-x509` and `tls-pubkey`; paths relative to `crates/straumr-tls/src/`.*

PKCS#8, X25519 and RSA imports keep the DER error, and an unreadable certificate in an OCSP response is told. Without a
cause are still:

- `ec/boxed.rs` and `ec/parameters.rs`: the DER or PEM error at nearly every step, so a wrong label, trailing data and
  a bad tag look alike. `ec::Error::InvalidInput` also covers an off-curve point, a scalar out of range, peers on
  different curves, a public key of another private key, and an explicit curve that is not supported;
- `ec/ecdsa.rs`: a failure of the nonce generator is `InvalidInput`;
- `mldsa/encoding.rs`: `mldsa::Error::InvalidKey` becomes `der::Error::Malformed`;
- `tls/crypto/sign.rs`: whatever ECDSA signing said becomes `HandshakeFailure`;
- `der/pkcs8/pbes2.rs`: every DER and PEM error is `BadEncoding`. That a wrong password and bad padding look alike is on
  purpose and has to stay.

Move: `Der(der::Error)` and `Entropy(RngError)` in `ec::Error` and for ML-DSA, as RSA has. Then
`clippy::map_err_ignore` for these modules, with an exception where the cause is withheld on purpose.

Bench: N/A

## TLS-009 - The parsers that read the most foreign input are not fuzzed

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Seen on the way. In `devtools/fuzz/src/main.rs`, `keys` calls `CertificationRequest::from_der` and drops the result. That
function checks one SEQUENCE header, so none of the CSR parser (`subject`, `extension_requests`, `requested_alt_names`,
`verify_self_signed`) is ever reached, and a CSR is what a CA service takes from strangers. No target calls `parse_sct_list`
or `reconstruct_precert_tbs`: only the raw extension value is fetched. `from_pkcs8_der` is called without a password, so
`pbes2` stops at `PasswordRequired`. Move: call the accessors as `x509` and `crl` do; a target for SCT lists; `pbes2` with
`max_iterations: 1` or so. Enforce: hard. A list of public `from_der`-like functions that the fuzzer must name would do, as a
script check.

Bench: N/A

## TLS-012 - The limits of the TLS crate have several homes, and no page lists them

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*`limits.rs` promises every bound and does not have every bound.*

"Every bound the TLS engines and drivers place on what a peer may send or make them hold." Missing:

- `KEY_UPDATE_SOFT_LIMIT` (`crypto/aead.rs`) and the AES-GCM cap `23_726_566` (`crypto/suite.rs`).
  The relation that `updates_for_write` relies on, soft limit below the cap, is asserted in a test
  module, against a second copy of the number.
- `MAX_CERTIFICATE_ENTRIES`, from `pki`, enforced in `codec/certificate.rs`.
- `PSK_BINDER_MIN` and the local `MOST`, with its unnamed `8 * 1024` for "the rest" of a hello, in
  `codec/extension.rs`. `MOST` is checked against nothing: the claim that the rest of a hello stays
  under 8 KiB is prose, and a further hybrid group moves it.

`tls-limits-owner` cannot notice. It wants `MAX_` or `MIN_` at the start of the name and the
declaration at the start of a line, so a suffix, another word, or a constant inside a function or
module passes. `codec/certificate.rs`, `codec/record.rs`, `codec/mod.rs` and `crypto/` are not in its
paths.

Move: bring the first in, with the assertion, or say in the module doc which are elsewhere and why
(the certificate count is `pki`'s, for one). For `MOST`, a test that builds the largest hello the
configuration can produce and compares.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*There is no list of the tunables, and the ones that are fixed cannot be found.*

`tls/limits.rs` is a good owner for what engines and drivers enforce, and `tls-limits-owner` holds it. What is outside:

| Value | Where | Why the lint misses it |
|---|---|---|
| `Backoff::FIRST` 50 us, `Backoff::LONGEST` 10 ms | `stream/signing.rs` | indented, and named neither `MAX_` nor `MIN_` |
| `MAX_CHAIN` | `tls/identity.rs` | the path is not listed |
| `MOST` and `8 * 1024` for ALPN | `tls/codec/extension.rs` | within a function |
| 64 for the record size limit | `tls/config.rs` | a literal |
| 8 tries for a probe file | `tls/keylog.rs` | a literal |

`SIGNER_WAIT_SLICE` is in `limits.rs`, and the backoff of the same wait is not. The lint's pattern anchors at the start of a
line, so any constant in an `impl` gets past it.

For a caller: none of the bounds can be changed (1 MiB of quiet bytes, 4 MiB queues, 128 KiB of handshake,
64 KiB of hello, 512 KiB while a signer works). That can be the right choice, but no page says "these are fixed on purpose", and
`docs/timeouts-and-errors.md`, which has a table for every other crate, has none for straumr-tls. So whoever looks for the TLS timeout
does not learn there that there is none (see TLS-095).

Move: these constants into `limits.rs`, widen the lint to `^\s*(pub..)?const \w+` with an allow list or at least drop the anchor and add `tls/identity.rs`, `tls/config.rs` and
`tls/keylog.rs`, and add a section for the TLS crate to the timeouts page. Enforced by: the wider textlint.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*The budgets of trust have several homes.*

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

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Limits outside `limits.rs`, and their numbers copied into prose.*

`x509/limits.rs` holds "fixed bounds for X.509 parsing and path verification". Elsewhere:

- `sct::MAX_SCTS` (32);
- 20 octets of a serial number, inline in `Certificate::read_serial` and twice more in rustdoc. The CRL reader and the OCSP reader
  do not have the limit, and the rustdoc of `CertificateRevocationList::crl_number` says "up to 20 octets per the RFC", which nothing
  checks;
- 1 to 32 octets of an OCSP nonce, inline in both builders, and 16 for a random one (see TLS-013);
- `STAPLE_MAX_AGE` in `tls/pki/revocation.rs`;
- `Pbes2Params::MAX_SALT_LEN` and the iteration bounds, which are public and well placed.

The numbers are copied into text that nothing keeps in step: `ParseLimit` ("64 in a certificate or a request, 32 in a CRL",
"256" twice), `certificate_policies` and `policy_mappings` ("At most 256"), `cert.rs` ("64 leaves room", "128 KiB"), `crl.rs`
("32 is far above"). `ParseLimit` is the public answer to "how much?", and it has the number only in prose. Move: public
associated constants, or `ParseLimit::max(self) -> usize`, which `Display` can then print (rule 6 allows numbers), and rustdoc
that links them. Enforce: `tls-limits-owner` in `brokkr.toml` does this for the engines; its `paths` do not include `x509/`
or `der/`. Inline numbers escape it.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*The answer to "what does this module limit or tune" is spread.*

`docs/tls-trust.md`, "Path limits and search budgets", has about half of `VerifyLimits`: certificates, bytes, depth, signatures, expansions,
closures and comparisons. It is a hand copy of `x509/limits.rs`, in step today, and nothing keeps it so. The other half is in no
document I found: 64 and 32 extensions, 256 policy entries, 1,000 policy nodes, 8 attributes in an RDN. Nor are the 32 SCTs and the PBES2
bounds, which are outside `limits.rs`. The missing ones are those that an operator meets as `LimitExceeded`, also without
the number. Move: with TLS-012, `ParseLimit` can say it, and the table in `docs/tls-trust.md` gets the rest. Enforce: a unit test
that finds each number of `VERIFY_LIMITS` in that section, as `public_suffix.rs` reads its notice and generator.

Bench: N/A

## TLS-021 - How strict a version field or an empty list is depends on the object

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- Explicit v1 is refused in a certificate, accepted in a CRL (`[0]` for v1) and accepted in an OCSP response (documented there).
- Extensions in a v1 certificate are refused "historically a downgrade vector". In a CRL without a version they are read:
  `tbs_after_algid` checks the number and forgets it. RFC 5280 section 5.1.2.1 asks for v2 then.
- `revokedCertificates` that is there and empty is accepted; section 5.1.2.6 has it left out. `crlEntryExtensions` likewise (TLS-003).
- A critical `invalidityDate` in a CRL entry is passed over as a "recognized, non-critical hint". A critical `cRLNumber` or
  `authorityKeyIdentifier` is refused, since the RFC wants those non-critical. It wants that of `invalidityDate` too.
- `CrlBuilder` refuses an empty issuer. `CertificateRevocationList::from_der` does not look at the issuer at all, though its
  type says "a CRL whose entries cannot be read ... never exists"; `CrlStore::add` finds an unreadable one, and an empty one passes.
- The CRL's version check is written twice, in `tbs_after_algid` and `inner_signature_algid_der`. The certificate's version is skipped
  unread in three walkers (`tbs_after_algid`, `serial_number`, `inner_signature_algid_der`) and read in a fourth.

None of these admits a revoked certificate as far as I can tell. They are disagreements about what a well-formed object is. Move: the rewrite in TLS-002, and
a `Frame::read` for CRLs as there is one for certificates. Enforce: one table-driven test over all four objects with the
same faults.

Bench: PARTLY - `brokkr bench crl-ingest --size 5k-random,5k-reasons` and `brokkr bench x509-parse --case crl,ocsp`, wall: what stricter checks and a `Frame::read` for CRLs cost. Missed: the disagreements themselves, since every input is well-formed.

## TLS-022 - Four rules for a v2 PKCS#8 envelope, and a second parser

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*A v2 PKCS#8 key without its public key is fine or not, by algorithm.*

`PrivateKeyInfo::parse` accepts version 1 without `publicKey`. `BoxedRsaPrivateKey::from_pkcs8_info` refuses that; EC and X25519
accept it; ML-DSA has a reader of its own that refuses it and also takes no attributes and no explicit `[1]` spelling, which
the other three accept. The RSA comment admits the difference to "existing EC formats", but the repository says there is no backwards compatibility
to keep, and X25519 is no EC format. Move: decide once in `PrivateKeyInfo::parse`, with ML-DSA's stricter
profile as a check on the parsed value (`attributes: bool`, `explicit: bool`) instead of a second reader. Enforce: one
table-driven test over all key types.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*There is a second PKCS#8 parser, for a reason, and with different rules.*

`mldsa/encoding.rs::from_pkcs8_der` walks the envelope itself, because
`PrivateKeyInfo::parse` accepts attributes and forms of the public key that RFC
9881 does not. `AnyPrivateKey::load` parses once, sees the OID, and gives the raw
bytes to the second parser. What a v2 envelope may look like is then decided per
key type in four places:

- RSA: v2 exactly if there is a public key.
- EC: v2 without a public key is fine.
- X25519: whatever the parser lets through.
- ML-DSA: v2 needs a public key, no attributes.

If `PrivateKeyInfo` recorded whether attributes were present and which tag the
public key had, each type could state its rule in one line and the second walk
would go. The duplicate has a real reason today, and the comment in `keys/private.rs`
gives it. What keeps the two in step is only the tests of each.

Bench: PARTLY - `brokkr bench key-load --key all`, wall, and kv.allocations_per_op with `--build allocations`; mldsa65 is the key that is parsed twice, though the expansion of its seed is most of the time. Missed: which v2 envelopes are taken.

## TLS-023 - Whether an exported private key is wiped depends on its type

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*The same secret is wiped or not, by key type.*

`PrivateKey::to_pkcs8_der` of ML-DSA returns `Zeroizing<Vec<u8>>`. The ones of RSA, ECDSA and X25519, and the two for SEC1 and PKCS#1,
return `Vec<u8>`, and `into_plain` exists to take the wrapper off. Every caller inside the crate wraps the result again
(`Zeroizing::new(self.to_pkcs8_der())` and its kin, eleven times), and an application that does not know has the key left in freed
memory. All `*_pem` functions return a `String`. Reading is alike: `base64_decode` and `pem_decode` build the bytes in a
`Zeroizing` buffer and return a plain one.

Inside, two spellings of the same care exist: `Zeroizing::der_tlv` and `der_concat` (RSA, ML-DSA), whose comment says why, and the older
`Zeroizing::new(encode_octet_string(..))` with a hand-sized `Vec` and a loop (`encode_curve_private_key`, `to_sec1_der` and
`to_pkcs8_der` in `ec/boxed.rs`). The older one ends in a plain `encode_sequence`.

RSA and EC keys also have `to_pkcs8_*_encrypted`; X25519 and ML-DSA do not, and their owners have to go through `pbes2::encrypt`. `AnyPrivateKey` can read
all four and write none. Move: a `Secret` return type for all of them, the `der_*` helpers everywhere, and the writers on
`AnyPrivateKey`. Enforce: the signature. A text rule for `fn to_(?:pkcs8|pkcs1|sec1)\w* .*-> .*(?:Vec<u8>|String)` would hold it.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Five ways to build a PKCS#8 key, and two promises about wiping it.*

The envelope (version, algorithm, OCTET STRING) is assembled in
`rsa/codec.rs::to_pkcs8_der`, `ec/boxed.rs::to_pkcs8_der`,
`der::pkcs8::encode_curve_private_key` (X25519) and
`mldsa/encoding.rs::to_pkcs8_der`; the SEC1 form in `ec/boxed.rs` is a fifth of the
same shape. RSA and ML-DSA use `Zeroizing::der_tlv` and `der_concat`. EC and X25519
size a `Vec` by hand and `extend_from_slice`. All four need the same care, and the
helpers that give it exist in `der/writer.rs`.

The results differ as well: ML-DSA returns `Zeroizing<Vec<u8>>`, and RSA, EC and
X25519 return a plain `Vec<u8>` with the private key in it. Every in-crate caller
wraps it again; outside callers have to know. All `*_pem` forms return a plain
`String`.

One `der::pkcs8::encode(alg, params, key) -> Zeroizing<Vec<u8>>` for all four.
Enforceable by return type: private key material leaves only in `Zeroizing`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Raw secret bytes leave the types in three ways.*

- `BoxedEcdsaPrivateKey::to_bytes` returns `Zeroizing<Vec<u8>>`.
- `X25519PrivateKey::to_bytes` returns `[u8; 32]` and tells the caller to wipe it.
- `MlKem*DecapsKey::to_bytes` returns `[u8; 2400]` or `[u8; 3168]`, likewise.

Imports have the same split: `X25519PrivateKey::from_bytes` and
`MlKem*DecapsKey::from_bytes_validated` take the array by value, so a copy stays
with the caller, while `from_seeds` and ML-DSA borrow. Return `Zeroizing` and
borrow on import.

Bench: N/A

## TLS-024 - Representations of the same thing at the boundary of the module

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- Serial numbers: `SerialNumber` when read, `u64` in every function that issues, `&[u8]` in `revoke`. A certificate with an
  ordinary 16 or 20 octet serial cannot be issued again with the same one, and a CA that wants more than 64 bits cannot have them.
- `cRLNumber`: `u64` in, `Vec<u8>` out. An issuer cannot take its last list's number and add one if it came from another CA
  tool with a longer one.
- Addresses: `core::net::IpAddr` in `ReferenceName`, `SanIp`, `GeneralName::IpV4` and `IpV6`, and `IpSubtree`, with conversions
  written out in `identity.rs`, `cert/parse.rs` and `tls/pki/identity.rs`.
- Time: `Time` keeps the seconds and a string beside them, and three functions tell the string's form by its length (13 or 15).
  `as_str()` gives a two-digit or a four-digit year depending on the year.
- `Time::to_unix` turns every date before 1970 into 0. `to_unix_checked` exists, all production callers use it, and I found
  the other only in tests. It is public and has the shorter name.

Move: `SerialNumber` and a number type everywhere, `IpAddr` everywhere, `Time` as seconds with the text made when written, and
only the checked conversion. Enforce: signatures.

Bench: PARTLY - `brokkr bench --iterations 1 x509-parse --case cert-leaf-read,cert-leaf --build allocations --count 100`, kv.allocations_per_op, for the string in `Time` and the Vec in `SerialNumber`; `brokkr bench cert-issue --work prepare` for the writing. Missed: addresses, cRLNumber and `to_unix`, which are API shape.

## TLS-027 - `Certificate` is a byte string that is parsed again for each question

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Certificate::from_der` checks one SEQUENCE header. Some thirty accessors then walk the DER from the start, through
`parts`, `tbs_after_algid`, `version` and `walk_extensions`, each with a slightly different idea of which preceding fields it
validates: `issuer()` ignores the version, `subject_der()` does not check the issuer, `spki_der()` checks both names and the
dates, any extension accessor checks all of it. So which faults a caller hears of depends on the question. Fifteen or so accessors are the same
twelve lines around a different parser, beside `Contents::extension`, which has the same parsers in one match.
The certificates of the TLS path take the other road (`CertFields`), so there are two readers of a certificate that have to
agree, and the fuzzer's `assert_eq!(c.check_well_formed(), Ok(()))` is what holds them together.

The CRL has shown the better shape: "a CRL whose entries cannot be read ... never exists". Move: `Certificate` is always
well-formed (`Frame::read` in every constructor) and keeps the ranges of its fields, as `Listed::serials` does. Accessors become
infallible slices, or parse one extension. What needs a certificate of any kind (`from_der` for a pin, a store that lists what it skips)
gets a type of its own with little on it. The same for the CSR: today `subject()` works on one whose signature nobody has checked, and only
rustdoc says so. A `VerifiedRequest` from `verify_self_signed` would let `issue_from_csr` ask for the proof. Enforce: by the type.
This is a big rewrite and I think it is the right one, after or together with TLS-002.

Bench: COVERED - `brokkr bench x509-parse --case cert-leaf-read,cert-leaf-many-read,cert-leaf,cert-leaf-many`, wall, and kv.allocations_per_op with `--build allocations`: in the -read cases each accessor walks the certificate anew, the others are the strict decode. Requests are in no bench.

## TLS-035 - The five seconds for revocation on Windows cannot be changed or seen

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`REVOCATION_MILLIS` is a private constant. A caller with a handshake limit of two seconds
cannot lower it, and one behind a slow proxy cannot raise it. `CertGetCertificateChain` cannot be
interrupted, so this is the only bound on that wait. The rustdoc of `SystemTrust` says
"an accumulated timeout" without the value. Only the guide gives it, as a second copy.

macOS has no such bound at all: `SecTrustEvaluateWithError` may fetch intermediates for as long
as it likes. The rustdoc says it "can block" and gives no duration.

Repair: a setting on `SystemTrust` with this default.

Enforce: no, beyond having one constant that the docs link to.

Bench: NONE - needs Windows with a slow or dead revocation server, and macOS; no bench runs `SystemTrust`.

## TLS-038 - The same class of event is loud in one place and quiet or missing in another

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

Bench: N/A

## TLS-039 - Events about trust name no subject

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

- `TlsCrlSkipped(reason)` says why a list was skipped and not which. A store with thirty lists
  gives thirty equal lines. `CrlId` is at hand.
- `TlsPathVerificationFailed(reason)` has no position, though the `Fault` beside it does.
- No event of the search can be tied to a connection. In a process with many, the lines of two
  handshakes mix.
- One refused chain can give an event for each candidate edge, up to the 512 expansions.

Enforce: by the shape of the variants, once they have the fields.

Bench: N/A

## TLS-041 - Both platform verifiers begin with the same checks, already in another order

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

Bench: N/A

## TLS-047 - What a stapled response could not tell is lost on a platform path

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`staples::says_revoked` gives `false` if the certificate, the issuer or the response cannot be
parsed, if the signature fails and if the response is stale. The module says that "whatever
cannot be verified is left to the platform", which is a decision. But the built-in verifier
refuses a peer for the same response, and nobody can see that ours was skipped. One case is
ours alone: an issuer that Windows accepts and `Certificate::from_der` does not, for some
detail of encoding, switches off the check that this module exists for.

`path.rs` avoids this by reading only the parts it needs. `staples.rs` could use
`check_for_cert_with_issuer_info`, which needs only the name and the key of the issuer.

Enforce: return `Checked | Unverifiable(reason)` in place of `bool`, and report the second.

Bench: NONE - `staples::says_revoked` runs only behind the verifiers of Windows and macOS. web-verify checks a staple on the path of the built-in verifier.

## TLS-050 - Production never has a policy requirement, and tests run another verifier

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

Bench: PARTLY - `brokkr bench web-verify --staple none`, wall, and kv.allocations_per_op with `--build allocations`: the leaf and its issuer have certificatePolicies, so the policy state is in there, under the signatures. Missed: a caller's policy requirement, which nothing can set, and the state by itself.

## TLS-053 - Some codes of macOS are still only typed by hand

*From `tls-trust`; paths relative to `crates/straumr-tls/src/system/`.*

A test on macOS compares eight codes for trust and certificates in `macos_decide.rs` with the headers of the SDK. The
operational codes there have no such check. Neither have the keys that `SecTrustCopyExceptions` uses ("SHA1Digest",
"SSLHostname" and so on), which Apple does not document. If a release of macOS renames one, the exemption of the name
starts to refuse and an unknown issuer loses its reason. Both fail closed, and only the workflow for macOS would show it.

Bench: N/A

## TLS-057 - The handshake header and its 24-bit length are decoded in four places

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`ReadCursor::u24`, and by hand with shifts in `HandshakeReassembly::pop` (`conn/records.rs`),
`ClientHelloPeeker::decode` (`peek.rs`) and `adopt_sent_client_hello` (`conn/client12.rs`). The
literal `4` goes with it: `raw.get(4..)` in `on_encrypted_extensions`, `[4..n]` in the peeker.

The encoders are as scattered. A `Finished` message is built by `build_finished` in `client.rs`,
`client12.rs` and `server12.rs`, and inline by `send_finished` in `server.rs`. Three of the four
write the 24-bit length by hand beside `with_len_u24`. A `Certificate` message is built four times
and a `CertificateVerify` three times, and `CertificateVerify` is also decoded three times
(`c.u16()`, `c.vec_u16()`, `c.expect_empty()`), while every other message of the handshake has a
struct with `encode` and `decode` in the codec.

Move: `Finished`, `CertificateVerify`, `CertificateList::encode` and `EncryptedExtensions` in the
codec, over `RawExtension` lists. `server.rs` also has five hand-written copies of "type, then
length-prefixed body" where `encode_extensions` exists and is private.

Enforceable: a text rule that `hs_type::` constants are pushed or put into a `vec!` only in `codec/`,
and `<< 16` nowhere else in the engines.

Bench: COVERED - `brokkr bench tls-negotiation --versions tls12,tls13,server-tls12 --client-auth yes`, kv.us_per_handshake, and kv.allocations_per_op with `--build allocations`. The keys and signatures are most of the time, so the allocations show a change of the codec better.

## TLS-065 - No limit can be changed, by an operator or by a test

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

All limits are `pub(crate) const`. Two consequences:

- A deployment with something larger, a long ML-DSA chain with staples or a proxy that sends
  thousands of tickets, meets `MAX_HANDSHAKE_REASSEMBLY` or the quiet budgets and has no setting.
  `Identity::new` accepts a chain of up to 16 MiB (`MAX_CHAIN`), and its rustdoc warns that our own
  engines read 128 KiB.
- Tests have to send the real thing: 4 MiB to reach the output cap, 64 KiB for the selector, a
  thousand messages for the quiet count. The early-data budget is the exception.
  `skip_rejected_early_data(budget)` takes it as an argument, and its tests use 64 and 1024 bytes.

Move: a `ReceiveLimits` value held by `RecordBuffers` and the selectors, `Default` from the constants,
handed in through `EngineCommon`. Which fields become public settings is a separate decision. The
compile-time relations become a `validate` at `build`, plus the assertions on the default.

Bench: N/A

## TLS-068 - Local limits are reported as faults of the message, each in another way

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

| Limit | What the operator is told |
| --- | --- |
| hello over `MAX_HS_PEEK` | `Decode`, "TLS decode error" |
| more than `MAX_EXTENSIONS` | `Decode` |
| handshake message over 128 KiB | `RecordOverflow`, "TLS record-size limit exceeded", though every record was fine |
| retry cookie over 8 KiB | `IllegalParameter` |
| too many certificates | `Certificate(Limit(CertificateCount))` |
| floods | `PeerFlood` or `QuietLimit` |
| unread plaintext | `PlaintextBufferFull` |

The error model asks that a kind name one event and whose it was, and that a limit be named. The
variant `RecordOverflow` documents only the two record bounds. A chain that is too large for us is the
likely case in practice, and its message sends the reader after the record layer or a TLS proxy.

Move: `Error::Limit(TlsLimit)` with a variant for each constant, and one function from it to the alert
that each has today.

Enforceable: if the limits come through one type (finding TLS-065), its check functions return that error
and no site chooses.

Bench: N/A

## TLS-069 - Whoever reads the error learns the kind of fault and nothing else

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Decode`, `IllegalParameter`, `UnexpectedMessage` and `HandshakeFailure` carry nothing, and cover
nearly all refusals of the engines. "TLS illegal parameter" can be any of dozens of checks: the
sentinel, a session id, an unoffered suite, a second share, a cookie, an ALPN list, a CCS, a PSK
binder. The code knows exactly which, usually with an RFC section in the comment above the `return`,
and drops it. There is no diagnostic event either: from the engines come only
`TlsEntropyUnavailable`, `TlsServerSelected12` and `TlsPlatformNameMissing`. A handshake that fails
between two parties leaves its operator with a debugger or a capture.

`NothingInCommon`, `OfferRefused` and `Certificate` show that the crate can do better, and they are
where it matters most. This is the rest.

Move: `struct ProtocolFault { alert, message: HandshakeKind, rule: Rule }` with a fieldless enum of
rules. It is small, `Copy`, says which field broke which rule as error-model rule 6 wants, and quotes
nothing of the peer. The four variants become one. Tests that pin `Err(IllegalParameter)` today, and
would pass if another check fired first, would pin the rule.

Enforceable: by the type, since an error without a rule could not be made.

Bench: N/A

## TLS-070 - `HandshakeFailure` and `IllegalParameter` are also used for our own faults

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The error model has "a wrong setting is not the peer's fault". Against it:

- **Our own signing failed**: `sign_rsa_pss`, `sign_rsa_tls12` and the ECDSA arm of `SigningKey::sign`
  (`crypto/sign.rs`) give `HandshakeFailure`, sent as `handshake_failure`. `OwnSignatureInvalid`
  sits in the next arm.
- **Our own hello does not encode**: `try_encode`, `try_server_name`, `try_alpn_protocols`. All three
  guard what `build` has already checked (`alpn_names`, `alpn_fits`) or what a parsed `DnsName`
  cannot be.
- **A state that cannot be**: `emit_hello_retry_request` and `process_client_hello` in `server.rs`
  (four sites), and an unknown group in `Reserved::new`, `kex::tls13::server`, `client12.rs::ecdhe`
  and `send_server_key_exchange`. Everywhere else the engines use `InappropriateState` for it.
  `receive_key_update` uses `IllegalParameter` for missing traffic secrets, blaming the peer.
- **Misuse of the exporter**: a reserved label or too much output is `IllegalParameter`, documented
  as "the peer supplied ...".

`Error::client_fault` has a comment that apologises for exactly these two double meanings, and
classifies both as the peer's. So an internal fault reaches a user of the ureq connector as the
server's.

Move: `InappropriateState` or a new `Internal` for the first three, and a variant for the exporter's
caller. Then drop the comment.

Enforceable: after finding TLS-069, `HandshakeFailure` need not exist as a bare variant.

Bench: N/A

## TLS-075 - The state of a handshake is spread over options that the state enum implies

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Session12` was made so that "a handler that needs both takes them from one place instead of trusting
the call order". The TLS 1.3 engines and the rest of the 1.2 ones still trust it. `ClientConnection`
has `suite`, `hs`, `client_hs_secret`, `exporter_secret`, `cert_chain`, `negotiated_group`,
`pending_flight` and the pair `cert_request_received` / `cr_signature_algorithms` as separate fields
beside a `State` that determines which are set. The servers have the same: `client_leaf_key`,
`negotiated_sig_scheme`, `ske_scheme`, `peer_share`, `group`, `ephemeral`. The result:

- dozens of `ok_or(InappropriateState)` that can only fire for a bug, and are never tested;
- two `take()`s of a flight beside a state that says there is one;
- cleanup by hand: `send_close_notify` lists what to drop, differently in all four engines. The 1.3
  client goes to `State::Cancelled`, and the 1.3 server has no such state and stays in `WaitClient...`;
- `on_client_finished` in `server12.rs` re-checks that a required certificate was seen, and says that
  the invariant "otherwise rests solely on state-ordering".

`ClientExchange` inside `State::WaitServerHello` shows the other way: advancing drops the keys.

Move: each state carries what it needs, and what outlives the handshake goes into one
`Negotiated` value, built once at the end. This is a rewrite of the four engines' state and would
remove findings BUG-002 and TLS-073 with it. It is worth it: the property "a server that requires a certificate
reaches `Connected` only with a verified one" would be in a type.

Bench: COVERED - `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.held_bytes_per_connection and kv.inline_bytes_per_connection, for what is left of the handshake; `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake, for a handshake with the new states. The hand cleanup in `send_close_notify` is not measured.

## TLS-077 - Four engines repeat what is the same for all

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`is_handshaking`, `is_handshake_complete`, `close`, `abort`, `write_tls_into`, `wants_write`,
`pending_output`, `take_received_into`, `record_size_limit_negotiated` and the key update counters are
written per engine with the same body and mostly the same doc, and then once more per engine as
forwarders in `connection/engine.rs`, which is 400 lines of little else. `conn/common.rs` and
`record12.rs` already share the loops behind `Engine13` and `Engine12`.

It has cost something already. `RecordBuffers::feed` is preceded by `compact` in 1.3 and not in 1.2.
`take_received_into` holds data back before completion in the 1.3 client only, by a check in the
engine, and elsewhere by other means. `record_size_limit_negotiated` was forgotten for 1.2
(finding TLS-078).

Move: a shell `Engine<V: Version, R: Role>` that owns the record core, `Closed` and the accessors,
with the role's handlers as the only thing that differs. `Observed` is then implemented once.

Bench: COVERED - `brokkr bench tls-bulk --suite tls13-aes128-gcm,tls12-ecdhe-ecdsa-aes128-gcm --record-bytes 256`, wall, for the record paths of both versions (`feed` and `compact`); `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake; `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.inline_bytes_per_connection.

## TLS-080 - A downgraded client reads its own hello back from bytes

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`adopt_sent_client_hello` parses the ClientHello that this process built a moment ago to find the
suites, groups, schemes, random and OCSP request that the 1.3 engine still has as values. It can fail
with `Decode`, which would blame a message that nobody else wrote. The bytes themselves are kept three
times: in the transcript, in `sent_client_hello` (cloned for every client, also one that offers TLS
1.3 alone, and held for its life) and in `ClientSelector::sent_ch`.

Move: the 1.3 engine hands over a `SentHello { bytes, random, suites, groups, schemes, extensions }`
by value. The transcript bytes move with it. `ClientHello::find` of extensions is then not needed, nor
the hand-written header parse of finding TLS-057.

Bench: COVERED - `brokkr bench tls-idle --build allocations --side client --protocol tls12,tls13`, kv.heap_bytes_per_connection, for the hello that is held for life; `brokkr bench --iterations 1 tls-negotiation --versions server-tls12 --build allocations --count 1000`, kv.bytes_per_op and kv.peak_bytes, for the downgraded client that reads its own back.

## TLS-081 - What a server supports is parsed several times from one hello

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`process_client_hello` calls `parse_client_key_shares` and `parse_supported_groups` twice each,
`check_client_pre_shared_key` up to three times (with `Ch1Immutable::from_ch`), and
`ext::find(KEY_SHARE)` six times. `ServerConnection12::on_client_hello` asks `client_offers_tls13` only
for its error, then walks `body[1..]` itself to look for `[3, 3]`. The function is 330 lines long
and mixes form, policy and choice, so whether a check has run before a value is used depends on
reading all of it.

Move: `OfferedHello::parse(&ClientHello)` in the codec: every known extension once, typed, with the
rules of form that do not depend on us (order of `pre_shared_key`, pairs of extensions, duplicates).
Both servers and the peeker take that. `supported_versions` becomes a list with `contains`.

Bench: COVERED - `brokkr bench tls-negotiation --outcome no-group`, kv.us_per_handshake: the server reads the hello and refuses before it makes a key (the client's hello is in it too). Also kv.allocations_per_op with `--build allocations`, there and with `--versions both,client-tls12`.

## TLS-082 - `TlsServerSelected12` cannot be acted on

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

It is reported once per downgrade, with no field: not which connection or suite, and nothing to tell
two apart. Its counterpart, a server that serves TLS 1.2 to a client, has no event. A client pinned to
1.2 has none either. If the question is "who still speaks 1.2", neither side answers it. The events
of straumr-server have an `id`. The TLS engines have none to give.

Move: a completed-handshake event with version, suite, group and whether there was a retry, all
numeric or fieldless and so within the rules of the diagnostics crate, for both roles, emitted where
`Connection` first sees completion. `TlsServerSelected12` is then a special case and can go.

Bench: N/A

## TLS-085 - Every enforcement rule over the engines lets something through

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

Every rule in `brokkr.toml` that covers this scope has something in it today that it was meant to
stop. Together, since the fix is one edit:

| Rule | Passes today | Why |
| --- | --- | --- |
| `tls-limits-owner` | `PSK_BINDER_MIN`, `MOST`, `KEY_UPDATE_SOFT_LIMIT` | name prefix, `^` anchor, paths |
| `tls-record-size-owner` | `1usize << 14`, three in production | pattern, and `crypto/**` excluded |
| `tls-codepoint-owner` | `ExtensionType(44)`, `CipherSuite(TLS_FALLBACK_SCSV)`, the table of `offer_name` | hexadecimal literals only, paths |
| `tls-engine-no-expect-set` | the `expect` in `server.rs`, two in `hash.rs`, two `unreachable!` | goes by the word "set", `conn/` only |
| `tls-no-allow-dead-code` | nine `allow(unused_imports)`, one `expect` over a whole `impl` | one lint name |

Where a type can do it (findings TLS-056, TLS-058, TLS-060, TLS-069, TLS-076), it is the better tool, since none of these
patterns could be written so that the next variation is caught.

Bench: N/A

## TLS-090 - The `io::ErrorKind` of a TLS failure is chosen at each call site

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`TlsStream::fail(kind, error)` takes both. All callers but one pass `InvalidData`, and `feed` passes `UnexpectedEof` for
`Truncated`. `into_parts` uses `other` for `OutputQueued`. `stream::invalid` and `invalid` in straumr-http's `tls.rs` are the same function
twice, and the example in the documentation of `Connection::drive` uses `other` for the same errors.

A signer that failed, no entropy, no clock reading and a verifier that could not check are all `InvalidData`, which says that the
peer sent something bad. The error model separates exactly these ("could not check is not refused"). The split exists in the crate, as
`Error::client_fault`, but only under `cfg(feature = "ureq")` and `pub(crate)`.

Move: `Error::kind()` in `tls/error.rs`, exhaustive, and `Failure::Own(Error)` without a kind. Make `client_fault`
independent of ureq and public, with a role: straumr-proxy (`ProxyTlsFault`) and straumr-http want that answer as well. Do not
add `From<tls::Error> for io::Error`, since `Error::of` relies on the stream having made the payload.
Enforced by: the signature, since a kind can then not be passed.

Bench: N/A

## TLS-092 - A configuration that trusts nobody builds, and fails at the first peer

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`ClientConfig::builder(policy).build()` without roots gives a configuration, and every handshake with it ends as
`UnknownIssuer`, which blames the server. The same with `ClientAuth::new(RootCertStore::new(), true)`: the server
starts and turns every client away, with nothing in the log that says why it never could have worked.
A root file that parsed to nothing, or a forgotten `.roots(..)`, is found on the first connection and points at the
wrong party. `RootCertStore::configured` and `native` refuse an empty result for this reason. The builders do not.

The error model says "a connection cannot fail over its configuration". It is documented ("trusts nobody yet"), and
`the_configuration_decides` in `connector.rs` pins that an empty store stays empty, so it is a decision to revisit
and no oversight. The README's own example of policies builds such a configuration only to call `offer()`, for which
`ClientPolicy::offer` exists.

Move: `ConfigError::NoTrust` from `build` if the built-in check is on and the store has no anchor, and the same for `ClientAuth`
with `required`. For clients that are optional the same store is no better. A test that wants to trust
nobody says so with an explicit constructor. Enforced by: a typestate would do it (`builder(policy, trust)` with a
`Trust` that has no empty value, as the server's builder already demands an identity), and it also solves TLS-093.

Bench: N/A

## TLS-093 - Trust depends on the order of the calls, while the policy next to it does not

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

Policies are proven order-independent by an exhaustive test. Trust in the same builder is not:

- `dangerously_accept_invalid_certificates()` then `dangerously_accept_invalid_hostnames()` turns the chain check back on.
  The other order turns off everything.
- `platform_verifier` and `system_trust` after an exemption remove it. Before, they keep it.
- `server.stapled_crl(x).identity(y)` drops the staple. The other order keeps it.
- `roots` and `platform_verifier` in any order conflict, and that one is an error.

Each is documented at its method. For a caller that sets options from a settings file the result depends on
the order in which the file is read. The first case is the sharp one: the same two calls give either a check of the
chain or none at all.

Move: one `trust(Trust)` setter with `BuiltIn { roots, names }`, `Platform { verifier, names }` and `Unchecked`, and staples as part of
a `ServerIdentity`. Then there is no order. straumr-http's `Source` has this shape already. Enforced by: the types.

Bench: N/A

## TLS-094 - The rule for issuers is set in two places

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`ClientPolicy::issuers` and `ClientConfigBuilder::issuers` write the same field, and the last call counts, whichever it was. The doc
calls it "the one part of a policy that a builder can change". straumr-http has a third, `TlsPolicy::with_issuer_policy`, over
both. It exists because `TlsPolicy::custom` hands over a finished configuration that must still be overridden, and a
policy cannot be changed after that. Move: if `to_builder` gave access to narrow the policy
(`narrow(|policy| ..)`, which can only remove), the special setter would go, since a rule for issuers is part of that. Enforced by: not
having the method.

Bench: N/A

## TLS-099 - Outside Unix the key log has almost no protection, and only the docs say so

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

On Windows neither owner nor permissions are looked at. The file inherits those of its directory, so in a shared directory other users can
read the session secrets. The rustdoc has it in its last paragraph. Nothing at run time tells the caller, who asked for an "owner-only" file by
using this function and not `File::create`. Move: set a DACL for the owner (`windows-sys` is already there, but optional), or
refuse on systems without a check unless called by a name that says so. Enforced by: a Windows test in CI.

Bench: N/A

## TLS-100 - The waits for a signer use the ambient clock and cannot be tested without waiting

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`docs/timeouts-and-errors.md` says that each crate takes its clock at its configuration boundary, and lists all but this one. In
straumr-tls the monotonic clock is `Instant::now()` directly in `await_signer` (`stream.rs`) and in
`schedule`, `pause` and `run_timers` (`stream/reactorless.rs`), with a `thread::sleep` in `TlsStream::new`. `Readiness::wait_timeout` shows how
it can be done: `poll_until_ready` takes a clock and is tested by script.

What follows: the server drives TLS under `Clocks::monotonic`, with its own wait through `new_awaiting`, but the driver
inside still ends a `Pause` by `Instant::now()`. A server on a manual clock therefore mixes two clocks in one
handshake. The async driver has no hook at all, so over `TokioClock` with paused time a signer that polls waits
in real time.

Move: `await_signer` should ask the `wait` callback whether the pause is over (`Awaited::signer` says so already), and the
`Instant` in the loop goes. For async, let the pause come from a `straumr_time::Clock`, with the timer thread as the default.
Enforced by: `disallowed_methods` for `Instant::now` in this crate, with an `#[expect]` at the default clock.

Bench: PARTLY - `brokkr bench tls-connect --signer polled --driver blocking,tokio,futures-io`, record.child.signer_done_to_resume_p50_us and kv.resumes_per_handshake: that the pauses stay as they are when their clock changes. Missed: a manual or paused clock, which is for a test.

## TLS-101 - A blocked platform check leaves a thread for every attempt

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

A handshake whose verifier blocks starts a thread of its own (`Worker::new` in `stream/reactorless.rs`). Dropping the future does
not end the check, as documented: the thread stays until the verifier returns. `SystemTrust` on Windows and macOS is such a verifier, and
can wait on the network for revocation or missing roots. If that hangs, every connect
timeout leaves another thread behind, and a client that tries again, or a pool with many origins, adds one with
each try. Nothing counts or bounds them, and no event says that it happens. straumr-proxy has a quarantine for the
same situation with PAC scripts (`ProxyPacWorkerQuarantined`).

Move: a bounded pool for verifier checks in the crate, with an error (`VerifierUnavailable`) and an event when all
places are taken by checks nobody waits for any more. Enforced by: a test with a verifier that never returns and N cancelled handshakes, counting live
workers. From reading. How long the systems can really block was not measured.

Bench: COVERED - `brokkr bench tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000`, record.child.threads_at_start, threads_at_end and stuck_at_end: now a thread for each abandoned check, with a pool at most its size, and then refused, timed_out and stuck_refused say who paid. `--concurrent 256` without `--abandoned` gives verifier_threads. How long a real platform blocks needs Windows or macOS.

## TLS-104 - The blocking and the asynchronous driver each have the rules of the stream

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`push` and `drain_wire`, `receive` and `receive_async`, `tell_peer` and `send_last_alert`, `read_plain` and `read_plain_async`,
`shake_hands` and `handshake` are pairs with the same rules: what latches which direction, that
`Interrupted` is retried, that zero bytes written is an error, that an alert is told only while the output is usable, and in which
order failure, data and end are reported. The shared state (`WireQueue`, `Latch`, `hear`, `heard`, `fill`, `say_goodbye`) is already
common. What is left twice are the loops. Checks such as `usable && tells_peer(..)` are written out in both, and
retrying `Interrupted` is spelled in at least eight places.

I found no divergence that is not deliberate (a timeout of a read, and the wait at the end). Each later rule
has to be put in twice all the same. Move: write the loops once against `Wire`, whose `Poll` a blocking transport gives by
mapping `WouldBlock` to `Pending` with the error kept beside it, and have the blocking driver decide what a `Pending` means. That is a
real rewrite of the most delicate file here, and `stream/tests.rs` is a good net for it. Enforced by: there being one loop.

Bench: COVERED - `brokkr bench tls-stream --driver blocking,tokio,futures-io --transport memory,choppy`, wall, and kv.writes_per_record, flushes_per_record and reads_per_record; per call `--read-bytes 1` or `--write-bytes 1` with kv.ns_per_read and kv.ns_per_write. Constructors: `brokkr bench tls-connect --driver blocking,tokio,futures-io`. The alerts and the order of failures are for the tests.
