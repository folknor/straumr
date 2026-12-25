# Hygiene findings: certificates, trust and protocol of straumr-tls

Everything whose fix lands in `straumr-tls` above the primitives: DER and X.509,
trust, the protocol engines, the configuration, the drivers and the ureq
connector.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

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

Identifiers travel as `Vec<u64>`, `&[u64]` and `&'static [u64]` everywhere. That one choice causes findings BUG-010, BUG-012 and TLS-010:

- a caller's list of numbers can be one that has no encoding, so encoding it panics (BUG-010);
- an identifier with an arc beyond `u64` cannot be represented, so a sound certificate is refused (BUG-012);
- constants are arc lists that anybody can spell inline, and a dozen are (TLS-010);
- every extension, name attribute and algorithm that is read allocates a `Vec<u64>` only to be compared.

Move: `Oid(Cow<'static, [u8]>)` or similar, compared by bytes, made by a `const fn` from arcs (so a bad constant is a
compile error), by a fallible constructor from a caller's arcs, and by `is_canonical_oid` from the wire. `arcs()` becomes
an `Option` or an iterator for display. `Extension::oid`, `KeyPurpose`, `PolicyOid`, `NameAttribute::arcs`,
`UnsupportedExtension`, `SignatureAlgorithmIdentifier`, `OcspSingleResponse::hash_alg_oid` and `PrivateKeyInfo::alg_oid`
all take it. Enforce: by the type.

## TLS-002 - One reader each for "signed object", "Extensions" and "AlgorithmIdentifier"

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Certificate`, `CertificationRequest`, `CertificateRevocationList` and `OcspResponse` each have their own `from_der`
envelope check, `from_pem`, `to_pem`, `parts()`, `signature_algorithm_oid`, `signature_algorithm`, and a verify function.
Below that there are eight walkers of `Extensions` (TLS-003) and about ten readers of an `AlgorithmIdentifier` (TLS-005). They have
drifted apart in what they refuse. Move: a borrowed `Signed<'a> { tbs, algorithm, signature }`, an
`Extensions<'a>` reader that owns framing, emptiness, duplicates and the count limit, and an
`AlgorithmIdentifier<'a> { oid, parameters }`. The four types become thin. Enforce: a text rule that
`read_default_false_boolean` is called in the one module that owns `Extensions` is enough to catch a ninth walker.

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

## TLS-005 - A dozen readers of `AlgorithmIdentifier`, and one unknown curve with two names

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Read separately in `SignatureAlgorithmIdentifier::from_der`, `sigalg::algid_oid`, `uses_broken_hash`,
`checked.rs::read_opaque_algorithm`, `pubkey.rs::decode_hash_algid`, `from_spki_der_with_rsa_policy`, inline in
`ocsp.rs::read_single_response`, `PrivateKeyInfo::parse`, `ParameterSet::read` in `mldsa/encoding.rs`, and three places in
`pbes2.rs`. `algid_oid` does not call `finish` on anything, so it accepts bytes behind the element.
`PssRestriction::decode` and `sigalg::pss_uses_broken_hash` read the same `RSASSA-PSS-params` twice; there the second copy has
a reason (it has to understand what the first refuses), and nothing but the comment keeps the two in step.

Written separately in `x509::algorithm_identifier`, `ocsp::ocsp_hash_algid` (the same function with `null_params = true`),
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

## TLS-008 - Causes are dropped by the readers of keys and certificates

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Causes that are dropped on the way.*

Rule 7: a cause survives until the caller has it. These lose it:

- `AnyPrivateKey::load`: `PrivateKeyInfo::parse(plain).map_err(|_| Error::Malformed)`, although `Error::Der` and the
  `From` for it exist. The RSA path next to it keeps the cause. The X25519 arm does the same as the first;
- all of `BoxedEcdsaPrivateKey`'s readers map `der::Error` to a bare `ec::Error::Malformed`, a PEM error included, so a
  truncated file, a wrong label and a bad point look the same;
- `pbes2.rs` maps every DER and PEM error to `BadEncoding`, in more than twenty `map_err` calls;
- `mldsa` readers map to `der::Error::Malformed`, unsupported parameter sets included;
- `ocsp.rs::named` passes over an embedded certificate that cannot be read ("names nobody"). If that was the responder's,
  the result is `ResponderId`, "nobody known has the name the OCSP response gives its signer", which sends the operator to
  look for a missing certificate that is there;
- `sct.rs`, see BUG-015.

Move: carry `der::Error` in `BadEncoding` and `ec::Error::Malformed`; let `named` note the first certificate it could not read. Enforce:
clippy's `map_err_ignore` finds `map_err(|_| ...)`. It would need exceptions where the cause is withheld on purpose (the CBC
padding), which is a useful list to have.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*`ec::Error` cannot say why.*

`rsa::Error` has `Der(cause)` and `Entropy(cause)`. `ec::Error` has neither:

- `ec/boxed.rs` and `ec/parameters.rs` drop the DER or PEM error at every step
  with `map_err(|_| Error::Malformed)`, over thirty times. A wrong PEM label,
  trailing data and a bad tag look alike.
- `ecdsa::sign` turns a failure of the nonce generator (an `RngError`) into
  `InvalidInput`, "invalid elliptic-curve input". There was nothing wrong with the
  input.
- `InvalidInput` also covers an off-curve point, a scalar out of range, peers on
  different curves, a public key that is not the private key's, and an unsupported
  explicit curve.

`tls/crypto/sign.rs` then turns whatever ECDSA signing said into
`HandshakeFailure`, where RSA keeps `Entropy` and `OwnSignatureInvalid` apart.

ML-DSA's DER functions return `der::Error` and turn `mldsa::Error::InvalidKey`,
such as a public key that does not match, into `Malformed`.

Give `ec::Error` and the ML-DSA importers `Der(der::Error)` and `Entropy(RngError)`
as RSA has. With `From<der::Error>`, `?` replaces the closures. A textlint on
`map_err\(\|_\|` in these modules, with a marker for the deliberate ones, keeps it.

## TLS-009 - The parsers that read the most foreign input are not fuzzed

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Seen on the way. In `devtools/fuzz/src/main.rs`, `keys` calls `CertificationRequest::from_der` and drops the result. That
function checks one SEQUENCE header, so none of the CSR parser (`subject`, `extension_requests`, `requested_alt_names`,
`verify_self_signed`) is ever reached, and a CSR is what a CA service takes from strangers. No target calls `parse_sct_list`
or `reconstruct_precert_tbs`: only the raw extension value is fetched. `from_pkcs8_der` is called without a password, so
`pbes2` stops at `PasswordRequired`. Move: call the accessors as `x509` and `crl` do; a target for SCT lists; `pbes2` with
`max_iterations: 1` or so. Enforce: hard. A list of public `from_der`-like functions that the fuzzer must name would do, as a
script check.

## TLS-010 - Object identifiers live beside the one table

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Identifiers beside the table.*

`x509::oid` is called "the one OID table" by `ec/curves.rs` and `ec/x25519.rs`. Beside it:

- `x509/crl.rs` has six constants. `OID_AUTHORITY_KEY_IDENTIFIER` is an exact copy of `oid::AUTHORITY_KEY_IDENTIFIER`; the
  other five (cRLNumber, deltaCRLIndicator, issuingDistributionPoint, certificateIssuer, invalidityDate) are nowhere else, and
  since `CrlError::UnsupportedExtension::arcs()` returns them, a caller who wants to ask "was it an IDP?" has no public name
  for it;
- `der/pkcs8/pbes2.rs` has six, `ec/parameters.rs` one, `mldsa/encoding.rs` three that the table takes from there;
- `cert/parse.rs` has the two policy qualifiers inline;
- `x509/sigalg.rs` has the pkcs-1 arc twice, once as `PKCS1_ARC` and once as `PKCS1`, and four more in functions;
- `EC_PUBLIC_KEY_OID` in `ec/boxed.rs` and `X25519_OID` in `ec/x25519.rs` are aliases that read the table.

`HashId::oid` and `HashId::from_oid` list the same three pairs in two directions; `CurveId` and `ParameterSet` search a
list instead, so theirs cannot disagree. Move: all in `x509::oid`, or in `der::oid` since PKCS#8 sits below X.509. Enforce: yes. A
text rule for `&\[(?:0|1|2), \d+, ` in `src/`, outside the table and tests, like `tls-codepoint-owner`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*"The one OID table" is not the only one.*

`ec/boxed.rs`, `ec/x25519.rs` and `ec/curves.rs` refer to "the one OID table in
`crate::x509::oid`". Outside it are the ML-DSA OIDs, owned by
`mldsa/encoding.rs` and re-exported by the table; `PRIME_FIELD_OID` in
`ec/parameters.rs`; and the PBES2 set in `der/pkcs8/pbes2.rs`.
`EC_PUBLIC_KEY_OID` and `X25519_OID` are local second names for table entries.

Either move the arcs into the table or drop the claim. A text rule on
`&\[(1|2), \d+, \d+` in non-test code outside the table would hold it.

## TLS-011 - Tags as bare numbers, and one borrowed from another type

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `ENUMERATED` (`0x0a`) is not in `der::tag`. It is spelled in seven places of production code in `crl.rs` and `ocsp.rs`.
- There is `tag::context(n)` for constructed tags and nothing for primitive ones. `0x80`, `0x81` and `0x82` are spelled in
  `extension.rs`, `cert/parse.rs` (`CTX0`, `CTX1`, and `[0x81, 0x82]` for the unique identifiers), `sct.rs`, `ocsp.rs`,
  `der/pkcs8.rs` and `mldsa/encoding.rs`.
- For want of one, `extension::policy_constraints` writes `inhibitPolicyMapping [1]` with
  `GeneralNameForm::Email as u8`. The number is right, and the name is that of a mail address. Whoever touches the enum
  changes policy constraints.
- `GeneralNameForm` has its tags in the enum and again in `decode`.
- The string tags `TAG_TELETEX`, `TAG_BMP` and `TAG_UNIVERSAL` are private to `name.rs`.
- `tag::context` and `encode_context` are public and take any `u8`. 31 gives a tag this crate's own reader refuses, and
  anything from 32 on sets bits of its class or is lost.

Move: `tag::ENUMERATED`, `tag::context_primitive`, the string tags, an assertion `n < 31` in the `const fn`, and
`Reader::read_enumerated` / `encode_enumerated` for the seven sites, each of which also repeats "one octet, else malformed".
Enforce: yes, a text rule for `(?:encode|read)_tlv\(0x`, `peek_tag\(\) == Some\(0x` and `=> 0x..` in these folders, tests skipped.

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

## TLS-013 - The OCSP nonce follows an obsoleted RFC

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

The code cites RFC 8954: 1 to 32 octets, and `random_nonce` draws 16. From memory, RFC 9654 replaced it in 2024: up to 128
octets, and a client uses at least 32. Not checked against the text here. If so, `random_nonce` makes nonces that a new
responder may ignore, which `with_nonce` then turns into `NonceMissing`, and the builders refuse what is legal now. Move: check the RFC, then
one constant for each of the bounds and the default. Enforce: no.

## TLS-014 - One host list, two ideas of what a name is

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

A list of host strings becomes a `subjectAltName` in two ways:

| | `names_from_strings` (all `issue*` and `create` with `dns_names`) | `loopback_extensions` |
|---|---|---|
| Parser | own `parse_ipv4`, else the bytes as they are | `ReferenceName::parse` |
| IPv6 | refused later, "as the dNSName it is not" | an iPAddress |
| `bücher.example` | refused as `Malformed` | mapped to A-labels |
| Upper case, trailing dot | kept | normalised |
| Doubled names | kept | dropped |

The rustdoc explains the IPv6 case twice instead of handling it. `parse_ipv4` was written because `str::parse::<u32>` took
`+10` and `010`; the standard library's `Ipv4Addr` parser, which `ReferenceName::parse` relies on for the same strictness, refuses both. So it is a
third IP parser in the crate with one production caller, and its comment argues against code that is gone. Wildcards are the one thing
`ReferenceName::parse` does not take and issuance needs. Move: one function in `ident.rs`, "a name to certify", with the wildcard as
its only difference, used by both; remove `parse_ipv4`. Enforce: a type for it in place of `&[&str]`.

## TLS-015 - A second copy of the rules for a dNSName, already different

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`tls/pki/name_constraints.rs::cn_is_plausible_dns_name` says that it applies "the same syntax checks `parse_dns_names`" does. The checks moved
to `dns_san_name` and `ia5_san_name`, which refuse an entry of spaces alone. The copy only refuses an empty one, so a CN of
`" "` is a plausible DNS name. The effect is on the strict side as far as I can see (the CN takes part in constraints). Move: the CN
goes through `dns_san_name(cn.as_bytes()).is_ok()`. `name_constraints.rs` in `x509/` also names `parse_dns_names` as the place of the
rule. Enforce: no, but one function leaves nothing to enforce.

## TLS-016 - Small DER primitives written again

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- Canonical BIT STRING: `der::is_canonical_bit_string`, by hand in `parse_key_usage`, and by hand in
  `ec/parameters.rs::from_ec_parameters_der` (a verbatim pattern).
- Stripping leading zeros or the sign octet: `encode_integer`, `Zeroizing::der_integer`, `der::unsigned_magnitude`,
  `SerialNumber::from_magnitude`, `SerialNumber::without_sign_pad`, `CrlBuilder::crl_number`. The last is not needed at all:
  `crl_number_extension` passes the result to `encode_integer`, which does it again.
- An implicit BIT STRING without unused bits (`[0, rest @ ..]`): `der/pkcs8.rs` and `mldsa/encoding.rs`.
- "One SEQUENCE and nothing after it": a helper `sequence` in `mldsa/encoding.rs`, and some thirty times by hand as
  `Reader::new`, `read_sequence`, `finish`. Several of the hand-written ones leave the `finish` out, relying on an earlier check:
  `CertificationRequest::parts`, `CertificateRevocationList::parts`, `basic_response_der`, `basic_parts`, `algid_oid`.
- `extension::integer_content` encodes an INTEGER, parses it back and falls back to an empty value "rather than panic", which would
  write a wrong policy. An `encode_unsigned(tag, bytes)` that both `encode_integer` and an implicit tag use needs neither.
- `encode_octet_string(..)` and the like are `encode_tlv` with a guessed capacity of four octets of header; `Zeroizing::der_*`
  uses the real maximum.

Move: `Reader::only_sequence(bytes)`, `Reader::read_implicit_bits(tag)`, the helpers above. Enforce: weakly. With
`only_sequence` in place, a text rule for `read_sequence` on a fresh `Reader` in these folders is possible.

## TLS-017 - `SEQUENCE OF Extension` is written in five places

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`encode_extensions_field`, `csr.rs::attributes`, `encode_revoked` with `crl_reason_extension`, `encode_tbs_cert_list` with
`crl_number_extension`, and twice in `ocsp.rs`. The two CRL ones build the Extension by hand though `Extension::to_der` exists. The
OCSP request and response builders share a copy each of the whole CertID encoding, the nonce extension and the nonce's
length check, and `OcspRequestBuilder` and `OcspResponseBuilder` repeat the fields and their comments. `extensions_explicit` in
`cert/build.rs` is a wrapper that adds nothing. Move: `extension::encode_extensions(&[Extension])` and a `CertId` type with
`new(leaf, issuer, hash)`, `to_der`, `read` and `matches`, which also takes in `hash_pair`. Enforce: no.

## TLS-018 - The RSA limits of a private key cannot be set where keys are read

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Pkcs8ReadOptions` takes a password and `Pbes2Limits`. `AnyPrivateKey::load` passes `RsaPolicy::DEFAULT` to the RSA reader. The
public side has `from_spki_der_with_rsa_policy`, `from_spki_pem_with_rsa_policy`, `subject_public_key_with_rsa_policy`, and
`BoxedRsaPrivateKey` has `from_pkcs8_der_with_policy`. So a caller who must read a legacy key, or who wants to refuse one below 2048, has to
know the type in advance, which is what `AnyPrivateKey` is there to avoid. In reverse, `from_pkcs8_der_encrypted` of RSA and
EC keys and `pbes2::decrypt_pem` have no limits parameter; their rustdoc sends the reader to `AnyPrivateKey`. Move:
`Pkcs8ReadOptions::rsa_policy`. Enforce: no.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Policy variants of the parsers are incomplete.*

The doc of `RsaPolicy` says it is passed to the `*_with_policy` form of each
parser. Missing forms:

- `BoxedRsaPublicKey::from_pkcs1_pem`
- `BoxedRsaPrivateKey::from_pkcs8_der_encrypted`
- `AnyPrivateKey::from_pkcs8_der` and `from_pkcs8_pem`, which fix
  `RsaPolicy::DEFAULT` for private keys, while `AnyPublicKey` takes a policy and
  `Pkcs8ReadOptions` already carries limits for the envelope

So an encrypted legacy key can be read by no public path, and the generic loader
cannot be told a stricter floor. One parser that always takes a policy, with
`Default`, would replace the pairs. Enforceable by the signature.

## TLS-019 - Without options, an OCSP response without `nextUpdate` never gets old

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`OcspCheckOptions::new` leaves `max_age` at `None`, and `check_for_cert` and `check_for_cert_with_nonce` use that. The rustdoc
of `with_max_age` says what follows: "a single captured `good` staple stays replayable for the life of the certificate". The TLS
path passes `STAPLE_MAX_AGE`, one day, with a comment on why. So the convenient public function has the unsafe default, and
the safe number is `pub(crate)` in another module. Move: the day is the default in `OcspCheckOptions::new`, public as a
constant, and `without_max_age` is what a caller has to write. Enforce: by the constructor.

## TLS-020 - Hash algorithms as `&'static [u64]`, checked when signing

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`OcspResponseBuilder::hash_algorithm` and `OcspRequestBuilder::hash_algorithm` take any arc list. "Unknown OIDs fail at sign
time", as `UnsupportedAlgorithm`. Four values are possible and `hash_pair` lists them. The rule of the nonce length is the same: taken
by the setter, refused by `sign` or `build`. Move: an enum of four, and a fallible or typed nonce. Enforce: by the type.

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
would go. The duplicate has a real reason today, and the comment in `privkey.rs`
gives it. What keeps the two in step is only the tests of each.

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

## TLS-025 - Comments describe a larger crate, or cite findings nobody can look up

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Text and allowances from a larger crate.*

`docs/lints.md` says that this crate "was cut from a larger one whose features its prose kept describing", and checks feature names. Prose that the check
does not see:

- `Certificate::extensions`: "Used by the CLI's `x509 -text -ext` dump and the chain validator for unknown-critical
  detection". There is no CLI, and the validator uses `CertFields::critical`;
- `signature_algorithm_oid`: "e.g. CLI tooling printing a chain"; `verify_signature_with_policy`: "an `openssl_x509_verify`
  equivalent";
- `extension::certificate_policies`: "policy qualifiers are not emitted in v1";
- `OcspResponseBuilder`: "Test-only - production responders are operated out-of-band", while it is public and has a two-phase API
  "for a responder key held outside the process (TPM/HSM)". The module header says "test-side" too. Either is fine, both are not;
- the header of `der/mod.rs` lists six types; there are BOOLEAN, SET, the strings and the times;
- `CsrParts::sig_algid`, `CrlParts::sig_algid` and `BasicParts::sig_algid` are documented as "OID arcs" and are the DER of the
  whole AlgorithmIdentifier;
- issue numbers and labels of an earlier tracker in tests: `Issue #25`, `issue #24`, `F5`, `F6`, `LOW:`, `MEDIUM:`. `notes/structural.md`
  forbids finding IDs in code for the reason that they mean nothing later;
- history as justification: "an earlier version of this comment claimed", "used here before", "as this once did".

`der/pkcs8/pbes2.rs` begins with two module-wide `allow`s for cast lints whose reasons speak of "limb, lane and byte arithmetic" and
"constant-time and carry arithmetic". The file has neither. I found one cast in it, `pad_len as u8`, and none that loses a sign.
`docs/lints.md` allows a module scope only for the arithmetic modules and names X.509 as code that gets none, since "a length
that wraps there is a bug". Move: remove both, one sited `expect` or a `u8::try_from`. Enforce: yes, a text rule for `#!\[allow\(\s*clippy::cast_` under
`der/`, `x509/` and `tls/`.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*Comments that describe something else.*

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

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*Comments about something that is not there.*

- `codec/extension.rs`, twice: "Used by the TLS 1.2 client/server in a follow-up commit."
- `conn/client.rs`: `ClientConfig::offer_tls12`, which does not exist. It is `plan.versions`, and
  `offer_tls12` is a field of the connection that copies it.
- `conn/client.rs`: the doc of `hello_retry_request_seen` stands on `retry_request`.
- `conn/peer.rs` and `crypto/sign.rs`: "(D)TLS 1.3".
- `conn/tests/records.rs`: "the companion of `tls12_cbc_records_may_exceed_the_aead_bound`", no such
  test.
- `crypto/kex.rs`: "as described in the module docs". The module docs are one line.
- Names of findings of an earlier review, which nobody can look up: `TLS-CORE-2` to `-7`, `TLS-2`,
  `TLS-3 audit finding`, `MEDIUM 2(a)`, `MEDIUM 4`, "Finding:", in about twenty five places, two of
  them in production code (`aead.rs`, `client12.rs`). The sentences around them carry the content, so
  the tags can go.

Enforceable: a text rule for `\bTLS-(CORE-)?\d\b|\bMEDIUM \d|\baudit finding` in the crates. It is the
same rule as `durable-text-never-cites-notes`, which only sees paths.

`HANDSHAKE.md` was checked: every test named in its conformance table exists, and so does every path
except `../signature_registry/`, which is written once without the `../`. Nothing keeps it so. The
check took ten lines of Python and would do as a script check.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

- **43. Comments cite findings of old audits** (`CFG-F4` in the test of `file_keylog`, "Finding: the hex secret line was
  built in a plain `String`"). The first is an ID that nobody can look up. Say what is tested instead.

## TLS-026 - X.509 checks and functions with no work left

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `parse_key_usage`: after the test for canonical named bits an empty value is already refused (`is_none_or`), so
  `if !bytes.is_empty()` is always true, as is the comment on what an empty BIT STRING means.
- `Certificate::is_self_issued`, `inner_signature_algid_der`, `outer_signature_algid_der` and `check_signature_algid_consistent` repeat what `Frame::read` establishes
  (`self_issued`, `seq.read_element()? != sig_algid`). They remain for certificates made with `from_der`, which is the next finding.

Enforce: neither mechanically. rustc and clippy see both as live.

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

## TLS-028 - `Debug` hides an identifier and prints a mail address

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`UnsupportedExtension` hides its arcs from `Debug` because "peer-supplied identifiers are excluded from diagnostic formatting", and
`Display` of `CrlError` and `OcspCheckError` leave them out too ("unsupported CRL extension"). Rule 6 of the error model makes an exception for
numbers, and an object identifier is nothing else. It is also the one thing the operator needs: the extension cannot be looked up
without it.

At the same time `Name`, `NameAttribute`, `NameValue`, `DistinguishedName`, `GeneralName`, `SubjectAltNames` and `CertFields` print
their text in `Debug`: common names, mail addresses and URIs from the peer, client certificates included. No error holds
one as far as I saw, so this reaches a log only if somebody prints the value. `Certificate`, `CertificationRequest` and `OcspResponse` print the whole DER as a list
of numbers. The section on `Debug` in the error model has "no header values, targets with their queries or bodies, only names
or lengths of them" for HTTP, and says nothing of certificates. Move: decide it there; I would print arcs, and for names
only their attribute types. Enforce: a test like the one that reads every chain for quoted text in `tests/errors.rs`.

`OcspCheckError::Unsuccessful` puts `{status:?}` into its `Display`, so an operator reads a Rust identifier. The other
enums have sentences.

## TLS-029 - The large envelopes in `pbes2.rs` are built by hand eight times

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Seven tests build an `EncryptedPrivateKeyInfo` out of the same thirty lines with one value changed, and `privkey.rs` and
`wycheproof/mac_kdf.rs` have it again with the OIDs as numbers. One `envelope(Parts { .. })` helper under `cfg(test)`. With TLS-010
it would name the OIDs. Enforce: no.

## TLS-030 - Smaller findings in the X.509 code

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

40. `extension::subject_key_identifier` takes "the contents of the SPKI's BIT STRING" as a bare `&[u8]`. The function that gives
    these, `Certificate::subject_public_key_bits`, is `pub(crate)`, and `AnyPublicKey` has only `to_spki_der`. Whoever passes that instead gets
    an identifier that is wrong and looks right. `subject_key_identifier_raw` speaks of "one extracted from the issuer's SKI
    extension", and there is no accessor for it. Move: take `&AnyPublicKey` or `&Certificate`, add `Certificate::subject_key_identifier()`.
41. `ocsp.rs::spki_key_bits` and `Certificate::subject_public_key_bits` are the same extraction. The first checks for trailing
    bytes, the second does not.
42. `ocsp.rs::read_generalized_time` repeats `time.rs::read_time` with one tag less, and its comment explains the century rule again.
    `read_time_as(reader, tag)` would do for both.
43. `Pbes2Params::DEFAULT_ITERATIONS` is documented as the recommendation for HMAC-SHA-256 and is used for that. `KdfChoice` with SHA-512
    has no default of its own, so a caller has to invent the number.
44. `loopback_extensions` and its two callers spell the loopback address three times, as text and as octets.
45. `CrlReason::from_u8`, `OcspResponseStatus::from_u8` and `GeneralNameForm::decode` are inverse tables of a `repr(u8)` enum,
    written by hand. A macro like the codec's `u16_id!` would keep both directions in one list.
46. `CertificateRevocationList::from_der` wraps the DER in an `Arc` without its index, reads through it, and takes it out again with
    `Arc::try_unwrap(..).map_err(|_| Error::Malformed)`, an error for a case that cannot happen. Walking `&[u8]` in free functions needs neither.
    The comment ("Never published without its index") says what the type could.
47. `straumr-tls/src/lib.rs` has a crate-wide `#![allow(clippy::chunks_exact_to_as_chunks)]` without a reason.
    `docs/lints.md` says of exceptions: never on a crate, and always with a reason.

## TLS-031 - `is_public_suffix` answers "no" for a name in the wrong form

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

The rustdoc asks for "ASCII, any case, no trailing dot". Nothing checks it. `co.uk.` and a
name in Unicode both give `false`, which means "not a suffix, go ahead". Every other matcher
in the crate normalises a trailing dot first (`ident::strip_trailing_dot`). `wpad.rs` had to
know this and maps to ASCII beforehand.

Enforce: by a type. Take `&DnsName`, which is ASCII, lowercase and without a dot by
construction. That also removes a `to_ascii_lowercase` allocation per question.

## TLS-032 - The age of the trust data is recorded nowhere, and nothing asks for a refresh

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-033 - A hand edit of the suffix table passes the gate

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

The table says "@generated, do not edit". The only check of its contents is `--check` with an
input that is not vendored, which no script or workflow calls. The unit tests check that the
arrays are sorted and that the header agrees with `NOTICE`. A rule removed by hand, or lost in
a merge, is not noticed.

Enforce: yes. Have the generator write the SHA-256 of the data below the header, and let the
existing test recompute it. The crate has `sha256`.

## TLS-034 - The date on which the default issuer policy has to change is only prose

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`IssuerPolicy::accept_p256()` is the default. The rustdoc in `issuers.rs` and
`docs/tls-trust.md` both say that Chrome and Firefox stop accepting P-256 authorities on
2027-03-15 and that the default "will change". That is less than three months away. No open
item in `notes/todo.md` names it. I did not look in `bz`.

The date is spelled twice, and `docs/tls-trust.md` adds "defaults to ... in `0.0.1`", a version
number that will go stale.

Enforce: partly. The release check could refuse a release after that date while the default
still accepts. When to change it is a decision.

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

## TLS-036 - How `SSL_CERT_FILE` and `SSL_CERT_DIR` are resolved has no test

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-037 - Installed roots that are left out are reported to nobody

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-039 - Events about trust name no subject

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

- `TlsCrlSkipped(reason)` says why a list was skipped and not which. A store with thirty lists
  gives thirty equal lines. `CrlId` is at hand.
- `TlsPathVerificationFailed(reason)` has no position, though the `Fault` beside it does.
- No event of the search can be tied to a connection. In a process with many, the lines of two
  handshakes mix.
- One refused chain can give an event for each candidate edge, up to the 512 expansions.

Enforce: by the shape of the variants, once they have the fields.

## TLS-040 - A platform error says that memory ran out or that the caller erred, with one sentence

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`PlatformError::operation` is a function name in most cases and a description in others ("the
server name as a wide string", "reading the path the system chose"). The accessor's rustdoc
says so. Since it is a `&'static str`, a caller can only compare text.

`wide()` and `filetime()` fail for inputs that belong to this side, a name or a clock, and
become "the system's certificate check failed at ...". The system was not asked.

Enforce: an enum for the operation, with the cases on our side as variants of their own.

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

## TLS-042 - "Is this a P-256 issuer" is asked in two ways

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-043 - The policy for a platform's path is chosen in three places

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`system/path.rs` names `SignaturePolicy::modern()` twice and `system/staples.rs` uses
`SignaturePolicy::default()`. They are the same now. `translate::Platform` holds the resolved
policy too, for telling a self-signed leaf. `check_trust` in `config.rs` refuses any policy
whose chains differ from the public ones, which is why the constant is right.

If the default ever changes, or the conflict rule is relaxed, the three part ways.

Repair: hand `Platform::policy` to `judge` and use nothing else there.

Enforce: by the signature.

## TLS-044 - How a certificate is shown by its fingerprint is written twice

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`SkippedRoot`'s `Display` and the test `mozilla_bundle` both format a SHA-256 as hex by hand.
`RootCertStore::distrust_cert_sha256`, `distrust_spki_sha256` and
`IssuerPolicy::only_private_p256` take a bare `[u8; 32]`, so a hash of a key can be passed where
that of a certificate is meant. Both compile, and the wrong one silently distrusts nothing.

Repair: `CertSha256` and `SpkiSha256` with `Display` and `FromStr`.

Enforce: by those types.

## TLS-045 - A `CrlStore` can only grow, and growth ends in refusing everybody

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-046 - A bundle is read whole, whatever its size

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`native::load` reads the bundle with `std::fs::read`. A file in a hashed directory is checked
to be a regular file and capped at 1 MiB. The bundle has neither rule: `SSL_CERT_FILE` at a
device or a pipe reads without end or waits for ever, and the number of files in a directory
is not capped either. The operator is trusted here, so this is about a typo and not an attack.
The two readers simply differ.

`read_hashed_file` asks `metadata(path)` and then opens the path again. A swap between the two
gets past the check. Open first and ask the handle.

Enforce: `std::fs::read` can go on the `disallowed_methods` list for this crate's production
code, with one capped reader.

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

## TLS-048 - Two branches in the CRL check say what cannot happen

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`check_revocation` maps an unreadable `nextUpdate` or `thisUpdate` to "undetermined" with `?`,
which leaves the loop at once. All other faults of a list `continue` to the next. If the
branch could be reached, one bad list would hide another that revokes.

It cannot: `CertificateRevocationList::from_der` reads both times on its way to the
extensions. So the branches are dead, and read as if the policy were different here. The same
goes for the errors of `signature_algorithm` and `crl_number` in part.

Repair: keep both times, the algorithm and the number in the parsed value. The accessors then
do not fail, and the list is not parsed again for each certificate of each handshake.

Enforce: by those signatures.

## TLS-049 - The message about Windows is chosen by `cfg!(windows)` and the rule by `cfg!(unix)`

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`FILES` and `DIRS` are empty wherever the target is not Unix. `RootsError::NotInstalled`
explains itself only on Windows. On another target without known places, such as wasm, it says
"no root certificate bundle or directory installed", as if one could be. `configured()` has a
third sentence for the same fact. One predicate, "this platform has no known places", would
serve all three.

Enforce: by a constant, with `cfg!` nowhere else in the file.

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

## TLS-051 - Blanket lint exceptions hide the next dead item

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*Blanket lint exceptions that hide the next dead item.*

- `conn/client.rs` puts one `#[expect(dead_code)]` on an entire `impl` of some fifteen accessors. It
  is satisfied as long as any one is dead, so it says nothing about the others.
  `protocol_version`, `client_random` and `exporter_master_secret` have no caller at all there, and
  `client_handshake_traffic_secret` / `server_handshake_traffic_secret` only tests. The doc comments
  still offer them "for keylogfile output", which goes through `KeyLog`.
- These return handshake secrets as a plain `Vec<u8>`, which is not wiped, in a crate that otherwise
  never lets a `Secret` out. So does `exporter_master_secret` in `server.rs`. Test hooks should be
  `cfg(test)`.
- `#[allow(unused_imports)]` stands on nine re-exports in `codec/mod.rs` and `crypto/mod.rs`. Some
  names in them have no user in the engines, going by a search: `extract`, `expand_label_dyn` and
  `Aead`. `AeadKey` and `lookup_any_suite` have only tests. `docs/lints.md` asks for `expect` with a reason on the narrowest
  item.
- `#![allow(unreachable_pub)]` with seven lines of explanation heads `server.rs` and `server12.rs`.
  That lint is not enabled anywhere in the workspace (`docs/lints.md` says it was left out), and
  `client.rs` and `client12.rs`, in the same position, have no such line. The items could simply be
  `pub(crate)`.

Move: split the impl, delete what has no caller, and drop the `allow`s.

Enforceable: extend `tls-no-allow-dead-code` to `unused_imports` and `unreachable_pub`, and require a
`reason` with `clippy::allow_attributes_without_reason`.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*Blanket `allow`s in `pki/mod.rs` that nothing needs.*

Four `#[allow(unused_imports)]` sit on `CrlStore`, `RootCertStore`, `MAX_CERTIFICATE_ENTRIES`
and the helpers from `verify`. All are used: the first two are public API, the third in
`codec/certificate.rs`, the last in `conn/peer.rs`, `translate.rs` and `config.rs`.
`docs/lints.md` asks for `expect` with a reason.

Enforce: widen `tls-no-allow-dead-code` to `unused_imports`, or deny
`clippy::allow_attributes` where modules do not need the documented exception.

## TLS-052 - Trust tests take the host as it is

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

- `native_bundle` reads the machine's bundle and the developer's `SSL_CERT_FILE`. It passes
  with nothing checked if there is no bundle, and fails for a wrong variable in the shell.
- `system_trust_replaces_roots`, `tests/system.rs` and the tests of HTTP, proxy and WebSocket
  that call `SystemTrust::new().unwrap()` need an installed bundle on Linux. A minimal container
  fails them with "no root certificate bundle". `docs/test-environment.md` lists the programs the
  tests need and not this.
- `system_public_hosts` and `pki_public_hosts` are ignored by default, which is right.

Repair: tests that are not about the machine use `from_sources` with a scratch bundle.

Enforce: a textlint on `SystemTrust::new()` in tests, with the few that mean it marked.

## TLS-053 - The decisions of Windows and macOS are tested against codes typed by hand

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## TLS-054 - The downgrade sentinel is spelled twice

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`DOWNGRADE_SENTINEL_TLS12` in `conn/client12.rs`, and `SENTINEL` inside `apply_downgrade_sentinel` in
`conn/server12.rs`, with the bytes once more in two comments. They agree today. The client side
checks one and the server writes the other. `client.rs` (1.3) and `server12.rs` reach into the TLS
1.2 *client* for shared protocol facts: the sentinels, `TLS_FALLBACK_SCSV`,
`peer_uncompressed_point`, `admits_signing_curve`.

Move: the sentinels beside `HRR_RANDOM` in `codec/handshake.rs`, which is the same kind of value (a
magic `random`) and says of itself that both sides use that exact constant.

Enforceable: a text rule for `0x44, 0x4F, 0x57` outside the codec.

## TLS-055 - `2^14` is written out where the owner rule cannot see it

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*`2^14` has five more production sites that the owner rule cannot see.*

`tls-record-size-owner` holds `MAX_PLAINTEXT_FRAGMENT` to one definition, but excludes
`tls/crypto/**`, and its pattern `\b1 << 14\b` does not match `1usize << 14`, the way it is written
there. Production: `RecordCrypter::encrypt_into` (`crypto/aead.rs`), and `open_in_place` and
`encrypt_into` (`crypto/aead12.rs`). Two more are in test-only twins (finding TLS-074).
`RECORD_SIZE_LIMIT_MAX` in `codec/extension.rs` writes `(1 << 14) + 1` and then asserts that it
equals the constant, instead of being made from it.

Move: name the constant at each, define `RECORD_SIZE_LIMIT_MAX` from it, drop both exclusions, and
widen the pattern to `\b1(?:_?[ui]\w+)? << 14\b`.

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*The record size is spelled out beside its owner.*

`RecordCrypter::encrypt_into` in `tls/crypto/aead.rs` compares with `1usize << 14`.
`tls-record-size-owner` wants the name `MAX_PLAINTEXT_FRAGMENT`, and its `exclude`
leaves out all of `tls/crypto/`. For the hunter of the record layer.

## TLS-056 - The record header is `5` by hand nearly everywhere

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`RECORD_HEADER_LEN` is private to `conn/record13.rs`, and that file writes `5` itself three times in
`next_message` (`in_off + 5`, `[0; 5]`, `frag_start - 5`). Also: `read_record_with_max`
(`codec/record.rs`), `record12.rs::next_message`, `record_prot.rs::overhead`, `encrypt_into` in both
AEAD files, `&[u8; 5]` in every decrypt signature, and the `(5 + 1 + 16)` in the last assertion of
`limits.rs`.

The header is also *written* in three places: `write_record`, and `encrypt_into` in each AEAD file.
The TLS 1.3 one spells the version as `0x03, 0x03`.

Move: a `RecordHeader` in the codec with `LEN`, `encode` and `parse`, passed instead of `[u8; 5]`.
A type makes most of the literals disappear by itself.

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

## TLS-058 - Codepoints live outside the codepoint table

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*Codepoints that live outside the codepoint table.*

`tls-codepoint-owner` says that wire codepoints are named once in `u16_id!`. What gets past it:

- `ExtensionType(44)` in `process_client_hello` (`conn/server.rs`). This is `COOKIE`, which has a
  name. The rule looks for hexadecimal only.
- `TLS_FALLBACK_SCSV: u16` in `conn/client12.rs`, wrapped as `CipherSuite(TLS_FALLBACK_SCSV)` in two
  engines. Its sibling `EMPTY_RENEGOTIATION_INFO_SCSV` is in the table.
- `SupportedCipherSuite::offer_name` (`crypto/suite.rs`) lists ten CBC suites by number and name.
  The table has the same ten as constants, each with `#[expect(dead_code)]`. One value, two spellings,
  and the one that is used is the one the table does not own. See finding TLS-072.
- `ClientCertificateType`: `RSA_SIGN`/`ECDSA_SIGN` are constants local to
  `CertificateRequestPlan::certificate_types` (`plan.rs`), and `1u8`/`64u8` in
  `suitable_client_cert_scheme` (`conn/client12.rs`). The server's request and the client's reading
  of one, from two sources.
- `status_type = 1` (OCSP) four times and `curve_type = 0x03` three times, in the codec.
- `0x0303` as the legacy version, as a literal or as `[3, 3]`, in `client.rs`, `client12.rs`,
  `server.rs`, `server12.rs`, `record12.rs`, `aead.rs`, `aead12.rs`, `handshake.rs` and
  `is_legal_record_version`, beside `ProtocolVersion::TLSv1_2.as_u16()`.

Enforceable: extend the pattern to decimal arguments and to `CipherSuite\([A-Z_:]+\)`, and the paths
to `tls/crypto` and `plan.rs`. Better: make the tuple field private to the codec, with
`from_wire(u16)` for decoding. Then no engine can build an unnamed one at all. For `0x0303`, type the
`legacy_version` of the hellos and the version of a `ParsedRecord` as `ProtocolVersion`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*The key kinds of a TLS 1.2 certificate request are numbers in two places.*

`plan.rs` has local constants `RSA_SIGN = 1` and `ECDSA_SIGN = 64`. `suitable_client_cert_scheme` in `tls/conn/client12.rs` has `1u8` and
`64u8`. One writes the list and the other reads it. Move: a `ClientCertificateType` in the codec with
`SigKind::certificate_type()`. Enforced by: extending `tls-codepoint-owner` once the type exists.

## TLS-059 - The key log labels are strings at every call

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`CLIENT_HANDSHAKE_TRAFFIC_SECRET` and the four others of TLS 1.3 are literals in both `client.rs`
and `server.rs`, and `CLIENT_RANDOM` in both TLS 1.2 engines, and all again in the table of
`keylog.rs`. A misspelt one is a line that Wireshark ignores without a word, and it only shows in
one role. The tests list them too, so they would catch a change, though not say which copy is right.

Move: the engines call `log_handshake_secrets(client, server)` and `log_application_secrets(...)` on
one helper in `keylog.rs`, which owns the strings and their order. That also removes the `if let
Some(kl)` block repeated six times.

Enforceable: a text rule for `"(CLIENT|SERVER|EXPORTER)_` outside `keylog.rs` and tests.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

- **44. The NSS labels of the key log are string literals in each engine** (`tls/conn/client.rs`, `server.rs`, `client12.rs`,
  `server12.rs`) and once more in the table of `tls/keylog.rs`. `KeyLog::log` takes any `&str`, so a typo writes a line that
  Wireshark skips without a word. They agree today. An enum `KeyLogLabel` with `as_str` in `keylog.rs`, as the type of the
  parameter, makes a wrong one impossible. [1]

## TLS-060 - The key-derivation strings of TLS 1.2 are repeated where they are reserved

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`check_exporter` (`crypto/prf.rs`) refuses five labels because the handshake uses them. The
functions that use them spell them again, two of them (`client finished`, `server finished`) in the
engines and not in `prf.rs`. A new or corrected label does not reach the refusal by itself. The 12
of `verify_data` is likewise in `prf.rs` as an array length and in both engines as
`body.len() != 12`, and in both `build_finished`.

Move: a `Label` enum in `prf.rs` that `prf` takes. `RESERVED` is then all its variants, and a label
that is used and not reserved cannot be written. The length check belongs into
`prf::verify_finished`, where its 1.3 twin leaves it to the comparison.

## TLS-061 - `64` is the least `record_size_limit` in two parsers and a constructor

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`parse_record_size_limit_raw` (`codec/extension.rs`) compares with 64 and then both callers put the
value through `RecordSizeLimit::new` (`config.rs`), which compares with 64 again. The text of
`ConfigError::RecordSizeLimit` has "64 to 16385" by hand. The first check can go: `new` refuses the
same values with the same result.

## TLS-062 - Defaults that a forgotten assignment would silently bring back

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn::ServerConfig::from_common` and `ServerConfig12::from_common` fill `groups` and
`cipher_suites` with the public defaults, `supports_tls13` with `false`, `stapled_crl` with `None`.
`ServerEngines::new` (`connection/translate.rs`) then overwrites them one by one from the plan. If an
assignment is left out, a server with a narrowed or private policy accepts the public groups. That is
a wrong accept, and nothing at the site would look odd. `EngineCommon::of` already guards the other
half with an exhaustive destructuring "so that no setting is forgotten", and so do the client's
configs, which take the plan.

Move: the constructors take the `ServerPlan`, as `ClientConfig::new` takes the `ClientPlan`. The
defaults move to a `#[cfg(test)]` constructor beside `ClientPlan::of_defaults`.

Enforceable: by the signature.

## TLS-063 - The numbers of `limits.rs` are repeated in prose and messages

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*Numbers of `limits.rs` repeated in prose.*

`HANDSHAKE.md` (512 KiB, 32 KiB, 4 MiB, 64 KiB, 128 KiB, 64 certificates, 32, 1,024, 64), the crate
README (1 MiB), `docs/tls-trust.md` (128 KiB), and rustdoc in `connection/mod.rs` ("4 MiB", "65
updates"), `error.rs` (two times "4 MiB"), `identity.rs` ("64 certificates and 128 KiB"), `peek.rs`
("64 KiB ceiling"). The private constants cannot be linked from public docs, so a copy is needed
somewhere. All agree with the code today, except as in finding TLS-064.

Move: `pub` constants for those that a caller meets (`MAX_PENDING_OUTPUT`, `MAX_PENDING_PLAINTEXT`,
`MAX_HANDSHAKE_REASSEMBLY`, the certificate count), linked from rustdoc instead of quoted. For
`HANDSHAKE.md` a unit test with `include_str!` that looks for each number formatted from its
constant.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*`ConfigError` has numbers in its text that are constants elsewhere.*

- `RecordSizeLimit::new` has `64..=RECORD_SIZE_LIMIT_MAX`, and the message says "64 to 16385 bytes". The lower
  bound has no name, though the codec has one for the upper.
- "49151 bytes" is in the docs of `ConfigError::Alpn` and of `alpn_fits`. It is computed from `MAX_HRR_COOKIE_LEN` and a bare
  `8 * 1024`. A change of the cookie limit leaves both comments wrong.
- "4 MiB" is in `Error::PlaintextBufferFull`, `Error::OutputBufferFull`, `Connection::send` and twice in `HANDSHAKE.md`; "1 MiB" in the README;
  "64 certificates and 128 KiB" in `Identity::new`, `HANDSHAKE.md` and `docs/tls-trust.md`; "512 KiB" in `HANDSHAKE.md`;
  "65 updates" in `Connection::request_key_update`.

None has diverged. Users need the numbers and rustdoc cannot interpolate a constant, so the
copies in prose have to exist. Move: `RECORD_SIZE_LIMIT_MIN` and `write!` in `Display`. For the prose, a test in
`tls/limits.rs` that reads `HANDSHAKE.md` and the two source files with `include_str!` and looks for each
value formatted from its constant. That is the only thing that would keep them in step.

## TLS-064 - What `limits.rs` says the message count does holds for TLS 1.2 alone

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The module says the shared record core "counts messages and empty records", and `MAX_QUIET_MESSAGES`
is "Handshake and other non-application messages the record core accepts in a row ... a fragmented
certificate counts once". In TLS 1.2 both engines charge every handshake message, at the top of
`handle_handshake`. In TLS 1.3 nothing of the sort happens. Charged are change_cipher_spec, tickets,
alerts that go on, empty records, and only those key updates that ask for an answer. A certificate
is not counted, and neither is an update that asks for nothing, which is half of finding BUG-001.

The charge is made by hand at seven places in five files, and which events pay is decided at each.
Also stale in the same file: the run "also covers several `KeyUpdate`s coalesced into one record".
A coalesced second one is refused as `UnexpectedMessage` by the `hs_pending` check of
`receive_key_update`.

Move: charge in one place, where `next_message` hands a message out, for both versions. Then the doc
is true, and finding BUG-001 would have been bounded at 1024.

Enforceable: `ReceiveBudget::control` private to `records.rs`, so that no engine can choose not to
call it.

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

## TLS-066 - One client hello, two verdicts, by configuration

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

A server for both versions refuses a ClientHello of which it holds more than 64 KiB
(`MAX_HS_PEEK`, `connection/select.rs`). The same server pinned to one version takes up to 128 KiB
(`MAX_HANDSHAKE_REASSEMBLY`). The bound is looked at only while the hello is incomplete, so a larger
one still passes if it completes within one `FEED_CHUNK` of crossing the line: the verdict also
depends on how the bytes were cut. The assertion in `limits.rs` allows `<=`. Nothing says why it is
not `==`.

Move: apply the bound to the message length the peeker has read (`needed`), at once and for all
configurations, with one constant for "a hello". That refuses early instead of after 64 KiB.

## TLS-067 - The public peeker has no bound, and does not say so

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`peek_client_hello` and `ClientHelloPeeker` are for callers that choose a certificate per connection.
The loop their docs describe is "read more bytes and call again" on `Ok(None)`. A peer that claims a
16 MiB hello, or drips one-byte records, gets `Ok(None)` for as long as it likes, and the caller's
buffer grows by up to 6 bytes for each byte of hello. Our own `ServerSelector` knows this and keeps
its own bound beside the peeker. An outside caller learns of it from nothing in the rustdoc.

Move: the limit goes into `ClientHelloPeeker::decode`, as in finding TLS-066, with a public error. The
selector then needs none of its own.

Enforceable: a test that feeds an endless hello to the public type.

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

## TLS-071 - The same fault gets another error by message or version

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

- **An unoffered cipher suite** is `IllegalParameter` in `client.rs` and `HandshakeFailure` in
  `client12.rs`, for the same fault.
- **A nonzero compression method** in a ServerHello is `Decode` (`ServerHello::decode`), and in a
  ClientHello `IllegalParameter`. The byte decodes well in both.
- **An empty ALPN name** is `IllegalParameter` in `parse_alpn`. Every other empty element of a
  vector with a minimum length of one is `Decode` (key share, PSK identity, CA name, certificate).
- **`status_type` other than OCSP** is `Decode` in `parse_status_request` and `IllegalParameter` in
  `parse_certificate_status`. The first is a client that offers a kind of status we do not know, and
  both servers fail its handshake, with an error that says it was malformed, instead of not stapling.
  RFC 6066 has the type so that more can be added. It is worth settling on purpose.
- **A record with another version** in its header after negotiation is `UnsupportedVersion`
  ("unsupported TLS version"), from `next_message` in `record12.rs` and again from `check_read` in
  `aead12.rs`, where it can no longer happen. That text sends the reader to the version settings.
- **`Error::CertificateRequired`** displays "server required a client certificate" on the server
  itself.

## TLS-072 - Leftovers of versions and features that were cut

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

- `MAX_FRAGMENT_BLOCK` (`codec/record.rs`), the bound for CBC records, explained with GnuTLS's
  padding. There is no CBC. Its one use is as the backstop of `write_record`, where it lets a record
  through that no engine of ours would accept. `MAX_FRAGMENT` is the right one.
- `RecordProtection` (`crypto/record_prot.rs`): an enum with one variant, `Aead`, and five methods
  that match on it. `max_fragment_len` returns a constant. `Records12` can hold a
  `Box<RecordCrypter12>`.
- `Records12::version`: always `TLSv1_2`, set once, passed through three layers as a parameter, while
  `aead12.rs::aad` writes `3, 3` itself. If it ever were something else, nothing would open.
- Ten legacy CBC constants in `codec/primitives.rs` and `hs_type::COMPRESSED_CERTIFICATE`, each with
  `#[expect(dead_code)]` and no reason. The compiler says that they are dead. `offer_name`, the
  public function whose table repeats the suites, has no caller but tests. It is public, so it is
  not dead for that alone, but it is where these belong.
- `VersionRule::ClientFirstFlight` and `is_legal_record_version` are alive. The comment in the latter's
  test about an "opt-in legacy build" that takes SSL 3.0 is not.

Dead because: grep over the crate for each name. For the enum, that it has one constructor.

## TLS-073 - Switches that have one value in production

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`conn/client12.rs`:

- `send_fallback_scsv` is `false`, `accept_downgrade_sentinel` is `true`. Only the two builder methods
  change them, and those are `expect(dead_code)` outside of tests. The long docs tell a caller when
  to set them, and no caller can.
- `ems_offered` is `true` in both constructors. Two branches of `on_server_hello` ask for it, one
  saying of itself that it is defensive.
- `ems_session_hash`, here and in `conn/server12.rs`, is written and never read, in a test or
  otherwise. It is a heap copy kept for the connection's life.
- In `ClientHello` building, `offers_ems` is a local `true` with one use.

Move: delete them. The two tests of the 1.2 client's SCSV and sentinel test behaviour that nobody can
have. The server's side of the SCSV stays, and its test can prepend the suite itself.

Enforceable: `dead_code` does not see a field that is written, or read behind a constant. A lint
cannot hold this. That `pub(crate)` config fields are set only by `translate.rs` could be a text rule.

## TLS-074 - The unit tests of TLS 1.2 record protection run a copy of it

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/aead12.rs` has test-only `encrypt`, `seal`, `decrypt` and `open`. `encrypt` and `open` are not
wrappers: each repeats the size check, the nonce, the AAD, the tag split and the sequence step of
`encrypt_into` and `open_in_place`. Nearly all the unit tests, known answers, tampering, short
fragments, limits, go through the copies. One test near the end uses the production pair. Take the
check out of `open_in_place` and these tests stay green. What is left is the loopback and OpenSSL
runs, which send few malformed records. `crypto/aead.rs` does it right: its test `encrypt` and
`decrypt` call the production functions.

Move: the same shape as `aead.rs`, five lines each. `record_iv_len`, a test-only copy of
`explicit_len`, goes too.

Enforceable: not by a lint. The mutation is worth doing once by hand after the change.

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

## TLS-076 - A panic on call order gets past the rule against it

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`tls-engine-no-expect-set` forbids `.expect("... set ...")` in `conn/`. Still there:

- `process_client_hello` in `server.rs`: `.expect("signature scheme negotiated during ClientHello")`,
  on a field that the same function sets 150 lines earlier. The local `scheme` is still in scope at
  the assignment.
- `Transcript::hash_with` and `replace_with_message_hash` (`crypto/hash.rs`): `.expect("transcript
  hash used before suite negotiated")`, reachable from every engine by call order. A transcript that
  is `Buffering` or `Hashing(alg)` as two types cannot be asked too early.
- `ClientSelector::live` and `live_mut` (`connection/select.rs`): two `unreachable!`, because the
  selector is two `Option`s, `tls13` and `decided`. It is one enum of `Provisional { tls13,
  downgrade, sent, received }` and `Decided(engine)`.

A panic inside the engine is contained by `Session::advance`, which is good, but it still unwinds
through the application.

Enforceable: forbid `expect` and `unreachable!` in `conn/`, `connection/` and `crypto/hash.rs`
outside tests altogether, with a marker for proven ones. The word in the message is no criterion.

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

## TLS-078 - `record_size_limit_negotiated` is false for a TLS 1.2 connection that negotiated it

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

Both TLS 1.2 engines negotiate and enforce RFC 8449, but their `negotiated()` leaves
`record_size_limit` to `..Negotiated::default()`. The rustdoc of `Connection` says first "true when
both sides sent `record_size_limit`" and then "TLS 1.3 only", so it is known, but the method answers
"no" where the truth is "yes". `..default()` is what let it happen: `Remains::of` lists every field.

Move: report it for both. Spell out all fields in the 1.2 implementations.

Enforceable: `Negotiated` without `Default`, apart from the empty one of the server's selector.

## TLS-079 - Two verifier fields, one of which a client must not use

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`EngineCommon` has `certificate_verifier` and `client_verifier`, of the same type. A client engine
has to use the second, which includes the platform check. The first is set on a client too, by
`EngineCommon::of`, and holds the caller's verifier without it, or `None`. `judge_server` takes the right one today. One
that takes the other leaves a client with platform trust unverified, and it compiles.

Move: one field `peer_verifier`, filled by the role in `translate.rs`. The name is not enough: `of`
should not fill it.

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

## TLS-082 - `TlsServerSelected12` cannot be acted on

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

It is reported once per downgrade, with no field: not which connection or suite, and nothing to tell
two apart. Its counterpart, a server that serves TLS 1.2 to a client, has no event. A client pinned to
1.2 has none either. If the question is "who still speaks 1.2", neither side answers it. The events
of straumr-server have an `id`. The TLS engines have none to give.

Move: a completed-handshake event with version, suite, group and whether there was a retry, all
numeric or fieldless and so within the rules of the diagnostics crate, for both roles, emitted where
`Connection` first sees completion. `TlsServerSelected12` is then a special case and can go.

## TLS-083 - `Debug` of `Stapled` prints every byte of an OCSP response

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

None found on their way to a log. `Zeroizing` has a `Debug` of its own, `Secret` has none,
`MasterSecret` derives over `Zeroizing`. One inconsistency: `Debug` of `Stapled` (`conn/peer.rs`)
prints the length of the CRL but all the bytes of every OCSP response. Not secret, but up to 64 KiB of
numbers in a log line. Print lengths for both.

## TLS-084 - Smaller findings in the engines

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

36. **Results that cannot fail.** `Connection::pop`, `pop_into`, `recv`, `recv_into` and
    `abort_with_alert` return `Result` and always `Ok`. Callers handle an error that does not exist:
    the example of `drive` maps it into an `io::Error`, and `if let Ok(bytes) = conn.pop()` in the
    same example hides that it cannot be otherwise. Pre-1.0 is the time to return the value.
    Enforceable: `clippy::unnecessary_wraps` skips exported items unless
    `avoid-breaking-exported-api = false`.

37. **`said_goodbye` is a second copy of `sent_close_notify`.** `Connection` sets it from the result of
    `close`, the engine from having queued the alert. They agree as long as `close` is the only way.
    `Observed` could be asked instead, and `Remains` keep it.

38. **`hello_retry_request: bool` and `retry_request: Option<..>`** in `engine::Negotiated` say one
    thing twice, and the server fills only the first. Also `engine::Negotiated` and
    `error::Negotiated` are different types with one name in the same module tree.

39. **A client makes three TLS 1.2 key pairs whatever it offers.** `Ephemerals::try_generate` draws
    X25519, P-256 and P-384 for a configuration with one group, and does so in full for a pinned 1.2
    client before the first byte. The 1.3 side reserves per offered group (`Reserved`). Besides the
    time, an entropy failure for a group that is not offered ends the connection.

40. **A test that measures time.** `auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise`
    (`tests/records.rs`) fails after five seconds of wall clock on a machine that is shared, and runs in
    parallel with everything else. `records_parsed` counts the work and is what the unit test in
    `peek.rs` uses.

41. **`BTreeSet` for a duplicate check** of key shares in `server.rs`, where `parse_extensions` scans,
    and where `supported.any(..)` consumes the iterator, so a repeated share only passes if the client
    also repeats the group in `supported_groups`. Refusing repeated groups in the parser would remove
    the set.

42. **`MAX_EXTENSIONS` is imported in the middle of `codec/handshake.rs`**, and `limits.rs` imports
    from the codec, which imports from `limits.rs`. Harmless in Rust, but it is why
    `MAX_PLAINTEXT_FRAGMENT` cannot be seen in the one file for limits.

43. **`SHA-256` for the client's DRBG context** in `sign_client_certificate_verify` and its label
    `"TLS client CertificateVerify"` are the only derivation labels outside `schedule.rs` and `prf.rs`.
    Fine as it is. It wants a mention where the labels are listed.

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

Where a type can do it (findings TLS-056, TLS-058, TLS-060, TLS-062, TLS-069, TLS-076), it is the better tool, since none of these
patterns could be written so that the next variation is caught.

## TLS-086 - `TlsPlatformNameMissing` has only unreachable emitters

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`Platform::verify` in `tls/connection/translate.rs` says "Not reached" above the `report!`:
`Connection::client` refuses such a configuration first. The second emitter, in `system/windows.rs`, is behind the first one,
which returns before it asks the platform. I did not look for other callers of that function.
The event tells operators of something that cannot happen. Move: give `PeerCertificates` of a server a name that
is not optional where a platform is asked, or keep the error and drop the event. Enforced by: the type, in the first case.

## TLS-087 - A broken key log reports once per secret, without end

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`WriterKeyLog::log` tries again for every line and emits up to two `Warn` events for each (`write_all` and
`flush`). A TLS 1.3 handshake logs five secrets, so a full disk gives up to ten warnings per connection for as long as the
process runs, none of which says which sink it is. Move: report the change from working to failing
(an `AtomicBool`, cleared by the next success). Enforced by: a unit test with a failing writer.

## TLS-088 - Nothing shows that secrets are being exported

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

A configuration with `key_log` gives up its traffic secrets by design. `ClientConfig` and `ServerConfig` have
accessors for the offer, ALPN, EMS, entropy and the policies of trust, but none for
the key log, the additional `certificate_verifier`, a pinned `verification_time`, the clock, the record size limit or
stapling. Neither implements `Debug`. A crate or operator handed a finished
configuration cannot find out that a key log or a pinned time from a test was left in. See also TLS-097.

Move: `Debug` for both with the settings by name (present or absent, no contents), plus `logs_keys()`. An event
when `build` makes a configuration with a key log would be worth its line.
Enforced by: writing that `Debug` with an exhaustive destructuring of `Common`, `ClientSettings` and
`ServerSettings`, as `EngineCommon::of` already does "so that no setting is forgotten".

## TLS-089 - Protocol names in messages come from `Debug`

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`Error::AlertReceived` and `OfferRefused` print `{a:?}` for the alert and `{version:?}` for versions. An operator reads
`UnknownCa`, `Unknown(115)`, `TLSv1_3`. The specification and every other tool say `unknown_ca`, 48. `NamedGroup::name`
and `SupportedCipherSuite::name` exist. `AlertDescription` and `ProtocolVersion` have no name, although the
doc comment of every alert has the IANA name and the number. The output of a message also changes if someone
renames a variant.

`OfferRefused` lists versions and groups by name and then only counts suites and schemes, the
two that differ most between policies.

Move: `name()` and `Display` on both, printing `unknown_ca (48)`. Make the alert table once: the numbers are now in
`as_u8`, in `from_u8` and in the doc comments, and `for_abort` has `0 | 90` as a fourth place, where
its own type has `CloseNotify` and `UserCanceled`. The codec's `u16_id!` macro is the precedent. The same goes for
`ProtocolVersion` and `ContentType` in `tls/version.rs`. Enforced by: one table in a macro makes a second spelling of a number
unnecessary. A textlint for `{\w*:\?}` within `Display` impls of `tls/error.rs` can hold the messages.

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

## TLS-091 - Three error paths in the ureq connector cannot happen

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`Secure` keeps its stream in a `Mutex` for `Sync` alone and only ever calls `get_mut`. A mutex is poisoned by a guard that is
dropped in a panic, and there are no guards. So "TLS stream lock poisoned" (twice) and the `return false` in `is_open` are
unreachable, and if one did come up it would be an `Error::Io`, which this module says is the wrong
type to give ureq. The state after a panic is dealt with by `TlsStream` itself.

Move: `get_mut().unwrap_or_else(PoisonError::into_inner)`, as in the rest of the crate, or a small `Exclusive<T>` wrapper that is `Sync`
because it only gives `&mut` (that needs `unsafe`, so the first is better here). Enforced by: nothing worth having.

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

## TLS-094 - The rule for issuers is set in two places

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`ClientPolicy::issuers` and `ClientConfigBuilder::issuers` write the same field, and the last call counts, whichever it was. The doc
calls it "the one part of a policy that a builder can change". straumr-http has a third, `TlsPolicy::with_issuer_policy`, over
both. It exists because `TlsPolicy::custom` hands over a finished configuration that must still be overridden, and a
policy cannot be changed after that. Move: if `to_builder` gave access to narrow the policy
(`narrow(|policy| ..)`, which can only remove), the special setter would go, since a rule for issuers is part of that. Enforced by: not
having the method.

## TLS-095 - The ureq agent from the README has no time limit at all

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`TlsConnector::agent(Agent::config_builder().build())`, in the README and in the doc of `TlsConnector::new`, leaves every timeout of ureq unset.
A peer that accepts and says nothing holds the handshake for ever, since `TlsStream::new` has no deadline of its own. The other
entries of the family have a default for the handshake (http 10 s, server 10 s, ws 30 s, proxy 9 s). The
example `https_get.rs` sets 10 s, so the author's own habit differs from the documentation. In ureq 3.6.0 `Timeouts::default` is
`None` for everything but `await_100`.

Move: put `timeout_global` or `timeout_connect` into both examples and say why. A default within `agent()` would change
what the caller's configuration says, so I would not add one silently. Enforced by: a textlint on `config_builder().build()` in the README.

## TLS-096 - An empty server name counts as none

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`server_name("")` clears the name and `build` succeeds. The mistake comes back as `Error::MissingServerName` from
`Connection::client`, per connection. Any other bad name is `ConfigError::InvalidServerName` at `build`. It is
documented. An empty value from a settings file is the most likely wrong value there is. Move: refuse it, and let a
caller that means none not call the method. Enforced by: a unit test, or `server_name(ReferenceName)` instead of a string, which also ends the
`pending_name` field.

## TLS-097 - The two configurations do not answer the same questions

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`ClientConfig::requires_extended_master_secret` has no counterpart in `ServerConfig`, although the setting comes from the same macro for
both. `ServerConfig` has no way to tell its versions, groups or suites, while the client has `offer()`. So an
operator cannot print what a server will accept, and `HANDSHAKE.md` can only point at tests. Move: the getters into the macro
`common_settings!` or one beside it, and a `Terms` for the server like `Offer`. Enforced by: the macro, for the common part.

## TLS-098 - `file_keylog` works around a dependency that the crate now has

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`tls/keylog.rs` explains twice that "the crate has no `libc` dependency", and therefore:

- finds its own user id by making a probe file (`.straumr-tls-keylog-probe-PID-SEQ`) in the caller's directory and
  reading its owner (`file_creation_uid`, `probe_uid_in`, `finish_probe`, `OwnerUnknown`);
- has `O_NOFOLLOW` as a table of octal literals per system and architecture, whose own comment says that a wrong entry
  quietly follows links, and that it was wrong once on arm.

`rustix` is an unconditional dependency on Unix (`tls/signer.rs` polls with it), `straumr-server/src/web/local.rs` asks
`rustix::process::geteuid()` for the same kind of check, and `straumr-server/src/web/files.rs` uses `OFlags::NOFOLLOW`. Only the features `fs` and `process` are missing in the manifest.

The table has no other justification and can go, together with the `None` for unknown targets. The probe has a second one: on an id-mapped or
squashing mount the id that shows on files is not the id of the process, and the probe goes through the same mapping. With `geteuid`
such a mount would refuse an existing file. That fails closed, and the caller can have the file made anew.
Against it stands a probe that writes an unexpected file into a directory of the caller's, stays behind if the
process dies in between, triggers whatever watches that directory, and makes an unwritable directory with a
perfectly good key log an error.

Move: `rustix::fs::OFlags::NOFOLLOW` in any case, and `geteuid` unless the mapped mounts are worth
the probe, in which case the comment should give that reason and not the missing dependency. Enforced by: a textlint
for `0o\d{6,}` in `tls/keylog.rs` is not worth it. Deleting the table is enough.

## TLS-099 - Outside Unix the key log has almost no protection, and only the docs say so

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

On Windows neither owner nor permissions are looked at. The file inherits those of its directory, so in a shared directory other users can
read the session secrets. The rustdoc has it in its last paragraph. Nothing at run time tells the caller, who asked for an "owner-only" file by
using this function and not `File::create`. Move: set a DACL for the owner (`windows-sys` is already there, but optional), or
refuse on systems without a check unless called by a name that says so. Enforced by: a Windows test in CI.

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

## TLS-102 - The flags for waiting on a signer's descriptor are in two places, held by a comment

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`Readiness::wait_timeout` polls for `IN | PRI`. `await_signer` in `straumr-server/src/tls/stream.rs` needs to poll the socket
too, so it repeats `IN | PRI` under the comment "As `Readiness::wait` does". If one changes, a device that
signals through the other flag works with one driver and hangs until the slice ends with the other. The docs tell callers with an event loop to register the
descriptor and do not say for which events. Move: `Readiness::poll_fd()` or a constant for the interest, used by both and named
in the docs of `AsFd`. Enforced by: the server having no reason to import the flag.

## TLS-103 - Three policies for asking a signer again that has no descriptor

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`Backoff` (50 us doubling to 10 ms) serves both drivers. The example in the docs of `Connection::drive`, which callers with
a loop of their own will copy, sleeps a fixed 1 ms. `SignOp::readiness` says "just call `resume` again", which is a busy
loop. Move: make the backoff public (`SignerPause`), use it in the example, and refer to it from `readiness`. Enforced by:
the example is compiled as a doctest, nothing more.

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

## TLS-105 - `Alert`, `AlertLevel` and `ContentType` are public and appear in no public signature

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`tls/mod.rs` exports them. No `pub fn` in the crate takes or returns one, by a search over the sources, and no other crate or tool of
the workspace names them. A user can construct them and do nothing with them. They are types of the record layer that
got out. That nothing here uses them is no proof by itself for a library, but a type without any function
that knows it has no use elsewhere either. `ProtocolVersion` is another matter: it is used, but four
of its variants (`SSLv3`, `TLSv1_0`, `TLSv1_1`, `Unknown`) exist for a caller only as values that `versions(..)` refuses.
Whether an engine still needs them to name what a peer said was not traced.

Move: `pub(crate)` for the three. For the versions, a public enum of the two that can be negotiated and a wire type
within, which makes `NotInProfile(Versions)` impossible for public policies. Enforced by: rustc's `unreachable_pub` does not
see re-exports. The types do it once split.

## TLS-106 - `verify_certificates(bool)` is an internal switch behind a public name

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

The public `dangerously_accept_invalid_certificates` calls it with `false`. The only production caller with `true` is
`SystemTrust` for the built-in backend. A boolean that turns off authentication is a poor shape, tests use the internal
name some twenty times, and a search for `dangerously_` does not find those. The two `dangerously_` methods are in
`roots.rs`, and what they do in `tls/config.rs`, with the full warning on the private one. Move: both into `config.rs`, a private
`built_in()` for the other direction, and the public name in the tests. Falls away with TLS-093. Enforced by: removing the method.

## TLS-107 - Smaller findings at the surface of the TLS crate

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

- **38. `Error::UnsupportedSignatureScheme(u16)`** is a bare number, while `DisallowedSignature` and
  `SignatureRequest` have `SignatureScheme`, so its message has `0x0804` and no name. Use the type. [4]
- **39. The example in `tls/keylog.rs` is marked `ignore`** and so is compiled by nobody, and it recommends
  `OpenOptions` with `WriterKeyLog` over the function next to it, which exists because that is unsafe: no
  mode, links followed. It should be `no_run` and call `file_keylog`. A textlint for ` ```ignore ` in
  the crate would find it (`x509/ocsp.rs` has one more). [9]
- **40. `HandshakeSigner::is_local` decides nothing.** Its doc says "drivers that cannot wait for a signer rely on this
  declaration". Its value reaches only `Identity::is_external`, and the one internal reader of that, `check_automatic`,
  asks it only if there is no signer. No driver here relies on it, and a signer that says `true` and
  then returns `Pending` is waited for like any other. Either a driver should use it or the doc should say that it is
  information for the application. [10]
- **41. The README says that the 1 MiB limit on traffic without data belongs to `tokio` and `futures-io`.** `TlsStream::receive` has it
  for the blocking driver too (`hear`).
