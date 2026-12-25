# Hygiene hunt: tls-x509

Scope: `der/`, `x509/` and `ident.rs` in `crates/straumr-tls/src`, and the fixtures they use. Paths are relative to
that `src/` unless they say otherwise. Everything here is from reading. Nothing was built, run or tested. Where a claim
rests on my memory of an RFC and not on a text in the repository, it says so.

Not ranked. "Enforce" says whether the fixed form can be held mechanically, and by what.

Already filed and not repeated: STR-904 (`notes/structural.md`), a sound certificate called malformed for an unknown
policy qualifier. Findings 6 and 7 are of the same family at other sites.

What was looked for and not found is at the end.

---

## The two rewrites that most of this points at

### A. An `Oid` type that holds its DER body

Identifiers travel as `Vec<u64>`, `&[u64]` and `&'static [u64]` everywhere. That one choice causes findings 1, 6 and 9:

- a caller's list of numbers can be one that has no encoding, so encoding it panics (1);
- an identifier with an arc beyond `u64` cannot be represented, so a sound certificate is refused (6);
- constants are arc lists that anybody can spell inline, and a dozen are (9);
- every extension, name attribute and algorithm that is read allocates a `Vec<u64>` only to be compared.

Move: `Oid(Cow<'static, [u8]>)` or similar, compared by bytes, made by a `const fn` from arcs (so a bad constant is a
compile error), by a fallible constructor from a caller's arcs, and by `is_canonical_oid` from the wire. `arcs()` becomes
an `Option` or an iterator for display. `Extension::oid`, `KeyPurpose`, `PolicyOid`, `NameAttribute::arcs`,
`UnsupportedExtension`, `SignatureAlgorithmIdentifier`, `OcspSingleResponse::hash_alg_oid` and `PrivateKeyInfo::alg_oid`
all take it. Enforce: by the type.

### B. One reader each for "signed object", "Extensions" and "AlgorithmIdentifier"

`Certificate`, `CertificationRequest`, `CertificateRevocationList` and `OcspResponse` each have their own `from_der`
envelope check, `from_pem`, `to_pem`, `parts()`, `signature_algorithm_oid`, `signature_algorithm`, and a verify function.
Below that there are eight walkers of `Extensions` (2) and about ten readers of an `AlgorithmIdentifier` (5). They have
drifted apart in what they refuse. Move: a borrowed `Signed<'a> { tbs, algorithm, signature }`, an
`Extensions<'a>` reader that owns framing, emptiness, duplicates and the count limit, and an
`AlgorithmIdentifier<'a> { oid, parameters }`. The four types become thin. Enforce: a text rule that
`read_default_false_boolean` is called in the one module that owns `Extensions` is enough to catch a ninth walker.

---

## Errors, panics and wrong answers

### 1. A caller's identifier can abort the process

`der::encode_oid_arcs` panics for fewer than two arcs, a first arc above 2, or a second arc of 40 or more under 0 or 1. Its
rustdoc says it is "for OIDs the caller owns". But these public ways lead there with values the application may have from
a configuration file or a form:

- `Extension { oid, .. }`, a struct with public fields, through `Extension::to_der` in
  `Certificate::issue_with_extensions`, `prepare`, `self_signed_with_extensions` and
  `CertificationRequest::create_with_extensions`;
- `PolicyOid::from(Vec<u64>)` through `extension::certificate_policies` and `policy_mappings`;
- `extension::extended_key_usage(&[&[u64]])`.

All of the issuing functions return `Result<_, x509::Error>` and give `Malformed` for a blank name, a doubled extension or a serial of
zero, so a caller has every reason to think bad input comes back as an error. None of the public functions documents the panic.
Only `encode_oid_arcs` does. Move: rewrite A, or `check_extensions` refuses an inexpressible identifier and the two builders
become fallible. Enforce: by the type; otherwise a test that feeds `vec![]`, `vec![1]` and `vec![3, 1]` to each public path.

### 2. Eight walkers of `Extensions`, which no longer agree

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
compare allocated `Vec<Vec<u64>>`, the other two borrowed bytes. Move: rewrite B. Enforce: see B.

### 3. Certificates are signed that this crate's own reader refuses

`cert/build.rs::check_identity` opens with "What this crate and other strict readers refuse a certificate for is not signed".
It does not check:

- `notBefore` after `notAfter`, which `Frame::read` refuses (`Validity::is_ordered`). `Certificate::issue*`, `prepare` and
  `self_signed*` sign it. Only `identity.rs::loopback_extensions` looks, with its own spelling
  (`validity.accepts(&validity.not_before)`) of `is_ordered`, and calls it `Error::Expired`;
- more than 64 extensions, which gives `LimitExceeded` on reading;
- an empty signature in `PreparedCertificate::finish`, which `Frame::read` refuses.

The rustdoc list on `issue_with_extensions` ("Verifiers would refuse nearly all of these") omits them too.
`CrlBuilder::new` and `OcspResponseBuilder` accept a `nextUpdate` before `thisUpdate` in the same way.

The three `finish` functions have three policies: `PreparedCrl::finish` sends its result through `from_der` "so a signed CRL
meets every check a received one does"; `PreparedCertificate::finish` and `PreparedOcsp::finish` do not look.
`loopback_server_with_rng` and `loopback_mldsa_with_rng` call `parse_der` themselves to make up for it. Move: as with the CRL, let every certificate that is issued be read once by
`decode_checked`, with a deliberate list of what may still be issued that it refuses. The check of the inputs before signing stays, so nothing
wrong is signed. Enforce: a property test that whatever `issue_with_extensions` returns, `parse_der` accepts.

### 4. The builders of extensions silently make values that no reader takes, or drop what they were given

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

### 5. A dozen readers of `AlgorithmIdentifier`, and one unknown curve with two names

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
key". Whoever loads a secp256k1 key is told that it is damaged. Move: rewrite B, and an `Unsupported` variant in `ec::Error`.
Enforce: a test over the unsupported curves whose OIDs `x509::oid` already has under `cfg(test)`, for both halves.

### 6. A sound certificate is refused for a long arc in an identifier

`parse_oid` refuses an arc beyond `u64`, and `is_canonical_oid` exists because of that: "such as a UUID under 2.25". But it
is only used for `registeredID` and the type of an `otherName`. Everywhere else `parse_oid` decides, so one of these makes the
whole certificate unreadable:

- a **non-critical** extension with such an identifier (`Certificate::read_extensions`), which everybody else ignores;
- such a purpose in `extKeyUsage`, a policy in `certificatePolicies` or `policyMappings`, or a policy qualifier;
- such an attribute type in a name (`name.rs::walk`), in an issuer or subject or a `directoryName`;
- the same in a CRL, an OCSP response, a CSR, and in the attributes of a PKCS#8 key.

The error is `Error::Der(der::Error::Malformed)`, "the X.509 structure is not valid DER", which is false. `2.25.<UUID>` is
open to anybody without registration, so private CAs are where it will turn up. It fails closed. Move: rewrite A. Enforce: by
the type, and a test with a 128-bit arc in each position.

### 7. Counts beyond `u32` are "malformed", by three implementations of one conversion

`der::unsigned_u32` converts an INTEGER body and separates "not DER" from "larger than we take", "so the caller can report a
policy limit separately". `pubkey.rs` and `pbes2.rs` use it. `cert/parse.rs` has two more by hand:

- `parse_ca_status` for the path length;
- `read_skipcerts` for `policyConstraints` and `inhibitAnyPolicy`, with some thirty lines of its own sign and padding rules.

Both give `Error::Malformed` for a value that does not fit, although the type is `INTEGER (0..MAX)` and the certificate is
sound. No path is that long, so such a value means "no limit in practice" and could be clamped to `u32::MAX`; or it is
`LimitExceeded`, which needs a new `ParseLimit`. Either way: one function. Enforce: `pub(crate)` helper only; no lint would
recognise a fourth fold.

### 8. `Error::Malformed` says nothing, some two hundred times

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

### 9. Variants that name another event than the one that happened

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

Move: variants for the real events, and drop the two. Enforce: not mechanically, but finding 8's enum removes most of the
temptation.

### 10. Causes that are dropped on the way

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
- `sct.rs`, see 12.

Move: carry `der::Error` in `BadEncoding` and `ec::Error::Malformed`; let `named` note the first certificate it could not read. Enforce:
clippy's `map_err_ignore` finds `map_err(|_| ...)`. It would need exceptions where the cause is withheld on purpose (the CBC
padding), which is a useful list to have.

### 11. Two normalisations of a serial number, and the lookup is the strict one

`CrlBuilder::revoke(&[u8])` goes through `SerialNumber::from_magnitude`, which strips every leading zero and takes the empty slice
for zero. `CertificateRevocationList::is_revoked(&[u8])` strips one zero at most (`without_sign_pad`). So `revoke(&[0, 0, 5])`
revokes 5, `is_revoked(&[0, 0, 5])` is `false`, and `is_revoked(&[])` is `false` for a revoked zero. A test pins this. A caller with a fixed-width
serial from a database or an HSM, padded to 20 octets, is told "not revoked" for a certificate that is. The answer that
is wrong is the unsafe one, and it is a `bool`. The path validation is not affected: it uses `contains_serial`. Outside tests and
fuzzing I found no caller of `is_revoked` in the workspace. Move: remove `is_revoked`, keep `contains_serial(&SerialNumber)`.
Enforce: by the type.

### 12. Certificate Transparency: one new entry fails the list, and a wrong setting is blamed on the certificate

- `parse_sct_list` fails if any one entry has an unknown version. From memory, RFC 6962 section 3.3 wraps each SCT as an opaque string
  exactly so that a client can skip those whose version it does not understand. With this code the first certificate that has one v2
  SCT beside its v1 ones cannot be judged at all, and `verify_embedded_scts` returns `Err`. Move: an entry in the list,
  reported as `SctVerification::UnsupportedVersion`.
- A 33rd entry is `Error::Malformed`. `LimitExceeded` exists for exactly this and `ParseLimit` has no member for it.
- `CtLog::from_spki_der` accepts any bytes. If they are no key, `Sct::verify_signature` finds out on each SCT and returns
  `false`, reported as `BadSignature`: the operator's bad log list looks like a forged SCT. A `CtLog` whose public `log_id` does not
  belong to its key is `UnknownLog`. Both are configuration read at the moment of use. Rule 4 of the error model: "a wrong
  setting is not the peer's fault". Move: private fields and a fallible constructor that parses the key once. That also
  removes `find_trusted_log`'s hash on every lookup and the key parse on every signature.
- The rustdoc of `verify_signature` says RFC 6962 asks for ECDSA on P-256 or RSA of at least 2048 bits. The code reads the
  key with `RsaPolicy::DEFAULT`, which begins at 1024, and does not look at the curve. A comment that states a rule beside
  code that does not have it. Move: `signature_registry::DEFAULT_MIN_RSA_BITS`, which `rsa/jose.rs` already uses for the same purpose.
- `now_ms: u64` is milliseconds, everything else in this module takes `&Time`. Whoever passes seconds gets `FutureTimestamp`
  for every SCT, which at least fails closed. Move: `&Time`.
- `verify_one` and `verify_standalone_sct` are one function written twice; they differ in which of two methods makes the signed data.
- `TlsReader` is a second copy of `tls::codec::ReadCursor`, with another error type.

Enforce: types for the third and fifth; the rest tests.

### 13. The parsers that read the most foreign input are not fuzzed

Seen on the way. In `devtools/fuzz/src/main.rs`, `keys` calls `CertificationRequest::from_der` and drops the result. That
function checks one SEQUENCE header, so none of the CSR parser (`subject`, `extension_requests`, `requested_alt_names`,
`verify_self_signed`) is ever reached, and a CSR is what a CA service takes from strangers. No target calls `parse_sct_list`
or `reconstruct_precert_tbs`: only the raw extension value is fetched. `from_pkcs8_der` is called without a password, so
`pbes2` stops at `PasswordRequired`. Move: call the accessors as `x509` and `crl` do; a target for SCT lists; `pbes2` with
`max_iterations: 1` or so. Enforce: hard. A list of public `from_der`-like functions that the fuzzer must name would do, as a
script check.

---

## One value, one owner

### 14. Identifiers beside the table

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

### 15. Tags as bare numbers, and one borrowed from another type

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

### 16. Limits outside `limits.rs`, and their numbers copied into prose

`x509/limits.rs` holds "fixed bounds for X.509 parsing and path verification". Elsewhere:

- `sct::MAX_SCTS` (32);
- 20 octets of a serial number, inline in `Certificate::read_serial` and twice more in rustdoc. The CRL reader and the OCSP reader
  do not have the limit, and the rustdoc of `CertificateRevocationList::crl_number` says "up to 20 octets per the RFC", which nothing
  checks;
- 1 to 32 octets of an OCSP nonce, inline in both builders, and 16 for a random one (see 17);
- `STAPLE_MAX_AGE` in `tls/pki/revocation.rs`;
- `Pbes2Params::MAX_SALT_LEN` and the iteration bounds, which are public and well placed.

The numbers are copied into text that nothing keeps in step: `ParseLimit` ("64 in a certificate or a request, 32 in a CRL",
"256" twice), `certificate_policies` and `policy_mappings` ("At most 256"), `cert.rs` ("64 leaves room", "128 KiB"), `crl.rs`
("32 is far above"). `ParseLimit` is the public answer to "how much?", and it has the number only in prose. Move: public
associated constants, or `ParseLimit::max(self) -> usize`, which `Display` can then print (rule 6 allows numbers), and rustdoc
that links them. Enforce: `tls-limits-owner` in `brokkr.toml` does this for the engines; its `paths` do not include `x509/`
or `der/`. Inline numbers escape it.

### 17. The OCSP nonce follows an obsoleted RFC

The code cites RFC 8954: 1 to 32 octets, and `random_nonce` draws 16. From memory, RFC 9654 replaced it in 2024: up to 128
octets, and a client uses at least 32. Not checked against the text here. If so, `random_nonce` makes nonces that a new
responder may ignore, which `with_nonce` then turns into `NonceMissing`, and the builders refuse what is legal now. Move: check the RFC, then
one constant for each of the bounds and the default. Enforce: no.

### 18. One host list, two ideas of what a name is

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

### 19. A second copy of the rules for a dNSName, already different

`tls/pki/name_constraints.rs::cn_is_plausible_dns_name` says that it applies "the same syntax checks `parse_dns_names`" does. The checks moved
to `dns_san_name` and `ia5_san_name`, which refuse an entry of spaces alone. The copy only refuses an empty one, so a CN of
`" "` is a plausible DNS name. The effect is on the strict side as far as I can see (the CN takes part in constraints). Move: the CN
goes through `dns_san_name(cn.as_bytes()).is_ok()`. `name_constraints.rs` in `x509/` also names `parse_dns_names` as the place of the
rule. Enforce: no, but one function leaves nothing to enforce.

### 20. Small DER primitives written again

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

### 21. `SEQUENCE OF Extension` is written in five places

`encode_extensions_field`, `csr.rs::attributes`, `encode_revoked` with `crl_reason_extension`, `encode_tbs_cert_list` with
`crl_number_extension`, and twice in `ocsp.rs`. The two CRL ones build the Extension by hand though `Extension::to_der` exists. The
OCSP request and response builders share a copy each of the whole CertID encoding, the nonce extension and the nonce's
length check, and `OcspRequestBuilder` and `OcspResponseBuilder` repeat the fields and their comments. `extensions_explicit` in
`cert/build.rs` is a wrapper that adds nothing. Move: `extension::encode_extensions(&[Extension])` and a `CertId` type with
`new(leaf, issuer, hash)`, `to_der`, `read` and `matches`, which also takes in `hash_pair`. Enforce: no.

### 22. Labels of PEM, and five scanners for its markers

`"PRIVATE KEY"` is spelled in `ec/boxed.rs`, `ec/x25519.rs`, `rsa/codec.rs`, `x509/privkey.rs` (with the full header line again beside it),
and `straumr-server/src/tls.rs`; `"ENCRYPTED PRIVATE KEY"` in `pbes2.rs` and `privkey.rs`; `"EC PRIVATE KEY"`, `"RSA PRIVATE KEY"`
and `"CERTIFICATE"` in both crates.

Worse is the finding of blocks, since `pem_decode` handles one block of one label:

- `der::pem_decode`: the marker anywhere, also in the middle of a line; a second one of the same label is an error;
- `AnyPrivateKey::from_pkcs8_pem`: `contains` of two full headers;
- `rsa/jose.rs::from_pem`: the text has to *start* with the RSA header, so a comment before a PKCS#1 key makes it look for PKCS#8;
- `roots.rs::add_file`: only a header at the start of a line, "a marker embedded in a broken header or a comment cannot start a
  new trust anchor";
- `straumr-server::tls::Identity::from_pem`: splits the chain at `END` lines and the key at `-----BEGIN `.

The rule that `roots.rs` thought through for trust anchors does not hold for certificates of an identity or for keys. And
"whatever private key is in this PEM" (PKCS#8, SEC1, PKCS#1) exists only in straumr-server, although `AnyPrivateKey` calls itself
the way to "load whatever key is in this file". Move: a sans-IO `pem::blocks(&str)` iterator of `(Label, Result<body>)` with the
rule of `roots.rs`, an `enum Label`, and `AnyPrivateKey::from_pem`. Enforce: yes, a text rule for `-----BEGIN` outside
`der/pem.rs`, tests skipped, over `crates/*/src`.

### 23. Two calendars and two Base64 encoders in the family

`x509/time.rs` and `straumr-http-core/src/date.rs` both have Hinnant's `days_from_civil` and `civil_from_days`, for `i64` and `i32` years. `der/pem.rs`
has Base64, `straumr-ws/src/keys.rs` its own encoder, and straumr-http, straumr-proxy and straumr-server depend on the `base64` crate.
straumr-tls and straumr-http-core do not depend on each other, and should not for this. straumr-tls does depend on
straumr-time, whose job is "what a timeout means". So for the calendar there is either a small home in straumr-time, or two copies with a reason.
Neither is a wrong answer today: both have tests. If they stay, the family tests could compare them over a range of days. That test is the enforcement.

---

## Values nobody can find, change or trust

### 24. The RSA limits of a private key cannot be set where keys are read

`Pkcs8ReadOptions` takes a password and `Pbes2Limits`. `AnyPrivateKey::load` passes `RsaPolicy::DEFAULT` to the RSA reader. The
public side has `from_spki_der_with_rsa_policy`, `from_spki_pem_with_rsa_policy`, `subject_public_key_with_rsa_policy`, and
`BoxedRsaPrivateKey` has `from_pkcs8_der_with_policy`. So a caller who must read a legacy key, or who wants to refuse one below 2048, has to
know the type in advance, which is what `AnyPrivateKey` is there to avoid. In reverse, `from_pkcs8_der_encrypted` of RSA and
EC keys and `pbes2::decrypt_pem` have no limits parameter; their rustdoc sends the reader to `AnyPrivateKey`. Move:
`Pkcs8ReadOptions::rsa_policy`. Enforce: no.

### 25. Without options, an OCSP response without `nextUpdate` never gets old

`OcspCheckOptions::new` leaves `max_age` at `None`, and `check_for_cert` and `check_for_cert_with_nonce` use that. The rustdoc
of `with_max_age` says what follows: "a single captured `good` staple stays replayable for the life of the certificate". The TLS
path passes `STAPLE_MAX_AGE`, one day, with a comment on why. So the convenient public function has the unsafe default, and
the safe number is `pub(crate)` in another module. Move: the day is the default in `OcspCheckOptions::new`, public as a
constant, and `without_max_age` is what a caller has to write. Enforce: by the constructor.

### 26. Hash algorithms as `&'static [u64]`, checked when signing

`OcspResponseBuilder::hash_algorithm` and `OcspRequestBuilder::hash_algorithm` take any arc list. "Unknown OIDs fail at sign
time", as `UnsupportedAlgorithm`. Four values are possible and `hash_pair` lists them. The rule of the nonce length is the same: taken
by the setter, refused by `sign` or `build`. Move: an enum of four, and a fallible or typed nonce. Enforce: by the type.

### 27. The answer to "what does this module limit or tune" is spread

`docs/tls-trust.md`, "Path limits and search budgets", has about half of `VerifyLimits`: certificates, bytes, depth, signatures, expansions,
closures and comparisons. It is a hand copy of `x509/limits.rs`, in step today, and nothing keeps it so. The other half is in no
document I found: 64 and 32 extensions, 256 policy entries, 1,000 policy nodes, 8 attributes in an RDN. Nor are the 32 SCTs and the PBES2
bounds, which are outside `limits.rs`. The missing ones are those that an operator meets as `LimitExceeded`, also without
the number. Move: with 16, `ParseLimit` can say it, and the table in `docs/tls-trust.md` gets the rest. Enforce: a unit test
that finds each number of `VERIFY_LIMITS` in that section, as `public_suffix.rs` reads its notice and generator.

---

## Policy invented per call site

### 28. How strict a version field or an empty list is depends on the object

- Explicit v1 is refused in a certificate, accepted in a CRL (`[0]` for v1) and accepted in an OCSP response (documented there).
- Extensions in a v1 certificate are refused "historically a downgrade vector". In a CRL without a version they are read:
  `tbs_after_algid` checks the number and forgets it. RFC 5280 section 5.1.2.1 asks for v2 then.
- `revokedCertificates` that is there and empty is accepted; section 5.1.2.6 has it left out. `crlEntryExtensions` likewise (2).
- A critical `invalidityDate` in a CRL entry is passed over as a "recognized, non-critical hint". A critical `cRLNumber` or
  `authorityKeyIdentifier` is refused, since the RFC wants those non-critical. It wants that of `invalidityDate` too.
- `CrlBuilder` refuses an empty issuer. `CertificateRevocationList::from_der` does not look at the issuer at all, though its
  type says "a CRL whose entries cannot be read ... never exists"; `CrlStore::add` finds an unreadable one, and an empty one passes.
- The CRL's version check is written twice, in `tbs_after_algid` and `inner_signature_algid_der`. The certificate's version is skipped
  unread in three walkers (`tbs_after_algid`, `serial_number`, `inner_signature_algid_der`) and read in a fourth.

None of these admits a revoked certificate as far as I can tell. They are disagreements about what a well-formed object is. Move: rewrite B, and
a `Frame::read` for CRLs as there is one for certificates. Enforce: one table-driven test over all four objects with the
same faults.

### 29. A v2 PKCS#8 key without its public key is fine or not, by algorithm

`PrivateKeyInfo::parse` accepts version 1 without `publicKey`. `BoxedRsaPrivateKey::from_pkcs8_info` refuses that; EC and X25519
accept it; ML-DSA has a reader of its own that refuses it and also takes no attributes and no explicit `[1]` spelling, which
the other three accept. The RSA comment admits the difference to "existing EC formats", but the repository says there is no backwards compatibility
to keep, and X25519 is no EC format. Move: decide once in `PrivateKeyInfo::parse`, with ML-DSA's stricter
profile as a check on the parsed value (`attributes: bool`, `explicit: bool`) instead of a second reader. Enforce: one
table-driven test over all key types.

### 30. The same secret is wiped or not, by key type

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

### 31. Representations of the same thing at the boundary of the module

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

---

## Code that no longer carries weight

### 32. Text and allowances from a larger crate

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

### 33. Checks and functions with no work left

- `parse_key_usage`: after the test for canonical named bits an empty value is already refused (`is_none_or`), so
  `if !bytes.is_empty()` is always true, as is the comment on what an empty BIT STRING means.
- `Certificate::is_self_issued`, `inner_signature_algid_der`, `outer_signature_algid_der` and `check_signature_algid_consistent` repeat what `Frame::read` establishes
  (`self_issued`, `seq.read_element()? != sig_algid`). They remain for certificates made with `from_der`, which is the next finding.

Enforce: neither mechanically. rustc and clippy see both as live.

### 34. `Certificate` is a byte string that is parsed again for each question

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
This is a big rewrite and I think it is the right one, after or together with B.

---

## Diagnostics and personal data

### 35. `Debug` hides an identifier and prints a mail address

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

---

## Ambient dependencies

### 36. One draw of randomness cannot be handed in

`CertSigner::sign` with ML-DSA uses `crate::rng::OsRng`. `loopback_mldsa_with_rng` therefore cannot use `self_signed_with_extensions` and goes
through `prepare`, `try_sign` and `finish` by hand, while `loopback_server_with_rng` beside it uses the normal way. The rustdoc
points others to the same detour. RSA and ECDSA are deterministic here (with the blinding aside). Move: `CertSigner::MlDsa(&key, &mut dyn CryptoRng)` or
`sign_with(rng)`. Enforce: the signature. Otherwise this scope is clean: the clock is always passed in, and nothing reads the
environment, the working directory or a file.

---

## Fixtures and tests

### 37. Test keys and dates are set up again in each file

`test_util::rsa_test_key_a` and `rsa_test_key_b` in `lib.rs` load the two RSA test keys. `crl.rs` and `ocsp.rs` each have `rsa_a` and `rsa_b`
with their own `include_str!`, `tls/pki/crls.rs` one more, and `tls/pki/revocation.rs` three inline. (`sct.rs` calls the shared one, then encodes and decodes the
key to get a copy, though the type is `Clone`.) `fn validity()` from 2024 to 2034 is written eight times. Nobody compares it with the real clock as far as I saw, so
2034 is no deadline. Move: `test_util`. Enforce: yes, a text rule that `testdata/rsa2048_test_` occurs in `src/lib.rs` only.

### 38. Where a fixture came from is told for some

The PSS certificates have their `openssl` commands in a comment, `testdata/mldsa` and `wycheproof` have converters and hashes. `ec-explicit/`, the
512-bit pair and `p256_pkcs8_openssl_default.pem` have the version or the kind of command only, at the test that reads them. A list
in `testdata/` with the command for each would let somebody make them again. I found every file for this scope in use. Enforce: a script check that each file in
`testdata/` is named in that list and in some source.

### 39. The large envelopes in `pbes2.rs` are built by hand eight times

Seven tests build an `EncryptedPrivateKeyInfo` out of the same thirty lines with one value changed, and `privkey.rs` and
`wycheproof/mac_kdf.rs` have it again with the OIDs as numbers. One `envelope(Parts { .. })` helper under `cfg(test)`. With 14
it would name the OIDs. Enforce: no.

---

## Smaller things seen on the way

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

---

## Looked for and not found

- **Environment, paths, host assumptions** (questions 1, 6, 11): none in this scope. No file, variable, locale or time zone is read,
  and nothing is written.
- **Shared state and locks** (7): none. The one `Arc` shares immutable data.
- **Writes to standard output or a logger from here** (3): none. The parsers return errors and `tls::pki` reports events, which is the right split.
- **Unbounded growth** (8): lists in a certificate, CRL or response are bounded by the size of the message, and the quadratic
  scans by `limits.rs`. The checks of several responders in OCSP draw on the allowance for signatures. The exception
  in kind, not in effect, is the missing count limit in OCSP extensions (2), where there is no quadratic scan either.
- **Secrets in output** (9): `AnyPrivateKey` redacts, `Pkcs8ReadOptions` with its password has no `Debug`, errors hold no key material.
