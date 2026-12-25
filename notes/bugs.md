# Defects from the hygiene hunt

Wrong answers, hangs, aborts and lost failures that the hunters met on the way.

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

## BUG-008 - The allowance for signatures is not shared where a platform decides

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`docs/tls-trust.md` lists "64 signature verifications, including CRLs and OCSP responses". On
Windows and macOS `system/staples.rs` calls `check_for_cert_with_options` for each pair of the
path and each entry the peer sent with that certificate, and each call starts a fresh count of
64. A server can send one certificate many times, each with a response that names many
responders. The size of the `Certificate` message bounds it, not the budget.

It also parses the two certificates again for each response (`says_revoked`).

Repair: one `SignatureWork` for the whole judgement, as in the search.

Enforce: a test that counts, as `SignatureWork::spent` allows for the built-in path.

Bench: NONE - needs Windows or macOS, and a server that sends one certificate many times with staples; web-verify has only the built-in path.

## BUG-010 - A caller's identifier can abort the process

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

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
Only `encode_oid_arcs` does. Move: the rewrite in TLS-001, or `check_extensions` refuses an inexpressible identifier and the two builders
become fallible. Enforce: by the type; otherwise a test that feeds `vec![]`, `vec![1]` and `vec![3, 1]` to each public path.

Bench: PARTLY - `brokkr bench cert-issue --work prepare` (wall) is what a check of the identifiers costs. The panic does not show.

## BUG-011 - Certificates are signed that this crate's own reader refuses

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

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

Bench: PARTLY - `brokkr bench cert-issue --work issue,prepare` (wall) is what reading every issued certificate once more costs. That unreadable ones are signed does not show, and CRLs and OCSP responses are not issued in any bench.

## BUG-012 - A sound certificate is refused for a long arc in an identifier

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`parse_oid` refuses an arc beyond `u64`, and `is_canonical_oid` exists because of that: "such as a UUID under 2.25". But it
is only used for `registeredID` and the type of an `otherName`. Everywhere else `parse_oid` decides, so one of these makes the
whole certificate unreadable:

- a **non-critical** extension with such an identifier (`Certificate::read_extensions`), which everybody else ignores;
- such a purpose in `extKeyUsage`, a policy in `certificatePolicies` or `policyMappings`, or a policy qualifier;
- such an attribute type in a name (`name.rs::walk`), in an issuer or subject or a `directoryName`;
- the same in a CRL, an OCSP response, a CSR, and in the attributes of a PKCS#8 key.

The error is `Error::Der(der::Error::Malformed)`, "the X.509 structure is not valid DER", which is false. `2.25.<UUID>` is
open to anybody without registration, so private CAs are where it will turn up. It fails closed. Move: the rewrite in TLS-001. Enforce: by
the type, and a test with a 128-bit arc in each position.

Bench: PARTLY - `brokkr bench x509-parse --case all` (wall, or allocations with `--build allocations`) is what another reader of identifiers costs. No fixture has an arc beyond `u64`, so the refusal does not show.

## BUG-015 - Certificate Transparency: one new entry fails the list, and a wrong setting is blamed on the certificate

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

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
  code that does not have it. Move: `signature_registry::DEFAULT_MIN_RSA_BITS`, which `jose.rs` already uses for the same purpose.
- `now_ms: u64` is milliseconds, everything else in this module takes `&Time`. Whoever passes seconds gets `FutureTimestamp`
  for every SCT, which at least fails closed. Move: `&Time`.
- `verify_one` and `verify_standalone_sct` are one function written twice; they differ in which of two methods makes the signed data.
- `TlsReader` is a second copy of `tls::codec::ReadCursor`, with another error type.

Enforce: types for the third and fifth; the rest tests.

Bench: NONE - needs a bench that verifies embedded SCTs against a log list; the leaves of web-verify and x509-parse carry SCTs, signed by nobody and never checked.

## BUG-016 - A malformed signature is `Decode` for ECDSA and `DecryptError` for the rest

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`verify_signature` in `tls/crypto/sign.rs` documents: "`Error::Decode`: the
signature is malformed." It matches `X509Error::Malformed` and
`X509Error::Ec(Malformed)`. What the entries hand it:

| Algorithm | Malformed signature arrives as | TLS says |
|---|---|---|
| ECDSA | `Error::Ec(ec::Error::Malformed)` | `Decode` |
| ML-DSA | `Error::Verification` | `DecryptError` |
| RSA, wrong length | `Error::Rsa(rsa::Error::InvalidLength)` | `DecryptError` |

For ML-DSA the cause is destroyed in `signature_registry/mldsa.rs`:
`.map_err(|_| Error::Verification)`. The primitive had said
`MalformedSignature`. The RSA and EC entries wrap theirs, so `source()` leads to
the reason there and not here. Rule 7 of `reference/error-model.md` says that a
cause survives until the caller has it. `x509::Error` needs an `MlDsa` variant,
and the mapping needs all three.

`verifiers_refuse_by_cause` covers only ECDSA. Extending it to one malformed
signature per family would hold the rule.

Bench: N/A

## BUG-020 - A contained panic leaves again when its payload is dropped

*From `foundations`; paths relative to `crates/`.*

The last two have diverged into a hole. `drop(std::panic::catch_unwind(go))`
drops the panic payload outside any guard. Every other version documents that the
payload "may panic again" and contains or forgets it. A payload whose own `Drop`
panics leaves `Guarded::drop` or `Cause::drop` as a panic, in the middle of
taking a connection's task down, which is what both comments say must not happen.
From reading, not reproduced. It takes a caller whose reader or error panics with
such a payload.

Bench: N/A

## BUG-023 - `HttpHeadRejected` is reported for the wrong things and not for the right ones

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`grammar::field_value_error` is the only `report!` in the crate, with
`HttpHeadRejected`. It is called when a *field value* has a forbidden byte.

Not reported: every other reason a head is refused. Bare LF, bad names, folding,
over-long lines and sections, too many fields, missing or doubled `Host`,
conflicting framing, bad targets and versions. Those are the ones an operator
looks for, the smuggling shapes first of all. HTTP/2 heads are never reported at
all, for a bad value either: `check_value` goes past this function.

Reported although no head was rejected:

- outgoing fields of our own caller, through `check_field_parts`: any
  `Response::header`, `Request::header`, `validate_field`. So `Proxy` configuration
  (`straumr-proxy/src/proxy.rs`), a trailer in `straumr-server/src/web/reply.rs`
  and an extra header in `straumr-ws/src/grammar.rs` report a rejected head when the
  application passed a bad value;
- the public predicate `is_field_value`, which only asks;
- trailers, and `OwnedRequestHead::from_parts`.

It has probably followed the one function that was easy to instrument.

Move: report where a peer's message is refused, in `ServerConn::fail`,
`ClientConn::fail`, the stateless parsers' callers and `Connection::fail` /
`reset_for_peer`, and nowhere in `grammar`. Give the event the reason, a number or
a small enum as `ServerFailed` and the TLS events have; `Event` may carry protocol
codes. Or remove the event: a sans-IO core that returns the error has told its
driver, and `straumr-server` reports `ServerFailed` with the phase. As it is, the
two overlap for a few kinds of fault out of many.
Enforce: a textlint that forbids `straumr_diagnostics` in `src/grammar*` and
`src/fields.rs`; a test with an observer that feeds one input per `PeerError` and
expects one event each, and none for a refused `Response::header`.

Bench: N/A

## BUG-072 - A request that was given up with its HEADERS still queued stays `MaybeSent` when nothing of it went out

*Met while reviewing; paths relative to `crates/straumr-http/src/`.*

`Session::end` in `session.rs` records `Dispatch::NotSent` for a request that has not begun only if the whole output queue
is empty. When a caller gives up an HTTP/2 request, or it runs out of time, while its HEADERS still wait behind other bytes,
the span goes to `departed`, or nowhere if the upload was not read to its end. If the connection then fails before those
bytes go out, nobody looks again: the end of the pump records `NotSent` for the active exchanges alone. The answer is safe,
but whoever looks at the evidence after the failure is told not to retry although a retry was harmless. It takes a queue
that does not drain, a request given up at that moment, a failure after it, and a caller that reads the evidence late; most
callers have their error before the connection fails. From reading, not reproduced.

Move: what ends a connection settles the departed spans and the given-up requests that had not begun, as it does the active
ones. Enforce: a test beside those of `session.rs` that cancels behind a stuck write and then breaks it.

Bench: N/A

## BUG-073 - The HTTP client closes TLS connections without `close_notify`

*Met while reviewing; paths relative to `crates/straumr-http/src/`.*

The pump in `session.rs` closes its side of the transport (`poll_close`) only in `farewell`, which runs after a connection
error that the engine has a `GOAWAY` or the like for. At every ordinary end (idle expiry, the idle limit and eviction, the
pool dropped) and at other failures the transport is dropped, and dropping a `straumr-tls` stream sends nothing. So a peer
of an `https` connection, HTTP/1.1 or HTTP/2, sees the TCP end with no `close_notify`, which RFC 8446 section 6.1 asks of each side
before it closes its write side. It happens to every pooled TLS connection that idles out. No request is harmed, since all
have their answers. A peer that insists on the alert sees a cut stream, which is what `docs/security.md` says straumr
itself reports for an end without one. From reading, not run.

No `GOAWAY` is wanted at these ends: the client takes no streams, and one without an error would say no more than the close.

Move: at an end without a failure, close the transport with a bound on the time, as `farewell` does, without holding up
whoever waits for the connection slot. Enforce: a test with a TLS peer that lets a pooled connection expire and asserts that
it received `close_notify`.

Bench: N/A

## BUG-074 - A multipart form is refused whole for a `filename*` beside `filename`

*Met while accounting; paths relative to `crates/straumr-server/src/web/`.*

`headers` in `multipart.rs` takes `name` and `filename` in `Content-Disposition` and answers any other parameter with
`BodyError::Content`, a 400 for the whole form. RFC 7578 section 4.2 says that a sender must not use `filename*` in
`multipart/form-data`, so the refusal is within the standard. Some clients send it all the same beside `filename`; .NET's
`HttpClient` is said to do so for every file, which was not checked. From reading, not run.

Move: decide. Either pass over parameters that are not known, keeping the refusal of a second `name` or `filename` and
never taking the name from `filename*`, or keep the refusal and say so in the module's documentation. Enforce: a test with
both parameters.

Bench: N/A
