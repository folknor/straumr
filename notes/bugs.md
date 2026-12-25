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

## BUG-001 - A `KeyUpdate` split over two records is never counted as a flood

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`ConnectionCore::receive_key_update` (`conn/record13.rs`) infers "there was other traffic" from the
read sequence number: `if under_retired_key > 1 { consecutive = 0 }`. The number counts records and
not messages. A peer that sends each five-byte `KeyUpdate` as two handshake records has a sequence
number of 2 every time, so the run is reset to 0 every time and never passes
`MAX_CONSECUTIVE_KEY_UPDATES`. With `update_not_requested` nothing else stops it:

- `budget.control()` is charged only `if ku.request_update`;
- `budget.handshake_fragment()` resets the count of empty records and charges nothing.

Each such update costs two HKDF expansions and an AEAD key schedule, the cost the limit exists for.
The drivers still end it at `MAX_QUIET_BYTES` (1 MiB, roughly twenty thousand updates at some 50
wire bytes each). A caller of the sans-IO `Connection` has no such backstop, so there it has no end.
No test in `conn/tests/key_update.rs` splits an update.

Move: do not infer. Count a run of `KeyUpdate`s and clear it where a nonempty application record is
accounted, in the same place where `ReceiveBudget::account` clears `quiet`. Then one type owns
"has the peer sent anything useful", instead of `ReceiveBudget` and `TrafficSecrets::consecutive`
each having its own idea of it. If tickets are to keep resetting the run, they are at least bounded
by `quiet`.

Enforceable: by a test that sends `MAX_CONSECUTIVE_KEY_UPDATES + 1` split updates of each kind.

## BUG-002 - TLS 1.2 connections keep the whole handshake transcript for life

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Transcript::seal` drops the buffered handshake once no hash is needed. Its only callers are
`conn/client.rs` and `conn/server.rs`, both TLS 1.3. Neither `on_server_finished`
(`conn/client12.rs`) nor `on_client_finished` (`conn/server12.rs`) seals, so each established
TLS 1.2 connection holds every handshake byte: both hellos, both certificate chains, a stapled OCSP
response. That is some kilobytes at best and can be far over 100 KiB, for as long as an idle
pooled connection lives. It does not grow, since post-handshake messages do not reach it, but
nothing structural says so: a TLS 1.2 handler that updated the transcript after `Connected` would
grow it without a bound, which is just what `seal` prevents in 1.3.

Move: seal in both. Better, make it impossible to forget: hold the transcript in the state that
needs it, so that reaching `Connected` consumes it (finding TLS-075).

Enforceable: `transcript_len_for_test` exists for 1.3 only. The same test over all four engines, or
the type.

## BUG-003 - The same bad key share gets different answers, because the check is written twice

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

Two functions parse a peer's uncompressed NIST point, with the same comment about compressed forms:

| | wrong form or length | off the curve | failed ECDH |
| --- | --- | --- | --- |
| `crypto/kex.rs::peer_point` (TLS 1.3) | `IllegalParameter` | `IllegalParameter` | `IllegalParameter` |
| `conn/client12.rs::peer_uncompressed_point` (TLS 1.2, both roles) | `IllegalParameter` | **`Decode`** | **`PeerMisbehaved`** |

So an off-curve point is `illegal_parameter` in 1.3 and `decode_error` in 1.2. The comment there
says "as before", so the difference was kept and not chosen.

X25519 has the same trouble inside of TLS 1.3. A wrong length of a plain X25519 share is `Decode`
(`agree` and `server` in `crypto/kex/tls13.rs`), while a wrong length of the X25519 part of a hybrid
is `IllegalParameter` (`split`), as is the wrong length of a NIST share. TLS 1.2 uses `Decode` for
X25519 as well, in `client12.rs::ecdhe` and `server12.rs::on_client_key_exchange`.

Move: one module for plain ECDHE, keyed by group: generate, share, agree. `kex/tls13.rs` has it
nearly complete (`x25519`, `nist`, `ec_secret`, `x_secret`). Both TLS 1.2 engines carry a third and a
fourth copy of it (`Ephemerals` + `ecdhe`, and `Ephemeral` + the match in
`on_client_key_exchange`).

Enforceable: with the module in place, a text rule that `BoxedEcPublicKey::from_sec1` and
`X25519PublicKey::from_bytes` occur in the engines only under `crypto/kex`. One table test of bad
shares over all versions, roles and groups pins the answers.

## BUG-004 - `RootCertStore::mozilla()` drops a constraint that Mozilla puts on a root

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## BUG-005 - The WPAD search reaches a registry, because "is this a public suffix" cannot answer the question

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## BUG-006 - `SystemTrust::from_sources` widens trust on Windows without a word

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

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

## BUG-007 - Running out of signature checks is reported as a bad signature

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`OcspResponse::check_with_issuer` in `revocation.rs` counts down from
`VERIFY_LIMITS.signatures` and answers `OcspCheckError::InvalidSignature` at zero. The path
search goes to some length to keep the two apart ("Running out of it is told as such: it says
nothing about the response"). The public entry points `check_for_cert*` say the opposite of
what happened.

Enforce: give `OcspCheckError` a limit variant. The type of `charge` then decides.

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

## BUG-009 - The search can trade a reason it has for "too much work"

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`Work::refuse` says: "That no work is left to look for a better reason takes nothing from one
that was found." At the end of `search_anchors` the test for a self-signed leaf runs
`work.signature(..)?`. If the allowance is exactly used up, the `?` returns
`Limit(Signatures)` and drops the recorded `InvalidSignature`, `RejectedIssuerCandidate` or
`UnknownIssuer`. It stays a refusal; only the reason is wrong.

Repair: `if let Ok(Ok(())) = work.signature(..)`.

Enforce: a test with a spent allowance.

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

## BUG-013 - Counts beyond `u32` are "malformed", by three implementations of one conversion

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`der::unsigned_u32` converts an INTEGER body and separates "not DER" from "larger than we take", "so the caller can report a
policy limit separately". `pubkey.rs` and `pbes2.rs` use it. `cert/parse.rs` has two more by hand:

- `parse_ca_status` for the path length;
- `read_skipcerts` for `policyConstraints` and `inhibitAnyPolicy`, with some thirty lines of its own sign and padding rules.

Both give `Error::Malformed` for a value that does not fit, although the type is `INTEGER (0..MAX)` and the certificate is
sound. No path is that long, so such a value means "no limit in practice" and could be clamped to `u32::MAX`; or it is
`LimitExceeded`, which needs a new `ParseLimit`. Either way: one function. Enforce: `pub(crate)` helper only; no lint would
recognise a fourth fold.

## BUG-014 - Two normalisations of a serial number, and the lookup is the strict one

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`CrlBuilder::revoke(&[u8])` goes through `SerialNumber::from_magnitude`, which strips every leading zero and takes the empty slice
for zero. `CertificateRevocationList::is_revoked(&[u8])` strips one zero at most (`without_sign_pad`). So `revoke(&[0, 0, 5])`
revokes 5, `is_revoked(&[0, 0, 5])` is `false`, and `is_revoked(&[])` is `false` for a revoked zero. A test pins this. A caller with a fixed-width
serial from a database or an HSM, padded to 20 octets, is told "not revoked" for a certificate that is. The answer that
is wrong is the unsafe one, and it is a `bool`. The path validation is not affected: it uses `contains_serial`. Outside tests and
fuzzing I found no caller of `is_revoked` in the workspace. Move: remove `is_revoked`, keep `contains_serial(&SerialNumber)`.
Enforce: by the type.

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
  code that does not have it. Move: `signature_registry::DEFAULT_MIN_RSA_BITS`, which `rsa/jose.rs` already uses for the same purpose.
- `now_ms: u64` is milliseconds, everything else in this module takes `&Time`. Whoever passes seconds gets `FutureTimestamp`
  for every SCT, which at least fails closed. Move: `&Time`.
- `verify_one` and `verify_standalone_sct` are one function written twice; they differ in which of two methods makes the signed data.
- `TlsReader` is a second copy of `tls::codec::ReadCursor`, with another error type.

Enforce: types for the third and fifth; the rest tests.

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

## BUG-017 - Key export panics on a key without primes, also where it returns a `Result`

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`BoxedRsaPrivateKey::to_pkcs1_der` asserts that the primes are there. Everything
above inherits it: `to_pkcs1_pem`, `to_pkcs8_der`, `to_pkcs8_pem`. The encrypted
forms, `to_pkcs8_der_encrypted` and `to_pkcs8_pem_encrypted`, already return
`Result`, and panic all the same; their docs do not say so. `from_components`,
which makes such keys, is public, so a caller who builds a key from a JWK or HSM
export without primes aborts the process by saving it.

It should be an error. Better, make it unwritable: the two kinds of key are
already different in blinding, CRT and export, so a key with primes could be its
own type, or `primes: Option<Factors>` inside, in place of `p` and `q` that are
zero to mean absent, `phi_n_minus_1: Option`, and `crt: Option`.

## BUG-018 - `BoxedRsaPrivateKey::primes` does not tell that a key has more than two

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- **Multi-prime keys lose primes.** `BoxedRsaPrivateKey::primes` returns `(p, q)`,
  also for a key with three or more, and nothing public tells that there are others.
  A caller who rebuilds a key from the accessors gets one that cannot sign. The doc
  does not mention it. `num_primes` exists for tests only.

## BUG-019 - A FIFO in place of the key log hangs the caller

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`file_keylog` opens the path for appending and only then looks whether it is a regular file. Opening a FIFO for
writing blocks until somebody reads, so if one is at that path, planted or by mistake, the call never returns, and
the check behind it never runs. Opening a device can have effects of its own. The threat is one that this function
says it defends against (something planted ahead of time). `web/files.rs` in straumr-server opens with `NONBLOCK`
for this. Move: the same flag, from `rustix` with TLS-098, then the check on the handle. Test: `mkfifo` in the scratch directory. From reading, not run.

## BUG-020 - A contained panic leaves again when its payload is dropped

*From `foundations`; paths relative to `crates/`.*

The last two have diverged into a hole. `drop(std::panic::catch_unwind(go))`
drops the panic payload outside any guard. Every other version documents that the
payload "may panic again" and contains or forgets it. A payload whose own `Drop`
panics leaves `Guarded::drop` or `Cause::drop` as a panic, in the middle of
taking a connection's task down, which is what both comments say must not happen.
From reading, not reproduced. It takes a caller whose reader or error panics with
such a payload.

## BUG-021 - The HTTP/2 block budgets have to fit the list size, and only the client knows

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`max_header_block` (64 KiB) and `max_continuations` (32) bound the same section as
`max_header_list_size`, before it is decoded. If the list size is raised alone, a
head that the setting allows ends the *connection* with `ENHANCE_YOUR_CALM`
(`HeaderBlockTooLarge`), and `is_abuse()` is true, so a gate may count it against
the address.

`straumr-http/src/session/http2.rs` found this out and derives both from the list
size, with its own copies of the core's defaults (`FIELD_BLOCK`,
`SPARE_CONTINUATIONS`) and a comment on why. `straumr-server` passes the caller's
`Config` through (`Http2::limits`, `Conn::new` in `web/h2.rs`). An operator who
sets only `.max_header_list_size(256 * 1024)` gets a server that advertises
256 KiB and drops the connection of a client that sends 100 KiB of fields without
Huffman coding. The docs of `max_header_list_size` promise "answered `431` ... and
the connection goes on".

This is a divergence in fact between the two drivers.

Move: `max_header_block: Option<u32>` and `max_continuations: Option<u32>`,
derived from the list size when unset, as the three budgets that follow
`max_concurrent_streams` already are (`per_stream`). The client's two constants and
its computation then go.
Enforce: a test over list sizes, that a literal block of exactly that list size is
accepted with only that setting changed.

## BUG-022 - A list limit above 16 MiB is accepted, advertised, and then not kept

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`Config::max_header_list_size` takes any `u32` and `send_preface` advertises it.
The request is then parsed with `synthetic_bytes`, capped at 16 MiB. A section
between the two is refused as `Malformed::Http(HeadersTooLarge)`, that is with
`PROTOCOL_ERROR` as malformed, and not with the `431` that the setting documents.
It needs a caller who sets that much, and `max_header_block` as well (see BUG-021) or
a section that HPACK compresses well. The list would also hold up to that size
decoded: the doc comment gives the memory cost of every other setting and not of
this one.

Move: cap the setting at what the parser takes. Enforce: HTTP-004, if the constructor
gives back the effective value.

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

## BUG-024 - Interim heads over HTTP/2 with a `content-length` get the wrong reason

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`check_response` returns `Malformed::Status` for an informational head that has a
`content-length`: "the status is missing or not allowed there". The status is fine.
`Malformed::ContentLength` says "forbidden, invalid, repeated ..." and is what the
sending side (`Section::response`) uses for the same thing. The test
`informational_heads_forbid_content_length` checks only that there is a rejection.

## BUG-025 - The limits on a request head differ by protocol version, and the client chooses the version

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*
*The limits on a head differ by protocol version.*

The same server, with its defaults, for the same request:

| | HTTP/1.1 | HTTP/2 |
|---|---|---|
| fields | 100 | as many as fit into 16 KiB at 32 bytes each, near 500 |
| one field line | 8 KiB | 16 KiB, the whole list |
| target | 8 KiB | 16 KiB |
| sum of the interim heads (client) | 16 KiB | 16 heads of a full list each |

And `ExchangeConfig::limits` does not reach HTTP/2 except for `max_body`
(`straumr-server/src/web/h2.rs`). An operator who lowers `max_headers` to 30
because the application cannot cope with more has a limit that every client can
step over by negotiating `h2`. `Http2::limits` is a separate setting, and it has no
field count at all.

The parser that enforces them is the same, `map_request` runs `parse_request_head`
with `Limits`. `with_config` builds these so that they never bind.

Move: `Config` takes a field count, or the connection takes the driver's `Limits`
for the parts the two versions share. `max_interim` is already read from
`Limits::new()`, which shows the intent.
Enforce: a family test that sends the same heads over both versions and expects the
same verdicts for equal settings.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*Two owners for the size of a request head.*

HTTP/1.1 takes `config.exchange.limits` (`Limits`), HTTP/2 takes
`config.http2.limits` (`h2::conn::Config`). `Conn::request` reads only
`exchange.limits.max_body()` from the first. An operator who lowers
`max_header_bytes`, `max_headers` or `max_field_line` has done so for one of the two
versions that the same port speaks, and the client chooses which. Neither rustdoc
mentions the other. `docs/security.md` lists the HTTP/2 defaults and not this.
`RequestBuilder::limits` ("The limits a server for this request would have") means the
first only.

Direction: derive the overlapping HTTP/2 values from `Limits` unless set, or refuse a
pair that differs, in the validation of HTTP-070.

## BUG-026 - RFC 850 dates use a fixed window

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`HttpDate::parse_date` puts two-digit years into 1970 to 2069, "for compatibility
with existing callers". RFC 9110 section 5.6.7 asks a recipient to read a year that
appears more than 50 years in the future as the past, which needs the current time.
The two agree on the split only while 50 years from now ends in 2069, which was in
2019. Since then `-70` is 1970 here and 2070 by the RFC. The effect is small (a `Retry-After` or `If-Modified-Since` in a format that
nobody has to send any more). The reason given is one this project does not accept:
there are no existing callers to be compatible with.

Move: take `now`, as every other time in this crate is handed in, or say that the
window is ours and why.

## BUG-027 - A resolver, a DNS pool and an attempt delay do nothing once a proxy connector is installed

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Three settings do nothing once a proxy connector is installed.*

`Connector::connect_until` takes the client's `resolver` and `limits` as arguments that an implementation
may ignore. `HttpConnector` in `straumr-proxy/src/http.rs` names both `_`. Its `SystemNetwork`
(`straumr-proxy/src/network.rs`) calls the free functions `resolve` and `dial`, which use
`DnsPool::default()` and `DEFAULT_ATTEMPT_DELAY`.

So a caller who sets these and then puts an `HttpConnector` into `Config::connector` loses them, also for
targets that go direct:

- `Config::resolver`. Names go to the system's resolver.
- `ClientLimits::dns`. The lookups take the process-wide 16 permits, not the caller's pool.
- `ClientLimits::attempt_delay`.

`Config::validate` accepts the combination and no event tells of it. The rustdoc says "for direct
connections" of the first two, which reads as "when no proxy is used", not as "only with the `Direct` type".
For a resolver that was set for privacy or for a split DNS this is a wrong answer and not only a lost
tuning. `straumr-ws/src/dial.rs` passes `None` and `ClientLimits::default()`, so the WebSocket dialer offers
none of the three at all.

Repair: see HTTP-041. In the meantime the proxy connector can take the resolver and the limits into its `Means`.

Enforce: a family test that sets a resolver, a one-permit `DnsPool` and a delay, and asks each built-in
connector, direct and through a proxy, what it used.

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

And one across the crates: under `HttpConnector`, `straumr_http::Config::resolver`,
`ClientLimits::attempt_delay` and `ClientLimits::dns` are ignored
(`connect_until` in `http.rs` names them `_`), also for a direct route. `dial` in
straumr-http then uses its fixed `DEFAULT_ATTEMPT_DELAY` and the shared DNS pool. The
trait says that "custom connectors own their DNS policy", but `Config::resolver` says
"for direct connections", and a direct route through this connector is one. An
application that pins its DNS there and then adds proxy support loses the pin silently.

*From `ws`; paths relative to `crates/straumr-ws/`.*

- `Dialer` hands `ClientLimits::default()` and no waits to its connector, so the delay between addresses and the
  pool for lookups cannot be set for a WebSocket.

## BUG-028 - A decoder limit is reported as a corrupt body

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`decode.rs` limits the zstd window to 2^24 bytes. `mzstd` answers a larger one with
`DecodeError::WindowLimitExceeded { window_size, limit }`. The reader maps every error of the session with
`|_|` to `DecodeError::Corrupt(Zstd)`, whose text is "the zstd content is corrupt". A frame that needs a
dictionary gets the same.

`reason.rs` admits it: "It breaks the rules of its content coding, or needs more memory than the decoder may
have". Rule 1 of `reference/error-model.md` asks for the opposite: where two events ask for different action,
the error tells them apart. For a limit of ours the action is to lift it or to ask for another coding, and the
crate has `ErrorKind::Limit` for just that.

The bound itself is a literal with no comment, no setting and no line in the documentation.

Repair: `LimitKind::DecoderWindow` with the source kept as a plain reason, a named constant, and a sentence in
the README. Match the other `mzstd` variants instead of dropping them; none quotes the body.

Enforce: a test with a frame header that declares 32 MiB.

## BUG-029 - `try_tokio` validates the settings and `send` still panics

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`Client::try_tokio` is the constructor for callers who do not want a panic. `Client::send` then calls
`Home::current`, which is `tokio::runtime::Handle::current()`, and that panics outside a runtime. The rustdoc
of `Driver::clock` has a `# Panics` section, `Client::tokio` says "to be used inside a Tokio runtime", and
`send` says nothing. A runtime without the time or IO driver panics later, inside a timer or the dial.

The crate has a better answer for a neighbouring mistake: a cutoff on the wrong clock is
`InvalidRequest::Clock`.

Repair: `Handle::try_current()` and an `InvalidRequest::Runtime`. For the missing drivers a `# Panics` section
is all that is possible, since Tokio has no way to ask.

Enforce: a test that polls `send` without a runtime.

## BUG-030 - A `TRACE` goes out with fields that the crate knows to be credentials

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Two rules for what a credential is, and TRACE has the narrow one.*

`Request::header` marks a value as sensitive if `fields::is_credential(name)` says so: `x-api-key`,
`x-auth-token`, `x-session-id` and others. The redirect policy goes by the mark. The HPACK encoder goes by the
mark and by the same name rule.

The TRACE check in `RequestPolicy::admit` goes by `fields::trace_credential(name)`, which knows
`authorization`, `proxy-authorization` and `cookie` only, and does not look at the mark. The rustdoc of that
function says "Callers must also omit their own sensitive fields". This caller does not: a TRACE with
`x-api-key` set through `Request::header`, or with any value that the application marked itself, goes out and
is echoed, while the crate's own type knows that it is a secret.

Repair: refuse if `trace_credential(name) || value.is_sensitive()`.

Enforce: two rows in `a_trace_has_neither_a_body_nor_credentials`. Better, a core function that takes the
field and not only its name.

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*
*Two answers to "does this field hold a credential".*

`fields::is_credential` finds `auth`, `cookie`, `token`, `key`, `secret` and others
anywhere in a name, and decides what is marked sensitive and what is never indexed.
`fields::trace_credential` is an exact list of three, and decides what a `TRACE`
may carry. So `x-api-key` is a credential when it is compressed or shown and not
when it would be echoed by the peer. The docs say that callers must see to the rest
themselves. All three sites that refuse (`Request::header`, `Section::request`,
`straumr-http`'s admission) use the same short list, so it is consistent, and the
question is only why the wide one was not taken. The comment there, "redacting a
harmless field is cheaper than printing a secret", fits TRACE as well: nobody loses
much by a `TRACE` without `x-session-id`.

Also `set_sensitive(true)` by the application is not looked at for `TRACE`.

## BUG-031 - Root loading starts over whenever its caller gives up

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`TlsPolicy::configured_roots` holds an async lock across `offload::run(RootCertStore::configured).await`. That
is meant to have one load for many callers. But the load belongs to the future of the first caller. When its
connect timeout passes, the future is dropped: the work goes on in its thread, its result is thrown away, and
the next caller takes the lock and begins the same load again.

If reading the certificates takes longer than the 10 s of the connect timeout, for instance from a network
file system, no request ever succeeds, however often it is tried. Every try leaves one more thread at work in
the pool that lookups also use.

`straumr-proxy/src/work.rs` has the solution and names the problem. `Flight` keeps a result "also when every
caller has given up. Ending it with the last caller would mean that callers with less time than the work takes
never get a result, however often they ask". So the policy exists twice, and this crate has the version that
the other was written to replace.

That a failure is cached for good is in HTTP-064.

Repair: move `Flight` down into this crate and use it for both.

Enforce: a test with a loader that blocks and two callers with short deadlines, which must run it once.

## BUG-032 - With `HOME` set but empty, KDE's proxy settings are read from the working directory

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`DesktopEnvironment::from_vars` in `system/posix.rs` resolves the user's
directory as

```rust
get("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from)
    .or_else(|| get("HOME").map(|home| PathBuf::from(home).join(".config")))
```

`HOME=""` gives the relative path `.config`, so `read_kde` opens
`./.config/kioslaverc`. A relative `XDG_CONFIG_HOME` is taken as well. Three
lines up, relative entries of `XDG_CONFIG_DIRS` are filtered out with
`is_absolute`, so the two rules already disagree in one function. With no proxy
variable set, KDE is also consulted where `XDG_CURRENT_DESKTOP` is unset and GNOME's
settings name nothing, as in most services and containers. Whoever can write to the
directory a program is started in can then choose its proxy or its PAC script. It
takes an empty `HOME` or a relative `XDG_CONFIG_HOME`. How often that occurs I do not
know. From reading, not reproduced.

The test `kde_directories_end_with_the_users_own` covers a relative shared
directory and no relative or empty home.

Move: one function "an absolute directory from this variable, or none", used for
all three. Enforce: a small `AbsoluteDir` newtype that `config_dirs` is a `Vec` of,
so a relative path cannot be stored, plus two rows in that test.

## BUG-033 - WPAD takes the first `search`/`domain` line of `resolv.conf`, the system takes the last

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`fqdn` in `pac/wpad.rs` uses `find_map` over the lines. `resolv.conf(5)`: "If
there are multiple search directives, only the search list from the last instance
is used", and `domain` is another name for the same directive. On a host with two
such lines, discovery asks `http://wpad.<other domain>/wpad.dat`: another
organisation's name, over plain HTTP, for a script that decides where traffic goes.
`docs/proxy-discovery.md` ("the first `search` or `domain` entry") can be read as
the first name of the list or as the first line, so it hides the difference.
The per-process override `LOCALDOMAIN` is not looked at either, which is fine if the
doc says so.

Enforce: a test row in `a_domain_that_cannot_be_read_is_an_error` with two lines.

## BUG-034 - `nmcli`'s terse escaping is undone in two places, by two rules

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`network_manager` in `system/posix.rs` drops the backslash before any character.
`leased` in `pac/wpad.rs` does `value.replace("\\:", ":")` and leaves `\\`
doubled. nmcli escapes both `:` and `\` in terse output, as the comment in `posix.rs`
says. A leased location with a backslash in it reaches `fetchable` in another
spelling than the network leased. The value is rarely such, but this is the one
rule of the helper's output, written twice and already diverged.

Move: one `nmcli::unescape`, best in a module that owns everything about that
program: field lists, exit codes 1 and 8, `--` for "nothing", escaping.
Enforce: by placement (the helper's `run` private to that module), not by a lint.

## BUG-035 - A script server that answers 404 is "unreachable" on Windows and an error elsewhere, and no document says so

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

For a **named** script:

- Boa: any status but 200 is `PacFetchFailure::Refused`, an error (`fetch`,
  `load_named` in `pac/script.rs`).
- macOS: an error; the test `a_status_that_refuses_is_an_error` pins it.
- Windows: `ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT` is `Pac::Unreachable`, and the
  comment in `system/winhttp.rs` says that "12167 covers a server that answers with
  404 as well".

Under the default `PacFailure::NextSource`, a mistyped path in the PAC URL therefore
means manual proxies and then **direct** on Windows, and a refusal on the other two.
"How the engines differ" in `docs/proxy-discovery.md` lists redirects as
indistinguishable for WinHTTP and is silent about refusals. The API may leave no
choice; then it is a doc fix and a sentence at `PacFailure::Error`. The three
classifications of "no way to a script" (`judge` in `pac/script.rs`, `unreachable`
in `system/native_pac.rs`, `failed` in `winhttp.rs`) have no common table to compare
them with. Enforce: only a CI fixture with a 404 on each system could; there is none
for WinHTTP (`.github/workflows/windows.yml` says so).

## BUG-036 - Host names are normalised by four rules, and one of them fails without a word

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

- `host::parse_host`: IDNA, IPv4 shorthand, one trailing dot, 253/63 limits.
- `bypass::parse_place` and `idna`: IDNA, one trailing dot, brackets, no length limit.
- `wpad::domains`: IDNA, all trailing and leading dots, its own 253/63 limits.
- `LoginPolicy::new` in `auth/policy.rs`: lower case, all trailing dots, nothing else.

`LoginPolicy` is the diverged one. The proxy's host is compared in its normalised form,
so these entries never match and nobody is told: `bücher.corp` (the proxy is
`xn--...`), `[::1]`, `0:0:0:0:0:0:0:1`, `127.1`, and `proxy.corp:8080`. The policy is
closed by default, so it fails safe: NTLM is silently not used, and the
credentials of the URL are then sent as preemptive **Basic**, over plain HTTP too
(`docs/proxy-discovery.md`, "Negotiate and NTLM"). So the typo in the policy does not
just turn a login off, it downgrades it.

Move: `LoginPolicy::new` parses with `host::parse_host` and `HostPattern`, and returns
an error for an entry that is no host. Enforce: `HostPattern` with a private
constructor that takes a `url::Host`, so that no unnormalised string can be a pattern;
the DNS limits as one function in `host.rs`, used by `wpad`. `parse_entry` in
`pac/mod.rs` adds a fifth bound (300 characters), and straumr-sftp (`ssh.rs`) a sixth.

## BUG-037 - A shorter HTTP connect timeout quietly turns off the memory of dead proxies

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`marks_down` needs `TimeLimit::Connector` for a timeout, and `within` gives that only
if the connector's 9 s end before the caller's time. The 9 s are made to fit
straumr-http's **default** of 10 s. Whoever sets `connect_timeout` to 5 s, or
straumr-ws' `with_timeout` below 9 s, and does not know to change
`ProxyConnector::with_timeout` too, gets `TimeLimit::Caller` for every silent proxy.
None is ever marked down, and each new connection spends its share of the time on
the dead one again. The same happens at the defaults to a request that waited more
than a second for its place in the pool. `docs/proxy-discovery.md` lists "a shorter
caller deadline expired" among what does not mark down, not that an ordinary
setting makes that permanent.

Move: `HttpConnector` could derive its limit from the time that it is given less
`CONNECT_MARGIN`, so that the relation holds for every value and not for one pair of
constants. Enforce: a test in the family crate that dials a silent proxy with a 5 s
client and asserts the order of the next attempt.

## BUG-038 - A malformed proxy setting is reported under the wrong variable

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`InvalidEnvironment(ProxyVariable)` displays `HTTPS_PROXY` also if `https_proxy` was
read. `get` knows which spelling won and does not say. The worst case is CGI: there
`HTTP_PROXY` is ignored by rule and `http_proxy` is what was malformed, and the message
points to the variable that the request's sender controls and that was not used. The
rustdoc of `invalid_environment_variables` promises "only the selected variable for each
slot". Move: `ProxyVariable` carries the spelling, a `&'static str` out of six.

## BUG-039 - A WinHTTP session that fails once fails for good

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Engine::new` opens the session when a resolver is **built**, also for
`Resolver::direct()`, `routes` and `explicit`, which never ask a script. If that fails
(low resources at start), `session` stays `None` and each PAC lookup of that resolver is
`WinHttpStart` for its whole life. Move: `OnceLock` with retry, at the first script. A
code from `GetLastError` belongs into the error (EDGE-019).

## BUG-040 - One `nmcli` for each active connection, inside three seconds

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`read` in `system/posix.rs` starts `nmcli ... connection show UUID` for every active
connection, one after another, each with two threads. NetworkManager lists bridges and
virtual interfaces as active connections, so a container host can have dozens. If they
take more than the 3 s of `pac_timeout` together, the settings read is
`SettingsProgram { Nmcli, Deadline }`, which fails **every** target and is kept for
30 s; then it starts again. A machine without any proxy loses its connections because
of a proxy lookup. Move: one call for all UUIDs, and no reading beyond the first match.
Check with the nmcli at hand that it takes several.

## BUG-041 - A failed `poll` ends the callback server, and the other server tries again

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Running out of memory in `accept` is retried, in `poll` it ends the server. Fact.*

`retryable_accept` lists `OutOfMemory`, `NFILE`, `MFILE`, `NOBUFS`. A few lines on, any
error of `poll` but `INTR` is returned from `accept_loop`, `ENOMEM` included. The poller in
`web/park.rs` waits and tries again in the same case, with a comment on why. One server
thus has two answers to one system call. Fix: one `retryable_wait`, with `accept_retry` as the pause.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*A failed `poll` is fatal in one place and a pause in the other.*

`Poller::watch` reports `ServerPollWaitFailed`, pauses for `poll_retry` and goes on.
`accept_loop` in `blocking/listener.rs` reports the same event and returns the error,
which stops the server. Both are the same system call failing for the same reasons in the
same process.

## BUG-042 - The clock of a `ShutdownHandle` depends on who calls first

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

It is a `OnceLock` that
falls back to `Instant::now`. `blocking::Server` sets it at construction.
`web::blocking::Server` has its `config` as a public field and can only call
`initialize_clock` in `serve`. A stop before that, which the handle is made for ("take this
before serving"), records `Stop::Draining` with the system's instant, and `Registry::check`
then compares that with the application's clock. If that one is behind, the drain ends
that much later, and if it is ahead by more than the drain time, everybody is cut off at once. `set_drain` and
`grace` are set late for the same reason, with `Admission::default()` as stand-in until then.
Fix: `Stop::Requested` until the server serves, and an instant from its own clock when it
starts to drain. Or a handle that exists only once the configuration is final.

## BUG-043 - `App::request_timeout` panics per request on the other server

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

It is a method of the shared `App`, wraps the chain in `tokio::time::timeout`, and says
"Requires a Tokio runtime with time enabled". The same `App` may be given to
`web::blocking::Server`, which is the design. There the first poll of the timer has no
runtime and panics, so with any finite budget every request ends its connection. The refusal belongs in
`serve()`, where both the app and the server are known, or better nowhere: with finding
SHR-014 the clock can wake it on any server. As it is, the blocking server has no deadline for
a handler at all, though it does drop async handlers at `connection_timeout`.

## BUG-044 - `collected_route` holds one body per stream, not per connection

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

Its rustdoc says "Every connection can have up to `limit` bytes in memory for this". On
HTTP/2 a connection has up to `max_concurrent_streams` requests, 100 by default, and
each one collects into a `Vec` of its own. Reading a block releases it to the client's
window, so the window bounds nothing here. With the defaults (256 connections, 100
streams, HTTP/2 on) and the `BodyLimit(1 << 20)` of the rustdoc example the bound is 100
MiB per connection and 25 GiB for the server. The early `is_full()` check looks only at
the queue as it is when the head comes, and 100 heads can pass it together.

`Body::collect` in an async route has the same product, but does not promise otherwise.

Direction: count the collecting requests, or their bytes, against the `Concurrency` that
is already there (a place in the queue before the upload), and correct the sentence.
Until then `docs/security.md` should have the product.

## BUG-045 - Raising the WebSocket message limit leaves the frame limit where it was

*From `ws`; paths relative to `crates/straumr-ws/`.*

The client in the rustdoc of `src/lib.rs` dials Chrome's devtools and sets
`Limits::new().with_max_message(1 << 30)`. The frame limit stays at 16 MiB, so a message of 20 MiB in one
frame fails with `FrameTooLarge` and close code 1009. The rustdoc of `Limits` says itself why this
matters: "The frame and message defaults are equal because most peers send a message as one frame,
whatever its size". The rustdoc of `ClientHandshake::with_limits` raises the message limit alone as well.
`examples/autobahn.rs` raises both.

Two setters for what is one wish to nearly every caller, and the wrong half is silent until the first large
message. Move: let `with_max_message` raise the frame limit with it unless `with_max_frame` was called, or
hold the frame limit as `Option<u64>` that means "whatever the message may be". Then the pair cannot
contradict by omission. Enforced by: the type, plus a test that `with_max_message(n)` takes one frame of
`n` bytes.

The same shape on the way out: `max_output` (32 MiB) has to exceed the largest message sent, and nothing
says so before `OutputFull` on that message. `with_max_output(0)` makes a connection that can only close.

## BUG-046 - A ping interval of zero is a ping storm

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Keepalive::with_ping_interval` takes any `Duration`. With zero, `Connection::tick` finds a Ping due as soon
as anything has arrived. The Pong is an arrival, so it clears `ping_sent` and the next quiet read sends
another: one Ping for each round trip, for ever, at each end that is set up so. straumr-http has the same
setting as `Option<NonZeroDuration>`, a type that `straumr-time` made "for what is done again at that
interval". Move: take that type here. Enforced by: the type.

## BUG-047 - An empty `Host` list means everybody, an empty origin list means nobody

*From `ws`; paths relative to `crates/straumr-ws/`.*

`AcceptPolicy::with_hosts(&[])` is accepted and `host_allowed` reads an empty list as "any".
`OriginPolicy::allow(&[])` is accepted and refuses every request with an `Origin`. Both are filled from
configuration in real programs. A list that comes out empty by mistake therefore turns the DNS rebinding
defence off without a word, while the other one fails closed.

Move: hold the rule as an enum (`Any`, `Only(list)`), let `with_hosts` refuse an empty list with
`ConfigError::InvalidHost`, and give "any" a loud name as `OriginPolicy::any_origin` has. Enforced by: the
type and one test for each list.

## BUG-048 - `require_protocol` without protocols refuses every client

*From `ws`; paths relative to `crates/straumr-ws/`.*

`AcceptPolicy::new().require_protocol()` builds, and every request then gets `ProtocolRequired`, whose text
is "none of the server's subprotocols was offered" and blames the client. This is a contradiction in the
settings that can be seen before the first client. Move: one call that takes the list and whether it is
required (`with_required_protocols(&[..])`), refusing an empty one. Enforced by: the signature.

## BUG-049 - "invalid or unoffered subprotocol" at three sites, wrong at two

*From `ws`; paths relative to `crates/straumr-ws/`.*

`RequestRefusal::InvalidProtocol`, `ResponseRejected::InvalidProtocol` and `ConfigError::InvalidProtocol` in
`src/error.rs` share one sentence. It is right for the response. On the server the event is an offer that is
malformed, repeated or longer than 64, so "unoffered" cannot be true. In the configuration it is a name that is no
token or stands twice. Whoever reads the log of a server gets the client's sentence. Enforced by: a test that
no two enums share a sentence unless it is listed. `the HTTP head exceeds the opening byte budget` and
`missing Upgrade: websocket` are shared too, and right.

## BUG-050 - The random source fails, and the caller is told that it forgot a nonce

*From `ws`; paths relative to `crates/straumr-ws/`.*

`ClientHandshake::new` turns a failure of the operating system's generator into `Self::template()`. The
first thing that fails then is `write_request`, with `ConfigError::MissingNonce`, "the handshake has no
opening nonce", which is the error for a mistake of the caller. The real cause was dropped.
`Connection::client` does the same with a connection that is `Closed` from the start. `Default` for
`ClientHandshake` calls `new`, so a `..Default::default()` draws entropy.

Both have a `try_` twin that reports. The infallible forms save a `?` and cost an extra state in the engine
(`Masks::Unavailable`, checked in `next_mask`, `check_can_send` and `Connection::client`). Move: remove
`ClientHandshake::new`, its `Default` and `Connection::client`, give the short names to the fallible forms, and
drop `Masks::Unavailable`. Enforced by: their absence.

## BUG-051 - The budget audit does not see the drivers in `src/dial.rs`

*From `ws`; paths relative to `crates/straumr-ws/`.*

`tests/budget_audit.rs` requires a `// budget:` note at each place that grows the heap, "over `src/`, up to
each file's test module". It stops at the first line that starts with `#[cfg(test)]`. In `src/dial.rs` that is
the helper `Says`, which stands above `pub(crate) mod blocking` and `pub(crate) mod tokio`. So the blocking and
the Tokio stream, both production code, are not scanned at all. The sites there have their notes today, and
nothing holds them to it.

A second hole: `starts_fn` knows `pub`, `const` and `unsafe` before `fn`, not `async`. An `async fn` without a
note inherits the guard of the function above it. Move: stop only at `#[cfg(test)]` followed by `mod`, skip the
single item otherwise, and add `async `. Moving `Says` into the test module does for the first today. Enforced by: a check in
the audit that it reached the last production item of every file, for instance by requiring that a
`#[cfg(test)]` which ends the scan is followed by `mod tests`.

## BUG-052 - The WebSocket close timeout is reported by the wrong half

*From `ws`; paths relative to `crates/straumr-ws/`.*

`Connection::tick` reports `WsCloseTimeout` in two cases: this end's Close was not answered, and the last bytes
or the peer's EOF did not come in time. A driver never gets to the second. `Driver::silent` calls `watch` first,
and that calls `Connection::expire_transport`, which reports nothing and leaves a connection that `tick` is done
with. So with both drivers a final flush that runs into the deadline ends in `WsError::CloseTimeout` for the caller
and in no event. Somebody who drives the engine alone gets an event even for a client whose server just did not
close first, which the comment there calls no second error.

Move: report in `expire_transport`, if output was abandoned, and nowhere in `tick`. Enforced by: a test with an
observer that runs the same ending through the engine and both drivers. `straumr-family-tests` is the place, since the
observer is one for the process.

## BUG-053 - Out of memory is a refusal in one WebSocket buffer and an abort in the others

*From `ws`; paths relative to `crates/straumr-ws/`.*

`room` in `conn/memory.rs` reserves fallibly, and `AllocationFailed` promises a Close "instead of the process
aborting". That holds for reassembly. `OutputQueue::make_room` asks for up to `max_output` (32 MiB by default) with
`Vec::with_capacity`, which aborts. So do `Reader::spare`, `Reader::hold`, the copies in `poll_message` (up to the input
buffer, or a whole message if its buffer is less than half full) and `PreparedMessage`. The output is the likelier one: many connections with
slow readers and a broadcast. A send has an error path already, and `make_room` is called after `check_data_room`
and before anything is written, but for the later fragments of a message, which roll back. Enforced by: extending `budget_audit.rs` so that a site guarded by `max_message` or
`max_output` uses `try_reserve`. The existing test with `FAIL_ABOVE` in `tests/memory.rs` can cover the send.

## BUG-054 - The refusal of a WebSocket request can be lost on its way

*From `ws`; paths relative to `crates/straumr-ws/`.*

`opening::accept` writes the refusal and returns the error, and the driver drops the stream. If input is left unread, the
system answers a close with a reset, and the client may lose the 431 or 403. For `HeadTooLarge` there is unread input
almost by definition. straumr-server has half-close and a bounded linger for this (`linger_timeout`, `linger_bytes`).
Here is no rule and no word on it. At least return the stream with the error, so that whoever owns the socket can end
it well, or shut down and drain within the deadline. Enforced by: a test that sends 20 KiB and expects to read a 431.
I have not run this, it follows from how TCP closes.

## BUG-055 - On Windows the default `ssh` is `\usr\bin\ssh` on the current drive, if anybody has put a file there

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`SshConfig::ssh_program` in `ssh.rs` tries `/usr/bin/ssh` first, on every system. On
Windows that path is rooted but has no drive, so it means `C:\usr\bin\ssh` for a program
that runs on `C:`. `executable` asks there only whether it is a regular file. The
standard library then starts `ssh.exe` beside it if there is one, or else that very file:
`resolve_exe` falls back to the literal path. By the usual permissions of a system drive any
logged-in user can create a directory in its root. So on a shared Windows machine one user
can choose the program that another user's `Sftp::connect` runs, which then gets the
`Auth::Key` path and the environment. The permissions are from memory, not checked.

`printenv_program`, in the same file, returns early on Windows with a comment about not
using "an arbitrary PATH entry". The rule is known, and was applied to one of two paths.

Move: a table of trusted places per system. On Windows
`%SystemRoot%\System32\OpenSSH\ssh.exe`, with the directory from the system and not from the
environment, then the search.
Enforce: a function `system_programs(name) -> &[&Path]` under `cfg`, as the only holder of
absolute program paths, and a textlint against `"/usr/` and `"/bin/` in
`crates/*/src/**` outside it. A unit test under `cfg(windows)` that the default is absolute
(`Path::is_absolute` is false for `\usr\bin\ssh`).

## BUG-056 - `validate` can pick an `ssh.exe` from the working directory that starting it by name would not

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`resolve_program` walks `std::env::split_paths(PATH)` and turns each entry into an absolute
path. An empty entry becomes the working directory. On Unix that is what `execvp` does
too. On Windows the standard library leaves empty entries out (`search_paths` filters
them), and a `PATH` with a trailing or doubled `;` is common there. So `connect` ignores
`.\ssh.exe` and `validate` followed by `connect_validated`, the more careful way, takes it.

Move: skip empty entries on Windows, or everywhere. Better see EDGE-040.
Enforce: a test row with a leading, a doubled and a trailing separator. It needs `PATH` as an
argument (EDGE-053), since no test can set it for a whole process.

## BUG-057 - The user names that `ssh` refuses are copied, and the copy is out of date

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`check_user` refuses ``'`";&<>|(){}$``, a leading `-` and a trailing backslash, and says "The
characters refused here are those `ssh` refuses too". `valid_ruser` in OpenSSH's
`readconf.c` now also refuses a backslash anywhere, `*`, `?`, `[`, `]`, and white space
followed by `-`. The names differ in what matters: `DOMAIN\alice`, which the unit test
`users_cannot_carry_options_or_shell_syntax` lists as good, passes `validate` and then
every connect ends in `Error::Connect` with ssh's sentence about invalid characters.

This is a copy that must exist: old versions refuse less, and what they let through is the
reason for the check. But nothing keeps the two in step.

Move: refuse the union, except the backslash in the middle, which older versions take and
which is the usual form of a domain login. For that one say in the rustdoc from which
version on `ssh` refuses it. Drop the claim that the lists are the same.
Enforce: a test in `tests/openssh.rs` that runs the installed `ssh -G -l NAME` for every
ASCII character in three positions and fails when `ssh` refuses one that `check_user` lets
through and that is not in a short list of known ones.

## BUG-058 - Dropping a file that was opened for writing loses its failed close, and `close` says that all is well

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Error::Unsettled` and `take_dropped_changes` exist so that no change goes unreported.
`Mutation::CloseFile` is one of them, since "some servers store the last of the data only
then". The two ways to abandon that close get different answers:

- the future of `close_file` is dropped: `begin_close` has made an entry, a refusal comes
  out of `take_dropped_changes`, and `close` fails with `Unsettled`;
- the `RemoteFile` is dropped: `Drop` pushes the bare handle into `dropped_files`,
  `settle_before` sends `close_abandoned`, and a refusal is discarded. What is left is
  `Event::SftpCloseRefused` at debug level, without a path. `close` returns `Ok`.

The rustdoc of `RemoteFile` admits it ("nobody learns how that ends"). `write_at`, then a
`?` that leaves the function, then `close()` with success is an ordinary way to get there.

Move: put `(path, handle, writes)` into the queue, and let the settling make a listed
`CloseFile` entry for those that were open for writing. Files opened only to read stay as
they are.
Enforce: by the type of the queue. `Session::close_abandoned` would then be called for
transient handles only. A test beside `a_dropped_file_is_closed_before_the_next_operation`,
whose file is opened for reading.

## BUG-059 - What a server without `fstat` answers is known at one of three sites

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`fstat_if_possible` in `client.rs` says "Servers without this request answer with either
code" and takes `Failure` like `OpUnsupported`. `cut_back` in `transfer/upload.rs` takes
only `OpUnsupported` for `Error::Unsupported(OpenFileSize)`, and turns `Failure` into a
plain `Error::Status`. `compare` in `transfer/download.rs` takes neither. So with the very
server the comment is about, a fresh upload works, and resuming it fails with "fstat
/a: SFTP status 4" instead of the typed capability a caller can act on. `compare` would do the
same to a download, but only from a server that has once stated a size. `only_a_missing_fstat_is_forgiven` in
`tests/hostile.rs` tests both codes for a fresh upload only.

Move: one `fstat` in the client that returns `Option<Attrs>`, with `None` for "cannot
tell", and each caller decides about `None`.
Enforce: `calls::fstat` named in one function of the client. A textlint could hold it, a
second test row for a resume holds the behaviour.

## BUG-060 - A local path that is no regular file: checked for a key, not for an upload

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`readable` in `ssh.rs` refuses anything but a regular file, with the reason: "Opening
something like a named pipe could block". `open_source` and `open_target` in `local.rs`
open whatever is there. For a named pipe `File::open` waits for the other end. In the
blocking driver that is inside a poll, so neither the idle timeout nor `set_deadline` ends
it, and `upload_file` hangs for ever. A pipe that does open fails at the seek to offset 0,
with an error that names a seek the caller never asked for. `open_target` on
`/dev/null` fails at `set_len`.

Move: one `open_regular` for both files, with a refusal that names what is wrong. If pipes
are to be allowed, then skip the seek and the length at offset 0 and say in the rustdoc
that the open can wait for ever.
Enforce: `File::open` and `OpenOptions` in one place of the crate, by
`disallowed_methods` in a `clippy.toml` of the crate, as straumr-proxy has one.

## BUG-061 - A contract test that passes for the wrong reason

*From `tooling`; paths relative to the repository.*

**Confirmed by reading.** `benches/tests/pki.lua`, "rsa-public-key 4096 binds its key and checks the
bits": the fake child prints `count=600000` and `modulus_bits=2048`, and the test asserts only
that the run failed. The default count for 4096 bits is 1750000 (`DEFAULT_COUNT` in
`rsa-public-key.lua`), so the run fails on the count, before the bits are looked at. Remove the check
of the bits from the script and the test still passes.

Fix: the right count, and assert the reason. All other refusal tests in the four files were read with this in mind; the ones that
assert no reason (`digest`, `mlkem`, `tls-handshake`, `tls-key-exchange`, `http-send` short run, `http-reply`,
`http-compress`) do reach the check they mean, but only because their fixtures are right today.

Enforceable: partly. A helper `refuses(spec, "reason")` in place of a bare
`assert(r.outcome == "failed")`, and a textlint that forbids the bare form in `benches/tests/`. The test
files also each define their own `block`, `flag` or `flags`; test files have no `require`, which may force that.

## BUG-062 - Half of all fuzz seeds are the other half

*From `tooling`; paths relative to the repository.*

**Confirmed.** `fuzz` in the engine makes its generator with `Rng(seed | 1)`. xorshift
needs a state that is not zero, and this gives one, but seeds 2n and 2n+1 are then the same run. A person
who tries seeds 1, 2, 3, 4 gets three runs and not four, 0 and 1 being equal as well.

Beside it: the default seed is always 1, and `run_all.py` passes it explicitly. As
long as the corpus has not changed, a second run with the defaults repeats the first one. "Corpora are kept ... so short
runs add up" holds only while each run finds something. The seed is not in the message of a
failure either, nor is the result of a seed reproducible: the corpus is read in the order of `read_dir`,
which is up to the file system.

Fix: mix the seed (splitmix64, then guard against zero), take a fresh one by default and print it, sort the
corpus by file name. Enforceable: a unit test that seeds 0 to 100 give 101 different first words. The engine has no
test at all today.

## BUG-063 - A fuzz run ends "passed" whether or not it has read its corpus

*From `tooling`; paths relative to the repository.*

**Confirmed by reading.** The loop is `while start.elapsed() < time`, and the corpus is a queue
consumed inside it. With slow targets (`gzip` runs each body through two encoders and a decoder, ML-DSA
builds fixtures first) and ten seconds, a grown corpus may not be through when the time is over.
The last line says `passed, N runs, M inputs` and not that inputs were left, and no mutation was then tried
at all. The local corpus of `gzip` is already the largest of the six.

Fix: load the corpus before the clock starts, or report `K of N corpus inputs not reached`. Enforceable: a
test of the engine with a slow target.

## BUG-064 - The Autobahn runner drops the reason of every failure

*From `tooling`; paths relative to the repository.*

**Confirmed by reading.** `run.py` prints, for each case that is not OK, a line with its id and a JSON object that has
`why`, `whyClose` or `violation`. `all.py` captures that output and keeps only lines that
contain `cases run` or `NOT OK`. The JSON line contains `FAILED`, not `NOT OK`, so what an operator
sees is "NOT OK 7.1.3" and no reason. The informational ones disappear as well.

Beside it in `all.py`:
- In the client role the peer is started without looking at its exit. If it dies early, the suite waits
  for a `/done` that never comes, and after 120 seconds `communicate` raises `TimeoutExpired`: a
  traceback that names neither role nor driver, and the output so far is lost.
- The timeout in the server role has the same end.

Fix: print the captured output whole when a run fails; catch the timeout and say which run and what the peer returned.
Enforceable: no, short of a test of the harness against a fake peer.

## BUG-065 - An instrument that shares its result channel with its child

*From `tooling`; paths relative to the repository.*

The result block is `key=value` lines on stderr, and `Peer::start` gives the loopback peer the same
stderr. The accept loop of the HTTP/2 peer (`peer.rs`, `h2`) answers a failed `accept` with a `note:` and
tries again at once. Out of file descriptors, that is an endless loop at full speed, printing. The bench
`http-idle` allows 4096 connections, and the usual soft limit is 1024 descriptors: the client's openers then
wait up to `SETUP_TIMEOUT` (two minutes) for connections that are never served, while
the peer floods the spool. Predicted, not run.

Fix: the peer ends on an accept error, since the run is over anyway. `straumr-server` has a retry pause
(`ACCEPT_RETRY`) for the case where it is not. Also check `RLIMIT_NOFILE` or
say in the param's help what the number needs. Enforceable: no.

Two checks of that peer (`debug_assert_eq!` on the response plan in `serve` and `answer_h2`), and
the one on the shape of a report key in `Report::put`, are never compiled in: every bench
builds with `profile = "release"`. Make them real checks.
