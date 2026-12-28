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

## TLS-053 - Some codes of macOS are still only typed by hand

*From `tls-trust`; paths relative to `crates/straumr-tls/src/system/`.*

A test on macOS compares eight codes for trust and certificates in `macos_decide.rs` with the headers of the SDK. The
operational codes there have no such check. Neither have the keys that `SecTrustCopyExceptions` uses ("SHA1Digest",
"SSLHostname" and so on), which Apple does not document. If a release of macOS renames one, the exemption of the name
starts to refuse and an unknown issuer loses its reason. Both fail closed, and only the workflow for macOS would show it.

Bench: N/A

## TLS-119 - Client authentication and a single staple cannot be changed on a built server configuration

*Paths relative to `crates/straumr-tls/src/tls/`.*

`ServerConfig::to_builder` keeps the settings, but `ServerConfigBuilder::client_auth` takes a whole `ClientAuth` and
nothing takes it away again. `ClientAuth.required` (`trust.rs`) cannot be read back, and `client_policy` gives the roots
only, so a caller cannot change the roots and keep the rest without remembering it. `ServerIdentity` has no way to drop
one staple and keep the other, and the getters of the staples are `pub(crate)`.

Move: decide which of these an application that reloads needs, and give it those.

Bench: N/A

## TLS-120 - A key in a device cannot request a certificate

*Paths relative to `crates/straumr-tls/src/x509/`.*

Certificates, CRLs and OCSP responses can be prepared, signed elsewhere and finished (`prepare`, `tbs`, `finish`).
`CertificationRequest` in `csr.rs` has only functions that take a `CertSigner`, which needs the key in the process. A
random source of the caller's can be given to them, a signature made elsewhere cannot.

Move: a `CertificationRequest::prepare(sig_alg, subject, subject_key, extensions)` that makes the checks of
`create_with_extensions`, and a `PreparedRequest`, exported from `mod.rs`. A request holds the key that has to verify it,
so its `finish` can check the signature, which `PreparedCertificate::finish` cannot.

Bench: N/A

## TLS-125 - `CrlStore` cannot add every list of a PEM text

*Paths relative to `crates/straumr-tls/src/tls/pki/`.*

`RootCertStore::add_all_pem` adds every certificate of a text and reports what it left out. `CrlStore` in `crls.rs` has
`add_pem`, which reads one CRL, so a caller with a bundle of lists has to split it.

Move: `CrlStore::add_all_pem`, with a report like that of the roots.

Bench: N/A

## TLS-131 - A handshake that fails in the read that completed it gives no data

*Paths relative to `crates/straumr-tls/src/`. From reading; the fuzz target `tls_stream` accepts it.*

`TlsStream::new`, `new_async` and `new_futures` give the engine all that one read of the transport brought. If that is
the last flight of the peer, a record of application data and then a bad record or a fatal alert, `feed` fails and so
does the constructor: there is no stream, and the data is not given. If the read ends behind the last flight, the
constructor succeeds, a read gives the data and the next one the failure. It takes a peer that sends data and at once a
fatal alert behind its handshake, or somebody who injects a record there, and the connection is dead either way. An
ordinary client or server has no reason to do that (judged, not surveyed). A refused client certificate is not such a
case: a TLS 1.3 client has read the last flight of the server before the server can have judged the certificate, so no
data goes with that refusal.

What is written holds: `TlsStream` says that a constructor that fails leaves no stream, and `reference/error-model.md`
that data authenticated before a failure comes first, of a stream. The rustdoc of the constructors does not say that
such data goes with them.

Two views. A constructor has one answer, and this is right. Or: whether a request that would have been acted on arrives
depends on the size of a read, and a handshake should leave what follows its end undecoded for the open stream, which is
a change of the engine or of `Connection::feed`.

Move: say it at the constructors, or make that change.

Bench: N/A

## TLS-132 - The documentation of an external signer names a function of Tokio that is deprecated as unsound

*Paths relative to `crates/straumr-tls/src/tls/`.*

The rustdoc of `Readiness` in `signer.rs` says that it "drops straight into `tokio::io::unix::AsyncFd::new(readiness)`".
In Tokio 1.55.1, the locked version, `AsyncFd::new`, `with_interest`, `try_new` and `try_with_interest` are deprecated
as unsound for want of I/O safety. What replaces them, `register` and `register_with_interest`, is `unsafe`, with a
promise that the descriptor stays open and the same for as long as the `AsyncFd` has it. Whoever follows our text gets a
deprecation warning, which is an error under `-D warnings`, and then has to find out whether `Readiness` keeps that
promise. It does by its construction: it shares an `OwnedFd` that nobody can take out of it.

Move: name `AsyncFd::register`, and have `Readiness` promise in its documentation what its caller has to promise to
Tokio. The comment above its `AsRawFd` says "takes the `Readiness` token directly" and goes with it.
`crates/straumr-sftp/src/driver/tokio/child.rs` does such a registration for a process descriptor.

Bench: N/A
