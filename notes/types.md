# Axes that should be types, from the design hunt

Each entry is a domain fact that travels as a primitive (a string, an integer,
a bool, a bare tuple, a loosely keyed map), or a failure that reaches a caller
only as prose. A type would make the wrong value impossible to build, to swap
or to mint without saying where it came from. These are hunter readings and may
be wrong. Where the loose primitive has already caused a defect, the account
lives in `bugs.md`. Where it lets one decision be made in several places, the
decision lives in `consolidations.md`, and the entry here names only the type.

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

Paths are relative to the crate's `src/` unless they name the crate.

---

## Shared across crates

## TYP-001 - Carry the normalized reference identity through TLS

`ident::ReferenceName` distinguishes DNS names from IP addresses, but
`tls/pki/identity.rs::reference_name` converts it back to a string.
Hostname verification parses it again, SNI separately classifies IPs,
and client session lookup still uses a string.

Carry a validated DNS or IP identity through the TLS client engines,
certificate and platform verifiers, SNI selection and resumption keys.
Represent an absent name explicitly where verification is off. Reject an
empty name when verification is required. Cover the connector path with
a test that a bracketed IPv6 URL reaches IP verification without SNI.

---

## TLS

## TYP-016 - Classify origin TLS certificate failures in the HTTP error

In `straumr-http`, `TlsPolicy::connect` returns an `io::Error` and the
HTTP client wraps it as `ErrorKind::OriginTls`. A caller must inspect the
source chain with `tls::is_certificate_error` to distinguish certificate
failures. Carry that classification in the HTTP error itself, preserving
the TLS cause and any available alert.
