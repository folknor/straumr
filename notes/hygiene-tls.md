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

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`macos_decide::status_codes_match_security_headers` checks eight copied values with xcrun and SecBase.h. It omits the operational table and the numeric settings domains. It assumes a particular SDK header path, decimal spelling and assignment on one line. Header reformatting alone can fail it. Use a symbol/value table covering the operational entries and named domains, check the relevant declarations on macOS and require the test in `scripts/ci_required_tests.py`. Pin native behavior for the private plist keys separately. A header check cannot validate private layout.

## TLS-133 - Established connections retain the server configuration

Identity and engine now share their signing key, including the RSA blinding cache.
The server engine still copies staple bytes. Established connections retain the old
configuration after a reload. Decide whether to release it sooner, and where to run
the last drop of a caller's signer or verifier outside the handshake step.
