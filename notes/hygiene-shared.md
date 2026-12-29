# Hygiene findings: what crosses the crates

Everything whose fix touches more than one group of crates, or lands in
`straumr-time`, `straumr-diagnostics`, `straumr-test-support` or
`straumr-family-tests`. These fixes edit code that the other hygiene documents
also name.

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

## SHR-051 - Nobody hears that a certificate ages unless a server's Acceptor serves it

*Paths relative to `crates/`.*

`ServerIdentityAges` is told by `tls::Acceptor` of straumr-server alone. Nothing tells of the certificate that a client
shows (`ClientConfigBuilder::identity` of straumr-tls, used by the HTTP, proxy and WebSocket clients), or of a server
built on `straumr_tls::tls::ServerConfig` without that acceptor. Once such a certificate has expired every peer refuses
it, and this side has only an alert. `tls::Identity::new` reads the leaf strictly and throws its validity away.

Move: the identity keeps the validity, with a public `validity()`. An event has to settle when it is due (a client's
certificate may never be asked for), and what clones of one identity under different clocks share. The stages and the
arithmetic are in `straumr-server/src/tls/aging.rs`.

Bench: N/A
