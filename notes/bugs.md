# Defects from the hygiene hunt

Wrong answers, hangs, aborts and lost failures that the hunters met on the way.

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

## BUG-078 - A proxy that is known to be down still takes a part of the time from the one that works

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

In `ProxyConnector::open` (`connector.rs`) each attempt gets the time left divided by the routes still to be tried,
whatever is known of them. Two proxies and a deadline of 2 s: the first refuses connections at once, the second takes
1.2 s to open a tunnel. The first request succeeds, since the first proxy uses up nothing. From then on the first is
down and goes last, the second gets 1 s, and requests fail until the mark is over. It takes a proxy that fails fast
and another that needs more than its share of the deadline.

Repair: a route behind which only routes known to be down are left gets more than its even share.

Enforce: a test on a hand-moved clock with these two proxies, asking twice.

Bench: PARTLY - `brokkr bench proxy-down` has a proxy that does not answer, none that is slow and works.
