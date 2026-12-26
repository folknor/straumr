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

## BUG-079 - A server test of a drained or expired HTTP/1.1 connection failed once

*Paths relative to `crates/straumr-server/`. Seen once in a full gate, cause not known.*

`whoever_reads_a_body_over_http1_hears_that_the_time_is_up` in `tests/http2.rs` failed for `(Threads, false)` alone, the
blocking server without TLS, with `called Result::unwrap() on an Err value: Any { .. }`: a joined thread had panicked.
It had passed in the full gate just before. The likely thread is the serving one, joined in `Running::finish`, which
checks only that `serve()` succeeds and returns the number of connections expected to be left (1 for `Ends::Drain`, 0
for `Ends::Time`). Its panic text was not kept, so which end it was is not known. The tree held uncommitted changes to
the server, the HTTP core and `straumr-time` at that time, so they can be the cause.

A guess from reading, not verified: with `Ends::Drain` the reader is told that the drain has expired and its connection
can be gone before `serve()` counts what is left, which then is 0.

Repair: run the test repeatedly under load and read the panic of the serving thread.

Bench: N/A
