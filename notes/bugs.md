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

## BUG-076 - A TLS stream that never becomes a transport is dropped without `close_notify`

*Met while working on how pooled connections end; paths relative to `crates/`.*

`ProxyConnector::via_proxy` in `straumr-proxy/src/connector.rs` drops the stream to an https proxy when the proxy refuses
the CONNECT and when a login asks for a new connection. A dropped straumr-tls stream sends nothing, and RFC 8446 section
6.1 asks for the alert before an end. The only place in that crate that closes a stream of its own is the PAC fetch.
`OriginSession::open` in `straumr-http/src/transport.rs` likewise drops a finished handshake if `negotiated` refuses the
ALPN answer, which takes an answer outside the offer. Little harm: the peer has answered already and sees a cut stream.
From reading, not run.

Move: one close attempt, with a bound, before the drop, as `straumr-http` does for its pooled connections; it must not
hold up the next attempt or a login turn. Enforce: a test with an https proxy that refuses a CONNECT and sees the alert.

Bench: N/A
