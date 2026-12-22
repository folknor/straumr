# Findings from the error model review

Two readers reviewed the error model of the whole workspace independently, at
`41aa0df` and `1c01bab`. Everything here comes from reading unless an entry says
otherwise; nothing was run. "Both" means that both readers found it.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, or verified incorrect, owes comments at the code
   sites it names before it is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents.

Paths are relative to the crate's `src/` unless they name the crate.

---

## Faults

Behaviour, or a promise in the documentation, that is wrong whatever shape the
error types get.

### straumr-proxy

**ERR-21 - A SOCKS reply forgets its version.** `Socks4::receive` and
`Socks5::receive` in `handshake/socks.rs` return the same `Error::Socks(code)`, and
`via_proxy` tries the next address for codes 3 to 6. A version 4 reply with one of
those bytes causes another attempt, and a version 5 reply of 91 gets a version 4
meaning in straumr-http's `SocksReply`.

**ERR-22 - `drive` calls "not ready" a timeout.** `handshake_io_error` in `drive.rs`
turns `WouldBlock` and `TimedOut` into a `Timeout` without a source, and a write of
zero bytes is taken for the peer's end of input.

### Left out of the merge

Smaller points of the two reports that had no entry, and eight found while the
design was made (ERR-59 to ERR-66), and what the landings came across.

**ERR-50 - A remembered login refusal looks like a new one.** straumr-proxy returns
`AuthenticationRejected` both when the proxy has just refused and when
`logins.rs::admit` refuses without sending anything. Whoever counts attempts before a
lockout cannot count.

**ERR-52 - The head of a forward proxy's 407 cannot be had.** straumr-proxy turns it
into an error. bifrost needs the response for its ledger and wraps `ForwardProxy` to
swallow the verdict.

**ERR-57 - A WebSocket dial timeout drops the connector's error.**
`From<HttpError> for DialError` in straumr-ws keeps the stage only.

**ERR-63 - A Windows login that fails here counts as refused by the proxy.**
`Client::step` in straumr-proxy's `auth/sspi.rs` turns every unexpected status of the
security provider into `AuthenticationRejected`, also in the first step, before any
credential was sent. The verdict is remembered, so later connections are refused too.

**ERR-66 - A blocking proxy handshake forgets a flush.** `drive` in straumr-proxy's
`drive.rs` starts every call with `flushed = true`. If a flush gives `WouldBlock` and the
caller calls again, it goes straight to reading, and the proxy may still wait for the
request.

**ERR-110 - An entropy error can carry somebody else's text.** `RngError::HostUnwritten`
in straumr-tls's `rng/mod.rs` holds a `&'static str` and is public, so an `EntropySource`
of the application can put anything in it, a setting it keeps in a static for one. Both
formatters print it, and `tls::Error::Entropy` and `VerifierUnavailable` pass it on. The
crate's own three texts, in `rng/host_fill.rs`, are harmless. Move: an enum of the three.

**ERR-130 - TLS reads nothing more once a write has failed.** `TlsStream::readable`
in straumr-tls's `stream.rs`, for both drivers, gives the output's failure instead of
asking the transport. So what the peer sent before it closed stays unread: an early
answer to an upload, which straumr-http looks for after a failed write and finds only
without TLS, and the alert that refuses a client certificate over TLS 1.3, if our
request runs into a closed socket. `pump` in straumr-http's `session.rs` prefers that
alert already. Move: after a failed output let a read take what is ready, without
waiting, before it reports the failure. By reading.

---

## Decisions

Changes to the model itself. They break public types, which is free only before the
first release. Each carries the readers' proposal. **Not to be worked before the
user has ruled on them.**

**ERR-36 - A timeout says which budget and which step.** The proxy's `Timeout` covers
lookup, dial, login, CONNECT and TLS. Both.

**ERR-39 - Proxy errors name the route.** Only the last route's failure is returned,
and no error says which proxy it was.

**ERR-40 - One rule for messages.** Some errors print their source and also return it,
so a chain is printed twice. straumr-http is done. Proposal: a full sentence
about this layer, the cause only in `source()`, as straumr-proxy does.

**ERR-41 - `#[non_exhaustive]` where a set will grow.** Among them `ErrorKind`,
`ConnectStage`, `SocksReply`, `RedirectRefusal`, and several in straumr-ws.
`Dispatch` can stay closed. Both. A compile-time check that every public error is
`Send` and `Sync` belongs to the same change.
