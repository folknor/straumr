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

## SHR-049 - An interrupted read of an upload source is retried by SFTP and fails an HTTP request

*Paths relative to `crates/`. From reading, not reproduced.*

A source of an upload that says `ErrorKind::Interrupted` is treated in two ways. In straumr-http (`Session::uploads` and
`poll_upload` in `straumr-http/src/session.rs`) it fails the request as `ErrorKind::RequestBody`, for a `Body::reader` as
for the items of `Body::chunks`. In straumr-sftp the asynchronous upload reads its local source again. The convention of
`std::io::Read` is that an interrupted read can be made again, so a caller who wraps such a source in an `AsyncRead`
loses the request. It takes a reader of the caller's that passes `Interrupted` on, which the files and sockets of Tokio
and async-io do not do.

Move: only `Body::reader` could be made to repeat. A stream of chunks must not be asked again: many have ended after
their first error, and the body would then be cut short and pass for whole.

Bench: N/A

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

## SHR-054 - A caller's waker that panics twice ends the process where it is woken directly

*Paths relative to `crates/`. From reading, not run.*

`Waker::wake` consumes the waker. If its code panics, the waker is dropped while the thread unwinds, and if it was the
last one and its drop panics too, the process ends, inside `contain` or not. `straumr_base::panics::wake` keeps the waker
over the call and contains both. These call `Waker::wake` themselves on the waker of a caller:

- `straumr-ws/src/tokio/wakers.rs`, `wake`.
- `straumr-ws/src/dial.rs`, `wake_by_ref` of `Slot`.
- `straumr-tls/src/stream/asynchronous.rs` and `stream/reactorless.rs`.
- `straumr-sftp/src/process.rs`, `record` and `wake`.

Move: use `straumr_base::panics::wake` at each.

Bench: N/A

## SHR-056 - A blocking call through `ProxyConnector` can wait for itself if the observer looks up a proxy

*Paths relative to `crates/`. From reading, not run.*

`Configured::turn` in `straumr-http/src/tls/roots.rs` publishes a load of roots before it has begun.
`Configured::get` then waits for `self.places.take().await` with the claim in its own future. If that future is not
polled, nobody can begin the load, and everybody who joined it waits.

It takes a blocking connector with two routes. The first is past its share of the time and has not ended. `Search::run`
in `straumr-proxy/src/connector/search.rs` has begun the second beside it, an HTTPS proxy whose policy has to load its
roots while all places for loads are taken. The first then fails, and `ProxyMarkedDown` or `ProxyRouteFailed` is told on
that thread. The observer does what it is permitted to do, a synchronous lookup, of a script over HTTPS under the same
policy. That joins the load, which only the thread that sits in the observer could begin. It lasts as long as the lookup
may, or for ever without a limit. A place for a name lookup that was handed to a waiter which is not polled has the same
shape.

That the permission to look up is no promise that every lookup ends is settled, and `docs/proxy-discovery.md` ("Events of
a lookup") names the blocking call too.

Move: decide whether to end it. A load that somebody waits for would have to go on without its first caller, or whoever
joins could begin it.

Bench: N/A

## SHR-059 - Basic credentials outside the proxy's sending side are in buffers that nobody wipes

*Paths relative to `crates/`.*

`Request::basic` in `straumr-http/src/request.rs` formats `user:password` into a `String` and encodes it into another.
`basic` in `straumr-server/src/web/headers.rs` decodes into a `Vec` and returns `String`s. straumr-proxy decodes a token
that it receives from a proxy into a plain `Vec` (`auth/challenge.rs`). `docs/security.md` ("What is wiped") promises the
wiping for what straumr-proxy makes of a login and sends, so no promise is broken, and its list of what stays as it is
names none of the three.

Move: decide with the wiping of HTTP messages (HTTP-028). Either wipe these, or name them in that list.

Bench: N/A
