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

## SHR-033 - Every crate's tests make clocks of their own

*From `foundations`; paths relative to `crates/`.*
*Clocks for tests.*

`HandClock` is the shared one. Beside it there are many implementations of `Clock` in
test code: `Manual(Mutex<Instant>)` with a sleep that never ends in
`straumr-time`, `straumr-http/src/client.rs`, `straumr-proxy` (`connector.rs`,
`logins.rs`, `work.rs`, `network.rs`, `testing.rs`, `pac/script/cache/tests.rs` more than once) and
`straumr-http/tests/driver.rs`; `Ticking` and `Leaping` in `straumr-http/src/client.rs`,
`socket.rs` and `straumr-ws/tests/async_driver.rs`; `Still`, `Jump`, `Slow`,
`Late`, `Behind`, `ManualClock`. Most are one of four behaviours: moved by hand
without waking, one step per reading, every sleep ready at once and recorded,
stopped. `HandClock` does the first (`slip`) and the last already.

`straumr-time` itself cannot use `straumr-test-support` without a dev-dependency
cycle, which cargo allows but the crate then compiles twice. That copy is forced.

Move: `HandClock::ticking(step)` and `HandClock::leaping()`, then delete.
Enforceable: textlint on `impl .*Clock for` in test code outside
`straumr-test-support` and `straumr-time`, with a marker for the odd ones.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Ten hand-made clocks beside the one in the support crate.*

`straumr_test_support::HandClock` can be moved with and without waking. This crate still has: `TestClock`,
`Ticking` and `Manual` in `client.rs`, `Ticking` and `Leaping` in `socket.rs`, `Still` in
`socket/connect.rs`, `Behind` in `transport.rs`, `Script` in `session.rs`, `Manual` and `Recorder` in
`tests/driver.rs`.

`Manual` in `client.rs`, `Still` and `Behind` are a `HandClock` that nobody moves or that is moved by
`slip`. `Manual` in `tests/driver.rs` is a second implementation of it, with waiters released by a dropped
channel; the only thing it adds is a count for one deadline (`waiting_for`). `Ticking` is there twice, the
same but for one type path. `Leaping` is also in `straumr-time/src/clock.rs`. `Script` and `Recorder` do
something of their own. The other crates have several more of each kind.

Repair: `HandClock::waiting_until(at) -> usize`, and `Ticking` and `Leaping` as modes of the support clock.

Enforce: a textlint on `impl .*Clock for` in tests, with a list of owners, as `test-environment-owners` does.

Bench: N/A

## SHR-034 - Test peers, identities and their dates are set up again in each file

*From `foundations`; paths relative to `crates/`.*
*The same loopback peers, five times.*

- A self-signed `localhost` identity with its trust: `identity` in
  `straumr-proxy/tests/support/mod.rs` and `straumr-ws/tests/dial.rs` are the same
  function to the letter. `straumr-http/tests/tls_errors.rs`,
  `straumr-family-tests/tests/stuck.rs` (`configs`), `straumr-server/tests/tls.rs`
  and `peers.rs`, `straumr-tls/tests/support/mod.rs` and `ureq_projects.rs` have
  close relatives. The validity (2024 to 2044 or 2045) is written out in well over a dozen
  places, with different end years.
- `serve` (a thread per connection, `Peer::new(socket, LIMIT)`): the same
  function in the same two files; a serving-once version in
  `straumr-http/tests/{driver,tls_errors}.rs`.
- Reading a head byte by byte up to the empty line: `head` or `read_head` in
  `straumr-family-tests/tests/errors.rs`, `straumr-http/tests/driver.rs`,
  `straumr-http/tests/tls_errors.rs`, `straumr-proxy/tests/support/mod.rs`
  (twice), `straumr-ws/tests/dial.rs`. They differ in what an early end does:
  return what there is, or panic.
- A `CONNECT` proxy: `tunnel` in `straumr-family-tests/tests/common`, `proxy` in
  `straumr-ws/tests/dial.rs`, the full one in straumr-proxy.

Move: `straumr_test_support::http` (`head`, `serve`, `serve_once`, `tunnel`) and a
`straumr-test-support` feature or second crate for the TLS identity. It
would depend on straumr-tls, which has test-support as a dev-dependency. That is
the cycle to weigh: a separate `straumr-test-tls`, unpublished, avoids it.
Enforceable: no, except the date by a textlint on `Time::utc\(204`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*Validity periods of test certificates are written out everywhere, and expire.*

`Time::utc(2024, 1, 1, ..)` to 2034, 2044 or 2045 is written out in `tls/conn/tests/`, `stream/tests.rs` and `tests/`,
with at least three different ends. Tests that pin no `verification_time` go by the clock of the machine. Those
with 2034 begin to fail then, all at once, and on any machine whose clock is before 2024 today. Some tests are
right about it: `options.rs` has a `now()` of 2030 and pins it.

Move: `test_util::validity()` for unit tests and one in `tests/support`, and a pinned clock in the
configurations that the helpers build. `x509::Certificate::loopback_server` takes a `Validity`, so the helper can be a single
function. Enforced by: a textlint for `Time::utc(2024, 1, 1` outside the two helpers.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Test keys and dates are set up again in each file.*

`test_util::rsa_test_key_a` and `rsa_test_key_b` in `straumr-crypto/src/test_util.rs`, which the unit tests of straumr-tls
compile in by path, load the two RSA test keys. `x509/crl.rs` and `x509/ocsp.rs` each have `rsa_a` and `rsa_b`
with their own `include_str!`, `tls/pki/crls.rs` one more, and `tls/pki/revocation.rs` three inline. (`x509/sct.rs` calls the shared one, then encodes and decodes the
key to get a copy, though the type is `Clone`.) `fn validity()` from 2024 to 2034 is repeated in `x509/crl.rs`, `x509/ocsp.rs` and `x509/sct.rs`. Nobody compares it with the real clock as far as I saw, so
2034 is no deadline. Move: `test_util`. Enforce: yes, a text rule that, in the unit tests, `testdata/rsa2048_test_` occurs in `test_util.rs` only.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*The limit of 825 days on macOS is known to three test files.*

`crates/straumr-tls/tests/system.rs`, `system/tests.rs` and the tests of
`crates/straumr-http/src/tls.rs` each build "valid from yesterday for 90 days" and explain it
with macOS. `straumr-test-support` is the place for it. That crate would have to return plain
Unix seconds, so as not to depend on `straumr-tls`.

Enforce: no, short of review.

Bench: N/A

## SHR-035 - Many tests still choose their own patience

*From `foundations`; paths relative to `crates/`.*

`straumr_test_support` has `patience()`, set by `STRAUMR_TEST_PATIENCE`, with `watched`, `guarded` and `eventually` on top
of it. The guards of straumr-tls and the family tests use them. Many tests in straumr-server, straumr-proxy, straumr-sftp
and straumr-http still give `recv_timeout` a number of their own where they mean "long enough that only a hang
reaches it", and a slow machine cannot raise those.

Move: go through them, and leave alone each time that is what the test is about. A text rule would be noisy, for the same
reason.

Bench: N/A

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

## SHR-057 - Outside straumr-http nothing checks that code of others runs with no lock held

*Paths relative to `crates/`.*

`straumr_base::panics` (`wake`, `wake_all`, `discard`, the drop of a `Contained`, `CallerWaker::new`, `QuietWaker`)
ends the process in debug builds if the thread holds a `Ranked` lock. Only straumr-http has such locks. straumr-proxy,
straumr-server, straumr-tls, straumr-ws, straumr-time and straumr-diagnostics keep theirs in a plain
`straumr_base::Lock`, which does not count, so there the rule, and the order of the locks, are kept by comments and
review alone. The check caught one place on its first day in straumr-http, an error with a cause that was dropped with a
connection's lock held. Nobody has looked for such a place in the other crates.

Move: a crate declares its classes as `straumr-http/src/locks.rs` does. The bits of a class are of the whole process, so
with a second crate they need one list, or a set for each crate. The observer of straumr-diagnostics is code of others
too and could ask `nothing_locked()` in `report!`.

Bench: N/A

## SHR-058 - TLS with the server of a PAC script is told like TLS with an origin of the application

*Paths relative to `crates/`. From reading, not run.*

A script that is fetched over `https` goes through an HTTP client of straumr-proxy's own (`fetch` in
`straumr-proxy/src/pac/script/cache/fetch.rs`). `Target::connect` in `straumr-http/src/transport.rs` tells its handshake
as `HttpTlsEstablished`, with the number of a connection that the application never sees. An `HttpFailure` keeps the two
apart, as `PacTls` and `OriginTls`, and the event has nothing that does. So whoever counts which versions their origins
speak counts that server too. It takes a PAC script at an `https` address.

Move: let the event say whose server it was, or have the fetch tell an event of its own.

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
