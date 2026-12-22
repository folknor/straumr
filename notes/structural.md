# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong.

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

## Release

## STR-845 - One function of straumr-tls has an ancestor under Apache-2.0 alone

For the owner to decide before the first release. `compress512` in `straumr-tls/src/hash/sha_hw.rs`,
SHA-512 on AArch64, comes through purecrypto (MIT) and RustCrypto's `sha2` (MIT or Apache-2.0) from
Mbed TLS, whose file was under Apache-2.0 alone at that time. That one credits Simon Tatham, who
wrote it for PuTTY under the MIT licence. purecrypto names RustCrypto and that names Mbed TLS, but
neither has the whole chain or says that Mbed TLS had it under Apache-2.0 alone. `NOTICE` and the source
now do. The manifest says `(MIT OR Apache-2.0) AND MPL-2.0`, which offers MIT for this function
as well, as RustCrypto does. Ways: leave it so, add `AND Apache-2.0`, or have the function written anew
from Arm's documentation by somebody who has not read these, and run it on an Arm machine.

## TLS

## STR-820 - A stream that cannot sign hangs up without its alert

If a signer fails, or what it signed is wrong, `Connection::drive` fails and queues
`internal_error`. `shake_hands` in `straumr-tls/src/stream.rs` and both handshakes in
`stream/asynchronous.rs` return that error at once, so the peer only sees the connection close.
The same goes for a `Readiness::wait` that fails. Move: send what is queued as after a failed
`feed`, keeping the first error. Not for `Error::ManualSignatureRequired`: nothing failed there,
and what is queued can be the certificate of a client that will not go on. From reading.

## Channels, locks and wakes

## STR-795 - Require the event-listener that wakes outside its lock, once there is one

`event-listener`, under async-channel and async-lock, calls `wake()` with the `std::sync::Mutex`
of its list locked (`with_inner` around `notify` in its `intrusive.rs`, 5.4.2), and `register`
drops a replaced waker there. An executor that polls right inside `wake` locks up even if the
poll gets its message, since dropping the listener takes that lock. A waker that panics there
also leaves the count of notified listeners wrong. Tasks of a caller wait on such an event in: straumr-http, for the head of a response
(`session.rs`), the gate of a dial (`client/pool.rs`), the configured roots (`tls.rs`) and a DNS
permit (`socket.rs`); straumr-server, for a synchronous handler under `App::call` and for
`Reply::into_reader` (`web/sync.rs`), and for the `Body` of a request that was moved to another
executor (`web/body.rs`, `web/blocking.rs`); straumr-proxy, for logins and shared lookups (`logins.rs`,
`work.rs`). Tokio's scheduler and `block_on` never poll inside `wake`, so it takes another
executor, such as one inside an entered Tokio runtime. Locks and channels of our own are not
worth it for that. It is reported there (smol-rs/event-listener issue 168), with a fix in pull
request 172 that was not merged in December 2026. Once a release has it: check that it finishes
its list before any wake, also where a listener that is dropped passes its notification on, and
require that version in the manifests of straumr-http, straumr-server and straumr-proxy, for
`Cargo.lock` binds nobody else. From reading.

## STR-840 - A stale waker that panics takes the wake of the other half with it

`Wakers::fire` in `straumr-ws/src/tokio.rs` and `Both` in `straumr-tls/src/stream/asynchronous.rs`
turn one wake of the transport into two, one after the other. If the first panics the second never
comes, and the transport owes no other. The first can be that of a receive that was given up,
on another executor than the sender that waits. Move: call both whatever the first does, then
let its panic go on. Only a broken executor has such a waker. From a review, not run.

## STR-800 - The wake for the async-io reactor on Windows can go one day

`crates/straumr-http/src/socket/reactor.rs` follows every pending wait with a timer,
because `polling` 3.12.0 can miss that a socket is waited for (smol-rs/polling issue
271, with a fix in pull request 272 that was not merged in December 2026). Once a
release has the fix: require that version in the manifest of straumr-http, for
`Cargo.lock` binds nobody else, then remove `Rearm`. `AsyncIoStream` and
`tests/reactor.rs` can stay. An update of async-io or polling before that needs a look
at whether a new timer still notifies the reactor.

## Proxy

## STR-401 - An inline PAC script of macOS is not read

System Configuration can hold the text of a script (`ProxyAutoConfigJavaScript`)
in place of its location. `straumr-proxy/src/system/macos.rs` reads the location
only, so such a machine gets `PacSource::Unreadable` and every lookup fails. That
is safe but useless. Move: read the text and run it with
`CFNetworkExecuteProxyAutoConfigurationScript`. The output of `scutil --proxy` is
split into lines here, which a script does not survive, so the settings would
have to come from `CFNetworkCopySystemProxySettings`. From reading, not run.
