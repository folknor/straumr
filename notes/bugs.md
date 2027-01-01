# Defects from the design hunt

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

Defects that the hunters met while they read for structure, and decisions that are made
in several places and already give a wrong answer.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## BUG-125 - A proxy lookup that gets no thread is told to HTTP clients as a failure of the proxy

*Paths relative to `crates/`.*

`LookupError::SettingsThread`, `ScriptFailure::WorkerStart`, and `WorkerFailure::Start` and `Stopped` wherever they are nested are
failures of this host. `LookupError::cause` in `straumr-proxy/src/error/discovery.rs` gives them the cause of the step that they were in,
and so `map_error` in `straumr-proxy/src/http.rs` makes them `ErrorKind::Proxy`. `docs/proxy-discovery.md` says that a failure of this
side is `ErrorKind::Local`, and names these as the exception. No `LocalKind` fits. Wanted: one for work that got no thread or lost it, in
`straumr-dial/src/error.rs` and `straumr-http/src/error.rs`, a `ConnectReason` for it, a variant of `Says` that these return beside
`Says::Full`, and a cause of its own in `ProxyLookupFailure`. `Says::Here` as a whole must not become `Local`: a PAC server whose
name could not be looked up says that too.

## BUG-403 - A probe test fails on a target without accelerated kernels

*Read, not run.*

`probe::at_level` (`crates/straumr-crypto/src/cpu/levels/probe.rs`) panics with "nothing was chosen by the CPU" if its
closure never asks the CPU detector. `a_level_ends_with_what_ran_under_it` in `crates/straumr-tls/tests/probe.rs` is
compiled for every target under `--cfg straumr_probe`, and passes it `suites_offered`. That asks `aes_gcm_accelerated`,
which on a target that is neither x86-64 nor aarch64 answers without a question to the detector, since there is no token
to ask for. Unless something else on the way asks, the test fails there although the order of the suites is right. The
probe lanes run on the host, so it takes a run of them on, say, riscv64. A fix is to compile the test only where there are
kernels.

## BUG-404 - A broken range in straumr-ws and straumr-server reads as no bytes

*Paths relative to `crates/`. Read, not run; nothing that a peer sends is known to cause it.*

`get(range)` with `unwrap_or(&[])` or `unwrap_or_default()` behind it stands in `straumr-ws/src/conn/recv.rs` (the input
carried into a new buffer, the carried UTF-8 sequence, and the payload of a frame, one of them the slice that is
unmasked), in `conn/send.rs` and `frame.rs` (the frame header), in `server/acceptor.rs` (what follows the head), and in
`straumr-server/src/streaming/body.rs` (what is left of a body). A cursor that is wrong through a bug of our own then
delivers a payload as empty or not unmasked, and nobody hears of it. `straumr-http-core` panics there instead. Wanted:
index the range, and give the text rule `http-core-no-range-fallback` in `brokkr.toml` the paths of these crates too,
under a more general name.

## BUG-405 - The entropy source of a multipart form can panic as it is dropped

*Paths relative to `crates/straumr-http/src/`. Read, not run.*

`Multipart` in `body.rs` holds the application's `Arc<dyn EntropySource>`, set with `Multipart::with_entropy`, as it is.
The other things of the application's in that file are in a `Contained`, which stops a panic of their destructor. If
the form has the last reference to a source whose destructor panics, the panic goes on in the caller of `with_entropy`,
of `Request::multipart`, or of the drop of an unfinished form. If `try_fill` of the same source panics first, the
destructor runs while the thread unwinds, and the second panic ends the process. It never reaches the task of a
connection, since the form is finished before there is a request to send.

The class: an `Arc<dyn EntropySource>` is held bare in other places too, in the proxy's logins and handshakes, the
configuration of straumr-tls, the WebSocket openings and dialer and the options of straumr-sftp. Which of those can
drop the last reference where a panic matters is not examined. A type for a held source that contains it would decide
it once.

## BUG-407 - A Close that can no longer be valid UTF-8 is waited for to its end

*Paths relative to `crates/straumr-ws/src/`. Read, not run.*

`check_close_prefix` in `conn/recv.rs` judges a Close frame that has only partly arrived. It knows the declared length
and uses it only for the length one. With a declared payload of four bytes and `03 e8 f0` here, one more byte is to
come and the sequence needs three, so the reason is certainly invalid, yet the connection waits for the last byte
before it fails with 1007. Nothing wrong is accepted: the whole frame is checked when it is complete, and a peer that
stops is ended by the message timeout. A fix compares the bytes that are missing from the last sequence with those that
the declared length still allows. CON-139 is about the same function.

## BUG-408 - The doc of `ClientConn` describes a forward-proxy driver that is gone

`crates/straumr-http-core/src/client.rs` says of `ClientConn` that "the high-level forward-proxy driver also requests
close and retires the connection independently of these response fields". The driver keeps such a connection and sends
no `Connection: close`: `a_forwarding_connection_takes_one_request_after_the_other` in
`crates/straumr-http/src/session/tests/shutdown.rs` asserts it. It takes a change of that sentence alone.
