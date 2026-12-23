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

## TLS

## HTTP

## STR-878 - `?` can give a response's caller the error of another request

`From<io::Error> for Error` in `straumr-http/src/error.rs` gives back any `Error` that is the direct
payload, and cannot tell whether a `Response` put it there. If a writer that a response is copied to
uses straumr-http itself and fails with the error of its own request, then after
`io::copy(&mut response, &mut sink)?` the kind, `origin()`, `stream()`, `dispatch()` and
`connection_reused()` are those of the sink's request. The dangerous case is closed: an error that is
`unprocessed()` becomes `Io` with the other as its source, so no answered request is said to be
untouched. What is left names the wrong request. Move: mark privately what a `Response` gives as a
reader and recover only that. The conversions inside the client and the decoder (`client.rs`,
`decode.rs`, `session.rs`) also go through `From` and have to be handled apart, and the rule in
`reference/error-model.md`, under "What may be repeated", changes with it. No such writer is in this
repository. From reading.

## SFTP

## STR-879 - A refused rename whose temporary file is gone counts as not published

When the server refuses the rename of an atomic upload, the client removes the temporary file.
`move_on` in `straumr-sftp/src/atomic.rs` takes "no such file" for that REMOVE as a successful cleanup and
records `Publication::NotPublished` with `Leftover::None`. `is_settled` in `types.rs` is true of that,
so `close` does not report such an upload if its call was dropped. But the server had confirmed that it
made the file. If it is gone, either somebody else removed it or the rename took effect although
the server said that it failed. The two answers contradict each other, and the state of the target is not known. It takes a faulty
server, somebody who interferes, or a system that reports a failure for a rename that was done. Move: remember
that a rename was refused, and record `Publication::Unknown` if the REMOVE then finds nothing. Where no
rename was sent, `NotPublished` stays right. That a refusal alone counts as `NotPublished`, on the
server's word, is decided and is not in question here. To settle with it: whether the call then fails with
`CommitUnknown`, which `commit_unknown` would make of it, and the words of `Publication` and the README, which speak
only of a rename that was not answered. A scripted server that refuses the rename and answers the
REMOVE with status 2 would show it. From reading.

## STR-880 - An exclusive upload forgets which file it made when the size is wrong

After `Error::SizeMismatch` or `Error::Changed`, `Client::upload` in `straumr-sftp/src/client.rs`
replaces the whole `UploadCheckpoint` with a new one, and `created()` is false again. The next attempt of an
exclusive upload asks for a new file and is refused, because the file of the first one is there. The
caller has to remove it, and can no longer tell from the checkpoint that it is its own. It takes a
file whose size at the end is not what was written, or one that is shorter than the checkpoint when
the upload resumes. Resetting the offset alone would let the next attempt cut the file back to nothing and go on
in it. Open: whether that is safe. Either error can mean that somebody else has written to the file
or put another in its place, although the caller has to rule that out. If the reset stays, the
documentation of `UploadCheckpoint` and `invalidates_checkpoint` should say what it means for an exclusive upload. From
reading.

## STR-882 - On Tokio a process can be left running after `Error::Spawn`

`from_process` in `straumr-sftp/src/driver/tokio.rs` starts the process with Tokio's `Command::spawn`
and `kill_on_drop(true)`. Tokio (1.55.0) starts it with the standard library first, and only then
registers its pipes and, on Unix, the wait for its end (`build_child` in its `process/unix/mod.rs`
and `process/windows.rs`). The guard that kills on drop is made after that. If a registration fails, for
which it takes something like no file descriptors left, Tokio on Unix leaves the process to its queue of
orphans, which reaps it but does not kill it, and on Windows it just lets go of it. The caller gets
`Error::Spawn`, and a process that does not end when its pipes close runs on. The blocking
driver owns its child before anything else can fail. Move: spawn with the standard library here too, own the
child at once, and adapt the pipes afterwards. Open: how to wait for its end then, since Tokio's `Child` comes only from
Tokio's own spawn. From reading, not reproduced.

## STR-883 - On Windows the end of a process can lock up an executor that polls inside `wake`

The driver in `straumr-sftp/src/driver/tokio.rs` polls Tokio's `child.wait()` in the task of the
caller (`poll_failure` and `poll_close`). On Windows Tokio (1.55.0, `process/windows.rs`) waits with
`RegisterWaitForSingleObject`, and the callback of that sends on a oneshot channel, which wakes the
task. If the executor polls the task right there, the wait is over and Tokio drops it, with a call to
`UnregisterWaitEx` that waits for running callbacks to finish. It is inside that callback, so it
waits for itself. Tokio's own executor never polls inside `wake`, so it takes another one inside an entered
Tokio runtime, as in STR-795, which is about another library. The test
`an_executor_that_polls_while_it_is_woken_gets_the_last_words` in `tests/tokio.rs` has such an
executor and runs on Unix only. The fault is Tokio's and has not been reported there. Here the driver could
wait for the process in a task on the runtime, as `Pipes::stop` does for reaping, and hear of the end from that. First: run
that test's case on Windows. From reading, not reproduced.

## Server

## STR-884 - The outbox of a parked session asks the application's clock under its lock

`record`, `room`, `push` and `advance` in `straumr-server/src/web/outbox.rs` call the configured
monotonic clock while they hold the lock of the outbox. The head of the module names that as its one
exception, but `Clocks` in `clock.rs`, where the application would look, says nothing about what a clock
may not do. A clock that comes back to the same outbox waits for itself. It can get there by
`Stream::set_write_timeout` on a stream that the session shares with it, by a mutex of the application's that
another thread holds while it uses the stream, or by a stop that drops the waiting pump of this
outbox on this thread, for which the poller has to be finished and no thread to be had. A plain stop
from the clock is harmless. The poller and the registry of the listener sample the clock before
they lock. Doing so here needs thought: `advance` judges the peer's time only after it has offered the socket the
queue, and the first failure is recorded under the lock that found it. If it stays, `Clocks` should say that a
clock must not touch a connection or wait for anything. From reading, not reproduced.

## STR-885 - An expired budget of one connection can pass for that of another

`Expired` in `straumr-server/src/time.rs` marks an error as a budget of the server's own that ran out, and
`exchange::phase_timeout` goes by it alone. The type is private, but errors that carry it reach the
application: a read timeout of an upgraded `web::blocking::Stream` keeps it (`for_application`), and
so does a `ConnectionError` made into an `io::Error`. If a stream of the caller's, given to one
of the `serve_connection` functions or returned by the accept hook of `tcp_with`, returns such an error from
its own read, the server takes it for its own timeout. A half-sent head is answered with a 408, and an upload is a
`BodyError::Timeout`, although the stream has failed and no budget here was up. It takes an
application that passes the error of one connection on through the stream of another, such as a tunnel
over an upgraded connection. Move: take the mark off, or wrap the error, where a read of the
stream returns it, in `Conn::read_unless` (`blocking/transport.rs`) and `Inlet::poll_stream`
(`web/runtime.rs`). The crate's own TLS and outbox streams give marked errors of their own on purpose and
must keep them. From reading, not reproduced.

## STR-886 - What the drain time cuts off on the blocking servers can be reported as aborted

At the end of the drain time `Listen::serve` in `straumr-server/src/blocking/listener.rs` calls
`ShutdownHandle::abort`, which sets `Registry::forced`, and from then on `ShutdownHandle::end` says
`Cancelled::Forced`, whoever set it. A connection that looks at the clock before that (`Conn::budget` in
`blocking/transport.rs`, `Slot::remaining`, `web/outbox.rs`) says `Cancelled::DrainExpired`. One that is woken by
the abort, or looks later, says `Forced`, although nobody has aborted the server. So the reason is
decided by chance, on `web::blocking::Server` and on the callback server. The Tokio listener always says
`DrainExpired`. It takes a server with work in progress at the end of `drain_timeout`, and shows in the
`FailureCause` of the events, in `Context::check`, and in the errors of upgraded sessions and their queued
output. Move: keep the reason with the forced stop, where the first one stays, and let the end of the
drain wait set `DrainExpired`. An `abort()` of the application during that wait has to stay `Forced`, and so has
the guard in `serve` that aborts when it unwinds. The blocking half of the test
`an_upload_that_is_cut_off_names_what_was_waited_for` in `tests/failures.rs` accepts both reasons, and can
then ask for the one. From reading: no run has shown both.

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
have to come from `CFNetworkCopySystemProxySettings`, which
`system/cfnetwork.rs` calls already. `pac/mod.rs` has to change too: it gives every
`Source::Text` to Boa, and says `MissingEngine` without the `pac` feature. With
automatic discovery on, the script's location is not looked at, so the failure is only
without it. From reading, not run.
