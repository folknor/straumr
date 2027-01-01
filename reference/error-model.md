# The error model

How the crates say what went wrong, and why they say it that way. It binds every
crate here. The rustdoc of a type says what the type does; this says which rules it
follows and who may decide what.

There is no error type for the whole family. The parties at fault differ from crate to
crate, and an error travels from one crate into another only through a conversion that
knows both. Most faults this model was made for were in such conversions.

## Rules

1. **A kind or variant names one event and whose it was.** Where two events ask for
   different action, the error tells them apart, by its kind or by a typed cause:
   with the built-in connectors `ErrorKind::Connect` has a `DialError`, which says whether
   the peer refused or there was no route. What goes with many events, such as progress, origin, step or stream, is an
   accessor and does not change the kind.
2. **No kind says whether to retry.** `straumr_http::Error::unprocessed` says that nobody
   acted on the HTTP request. Nothing says that repeating the operation is a good idea.
   Whether the client does so is a setting of the caller's, `Replay`, and no kind.
3. **What is not known is `None`, or false with that meaning.** No error starts out with a
   reassuring default.
4. **"Could not check" is not "refused", and a wrong setting is not the peer's fault.** A
   setting that is needed whatever the peer says is used before the dial it belongs to, so
   one that cannot be used reaches nobody: a TLS policy, above all. One that only an answer
   calls for, such as a login that Basic cannot carry, fails here when it is called for.
5. **`Display` is a sentence about this layer. The cause is in `source()` and nowhere
   else.** Whoever prints a chain of our errors reads no sentence twice. A number that is
   part of a kind, such as the proxy's status or the code of a reset, is in the sentence of
   that kind, and can be in the one of its cause as well. The one printer of these sentences is
   `straumr_base::WithCauses`. It adds nothing and leaves nothing out, so it is for whoever is entitled
   to the whole chain, such as the person at a terminal. A log gets `straumr_base::OperatorError`: one
   escaped line of bounded length, made of `Debug` by the rules [below](#debug), which can name a cause twice and
   says nothing that somebody else wrote. The crates with errors export both at their root. An outer type that only passes an inner one on, as
   `tls::Error::Certificate` does, takes its sentence and its source, and is no link of
   its own.
6. **Our errors neither print nor hold a rejected text, URL, credential or parser's
   message.** They say which field broke which rule. Numbers are an exception, as is the head
   of a refusal, held for deliberate access and never printed. In straumr-server,
   `RouteError` and `MountError` keep the rejected registration for deliberate
   inspection. Their formatters and registration panics print only the typed
   reason, omitting the method, pattern and prefix.
   In straumr-sftp the exceptions are the paths
   an operation works on and what a server or `ssh` said, on one line and escaped, since there
   is no other explanation. The caller's paths are whole. What the other side said, names of
   files included, loses its middle if it is long. A path given as a setting is no exception: the name of the
   setting says which it is. This is about what we write. An error of somebody else, such as
   a TLS factory's, is kept as a cause, and `source()` gives it with whatever it says. So a
   chain printed by `WithCauses` is no safer than the foreign errors in it. It has
   no `Debug`, since it cannot answer for that of the error it is given. `OperatorError` asks no
   foreign error for its text.
   The address of a PAC script can hold a token, or name a host inside a network that the
   application never asked for, so the HTTP error of its fetch is kept
   without its `origin()`.
7. **A cause survives until the caller has it.** Nothing rebuilds an error from its kind
   and text. What is reported twice is the same error, names the original as its source, or
   has the same code of the operating system, which says all that there was.
   Keep an application cause held as a trait object in `straumr_base::SharedCause`.
   Every clone contains a panic on final drop, including during unwinding. Release
   it outside locks. Borrow the concrete error for `source()`. If it is already
   in an Arc, pass that Arc to `Shared::new` so downcasts still see the same object.
8. **A stream says "go on" in one way**, see below.
9. **An error type that can grow is `#[non_exhaustive]`, and every one that ships, public or
   not, is `Send`, `Sync` and `'static`**, one with a parameter whenever that is. `Dispatch`,
   `VerifierError`, `PublicKeyError`, `PssParamsError` and `straumr_crypto::rng::DrawError` are closed on purpose:
   whoever matches them has to deal with every case. So is `straumr_proxy::Step`, since
   a caller that passes over a step gets no further. Settings and other enums that are no errors are not
   bound by this.

## Who decides

A fact is decided at one place, by whoever knows it first hand. Everybody else passes it
on.

| Fact | Decided by |
|---|---|
| How far an HTTP request came, and whether it was processed | for a request that could not be made, whatever failed to make it: it was never handed to a client. From then on the record of that very exchange (`Progress` in straumr-http) and of the redirects before it. That replaces whatever an error from elsewhere claims, and no public constructor of an error can claim it. |
| Whose TLS an error is about | whoever runs that TLS, or declares it as `Transport::tls_peer`. Nobody finds it by searching a chain. |
| Whether a call on a stream can be repeated | the stream that waited |
| Whose limit ended an attempt | whoever ended it. No look at a clock afterwards can tell. |
| Whose failure a dial was | the dial, as a `DialError`. For a connector of straumr-proxy with a `Network` of the caller, that network, which also says what was waited for when the time ran out. Its return type requires a choice of local work, a resolver wait or a peer wait. |
| What became of a change over SFTP | one entry in the client, from before the request goes out until the call that asked has returned |
| Whose failure ended a connection of the server | the operation that failed (`FailureCause`) |
| Whether an error is a signer's | `Connection::drive` in straumr-tls, around its two calls of the signer, and `TlsStream` where it cannot wait for one |
| The reason, position and classification of a certificate refusal | `straumr_pki::CertificateError`. TLS maps the classification to an alert in `tls::CertificateError::from` |
| What a certificate verifier's answer means | `run_certificate_verifier` in straumr-tls |

## Streams

When a full turn of attempts is cut short, one after the other, blocking sockets
return `straumr_host::stream::deferred()`, also with time left. A wait that is cut short goes on until its
end, however often. The blocking WebSocket dial stream does
the same for repeated yields, and the blocking WebSocket for a stream of the caller's that is
always interrupted, whether it reads, writes, flushes or ends its output. How many make a turn is
one number for all of them, `straumr_host::stream::Budget::LIMIT`. This is an `Other` error with a mark. Blocking TLS passes it through. Return control and resume on a later turn, since
retrying in place could run forever. The opening of a WebSocket owns its stream and has nothing to
resume. A deferral ends it at once, with no look for a last answer of the server: as a timeout if its
deadline has passed by then, and otherwise with `Resume::RestartOpening` and `InterruptionCause::Deferred`.
If the opening was looking for the reason of a failed write, that failure is told in place of the deferral.
No empty read or lack of room was observed. An exchange whose last look and retry are both
inconclusive returns `Exchanged::Deferred`. Neither carries a timeout mark.

Otherwise, for a write, a flush or a close only `WouldBlock` means that the same call can be made
again. A write that gives it has taken nothing of its input, while a flush can have got
further. Any other failure of the transport is the end of that direction. A
`TimedOut` that ended a stream is therefore reported as `ConnectionAborted`, with the
original as its source: `straumr_host::stream::over` does that, and `ended_by` finds the original
again. `TlsStream` does the same with what its transport says to a write, a flush or a
close, and there `transport_error` finds it. A read that can be made again gives
`WouldBlock` or `TimedOut`. Only on Unix is a `TimedOut` with a code of the system final for a read
as well: the timeout of a socket is `WouldBlock` there, so the connection is dead, and the next read
would pass that off as an ordinary end.

What an error lets the caller of a blocking stream do is decided in one place, `straumr_host::stream::after_read`
for a read and `after_write` for a write, a flush or the end of the output. Every driver matches their
answers without a wildcard, and nobody asks for a kind or a mark by itself: a recall has the kind of a
timeout, and news of a loss that of a stream that is not ready. The answer of a layer is given once. A
layer that hands a suspended call on hands on the very error, with its mark. And a failure that is final to one
interface stays final in the next: a polled stream that returns a deferral, a wait of an `exchange` that fails,
or a block of ureq that is given up must not reach a blocking driver as leave to go on.
`straumr_host::stream::conclude` takes that leave from an error. The `blocking::Stream` of straumr-server has a
contract of its own, in which a `TimedOut` ends a read too.

An answer to one call alone
ends nothing: the rustdoc of `TlsStream` names the two it has.

`Interrupted` says nothing: not that anything moved, nor that there is no input or no room. It
is dealt with inside, by making the call again. A transport that blocks does that at once. It counts the attempts that were
cut short, which never wait, for a turn at most, and not the waits. Blocking TLS and the proxy handshake repeat what their stream
says was interrupted without a count. Over a bare `TcpStream` the signals of a profiler can cut one wait after the other, which nobody above
can tell from attempts, and a count would end a healthy connection. The blocking WebSocket does count over such a stream, since it has
timers to look at, and its caller can resume the operation. So whoever has the
timeout has to keep it across interruptions, and a driver over somebody else's stream
cannot. A `TcpStream` does not either. `straumr_host::socket::TimedSocket` does, for sockets under
blocking code: one call has its timeout once. A read says that it has timed out only after a look at
the socket that began when the time was up, since the process can have been stopped meanwhile,
and what came by then is no silence. Whatever timeout the system reports of such a socket is the
end of the connection, as with one that is polled.

How long and how often a call is attempted is decided in one loop for every blocking transport, `TransportWaits::read` and
`TransportWaits::write`: the last look at the end, the bar for writes, the turn of interrupted attempts, the pause for a transport that
says it is ready and is not, and what the error says. `TimedSocket`, the streams that a blocking server has handed over and
`stream::Blocking`, which makes a blocking stream of one that is polled, such as that of a dialled WebSocket, only have the steps of it (`straumr_host::stream::transport::Attempts`), and so a timeout of their own
is `WouldBlock` from each, for a read as for a write. An `exchange` has a loop of its own, since it learns its end and its clock only
from what its steps find.

Within an HTTP exchange the blocking server gets control back after each interrupted step.
It checks the remaining budget before trying again, including any limit on the connection.
A step can include a socket wait, so a signal that cuts a wait short counts just like one that
cuts an attempt short. After a full turn of consecutive interruptions, `retry_in_steps` allows
the same short pause as for `WouldBlock`, bounded by the step and the time left. This keeps
a stream that always reports interruptions from spinning with timeouts off. The count never
ends a healthy exchange or hands a deferral to a caller that cannot resume one.
A deferral from a blocking socket means the driver can try again. A disconnect probe
that spends its turn entirely on interruptions leaves a timed look due. The idle read
between requests and the blocking HTTP/2 driver park for a short time after interruption,
even on a ready socket. They still hear of shutdown and expiry, and HTTP/2 can make
progress in the other direction. A parked session gets `WouldBlock` and the server
arranges another look without waiting for a readiness event.

In an exchange of HTTP
the wait is below TLS, and a record that is not sent in time ends the connection. Once an
application has taken a stream over, reads, writes and flushes are attempted at once and
waited for on top of TLS, so such a call can end at any moment, and a later one sends the rest of
a record first. A write returns what TLS has taken, whatever becomes of the rest. The end of the
output is such a call too, and says one `close_notify` however often it is made. What a single wait
takes on each system is written once for both, in `straumr_host::socket`.

Linux tells nobody who waits for room in a Unix socket that there will never be any, because the
peer has shut down reading or the write side was shut down. So whatever holds a Unix socket keeps
this: as long as a write waits for room, another attempt at the socket itself is on its way, with
the bytes that the caller has at that attempt, even if the system never reports room. That is
for the socket's own type and not for the drivers above it, which cannot reach past a runtime
that remembers what the system told it last. `TimedSocket` and the blocking servers do it in their waits. Of
those that are polled, `straumr_host::socket::tokio::UnixStream` sends past Tokio, and
`straumr_host::socket::async_io::UnixStream` comes back to a write that asks the system each time.
One private type says for both when it is time to, and one suite of tests holds both to it. A task that Tokio has put off waits
for its turn and not for room, and Tokio wakes it.

A stream that sends before it reads, as a blocking `TlsStream` does, may find no room. It must
not wait for input then, since the peer may wait for the rest, and a timeout from its read would
say that nothing had come although nobody had looked. So the `WouldBlock` of a write to a
`TimedSocket` carries a mark, and `straumr_host::stream::without_waiting` lets the read look for input
with a transport that does not wait meanwhile. In there `WouldBlock` is said at once, of an attempt
that was made, or of a `write_until` whose time had passed before. A stream that passes that error on promises that its
own calls wait nowhere else, that its read looks for input before it says `WouldBlock`,
whatever output is stuck, and that every write and flush without room passes the error on. One that
cannot promise it always gives a bare `WouldBlock`. Over a
transport without the mark a timeout from a read of a blocking `TlsStream` can be one for want of room.

That one look is all that a read of TLS does, whose caller hears of the timeout and calls again. The
blocking WebSocket has the rest of its message itself and has to notice when there is room, for the
peer may say nothing until it has all of it. `straumr_host::stream::exchange` makes steps that write and read under the
same promise, and waits between them, with no stream in the way, for input or for room. The
transport says how with `TransportWaits::no_input`. The end is the first of those that its reads had when
they found nothing, whatever moves meanwhile, and behind it comes a last look for input alone, so that nothing
that came during a write is taken for silence. Nobody waits within a `without_waiting` that is
around the exchange. A transport that has the mark and does not say how to wait gives a timeout
after such a step. Without the mark the WebSocket waits for input alone.

A driver can have timers of its own, as the blocking WebSocket has, and a call that waits has to
return for them. It makes the call within a `straumr_host::stream::Operation`, whose `Bound` holds for this
thread. The transport, or `TransportWaits::read` and `write` for it, asks `TransportWaits::until` before it waits and gets the earlier of that end and its
own. If the bound was first, the `WouldBlock` carries a mark for that one use of it, also through a
`TlsStream`, and so does that of the read that a write without room leads to. Only the driver
that set the bound knows the mark. `Operation::cut` distinguishes expiry from news of lost
output without changing the operation. `Operation::resume` selects the saved transport,
direction and deadlines of the returned error once, beside those that the call was to go on with and no
transport took, as when TLS found no room for its output before it could read. The driver then makes the call again,
which has what was left of the transport's own timeout. So a timeout without the mark is the
transport's, and is the caller's to hear of. A transport that does not ask cannot be interrupted.

What ended a wait and whether anything may still be written are two questions. A write tries once more
at the end of its wait. But some bounds forbid that, because the driver has given up by then, and so
does a deadline that the call itself was given. After the first of those nothing more is
begun, whichever end the wait had: that is `Until::bar`, and the mark names the end. A read looks
once more in any case. A bound can leave out a timeout that is set on the transport, but not a deadline that
the call was given. A write or a flush that may not wait now, within a
`without_waiting` or an `exchange`, is attempted at once and knows only a deadline that it was itself
given, no bound and nothing kept from an earlier call. So whoever makes an exchange looks at its
own time before it offers output in it, as the blocking WebSocket does before each write.

A bound ends exactly when its driver meant if both go by the same time, which
`straumr_base::time::same_time` knows: they have the same clock, or two that keep the system's time. For any
other two clocks what is left is counted anew on that of the transport, and a wait can end late by as long
as the thread was held up meanwhile, but not early if both go on equally fast. So give the driver the very clock of the stream.

An upgraded stream of the blocking server asks while a session has it to itself, and so does the
stream of its `tls::Acceptor::accept`. A parked session
waits for no input, and its output has the time of its queue.
A bound can leave the transport's own timeout out, also one that has no end itself. A bound without
an end marks nothing, since nothing can have ended by it.

A transport can also end a read for a reason that has nothing to do with the peer, as that same
stream does once when its server stops. It says `straumr_host::stream::recalled`, a `TimedOut` with a mark
of its own, and says it before it looks for input, or a peer that never stops sending could keep
it back. So nobody may take it for silence, nor end the input over it after output was lost, nor send
anything before the caller has heard. The opening of a WebSocket tells of it before its own deadline and before a
failed write, though it has nothing to resume. Only a server that has refused a client already returns the refusal. The
blocking WebSocket returns it to its caller from
wherever it was reading, without a word to its timers, and finds what is due with its next read.

Polled code makes an interrupted call again too, but only so often in one poll. Then it wakes its
task and gives `Pending`, or a stream that is always interrupted would keep the timers of
that thread from running. The TLS and HTTP drivers and the openings of WebSockets count that
themselves. `straumr_host::stream::poll_again` does it with the first interruption, and `poll_stream` in
addition makes every other error final. Such a `Pending` is a yield, and whoever concludes something from
a stream that has nothing keeps the two apart. `TlsStream` does not report lost output after a yield
alone, as it does once there is nothing more to read, and an HTTP/1.1 connection sends its next request only after a read
that found nothing, or what lay there already would pass for the answer. It waits for such a read without a limit
of its own. Everything else has one. A search for the reason of a failed write has to end by itself. That of
`TlsStream` counts the reads that said
nothing and limits how often it yields during this search. The HTTP client and
the WebSockets have a time for their search instead, since one turn of a reactor is no promise that the news of an answer has come. A
WebSocket counts such reads only behind the end of that time. The HTTP client judges its
peer after so many steps, counted across polls, whatever the reads said, and also after a failed write.

`Poll` has no word for a yield, so it is said beside the result: `straumr_host::stream::come_again` marks the call that
runs in this thread, wakes the task and gives `Pending`, and whoever polls through `straumr_host::stream::ask` hears
`PutOff` in place of `Nothing`. `poll_again`, and so every socket of ours, and `TlsStream` say it, the latter also
when it has read much that gave no data yet. A mark in the thread, not a method of the stream, passes through any
number of layers, those of an application included that only hand calls on and know nothing of it. What is asked
is a single operation. So a stream that asks the one below says it again if it puts off its own caller, and what it
polls on the side has an `ask` of its own: output that `TlsStream` sends during a read says nothing of the
input. `ask` also knows when Tokio holds back a task that has used its share of a turn, but
only while the budget still shows it: not if `tokio::task::coop::cooperative` in between has given
the last of it back. Nor does it know of a task dump, which Tokio has only with `--cfg tokio_unstable` and its feature
`taskdump`. Tokio's sockets then give `Pending` before they look at the socket or the budget, and `ask` says
`Nothing` if there is budget left. So an HTTP/1.1 connection that is dumped just before its next request can take a response that lay
there for the answer, over TLS above all, which accepts the request before it has been written. A stream of
somebody else's that yields without a word, or is read in another task, is taken at its
`Pending`, as `Duplex` says. A WebSocket also asks again if such a stream woke its task within the call, which costs it no more than
another look. An asynchronous TLS stream reports close_notify after buffered
plaintext by default. Shutdown finishes any outstanding TLS 1.2 reply.
A pooled connection must keep this default. And `Nothing` is what the layers know at that moment. What
arrives between that read and the next request cannot be told from an answer by anybody.

Who ends the wait for input after output was lost is said in the same way. A peer can wait for what it will
never get, so an asynchronous `TlsStream` that finds no input then ends its reads after its search, and a
blocking one does not look.
But an answer can still come. The HTTP client and the WebSockets have a time of their own to wait for it, which is the same for
all, `straumr_host::stream::LAST_ANSWER_TIME`, whatever the failure was. Only what it runs from is theirs. The head of a response, a refusal and
the Close of a peer have it once. Only the body of a response has it again each time that it goes on, and each HTTP
exchange for itself. So they read through
`straumr_host::stream::ask_past_loss`. For as long as that one call runs, every `TlsStream` below keeps its `Pending`,
and says a loss beside whatever the read came to (`say_loss`), each time. No stream is left in another mode, and no
connector has to choose one. Only what the transport reported is said. A failure of TLS itself comes to the reader
as an error behind the data, through the layers in between, or that of a proxy would pass for one of the
origin. The reader takes the loss for a failed write before it does anything with data, an end, or a read that was put
off or interrupted: an upload that the loss has cut short has it as the cause, and the connection is not given to
anybody else. A read that failed for good says by its own error what it was: the loss, an alert that explains it, or
another failure of TLS. What a stream does on the side that has nothing
to do with the read, such as to call a waker, it does within `straumr_host::stream::apart`. A transport that polls another
connection in its `poll_read` and does not do so can have a loss there taken for one here.

Four things are so known to a call and not to its arguments: that it was put off, that output was lost, which transport may
not wait, and the bounds of whoever drives it. The thread carries them, and only for the work that
they were said for. `apart` takes all four away, and so does `straumr_base::ambient::foreign`, by which the crates call a waker, a clock, a logger or an
observer and drop what is somebody else's. A TLS engine has no transport, so every step of its protocol runs so, and its drop, with the signer, the certificate
verifier, the key log and the source of randomness that it asks, and so does the wait of an asynchronous handshake for the descriptor of a signer. Only the callback of
a blocking one (`TlsStream::new_awaiting`, `new_awaiting_on`) is a part of the call, since it uses the transport. So a logger with a `TimedSocket` of its own waits by the timeout of that
socket in the middle of a bounded read, and what was left for the call around it is there afterwards. In return nobody
may use the transport of the call around it in there: that would wait, although the call promised not to.
`straumr_base::ambient::within` tells the work apart, and the two lists that `stream` keeps, of bounds and of suspended transports, show
nobody an entry of another.

What a foreign stream does on the side within its own `read` or `write` is beyond this. Without an `apart` of its own it inherits the
bound. A trait of our own for blocking streams, with the bounds as an argument and the outcomes in its result, would not
change that, and was decided against. Layers that belong to others can stand between a driver and a TLS connection or a transport further down, and these
have `Read` and `Write` alone. The marks would have to stay for them, and the trait would be a second protocol that has to agree with the
first wherever one layer stands on the other.

A blocking read cannot say anything before it returns, and only its stream can end it. So a driver begins such a
search only over a stream that promises to keep to its `Bound`s, a `straumr_host::stream::BoundedIo`. That covers
writes and flushes too, since TLS may need them for a read. Nobody can infer the promise from a call that has kept to it: the
two directions of a stream can be two objects. As long as the driver knows of no loss it reads through `read_until_loss`, and a stream that
would wait although it has found one returns `news_of_loss`, a `WouldBlock` with a mark. TLS hands that on like any other,
where an error would be the end of the input to a layer above. The driver begins its time and makes the read
again through `read_past_loss`, with what was left of the timeout of the stream. Only if it was sending as well, in an
`exchange`, that is over with the loss, and the read behind it is a new one. A stream that keeps no such promise is not read once
its output is lost, or the known failure could be followed by a wait without end. A parked session of the server does not make it
either, though its reads never wait: nobody would call it again when the time is over.

A count that cannot be, of more bytes than the buffer had room for or than there were to write, is a broken promise of the stream
that said it and no word of its peer. Every layer refuses it before going by it, with one kind and one
payload: `InvalidInput` with a `straumr_base::BadCount`. `TlsStream` keeps it as the error of its
transport, and its text says that the stream was at fault. `consume_output` of the HTTP/2 engine returns the
`BadCount` to whoever calls it, and changes nothing.

This holds for the transport. A body that the application reads from, or a local file, is no stream in this sense.
If the reader of a request body reports such a count, that is `RequestBodyFailure::ImpossibleCount`, with the
`BadCount` of any other. It is typed and no `io::Error`, so it has no `InvalidInput`: the reader can also fail with the
count of a stream that it reads from itself, and that is an error of the reader's, `RequestBodyFailure::Reader`.

Within straumr-http a body has the client's own `Error` at every stage, in both directions. An `io::Error` is there only
where somebody else's code asks for one or gives one. An error of the application's reader becomes the source of a
`RequestBodyFailure::Reader` as it is, also if a response of this client gave it: it is about another request.
The failure of a response becomes an `io::Error` in its `AsyncRead` alone.

A stream that is polled waits with `Pending`, so a timeout that it returns itself, as the
system does of a connection that is dead, has ended it, for a read too. The sockets of
straumr-http and the drivers of straumr-ws report it as above. So it is no limit of ours
that has passed, and `is_timeout()` is false for it, in straumr-http and in straumr-ws.

This is about calls on a stream and not about what an application sends with them. A
WebSocket message whose sending timed out may have been accepted. `flush` goes on with it,
and a second `send` can be a second message.

`TlsStream` keeps the first failure of each direction and repeats it. A failed read of the
transport ends reads only, a failure of TLS both. Data that was authenticated before a
failure comes first on an open stream. During construction one read may complete the
handshake, deliver application data and then fail. Construction then returns the error
and drops the buffered data along with the connection. A reader that has failed never turns into a clean end.

Readers of a body are not streams in this sense, and once failed they stay so. A response
in straumr-http never says `TimedOut`. The server's request body does, and its payload, a
`BodyError`, says that it is over.

## TLS

The TLS constructors return `StreamError`. Its `origin()` and the I/O projection's
`StreamFailure::of` classify the immediate layer. Transport failures retain the
original under `transport_error`, including errors with a system code.
`StreamFailure::Truncated` means EOF without an authenticated end.
An `io::Error` from anywhere else can hold any TLS error and proves nothing. `tls::Error::into_io` makes these
errors, for a stream and for whoever drives a `Connection`. There is no `From` for it, since a `?` would make one
unnoticed.

The kind of such an `io::Error` is chosen nowhere else, and goes by `tls::Error::class` in straumr-tls, which
the ureq connector goes by too. The alert is chosen beside the `TlsFailure`, in one table in straumr-tls, and
goes together with the class: a `Local` failure always has `internal_error`, whether an invariant broke, a signer
failed or the application misused the API, so no alert blames the peer for this side. `Truncated` is an end that nobody had announced (`UnexpectedEof`). `Peer` is what
did not work out with this peer (`InvalidData`), and `Local` what this side could not do (`Other`), so
"could not check" is not "refused" here either. The class says what the failure is evidence of and not who has
to change something: a refusal that a server hears of is `Peer` to it, though its own certificate may be at fault.
A kind does not say whether the stream goes on: the TLS error of a write that was refused alone can be the same as that of a
stream that has failed.

ureq passes on what its transport says, but takes some kinds of `io::Error` for the end of a
body and rewraps others. So the connector for it gives a failure of TLS or of the connection
under it, at whatever moment, in a type that ureq does not look into, and `UreqFailure` reads
that. Only a timeout goes back as ureq's own, unless ureq would go on after it on a stream that is
over. An `io::Error` without the mark is nobody's: it can come from the reader of a request body.
An I/O error of the lookup, and what the system says to a dial or while a proxy is asked for
the way, are marked only where the connector makes the agent itself.

An HTTP error keeps the `tls::Error` and its `TlsPeer` beside its source, and `tls()` gives
both, also on the errors of straumr-proxy and on the dial errors of straumr-ws. `None` means
that it is not known. The client that fetches a PAC script runs that TLS and calls the server its
origin. straumr-proxy passes the error on as that of `TlsPeer::PacServer`, since to the request
that needed the script it is neither the origin nor a proxy. The diagnostics have both views, each with the connection
that it is about. The `purpose` of a `ClientConnection` says whose client dialled it. It is settled with the client, so
no request and no connector can change it, and it is given out together with the number. A login provider, a body's reader or a TLS factory can fail with the
TLS error of another connection, which is why nothing searches for one.

A connection cannot fail over its configuration. The constructors of identities, trust and limits
have their own errors. Installing a staple returns `StapleError`, checking an ALPN offer
`AlpnError` and constructing the ureq connector `ConnectorError`. A server replacing its
protocols checks each name (`InvalidAlpnName`). A client takes an already checked offer
and checks the HTTP/2 baseline (`Http2Baseline`). The builder reports deferred input errors
and combinations of policy, identity, trust and effective versions through `ConfigError`. So roots that hold no
certificate are refused where they are handed over, and not by the first peer, whom that would
blame. Whoever has settings and no roots yet can have the settings checked, and gets no
configuration. What is left for
`Connection::client` is a failure of the entropy source, since a missing server name is refused where the
configuration is bound to its server (`ConfigError::NameRequired`), and
`Connection::server` cannot fail.

An alert is all that a peer says, and nobody guesses the reason behind it. Whoever finds
that two ends have nothing in common, which is always the server, says in what
(`NothingInCommon`). A client that is turned away before the server's hello returns
`OfferRefused`: the alert, what was offered, and what a retry had asked for. After the hello
it is `AlertReceived`. Which of the two is decided by the engine having settled on a suite,
after it has dealt with the alert, so nothing in the engines depends on it. `peer_alert()`
answers for both, and is what to ask whose doing the end was. An alert that came in
plaintext, as a client's can until the server opens a record under its handshake key, is not
authenticated.

A driver over a stream of the caller's may have to ask that too without knowing whose TLS it is.
If the request of a WebSocket cannot be written, an alert that can still be read counts and not the
broken pipe, and straumr-ws does not depend on straumr-tls for that. So these two errors have a
`straumr_base::SaidByPeer` as their source, which names the type that it speaks for. It
counts only on an error of that very type, and only if that is the payload of the `io::Error`.
A type names itself and no other, so whatever passes the source of such an error on, as an
`io::Error` around one does, is of another type and does not count. An application that has a signer or a verifier fail with it can only hand in a reference.
So this answers as `tls::Error::of` and `peer_alert()` do, and is no search. The mark proves no
more than that the type says so: one may name itself only for the peer of the stream that returns it.

A refused certificate is one variant, `Error::Certificate`, whatever refused it. Its
reason, its position in the chain and its alert are settled where the fault is found.
A signature that does not verify is one reason. The `x509::Error` behind it has what the verification
found, also that the signature could not be decoded, where the algorithm tells that apart. That holds for certificates, for OCSP responses and for the
certificates of their responders. A system or another verifier may give no cause.
Positions are evidence from one attempted path. Without a time nothing can be judged, by this crate or by the system, and both give
`NoVerificationTime` before they look at the certificate. A verifier that could not check gives
`VerifierUnavailable`, which is no certificate error and is sent as `internal_error`. The
alert alone does not tell the two apart: a refusal that chose a closure alert is sent as
`internal_error` too, and stays a refusal.

The asynchronous driver does blocking work on threads of its own. What goes wrong with these is
`Error::Worker`, a failure of this side, and neither the transport's nor the signer's: no thread was free or
could be started, or one ended without its result. The exception is a check that is refused for a limit, which stays a
`VerifierUnavailable`, since to its caller that is one more verifier that could not check. An error of the wait
itself, on the descriptor of the signer, is `SignerFailed`.

`TlsWorkerFault::of` recognises a full crew by `SignerWaits` or a `VerifierLimit` that is the
direct source of `VerifierUnavailable`. Every other `Worker` is a failure to get the result.
`straumr_dial::TlsFault` gives the same judgement to the proxy and to the client. Both worker
faults are local, whatever the peer. So are the other failures that `tls::Error::class` calls
local, including a verifier that could not check for a reason of its own. The peer still
identifies the TLS stream in diagnostics. An earlier driver panic and a failed wait
are local too. A bare I/O kind proves none of these.

`StreamFailure::Closed` means local shutdown. A TLS 1.2 peer can also end our
write side with close_notify. If it did so before we asked to close, a write
gives `StreamFailure::PeerClosed` even after the reply or a change of driver.
This counts as transport loss. The ordinary replay rules apply, and an HTTPS
proxy that has already answered still rules out the next route. A local TLS
failure cannot itself trigger replay.

The server reports an earlier TLS driver panic as `FailureCause::Internal`
even during shutdown. A wait can end for a timeout or a stop. An accept hook
owns its local shutdown and its wait callback. The ureq connector gives
`UreqFailure::LocalDriver` for local shutdown, an earlier panic or a failed
wait, and `Connection` for a write cut off by the peer's close_notify.

Before a dial, `TlsSetupError::fault` distinguishes failures of this host from policy
and factory failures. Conversion of a factory failure to I/O keeps the setup error
as the payload of `InvalidInput`. The factory's original I/O error is its source,
since even a certificate refusal there belongs to another connection.
A shortage of descriptors, buffers or memory stops the
installed root load immediately, even after a usable root or an earlier read
failure. The loader keeps the system error in `LoadStop::Exhausted` and dial
recognises that local failure through `RootsError::shortage`. Only a load that
reaches the end without usable roots can select the first read failure as its
reason. Other root source failures belong to the policy. Only a refusal from the queue for a root load establishes capacity.
An operating system error starting that worker can have the same I/O kind. A failure creating
the session retains the intended peer and TLS error.
A timeout can carry the same evidence without changing its kind.

What a peer did against TLS is `Error::Protocol`, and its `ProtocolFault` is the rule that it broke, with the
message and the field where the rule holds for several. The alert goes by the rule, in one
exhaustive match, so nothing is refused without a reason and no rule has two alerts. A reason claims only what the
check has established: a list that is not the same as before was changed, whatever the change was. If several rules are broken,
the order of the checks decides which one is told, and that order is part of the behaviour, since the
alert depends on it. The reader of a message gets the place from its caller and puts it into the error once.
What no peer can bring about, because an earlier check rules it out, is an `InternalFault`. Versions that do not meet break no rule for the
most part, and are `UnsupportedVersion` with a `VersionFault`.

What is wrong with an X.509 structure is `x509::Error::Malformed`, and its `Fault` names the field
and the rule. Whoever reads the field names it, and nobody renames it on the way, so a question about one field of a
certificate can fail over another that is read before it. `x509::Error::Der` has a failure of the DER reader. Rules
of DER that the reader of a structure checks itself, such as a default that is spelled out, are a `Fault`. So is a rule
that straumr-crypto finds broken in the parameters of a key or a signature: it says which one, and straumr-pki adds
whose parameters they are. What this
crate only does not read has variants of its own. That a critical extension cannot be processed is no
fault of the structure at all: the certificate is read, and whoever relies on it refuses it for the role that it has,
as an `UnsupportedExtension`. That goes for an extension that nobody here knows and for one with something in it that
nobody here knows, such as a policy qualifier or an `otherName`. The reader only notes it. `UnsupportedName` is for a
name that a reader has to return or compare and cannot.

In a key file, `der::Error::At` names the failed rule, the expected tag where there is one and
the zero-based start of the element in the DER input. A nested key keeps the outer coordinates.
A bare INTEGER body starts at zero. A decrypted key has no position in the encrypted input.
The reader reports a broken encrypted inner envelope as a decryption failure.

Unknown public key algorithms and unknown named curves have distinct errors in crypto and X.509.
Their `UnknownOid` retains the binary identifier for explicit inspection with `oid()`. Neither
formatter prints it. The copy sent to observers keeps the distinction and omits the identifier.

Text that should be PEM fails with a `PemError` of straumr-crypto, whoever reads it. A sound block of
another kind is nobody's damage, and `OtherLabel` has its label only if it is one that the crate knows, since any other
is a text of the input. `der::Error::Pem` passes that error on and is no layer of its own. All readers go by the same
blocks, those of `der::pem_blocks`: a damaged boundary never lets a block be read, and is told to
every reader that it concerns, so that none takes one key where there may be two or a chain that
lacks a certificate.

## Limits and time

`straumr_dial::ConnectError` classifies the failure at the connector boundary.
HTTP converts its kind and diagnostic exhaustively and attaches the same cause.
WebSocket keeps the connection error until the upgrade. A failure of the stream
during the upgrade carries the original I/O error in `UpgradeIo`. Proxy failures
retain the route and the typed handshake error, including the SOCKS reply.

The HTTP client and server each select HTTP/2 with their own `h2` feature.
Cargo can enable it in the core through another dependency. The shared
`LimitKind` vocabulary stays the same in either build.

`Limit` and `PoolFull` name the limit that was reached, after its setting where it has one.
In straumr-http-core that is an `OverLimit`, for both versions of HTTP. It is made by the limits
that were in effect, and has the setting (`LimitKind`), its number and the status of a refusal. Its text
for the peer has neither the setting nor the number. `HttpRule` and `Rejection` pass it on, and the
server keeps it apart from `Malformed`. What the caller did is no limit of
the peer's: a slice with too few places for the fields is `ParseError::FewSlots`, and input
without the bytes that a decoder told the caller to keep is `ParseError::ShortInput`. A setting that is out of
range is refused with an `InvalidLimit` and never changed in silence.
A few are fixed, and a server can lower the number of streams.
In straumr-tls it is `tls::Error::Limit`, and `TlsLimit` names the bound. What a peer did to reach one of ours need not be
forbidden, so it is never called a malformed message. A full output queue has a variant of its own, since
the same call can be made again. Too many certificates are a reason to refuse the certificate. A connect timeout is shared with
the requests that wait for the same dial only if the connector says that the limit was its
own (`ConnectLimit::Connector`). Otherwise it is about the time of one request, and the others
dial themselves. No failure is shared with a request that came after a change of network if the dial
began before that, and a request goes by the newest dial that it can share. A total timeout is never shared. A failure that it came with is its source,
except a connect timeout about the very same end, which becomes the total timeout itself.

A timeout of straumr-proxy names the last step that began in time, whose limit it was, and
whether only this route's share of it was over. None of the three decides about the
next route or about holding silence against a proxy. What was waited for and how far the proxy had
answered decide about both, and about the second also how long it was waited for: a limit can be
nearly over before the proxy is asked, whoever's it is. After a target was asked for, silence can
be the origin's. It counts only if another proxy then opens that target in less time, and for that
target alone.

The end of a route's share is no failure. It lets the next route begin beside one that was only
silent, for which it is judged as a timeout would be. What decides is how an attempt ends: the first to
open is used, and a proxy that begins to answer after its share stops nobody by that alone. A route
that was given up then has failed with a timeout of its share. One that still had its share is in no
list of failures.

That a route has no form for the address of the target, as SOCKS 4 has none for IPv6, is neither a
failure of its proxy nor a refusal. It is found before the proxy is dialled, the next route is
tried, and nothing is held against the proxy.

What is remembered of a proxy orders the routes. It never decides about one, since it can be wrong.
A final failure ends the search for the routes behind it in the resolver's order. A route before
it that was passed over is still tried, or goes on if its share is not over, and the failure is what is told if that one neither opens
the connection nor fails for good itself, for which a timeout does not count.

## What may be repeated

`unprocessed()` is true if the request could not be made, if nothing of it was sent, or if an HTTP/2 server gave its
word that it did nothing with it. It is never true after a response of any kind, an interim
one and a redirect included. It speaks of the HTTP request only: not of a `CONNECT` or a
login before it, of what reading its body did, or of whether that can be read again.

The record behind it is written before a failure is told and before code of others runs that
can fail, under one lock, so that no two moments mix. What is uncertain counts as
`MaybeSent`. That includes an HTTP/2 request that is over for its caller while its head waits
behind other bytes, since the head can still go out. The record says `NotSent` once the
connection has ended without it, however it ended. A failed write is the exception: the
transport may have taken what it was given. An error that was made before keeps what it says.
After a redirect `dispatch()` is the furthest that any request of the call came,
and at least `MaybeSent`. A dial that failed for several requests says nothing of any of them.

Under `Replay::StaleConnection` the client can try each request once more within the same
total timeout, including each redirect it follows. The connection must have come from the pool.
Only a byte source can be replayed. This also applies when a redirect preserves
the body. Checking that a zero-length reader is empty still consumes the reader. The failure must be `ConnectionClosed`, `Transport`,
`Truncated`, `GoAway` or `PingTimeout`. Even part of an answer to this request rules it out.
The method must be idempotent or the attempt known to be unprocessed. That last fact comes
from the record of this attempt alone. After a redirect the call as a whole has already
had an answer, even if the latest request never began. A request that never began on a
connection that is gone gets `ConnectionClosed` whatever ended it for the others.
The new connection has to have come into the pool after the old one was lost. That
moment is recorded with the connection, so all who lose it together have the same one, and
a connection that one of them has opened is new enough for the others.

The failure of the first attempt is not dropped. `lost_attempts()` has it, on the response and
on a later error, with the evidence of that attempt alone. The later error speaks for all: its
`dispatch()` is the furthest, and it is `unprocessed()` only if every attempt was. Its kind,
origin, stream and connection are those of the last.

`dispatch()` and `unprocessed()` speak of one request, or of one call to send with its
redirects. That a later request of the same operation could not be made says nothing of an
earlier one. Every error from making or sending a request and from its response has a
`dispatch()`. `None` establishes
neither that something was sent nor that nothing was. What a cause says of its request
belongs to that cause. So an `io::Error` becomes the client's own error again only if its
payload is one that a response gave as a reader, which `Response` marks where it makes one.
Any other becomes `Io` and keeps the original as its source, also if there is an error of the
client in it: a writer that failed over a request of its own would otherwise pass that off as
the failure of the answered one. The mark is that of a response and not of this one. If the
writer passes on what another response gave it as a reader, or puts that payload into an
`io::Error` of its own, `?` gives the error of that one,
which names its own origin. Whoever has to know which side failed reads with `chunk_into`,
whose error is typed, and writes by itself.

Over SFTP, `Unconfirmed` and `CommitUnknown` say that a change was asked for and not
answered. `CommitUnknown` also says that two answers contradict each other: the server
refused the rename, and then did not find the temporary file it had confirmed when asked to
remove it. A refusal alone counts, on the server's word. What decides whether something was
asked for is the last byte: a request that was not handed over in full cannot have been acted
on, and answers that arrived before the end of the session count. What
became of a call that was dropped is told by `take_dropped_changes`. An entry
that can still get its answer stays there after that, and `close` fails with `Unsettled` as long as something is
recorded that somebody has to know: a change not known to be made, an atomic upload that was
neither published nor undone, or entries that were let go. The close of a file that was
dropped while open for writing has an entry too, since a server may store the last of the
data only then. It goes once the server has accepted the close: nobody asked for an answer,
and the ordinary case must neither push out other entries nor make `close` fail. A file
that is still held when `close` makes up its account is not in it. Several
closes can be in flight together. At shutdown the client applies all available
answers, then checks each remaining ticket against the last byte handed over. The data of an upload has no
entry, since its checkpoint is the account, and neither have the temporary files of an atomic
one, which `interrupted_upload` tells of. What is said of an atomic upload that is still to
be cleaned up is provisional, and a refused rename can still turn out to be unknown.

A refused proxy login is remembered for the credentials it was made with. The proxy's
answer counts only if it answers a proof of them. A provider that says the login was denied is
remembered too, if it uses them, and one that fails otherwise is not. A Digest login is also
over if the proxy calls a renewed nonce stale. That says less than a refusal, so a success
that is under way lifts it. `AuthenticationRejected { remembered }` distinguishes a fresh
password refusal from a remembered one. `HeaderRejected` and `ExchangeRejected` leave
the password alone. For `LoginDenied`, the selected identity says whether the denial
blocks that password.

## The server

The cause of a failure is decided at the operation and travels beside the error, with no
conversion from `io::Error`, so that no `?` decides it. Going by the kind of an error would
blame the client for the application's database. What a handler returns is the application's
failure, unless it is directly the `BodyError` of the request. The callback
response comes from `ReceiveError::response`. Web readers wrap the same
failure in `BodyError::Receive`, retaining the underlying I/O error.
In the web layer,
`BodyError::response` adds the coding field on a 415 for an unsupported
coding. The web layer retains the original I/O error
and exposes its direct payload through `HandlerError::of` and
`Reply::handler_error`. The decision in `Reply::outcome()` records the original answer,
failure, timeout or refusal. A later refusal, a spoiled response and an upload
failure can each accompany it. Reports keep handler, upload and response
failures in that order.

A driver that serves one connection returns what ended it as a `ConnectionError`. What goes
wrong besides, and everything in a listener, goes to one `EventSink`. Its channel never waits
for the receiver: an event without room is dropped and counted. A request holds the channel
weakly, and work that may outlive its connection strongly. So do the listener and whoever watches the
poller until each has nothing more to say. The process-wide diagnostics hear all of it as well, in
short. Of a peer that got a place, and of a TLS handshake that was done in time, only they do, since those would
take the room of the failures.
Who has a place, whom to let in, evict or turn away, and how a server ends, is decided once for every
server, in `admission`. A blocking and a Tokio server differ in how they wait, start a connection and reach
it. Whoever stops a server leaves word of it with the state of the stop, and only the run of the server tells
it: a thread that stops the server may get no further before the server has ended. A listener that cannot recover is
retired and told of as `AcceptFailed`, while the others go on. Only if it was the last one, or
could not be made ready, does that end the server, as a `ListenerError`: it names the listener and what that
could not do, and has the system's own error, with its code, as its source. A failure of the
wait for all listeners is nobody's in particular and stays the system's error. A stop from before the server
serves is found as the run begins: there it becomes the outcome of the run, a shutdown a clean one and an abort a
forced one, and is told once. A server that had begun to
serve has drained its connections by the time it returns either of them. So both go into a `ServeFailure` with
the `DrainReport` (`Term::finish`, for every driver), since the event that has the same is best effort. An
error from before that is returned as it is.

What accept says concerns the listener, the host or a single peer (`accept_failure` in `admission/door.rs`).
Only a shortage of the host and what nobody can name pause the listener. A peer that gives up while
it waits to be accepted must not slow down those behind it.

A client that is found gone while the server closes the connection is no failure
(`failure::goodbye`), by the kind of the error, which is all that the system or a stream of
the application's says. By then the server had handed over all that it had to say. That the system
took it never meant that it would arrive, and the same departure a moment later leaves no trace
at all. This holds for the end of the output and for the input that is discarded behind it, on
every driver, and for HTTP/2 once the connection or the client's input has ended and nothing is
owed (`Conn::parting`). A client that is gone before the server has seen that end is
a failure. Everything else that goes wrong with a goodbye is told in `Phase::Linger`: a
timeout, also one that has ended the stream and goes by the kind of an aborted connection, a verdict
of TLS, or any other error of the system. The exceptions are the time of the connection, which has a
phase of its own, a stop or an eviction, which excuses all of it, and what `Conn::excused` says of
HTTP/2: a connection whose end was told does not fail a second time as it closes, for one. What
becomes of the end of the output and of the input behind it is decided in one place for every
driver (`goodbye::close`).

One goodbye is a part of a reply: that behind a body of unknown
length to HTTP/1.0, which nothing but the end of the connection completes. `ServerConn` says so
with `CloseReason::UntilClose`. That end has the time of a write, and if it fails, the reply has
failed, in `Phase::Response`, also over a client that left and also during a stop. What counts
is what the stream says of its close. With TLS the end is the `close_notify`, so once the
system has that, a socket that is not connected any more is as good as shut. Tokio's own
`TcpStream` says the same of plain TCP, where the blocking servers have the error and tell it.

A setting that cannot be used is an `InvalidSetting`, with one variant for each reason, whether
it is found by a `validate`, before binding, when serving or in a driver of one connection. It is
the direct payload of the `io::Error` there, and the cause is the application.
The TLS acceptor distinguishes `AcceptorError::Setting` from `Config` and
`ManualSigner`. Conversion to `io::Error` puts the inner error directly in
the payload in all three cases. A failed replacement carries the same
`AcceptorError` in `ReplaceError::Invalid`.

What a handshake has settled is no setting. A driver speaks only what its own configuration let the
handshake offer, so the two cannot disagree. What comes from outside is held to that where it comes in,
and is an `OpeningError` of the application: the selection of a foreign handshake, a stream that says it
settled on what the driver does not speak, and an opening of another connection. If our own side of TLS
selects what it did not offer, that is a fault of this server's, `FailureCause::Internal`, on every listener and in
a hook. For the client the same is an error of the connection, since there the peer selects.

That there is no room for a request is no failure, so it is never a `FailureCause`. Whoever
finds that out, the workers, a `Concurrency` or the HTTP/2 connection, only says so in its result.
In the web layer the 503 for it is made in one place (`From<Refusal> for Reply`), which keeps the reason on
the reply. `Refusal::of` and the handler view share the direct payload check, and an upload that found no thread
(`BodyError::NoThread`) is one too. `Next::run` tells the listener, before a layer can put something else in its place, and
the driver does where a body has no worker by the time its head should go out. Both go by the state
of the request that the driver has made (`Reports::claim_refusal`), so that a request is told
once and with the first reason, whatever layers do about it, and one that no driver has made not
at all. A refused stream never becomes a request, and is told by its connection. That the
system gives no thread is told by the pool that wanted it, once for each time that this begins, and
apart from the requests that it costs an answer.

A driver can answer a slow request with 408 only when its own wait runs out.
It carries the budget that expired in `Halt::Budget`. The head reader checks which
wait ended and whether a request has begun. The upload reader knows which limit
ended the body. The server calling back a wait, the connection ending and the
stream failing each have their own variant. Sharing a failure preserves that
distinction. An application can return an error from another connection through
its stream, even a `TimedOut` from the server itself. That error tells the driver
only that the transfer failed.

The reply to a failed upload belongs to that upload. Each
layer settles the status by the upload of the request it passed on, and the server once more
by the original one. A reply that already answers another failed upload does not count as the
answer to this one.

On HTTP/2 a request can fail and leave its connection in peace. That is reported in the same
way, by the connection, with the phase that the request was in. Only the connection knows why a
stream has ended, so it alone tells, and the work on the request, which learns of it by an error
too, keeps silent. What the protocol calls the client's fault is an `Http2Error`: of a request
the application never saw, of one that it has, or of the whole connection. A client may
cancel a request, so that is `Cancelled`, and the error beside it is the `ResetCause::Peer`
with the client's code. Too many of either for the responses completed are no fault of the
connection: it takes no more requests, finishes those it has and says so once
(`Http2Error::ResetsSpent`), beside what is told of each request.

Whatever ends a connection or a stream under a body that is still read is told to the
reader as well, and it is the same error (`Failed::shared`). The exception is a fault of this
server's own that has it lose track of the upload: the reader gets `BodyError::Receive(ReceiveError::Invariant)`. If that
fault ends the exchange, and no panic comes first, the listener hears of it as `Internal` and the
workers of the reply get the underlying error. An HTTP/2 upload that had
arrived in full has not failed then. If the work on its request goes on, the rest of it can
still be read. If there is no room to keep that, a reset is what a read of it finds, and only a read of it makes this a failed upload: a
handler that never asks for it has none. If the work is dropped, the rest goes too, and a synchronous reader
that is left hears why. Whoever had read all of the body has lost nothing in any case. The driver can also be dropped in the middle, with a
synchronous reader left on another thread. If the time of the connection or of the drain is
up, that is recorded before, and without a reason it was an abort. The guard that is dropped
first passes this on (`Cut`), as an error of its own with the same `Cancelled`. So does an HTTP/2
connection whose time is up, to work that had lost its stream before.

A worker that writes the body of a reply finds out that its reader has gone, and gets the
error that ended the exchange as well. That is told before the reader is dropped, and
settled with that: a worker whose reader the application had dropped before has lost nothing
with the connection, and gets a bare `BrokenPipe`, which says that nobody reads and nothing
of the client. So does one behind a panic, which is none of the connection's ends. A reader
that fails under a driver, or a filter around it, is kept until the driver has told why. That holds
through layers which take the body out with `into_reader` and give that very reader to `stream` or
`sse`. In the hands of the application a failed one lets go of its worker at once, untold: nothing
has ended over it yet. A synchronous source that runs on a worker or through filters is dropped where
it has run, with all that it reads from, before its own outcome is told, and
wrapped in anything a reader that was taken out is one of the application's. A worker that
`into_reader` starts for a reply that no app has had belongs to no exchange and is told nothing. If this
side breaks a reply off, because its source was silent or had another length, only the
workers that write for the same request by then get the error. If there are none left, the
listener gets the original and no copy of it.

A failed upload is reported once, by whoever is the first to know that the handler has
returned or will not: the driver behind a reply, the guard over a handler that was dropped or has
panicked, or the end of the HTTP/2 stream. This comes before the panic or the end, unless a
connection and the work on its request find out at the same time. An upload that the client cut short by leaving is not
told beside a connection or stream that has ended over just that.

Nobody is dropped only because the server ends while it is parked. After the cut
`web::blocking::Server` runs each parked connection a last time, so it finds the end
itself and reports by the usual way: the first failure of its output or the error of its session
comes before the cut. A guard (`Ending`) reports what is dropped all the same, and knows of the
cut alone.

A parked session has one failure at most, the first in this table that applies. Nothing
tells of the others.

| What happened | What is reported |
|---|---|
| The session returned an error of its own, also if its output failed before or after that | that error, as the application's |
| The session returned an error that only passes on the failure of its output | the failure of the output |
| The output failed, whatever the session made of it: ignored it, asked to wait or closed | the failure of the output, and the session is not called again |
| Neither, and the time of the connection or the server's drain is up | the `Cancelled` that says which |

When the HTTP/2 engine resets an open stream for a peer fault, `ResetCause::Local`
keeps the `StreamError` that decided the wire code. A frame error or a rejected field
section stays in its source chain. This includes request trailers, which can fail
after the application has the request. For an admitted stream a refused section produces one
`Event::Reset`. straumr-http takes the `Rejection` from `StreamError::Fields` as the
source of its error. Malformed sections get `PROTOCOL_ERROR` and local limits get
`CANCEL`. A server reports `Event::Rejected` only for a request it never admitted.
An oversized head admitted for a refusal response still arrives as `Event::Request`.

A `GOAWAY` resets only the streams that it leaves out. What ends another one after it, an
orderly close, a reset, a failed write or a timeout, has its own kind and its own source, and
nobody can say that it came of the `GOAWAY`. So that is a fact beside them, as the origin is:
`straumr_http::Error::peer_goaway` has the last one that the client knew of when the request was
done with the connection, also for one that had not begun. It comes from the record of that
exchange, so no error from elsewhere brings one. A `GOAWAY` that raises the last stream is a
fault of the peer and does not count. `Display` adds the code for the kinds that say that
the connection has ended, since no cause has it.

## `Debug`

`Debug` ends up in the panic messages of people who never saw the URL in it. It prints a
source in full only if its type promises to follow rule 6 all the way down, and an `io::Error` if it has
no payload. Of any other it shows at most the `io::ErrorKind`.
`source()` always has the original.

One type is this rule for all crates, `straumr_base::Shown`, and no `Debug` prints a source
past it. It looks into an `io::Error`, and shows any other error by its own `Debug` if its type is
`straumr_base::QuotesNobody`. The type says that where it is defined, so every crate shows it, whether or not it
has heard of the crate that made it, and there is no list. An error of an application can say it too, and a connector's
does if it is to be seen in the errors of the clients. That takes the trait and `quotes_nobody!()` in the impl of `Error`. Nobody can say it for the type of another crate. A type that keeps an error of
anybody's shows it by `Shown` in a `Debug` of its own and makes the promise as well. The one type that does not
make it is `straumr_sftp::Error`, which quotes paths and servers.

The promise is found through `dyn Error` by `cause()`, a deprecated method of the standard trait that a type can still
answer itself. `source()` is taken by the cause, and what a report provider can ask for is not stable.
The mark that it gives names its type and counts for an error of that type alone, since many errors pass on
what the one within says. To make a mark takes the promise of that very type. Else an error that somebody hands
to `straumr_sftp::Error` as its cause could speak for that one, and its paths would be printed.
So `Shown` calls `cause()`, and with it `source()`, on errors that it does not know, and never `Debug` or `Display`.

Sixteen errors are shown within each other, however many types with a `Debug` of their own are in between:
the count is kept for the thread. A type of ours that can hold itself, as `CertificateReason` can, shows the inner one by `Shown` for that.

In straumr-server a list says what becomes of a type if two sides get the error, such as
the report of a connection and the reader of its body (`copied_types!` in `failure.rs`). One that is in it,
and one of the two wrappers that share their original, `Kept` and the `Failure` of an outbox, is the direct payload for both. Any other is the source of what one side gets, so nobody may look
for it there as a payload. What the socket said is found through that, and through one TLS stream, by
`time::said`.

Requests, responses and heads show no header values, targets with their queries or
bodies, only names or lengths of them. An authority of straumr-http-core shows no host.

Certificates, requests for one, CRLs and OCSP responses of straumr-pki show the length of
their DER and none of it, and a name shows which attributes it has and not their values.
The identifier of an unsupported extension is not printed either:
`UnsupportedExtension` gives it to whoever asks. Any event can end up in a log line, so
`straumr_pki::CertificateRejection` leaves it out as well.

## Decided against

- **A verdict on retrying**, as a kind or a method. "Not sent" and "refused unprocessed"
  ask for the same action, and whether a second try is wanted depends on what only the
  caller knows. No request or operation of the application is made again unless the
  caller asked for it beforehand, as with `Replay`. Other routes and further connections for
  a login come before it.
- **Finding the TLS error by a search through the chain.** It finds that of another
  connection.
- **A list of the types whose `Debug` may be shown**, in each crate. A type that was forgotten lost its text
  and nobody noticed, and what was shown depended on which crate asked.
- **A word of whoever attaches a cause that its `Debug` may be shown.** That is for the type to say.
- **The origin in the messages of straumr-http.** No error of the network crates has a
  host in its `Display`. `origin()` has it.
- **A `From` from `straumr_proxy::ConnectError` to `straumr_proxy::ConnectFailure`.** With it, `?`
  would drop the routes tried before. `into_error` does it for whoever means to.
- **A callback for the server's failures.** It would run the application's code where
  connections are accepted.

## What holds it

`tests/family/errors.rs` in straumr-family-tests sends the same failures through the direct
connector, the proxy adapter and the WebSocket dialler, and pins kind, stage, evidence and
cause. It reads every chain for text that is repeated or that quotes the URL, and has a TLS
factory whose own words may be nowhere but in its error, and in a chain that is printed whole. And it puts an error that panics
when it is asked for its text into the errors that a caller can make around an I/O error, at several
depths, and prints them.

That its `Debug` quotes nobody is said there too: `straumr_base::quotes_nobody!()` is the first thing in the impl. It does
not compile without `impl QuotesNobody` for the type. The rule `error-impl-says-whom-it-quotes`
in `brokkr.toml` finds an impl that does not begin so and does not say in a comment whom the type quotes. No rule reads the `Debug`
itself, nor an `impl QuotesNobody` that was left beside such a comment.

That an error can cross threads is said where it becomes one, and there is no list to add it to: `impl Error
for X where Self: Send + Sync + 'static`. The compiler refuses that for a type that does not hold
to it, in every build that has the type. The rule `error-impl-says-its-bounds` in `brokkr.toml` finds an
impl without the clause. It goes by text, so it knows neither an alias of the trait whose name does not end in
`Error` nor an impl that a macro writes with the trait as its argument. For a type with
parameters the clause would only make the impl conditional. Such a one says in its marker what the bounds
rest on, and an assertion beside it can prove them for every parameter that qualifies.
