# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong. Scattered decisions
are in `consolidations.md`; many of the moves below are the home those entries
ask for, and they say so.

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

## Server

## STR-330 - A layer cannot wrap a reply's body without starting it

`Reply::into_reader` in `straumr-server/src/web/reply.rs` is the only way for a
layer to put something around a body, and it starts a synchronous one there and
then. So a producer runs for a HEAD request, for a head that the driver then
refuses, and for a reply that an outer layer throws away, all of which the
driver itself avoids, and a synchronous layer holds one place under
`App::max_workers` while its body needs a second. The layer also has to build the
head again. Move: a lazy `Reply::map_body` over the deferred start that `compress`
already uses (`Source::Transform`), with `compress` as its first user. To settle:
what it does with a buffered reply (one that answers a failed upload has to stay
buffered, and a 204 has no body), when a known length survives, how the check of
a body declared empty goes through it, and whether the blocking server can still
run a wrapped synchronous source in place. From reading, not run.

## STR-300 - A parked session waits for a peer that takes no output

A session of `web::blocking::Server` that is parked costs no thread, but one
that has to send does until the peer takes it, for as long as the write timeout
says. Under TLS that includes a read, which may have to answer a key update. The
poller watches for input only, so output that finds no room cannot wait there,
and a session's expired write ends its connection for the same reason. A few
peers that stop reading hold as many threads for ten seconds each by default.
Move: the stream keeps what it could not send, and the poller watches for room
as well. The asynchronous TLS stream in `straumr-tls` keeps its place in a
record already, the blocking one does not. From reading, not run.

---

## HTTP

## STR-320 - A PAC fetch gets the time again that passed before its request

`fetch` in `straumr-proxy/src/pac/script.rs` hands what is left of its cutoff to
an HTTP client as a duration, and `Client::send` starts that from a new reading.
A worker held up in between by longer than was left fetches past the cutoff, and
what comes of it is kept for every caller. The clock is the same one, so only
the time in between is granted twice. Move: a `Request` can carry a `Cutoff`
that ends it beside its timeout, and the fetch passes its own on. From reading,
not run.

## STR-350 - The empty lines before a request travel with its head

`ServerConn` and `parse_request_head` keep the empty lines a client may send
before a request in the head's bytes (`RawHead`), and in the input buffer until
the request is done. Two things follow. An idle connection that got a stray
empty line cannot free its input buffer or its field index
(`Buffer::shrink` refuses unread bytes), whatever `idle_buffer_bytes` says, and
each such line starts `idle_buffer_timeout` again for the response buffers. And
`straumr-ws` refuses a WebSocket opening handed over by an HTTP server if an
empty line came before it (`is_http11` in `src/head.rs` wants the start line at
offset 0, and a row in `straumr-family-tests` pins that), though that line may
belong to the request before. Move: the engine consumes the lines and only
counts them, a head starts with its request line everywhere, `from_parts`
accepts nothing else, and the check in `straumr-ws` goes. To settle: whether a
standalone opening may then have them too. From reading, not run.
