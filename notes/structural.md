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

## STR-370 - Every empty line starts the wait for freeing idle buffers again

`idle_read` in `straumr-server/src/web/blocking.rs` and `src/web/runtime.rs`
works out when to free an idle connection's buffers (`idle_buffer_timeout`) each
time it is called, and it is called again after every empty line a client sends
between requests. Such a line, or half of one, before each time runs out keeps
the response and block buffers for as long as the connection may be idle, and
the HTTP engine's as well, though the engine itself no longer holds on to the
lines. The idle timeout and the budget of the request line bound it. Move: count
the time from when the connection became idle (`Exchange::idle_since`), and once
it has passed free the buffers at the next wait. Before the first request there
is no such moment yet. Two texts still tell of the engine as it was: the comment
on `Config::idle_buffer_bytes` in `src/web/drive.rs` ("An input buffer in which
an empty line has arrived stays until the next request is done") and the README
("An empty line that arrives meanwhile keeps the parse buffer and the index").
From reading, not run.
