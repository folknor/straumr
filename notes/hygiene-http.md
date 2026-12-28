# Hygiene findings: HTTP client, server and WebSocket

Everything whose fix lands in `straumr-http-core`, `straumr-http`,
`straumr-server` or `straumr-ws`.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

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

## HTTP-183 - An HTTP/2 connection can report a head timeout although the server has stopped

*Paths relative to `crates/straumr-server/src/web/`. From reading, not reproduced.*

A connection looks for the stop (`hear_stop` in `h2.rs`) when a turn begins and for each request that it admits. If the
stop comes after the last of these looks, and the deadline for a head passes later in the same turn, `head_timeout`
runs first, from `turn` or from `heads`. It reports a timeout in the head phase, and an idle connection is closed at
once, without the `PING` that `docs/timeouts-and-errors.md` says a stop sends. It takes a stop and a deadline within one
turn, so it is rare and costs one event too many and a shorter goodbye.

Move: let `head_timeout` look for the stop once it has the time.

Bench: N/A

## HTTP-194 - A digest in the trailers of a compressed reply is that of the uncompressed bytes

*Paths relative to `crates/straumr-server/src/web/`. From reading, by two readers, not reproduced.*

Compression leaves a reply alone if its head has a validator or a digest (`compress_for` in `compress.rs`), since those
describe the bytes there are. It does not look at trailers, which nobody knows before the body has ended. The rustdoc of
`Reply::trailers` names a digest as the first thing to send there. A `content-digest` or `repr-digest` that the
application has worked out over the plain bytes then follows a body in gzip or zstd, and a client that checks it refuses a good
body. It takes an app with `App::compress` or a reply with `Reply::compress_with`, a streamed body of a type that is
worth compressing, a client that accepts the coding, and such a trailer. That is rare, but an application that does what the two
texts say gets it with every such reply.

Move: either `Reply::trailers` and `App::compress` say that such a reply needs `cache-control: no-transform`, or trailers
declare their names ahead of the body and compression looks at them. The second needs no care of the application.

Bench: N/A
