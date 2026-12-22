# Consolidations from the design hunt

Each entry is one domain question that more than one site answers
independently. The unit of an entry is the question: every site that answers it
belongs here, along with where the hunters think the single owner should live.
These are hunter readings and may be wrong.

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

## CON-120 - When the budget for a connection's first head starts

`HeadTimeouts::head` starts at acceptance in the callback server and the stub
(`Exchange::new(.., self.io.start)` in `straumr-server/src/blocking.rs`) and
once a connection is admitted and served in the web drivers
(`Exchange::new(.., now())` in `web/drive.rs`). A peer that waited in the
admission queue has spent part of its head budget on one and none on the other,
although `Admission::admission_timeout` already bounds that wait. After a TLS
handshake both start afresh. `absolute_head_budget_includes_drips_and_accept_to_dispatch`
pins the callback side. Decide on one start, and say so at `HeadTimeouts::head`.

---

## Time

## CON-150 - Two crates still have their own answer to what a timeout means

`straumr-time` owns the rule for the HTTP client, the proxy and WebSocket:
`Duration::MAX` is off, any other value is finite, and a distant deadline is
waited for in steps. Two sites are left:

- `straumr-tls` `tls/signer.rs`: `wait_timeout(Some(limit))` computes
  `Instant::now() + limit`, so `Some(Duration::MAX)` panics. A limit above
  `i32::MAX` milliseconds is polled for once and then reported as not ready,
  before its time.
- `straumr-server` `time.rs`: its own `Deadline` reads `Duration::MAX` as off,
  and also any finite budget that overflows the clock. Move to
  `straumr_time::Deadline`; its `left` as an error on expiry is the server's.

`NonZeroDuration` is also defined twice, in `straumr-http/src/client.rs` and
`straumr-server/src/time.rs`, and could live in `straumr-time`.

---

## HTTP

## CON-180 - Three HTTP/2 writers each prepare an outgoing field section

`send_request` (`h2/conn/client.rs`), `send_head` (`h2/conn/server.rs`) and
`send_trailers` (`h2/conn/mod.rs`) in `straumr-http-core` each lowercase the
names into scratch space, check every field, record spans, rebuild the fields
for the encoder and put the scratch buffers back, on every error exit as well.
Only the checks and the pseudo-fields differ. Move: one preparation for all
three, with the checks passed in. All fields must be checked before the encoder
runs, because encoding changes the HPACK table and cannot be undone.

It could read from a closed set of borrowed sources, a slice or a `HeaderMap`
with the generated fields, which would also remove the `Vec` the HTTP client
collects per request. Not from any cloneable iterator: a clone may yield other
fields the second time, so what was checked is not what is sent.

---

## SFTP
