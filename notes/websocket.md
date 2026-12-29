# WebSocket

Work whose fix lands in `straumr-ws`: openings, frames and messages, timers, and the blocking and Tokio drivers. Defects are in `bugs.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# Openings

## WSK-017 - Policy, reading and driving of an opening are mixed

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**Organize opening around offer, judgment and handoff.** Move origin and authority comparison out of `server/policy.rs` into policy-specific types, and reply rendering out of that file into the shared reply description. Keep `server/request.rs` responsible for HTTP-to-opening interpretation and compact storage. Replace unlabelled ranges in the packed string with named spans, including the selected offer. Preserve the single allocation. Keep `head.rs` focused on incremental input, with direction-specific state for cumulative interims or a request budget. Put refusal header storage with the refusal. The raw budget and an externally parsed head's HTTP limits deliberately have different owners, as tested by `a_head_from_an_http_layer_has_the_limits_of_that_layer`.

**Move transport work to a shared driver module.** Root `opening.rs` handles polling, cutoffs, fairness, loss, shutdown and discard. `client/opening.rs` is a chunk-consuming protocol engine. The server's equivalent buffer growth currently lives in the transport loop. Give the server a chunk-consuming opening alongside its growing-buffer API. Preserve leftovers, the cumulative response budget, bounded refusal drain and the rule that a late refusal can explain output loss while a late success cannot restore a failed write. Keep the shared driver for both runtimes. The permanently Pending self-waking branch in `drive_client` depends on an enclosing deadline race. Make that dependency explicit in the outcome or enclosing operation.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Give opening adapters one completion contract.** blocking/handshake::accept_by and tokio/handshake::accept_until both allocate identity, interpret Unopened, run refusal and return the original request error. opening::accept and refuse already own the protocol. Move that completion match alongside them, retaining the outer deadline race around acceptance and the separately capped best-effort refusal. Blocking checks success with in_time and Tokio uses Cutoff::race, which rechecks success after polling. Those checks serve different execution mechanisms. Keep them. Split error.rs by call, opening, engine and driver ownership, with a single redacted presentation boundary.

# Frames and messages

## WSK-030 - Receiving has several responsibilities in one place

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

3. **Separate session state from the byte queue.** Today the reader obtains limits from `writer.queue`, the connection obtains role and ID there, phase is on Writer, and an allocation failure during output advance is latched in Reader. Put immutable identity, current settings, phase and pending terminal error in session state. Split borrows between reader storage and a send capability over session and queue so `poll_split` stays possible. Keep transport flush evidence in the driver. `Phase`, `Drain` and `transport_end` already express why a closed parser and a finished transport differ.
4. **Give the queue ownership of its tail transitions.** `pong_at` is a one-based optional offset, `data_end` separates counted bytes from the automatic suffix, and a deferred boxed reply holds a mask, array and independent length. Queueing, replacement, commit, partial advance, compaction, withdrawal and reset each maintain parts of that relationship. Encapsulate the replaceable suffix and bounded deferred reply, with one operation to rebase offsets. Keep the contiguous output slice and transactional rollback on mask failure. An earlier automatic suffix becomes counted when a caller frame commits. The property that automatic frames take no room specifically starts from an empty queue. Preserve that qualification.
5. **Divide receive by responsibility.** Extract an input window owning position, filled extent, promotion and outstanding loans. Put the frame cursor and reassembly into a data receiver whose text variant owns the UTF-8 carry. Keep the complete-frame borrowing path and moving or swapping large buffers as delivery strategies over the same completion result. Isolate control effects from delivery. Move general wiped storage out of `conn::memory` because opening buffers, extra headers, refusal values and handshake text all depend on it. Keep growth claims with reassembly. HTTP core's internal FieldBlock is not directly interchangeable with wiped refusal storage. Preserve order, case, arbitrary field bytes and wiping on growth.

# Timers

# Drivers

## WSK-048 - What an error lets the caller do is not said

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Error::is_timeout is a test of two I/O kinds. It covers a resumable blocking operation, an opening with no socket left, and a recalled read that says nothing about silence. A terminal stream timeout is instead wrapped by straumr_time::over, and protocol deadlines are typed WsError values. A timed-out send has already accepted the message. Retrying the send can duplicate it. Expose a typed interruption with a continuation such as retry read, flush accepted output, resume teardown, or opening expired. Preserve the original error and distinguish is_recalled and ended_by. Keep protocol deadlines terminal.

## WSK-051 - An I/O error does not say which operation it was

Error::Io and DialError::Io still omit the transport operation (read, write, flush or shutdown). Preserve the original io::Error for TLS inspection, traversal and redaction.

# Dialing
