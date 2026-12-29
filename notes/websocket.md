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

# Timers

# Drivers

# Dialing
