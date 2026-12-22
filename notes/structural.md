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

## STR-120 - A response cannot be validated without committing to it

`ServerConn::respond_head_dated` in `straumr-http-core` checks a `Response` and
moves the connection to "responding" in one step, and `Response::error()` is
private to that crate. So `straumr-server/src/web/drive.rs` has to take two
steps before it knows whether the head is any good:

- `admit` reserves the worker of an offloaded body. An invalid header on a
  reply that finds no worker is a 503 instead of a 500.
- `answer` checks that a body declared empty is empty. With an invalid header
  as well, the producer runs although its reply is never sent.

Move: a check in http-core that `start_response` shares and that commits
nothing. Then the order is validate, reserve, verify, commit. Each case is one
more row in `straumr-server/tests/conformance.rs`.

## STR-121 - `App::exchange` hides the Tokio runtime it is awaited in

The in-memory wire in `straumr-server/src/web/drive.rs` keeps the default
`Wire::runtime() == None`. A synchronous layer around an async route moves both
to a worker, which enters the request's runtime if it has one. Under
`App::exchange` it has none, so an async handler that uses a Tokio timer or
socket behind a `sync_layer` panics there, while `runtime::Server` serves it.
From reading, not run. Candidate: `Handle::try_current().ok()` with the `tokio`
feature on.

## STR-154 - The server reads on after a socket timeout, which Windows does not allow

`time::socket_attempt` in `straumr-server` caps a socket timeout at a day and
tries again when the real budget is longer or the timer fired early. Microsoft
documents a socket whose `SO_RCVTIMEO` or `SO_SNDTIMEO` ran out as being in an
indeterminate state that should not be used again. From reading, and only
Windows is affected. The WebSocket TCP openings make one attempt with the
longest timeout and end there; the server could wait for readiness instead.

---

## TLS

## STR-170 - TLS 1.2 hands a raw public key to the certificate verifier

`Config::certificate_verifier` says it is not called for an RFC 7250 raw public
key. The TLS 1.3 client keeps to that and returns first. The TLS 1.2 client
(`tls/conn/client12.rs`) runs `run_verifier` on every path, so a caller's
verifier gets a bare `SubjectPublicKeyInfo` as the "leaf" of the chain. It is
told `CertificateVerification::Unchecked`, and nothing is accepted that should
not be, but a verifier that parses certificates refuses a correctly pinned key
on 1.2 only. The fix is either to skip the call, which drops a check some
verifier may count on, or to call it on both versions with a type that says
what it is. From reading, not run.

## STR-171 - Nothing here type-checks the macOS code

`brokkr.toml` has lint sweeps for Windows, AArch64 and RISC-V but none for
macOS, and no Apple target is installed, so `system/macos.rs` and the macOS
parts of `straumr-proxy` are first compiled by the macOS CI run. Move: an
`aarch64-apple-darwin` sweep with `when = "off"` like the others, which needs
the target installed. A check needs no Apple linker or SDK as long as no build
script asks for one.

---

## HTTP

## STR-150 - A connection's deadline is judged on two clocks

The HTTP client computes `Target::deadline` with its own clock on the driver's
timebase. `HttpConnector` in `straumr-proxy` implements `Connector::connect`,
not `connect_until`, so the clock it is given is lost, and `ProxyConnector`
compares the deadline with its own `clock.now()`. Two clocks that disagree, or
Tokio's paused time against the system clock, make a fresh deadline expired or
a late one fresh. Clones of a `ProxyConnector` given another clock have the
same trouble with the login and down lists they share. Move: the clock and the
driver travel with the deadline through `Plan`, and the shared lists keep the
clock they were made with. From reading, not run.

## STR-151 - An expired route can still dial, and be blamed for it

`until` and `ProxyConnector::timed` in `straumr-proxy/src/connector.rs` poll
the work before the timer. An attempt whose share of the time is already gone
starts a lookup or a dial, and the timeout that follows finds it at
`Reach::Dialing` on the network, which marks the proxy down. `straumr-http`
checks expiry first (`Cutoff::race`). Move: check before an attempt starts, and
take no evidence from one that never had time. From reading, not run.

## STR-152 - Settings and PAC work outlives the caller and keeps a global slot

`ProxyConnector::lookup` holds one of 16 process-wide `LOOKUPS` permits until
the blocking lookup returns, also when the connection was given up. With a long
or unlimited `pac_timeout`, helpers that hang can hold all of them and stop
lookups of unrelated connectors; the consequence is documented at
`ResolverBuilder::pac_timeout`. Move: a cancelled caller ends its helper unless
another caller waits for the same result.

## STR-153 - `Dialer::with_clock` reaches the open connection in one driver only

After the upgrade `blocking::dial` runs the keepalive on the clock given to
`Dialer::with_clock`; `tokio::dial` drops it and uses Tokio's. The two take
different `Clock` traits (`straumr_http::Clock` and `straumr_ws::tokio::Clock`).
Decide whether the clock is for opening only, or make one trait serve both.

## STR-130 - The client's fold rewrite is tested only against itself

`Unfold` in `straumr-http-core/src/client.rs` rewrites obsolete line folds to
spaces in place, before the head scanner sees them, when
`ClientLeniency::obs_fold_in_responses` is on. Its property tests compare one
split of the input with another (`tests/prop_split.rs`,
`tests/forwarding.rs`), so a rule it gets wrong the same way at every split
passes. No fuzz target turns the leniency on. Move: a reference that joins
folds on the whole head and hands the result to `field_section` in
`tests/common/reference.rs`, used by the property tests and by a fuzz target
in `devtools/fuzz/src/http1.rs`.

The same reference covers only the first request of a connection
(`reference_diff`). Later pipelined heads are compared across splits, and
against it only for one fixed request after a trailer section.

## STR-200 - A received HTTP/2 request loses its never-indexed marks

`map_request` in `straumr-http-core` (`h2/conn/fields.rs`) writes a request's
fields out as an HTTP/1.1 head and parses that, so the `OwnedRequestHead` in
`Event::Request` cannot say which fields arrived never-indexed (RFC 7541
section 6.2.3, which a forwarder must keep). The credential rule for names still
covers the usual ones; a mark on any other name, such as `x-private`, is gone,
and a proxy that forwards the request would index the value. Trailers and
responses arrive as a `HeaderList` and keep it, and everything outgoing takes
`HeaderField`, which carries it. Nothing in this tree forwards HTTP/2 requests
today. Move: hand the marks out with the event. A list of names is not enough,
since one name can come both ways; `cookie` fields are joined, but the name rule
covers them. From reading, not run.

## STR-180 - An HTTP/1 connection is not free yet when its reader sees the end

`Job::finish` in `straumr-http/src/session.rs` publishes the end of the body
and only then drops the job, which holds the connection's `Permit` and `Lease`.
A caller that reads to the end and sends again at once can find the only
HTTP/1 slot still taken, so the pool dials a second connection. With
`max_connections_per_host` at 1 the same moment should give `NotSent` instead
(from reading, not run).

`brokkr bench http-send --protocol h1` refuses a dial in its window and failed
in all four runs of 300,000 or 500,000 requests. With the permit and the lease
released first, six runs of 300,000 passed. Move: make them `Option`s in `Job`
and clear both at the start of `finish`, with a test that reserves from the
wake of the reader. Check the orders in `Session::end` and at the end of `pump`
again when doing it: a failed connection must be drained or closed before its
permit is free.
