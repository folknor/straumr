# Hygiene findings: checks, benches, fuzzers and releases

Everything whose fix lands in what builds, checks, measures, fuzzes and
releases the crates.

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

## TOOL-046 - No bench has a client that cancels against the server

*Paths relative to the repository.*

`http-cancel` measures the straumr client against an origin, and the load generator in
`devtools/bench/src/server/load/h2.rs` only reads `RST_STREAM`, it never cancels a request. So nothing measures what
a straumr server spends on cancelled requests, on the requests that it refuses beyond its places, or on the
connections that follow once a connection's reset credit is used up (`Event::ResetsSpent`).

Move: a load generator that resets a share of its streams before the response, and a server bench over it.

Bench: NONE - that bench is what is missing.

## TOOL-033 - Nothing measures the arithmetic of P-256

*From `tls-pubkey` and `tooling`; paths relative to the repository.*

The timing tests of the cryptography are gone, since `brokkr bench` replaced them. Two of them measured what no bench
does: the field and the group operations of P-256. ECDSA, ECDH and RSA signing have benches of their own now,
`signature` and `key-agreement`. If somebody works on that code, `devtools/bench/src/crypto.rs` is the place for one.

Bench: PARTLY - `brokkr bench signature --key ecdsa-p256 --op sign,verify,keygen` (kv.us_per_op) and `brokkr bench key-agreement --group p256` (wall): whole operations. A single field or group operation is not measured by itself.

## TOOL-048 - Two slips: `proxy-pac` does not show `load_us`, and a comment in `brokkr.toml` stands above the wrong rule

*Paths relative to the repository.*

The instrument in `devtools/bench/src/proxy/pac.rs` prints `load_us`, the time until a script can be
asked, and `benches/proxy/proxy-pac.lua` fails when it is missing. But the list of fields that the bench
puts out has only `first_load_us`, so the figure that its own comment explains is not in the result.

In `brokkr.toml`, the comment "What both versions of HTTP and the WebSocket handshake recognize is spelled once in the
core. Tests write the bytes out, since they check the constant too." stands above the rule `pem-boundary-owner`, joined
with the comment of that rule. It belongs to `http2-preface-owner`, a few rules below, which has none.

Move: add `load_us` to the list, and move the two lines.

Bench: N/A

## TOOL-053 - What the fuzz targets of transports that fail do not reach

*Paths relative to the repository.*

`devtools/fuzz-ws` has four targets with a scripted transport that is interrupted, puts calls off, has no room for a
while, fails for good and says a loss beside a read, on a clock that the target moves. Each says by the record of the
calls what the caller has to hear, and when:

- `async_losses` and `blocking_losses` (`src/losses.rs`): the two drivers of `straumr-ws`, also in halves and as dialled.
- `openings` (`src/openings.rs`): `connect_until` and `accept_until` on Tokio, `dial` on both drivers, and the blocking
  `connect_over`.
- `http_pump` (`src/pump.rs`): the session pump of `straumr-http`, over HTTP/1.1 and HTTP/2.

What these targets do not reach, or judge only loosely:

- the pool of `straumr-http` and what it does with several connections;
- the blocking `connect` and `accept`, with their `_with` and `_until` forms, over a stream that keeps to a time: only
  tests run them;
- the last failure of a WebSocket that is lost once its time to close is over: whether the driver had given up its output
  before cannot be told from the calls, so either error is let pass;
- a slow reader of a body that has filled its room and is not complete;
- what `http_pump` sends of a second request after surplus bytes: it looks only at what the transport took, so an
  attempt to write that was refused is not seen (`second` in `src/pump.rs`);
- the upper bound on the time of an idle timeout where calls are held off (`out_of_time` in `src/pump.rs`): no seed
  reaches it, so nothing shows that it holds or that it can fail.

Bench: N/A

## TOOL-059 - What the fuzz targets of the four TLS handshakes do not reach

*Paths relative to `devtools/fuzz`.*

The targets `tls13_client`, `tls13_server`, `tls12_client` and `tls12_server` (`src/tls_handshake.rs`,
`src/tls_handshake/`, `src/tls_wire.rs`) give one engine each the messages of a peer that departs from the protocol.
They do not reach what no configuration of theirs has: RSA and ML-DSA certificates, the hybrid groups, stapled OCSP
answers, and KeyUpdates and data that the subject itself starts. The secrets come from the key log, so a schedule that
is wrong and consistent with itself is for the vectors and the OpenSSL peers.

Bench: N/A

## TOOL-060 - What the fuzz target of the TLS stream does not reach

*Paths relative to the repository.*

The target `tls_stream` (`devtools/fuzz/src/tls_stream.rs`) runs a `TlsStream` of `crates/straumr-tls`, blocking, over
Tokio and over futures-io, in TLS 1.2 and 1.3 and as client and server, over a scripted transport with a live peer
behind it. It does not reach:

- TLS over TLS;
- the wait for a signer, and verifiers that block, which go by the real clock and by threads;
- the limit on bytes without data, for which an input is too short;
- what a blocking handshake does about a refusal, unless the input asks for that: otherwise the transport of the target
  makes the call again itself.

It accepts one difference by how the peer is cut: if something is wrong behind the last flight of the peer and comes in
the same read, the handshake fails, and data between the two is not given.

Bench: N/A

## TOOL-062 - No fuzz target reads a multipart form, and what that of a connection of straumr-server does not reach

*Paths relative to the repository.*

`crates/straumr-server/src/web/multipart.rs` parses what a peer sends: boundaries, the headers of parts, limits. Nothing in
`devtools/fuzz` calls `Request::multipart`. Since 0de45465 the search for a boundary goes from CR to CR. A unit test holds
it to the plain search with the input cut at every place, over a fixed set of contents, so a form that this set does not
have could still come out wrong. No such form is known.

Move: a target that reads one body cut in two ways and compares the parts and the error, and holds the parts to a plain
search over the whole body.

The target `server_connection` of `devtools/fuzz` (`src/server.rs` and `src/server/`) runs `serve_connection` of the
Tokio driver over a scripted wire, with HTTP/1.1 and HTTP/2. It does not reach four things, each of which only tests
cover: that a connection loses its place to another peer, the tasks that a listener gives the requests of HTTP/2,
`connection_timeout`, and the branches of `Conn::read` and `Conn::write` in `crates/straumr-server/src/web/h2.rs` for an
operation that was interrupted, which the driver never passes on to them.

Bench: N/A

## TOOL-067 - The WebSocket tests of a late answer can pass without one having come late

*Paths relative to the repository. From reading, not run.*

In `crates/straumr-ws/tests/last_answers.rs` the peer's thread (`say`) sleeps a fixed time from its own start, not from
the write that fails, before it says anything. If the thread of the test is not scheduled for that long, the answer is
there before the write fails, and the case passes without having shown that a late one is heard. The test cannot fail
through this.

Move: release the peer after the failure, as `crates/straumr-server/tests/last_answers.rs` does, in the cases that write
first. A failure that is found in a read or in the opening needs a stream that tells of its first failed write.

Bench: N/A

## TOOL-068 - The fuzz target `bodies` accepts "ends early" for a body that is one byte over the decoded limit

*Paths relative to the repository. From reading, not run.*

`check` in `devtools/fuzz/src/bodies.rs` holds the client to its own reader of zstd exactly: `EndsEarly` passes if that
reader says `Short`. It does not ask whether the reader had decoded more than the limit before. The client asks its
decoder for one byte more than the caller may have, so with output exactly one byte over the limit it has that byte and
has to say `Limit(DecodedBody)`. A client that said "ends early" there would pass. With more output over the limit the
target does refuse it (`taken_up`).

Move: in that arm, ask for the second reading to be within the limit.

Bench: N/A

## TOOL-069 - Some tests take it that a TCP connection cannot hold 16 MiB or more

*Paths relative to `crates/straumr-server`. From reading; no run of any system has shown it.*

These tests queue a fixed amount and go on as if part of it had to wait, since the peer does not read:

- `src/web/outbox/tests.rs` (`LOTS`), over TCP to a peer with a small receive buffer;
- `tests/threads/sessions.rs` and `tests/tls/sessions.rs` (`FLOOD`);
- `force_ends_an_in_progress_write` in `tests/blocking.rs`, whose peer has no small buffer at all;
- tests of the flow control of HTTP/2, which were not told apart by name.

A system that takes all of it in makes such a test fail, or pass without what it is there for. No run of CI is known to
have done that.

Move: a socket that stays full until the other end reads, as the tests of a write without room use.

Bench: N/A

## TOOL-070 - A test of the close timeout counts readings of the clock to tell that a close waits

*Paths relative to the repository. From reading, not run.*

For the two real streams, `crates/straumr-server/src/web/blocking/tests/goodbye.rs` (`impatient`) moves the clock by all
of the close time once a goodbye has asked for the time a fixed number of times. That stands for "it is waiting". Code
that asks for the time more often before it waits, or waits without asking that often, makes the test move the clock at
the wrong moment or not at all.

Move: move the clock when the close is seen to wait, not after a number of readings.

Bench: N/A

## TOOL-071 - The WebSocket benches over TCP still run on the host's loopback

*Paths relative to the repository.*

`ws-idle`, `ws-blocking-idle`, and `ws-messages` and `ws-handshake` with `--transport tcp` run where a firewall that
tracks connections has its part in the figures, as on bygg. The connections of `ws-idle --connections 10000` stand in the
host's table with those of everybody else, which is far from filling it. So this is about figures that hold, and not
about harm to the host. The other families start themselves again in a network of their own first.

Move: `crate::network::own()` (`devtools/bench/src/network.rs`) in each of these before the first thread, for TCP only.
A new version with its line in the changelog in `brokkr.d/benches-ws.toml`, since later runs do not compare with earlier
ones. The last sentence of "The network" in `brokkr.d/benches.toml`, which names the exception, goes.

Bench: N/A
