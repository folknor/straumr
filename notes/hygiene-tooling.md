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

## TOOL-068 - The fuzz target `bodies` accepts "ends early" for a body that is one byte over the decoded limit

*Paths relative to the repository. From reading, not run.*

`check` in `devtools/fuzz/src/bodies.rs` holds the client to its own reader of zstd exactly: `EndsEarly` passes if that
reader says `Short`. It does not ask whether the reader had decoded more than the limit before. The client asks its
decoder for one byte more than the caller may have, so with output exactly one byte over the limit it has that byte and
has to say `Limit(DecodedBody)`. A client that said "ends early" there would pass. With more output over the limit the
target does refuse it (`taken_up`).

Move: in that arm, ask for the second reading to be within the limit.

Bench: N/A
