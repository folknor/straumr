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

## TOOL-048 - `proxy-pac` asks for `load_us` and does not show it

The instrument in `devtools/bench/src/proxy/pac.rs` prints `load_us`, the time until a script can be
asked, and `benches/proxy/proxy-pac.lua` fails when it is missing. But the list of fields that the bench
puts out has only `first_load_us`, so the figure that its own comment explains is not in the result.

Move: add `load_us` to the list.

Bench: N/A

## TOOL-049 - Fuzz the readers of keys, requests, certificates, CRLs and OCSP responses since cc06230e

A run for the user to start; agents do not. cc06230e changed parsers of `straumr-crypto` and `straumr-tls`, and only
the seeds and saved inputs have been replayed against them. A value of an unknown type can now have a tag number of 31
or more in PKCS#8 and CSR attributes, in the values of a name and in unknown policy qualifiers. An OCSP response has
the name of its responder and its list of certificates read more strictly, and an unknown hash in a row more
leniently. PSS and PBES2 parameters are judged after the algorithm is known.

2c2ba4f0 changed the reader of PKCS#8 after that: a version 2 private key without its public key is now read, whatever
its type. `private_keys` and `pbes2` in the command reach it; their seeds are all version 1.

60b8eb71 changed how `Identity::new` reads a chain: one strict reading of each certificate, from which the leaf's key,
usage and match with the private key are now taken. What is refused is meant to be as before. The `mldsa_der` target
reaches it with certificates it has mutated, and checks that an accepted leaf is for its key; only the seeds and saved
inputs have been replayed against it. `x509`, `crl` and `ocsp` run no changed parser for this commit.

From `devtools/fuzz`: `python3 run_all.py 10 - der keys private_keys pbes2 x509 csr crl ocsp mldsa_der`

Bench: N/A

## TOOL-050 - Fuzz the WebSocket `url` target since its two oracles changed

A run for the user to start; agents do not. de145175 changed both checks of the `url` target in `devtools/fuzz-ws`, and
only the seeds and saved inputs have been replayed against them. `drivers::refused` is a new oracle for names that are
refused for the connector (`UrlError::Connector`); that check had not run since 085ec43, because `WsUrl::parse` refuses
such names before the target got that far. `drivers::route` now fails on any URL error from dialing what `WsUrl::parse`
accepted, so a mutated authority that parses and then fails to dial is a finding. The same commit changed what
`WsUrl::parse` takes for a scheme, which decides between its two scheme errors.

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 url`

Bench: N/A

## TOOL-053 - Fuzz the drivers of the WebSocket since bce234e9

A run for the user to start; agents do not. bce234e9 changed the blocking and the asynchronous driver of `straumr-ws`,
how they keep their timers and what a failed send wakes, and only the seeds and saved inputs have been replayed
against them. The commit that let `tls::Stream` of `straumr-server` take part in those timers then changed in `ending.rs`,
for both drivers, which failures count once both Closes are through. The targets `blocking_driver` and `async_driver` of
`devtools/fuzz-ws` run them.

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 blocking_driver async_driver`

Bench: N/A

## TOOL-052 - Fuzz the reading of a ClientHello since ef450a93 and de7bce45

A run for the user to start; agents do not. ef450a93 changed `parse_server_name` in
`crates/straumr-tls/src/tls/codec/extension.rs`, and only the seeds and saved inputs have been replayed against it. It
reads the whole list now: an empty host name or a cut entry is a decode error, and a name type that comes again is
`illegal_parameter`. The `client_hello` target of `devtools/fuzz` reaches it through `peek_client_hello`. That target's
one seed is the RFC 8448 hello, and it checks that a complete hello stays complete and that no prefix of it is an
error, not what name was read.

The commit also changed how a client that offers TLS 1.2 and 1.3 judges an alert before the server has chosen
(`alert_policy` in `tls/conn/client.rs`, `InboundAlertPolicy::Unversioned`). No target reaches that: none gives a
client of both versions bytes of its own choosing. Only the tests cover it. `client_hello` reaches the same rule where a
server applies it to alerts ahead of the hello, which did not change in what it accepts.

de7bce45 rewrote the checks of the limits on what a peer sends. Three of them are on the way of the peeker, and the
target reaches them: the length of a ClientHello (`handshake_len` in `tls/codec/handshake.rs`), the number of extensions
in a list (`parse_extensions` there) and the number of messages ahead of a hello (`ReceiveBudget` in
`tls/conn/records.rs`). What is accepted, what is refused first and the alert are meant to be as before. No target
reaches the limits that only a connection has: the reassembly of handshake messages (`records.rs`), the bytes kept while
the version is undecided (`ClientSelector` in `tls/connection/select.rs`) and the cookie of a HelloRetryRequest
(`tls/conn/client.rs`).

From `devtools/fuzz`: `python3 run_all.py 10 - client_hello`

Bench: N/A
