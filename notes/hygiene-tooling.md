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

## TOOL-047 - The WebSocket route fuzzer allows a second URL refusal

`route` in `devtools/fuzz-ws/src/drivers.rs` accepts `DialError::Url(UrlError::Connector)` after
`WsUrl::parse` succeeds if the HTTP parser refuses the authority. The target enables `dial`, so the
first parse already has to build that origin. A regression that defers the refusal of `xn--a` to
dialing could satisfy both assertions.

Move: after a successful parse reject every URL error from dialing the same input. Keep a case that
checks refusal of the invalid name at parse time.

Bench: N/A

## TOOL-048 - `proxy-pac` asks for `load_us` and does not show it

The instrument in `devtools/bench/src/proxy/pac.rs` prints `load_us`, the time until a script can be
asked, and `benches/proxy/proxy-pac.lua` fails when it is missing. But the list of fields that the bench
puts out has only `first_load_us`, so the figure that its own comment explains is not in the result.

Move: add `load_us` to the list.

Bench: N/A
