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

From `devtools/fuzz`: `python3 run_all.py 10 - der keys private_keys pbes2 x509 csr crl ocsp`

Bench: N/A

## TOOL-050 - Fuzz the WebSocket `url` target since its two oracles changed

A run for the user to start; agents do not. de145175 changed both checks of the `url` target in `devtools/fuzz-ws`, and
only the seeds and saved inputs have been replayed against them. `drivers::refused` is a new oracle for names that are
refused for the connector (`UrlError::Connector`); that check had not run since 085ec43, because `WsUrl::parse` refuses
such names before the target got that far. `drivers::route` now fails on any URL error from dialing what `WsUrl::parse`
accepted, so a mutated authority that parses and then fails to dial is a finding.

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 url`

Bench: N/A
