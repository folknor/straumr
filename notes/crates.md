# How the family should be sliced into crates

Worked out on 31 December 2026 in a spar of Claude with Codex (hrafnar profile write-l4), at dbc3f548. Step 1 is implemented. The remaining steps are proposals. Sizes are physical lines of Rust in `src`, blank lines and comments included, as production / tests inside of the
sources, divided by a script. They are not to be compared with the code column of tokei. "~" marks an estimate, wherever a cut goes
through files. Integration tests come on top.

## Result

Now 12 crates would be published: the 11 that are out as 0.0.2, and `straumr-host`, which is new. The proposal has 14:
`straumr-time` goes, and `straumr-pki`, `straumr-dial` and `straumr-web` come. `straumr-host` stays, but becomes another crate:
the whole system side, three to four times as large.

The edges are direct dependencies of the published code. In brackets is the feature that brings one.

| Crate | Purpose | Size | Depends on (family) | Used by (family) |
|---|---|---|---|---|
| `straumr-base` | What every crate shares: errors, panics, locks, wiping, entropy, Base64, the calendar, and the vocabulary of time | ~4.1k / 2k | none | all |
| `straumr-diagnostics` | Events, and the observer or logger that an application gives | 1.1k / 0.2k | base | all but base and http-core, and web if it reports nothing itself |
| `straumr-host` | What the family asks of the system: clocks and timers that run, waits, sockets, threads, child processes | ~5.9k / 3.9k | base, diagnostics | tls, dial, http, proxy, ws, server, web, sftp |
| `straumr-crypto` | Cryptography, keys and their DER | ~52k / 22k | base, diagnostics | pki, tls, proxy, ws, web, server [tls] |
| `straumr-pki` | Certificates, revocation, path validation, names, roots, the trust of the system | ~32k / 34k, of which 7k are the table of public suffixes | base, diagnostics, crypto | tls, dial, proxy [pac, system-trust], server [tls] |
| `straumr-tls` | TLS 1.2 and 1.3, streams, the ureq connector as a feature | ~30.5k / 42.5k | base, diagnostics, host, crypto, pki | dial, http, proxy, ws [tls], server [tls] |
| `straumr-http-core` | Grammar of HTTP and the sans-IO engines, HTTP/2 as the feature `h2` | 28k / 18.6k, without `h2` ~16.4k / 6k | base | dial, http, proxy, ws, server, web |
| `straumr-dial` | From an origin to a connected, secured transport: lookup, race, TLS policy, connectors and what they agree on | ~5k / 3k | base, diagnostics, host, pki, tls, http-core | http, proxy, ws [dial] |
| `straumr-http` | HTTP client | ~14.5k / 12k | base, diagnostics, host, tls, http-core with `h2`, dial | proxy [pac] |
| `straumr-proxy` | Proxy discovery, logins and tunnels | 25.5k / 13.3k | base, diagnostics, host, crypto, tls, http-core, dial; pki [pac, system-trust]; http [pac] | none |
| `straumr-ws` | WebSocket engine and drivers | 20.9k / 5.1k | base, diagnostics, host, crypto, http-core; tls [tls]; dial [dial] | none |
| `straumr-server` | Executes HTTP: listeners, admission, exchanges, TLS, bodies, workers, the callback server and the stub | ~30k / 16k | base, diagnostics, host, http-core, its `h2` as [h2]; crypto, pki, tls [tls] | web |
| `straumr-web` | The application on top: routes, filters, extraction, files, compression, multipart, event streams | ~13k / 3k | base, host, crypto, http-core, server | none |
| `straumr-sftp` | SFTP over the system's `ssh` | 17.2k / 4.5k | base, diagnostics, host | none |

As dev-dependencies the present ones stay: ws on proxy, server on ws, proxy on http. Those with a version count for the order of publishing,
so none may point up a cut: pki must not take tls for its tests, nor dial http, nor server web. Such tests go to the upper crate, or
to `straumr-family-tests`.

## The question of straumr-host

It cannot go into base alone. It reports, from a thread and long after the call, so it needs diagnostics, and that needs base.
Base would have to take in both. Then every parser of http-core, which depends on base, could report and start threads. Today
the lint `http-core-reports-nothing` refuses diagnostics by the manifest, which no way of writing an import gets around. It should become a
rule that http-core has base and no other crate of the family.

The border that is wrong is the one between `straumr-host` and `straumr-time`:

- Every published crate that names host is time, tls, http, proxy, server or sftp, and all of them depend on time as well. Host as it is
  saves nobody anything.
- Time is two things. `reading.rs`, most of `lib.rs` and the contracts in `clock.rs` are arithmetic and traits, about 1.1k lines, on
  base alone. The rest is a timer thread, sleepers, waits, sockets and TCP options.
- Only two users want the first part alone. The HTTP/2 engine takes `Timeout` and `Reading`, and path validation makes one
  call (`unix(clock)` in `tls/pki/verify.rs`). A crate for that would be small and tidy and little else. In base, beside the
  calendar and the guard for calls into foreign code (`ambient`) that the clocks use, it costs nothing.

So the vocabulary goes to base, the rest of time and all of host become `straumr-host`, and `straumr-time` ends. What this buys: one
crate fewer; http-core depends on base alone, with or without HTTP/2; an engine cannot reach a timer, a socket or a
thread of the family, and pki cannot either. (Those of `std` it can. Against them there are lints, now as then. And pki still reads files
and asks the system, which can block, as `SystemTrust::blocks` says. The drivers of tls send that to workers.)

## What moves from where

**base** gets
- Step 1 moved `Zeroize`, `DefaultIsZeroes`, `ZeroizeOnDrop` and `Zeroizing` to `straumr_base::wipe`.
  The optional `entropy` feature adds `entropy::{EntropySource, entropy_source, OsRng, EntropyError}`
  over `getrandom`. Every crate that takes a source exports `entropy`: tls, http, proxy, ws and sftp. Crypto keeps the generators, `RngCore`, `CryptoRng`, secret key containers and
  `RngError`, which wraps source failures and distinguishes generator failures.
  SFTP drops crypto entirely. HTTP still uses TLS and needs crypto directly in tests for keys
  and RSA events. Shared draw failures are `straumr_diagnostics::EntropyEvent::EntropyUnavailable`.
  SFTP retains its session-specific upload event.
- from `straumr-time`: `Reading`, `TimeSource`, `TimeBase`, `Timeout`, `Remaining`, `Deadline`, `NonZeroDuration`, `Cutoff`, `Alarm`, `Backoff`,
  `Clock`, `WallClock`, `Sleep`, and `now`, `unix`, `same_time`, `keeps_system_time`, `repoll`, `MAX_WAIT`, `wait_step`, as `straumr_base::time`.
  `Reading::system` takes `Instant::now()` itself. `timer.rs` uses the private `TimeBase::of` and `Reading::at`, and needs checked calls
  for them. The locks of base must not take a `Clock` of a caller.
- from `straumr-tls`: the macro `described!`, which both halves use.

**host** gets the rest of `straumr-time`: `SystemClock` with its keeper and its three events, `BlockingClock`, `Timer`, `Sleeper`, `TokioClock`, the
stream waits, sockets, Unix streams, TCP options. The features `tokio` of the two are apart: `tokio` is the clock, `tokio-process` the
watching of children with signals. The reaper must not come to depend on the keeper of the timers: a lint on its directory.

**pki** gets from `straumr-tls` `x509`, `tls/pki`, `system`, `roots`, `ident`, the suffix table with its updater, notice and
MPL licence, and the part of `signature_registry` that is about algorithms. To be cut first:
- `AlertDescription`, `ProtocolVersion`, `SignatureScheme`, the order of the offer and `Finalizer` stay in tls. `AlgorithmId::tls_scheme` cannot stay an
  inherent method, since its type is then foreign. It becomes an exhaustive mapping in tls, so that a new algorithm asks for an answer.
- pki has its own errors in place of `tls::Error`, `ConfigError` and `PolicySetting`. tls makes `CertificateError` with its alert of them. The Windows
  and macOS code names alerts today, and must give reasons exact enough to choose the alert from.
- `Trust::system` is an inherent method on a type of tls, written in `system/mod.rs`. It stays in tls, and pki gives it an opaque
  verifier that can say whether it blocks.
- `ChainIndex`, `OcspIndex` and the types of the OCSP check go down with the presentation. `NameCheck` goes down. `telemetry::Event` and `model` are divided: details of a search to pki, the verdict on the peer stays.
- `Fault`, `Collection`, `JudgedLeaf` and the search stay private. tls gets a checked presentation and a result with accessors.

**dial** gets from `straumr-http` `socket`, `tls`, `transport` (with `ForwardProxy`, `ForwardExchange`, `Routed`, `Dispatch`), `offload`, `clock`, the half
of `error`, `reason`, `model`, `telemetry` that is about connecting, and from `straumr-time` `dns`. The features `connector` and
`high-level-client` go, named about ninety times today, 52 of them in `error.rs`. To be cut first:
- `ConnectReason::kind()` returns the client's `ErrorKind` and `DialFailure::diagnostic()` its `HttpFailure`. Dial gets a classification of its own.
- The client reaches into `offload::Places`, the fields of `Routed`, `OriginHost::route_path`, `held_to`, `clock::runtime_clock` and the socket constants.
  Budgets of the client go back to it, the rest gets a narrow interface.
- `SocksReply` goes to proxy. Dial carries a class of proxy failure and a typed source.
- `BlockingClient::for_pac_script` becomes a constructor that takes a `ClientPurpose`.
- Its direct production uses of crypto ended with step 1. Tests still use crypto.
- The features of proxy have to be forwarded weakly (`straumr-http?/public-suffix`, the roots, `tokio`). As written now, its defaults
  would bring the HTTP client back.
- TLS is always there in dial. All three users want it, and offers, evidence and connectors are made of it. The roots stay features.

**http-core**: `h2/` (11.6k / 12.6k) becomes a feature. It is the only part that names `straumr_time`. `error.rs`, `limits.rs`, `tuning.rs` and
`http_types.rs` name it from outside. http takes it always, server by a feature. ws, dial and proxy without `pac` do without.
In a build that has the HTTP client too it is on for all, so the gate has to build the others alone. A server without it must not offer
HTTP/2 in TLS either (`Protocol::PREFERRED`, `Acceptor::accept_http2`).

**web** gets from `straumr-server` the application half of `web/` and `router.rs`. Server keeps the drivers, HTTP/2, `park`, `outbox`, `Threads`
and the pools of workers. `Concurrency` and its queues are policy and go to web, which needs the
timers of host for them (`concurrency/timers.rs`). `sync.rs` is divided along the same line.

**Test kit**: `codings` (1.9k lines, with `mbrotli`, `twox-hash`, `crc32fast`) leaves `straumr-test-support` for an unpublished `straumr-test-codings`. The other
kits stay, `straumr-test-ws` with its 16 lines too: each stands on the finished crate that it is for, and costs nothing.

## Why each border

| Border | Who uses the part alone | What it saves | What the compiler refuses then | Crossed by changes |
|---|---|---|---|---|
| pki / tls | Tools for CAs and requests, offline validation (`CertificatePolicy` is one already), WPAD in the proxy | A verifier builds no TLS. MPL data in one place | Validation that knows alerts, handshakes, versions | 33 of 65 commits |
| dial / http | ws, proxy | ws and proxy depend on no HTTP client. The heavy parts were optional already | Dialling that knows requests, pools, bodies | 17 of 31 |
| server / web | Callback server and stub today, other frameworks | Little: features did that | Execution that knows web types, which `failure.rs`, `events.rs`, `exchange.rs`, `blocking/transport.rs` and `tls/stream.rs` do today | 54 of 83 for all of `web/`, not for this cut |
| host / base | http-core, crypto, pki | Little code | Engines that start threads, sleep or open sockets | 3 of 5, too few to say |
| diagnostics / base | Applications, by name in their manifest | Nothing | Parsers that report | as above |

The commits are the last 400 that touched `crates/`, without sweeps. Half to two thirds crossing is much. It is partly these days
of rework, and partly the missing contracts. It says that the cuts inside have to come first, and that moving files is the easy part.

What it costs: every release is of the whole family under one version, so a crate more is a manifest, README and licences, one more
in the order and one more name. Four names would be new at once. crates.io lets an account add five in one go. `cargo search` showed
none of the four under this family's prefix on that day. That is no promise that they are free.

## Considered and rejected

- **host into base**, and with it diagnostics: above. Codex refused it, and Claude, who had proposed it, gave it up.
- **host into time**: no cycle, and better than today, but engines and pki would still depend on the crate that can fork.
- **time as a small crate of vocabulary beside host**: Codex proposed it and gave it up. Nobody who has base must be kept from a `Timeout`.
- **A crate for documents (X.509) apart from path validation**: names use the limits of validation, OCSP documents its policy, and
  the presentation ties documents to their places. Two crates would share their insides.
- **straumr-ureq** (STR-107): without the feature nobody pays. Under one version for the family it protects nobody from ureq's changes. It would need
  public contracts for reuse, identity and transport errors. Instead: the predicate for reuse loses its `ureq` gates, which now go down to
  the record layer, and a lint keeps the name out of everything but `connector/`.
- **straumr-ws-core** (STR-237): its drivers are the only ones on top, TLS and dialling are features, and 21k lines can be held.
  Instead: a directory `engine/` with `pub(in crate::engine)`, its own errors, and reports made by the drivers.
- **straumr-proxy-protocol** (STR-287): it would spare a user of SOCKS alone the TLS, and nobody in the family is one. Logins, nonces and
  forwarding are shared with the connector. Instead: a directory that does not name routes, discovery, dialling or `ConnectError`.
  `auth/mod.rs` does so today.
- **A crate for HTTP/2**: it reads private heads, budgets and grammar of http-core. A feature gives the saving.
- **A crate for names and public suffixes** (CON-050): names are used by dial and server too, which have pki anyway. Suffixes are used outside
  of validation by the proxy alone (`pac/wpad.rs`), which has it through TLS.
- **A crate for Core Foundation** (STR-322): 68 lines, with two users, pki and proxy. It stays in base, on macOS only.
- **A fetcher for PAC scripts given from outside**: it would hand direct connection, cutoff, bounds and the meaning of errors to every user.
- **Dividing crypto**: large, but what it is made of shares dispatch, wiping and vectors, and after the move of entropy nobody
  is left who takes it for something trivial, but ws without `tls` (SHA-1) and web (SHA-256 for
  tags of files, and a comparison in constant time).

A guard on a module is weaker than a crate: a pattern can miss `super::`, an alias, a grouped import or a re-export. So where a module has to do,
use visibility first, no glob imports from above, then a textlint in `brokkr.toml` for the directory, with rejected cases for each form.

## Order

Each step leaves the workspace building, and carries its own manifests, lockfile, tests, docs, `AGENTS.md`, lints, fuzz and bench inventories
and scripts. `scripts/check_release.py`, `check_tls_evidence.py`, `check_vectors.py` and `ci_required_tests.py` have paths or names of tls written into them.

1. Done. Wiping and entropy to base, sftp off crypto.
2. Vocabulary of time to base, the rest into host, `straumr-time` deleted. DNS goes to host for the time being.
3. Feature `h2` in http-core. The connector half of http names codes of HTTP/2 in `error.rs`, so ws and proxy gain only if that is cut here, or with step 5.
4. pki: divide registry, errors, telemetry and `Finalizer` inside of tls, then move.
5. dial: divide `error`, `reason`, `model`, `telemetry` inside of http, then move, with DNS from host. ws and proxy change over.
6. server and web: the service contract inside of the crate first, with the router and the application half on it. Then move.

At any time: `straumr-test-codings`, and the guards of the ws engine, the proxy protocol and the ureq connector.

A release can be made after 3, 4, 5 or 6. None should be made before 2 is done: it would publish `straumr-host` in a shape that is given up at once,
and `straumr-time` once more.

**What decides step 6.** The contract has a request with its upload, a response with its body source, workers, upgrades and outcomes, all public
and fit for somebody else's framework. Four places are hard: suspending an upload while a handler waits for its place (`park_upload`), a
replacement for a response that failed before its head (`stand_in`, which calls the app), filters over bodies, and errors of the framework that
the server must not know. If web needs hidden functions of the server for any of them, or `Exchange`, `Serving`, `Wire`, `Outbox` or `Whose`
get out, the border is wrong. Then it stays one crate with `web` above a private lower half. There is one HTTP/1 loop already
(`Exchange::drive`, with one adapter for callbacks and stub and one for web), and it stays.

## Where the two still differ

Both agree to all fourteen crates, to what moves and to the order. Codex checked this document against the code, and its corrections are in it. What is left is
how sure one border is:

**server / web.** *Claude:* the least certain of the three cuts. It saves no dependency, nobody outside has asked for the lower half, and a public
contract of that breadth is a burden for good. So the contract is to be judged once it stands inside of the crate, and one crate is a good end too.
*Codex:* it is the right end state now. Several things execute on the lower half, the wrong dependencies were really written, the two are large, and the
contract is worth having for others. A bad contract is a reason to design it again. Only one that cannot do without hidden parts is a reason to stop.

Not a dispute, but the owner's to decide: whether to publish after each of 3, 4, 5 and 6, or once at the end. Many releases mean one change of names
at a time, one release means one round of publishing and of renames for all. Claude leans to the first, Codex to neither. Both would publish 1 to 3 together.
