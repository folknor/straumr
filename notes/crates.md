# How the family should be sliced into crates

Worked out on 31 December 2026 in a spar of Claude with Codex (hrafnar profile write-l4), at dbc3f548. Steps 1 to 5 are implemented. The proposed sixth step was dropped. Sizes are physical lines of Rust in `src`, blank lines and comments included, as production / tests inside of the
sources, divided by a script. They are not to be compared with the code column of tokei. "~" marks an estimate, wherever a cut goes
through files. Integration tests come on top.

## Result

There are 13 publishable crates. Ten continue from 0.0.2, and `straumr-host`, `straumr-pki` and `straumr-dial` are new.

The edges are direct dependencies of the published code. In brackets is the feature that brings one.

| Crate | Purpose | Size | Depends on (family) | Used by (family) |
|---|---|---|---|---|
| `straumr-base` | What every crate shares: errors, panics, locks, wiping, entropy, Base64, the calendar, and the vocabulary of time | ~4.1k / 2k | none | all |
| `straumr-diagnostics` | Events, and the observer or logger that an application gives | 1.1k / 0.2k | base | all but base and http-core |
| `straumr-host` | What the family asks of the system: clocks and timers that run, waits, sockets, threads, child processes | ~5.9k / 3.9k | base, diagnostics | tls, dial, http, proxy, ws, server, sftp |
| `straumr-crypto` | Cryptography, keys and their DER | ~52k / 22k | base, diagnostics | pki, tls, proxy, ws, server [web or tls] |
| `straumr-pki` | Certificates, revocation, path validation, names, roots, the trust of the system | ~32k / 34k, of which 7k are the table of public suffixes | base, diagnostics, crypto | tls, dial, proxy [pac, system-trust], server [tls] |
| `straumr-tls` | TLS 1.2 and 1.3, streams, the ureq connector as a feature | ~30.5k / 42.5k | base, diagnostics, host, crypto, pki | dial, http, proxy, ws [tls], server [tls] |
| `straumr-http-core` | Grammar of HTTP and the sans-IO engines, HTTP/2 as the feature `h2` | 28k / 18.6k, without `h2` ~16.4k / 6k | base | dial, http, proxy, ws, server |
| `straumr-dial` | From an origin to a connected, secured transport: lookup, race, TLS policy, connectors and what they agree on | ~5k / 3k | base, diagnostics, host, pki, tls, http-core | http, proxy, ws [dial] |
| `straumr-http` | HTTP client | ~14.5k / 12k | base, diagnostics, host, tls, http-core [h2], dial | proxy [pac] |
| `straumr-proxy` | Proxy discovery, logins and tunnels | 25.5k / 13.3k | base, diagnostics, host, crypto, tls, http-core, dial; pki [pac, system-trust]; http [pac] | none |
| `straumr-ws` | WebSocket engine and drivers | 20.9k / 5.1k | base, diagnostics, host, crypto, http-core; tls [tls]; dial [dial] | none |
| `straumr-server` | Listeners, admission, exchanges, TLS, bodies, workers, callback server, stub and optional web application | ~43k / 19k | base, diagnostics, host, http-core [h2], crypto [web or tls], pki and tls [tls] | none |
| `straumr-sftp` | SFTP over the system's `ssh` | 17.2k / 4.5k | base, diagnostics, host | none |

As dev-dependencies the present ones stay: ws on proxy, server on ws, proxy on http. Those with a version count for the order of publishing,
so none may point up a cut: pki must not take tls for its tests, nor dial http. Such tests go to the upper crate, or
to `straumr-family-tests`.

## The question of straumr-host

Host reports events from threads long after the initiating call. That needs diagnostics, which
itself needs base. The HTTP/2 engine needs only readings and timeouts. Path validation uses
`unix(clock)`. Both can use the clock contracts in base, beside the calendar and the guard
for calls into application code. A sleep future comes from an injected clock. Base supplies
no timer service. HTTP core depends only on base within the family, checked in the workspace
inventory and by the transitive host ban. Tests can still use host through test support.

## What moves from where

**base** gets
- Step 1 moved `Zeroize`, `DefaultIsZeroes`, `ZeroizeOnDrop` and `Zeroizing` to `straumr_base::wipe`.
  The optional `entropy` feature adds `entropy::{EntropySource, entropy_source, OsRng, EntropyError}`
  over `getrandom`. Every crate that takes a source exports `entropy`: tls, http, proxy, ws and sftp. Crypto keeps the generators, `RngCore`, `CryptoRng`, secret key containers and
  `RngError`, which wraps source failures and distinguishes generator failures.
  SFTP drops crypto entirely. HTTP still uses TLS and needs crypto directly in tests for keys
  and RSA events. Shared draw failures are `straumr_diagnostics::EntropyEvent::EntropyUnavailable`.
  SFTP retains its session-specific upload event.
- Step 2 moved `Reading`, `TimeSource`, `TimeBase`, `Timeout`, `Remaining`, `Deadline`, `NonZeroDuration`, `Cutoff`, `CutoffSource`, `Alarm`, `Arm`, `Backoff`,
  `Clock`, `WallClock`, `Sleep`, and `now`, `unix`, `same_time`, `keeps_system_time`, `repoll`, `MAX_WAIT`, `wait_step`, to `straumr_base::time`.
  `Reading::system` takes `Instant::now()` itself. The host timer uses `TimeBase::of` to check
  runtime dependence and the existing `Reading::on(TimeBase::System)` for system instants.
  The locks of base must not take a `Clock` of a caller.
- Step 4 moved the `described!` macro shared by pki and tls to base.

**host** now owns `SystemClock` with its keeper and its three events, `BlockingClock`, `Timer`, `Sleeper`, `TokioClock`, the
stream waits, sockets, Unix streams, TCP options and DNS. The Tokio features are separate. `tokio` is the clock, `tokio-process` the
watching of children with signals. The reaper must not come to depend on the keeper of the timers: the `reaper-without-keeper` lint covers the process module.

**pki** owns X.509, trust stores, name and issuer checks, revocation, the suffix table, the algorithm registry and local identity chain inspection. It returns a checked key and path, or a classified refusal. The platform verifier binds the prechecked leaf to its request. TLS keeps scheme negotiation, the protocol checks of a local identity, the alert mapping and the consuming finalizer. Its features forward to pki. Limbo runs in pki. Tests requiring a connection stay above the cut.
What only tls asks of it is `#[doc(hidden)]`: the modules `local` and `system`, the budget of a chain, the leaf for a delegate and a few questions
to the policies. Its types stand in the API of others, so tls, dial and server each have a `pub use straumr_pki`. The names and
roots of `TlsPolicy` are in dial. proxy has it behind `pac` and `system-trust`. `test-support` turns
fixtures on, a platform verifier that accepts what it is shown among them. The `workspace` script keeps that feature out of every published build, and
every crate of the family but base, crypto and diagnostics out of the manifest of pki.

**dial** owns the connector contracts including forwarding, origin names, protocol offers,
the TLS policy, resolver budget, deadlines, socket race and connection errors. The OS lookup
stays in host with the platform bindings, descriptor exhaustion checks and address bound
shared with PAC. The HTTP client converts dial classifications and keeps the cause. Proxy
owns the typed SOCKS reply. Its only production use of http is with `pac`. The script fetch
uses an exhaustive `Config` constructor inside http. Both drivers include the client so the
former `connector` and `high-level-client` features are gone. Every name has one home: http, proxy and ws have
a `pub use straumr_dial` and no names of its own out of it. What only http asks of dial is `#[doc(hidden)]`: `offload`,
`held_to`, `runtime_clock` and three parts of an error.

**http-core**: `h2` now gates framing, HPACK and both engines. The client forwards it
by default and the server opts in. The connector alone, ws and proxy need none of it.
HTTP/1.1 still recognises the preface and refuses h2c. Field size accounting belongs
to the shared message layer. The `http1` sweep tests both drivers in isolation from
tools and test peers that ask for both protocols. Dial's `h2` feature allows offers, independently
of the engines. HTTP turns it on with its own `h2`. Each caller states what it can accept,
including when other crates enable more features on dial. The `http1` sweep includes dial.

**server** keeps the application in `web/` and `router.rs`, and the streaming connections in `streaming/`. A driver
dispatches through `streaming::Service`, a private trait with three methods. The application hands back its reply and the
server settles the upload. The callback and streaming drivers still share one HTTP/1 loop. `web::blocking::Server` and
`web::runtime::Server` belong to the application, and hand themselves to an engine below that knows the trait alone.
Below both halves are the errors that an application puts into an `io::Error` (`issues.rs`, `content.rs`), the settings and
the events. The driver shows such an error without quoting anybody and copies it for a worker, and a `dyn Error` can be
asked for a type that is known only. The lint `server-application-boundary` keeps the names of the application out of all else.

**Test kit**: `codings` (1.9k lines, with `mbrotli`, `twox-hash`, `crc32fast`) leaves `straumr-test-support` for an unpublished `straumr-test-codings`. The other
kits stay, `straumr-test-ws` with its 16 lines too: each stands on the finished crate that it is for, and costs nothing.

## Why each border

| Border | Who uses the part alone | What it saves | What the compiler refuses then | Crossed by changes |
|---|---|---|---|---|
| pki / tls | Tools for CAs and requests, offline validation (`CertificatePolicy` is one already), WPAD in the proxy | A verifier builds no TLS. MPL data in one place | Validation that knows alerts, handshakes, versions | 33 of 65 commits |
| dial / http | ws, proxy | ws and proxy depend on no HTTP client. The heavy parts were optional already | Dialling that knows requests, pools, bodies | 17 of 31 |
| host / base | http-core, crypto, pki | Little code | Engines that start threads, sleep or open sockets | 3 of 5, too few to say |
| diagnostics / base | Applications, by name in their manifest | Nothing | Parsers that report | as above |

The commits are the last 400 that touched `crates/`, without sweeps. Half to two thirds crossing is much. It is partly these days
of rework, and partly the missing contracts. It says that the cuts inside have to come first, and that moving files is the easy part.

What it costs: every release is of the whole family under one version, so a crate more is a manifest, README and licences, one more
in the order and one more name. Three names are new at once. crates.io lets an account add five in one go. `cargo search` showed
none of them under this family's prefix on that day. That is no promise that they are free.

## Considered and rejected

- **host into base**, and with it diagnostics: above. Codex refused it, and Claude, who had proposed it, gave it up.
- **host into time**: no cycle, and better than today, but engines and pki would still depend on the crate that can fork.
- **time as a small crate of vocabulary beside host**: Codex proposed it and gave it up. Nobody who has base must be kept from a `Timeout`.
- **A crate for documents (X.509) apart from path validation**: names use the limits of validation, OCSP documents its policy, and
  the presentation ties documents to their places. Two crates would share their insides.
- **straumr-ureq** (STR-107): without the feature nobody pays. Under one version for the family it protects nobody from ureq's changes. It would need
  public contracts for reuse, identity and transport errors. Instead: the predicate for reuse loses its `ureq` gates, which now go down to
  the record layer, and a lint keeps the name out of everything but `connector/`.
- **straumr-ws-core**: its drivers are the only ones on top, TLS and dialling are features, and 21k lines can be held.
  Instead: a directory `engine/` with its own errors, which makes nothing visible to the crate alone, held by a lint. Reports stay with whoever
  finds the fact. To hand them to the drivers would give every caller of the engine a queue to empty, and an external driver could lose them.
- **straumr-proxy-protocol** (STR-287): it would spare a user of SOCKS alone the TLS, and nobody in the family is one. Logins, nonces and
  forwarding are shared with the connector. Instead: a directory that does not name routes, discovery, dialling or `ConnectError`.
  `auth/mod.rs` does so today.
- **A crate for HTTP/2**: it reads private heads, budgets and grammar of http-core. A feature gives the saving.
- **A crate for names and public suffixes** (CON-050): names are used by dial and server too, which have pki anyway. Suffixes are used outside
  of validation by the proxy alone (`pac/wpad.rs`), which has it through TLS.
- **A crate for Core Foundation**: one file, with two users, pki and proxy. It stays in base, on macOS only.
- **A fetcher for PAC scripts given from outside**: it would hand direct connection, cutoff, bounds and the meaning of errors to every user.
- **Dividing crypto**: large, but what it is made of shares dispatch, wiping and vectors, and after the move of entropy nobody
  is left who takes it for something trivial, but ws without `tls` (SHA-1) and server with `web` alone (SHA-256 for
  tags of files, and a comparison in constant time).

A guard on a module is weaker than a crate: a pattern can miss `super::`, an alias, a grouped import or a re-export. So where a module has to do,
use visibility first, no glob imports from above, then a textlint in `brokkr.toml` for the directory, with rejected cases for each form.

## Order

Each step leaves the workspace building, and carries its own manifests, lockfile, tests, docs, `AGENTS.md`, lints, fuzz and bench inventories
and scripts. `scripts/check_release.py`, `check_tls_evidence.py`, `check_vectors.py` and `ci_required_tests.py` have paths or names of tls written into them.

1. Done. Wiping and entropy to base, sftp off crypto.
2. Done. Vocabulary of time to base, the rest into host, including DNS for now.
3. Done. Feature `h2` in http-core and both drivers, including connector errors and ALPN.
4. Done. Certificate verification, local chain inspection and trust sources to pki.
5. dial: complete, including the switch of ws and proxy. The OS resolver remains in host.
6. Dropped. Two fresh reviews of the code found no second user of either half of `straumr-server`.
   A separate `straumr-web` would have to expose decisions the two share about parking uploads,
   settling failed bodies, reserving workers and replacing replies before committing headers.
   Keeping those operations private lets the server enforce their order. Reconsider only when
   there is a real second user of one half.

At any time: `straumr-test-codings`, and the guards of the ws engine, the proxy protocol and the ureq connector.

A release can be made after 3, 4 or 5. Step 2 removed the old time crate before the first release of host.
