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

## TOOL-033 - Nothing measures the arithmetic of P-256

*From `tls-pubkey` and `tooling`; paths relative to the repository.*

The timing tests inside `straumr-tls` are gone, since `brokkr bench` replaced them. Two of them measured what no bench
does: the field and the group operations of P-256. ECDSA, ECDH and RSA signing have benches of their own now,
`signature` and `key-agreement`. If somebody works on that code, `devtools/bench/src/crypto.rs` is the place for one.

Bench: PARTLY - `brokkr bench signature --key ecdsa-p256 --op sign,verify,keygen` (kv.us_per_op) and `brokkr bench key-agreement --group p256` (wall): whole operations. A single field or group operation is not measured by itself.

## TOOL-043 - The lint that keeps tests off the machine's trust does not know the shared proxy connectors

*Met while reviewing; paths relative to the repository.*

The textlint `test-trust-owner` in `brokkr.toml` matches `SystemTrust::new(` and `SystemTrust::with_extra_roots(`.
`ProxyConnector::shared_system()` and `HttpConnector::shared_system()` of `straumr-proxy` reach the same trust, so a test
that calls one in a process without known roots would depend on the machine and pass the lint. No test does: the one that
calls them, `crates/straumr-proxy/tests/shared.rs`, names its own bundle in a child process. It takes a new test.

Move: add the two names to the pattern for code under `tests/` and test modules, with the marker on the test that is meant
to call them.

Bench: N/A

## TOOL-044 - Six pages are excused from the documentation step of the gate

*Paths relative to `crates/`.*

The gate runs rustdoc over every build shape and refuses a broken link (`docs/lints.md`). Six files link to items that a
missing feature takes away, and `[lints] allow_exact` in `brokkr.toml` excuses them, since others were editing those crates
when the step came in. An entry hides every broken link of its file, also a new one that breaks with all features on, until
the release script finds it. The links, all fine with every feature:

- `straumr-http/src/clock.rs`, `SystemClock`, and `straumr-http/src/body.rs`, `Self::reader`, in the sweep `http-tokio`.
- `straumr-server/src/events.rs`, `crate::web::Next::run` and `crate::web::Reply::into_reader`, and
  `straumr-server/src/failure.rs`, `crate::web::Body` and `crate::web::Body::collect`, in `default`, `minimal` and `server-stub`.
- `straumr-server/src/web/reply.rs`, `super::App::compress`, in `server-web`.
- `straumr-tls/src/stream/asynchronous.rs`, `Self::new_async`, in `default` and `minimal` when `-p` selects the
  published crates alone. In the full gate another member turns `tokio` on, and brokkr calls the entry stale each time.

Move: name them as code without a link, and take the entry of each file out in the same change. That brokkr calls an entry
stale is not enough to go by, and another broken link can keep it alive.

Bench: N/A

## TOOL-045 - The tests of straumr-http do not compile with `blocking` and without `high-level-client`

*Met while checking two packages alone; paths relative to `crates/straumr-http/src/`.*

The test module of `socket.rs` is `#[cfg(all(test, feature = "blocking"))]`, and `queued_lookup_timeout_has_a_local_cause`
in it imports `BlockingClient`, `Config`, `ErrorKind` and `Request` from the crate root, which exist only with
`high-level-client`. `brokkr check -p straumr-proxy -p straumr-http` meets it: the sweep `minimal` turns the default
features off and straumr-proxy asks for `straumr-http/blocking` alone. The full gate does not, since another member of the
workspace turns the feature on.

Move: put that test behind both features.

Bench: N/A
