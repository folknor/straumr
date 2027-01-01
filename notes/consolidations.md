# Consolidations from the design hunt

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

One decision that is answered in more than one place. The unit of an entry is the question.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## CON-192 - Who reads the patience of the tests, and which times follow it?

*Hunter `test-kit`; paths relative to `crates/`.*

- **`patience`** is parsed in Rust and again by a regular expression in `scripts/check_workspace.py`.
  They agree now. The script could run the one test that reads it.
- **`patience()` against own times.** Several proxy tests keep `CONNECT_TIME = 10 s` for connectors
  on the system's clock and server tests have `PROMPT = 5 s`. `PROMPT` is documented and
  deliberate. A real-time connect limit equal to the default patience is not adjustable on a slow
  machine, where only the patience is raised.

## CON-194 - Is a reallocation an allocation?

*Hunter `test-kit`; paths relative to `crates/`.*

**Allocation counting** exists as `Counting`, `Heap` and the bench's `Counting`, with three
definitions of what a reallocation is: an allocation in the first two, its own count in the bench.
Numbers from tests and benches cannot be compared.

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`alloc.rs` and `straumr-test-support/src/counting.rs` are two counting allocators. They answer different questions (all threads and size classes against one thread), so this is a duplicate of code and
not of a decision. Leave it, but use one definition of whether a reallocation is an allocation: `counting.rs` counts it as one, `alloc.rs` does not. Figures from tests and benches with the
same name do not agree.

## CON-196 - How is a scratch directory named?

*Hunter `test-kit`; paths relative to `crates/`.*

**`Scratch` in the fuzz watchdog.** `devtools/fuzz-engine/src/watchdog.rs` builds unique names from
the process ID and the time, where the kit has a counter and exclusive creation. Harmless, but the
same question.

## CON-201 - HTTP/2 frame builders outside straumr-test-support

straumr-test-support::http2 owns the frame reader, writer and names. These still build frames by
themselves: devtools/bench, with a `header` of its own in src/wire.rs for http_client/peer_h2.rs and
server/load/h2.rs, and devtools/fuzz-ws/src/pump.rs.

## CON-220 - The layers of crates are explained once for each crate

`docs/lints.md` has a section for each crate whose modules are layers (`straumr-sftp`, `straumr-pki`, `straumr-tls`,
`straumr-http-core`), with nearly the same explanation each time: what the textlints find, that tests are left out, and
what the files that are the root of a layer may not say. One section with a table of crates and rules, and each crate's
own exceptions, would do.
