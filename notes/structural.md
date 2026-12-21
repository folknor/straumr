# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong. Type-axis findings
are in `types.md`, scattered decisions in `consolidations.md`, and defects in
`bugs.md`. Many of the moves below are the home those entries ask for, and they
say so.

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

## Crypto primitives

## STR-032 - One capability-level test harness for every crypto kernel

Reported by the tls-crypto-sym hunter.

Every accelerated kernel has its own ad hoc "differential versus scalar" test,
with its own xorshift generator (`poly1305.rs`, `keccak_x4.rs`, ...), sharing
only the `cpu::report_kernel` reporter. With capability
tokens (CON-024), a single `for caps in cpu::test_levels()` harness could run
every primitive's KAT suite at every level. That is what `wide_x86::test_cap`
does for AES and GHASH only (`cipher/wide_x86.rs`), while the other kernels are
tested by calling them directly instead. `cpu::TestProfile` (selected by
`STRAUMR_TEST_CPU`) is a global mask, not a per-level loop.

---

## Server

## STR-057 - Server tests are named after drivers; the decisions want one conformance table

Reported by the server hunter, who did not read the integration tests and says
so.

The integration tests are named after drivers (`blocking.rs`, `web.rs`,
`runtime.rs`, `stub.rs`, `tls.rs`). The decisions in `consolidations.md`'s
server entries are per-exchange and should hold for every driver. Move: one
conformance table (a wire input, then the expected bytes or outcome) run against
`blocking::Server`, `web::blocking::Server`, `runtime::Server`,
`web::serve_connection`, `App::exchange` and `Stub`. Per-exchange drift
between drivers is exactly what such a table catches and per-driver files do
not.

A smaller note: `web::Config::idle_buffer_bytes` (`web/drive.rs`) is 0 by
default, and with
`shrink_idle_above(0)` every keep-alive wait longer than 1 s frees the buffers,
which is probably intended. `Memory`'s `idle_read` never calls `shrink`, so
`App::exchange` cannot test that path.

---

## SFTP and family tests

## STR-076 - SFTP tests: no round-trip property test of the wire model

Reported by the sftp hunter.

The `tests/common` fake server hand-encodes replies separately from `wire.rs`,
which the hunter calls good: an independent oracle. But nothing in-tree encodes
the server side from the typed model, so there is no round-trip property test
(`tests/wire.rs` uses proptest only for damaged input)
(`Request` encode → server decode, and the reverse). Move: a small `#[cfg(test)]`
or `test-support` server codec, which allows proptest round-trips without
weakening the hand-written oracle.
