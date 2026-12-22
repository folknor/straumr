# Findings from the error model review

Two readers reviewed the error model of the whole workspace independently, at
`41aa0df` and `1c01bab`. Everything here comes from reading unless an entry says
otherwise; nothing was run. "Both" means that both readers found it.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, or verified incorrect, owes comments at the code
   sites it names before it is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents.

Paths are relative to the crate's `src/` unless they name the crate.

---

## Faults

Behaviour, or a promise in the documentation, that is wrong whatever shape the
error types get.

### Left out of the merge

Smaller points of the two reports that had no entry, and eight found while the
design was made (ERR-59 to ERR-66), and what the landings came across.

**ERR-110 - An entropy error can carry somebody else's text.** `RngError::HostUnwritten`
in straumr-tls's `rng/mod.rs` holds a `&'static str` and is public, so an `EntropySource`
of the application can put anything in it, a setting it keeps in a static for one. Both
formatters print it, and `tls::Error::Entropy` and `VerifierUnavailable` pass it on. The
crate's own three texts, in `rng/host_fill.rs`, are harmless. Move: an enum of the three.

**ERR-130 - TLS reads nothing more once a write has failed.** `TlsStream::readable`
in straumr-tls's `stream.rs`, for both drivers, gives the output's failure instead of
asking the transport. So what the peer sent before it closed stays unread: an early
answer to an upload, which straumr-http looks for after a failed write and finds only
without TLS, and the alert that refuses a client certificate over TLS 1.3, if our
request runs into a closed socket. `pump` in straumr-http's `session.rs` prefers that
alert already. Move: after a failed output let a read take what is ready, without
waiting, before it reports the failure. By reading.

---

## Decisions

Changes to the model itself. They break public types, which is free only before the
first release. Each carries the readers' proposal. **Not to be worked before the
user has ruled on them.**

**ERR-40 - One rule for messages.** Some errors print their source and also return it,
so a chain is printed twice. straumr-http, straumr-proxy and straumr-ws are done.
Proposal: a full sentence about this layer, the cause only in `source()`.

**ERR-41 - `#[non_exhaustive]` where a set will grow.** Every error type of
straumr-http, straumr-proxy and straumr-ws has it. `Dispatch` can stay closed. Both. A compile-time check that every public error is
`Send` and `Sync` belongs to the same change.
