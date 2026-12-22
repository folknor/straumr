# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong.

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

## Server

## STR-330 - A layer cannot wrap a reply's body without starting it

`Reply::into_reader` in `straumr-server/src/web/reply.rs` is the only way for a
layer to put something around a body, and it starts a synchronous one there and
then. So a producer runs for a HEAD request, for a head that the driver then
refuses, and for a reply that an outer layer throws away, all of which the
driver itself avoids, and a synchronous layer holds one place under
`App::max_workers` while its body needs a second. The layer also has to build the
head again. Move: a lazy `Reply::map_body` over the deferred start that `compress`
already uses (`Source::Transform`), with `compress` as its first user. To settle:
what it does with a buffered reply (one that answers a failed upload has to stay
buffered, and a 204 has no body), when a known length survives, how the check of
a body declared empty goes through it, and whether the blocking server can still
run a wrapped synchronous source in place. From reading, not run.

## TLS

## STR-420 - A CRL refused for an extension says its algorithm is unsupported

In `straumr-tls/src/x509/crl.rs`, `validate_extensions` and the entry loop answer
`Error::UnsupportedAlgorithm` for a delta CRL, an issuing distribution point and
any unknown critical extension, so `CrlStore::add_der` reports "invalid CRL
(unsupported X.509 algorithm)" for a CRL whose algorithm is fine. A root refused
for the same reason gets `StoreError::UnsupportedCritical` with the identifier.
Only the reason is wrong: the CRL is refused either way. Move: a typed refusal
that carries the identifier and whether the list or an entry had it, and the two
matching rows of `REFUSED` in the crate's `tests/limbo.rs`. The x509-limbo
comparison shows it (`crl-unknown-critical-extension` and
`entry-unknown-critical-extension`).
