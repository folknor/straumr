# Hygiene findings: straumr-crypto

Everything whose fix lands in `straumr-crypto`: ciphers, hashes,
randomness, constant time, wiping, CPU dispatch, big integers, curves, RSA and
the lattice schemes, with their vectors.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

The entries were written while this was part of `straumr-tls`. Paths under
`tls/`, `x509/` and `signature_registry/` are in `crates/straumr-tls/src/`.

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

## CRY-030 - Where two kernels of `purecrypto` came from is not known

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/`.*

`NOTICE` credits `purecrypto`, and `BearSSL` for the AES circuit whose gate
order it follows. The Poly1305 arithmetic and the AVX2 SHA-512 kernel came with
`purecrypto` as well. Their comments named poly1305-donna and OpenSSL before,
and now describe the arithmetic and the layout. Whether `purecrypto` copied code
from either, or wrote the same algorithm, was not established. Under the licence
of OpenSSL that would need a notice.

Move: compare the two files with both projects, at the revision of `purecrypto`
that `NOTICE` names, and credit or rule out each.

Bench: PARTLY - if other code has to replace them: `brokkr bench digest --algo sha512 --mask haswell` for the AVX2 SHA-512 (check record.child.kernel_sha512), wall, and `brokkr bench chacha20poly1305 --part poly1305 --mask sandybridge,haswell,none --message 64,200,256,384,16384`, kv.ns_per_message, for Poly1305 by itself. Where the code came from is no measurement.

## CRY-068 - Point formulas written twice

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

The complete addition formulas for `a = -3` (Renes, Costello, Batina, algorithms
4, 5 and 6) are transcribed twice, in `ec/weierstrass.rs` (`add_complete`,
`double`) and in `ec/p256.rs` (`point_add`, `add_mixed`, `double`), step for
step. Only the field differs. A small `Field` trait would leave one
transcription, and `CurveArith` shows the crate knows how. `P256` as a struct
holds only the constant `b` and is built with `new()` for each operation; it
could be a unit type.

Bench: COVERED - `brokkr bench signature --key ecdsa-p256,ecdsa-p384 --op sign,verify,keygen` and `brokkr bench key-agreement --group p256,p384`, kv.us_per_op, for one transcription of the formulas; `brokkr bench x509-parse --case cert-leaf`, wall, for decoding a P-256 point with the generic engine.
