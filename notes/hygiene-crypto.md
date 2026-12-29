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

## CRY-015 - Only a bench build reports the selected kernels

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

A caller can ask `cipher::aes_gcm_accelerated` whether AES-GCM would use
hardware instructions. TLS uses that answer in `tls/crypto/suite.rs` to order
suites. The caller cannot ask which kernels the dispatcher chose.
`bench::kernels` is available only under `cfg(straumr_bench)`. A guest whose
hypervisor hides an instruction can fall back to software without an event.

Move: make the report a normal public function, or report one event at the first
use. `kernels()` as it is discloses nothing secret.

Enforceable: not needed beyond the function being there.

Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask sandybridge,portable --bytes 67108864`, wall and record.child.kernel_aes and kernel_gcm: what the silent fallback costs, and which kernels ran. Missed: that a program outside the bench build can ask.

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

## CRY-069 - `safegcd` supports sizes that only its tests use

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`SafegcdModulus` is instantiated three times in production: the prime and order
of P-256 and the prime of curve25519, all of four limbs. P-384 and P-521 invert
with Fermat in `ec/weierstrass.rs`. In `bignum/safegcd.rs`, support for up to
nine limbs, `MAX_FIELD_LIMBS` and
arrays of ten limbs where five would do ("the 256-bit path only pays the larger
stack frame") serve tests alone. The closed-form bound and its extra round do
not: RSA inverts by them, in the same file, at a width known at run time. `MAX_FIELD_LIMBS` in `ec/mod.rs` re-exports
`MAX_LIMBS` from `ec/weierstrass.rs`.

One option is to use it on P-384. `ec/p256.rs` claims about six times over
Fermat for its order, and P-384 is the preferred curve of the private profile.
Another is to limit it to four limbs. This is the one place where the dead
generality is probably worth making live; I have not measured it. ECDSA on P-384
is in the bench `signature`, ECDH in `key-agreement`.

Bench: COVERED - `brokkr bench signature --key ecdsa-p384 --op sign,keygen` and `brokkr bench key-agreement --group p384`, kv.us_per_op, for safegcd in place of Fermat; the same with `ecdsa-p256`, `--group p256` and `--group x25519` for a cut to four limbs. P-521 is in no bench.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`bignum/safegcd.rs` imports `crate::ec::MAX_FIELD_LIMBS` through `ec/mod.rs` from `ec/weierstrass.rs` to size signed-limb workspace and constrain `SafegcdModulus`. EC itself depends on bignum. A change to the curve family therefore changes scratch space in a lower layer. The heap-width `invert_odd` has a different allocation contract.

Give fixed-width bignum its own supported workspace capacity or accept a statically sized workspace from the instantiating engine. Assert each curve fits at instantiation. EC can derive its own maximum for `values::octets`, explicit parameter parsing and recoding. This removes the reverse import and separates a storage capability from the set of offered algorithms. Keep the shared divstep implementation and independent inverse oracles.
