# Hygiene findings: straumr-crypto

Everything whose fix lands in `straumr-crypto`: ciphers, hashes,
randomness, constant time, wiping, CPU dispatch, big integers, curves, RSA and
the lattice schemes, with their vectors.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

The entries were written while this was part of `straumr-tls`. Paths under `tls/`, `x509/` and
`signature_registry/` are in `crates/straumr-tls/src/`.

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

## CRY-006 - Signing reaches for the operating system's randomness by itself

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/src/`.*
*Ambient `OsRng` in signing code that has no failure path of its own.*

The configuration of a connection injects entropy (`EntropySource`), and
`salt_from` in `rsa/private_op.rs` says that an injected source governs everything.
These still reach for the system's:

- `CertSigner::sign` in `x509/signer.rs` (ML-DSA), with no variant that takes a
  source.
- `ambient_salt` in `rsa/private_op.rs`, through `rng::try_os_entropy`, for
  `sign_pkcs1v15` and `PssSpec::sign_with_salt`.

The second degrades instead of failing: with no entropy the blinding salt is zero.
It does report `EntropyUnavailable`, so it is not silent. But the reason written at
`try_os_entropy` is that the callers are infallible, "deliberately not a `Result`",
while `sign_pkcs1v15` returns a `Result` and has an `Entropy` variant in its error
type. The contract and the caller no longer agree. The convenience functions that
name `OsRng` beside a `_with_rng` sibling (`x509/identity.rs`, `Ps256Signer::sign`)
are fine.

Move: `CertSigner::sign` takes the source, and an RSA private operation without
entropy fails.

Enforceable: a textlint that lists the files which may name `OsRng`.

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*
*RSA signing reaches for the operating system by itself.*

`sign_pkcs1v15` and `PssSpec::sign_with_salt` draw the blinding salt with
`ambient_salt()`, which calls the OS and falls back to zero. `CertSigner::sign`
uses them, and calls ML-DSA with a hard-wired `OsRng`. `Ps256Signer::sign` does the
same but has `sign_with_rng` beside it.

So issuing a certificate cannot be given an entropy source, although a TLS
connection can (`EntropySource`), and the fallback to a zero salt cannot be
exercised by a test, because the failure cannot be injected. `sign_pkcs1v15`
returns `Result` and could report the failure; it logs and goes on instead. The
result of an unlucky boot is thus different per path: with a source the signature
fails, without one it is made with weaker blinding.

Make the source a parameter everywhere and let `CertSigner` take one. Enforceable
by a textlint: no `OsRng` or `try_os_entropy` in `rsa/`, `ec/`, `mldsa/`, `mlkem/`
outside tests and `jose.rs`.

The doc of `rng::try_os_entropy` says its callers "sit inside infallible key
constructors". Keys hold no salt any more, and both callers return `Result`.

*From `tls-x509`; paths relative to `crates/straumr-crypto/src/`.*
*One draw of randomness cannot be handed in.*

`CertSigner::sign` with ML-DSA uses `crate::rng::OsRng`. `loopback_mldsa_with_rng` therefore cannot use `self_signed_with_extensions` and goes
through `prepare`, `try_sign` and `finish` by hand, while `loopback_server_with_rng` beside it uses the normal way. The rustdoc
points others to the same detour. RSA and ECDSA are deterministic here (with the blinding aside). Move: `CertSigner::MlDsa(&key, &mut dyn CryptoRng)` or
`sign_with(rng)`. Enforce: the signature. Otherwise this scope is clean: the clock is always passed in, and nothing reads the
environment, the working directory or a file.

Bench: PARTLY - `brokkr bench cert-issue --key rsa2048,mldsa65`, wall: `CertSigner::sign` with its own draw from the system (`signature` hands its randomness in). It should not move. Missed: signing without entropy, which is for a test.

## CRY-015 - No operator can find out which kernel runs

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Whether AES runs on instructions or on the bitsliced circuit is a difference of
orders of magnitude, and `aes_gcm_accelerated` also changes the order of suites in
the ClientHello. A guest whose hypervisor hides one CPUID bit drops to software in
silence: `detect` in `cpu.rs` requires the whole set, rightly. The only report,
`bench::kernels`, exists under `cfg(straumr_bench)`, and there is no diagnostic
event. This is the silent degradation on a host that differs, and it costs a
support case each time.

Move: make the report a normal public function, or report one event at the first
use. `kernels()` as it is discloses nothing secret.

Enforceable: not needed beyond the function being there.

Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask sandybridge,portable --bytes 67108864`, wall and record.child.kernel_aes and kernel_gcm: what the silent fallback costs, and which kernels ran. Missed: that a program outside the bench build can ask.

## CRY-025 - The wide x86 kernels for ECB and CBC serve one private key file

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cipher/aes/x86_wide.rs` holds ECB and CBC in three widths on raw pointers, with
most of the file's `unsafe`. Who calls them:

- CBC: only `der/pkcs8/pbes2.rs`, to read or write one encrypted private key of a few
  KiB, after hundreds of thousands of PBKDF2 iterations. TLS has no CBC suites.
- ECB, inverse: `AesKey::decrypt_blocks` is called only by the generic loop of
  `Cbc::decrypt`, which is not reached when there is a wide tier. So
  `ecb::<_, true>` runs in tests only.
- ECB, forward: `Gcm::gctr` on a wide tier gets the tail of less than one block, and
  the whole buffer only when a tag did not match and the rollback runs.

So several hundred lines of unsafe vector code speed up nothing that anyone waits
for. `enc_keys`, `encrypt_n` and `round_fence` in the same file are needed by the
fused GCM kernel. The rest can go: CBC over `encrypt_block` and the narrow
`decrypt_blocks`, `gctr` over the narrow `encrypt_blocks`. AES-128 in CBC is used by
tests only, since PBES2 here is AES-256.

What tells that it is dead: `cipher` is private, and the calls above are all that
`grep` finds in the workspace.

Enforceable: `cpu::levels` records which kernels were entered. A test that runs the
TLS and PBES2 paths and lists the entries never reached would find this kind again.

Bench: PARTLY - `brokkr bench key-load --form encrypted`, wall, for CBC decryption, which PBKDF2 hides: no change is the expected result. `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask none --record-bytes 200,16384`, wall, for the tail that `gctr` takes. Missed: CBC encryption (no bench writes an encrypted key) and the rollback after a wrong tag.

## CRY-027 - No-op markers beside a checker that exists

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`ct/mod.rs` has `declassify`, `declassify_val` and `declassify_value`, all empty,
and says that "no taint checker consumes them". One does exist now:
`mldsa/memcheck.rs` marks memory for Valgrind, and `mldsa/mod.rs` has its own
`release` and `release_bit`, which mark and then call the empty ones. A comment in
`bignum/montgomery.rs` still speaks of declassifying "for the taint" run. So there
are two sets for one idea, and the instrumented one covers ML-DSA alone, while
`docs/security.md` lists as missing a taint study across the primitives.

Move: put the Memcheck request into `ct::declassify*` under the same `cfg` and drop
`release`. Then each place in EC, RSA, ML-KEM, HMAC and the AEAD opens that is
already annotated becomes checkable by the same ignored test with more secrets
marked. This turns documentation into a check, and is the largest gain in this
report for its size.

Enforceable: by the Valgrind test, by hand, and by removing the second pair.

Bench: N/A

## CRY-030 - Where two kernels of purecrypto came from is not known

*From `tls-symmetric`; paths relative to `crates/straumr-crypto/`.*

`NOTICE` credits purecrypto, and BearSSL for the AES circuit whose gate order it follows. The Poly1305 arithmetic and the
AVX2 SHA-512 kernel came with purecrypto as well. Their comments named poly1305-donna and OpenSSL before, and now
describe the arithmetic and the layout. Whether purecrypto copied code from either, or wrote the same algorithm, was not
established. Under the licence of OpenSSL that would need a notice.

Move: compare the two files with both projects, at the revision of purecrypto that `NOTICE` names, and credit or rule out
each.

Bench: PARTLY - if other code has to replace them: `brokkr bench digest --algo sha512 --mask haswell` for the AVX2 SHA-512 (check record.child.kernel_sha512), wall, and `brokkr bench tls-bulk --suite tls13-chacha20 --mask sandybridge,haswell --record-bytes 200,16384`, wall, for Poly1305. Missed: Poly1305 without the cipher. Where the code came from is no measurement.

## CRY-033 - What a signature algorithm is, is spread over about ten matches

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`signature_registry/mod.rs` opens by saying that a single static table replaced
the hand-rolled switches. The `registry!` table holds the entry and its name.
Everything else is a separate match that has to be edited with it:

| Fact | Where |
|---|---|
| scheme to algorithm | `find_by_tls_scheme` |
| schemes and offer order | `SCHEMES` (15 entries, literal length) |
| RSA signing preference | `RSA_SCHEMES`, `tls/crypto/sign.rs` |
| PSS scheme to digest | `rsa_pss_digest`, `tls/crypto/sign.rs` |
| digest to the pair of PSS schemes | `tls12_names` |
| digest and key form to PSS entry | `resolve`, `signature_registry/resolve.rs` |
| any-curve entry to its pairs | `operations` |
| pair to curve | `curve` |
| which key makes it | `operation` |
| digest and encoding size | `rsa_fits` |
| ML-DSA set to scheme | `SigningKey::schemes`, `tls/crypto/sign.rs` |
| ML-DSA set to entry | the `entries!` macro in `signature_registry/mldsa.rs` |
| issuance identifier | `SignatureAlgId`, `x509/signer.rs` |

Several end in a wildcard, so the compiler does not ask about a new entry:
`rsa_fits` answers `false`, `curve` answers `None`, and `operation` treats
anything unknown as ECDSA. A forgotten arm therefore gives an algorithm that is
registered and permitted but silently never usable.

The copies agree today, and `a_tls_scheme_has_one_meaning_for_a_version_and_use`
pins the scheme mapping, including that whatever verifies is in `SCHEMES`.

Better shape: one row per algorithm in `registry!`, with family, digest, curve or
parameter set, key form, TLS 1.3 scheme, TLS 1.2 scheme and OID. The matches
become lookups in it. `SignatureAlgId` could be `AlgorithmId` plus PSS parameters.

Enforceable: yes, by type. With the fields in the row, a missing fact does not
compile. As a first step, remove the `_` arms on `AlgorithmId`;
`clippy::wildcard_enum_match_arm` on this module would hold that.

Bench: N/A

## CRY-047 - `MAX_RSA_BITS` cannot be changed

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`min_rsa_bits` is a field that callers can set. The maximum is a constant with no
way in. A caller with an RSA-16384 root cannot admit it, and one who wants to cap
verification cost at 4096 cannot either. The minimum can also be set above the
maximum. Then no RSA is left, which is documented and not refused where it is set.

Bench: N/A

## CRY-056 - Four shapes for "it did not verify"

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`rsa`, `ec` and `mldsa` have an `Error` enum each, `ec::x25519` has
`X25519Error`, a one-variant enum outside `ec::Error`, and `mlkem` a unit struct.
Display texts of `ec::Error` say "ECDSA" for a type that ECDH returns as well. No
harm, but TLS-008 comes from each module deciding alone.

Bench: N/A

## CRY-057 - Wiping is done by the type and again by hand

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`BoxedUint` implements `Drop` and wipes itself. On top of that:

- `rsa/private_op.rs` calls `.zeroize()` on `BoxedUint` locals about forty times,
  including `core::mem::swap` dances whose only purpose is to wipe the old value.
- `BoxedRsaCrt`, `BoxedRsaOtherPrime`, `BoxedRsaPrivateKey`,
  `BoxedEcdsaPrivateKey` and `BoxedEcdhPrivateKey` have `Drop` impls that wipe
  fields which wipe themselves. For the two EC keys and the two CRT structs that is
  all the impl does.

The cost is not the second write. It is that the code reads as if forgetting a line
were a leak, so each new local gets one, and the arithmetic is hard to see.
`invertible_blinder`, `raw_private_full_width` and `derive_crt_boxed` in the same
file rely on the drop and are correct.

Where the type does not wipe, the hand-written calls do matter, and there the style
varies too: `mlkem/indcpa.rs::pke_keygen` wipes `g_in`, `g` and `sigma32` at the
end of the function, and an unwinding panic before that skips it. The rest of the
file uses `Zeroizing`. `boxed_montgomery.rs` calls `zeroize_limbs` at the end of
each function on plain `Vec<Limb>`, over twenty times, where `Zeroizing` or a
scratch type would do it once. `BoxedMontModulus` itself holds `Vec<Limb>`.

Rule to adopt: a secret is held in a type that wipes on drop. Then `.zeroize()` is
needed only inside such types. Enforceable by a textlint on `\.zeroize\(\)` in
`rsa/`, and by making `BoxedUint::zeroize` private to `bignum`.

Bench: COVERED - `brokkr bench signature --key rsa2048,rsa4096`, kv.us_per_op, for the wipes in `private_op.rs` and `boxed_montgomery.rs`; `brokkr bench key-load --key rsa2048,ecdsa-p384` and `brokkr bench mlkem --op keygen`, wall, for the keys and `pke_keygen`.

## CRY-059 - What a signature does about faults and randomness depends on the algorithm

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

RSA checks each result with the public key, twice in TLS. ML-DSA always mixes in
fresh randomness. ECDSA is deterministic (RFC 6979), unchecked, and has no way to
add randomness. Each choice is defensible, and none is written down as a choice.
`CPU.md` describes the RSA side. Deterministic ECDSA without a check is the case
that fault attacks are usually described for, so either a check in
`BoxedEcdsaPrivateKey::sign_prehash` or a line in `docs/security.md` under the
known trade-offs is due.

Bench: COVERED - `brokkr bench signature --key ecdsa-p256,ecdsa-p384`, kv.us_per_op, before and after a check of each ECDSA signature or added randomness; `brokkr bench tls-negotiation --identity ecdsa-p256,ecdsa-p384`, kv.us_per_handshake, for a handshake. The RSA check is in `signature --key rsa2048`.

## CRY-060 - The blinding cache is guarded by convention

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`BlindingCache` (`rsa/private_op.rs`) keeps a try-lock in one atomic and the
protected words in a `Vec<AtomicU32>` that anybody with `&self` can read or write.
`load`, `store`, `gather` and `take_locked` need the lock and do not ask for it.
`try_lock` returns a guard with no access to the data, so the guard and the data
meet only because `take` calls both in the right order. All of it is private to the
file and the one caller is correct.

`BlindingLock` could own the operations: move `load`, `store`, `gather` and
`take_locked` onto it, and the safety is structural. The crate requires `std`
(`lib.rs` says so), so `std::sync::Mutex::try_lock` around a plain
`Vec<BoxedUint>` would do the same without splitting limbs into halves. The module
doc presents "no `std::sync` lock" as a feature; the reason for it left with
`no_std`. A poisoned mutex can count as busy.

Bench: COVERED - `brokkr bench --rounds 3 --versus threads signature --key rsa2048 --threads 1,2,4,8`, kv.ops_per_second and kv.busy_per_op; one thread shows the plain cost of the lock and of the split limbs.

## CRY-067 - "Boxed" no longer distinguishes anything

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`BoxedRsaPublicKey`, `BoxedRsaPrivateKey`, `BoxedEcPublicKey`,
`BoxedEcdsaPrivateKey`, `BoxedEcdhPrivateKey`, `BoxedEcdsaSignature`,
`ec::boxed`, `derive_crt_boxed`, `miller_rabin_boxed`, `inv_mod_ct_boxed` and more
were named against const-generic siblings. There are none left except
`Uint` / `BoxedUint` and `MontModulus` / `BoxedMontModulus`. The prefix is in the
public API and says how the number is stored. AGENTS.md asks for renames of this
kind while the crates are new.

The test `ecdh_p256_matches_const_generic` (`ec/boxed.rs`) says it compares with
the const-generic implementation. It checks that two parties agree.

Bench: N/A

## CRY-068 - The generic P-256 engine, and point formulas written twice

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`curve_params!` builds `P256_ENGINE`, a complete generic engine. Production uses it
for decoding a point (`is_on_curve`, `decompress`) and for its constants. All its
scalar multiplication on P-256 is for tests, as an oracle. That is a fair use, but
the code does not say that the P-256 instance is half a test tool.

The complete addition formulas for `a = -3` (Renes, Costello, Batina, algorithms 4,
5 and 6) are transcribed twice, in `ec/weierstrass.rs` (`add_complete`, `double`)
and in `ec/p256.rs` (`point_add`, `add_mixed`, `double`), step for step. Only the
field differs. A small `Field` trait would leave one transcription, and `CurveArith`
shows the crate knows how. `P256` as a struct holds only the constant `b` and is
built with `new()` for each operation; it could be a unit type.

Bench: COVERED - `brokkr bench signature --key ecdsa-p256,ecdsa-p384 --op sign,verify,keygen` and `brokkr bench key-agreement --group p256,p384`, kv.us_per_op, for one transcription of the formulas; `brokkr bench x509-parse --case cert-leaf`, wall, for decoding a P-256 point with the generic engine.

## CRY-069 - `safegcd` supports sizes that only its tests use

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`SafegcdModulus` is instantiated three times in production: the prime and order of
P-256 and the prime of curve25519, all of four limbs. P-384 and P-521 invert with
Fermat in `ec/weierstrass.rs`. The support for up to nine limbs, the closed-form
bound and its extra round, `MAX_FIELD_LIMBS` and arrays of ten limbs where five
would do ("the 256-bit path only pays the larger stack frame") serve tests alone.
The doc of `MAX_FIELD_LIMBS` in `ec/mod.rs` says the field inversion is sized by
it, which is true and has no reason.

Either use it: `p256.rs` claims about six times over Fermat for its order, and
P-384 is the preferred curve of the private profile. Or cut it to four limbs. This
is the one place where the dead generality is probably worth making live; I have not
measured it. ECDSA on P-384 is in the bench `signature`, ECDH in `key-agreement`.

Bench: COVERED - `brokkr bench signature --key ecdsa-p384 --op sign,keygen` and `brokkr bench key-agreement --group p384`, kv.us_per_op, for safegcd in place of Fermat; the same with `ecdsa-p256`, `--group p256` and `--group x25519` for a cut to four limbs. P-521 is in no bench.

## CRY-070 - Constants of a curve are stored in a struct that already has them as a type

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`Engine<C, L>` copies sixteen constants of `C: CurveParams` into fields, in a
`static`, while `mul` uses `C::P` directly for speed. Whether `add` uses `self.p`
and `mul` uses `C::P` is then a matter of habit. The engine could be a zero-sized
type over `C`.

Bench: COVERED - `brokkr bench signature --key ecdsa-p384 --op sign,verify,keygen` and `brokkr bench key-agreement --group p384`, kv.us_per_op. P-521 is in no bench.

## CRY-071 - The type-erased oracle

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

`weierstrass::oracle` (`Curve`, `AnyPoint`, about 230 lines under `cfg(test)`)
describes itself as what "the runtime-curve layers see". It was that; now only
tests see it, and it still wipes test scalars. A macro like `with_curve!` over the
generic functions would let the tests run on `Engine` itself.

Bench: N/A

## CRY-072 - Keys on the heap, arithmetic on the stack

*From `tls-pubkey`; paths relative to `crates/straumr-crypto/`, or its `src/`.*

EC keys and signatures are `BoxedUint`, and every operation converts with `narrow`
and `widen`. `narrow` cuts off high limbs silently and its doc says why that is
safe. This boundary is the reason for the second range check (CRY-044), and for the
`expect("validated nonzero scalar")` in `ecdsa::public_key`. A
`[u8; 66]`-backed or `Uint<9>` scalar with a private constructor would carry the
validation in the type. A larger change; I note it because three findings come from
it.

Bench: COVERED - `brokkr bench signature --key ecdsa-p256,ecdsa-p384 --op sign,verify,keygen`, kv.us_per_op, and kv.allocations_per_op with `--build allocations`; `brokkr bench key-load --key ecdsa-p256,ecdsa-p384`, wall and the same allocations, for the import.

## CRY-083 - Comments of key tests name the wrong check, the wrong tracker or an old review

*Paths relative to `crates/straumr-crypto/src/`.*

- The doc comment of the test `ec_pkcs8_openssl_interop` in `ec/boxed.rs` cites a use case "from issue #24".
  straumr#24 is another matter, so the number is that of some other tracker.
- The test of an even public modulus in `rsa/tests/encoding.rs` says that such a value must never reach `MontModulus::new`,
  whose assertion would panic in the verify path. RSA never uses `MontModulus`, which is for the curves. The assertion
  that matters is that of `BoxedMontModulus::new`.
- `rsa/tests/boxed.rs` still has "I-2:" on `rsa_rejects_modulus_above_16384_bits` and "HIGH-severity" on the test of
  an even modulus through the parser. The text rule `no-audit-labels` in `brokkr.toml` matches neither form.

Bench: N/A

## CRY-084 - A set whose element has a high tag number is refused, also where nobody looks at it

*Paths relative to `crates/`. From reading, not run.*

`Reader::read_tagged_set_of` in `straumr-crypto/src/der/mod.rs`, under `read_set_of`, goes over the elements with
`read_element`, which refuses a tag number of 31 or more. The values of an attribute can be of any type, and
`read_unknown` is there for such places. So a PKCS#8 private key with a sound attribute whose value is, say,
`9f 1f 00` is refused as malformed, although attributes are neither enforced nor kept. The same reader is under the
attributes of a certificate request (`straumr-tls/src/x509/csr.rs`), the names (`x509/name.rs`) and a check in
`x509/cert/parse.rs`, so each has to be looked at before it changes. It takes a file with such an attribute, and
nobody is known to write one.

Bench: N/A

## CRY-085 - The public PBES2 decrypt accepts some wrong passwords of a CBC file, and the doc says otherwise

*Paths relative to `crates/straumr-crypto/src/`. From reading, not run.*

The doc of `CipherChoice::Aes256Cbc` in `der/pkcs8/pbes2.rs` says that "the PKCS#8 structural parse on decrypt is the
integrity gate". That holds for the readers of private keys, which go through `decrypt_private_key`. The public
`decrypt`, `decrypt_with_limits` and `decrypt_pem` check the padding alone, so a wrong password or a damaged file
returns other bytes as a success whenever the padding happens to be sound. Their docs do not say it, and the helper
`synthetic_pkcs8` of the tests relies on it. Move: say it on the three functions and on the variant, or parse there
too. It takes a caller of these functions itself; the key readers are not affected.

Bench: N/A
