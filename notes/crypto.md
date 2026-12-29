# Cryptography: algorithms, keys and their formats

Work whose fix lands in `straumr-crypto`: ciphers and digests, curves, RSA, the lattice schemes, private and public keys, envelopes, DER, and randomness, with Base64 and the wiping of memory from `straumr-base` and the callers in TLS that restate what this crate knows. Older entries on the same crate are in `hygiene-crypto.md`. Tests are in `test-suite.md`, chosen numbers in `settings.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# Authenticated encryption

## ALG-001 - An unfinished AEAD key is already a key that is accepted

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**An unfinished AEAD key is already an accepted key.** `cipher/aead.rs::AeadKey::zeroed` returns the same type accepted by Aead::new. TLS 1.2 in `tls/crypto/aead12.rs` even constructs one to ask its mutable slice for the key length before splitting the key block. The observed caller fills both keys. The API documents that omission goes unnoticed. Give the algorithm a length query and accept exact-size material or a derivation returning a complete typed array. Keep scratch storage distinct from an expandable key. Compile-fail tests can forbid expanding a scratch buffer and unit tests can reject wrong lengths. No type proves the provenance of caller-supplied bytes.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cipher/aead.rs` gets the most important distinction right. An AES-256 key and a ChaCha key remain different variants even though their arrays have the same size. But `AeadKey::zeroed` already returns a key acceptable to `Aead::new`. The caller can fill part of `bytes_mut()`, expand, change the bytes and expand again. In TLS 1.2 `RecordCrypter12::derive_pair` needs two live dummy keys just to discover the length and split a buffer. TLS 1.3 `key_iv` instead chooses the array size and whole-key constructor itself.

Give `AeadAlgorithm` a derived key length and an exact-length import operation, with a typed length error for dynamic input. For derivation, let it create private zeroizing storage and run a fallible producer over the exact destination. Publish the key only on success. A callback cannot prove that every byte was written. For the common split-buffer case use exact slice conversion, and for HKDF let the expansion operation own the fill. Retain explicit whole-key construction for known arrays. This distinguishes intentional all-zero material from an unfinished operation. It also removes the need for mutable access to a finished key.

## ALG-002 - Which key, primitive and size belong to an AEAD is written down several times, also in TLS

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cipher/aead.rs` spells this out in `AeadAlgorithm`, `KeyBytes`, the three whole-key constructors, `zeroed`, `bytes_mut`, `algorithm` and `Aead::new`. The AES schedule rows in `cipher/aes/mod.rs` own the corresponding AES input sizes. TLS `crypto/suite.rs` repeats the identity in `AeadAlg::{algorithm,of}`. TLS `crypto/schedule.rs::key_iv` chooses the constructor and expansion width again. TLS 1.2 already asks the key for its width. The mappings agree. The two tests in `cipher/aead.rs` and TLS suite mapping tests catch today's permutations, including the two 32-byte variants.

Generate the key variants, exact storage, constructors, introspection and expansion from one crypto declaration using the primitive key types. Keep the two operational cipher variants where the AES schedules converge. Use the crypto identity directly in TLS with TLS-owned functions for record limits and nonce rules. If a proper subset becomes necessary, define one checked projection to that subset. TLS 1.3 should supply the label and context to a destination of the selected size.

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Algorithm inventory is repeated across a crate boundary and again in a safety assertion.** `crypto/suite.rs::AeadAlg` mirrors the crypto crate's `AeadAlgorithm` with two exhaustive matches. The dependency direction explains why TLS record budgets live in TLS. It does not require a second enum for the same set. `limits.rs` then lists three variants again to check the update cadence. Exhaustive conversions and `a_suite_and_its_algorithm_name_each_other` check today's mapping, but adding a variant need not update that local array. Use the crypto identifier with a TLS-owned exhaustive budget function and iterate actual supported suites in the assertion, or generate the TLS subset and its enumeration together if it must be narrower. Keep independent mapping tests. The separate CPU-dependent ranking in `ranked` is deliberate and already takes a capability flag for tests.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/suite.rs::AeadAlg::{algorithm,of}` are hand-maintained inverses checked by `a_suite_and_its_algorithm_name_each_other`. Generate both from one mapping or use the crypto algorithm directly with exhaustive TLS-specific properties.

## ALG-003 - Sealing and opening are told apart by booleans, and a kernel returns a bare count to resume from

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

In `cipher/gcm/mod.rs`, `fused_bulk(..., true)` seals. In `cipher/chacha20poly1305.rs`, `stitched(..., true)` opens. In `cipher/aes/mod.rs`, the const parameter `DEC` is true for decryption. The first two interfaces encode opposite meanings for the same AEAD operation. Both callers currently pass the intended value. Use separate seal and open entry points backed by sealed direction types where specialization matters. Keep instruction-specific booleans private to the kernels.

GCM returns `Option<(u128, usize)>` and ChaCha returns a `usize`. In both, the count means bytes already transformed, aligned well enough to resume a block counter. It is then used to split the buffer, compute a counter in different units, and choose the rollback region. Have the implementation partition the slice once and return a borrowed result with the untouched suffix and the next counter. On open, return the transformed prefix already under `Rollback`. A fallback can return an empty prefix. The GCM result also carries a GHASH accumulator. Avoid exposing both an independently supplied length and a slice.

The existing guard protects unwinding **after** construction. The kernel must still avoid unwinding between its first store and returning to the guard constructor. Preserve that explicitly, including the allocation-free completion observation in `gcm/fused_x86.rs`. The generic rollback unwind test starts with a guard already armed. It cannot establish that earlier property.

## ALG-004 - The values of a GCM computation are all plain integers

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`GcmCounter::advance` is a useful start. `j0_96`, test-only `j0`, `tag_mask`, `len_block`, `ghash`, `Ghash::update` and `mul_h` otherwise exchange plain `u128`. The most useful split is an initial counter with methods for the mask and first payload counter, a GHASH accumulator with an operation to absorb a **padded field**, and validated message lengths with one length-block encoding. `Ghash::update` pads each partial input on that call. Its name looks like the arbitrary streaming updates of HMAC and Poly1305. A split inside a block has different semantics here. Offer whole blocks for continuation and a separate field-ending operation.

Keep the representation conversion local to each hardware module. The x86 `HTable` is a descending array of transformed powers in `ghash/clmul_x86.rs`. The Arm table in `ghash/pmull_arm.rs` has the first power at index zero. Give each a private struct and operations for the requested group of powers. The different layouts are intentional. A shared array indexing convention would be misleading.

## ALG-005 - Whole blocks are checked again and again because their type forgets them

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Cbc::{encrypt,decrypt}` validate byte lengths. `AesKey::{encrypt_blocks,decrypt_blocks}` accept byte slices and assert alignment again. `MdBuffer::update` computes the full prefix and `Compress<B>::blocks` forgets the fact, leaving dispatchers such as `compress512_blocks` to assert it. These are rechecks. Carry `&mut [[u8; 16]]` or `&[[u8; B]]` through the internal calls, flattening at the vector boundary where needed. Use `as_chunks` and reject the remainder at the external CBC boundary before changing the chain. Preserve runtime validation at independently callable raw boundaries.

In `cipher/poly1305.rs`, `State::block` takes a full array and a boolean indicating how the final bit is supplied. `update` supplies true and `finish` builds the padded partial block and supplies false. Use distinct constructors for a complete block and a nonempty short final fragment. Let those own padding and the indication consumed by both limb implementations. The zero padding of AEAD fields in `pad16` is a different operation and must remain separate.

## ALG-006 - The nonce has a type but no length to read, and pairs of write states and randoms can be swapped

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Nonce and tag lengths have different ownership.** `cipher/mod.rs` gives AeadTag a LEN used in TLS's AEAD_TAG_LEN, while Nonce96 embeds 12 directly. TLS's record IV and nonce signatures in `tls/crypto/aead.rs`, GCM's copy range and ChaCha's nonce parameters repeat 12. They agree and array conversions check several boundaries. Provide the analogous nonce length and use the nonce type through the common boundary. Preserve independent protocol assertions where a TLS layout is specified separately. Keep variable-length GCM vectors test-only as they are today.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Nonce96` establishes width. The caller owns uniqueness, and the TLS drivers already have the sequence and direction that justify it. Keep that ownership there. Making the byte wrapper non-Copy would do little when its public array can simply be reconstructed. For TLS 1.2, return a named pair of client and server write states from `derive_pair`. Both elements of today's tuple have the same type, and the PRF also takes two same-shaped randoms in a particular order.

## ALG-007 - Where the payload of ChaCha20-Poly1305 begins and ends is computed in several places

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**ChaCha has two representations of the same counter budget.** `cipher/chacha20.rs::ietf_fits` counts rounded blocks from a supplied counter. `cipher/chacha20poly1305.rs::MAX_PLAINTEXT_LEN` multiplies the maximum counter by 64 for the payload starting at one. They agree. The outer check must happen before stitched work, and the inner API also needs its own check. Derive both from one const byte budget for a starting counter, tested at zero, one and the last counter with synthetic u64 lengths. Likewise PASS_BYTES in the AEAD and the literal 1024 in `simd512::xor_pass` describe one pass. Array typing already checks their agreement. Give the batch type ownership of that size.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`chacha20.rs::ietf_fits` computes the available blocks for an arbitrary starting counter. `chacha20poly1305.rs` fixes block zero in `poly_key`, declares `MAX_PLAINTEXT_LEN`, starts `stitched_body` at one, advances by sixteen, and reconstructs the tail counter in both `encrypt_inner` and `decrypt_inner`. The rollback closure and bench-only `ChaChaPoly1305Parts::chacha20` also use one. These agree. The standalone stream's range check remains appropriate. Give the stream a checked counter range with capacity and whole-block splitting, then give the AEAD one payload start and derive its bound and continuations from that range. Keep the test of the last legal block independent.

## ALG-008 - What completes a GCM tag and lets plaintext be kept has several owners

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Gcm::ghash` plus `tag`, `seal_fused` and `open_fused` all finish the ciphertext field, incorporate the length block and combine with the mask. The fused routes consume a tail where the fallback consumes the entire field. `open_fused`, fallback `decrypt_j0` and ChaCha `decrypt_inner` each implement the full-tag verdict. They agree. Put GCM field completion on the accumulator and the comparison on the tag, then require successful verification to commit the pending prefix. Keep the two-pass option of authenticating before any transform. The independent serial GHASH and two-pass test references should stay independent.

## ALG-009 - Which accelerated GCM runs is inferred in several places

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cipher/aes/mod.rs::{detect_backend,gcm_accelerated,bench_kernels}`, `ghash/mod.rs::Ghash::new` via `AesKey::{wide_tier,hardware}`, and `gcm/mod.rs::fused_bulk` via `Ghash::{clmul,pmull}` together encode the capability-to-mode mapping. They agree on software, AES-only x86, the three wide tiers, and accelerated Arm. The token query is shared. What is independently inferred is whether that AES choice entails hardware GHASH and a fused loop. The GCM probe's `GcmBlocks::observe` instead predicts a tier directly from `Tier::get`, intentionally checking execution.

Put a plan in GCM with a two-pass case that can still use hardware AES and hardware variants carrying the proof and table construction they need. Let acceleration reporting, benchmark names and key construction project from that plan. Keep the actual completion check independent. This also removes the need for plain AES schedules used by CBC to know a GCM vector width. Keep the selected plan with the key as `gcm_keeps_key_tier` requires.

## ALG-010 - Authenticated modes, their rollback and their backends are spread over the primitives

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Move `Rollback`, tag verification and the pending-open result together under `cipher/aead`. Leave CBC and raw block processing outside that contract. Group GCM orchestration with GHASH and its fused backends. Today the x86 fused implementation reaches into AES schedules, GHASH table internals and `wide_x86`, while AES itself describes the resulting mode to benches. The mode is the natural parent of those joint operations. Keep the AES primitive independently usable. PBES2 currently constructs `Gcm::new(Aes256::new(...))` directly in both directions. It can use the same typed AEAD import and expansion as TLS while retaining its own envelope formatting and CBC branch.

Split the large inline ChaCha and Poly1305 architecture modules into files along their existing kernel boundaries. Put the stitched operation with the AEAD. `OneTimeKey` currently lives in the AEAD module and Poly1305 consumes it, while the AEAD imports Poly1305's backend and IFMA stitch state. Keep minting authority with the block-zero derivation. Expose only the typed operation needed to start and finish a stitched pass. Preserve the no-clone, consuming key contract.

## ALG-011 - A length error of an AEAD does not say which length

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**A length error loses its subject.** `cipher/gcm/mod.rs` combines the AAD and payload checks into AeadError::InputTooLong. ChaCha reports the same variant for payload. Display in `cipher/mod.rs` says only that a mode limit was exceeded. Even a preserved TLS RecordSeal cause cannot identify which field failed. Carry a field discriminator and algorithm limit in local errors, without bytes or key material. Keep authentication refusal uniform. Test each length predicate independently with numeric inputs and verify the local error chain. A public enum with exhaustive matches can enforce handling.

## ALG-012 - Sealing, vector tests and tag checks share an error type that is wider than each needs

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

The main public errors already support branching. Narrow the remaining mismatches. `Aead::seal` cannot report a tag mismatch, and `InvalidNonceLength` exists only for a test adapter. Use a length failure for seal, compose it into the open error, and keep variable-nonce failures with the vector adapter. Keep the public authentication refusal uniform. The current `TagMismatch` unit struct is used by ChaCha while GCM constructs the enum variant directly. Give both the same verification result.

# Digests, key derivation and CPU paths

## ALG-013 - Which digest an identifier means is listed in several places, and the reverse lists can miss one

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Digest identity is registered in pieces.** In `hash/mod.rs`, HashId, oid, from_oid's three-element search list, with_digest and sha2_identities enumerate the same SHA-2 family. Matches enforce exhaustiveness, the reverse search list does not. Generate the forward and reverse mappings, concrete associations and dispatch from one registry. Test every registered identifier for OID round trip, uniqueness and concrete type identity against independent expected OIDs. No current mismatch found.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hash/mod.rs` declares `HashId`, matches its OID, hand-lists the inverse search in `from_oid`, dispatches the type in `with_digest!` and independently supplies the names to `sha2_identities!` for `IdentifiedDigest::ID` and output length. These agree for SHA-256, SHA-384 and SHA-512. Adding a variant forces several exhaustive matches but leaves the inverse search free to omit it. `keys/pss.rs` consumes that search. `rsa/digest_info.rs` already derives its SHA-2 prefix from the identity.

Use one row per identified digest in `hash`, generating the enum, all-values slice, type dispatch, identity implementations and OID projection. Reverse lookup should use that slice and check OID uniqueness. Keep the OID constants themselves in `algorithm_oid`. In TLS, `x509/ocsp.rs` independently writes the same three OID and digest associations in `OcspHash::{oid,from_oid,digest}`, plus SHA-1. Delegate the shared subset and retain an explicit OCSP allowlist. Likewise retain the smaller `HashAlg` in TLS `crypto/schedule.rs`. Its `with_suite_hash!` already derives `id` through the concrete digest. Do not let a new signature hash automatically become a suite or CertID hash.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

The same completeness issue appears in `hash/mod.rs::HashId::{oid,from_oid}`, `ec/curves.rs::CurveId::{ALL,named_curve_oid,from_named_curve_oid}` and `mldsa/encoding.rs::ParameterSet::{oid,from_oid}`. The inverse searches correctly reuse the forward map but each search population is manually enumerated. A new variant forces a forward arm without forcing inclusion in the inverse. Generate the inventory with the enum in each owning module. TLS `x509/ocsp.rs::OcspHash::{oid,from_oid,digest}` independently maps the same three SHA-2 names and adds SHA-1. The mappings agree. Expose the crypto inverse and delegate the SHA-2 branch to `HashId` and `with_digest!`, retaining OCSP's own allowlist and SHA-1 case.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`OcspHash::{oid,from_oid,digest}` repeats the SHA-2 mapping in `straumr-crypto/src/hash/mod.rs::HashId::{oid,from_oid}` and `with_digest!`. Both reverse lookups use hand-maintained arrays. They agree. Give crypto one exhaustive SHA-2 mapping with a public reverse lookup and let OCSP explicitly admit its supported subset plus SHA-1. A newly implemented digest should require a protocol decision.

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`OcspHash::from_oid` repeats the variants in a hand-maintained array beside exhaustive oid and digest matches. Adding a variant forces the matches to change but leaves the reverse list compilable. Generate both directions from one table, following the local byte_enum precedent, and test known external OIDs and unknown ones.

## ALG-014 - The dimensions of a digest are written several times, and the raw compression reaches back into HMAC

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Digest dimensions and the drop test have independent lists.** SHA-1, SHA-256, legacy digests and the SHA-512 family repeat some array dimensions as Digest constants. SHA-3 already derives both from macro arguments. HMAC and the KDFs use constants for sizing and associated arrays for storage. Derive lengths from a sealed byte-array trait or one declaration, and check zeroed buffer lengths for every implementation. `hash/mod.rs::unfinished_hashes_and_keyed_states_have_drop_glue` omits feature-gated Md4 and Md5 even though both implement Digest and use the shared buffer. Generate this check from digest declarations including feature-gated rows. Drop glue alone does not establish what was wiped.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Digest` asks each implementation for block and output types, two length constants and two zero constructors. SHA-1 and SHA-256 independently spell the array widths in `Digest`, the compression buffer and fast-path signatures. The SHA-512 family, SHA-3 and legacy macros already reduce some repetition. Use a sealed byte-array trait implemented for arrays with a length and zero constructor, derive both from the associated types and bind the compression descriptor to the same shape. The KDF chunk sizes and HMAC key normalization then cannot consult different descriptions of one digest.

Move the raw compression optimizations behind a prepared-MAC implementation. Today `hash/mod.rs::sealed::FastPaths` makes every digest participate in a PBKDF2-specific iteration interface, the SHA wrappers forward it to `MdBuffer`, and the buffer calls back into HMAC with callbacks for compression, output and length writing. The simpler direction is a prepared MAC using either ordinary digest operations or a block implementation with access to its own padding and compression. Keep PBKDF2 in charge of indexing, iteration counts and output truncation. Keep the existing fast-versus-generic HMAC tests across already-fed prefixes and fallback digests.

## ALG-015 - The limit on how much a stream may hash is not stated

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Streaming length policy is implicit.** `hash/block.rs::MdBuffer` wraps the byte count and bit conversion and copies only the low LENGTH_BYTES. For SHA-1 and SHA-256 the encoded bit count rolls over at 2^61 accumulated bytes. Digest::update explicitly permits repeated calls and gives no indication of a domain limit. This is a representation boundary, not growing memory. Specify the length contract per digest family, keeping intentional modulo semantics separate. If enforcing a limit, use a checked accumulator and a fallible streaming boundary propagated through keyed callers. Test the counter and length encoding near the boundary with injected counts, without processing an enormous stream.

## ALG-016 - The largest output of HKDF is computed in three places

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**HKDF's output ceiling has three production spellings.** `kdf/hkdf.rs::try_hkdf_expand` uses 255 times the digest output length. TLS `tls/crypto/schedule.rs` repeats that in the fixed-size expansion assertion and uses the exporter secret length in its dynamic check. Current lengths agree. TLS has a separate 16-bit encoding limit and a reason to reject early. Expose the HKDF limit as a const function of digest length or a digest-associated constant, and retain the TLS encoding check. Keep the independent exporter boundary tests and Wycheproof invalid cases. A source rule can confine the production multiplier to the KDF.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`kdf/hkdf.rs::try_hkdf_expand`, TLS `crypto/schedule.rs::expand_label` and `tls_exporter` each spell out 255 times the digest length. They agree. The checks have different jobs, including compile-time validation of fixed lengths and giving output length precedence over label errors. Keep all three checks. Put the arithmetic in a crypto-owned const operation such as `Prk::<D>::MAX_OUTPUT_LEN`, available inside TLS digest dispatch. The separate TLS two-byte length constraint belongs to TLS. Retain the independent boundary expectations in the exporter tests.

## ALG-017 - The short name of HKDF expansion panics on a size that the caller chose

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The shorter public HKDF name panics on caller-selected size.** `hkdf_expand` calls expect on the fallible form. This is documented and the fixed-size TLS caller has a compile-time bound. A general caller supplying an oversized slice gets a panic, potentially a process abort under panic-abort. Use one Result-returning dynamic API and a const-checked fixed-array form where useful. Enforce by removing the infallible slice signature and testing that an oversized request leaves prefilled output untouched. Keep the failure distinguishable from a TLS label error.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Make variable-length HKDF expansion fallible by default. Today the shorter public name panics for a request for which the sibling function has a typed error.

## ALG-018 - The inputs of HKDF and PBKDF2 can be swapped

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hkdf_extract(salt, ikm)` and `pbkdf2(password, salt, ...)` accept interchangeable slices. Use role-specific views or named request fields. Keep the empty HKDF salt and empty output cases expressible. PBKDF2 has its own nonempty output rule.

## ALG-019 - PBKDF2 iterations are a plain number that can be zero

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Convert PBKDF2 iterations to `NonZeroU32` at validation. Carry that through `derive_block` and the validated PBES2 parameters. Name the remaining repetitions after the first PRF call separately. Zero is valid there. Keep `ZeroIterations` for raw callers and the envelope's richer range failure at its boundary. The creation floor, reading floor and primitive minimum are three distinct policies.

## ALG-020 - A keyed HMAC and a message under way have one type

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Hmac<D>` represents both reusable keyed pads and an in-progress message. `mac_parts` intentionally extends an existing prefix, as the split-input tests demonstrate. `iterate_xor` is used only on fresh pads by PBKDF2. Give that operation to a prepared HMAC state that can also start a streaming message. Keep prefixed computation available explicitly. The TLS PRF, HKDF and `rng/hmac_drbg.rs` all reuse prepared states. This makes the distinction useful outside the fast path.

## ALG-021 - A MAC is a bare array

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Hmac::finalize`, `mac` and `mac_parts` return the digest's raw array. `Prk<D>` and `HmacKey<D>` already carry identity, but a SHA-256 MAC and a SHA3-256 digest become interchangeable at this point. Give a MAC a digest-indexed result with verification and explicit byte access. Provide a consuming path into zeroizing storage for secret uses. Preserve length-strict verification. The Wycheproof prefix comparison in `wycheproof/mac_kdf.rs` implements a separate vector convention.

## ALG-022 - How the last block of a digest is padded is worked out in three places

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hash/block.rs::MdBuffer::finalize` owns ordinary padding. `hmac_iterate` checks the output against `LENGTH_START` and supplies a pre-encoded length to `hmac_iterate_with`. `hmac_short` passes a maximum and a length writer to `hmac_short_with`. Both helpers in `hash/hmac.rs` independently position the marker and form the padded block. They agree for the enabled implementations. Let the block module supply a one-block finalization template from a prefix length, tail and compression descriptor. Preserve the reusable prebuilt block in the iteration loop. The tests' independently calculated 55 and 111 byte boundaries are useful oracles.

## ALG-023 - Which SHAKE batches run is decided in ML-KEM and again in the report

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hash/keccak_x4.rs::kernels` returns two optional proofs. `mlkem/indcpa.rs::{gen_matrix,fill_noise}` each schedule groups of eight, then four, then singles. `hash/mod.rs::bench_kernels` separately chooses a widest name. They agree as a preference. The reported name describes availability, not every workload. Six noise streams on an eight-way capable host take four plus two singles. Have a hash-owned batch planner consume the stream count and visit typed batches, with scalar as a real case. Use the same planner for reporting and distinguish widest available from the actual batch mix.

## ALG-024 - The scalar and the batched sponge have two boundaries, and the batched one writes less than its buffer

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Put scalar and batched SHAKE behind the same hash module. `KeccakXn<K,L>` already relates lane count to capability through `Permute<L>`. Carry the SHAKE variant through to the output shape as well. Today `squeeze_blocks` takes `MAX_RATE` buffers and only writes the rate prefix. SHAKE256 leaves 32 bytes outside that prefix. Current noise consumers read only 128 bytes. Return exact rate arrays or views, with short-input validation at construction. Let a shared padding operation own domain and terminal-bit placement for `Keccak::finalize` and `KeccakXn::new`. The latter already reuses the SHAKE domain and rates. Keep scalar arbitrary-length absorption and batched single-block admission distinct. Rename the four-way module when it becomes the batch implementation for both widths.

## ALG-025 - One path of the batched Keccak clears its scratch only on a normal return

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**One cleanup path depends on normal return.** In `hash/keccak_x4.rs::KeccakXn::new`, the temporary padded block is cleared after the loop. Each lane's length assertion is inside the loop, so a later invalid lane can unwind after an earlier one filled the scratch block. The sponge itself has drop cleanup. The constructor is private and its production callers use bounded inputs. This is an internal cleanup inconsistency, not evidence of a public failure or diagnostic disclosure. Validate all lanes before copying and use the existing zeroizing owner for scratch. Test later-lane rejection and cleanup on unwind using a test observer. Preserve the assertions.

## ALG-026 - CPU detection, the choice of kernels and the evidence of tests share one module

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Keep `cpu.rs` responsible for feature implications, detection, proof construction and the generated safe entry boundary. The `tokens!` rows, compiler implication comparison and missing-feature tests are a strong design to preserve. Keep length-dependent kernel choices with each algorithm. ChaCha and Poly1305 already have a shared selector for execution and individual benchmark reporting. Do not move all thresholds into a global CPU table.

Move vector memory conversion and wiping into a CPU submodule. Separate the level catalogue and scoped mask from trace collection and the external probe harness. The harness deliberately deduplicates by observed answers while the probe deduplicates by effective masks. Those answer different questions.

## ALG-027 - Dispatch takes it that every CPU of the machine can do the same

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Dispatch assumes stable process-wide CPU capabilities.** `cpu.rs::host` caches once and AES and ChaCha keys retain tokens across calls and thread transfers. The thread-local test cap also cannot change an existing key or follow a spawned thread. This is documented in the walkers. A host exposing incompatible instruction sets across permitted CPUs without a common feature view could fault after migration. A conservative feature view merely loses acceleration. Document the stable common-set requirement alongside the baseline build rule in `CPU.md`. A Rust type cannot enforce scheduler or VM behavior. For tests, construct fixtures inside each level and assert entries on the observing thread. The probe's nonzero question count alone does not prove every key was constructed there.

# Elliptic curves

## ALG-028 - Which curves exist, and which engine each has, is enumerated many times

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**EC backend selection.** `ec/curves.rs` lists curves in the enum, `ALL`, value variants and dispatch arms. Two forms of `on_curve!` independently select the specialized P-256 backend and the P-384 and P-521 engines. Exhaustive matches catch missing arms, but reverse OID lookup, the explicit parameter table in `ec/parameters.rs` and generic test iteration all start with the same hand-written `ALL`. They cannot independently establish completeness. Generate the variants, enumeration and backend bindings from one declaration. Preserve the generic P-256 test engine as a separate reference. Enforce with expansion and the existing OID, engine and parameter round trips.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Agrees for current members.** In `ec/curves.rs`, `CurveId`, `ALL`, the `curve_params!` invocations, `value_on_a_curve!`, the arms of `on_curve!` and test `for_each_engine!` each enumerate the family or attach a backend. In particular both the single-input producing arm and the two-input arm select the production engine. Exhaustive matches catch many omissions. They cannot prove completeness of `ALL`. Named OID lookup, the explicit table in `ec/parameters.rs`, and tests iterating that same list share its omissions. The generic P-256 test engine is an intentional reference distinct from the production specialization.

Use one declaration per curve with marker, limb count, parameter data, OID, natural digest and production engine. Generate membership, value variants and dispatch from those rows, with a separate reference-engine projection. Derive maximum limb count there too. Keep `parameters::TABLE` derived and keep the current compile-time checks against actual parameter widths. The six explicit parameters should be a named record shared by the reader and table builder instead of two positional arrays.

## ALG-029 - Field and scalar values lose their curve and their form in the engines

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

The fixed-width side has the same representation issue. `ec/values.rs` distinguishes `Scalar<C,L>`, `Affine<C,L>`, `Product<C,L>` and `Signature<C,L>`. At `ec/ecdsa.rs::CurveArith` this becomes `Uint<L>`, pairs of them, and five same-typed arguments to `double_mul_x_eq_vartime`. Both P-256 modules alias `Fe` to `Uint<4>`, including for order arithmetic. The generic engine's `Point<L>` carries width alone. Carry curve, field versus order and plain versus Montgomery form through the engine interface. Keep a residue that may be zero distinct from a checked nonzero scalar. The double multiplication should take public verification inputs and an affine point. Keep the raw words inside the specialization.

## ALG-030 - A prehash does not say which digest made it

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`ec/key.rs::{sign_prehash,verify_prehash}` take arbitrary byte slices. Signing separately names the digest used for nonce derivation. `sign<D>` immediately erases the type of `D::digest(msg)`. Use `Prehash<D>` wrapping `D::Output` with constructors from a digest computation and an explicitly asserted external digest. The marker matters even for equal output widths. An external constructor can establish width and record the caller's assertion, never prove how the bytes were obtained. Preserve intentional arbitrary-width tests in `ec/key/tests.rs` against the inner conversion primitive. If independent nonce and message digests remain a supported operation, make both choices explicit.

## ALG-031 - A clamped X25519 scalar is a plain array

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`ec/x25519.rs::clamped` owns scalar decoding for both paths. Its result immediately becomes a borrowed 32-byte array at `ladder`, `curve25519/ifma.rs::ladder` and `curve25519/point.rs::mul_base`. A wiping `ClampedScalar` with a private constructor would express their common precondition. Keep the original private bytes for round trips. The raw ladder output and the checked `SharedSecret<32>` already have different roles.

## ALG-032 - The form of a SEC 1 point is worked out in many places

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Same geometry, intentionally different permitted forms.** `ec/values.rs::Affine::{from_sec1,to_sec1}` own ordinary point parsing and uncompressed output. `ec/key.rs::compressed` infers coordinate width from a completed vector and rewrites it. `check_public_point` enumerates both encodings for embedded keys. `ec/parameters.rs::from_ec_parameters_der` splits an uncompressed generator using the supplied prime width. TLS `crypto/kex/ecdhe.rs::EcdheKey::agree` calculates the uncompressed length and checks the tag. TLS `crypto/kex/tls13.rs::P384_POINT` calculates the length again for hybrid framing.

Put length, tag and coordinate splitting on a SEC 1 form and field width in crypto. Let `CurveId` expose the const length for TLS. Encode compressed points directly from affine coordinates, avoiding creation and truncation of the full vector. Preserve TLS's uncompressed-only policy and error classification, explicit-parameter parsing before identification, and the cheap embedded-key comparison against the derived point. The latter need not decompress an untrusted point. `ec/key/tests.rs` covers compressed round trips and optional fields, and TLS tests exercise bad shares.

## ALG-033 - The X25519 ladders each have their own copy of the curve's constant

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

Similarly `ec/x25519.rs::A24` and `ec/curve25519/ifma.rs::ladder_body` independently supply 121665. Put the parameter in `curve25519` and let each backend choose its representation. `ifma_ladder_matches_portable` checks agreement when exercised. Scalar clamping already has one owner.

## ALG-034 - The curve engine is tied to the protocols and the containers that use it

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`ec/ecdsa.rs` owns the common arithmetic trait, both adapters, ECDH, ECDSA and a large test suite. `ec/values.rs` needs that trait for multiplication. `ec/key.rs` combines key operations, public point formatting, signature DER, SEC 1 private keys, PKCS#8, PEM and encrypted envelopes. `ec/x25519.rs` similarly mixes the scalar boundary, portable ladder, public API and key envelopes.

Move the trait to an engine module, implement adapters beside their engines and separate agreement from signing. Keep checked mathematical values in `values`. Move SEC 1 point forms and signature encoding into dedicated codecs. Let key containers call those codecs and the shared DER envelope machinery. Move the portable X25519 ladder beside the IFMA ladder, keeping clamping and the checked agreement boundary shared. This makes an engine substitution independent of container work and lets ECDH use multiplication without importing signing machinery.

## ALG-035 - The errors of EC containers do not say what was wrong

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**EC container errors.** `ec/key.rs::parse_sec1` maps an unexpected version, disagreement between inner and outer curve names and absence of both names to `Malformed`. Its display names only the encoding. `ec/x25519.rs` similarly merges a wrong private field width and a mismatching companion public key into `InvalidKey`. Carry a field and rule for structural import failures, preserving DER causes. Use table tests for each container form and verify that higher-level key readers retain those reasons. Keep verification failures coarse.

# RSA and big integers

## ALG-036 - RSA keys are built from positional parts whose checks nobody can see

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`rsa/key.rs` exposes eight consecutive `BoxedUint` arguments to `RsaPrivateKey::from_crt_components`. Even its test adapter in `rsa/tests/key_construction.rs` has to unpack an eight-element array. Inside, `from_factors` takes six arguments, assumes the caller has checked the public components and calls `RsaPublicKey::from_checked_components` itself. The latter accepts two ordinary integers. The only evidence for "checked" is the caller's control flow. `rsa/tests/fixtures.rs::with_exponent_one` makes the distinction concrete. It uses that very constructor to get a key outside the public contract for a negative test.

* Make the input a record with named public components, private exponent, first pair and ordered extra factors. Give externally supplied CRT data a separate record. Keep the two distinguished factors explicit because the coefficient for that pair has a different convention from the continuation.
* Have the policy check mint private `CheckedPublicParts`. Consume it to build the public key, with the Montgomery context allocated only when needed. Make private assembly require that value. Generation can go through the same constructor after the product is known. Keep the early size screen on borrowed DER before expensive allocation. Keep the fixture escape confined to test code.
* Have factor validation and exponent derivation produce records that keep each factor with its exponent. The resulting private key should own a first pair with its coefficient and a sequence of extra records, each containing the factor, exponent, coefficient and Montgomery context. Today `crt_exponents` returns a position-dependent vector, `private_op::derive_crt` consumes it with `expect`, and both `raw_private_crt` and `codec::to_pkcs1_der` zip `crt.others` with `key.other_primes`. A zip has no evidence of equal lengths or common ordering. Construction currently supplies both. This change removes the need to maintain that fact across clone, computation and export.
* Call the imported values factors. The checks in `validate_private_components`, `crt_exponents` and `derive_crt` establish particular relationships. They do not establish primality. Keep that distinction in the type names. Generation has its own evidence from `keygen::random_prime`.

The public `primes()` returns just the first pair even when `num_primes()` is larger. Its comment warns about this. Return a view of the complete ordered collection with an explicit first-pair accessor. That also gives export and inspection one traversal.

## ALG-037 - Supplied CRT values are checked on one way in and rebuilt on the other

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Different today, deliberately.** `rsa/key.rs::from_crt_components` requires the three supplied values to agree with recomputation. `rsa/codec.rs::from_pkcs1_der_with_policy` reads bounded integers, discards the supplied values including extra exponents and coefficients, and rebuilds them. PEM and PKCS#8 funnel through the codec. `rsa/tests/key_construction.rs::from_crt_components_rejects_inconsistent_parts` and `rsa/tests/multi_prime.rs::three_prime_pkcs1_der_rejections` document opposite expectations. The DER comment explicitly says these fields need not round-trip. This is a distinction in what import promises, not evidence that an incorrect CRT result is released.

Make the choice an input of private assembly, with separate modes for generated factors, checked supplied components and rebuilding redundant fields. Preserve the current distinction explicitly in the entry points. Keep syntax and size enforcement in the codec. Also make the policy visible on component import. It hardcodes `LEGACY`, while unqualified DER import uses `DEFAULT`. The different floors are documented. A format conversion should be able to ask for the same policy.

## ALG-038 - Plain and Montgomery values have the same type

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`bignum/mod.rs` already distinguishes `PublicExponent` from `SecretExponent`. The next important distinctions are missing.

`BoxedMontModulus::{to_mont,demont,mont_mul,mont_sqr,mul_mod,reduce}` and `PowerTable::gather` all exchange `BoxedUint`. In `rsa/private_op.rs`, `Walk::advance` multiplies two Montgomery values and keeps a Montgomery value. Both raw private operations multiply a plain value by a Montgomery blinder and keep a plain value. A blanket rule requiring two Montgomery inputs would lose an intentional operation. Give the context separate operations for those two products, with opaque residue types and a blinder that owns the converted pair. Keep limb kernels private. A lifetime alone does not distinguish two live moduli. Use a scoped brand where feasible or keep cross-context operations behind the owning factor and check context identity at the boundary.

## ALG-039 - A secret exponent and the bound of its public width travel separately

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`pow_bits` takes a secret exponent and an independent public `usize`. Its contract explicitly ignores bits beyond that bound. `pow_bits_pair` accepts two triples and one bound. `raw_private_crt` constructs both bounds from limb counts. Have the factor context prepare a bounded exponentiation job when the exponent is derived. Pairing two jobs can take the maximum of their public widths. Keep the separate full-storage contract of `pow`, including overwide exponents. Never infer a schedule from a secret's significant bits. The partial-window, overwide and dispatched-versus-portable tests in `bignum/boxed_montgomery/tests.rs` are useful independent checks.

## ALG-040 - Writing an integer into too little room panics

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`bignum/boxed.rs` exposes `bit_len()` and accepts a byte count in `to_be_bytes`. The latter and `write_be_bytes` panic on insufficient room. Offer a fallible fixed-width writer with a typed width error and a minimal encoding operation for public integers. Keep the current aggregate overflow check. A caller should not need a separate magnitude scan to avoid a panic.

## ALG-041 - An unchecked RSA result has the type of a checked one

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`rsa/private_op.rs` returns the same integer from `raw_private_crt`, `raw_private_full_width` and `raw_private_checked`. Only the last has passed the release check. Keep candidates private to the checking module and return an opaque checked result with the signature serialization operation. Preserve the fresh retry, cache discard and `Event::RsaFault { recovered }`. Both attempts use the same verification closure today, a good example of one answer checked twice.

## ALG-042 - The portable power table has several owners for its shape

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**The portable power table has several owners for its shape.** In `bignum/boxed_montgomery.rs`, `PowerTable::LEN`, nibble counting, digit extraction, `pow_bits_portable` and the squaring loop express the relationship with 16, 4 and a mask. `rsa/private_op.rs::blind_walk_index` independently supplies a masked index to that table through a plain usize. `rsa/tests/blinding.rs` enumerates 16 choices. Give the table a digit type with a constructor for a nibble, derive length and digits per limb, and require that type for secret gathers. Statically assert the RSA walk's required width separately so changing a power implementation cannot silently change the walk. Keep the exhaustive independent gather test. The IFMA window in `bignum/ifma.rs` has its own width by design.

## ALG-043 - The width of the RSA blinding salt is known in many places

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**RSA blinding salt width.** `salt_from`, the draw, derivation, walk index and checked operation signatures in `rsa/private_op.rs` all know the 16-byte width. The array types catch mismatched changes today. Give this input a single named fixed-size type with wiping storage at construction. Require it throughout the private operation. Keep an independent RNG request-length check in `rsa/pss.rs`, which also distinguishes the signature salt from this one.

## ALG-044 - How much room PSS needs is computed in several places

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Agrees today.** `rsa/pss.rs::PssSpec::fits` and `rsa/emsa.rs::pss_encode` use `pss_fits`. `pss_verify` independently checks the minimum length and then the fixed salt against DB length. `PssSpec::check` calculates the recovered width, encoding calculates it again, and both EMSA directions derive the DB boundary, high-bit mask and trailer position. `em_bits(key)` already owns the bit subtraction.

Have one checked `PssLayout` derive the byte width, DB and digest ranges, mask and exact salt range when specified. Let fitting, encoding and verification use it. Model recovered salt versus exact salt explicitly in the verifier instead of `Option<usize>`. Preserve the check on the recovered integer before narrowing, the input high-bit check before unmasking, and the independent delimiter rules for recovered salt. Existing oversized-salt and leading-octet tests exercise important boundaries. Signing and verification can map a shared layout failure to different public errors.

## ALG-045 - Refusals of a key by policy lose the bounds

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Policy refusals lose their bounds.** `rsa/key.rs::check_public_sizes` retains actual bits and policy for modulus failures. An exponent over the policy ceiling becomes the same `Exponent` as an invalid shape. `rsa/codec.rs` reports `PrimeCount` both when policy rules out even two primes and when another factor exceeds the cap. Give size refusals typed observed and permitted bounds, reporting only the first disallowed count when parsing stops early. Keep the early borrowed checks and fail-closed empty policy intersections. Assert matching reasons across constructors and DER readers in `rsa/tests/policy.rs`.

## ALG-046 - An exhausted search is reported as a failure of the random source

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**RSA search exhaustion loses the operation.** The close-pair early return, exhausted pair loop and exhausted prime windows in `rsa/keygen.rs`, bounded draws in `bignum/prime.rs` and exhausted blinder search all reach the caller as entropy retry exhaustion. In particular the close-pair branch deliberately stops immediately. Preserve the underlying RNG cause for source failures and attach a coarse operation to local refusals. Keep private values and detailed attempt histories out of errors. Enforce through distinct conversion functions at the operation boundaries and scripted RNG tests. Which distinctions are suitable to expose externally requires review.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mldsa/sign.rs::retry` and challenge exhaustion in `sign_mu` share `RngError::RetryLimitExceeded` with a failure that can arrive from `try_fill_bytes`. The former occur after a successful draw. `rsa/keygen.rs` also wraps exhausted searches and source failures as `Error::Entropy`. Carry the source error separately from algorithm search exhaustion, with a local stage enum. Keep individual candidate verdicts private. `mldsa/tests.rs::a_signature_takes_one_draw` illustrates the distinction.

## ALG-047 - The state and the steps of an RSA private operation are spread over two files

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

Split `rsa/private_op.rs` into factor preparation and recombination, blinding state, and the checked operation. The blinding seed, counter and cache currently live on `RsaPrivateKey` in `key.rs`, clone semantics are written there, and the walk, fresh draw and discard behavior live in `private_op.rs`. Give that state one owner including its clone behavior. Preserve the current empty cache on clone and the retry's fresh draw. Keep the checked operation as the sole production caller of candidate-producing functions. Move PKCS#1 v1.5 methods out of key construction to sit alongside the PSS operation layer. Keep `digest_info` responsible for prefix formation.

# ML-KEM and ML-DSA

## ALG-048 - Which parameter sets exist is listed by hand in several places

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-DSA membership.** `mldsa/encoding.rs::from_oid`, `mldsa/tests.rs::SETS` and the all-set loop in `mldsa/memcheck.rs` each list the three sets. Sizes, RFC digests and OpenSSL names are joined to the test list by position with `zip`, which stops at the shorter input. Generate a complete enumeration alongside the enum and use exhaustive matches for independent test expectations keyed by variant. This makes a missing case a build error. Keep external names and expected sizes independent of production encoding. The two examples in the exhaustive rounding test cover two rounding regimes, a different purpose.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

In ML-DSA, `mldsa/mod.rs::ParameterSet` and `params` are exhaustive, `encoding.rs::oid` is exhaustive, but `from_oid` searches another handwritten list. Both `keys/public.rs` and `keys/private.rs` depend on that reverse lookup. Generate the set, parameter row, OID and iterable inventory together. Use that inventory for generic coverage in `mldsa/tests.rs`, `poly.rs` and `memcheck.rs`. Keep independent vector IDs and expected sizes literal. In ML-KEM the supported triples appear in the aliases and the assertion in `Params::PKE_SECRET_BYTES`, and the public families are separately instantiated by `keys!`. Generate the aliases and family from one declaration and retain independent size assertions in `mlkem/tests.rs`.

## ALG-049 - A third ML-DSA parameter set would get defaults that contradict each other

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-DSA parameter regimes.** `Params::w_bytes` in `mldsa/mod.rs` distinguishes one gamma2 value and defaults to the other. The high-part calculation in `mldsa/poly.rs` tests the opposite value and defaults the other way. They agree for all current sets. A third value would get incompatible defaults. Replace the integer choice with a two-variant type owning the value, packing width and rounding selection. Exhaustive matching enforces it. Preserve the independent rounding identities and encoded-size vectors.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Agrees for all three current rows.** Several decisions survive the central `ParameterSet::params` table.

`mod.rs::Params::noise_bytes` and `sample.rs::noise` classify eta with a two-way integer test. `Params::w_bytes` tests for the divisor 88 while `poly.rs::Params::high` tests for 32. For a third value their fallback branches would select opposite existing families. Use exhaustive eta and decomposition enums that own widths and the associated sampling or rounding operation. Derive scratch maxima across all rows instead of using ML-DSA-87 as the proxy for maximum Z width.

## ALG-050 - The layout of the expanded ML-DSA key is spelled wherever it is used

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-DSA expanded key layout.** `expanded_key_len`, `from_expanded_bytes` and `prepare` in `mldsa/mod.rs` independently spell a 128-byte prefix and its subdivisions. `mldsa/sign.rs::sign_mu` knows the signing key is at `32..64`. Give the expanded encoding one layout with named field accessors for borrowing and filling it. Derive length from the layout, keep storage private and require signing to use the accessor. A text rule can prohibit slicing expanded storage elsewhere. The seed expansion buffer also has 128 bytes but its fields differ. Keep those layouts separate. Check both directions against the existing external vectors.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mod.rs::{public_key_len,expanded_key_len}`, `PrivateKey::{from_expanded_bytes,prepare}`, `sign.rs::sign_mu` and `verify_mu` distribute the public prefix, secret K range, transcript hash and packed vector boundaries. The signing path reaches back into `key.expanded[32..64]`. Make prepared keys expose a borrowed named field from a validated layout. Keep the whole-key comparison in `check_expanded` as an independent confirmation of recomputation.

## ALG-051 - The layout of an ML-DSA signature is written in four places

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mod.rs::signature_len`, `sign_mu`, `verify_mu` and `hints` divide commitment, response, hint positions and cumulative ends. The writer indexes ends from omega while the reader splits at omega. Give a signature layout both views and put hint packing beside hint parsing. The response limit is separately written as `gamma1() - beta()` in signing and verification. Derive the bound once, keeping secret aggregation and public early return separate.

## ALG-052 - Shifts and widths of the ML-DSA encodings appear in different forms

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`poly.rs::power2round`, `mod.rs::prepare`, `T0_BYTES`, `T1_BYTES` and `sign.rs::verify_mu` encode the rounding shift, low offset, packed widths and reconstruction shift in different forms. `encoding.rs::Poly::{pack,unpack}` infer width from slice length. Packing with `None` writes a direct value, unpacking with zero yields its negative, intentionally used for T1. Use named polynomial codecs for T1, negated T1, T0, noise, Z and W1. Derive lengths from field widths and coefficient count. Keep the integer bit accumulator private. A reader should see the intentional negation at the call site.

## ALG-053 - The layout of an ML-KEM key is split by hand in several places

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-KEM layout.** `mlkem/mod.rs` derives lengths, including a literal 64-byte tail. In `mlkem/kem.rs`, `parts` and `keygen` split the same fields separately, one inferring a chunk length and one explicitly splitting at 32. Internal returns say `SharedSecret<32>` where the public API uses `SHARED_SECRET_BYTES`. Use one set of field ranges for both views and one result type. Array sizes already force agreement at the result boundary. Test the ranges against independent fixture sizes. Preserve the separate types for the equally sized 1024 encapsulation key and ciphertext. The allowed parameter triples repeated in the const assertion are a deliberate independent check on the type aliases.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Agree today.** `mlkem/mod.rs::Params` computes totals. `kem.rs::parts` and `keygen` independently split the expanded private key for reading and writing. `check_ek`, `indcpa.rs::pke_keygen` and `encrypt` decide where the polynomial vector ends and rho starts. The prefix is named after the PKE secret because the widths coincide. `encrypt` and `decrypt` independently use indexed ranges for the U polynomials and the V tail.

Give each encoding a layout derived from the parameter row. Use those ranges for immutable and mutable views, including an exact polynomial prefix for canonicality checks. Name the shared vector width after the vector. Preserve the raw-coefficient check before decoding. `poly.rs::byte_decode_12_reduces_both_fields_but_validation_checks_raw_values` explains why ordinary decoding cannot stand in for that check. Re-encryption already calls the same encapsulation operation, so it is not a second implementation of the encapsulation decision.

## ALG-054 - The seeds of ML-KEM can be swapped, and TLS restates how they are kept

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mlkem/mod.rs` gives the caller distinct key and ciphertext types per set, yet `from_seeds(d,z)` accepts two interchangeable arrays. TLS repeats the representation as `Box<Zeroizing<[[u8; 32]; 2]>>` in `straumr-tls/src/tls/crypto/kex/tls13.rs`. Both hybrid arms of `Reserved::share` destructure it again. Let crypto own a wiping seed pair with named fields, random generation and explicit deterministic import. TLS can still reserve the seed before expansion and consume it later. Preserve the TLS single fill and the crypto generator's two fills where callers observe RNG behavior. Give deterministic encapsulation randomness its own type. Internally pass the encapsulation key and its cached digest as one borrowed view to `kem::encaps`, including for re-encryption.

## ALG-055 - An ML-KEM polynomial does not say which representation it is in

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mlkem/poly.rs::Poly` can be transformed, multiplied, encoded and compressed in place across several representations. `indcpa::{vec_ntt,vec_inv_ntt,basemul_acc}` cannot express which representation they accept. Follow the local precedent of `mldsa/poly.rs::{Poly,Ntt,Acc}` with explicit transformations and a distinct product scale where required. Preserve zeroization across transitions. Share the design, keep the two schemes' arithmetic separate.

## ALG-056 - Unrelated values of ML-DSA are slices of the same type

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mldsa/mod.rs::PrivateKey::prepare` accepts `rho` and `key` as slices and concatenated noise whose split is implicit. `PublicKey::representative`, `sign_mu`, `verify_mu` and sampling exchange 64-byte arrays for unrelated quantities. Name the expansion inputs, message representative and mask seed. Use typed views over existing buffers. A public ML-DSA signature can carry its parameter set and exact encoding length on creation, with a separate parsing step for structural checks. Keep mathematical verification distinct from successful parsing.

## ALG-057 - The scalar and the batched kernels each build their inputs

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

The two matrix paths `gen_matrix_batched` and `gen_matrix` also choose the order of the two coordinate bytes independently. `getnoise` and `getnoise_xn` assemble the same seed and nonce separately. They agree. Keep those input constructors in ML-KEM, shared by the scalar and batch consumers. Preserve the public matrix's per-lane rejection loop there.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Agree in source.** `mlkem/indcpa.rs::gen_matrix` and `gen_matrix_batched` both convert a flat index to a row and column and independently decide their order from `transposed: bool`. `gen_matrix_entry` absorbs the suffix separately and the batch builds complete messages. `fill_noise` assigns consecutive streams, `getnoise` writes the scalar nonce, and `getnoise_xn` reconstructs the lane nonce from a base. Give a matrix orientation and index one suffix constructor. Give each noise stream an index and a single input writer. The scalar and batched consumers should decide how many inputs they can process. The tests `gen_matrix_matches_scalar_oracle`, `matrix_transpose_consistency` and `noise_matches_scalar` remain valuable independent expectations.

## ALG-058 - The import errors of ML-KEM and ML-DSA have one answer for several faults

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Post-quantum key import.** `mlkem/kem.rs::check_dk` can identify a digest mismatch separately from the canonical encoding check, yet `KeyValidationError` is a unit struct. `mldsa/mod.rs::from_expanded_bytes` loses even a wrong input length in the same `InvalidKey` as content or consistency failure. Give import errors the set, key form and public structural reason where available. Keep internal private consistency failures grouped and decapsulation behavior unchanged. Enforce through the existing import vectors and assertions on displayed errors that exclude key bytes.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mlkem/kem.rs::{check_ek,check_dk}` have distinct import checks but one unit error. If import tooling needs to distinguish bad embedded key encoding from a digest mismatch, expose those as local import errors only. Keep `decapsulate` returning the secret alone. The implicit rejection test in `mlkem/tests.rs` belongs to a different contract.

## ALG-059 - Bit packing, containers and key layouts of the lattice schemes are mixed

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`mldsa/encoding.rs` joins polynomial bit packing and ASN.1 containers, while the actual packed key and signature layouts live in `mod.rs` and `sign.rs`. Split into parameter definitions, packed formats, prepared keys, signing and DER containers. In ML-KEM, move matrix and noise stream generation out of `indcpa.rs` behind the same input constructors used by both kernel widths. Leave the PKE equations there. Keep the KEM transform and implicit rejection together in `kem.rs`.

# Private keys and their envelopes

## ALG-060 - An impossible policy for envelopes looks like a bad file

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/pkcs8/pbes2.rs` exposes all four fields of `Pbes2Limits`. Both minimum checks silently raise zero to one. An iteration maximum below the effective minimum is representable, as is a salt minimum above `Pbes2Params::MAX_SALT_LEN`. The former can produce an error quoting an empty accepted interval. The latter can call a salt weak even when it exceeds the absolute maximum. `PrivateKeyReadOptions::limits` stores those settings unchanged. A plaintext load never exercises them. This library has no application startup event. The point to refuse is when the caller builds the policy.

Make the effective bounds private, construct them fallibly, and distinguish an impossible configuration from a refusal of an envelope. If zero means the smallest legal value, give that choice a name and return the effective value from the getter. Give writers a checked parameter type too. Today even the key export macro in `der/pkcs8.rs` serializes the key before `encrypt` checks the settings. Enforce by signature, with construction tests for zero, reversed intervals, equality at both endpoints and the absolute salt cap. Keep the current checks before drawing entropy.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

Make checked limits and write parameters constructible through validation. A reversed iteration interval, zero counts and a salt floor above the hard ceiling are all expressible. A checked PBKDF2 plan should contain one iteration count and a PRF, plus the validated salt or generation length. Keep the deliberately different read and write floors. Keep validation before entropy draws and expensive work.

## ALG-061 - The defaults for reading also configure the writer, in part

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

In `encrypt`, struct update from `Pbes2Limits::DEFAULT` imports the read salt floor and iteration ceiling, overrides the iteration floor, and imports an unused `allow_cbc`. The cipher match never consults that flag. The documented promise that default reading accepts everything written currently holds for the parameter choices. A change to the default cipher policy would break it silently. The different iteration floors are deliberate.

The inventory today is spread across `Pbes2Params` constants, its `Default`, `Pbes2Limits::DEFAULT`, two validators and `encrypt`. Writes default to SHA-256, 600,000 iterations, 16 salt bytes and GCM. They require at least 10,000 iterations. Reads default to at least 1,000 iterations and permit CBC. The shared default ceiling is 10,000,000 iterations, the shared default salt floor is 8 bytes and the absolute salt cap is 1,024 bytes. `docs/tls-trust.md` points only to the reader type. JOSE has a separate policy in `jose.rs` and RSA bounds live in `rsa/mod.rs`.

Give the envelope module one policy table with explicit read and write profiles and a shared range type. Publish the table with the key loading API. As in 75be4664, check the documentation against the code. Assert containment of the write intervals and cipher set in the default read profile without doing millions of iterations. Keep actual round trips for each combination. Keep JOSE's independent 2,048-bit requirement even though generation currently starts there too. Its upper bound follows the parser default, so check the 16,384 in the signer documentation against that default.

## ALG-062 - The ways to open an encrypted key offer different controls

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`decrypt_with_limits` accepts a policy, while `decrypt_pem` calls `decrypt` with defaults. The concrete encrypted readers in `rsa/codec.rs` and `ec/key.rs` hardwire the same defaults. Even RSA's `from_pkcs8_der_encrypted_with_policy` controls only RSA. Both concrete readers document the detour through `AnyPrivateKey`. The generic reader accepts custom limits but also accepts plaintext and ignores a supplied password there. Its `limits` documentation explains that distinction. These are different contracts. A caller wanting both a required encrypted key of one kind and custom limits has to assemble the checks.

Use a single configured reader with explicit envelope requirements, an expected key kind and common PEM and DER entry points. Keep raw decryption separate from loading a key. Have default conveniences delegate to that reader. Extend `keys/envelope_tests.rs` with a format x key kind x policy matrix checking the same custom refusals, plaintext requirements and error kinds. A dependency rule can confine direct use of the default limits to construction.

## ALG-063 - A key does not say how it was protected, and a password given is no evidence that one was needed

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`keys/private.rs` takes a password independently of what the caller expects to read. `from_pkcs8_der` classifies the first tag, `from_pem` checks a label against that classification, and `load` gets a slice and an independent `encrypted: bool`. The SEC1 and PKCS#1 arms return before `load`. Supplying a password permits plaintext in all three formats. Setting `allow_cbc = false` restricts encrypted input, while still admitting plaintext. A caller wanting evidence that a password was required cannot get it from the result.

There is another loss inside `der/pkcs8/pbes2.rs`. Both cipher arms of `decrypt_with_limits` yield the same `SecretBytes`. That type promises storage hygiene. It says nothing about authentication. Read the two CBC tests `a_wrong_password_can_open_a_cbc_envelope` and `a_changed_cbc_envelope_can_hold_another_key`. Even successfully importing a key cannot supply the missing evidence. This is a documented property of the current API. I found no reason to infer that a particular application requires authentication.

* Have one classifier return a borrowed envelope with variants for plain PKCS#8 and encrypted PKCS#8. PEM supplies an expected kind to that classifier. Keep the first-tag and label-mismatch errors distinct and in their current order.
* Make the entry contract explicit. Offer a plaintext import, a password-required authenticated import, and a mixed-format import with explicit legacy CBC permission. Give mixed import a result carrying the actual origin, including standalone SEC1 and PKCS#1. The authenticated entry can return a narrower result. A requested policy and evidence of what was actually read are different facts.
* Have PBES2 carry the protection through opening. Keep the public octet API separate from importing a key. Represent password and plaintext DER with distinct borrowed types. Today the first two arguments of `encrypt`, `encrypt_pem`, `decrypt` and `decrypt_with_limits` are interchangeable slices. Keep password debug output redacted.

## ALG-064 - Refusals of the parameters of an envelope lose what was refused

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

In `pbes2::parse_kdf`, `parse_cipher` and `decrypt_with_limits`, unsupported scheme, KDF, PRF, declared key size, cipher, tag size and disabled CBC can all become `UnsupportedAlgorithm`. In particular, a cipher known to the library and disabled by the caller gets the same remedy in the message as an unknown algorithm. `WeakKdfParameters` means short salt, while `ExcessiveKdfParameters` covers both long salt and an iteration integer wider than 32 bits. Neither carries the bound. Compare `IterationsOutOfRange`, which carries both bounds and the count.

`keys/private.rs::decrypt_pkcs8` then replaces even the envelope origin of `UnsupportedAlgorithm` with the same unit variant used for an unsupported inner key or curve. The concrete readers retain the PBES2 cause. `keys/public.rs` similarly collapses `PssParamsError::UnsupportedAlgorithm`, and `jose.rs::Ps256Verifier::new` gives one answer for a key of the wrong kind and an RSA-PSS restriction incompatible with PS256.

Use closed reasons for the public parameter or policy involved, retain these causes in key errors and print only known field names and safe numeric bounds. Preserve the deliberate common decryption error for password, damaged ciphertext, padding and invalid decrypted envelope. Test the error chain at each entry point including that equivalence. Extend `known.rs` and the family formatting tests for any new error types. No need for a logger in the decoder.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

* `keys/private.rs::decrypt_pkcs8` flattens unsupported protection into the same `UnsupportedAlgorithm` as an unknown plaintext key or unsupported curve. `parse_cipher`, `parse_kdf`, the outer scheme check and the CBC policy gate also conflate unsupported scheme, PRF, key length, tag profile and local policy. Preserve a typed outer reason, including a distinct policy refusal. Keep the single decryption failure for wrong passwords, damaged ciphertext and unreadable inner framing. `keys/envelope_tests.rs::encryption_hides_only_a_broken_envelope` captures the boundary.
* `Ps256Verifier::new` maps both a non-RSA key and an incompatible PSS restriction to `PublicKeyError::UnsupportedAlgorithm`. A JOSE suitability error can distinguish family, restriction and RSA policy without pretending a key failed parsing. Preserve the tested precedence of restriction over size.

## ALG-065 - The decrypted key is parsed twice

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`pbes2::decrypt_private_key` parses `PrivateKeyInfo` to apply the common decryption error and returns only the bytes. `AnyPrivateKey::load` parses them again, as do the RSA and EC paths through their DER readers. That repeats the attribute walk and leaves two stages dependent on using exactly the same parser. Use a scoped callback receiving the parsed view while the guarded plaintext lives. Map only the first framing error there and pass the typed key error through. The borrow enforces lifetime, and `encryption_hides_only_a_broken_envelope` in `keys/envelope_tests.rs` is the contract to keep. A test counter can check one parse per load.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

**Parse decrypted framing once.** `pbes2::decrypt_private_key` parses and discards a `PrivateKeyInfo`, then `AnyPrivateKey::load` parses those same bytes again. This repeats attribute scans and ordering checks. It is one decision used twice. Let the import layer own the decrypted guard, parse once under its borrow, remap only that parse failure, then dispatch. No self-referential buffer is needed.

## ALG-066 - Which algorithms and sizes PBES2 has is written in both directions, and again when a key is derived

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`algorithm_oid.rs` and `oid-owner` already centralize production arcs. In PBES2, the two PRF mappings are repeated in `parse_kdf` and `encode_pbkdf2_algid`. Iterations are extracted again in `encrypt`, and `derive_key` matches again to select the digest. The cipher has a parallel set of choices in `CipherChoice`, `CipherParams`, parsing, encryption and the two identifier writers. No conflicting production mapping found. Put the iteration count once beside a PRF enum with forward and reverse mapping. Let each cipher profile own its identifier, parameter encoding and parsing. Enforce with exhaustive matches and independent encoded fixtures for each variant.

PBES2 splits a tag with `AeadTag::LEN` but validates and emits the ICV length with independent 16s. The omitted wire default 12 is a separate value. CBC block alignment, padding calculation and `ct/pkcs7.rs::pkcs7_unpad` each state 16. AES key buffers, `derive_key` and the optional PBKDF2 key length check state 32. Nonce arrays repeat the width of `Nonce96`. Array signatures already catch some mismatches. Numeric comparisons and encoded integers do not get that check. Use associated sizes from the corresponding types and one CBC block size for padding and alignment. Keep the early length check before derivation. Pin wire values independently in tests. The same distinction applies to the JOSE digest-sized salt and its 32-byte prose.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

In `der/pkcs8/pbes2.rs` the PBKDF2 parameter reader maps two OIDs to `KdfChoice`, `encode_pbkdf2_algid` reconstructs the inverse and `derive_key` chooses the concrete digest. These agree. Use a PBES2-owned PRF identity with one OID and digest per allowed row, paired with the validated count. The generic KDF should have no DER dependency. The optional keyLength check against 32, the output array in `derive_key` and the AES-256 destinations in both envelope directions agree today. Derive the expected size from the selected cipher before accepting an explicit length. Keep the absent-PRF decision and accepted parameter encodings in the envelope reader.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

* In `der/pkcs8/pbes2.rs`, `parse_kdf` and `encode_pbkdf2_algid` each map the two HMAC OIDs, `derive_key` maps the variants to digest types, and `encrypt` extracts the same count from both variants. They agree. Put OID, inverse and digest dispatch on one closed PRF inventory. Preserve acceptance of absent or NULL parameters and emission of NULL.
* `CipherChoice`, `CipherParams`, `encrypt`, `parse_cipher`, both `encode_aes256_*_algid` functions and `decrypt_with_limits` describe the same two suites. GCM's encoded and accepted tag length is independently 16 while the ciphertext split uses `AeadTag::LEN`. Optional PBKDF2 key length is compared with 32 separately from the derived key buffers. CBC's block width appears in padding, the ciphertext check, `ct/pkcs7.rs` and `cipher/cbc.rs`. These agree. Make generation and parsing produce the same parameterized suite, with encoding and opening on that value. Derive widths from the cipher types. Keep the omitted GCM ICV default of 12 distinct from the supported length. The CBC shape check before derivation and later primitive validation serve different purposes.

## ALG-067 - Which PEM label means which private format is decided twice, and a rule misses one reader

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`jose.rs::Ps256Signer::from_pem` correctly uses `only_private_key` and `block.decode_secret()`. It independently selects the two RSA labels also handled in `AnyPrivateKey::from_pem`. The `private-key-readers-decode-secrets` lint covers keys/private and PKCS#8, leaving JOSE out. The wider label-based rule cannot see a change to `block.decode()` there. Move private selection behind a private-block type offering only guarded decode and let JOSE specify its accepted formats. Until then include JOSE in the path rule. Keep tests for mixed bundles, unwanted labels and the guarded output type. The exact-label raw PEM helper and the one-private-key selector intentionally count different sets of blocks.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`keys/private.rs::from_pem` and `jose.rs::Ps256Signer::from_pem` both translate PRIVATE KEY to PKCS#8 and RSA PRIVATE KEY to PKCS#1. They agree on the mapping. JOSE intentionally accepts fewer formats and goes straight to a typed RSA decoder. It consequently does not produce the generic reader's label/encryption mismatch diagnosis. The concrete readers in `rsa/codec.rs`, `ec/key.rs`, `ec/x25519.rs`, `mldsa/encoding.rs` and `pbes2::decrypt_pem` select an exact label via `pem_decode_secret`. In a bundle with one wanted block and a differently labelled private key they can select that block while both family readers report several. This follows directly from `der/pem/blocks.rs::{only_labelled,only_private_key,only}`.

Give `PemLabel` one projection to known private formats, reused by readers and writers including `pkcs8_writers!`. Keep exact-label versus sole-family selection explicit. Preserve suffix recognition of unknown private labels and damaged boundaries at either end. Those are selection semantics, independent of the supported decoder list. Keep the scanner's precedence tests.

## ALG-068 - The size of a key file and of what is decoded from it has no budget

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/pem.rs::base64_decode_into` reserves three bytes per rounded group of four raw input bytes, including whitespace. The spare capacity is eventually wiped too. `pem_blocks` already validates a body without copying it, then the selected block traverses it again to decode. PBES2 bounds the KDF but copies the ciphertext into a vector without an envelope byte limit. Encryption also builds multiple full-sized intermediate vectors. These costs scale with a slice the caller already holds. I found no accumulating background queue here.

Give the key reader explicit input and decoded byte budgets, checked before allocating, including for encrypted envelopes. Carry the decoded length from validation into the selected block. Keep general DER and Base64 helpers usable for callers with different budgets. Use checked length arithmetic and fallible reservation for fallible APIs, including the combined label and body calculation in `document_len`. Test allocation counts for whitespace-heavy bodies and early refusal with a counting entropy source or derivation hook. A build rule can require key entry points to go through the configured reader.

## ALG-069 - Containers of keys live in the generic DER code

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

**Move key containers above DER.** Today generic DER owns PKCS#8, password protection and a macro adding methods to private keys, while SPKI lives in `keys/mod.rs`. ML-DSA encoding imports SPKI from keys and PKCS#8 from DER. Put both envelopes, private format selection and the algorithm inventory in `keys`. Keep TLV, OID, generic AlgorithmIdentifier and PEM scanning below them. Move password protection into a sibling of the plain private envelope, separating wire parameters, checked limits and cipher operations. Leave mathematical validation and comparison with the embedded public half in the concrete key codecs. Keep the deliberate v2-without-public-key compatibility decision solely in the envelope reader.

# Meaning of keys and DER

## ALG-070 - PSS parameters have a field with one legal value, and one type for two meanings

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`keys/pss.rs` reads only trailer 1 and constructs 1 in both ordinary constructors. Public fields allow other values. `encode` writes those values, and `AnyPublicKey::to_spki_der` can therefore write parameters its reader refuses. TLS checks 1 again in `signature_registry/algorithm.rs` and `resolve.rs`. Tests in the registry construct 2, so the alternate path has real test callers. I would remove the field from the validated representation, keep the wire rule in the decoder and put deliberately invalid construction in raw test fixtures. Keep tests of refusal at the wire boundary. Round-trip every constructible profile. The default salt length 20 is also spelled separately in omission, rejection, encoding and diagnostic text. Give it one named constant and retain independent DER examples.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`keys/pss.rs` gives a key's minimum and a signature's exact salt length the identical representation `PssParams { hash, mgf1_hash, salt_len: u32, trailer_field: u8 }`. A caller can pass a restriction's contents directly as an exact signature specification. A constructed trailer of 2 can be emitted by `encode` and hence `AnyPublicKey::to_spki_der`, while the same crate refuses to read it. `PssRestriction::Unrestricted` permits every supplied value, even one outside the supported parameter domain. That predicate tests restrictions only. TLS separately checks support.

Keep `Written` for structural inspection, including unknown algorithms and defaulted SHA-1. Make its supported conversion produce private, checked fields with distinct `ExactSalt` and `MinimumSalt` roles. Eliminate the variable trailer from the supported type. Preserve acceptance of both absent and explicitly encoded 1, and canonical emission of absence. Preserve the explicit-default salt refusal, the order of faults tested by `of_several_faults_the_first_is_told`, and different message and mask hashes. Use named digest roles for the pair returned by `named_digests`. An absent MGF1 digest there can mean an unrecognised mask. An omitted mask field already resolves to MGF1-SHA1.

`from_algorithm` and `named_digests` read the parameters without establishing the outer OID. The SPKI reader and TLS `x509/sigalg.rs` establish it today. Give these functions a PSS identifier view produced by classification, or explicitly accept just a parameter element. Keep the separate meanings of absent parameters for a key and a signature.

## ALG-071 - What a PS256 or PSS key must allow is stated apart from the operation that runs

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`jose.rs::PS256` binds `Mgf1Scheme<Sha256>` and `PssSalt::Digest`. `Ps256Verifier::new` separately says `restriction.permits(HashId::Sha256)`, relying on `keys/pss.rs::PssParams::for_hash` for the mask and salt. The answers agree. Tests with a different mask and short salt are valuable, but changing the specification does not force a change to admission. Have the one JOSE profile supply both the executable `rsa/pss.rs::PssSpec` and the exact checked parameters. Use `permits_params` on that projection. Keep JOSE's modulus floor in its existing single `POLICY`.

The same separation of advertised and executable parameters occurs in TLS `x509/signer.rs` across `SignatureAlgId` encoding, `CertSigner::public_key`, `sign_with_rng` and `sign_pss_deterministic`. Share the digest-matched profile, leaving the choice of salt source with the signer. TLS `signature_registry/{resolve,algorithm}.rs` checks trailer support at resolution, verification and chain suitability. Those are defensive rechecks of a value that can currently be minted invalid. Eliminate that invalid state at construction.

## ALG-072 - Which key identifier means which encoding is decided by every codec

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

The sites are `keys/public.rs::{from_spki_der_with_rsa_policy,to_spki_der}` on `AnyPublicKey`, `keys/private.rs::AnyPrivateKey::load` and the following concrete codecs.

| Family | Other owners | Agreement today |
|---|---|---|
| RSA | `rsa/codec.rs` PKCS#8 reader and writer | Both sides require and write NULL for rsaEncryption. Only SPKI handles the PSS form. |
| X25519 | `ec/x25519.rs` PKCS#8 reader and writer | Both require and emit absence. Public size is checked directly in the generic SPKI reader. |
| EC | `ec/key.rs::key_algorithm`, `from_pkcs8_info`, `ec/parameters.rs::CurveId::from_ec_parameters_der` | Both write named curves via the same helper. SPKI refuses explicit curves, private import can match them to a known curve. NULL is a tag error in SPKI and an unsupported curve in private import. |
| ML-DSA | `mldsa/encoding.rs::ParameterSet::{algorithm,from_algorithm}`, public and private codecs | Parameter rules already shared. Both generic dispatchers classify the OID again before entering the typed codec. |

The independent decision is the inventory and grammar across formats. A typed reader confirming that its input really is its own family is a useful recheck. Keep that check. Put the inventory in `keys` with rows for OID, family, parameter rule, public codec and private availability. Generate reverse lookup and exhaustive projections. Model public-only PSS explicitly. Require a format argument for EC parsing. Reject duplicate identifiers at compile time. Keep `algorithm_oid.rs` a vocabulary including unsupported names such as Ed25519. Presence in it must never imply support.

## ALG-073 - The writer of an algorithm identifier takes any bytes

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

The general writer `der/algorithm.rs::algorithm_identifier_with` appends arbitrary bytes, including an empty slice for unrestricted PSS in `keys/public.rs`. Its documentation calls for one encoded element. The reader guarantees zero or one. Represent absence, NULL and a checked single element explicitly in the normal writer. Keep raw concatenation in fixture construction. Test the reader against every writer form and keep rejection of multiple elements.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`AlgorithmIdentifier::read` establishes zero or one parameter TLV. `algorithm_identifier(oid, bool)` makes callers remember the polarity of NULL, and `algorithm_identifier_with(oid, &[u8])` accepts arbitrary concatenations. Use `Absent | Null | Element(DerElement)` for writing, with a constructor checking exactly one complete TLV. Keep opaque high-tag elements supported as in `read_unknown`. The element proves framing only. `Oid` and `OidBuf` already demonstrate the value of separating a checked body from raw bytes.

## ALG-074 - A parsed public key can be changed after its check

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`SubjectPublicKeyInfo` advertises checked framing but has public fields. `PrivateKeyInfo` has the same problem within the crate. Use private fields and accessors, with separate types for components awaiting encoding. Keep the original public BIT STRING payload accessible for OCSP and key identifiers. Re-encoding a parsed key can change the bytes.

## ALG-075 - The readers of DER return different views of an element as plain slices

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`Reader::read_any` returns a tag and body, `read_element` and `read_unknown` return whole encodings, `read_integer_bytes` returns unchecked content, and `read_unsigned_integer_bytes` returns checked content that may retain a sign octet. Give a framed element accessors for its encoded bytes, tag and body. Give a checked unsigned integer accessors for its canonical body, magnitude, width and bounded conversion. Preserve the distinction between malformed and too large in `unsigned_u32`. Keep the ability to defer semantic checking in `Written`.

## ALG-076 - Tags and enumerated values above their range panic in the writer, and one that was read need not be writable

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/pem.rs` documents a panic for invalid custom labels. Both writers compute capacity and allocate before `push_document` asserts validity. `der/mod.rs::tag::{context,context_primitive}` assert the tag number is below 31, `encode_context` inherits that assertion, and `der/writer.rs::encode_enumerated` asserts a value below 128. These are public runtime arguments. A panic can terminate an aborting application. Use checked custom labels, short tag numbers and one-octet enumerated values with fallible conversions. Preserve infallible construction for known labels and checked constants. Test both sides of the boundaries and invalid text through the public API. The compile-time rejection in `oid!` is a different case.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

A one-octet tag, a context number and an ENUMERATED code all travel as `u8`. `tag::context`, `context_primitive` and `encode_enumerated` assert their ranges. Provide checked short tags and small codes with const construction for literals. Keep open-tag scanning separate.

`der/mod.rs::read_enumerated` reads any single octet as a `u8`. `der/writer.rs::encode_enumerated` asserts a value below 128. Thus a successful read need not be a writable code. The reader explicitly delegates status validation. TLS `x509/crl.rs` checks the reason and `x509/ocsp.rs` checks the response status. This is a mismatch in the reusable API, not evidence of successful acceptance by either protocol. The test `enumerated_status_range` covers 0 and 127 and wrong sizes. Separate raw-octet reading from a checked small-code codec and test the boundary in both directions.

## ALG-077 - The ordinary and the guarded DER writer repeat the rules of an integer

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/writer.rs` shares `integer_magnitude`, `MAX_HEADER` and `encode_length`, but ordinary and guarded TLV writers each emit a header and body. `encode_unsigned` and `der_integer` independently decide when to add a sign octet. The different buffer lifetimes are necessary. Share a sized emission routine into an already reserved destination, with the guarded owner in place before writing. Do not route the guarded case through an ordinary temporary vector. Check byte equality for empty, zero, leading zeros, high bits and header length boundaries, plus existing allocation and freed-buffer checks.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`der/writer.rs::encode_unsigned` and `Zeroizing::der_integer` both decide when a positive sign octet is required after shared magnitude normalization. They agree. A single integer layout should choose prefix and length, with separate allocation strategies for ordinary and secret destinations.

## ALG-078 - The public half of a signing key is worked out in two crates

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

**Put local key capability in crypto.** TLS `tls/identity.rs::SigningKey::public_key` and `x509/signer.rs::CertSigner::public_key` independently project RSA, EC and ML-DSA private keys into `AnyPublicKey`. They agree for ordinary keys. X.509 adds a PSS certification choice, TLS adds external signers, and X.509 conversion from `AnyPrivateKey` excludes X25519. Give crypto a borrowed signing-key view and one public projection. Keep certification restrictions, external signing and scheme selection above it. Never infer the restrictions of a certificate from bare RSA material.

# Randomness, constant time and wiping

## ALG-079 - A generator counts as fit for secrets by its digest and not by its seed

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`rng/hmac_drbg.rs` makes the digest type determine `CryptoRng` eligibility. The same eligible type is obtained from any nonempty seed, is clonable, and can be reseeded from any nonempty slice. The three positional slices of `new` also do nothing to distinguish entropy, nonce and personalization. The comments require provenance and independent streams that the type does not express.

Separate a deterministic, reproducible state with `RngCore` from a non-clonable generator instantiated and reseeded through `EntropySource`. Give the production wrapper the marker for eligible digests. If external seeding is needed, require an explicit assertion of provenance with named inputs. Do not infer entropy from byte count. Keep RFC 6979 on the deterministic core, and give vectors an explicit test adapter where a generic operation needs the marker. This does not solve process forking. Preserve the request preflight, including the empty request, and existing reference, KAT and boundary tests. The shared `&S` adapter in `rng/mod.rs` already makes a useful distinction between an entropy source and an arbitrary function.

## ALG-080 - A shared secret does not say which exchange it is from

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`SharedSecret<32>` identifies a width shared by X25519 and the ML-KEM variants. TLS `tls/crypto/kex/tls13.rs` takes `&[u8]` and `&SharedSecret<32>` in both `x_combined` and `p_combined`, with opposite concatenation orders. The DH result has already lost its group there. Tag the outputs by agreement mechanism and parameter set, preserve the tag through the hybrid combiner, and expose bytes at the actual concatenation or KDF boundary. Leave group-specific ordering in TLS. The current calls use the intended order.

## ALG-081 - Choice::from means one thing in a debug build and another in a release build

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`ct/mod.rs::Choice::from(u8)` documents nonzero semantics but debug builds assert a bit first. Its all-byte test exercises the private normalization helper. Give the two contracts separate names and types, with an infallible public normalization for arbitrary bytes and a bit-only constructor for internal invariants. Check all 256 values through the public conversion in both build profiles.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`ct/mod.rs` uses `Choice::from(u8)` for a bit with a debug assertion and for nonzero normalization in release. `ct/barrier.rs::mask_from_bit` takes the low bit, which is intentional for callers such as `mlkem/poly.rs`. `const_mask_from_bit` expects an already clean bit. Give low-bit extraction and nonzero testing separate named constructors. Carry a normalized choice into mask expansion, with a distinct full-width mask for repeated limb selection. Keep the const path explicit. A public conversion whose domain depends on build mode is especially hard to explain. The normalization test itself distinguishes the build modes.

## ALG-082 - Output of secrets is a method on a wiping guard and not a place to write to

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

**Make secret output a destination property.** `der/writer.rs` adds inherent methods to a general wiping guard for visibility. A fixed-capacity secret writer can instead own sizing, checked append and finalization into `SecretBytes` or `SecretPem`. Reuse layout calculations with ordinary output. Preserve the immutable exported wrappers, allocation-size tests, compile-fail checks and freed-memory observations. `Zeroizing<Vec<_>>` allows growth and only wipes the final allocation. Keep the unwind guard for spare capacity and the portable-path range tests in base.

## ALG-083 - Padding and the names of a scan's result are mixed into the constant-time code

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

Separate constant-time machinery from the decisions to release results.** Keep masks, comparisons and selection together. Put block padding semantics alongside CBC, using the same constant-time operations. Keep `last_nonzero` generic but return named byte and offset fields. Its TLS consumer in `tls/crypto/aead.rs` assigns the protocol meaning.

## ALG-084 - Base64 has its alphabet twice, and gives output before its last check

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Base64 encodes the alphabet twice.** B/base64.rs owns both the literal alphabet and an independent range/offset inverse in `sextet`. They agree under the existing differential tests, including all bytes in one position. Derive the inverse at compile time from the alphabet and retain the external oracle. The existing `base64-owner` rule detects a second alphabet elsewhere, not an independent inverse here. Also make tentative output explicit at the API boundary. `decode` calls the sink before final padding and spare-bit checks. Current users such as server web/headers.rs discard the temporary on failure. Use a transactional buffer or a validated input type for callers that commit output and test a malformed final group after a valid prefix.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

base/src/base64.rs ALPHABET and sextet independently specify the same 64 symbols. They agree. Generate a const inverse table from the forward alphabet, rejecting duplicate entries and reserving padding. Preserve the independent reference comparisons and malformed-tail checks. PEM whitespace handling, the WebSocket nonce length and the strict decoder are separate responsibilities. The push callback can see a prefix before the final check. Offer a checked value for callers that need to validate before exposing output, keeping the streaming path for private scratch buffers.

## ALG-085 - Two crates list the primitive types that can be wiped

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`straumr-base/src/wipe.rs::plain!` and `zeroize.rs::impl_default_is_zeroes!` enumerate the same 16 primitive types. Base owns the sealed safety claim and cannot depend on crypto. Crypto also supports downstream implementations with a different default path. The lists agree. A crypto addition without base support fails to compile at `wipe::slice`, while a base addition can be missed by crypto. Keep the sealed trait in base. Use a base-owned macro to enumerate the types for both implementations or compare the two sets in a build check. Retain the independent primitive default tests. The architecture-specific fill and portable volatile implementation have a genuine platform reason to coexist and base tests exercise the fallback explicitly.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`straumr-base/src/wipe.rs::plain!` and `zeroize.rs::impl_default_is_zeroes!` enumerate exactly the same primitives for bulk slice wiping. Adding only to crypto would fail the base trait bound. Adding only to base would leave crypto without the implementation. Let base own one sealed primitive inventory and generate the crypto implementations from it, or move the primitive trait implementation beside the inventory. Keep `Choice` and `bignum/uint.rs::Uint` as local extensions. The open `Zeroize` hook, the internal default-value promise and permission to overwrite initialized storage as bytes have different contracts. Keep unsafe stores behind the sealed base boundary.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

base/src/wipe.rs plain! and crypto/src/zeroize.rs impl_default_is_zeroes! enumerate exactly the same primitives. The call to wipe::slice catches a crypto addition without base support. Adding a base primitive alone need not extend crypto. Let base supply one primitive list to both implementations and generate the primitive coverage from it. Keep the sealed representation guarantee in base, separate from downstream Zeroize implementations and their destructor semantics. The test every_primitive_becomes_its_default currently samples seven types. Preserve the separate range, spare-capacity and fallback tests.
