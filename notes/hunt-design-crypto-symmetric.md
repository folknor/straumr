# Design hunt · crypto-symmetric

I would start with the AEAD key and the operation of opening a message. The code has strong representations at both ends of each operation. In between, a caller reconstructs which key to make, or a kernel returns a byte count from which its caller reconstructs what to restore, authenticate and decrypt. Put those decisions into the values that cross the boundaries. The next largest payoff is to move the choice of batched SHAKE out of ML-KEM.

This is a static review of the working files. Paths are relative to `crates/straumr-crypto/src` unless qualified. I used the registry in 80782dea as the model for a closed set with compiler-checked projections. I did no builds or test runs. Agreement below means agreement in the source. I found no demonstrated wrong cryptographic result.

## 1. Facts that deserve types

### Key material in preparation and a key ready for use

`cipher/aead.rs` gets the most important distinction right. An AES-256 key and a ChaCha key remain different variants even though their arrays have the same size. But `AeadKey::zeroed` already returns a key acceptable to `Aead::new`. The caller can fill part of `bytes_mut()`, expand, change the bytes and expand again. In TLS 1.2 `RecordCrypter12::derive_pair` needs two live dummy keys just to discover the length and split a buffer. TLS 1.3 `key_iv` instead chooses the array size and whole-key constructor itself.

Give `AeadAlgorithm` a derived key length and an exact-length import operation, with a typed length error for dynamic input. For derivation, let it create private zeroizing storage and run a fallible producer over the exact destination. Publish the key only on success. A callback cannot prove that every byte was written. For the common split-buffer case use exact slice conversion, and for HKDF let the expansion operation own the fill. Retain explicit whole-key construction for known arrays. This distinguishes intentional all-zero material from an unfinished operation. It also removes the need for mutable access to a finished key.

`Nonce96` establishes width. The caller owns uniqueness, and the TLS drivers already have the sequence and direction that justify it. Keep that ownership there. Making the byte wrapper non-Copy would do little when its public array can simply be reconstructed. For TLS 1.2, return a named pair of client and server write states from `derive_pair`. Both elements of today's tuple have the same type, and the PRF also takes two same-shaped randoms in a particular order.

### A bulk operation has a direction, an extent and a continuation

In `cipher/gcm/mod.rs`, `fused_bulk(..., true)` seals. In `cipher/chacha20poly1305.rs`, `stitched(..., true)` opens. In `cipher/aes/mod.rs`, the const parameter `DEC` is true for decryption. The first two interfaces encode opposite meanings for the same AEAD operation. Both callers currently pass the intended value. Use separate seal and open entry points backed by sealed direction types where specialization matters. Keep instruction-specific booleans private to the kernels.

GCM returns `Option<(u128, usize)>` and ChaCha returns a `usize`. In both, the count means bytes already transformed, aligned well enough to resume a block counter. It is then used to split the buffer, compute a counter in different units, and choose the rollback region. Have the implementation partition the slice once and return a borrowed result with the untouched suffix and the next counter. On open, return the transformed prefix already under `Rollback`. A fallback can return an empty prefix. The GCM result also carries a GHASH accumulator. Avoid exposing both an independently supplied length and a slice.

The existing guard protects unwinding **after** construction. The kernel must still avoid unwinding between its first store and returning to the guard constructor. Preserve that explicitly, including the allocation-free completion observation in `gcm/fused_x86.rs`. The generic rollback unwind test starts with a guard already armed. It cannot establish that earlier property.

### Distinguish the values in a GCM computation

`GcmCounter::advance` is a useful start. `j0_96`, test-only `j0`, `tag_mask`, `len_block`, `ghash`, `Ghash::update` and `mul_h` otherwise exchange plain `u128`. The most useful split is an initial counter with methods for the mask and first payload counter, a GHASH accumulator with an operation to absorb a **padded field**, and validated message lengths with one length-block encoding. `Ghash::update` pads each partial input on that call. Its name looks like the arbitrary streaming updates of HMAC and Poly1305. A split inside a block has different semantics here. Offer whole blocks for continuation and a separate field-ending operation.

Keep the representation conversion local to each hardware module. The x86 `HTable` is a descending array of transformed powers in `ghash/clmul_x86.rs`. The Arm table in `ghash/pmull_arm.rs` has the first power at index zero. Give each a private struct and operations for the requested group of powers. The different layouts are intentional. A shared array indexing convention would be misleading.

### Whole blocks and partial blocks

`Cbc::{encrypt,decrypt}` validate byte lengths. `AesKey::{encrypt_blocks,decrypt_blocks}` accept byte slices and assert alignment again. `MdBuffer::update` computes the full prefix and `Compress<B>::blocks` forgets the fact, leaving dispatchers such as `compress512_blocks` to assert it. These are rechecks. Carry `&mut [[u8; 16]]` or `&[[u8; B]]` through the internal calls, flattening at the vector boundary where needed. Use `as_chunks` and reject the remainder at the external CBC boundary before changing the chain. Preserve runtime validation at independently callable raw boundaries.

In `cipher/poly1305.rs`, `State::block` takes a full array and a boolean indicating how the final bit is supplied. `update` supplies true and `finish` builds the padded partial block and supplies false. Use distinct constructors for a complete block and a nonempty short final fragment. Let those own padding and the indication consumed by both limb implementations. The zero padding of AEAD fields in `pad16` is a different operation and must remain separate.

### KDF inputs, iterations and HMAC state

* `hkdf_extract(salt, ikm)` and `pbkdf2(password, salt, ...)` accept interchangeable slices. Use role-specific views or named request fields. Keep the empty HKDF salt and empty output cases expressible. PBKDF2 has its own nonempty output rule.
* Convert PBKDF2 iterations to `NonZeroU32` at validation. Carry that through `derive_block` and the validated PBES2 parameters. Name the remaining repetitions after the first PRF call separately. Zero is valid there. Keep `ZeroIterations` for raw callers and the envelope's richer range failure at its boundary. The creation floor, reading floor and primitive minimum are three distinct policies.
* `Hmac<D>` represents both reusable keyed pads and an in-progress message. `mac_parts` intentionally extends an existing prefix, as the split-input tests demonstrate. `iterate_xor` is used only on fresh pads by PBKDF2. Give that operation to a prepared HMAC state that can also start a streaming message. Keep prefixed computation available explicitly. The TLS PRF, HKDF and `rng/hmac_drbg.rs` all reuse prepared states. This makes the distinction useful outside the fast path.
* `Hmac::finalize`, `mac` and `mac_parts` return the digest's raw array. `Prk<D>` and `HmacKey<D>` already carry identity, but a SHA-256 MAC and a SHA3-256 digest become interchangeable at this point. Give a MAC a digest-indexed result with verification and explicit byte access. Provide a consuming path into zeroizing storage for secret uses. Preserve length-strict verification. The Wycheproof prefix comparison in `wycheproof/mac_kdf.rs` implements a separate vector convention.

### Outcomes and test evidence

The main public errors already support branching. Narrow the remaining mismatches. `Aead::seal` cannot report a tag mismatch, and `InvalidNonceLength` exists only for a test adapter. Use a length failure for seal, compose it into the open error, and keep variable-nonce failures with the vector adapter. Keep the public authentication refusal uniform. The current `TagMismatch` unit struct is used by ChaCha while GCM constructs the enum variant directly. Give both the same verification result. Make variable-length HKDF expansion fallible by default. Today the shorter public name panics for a request for which the sibling function has a typed error.

`cpu/levels.rs` uses strings for both the level and a suffix of a kernel path. `Coverage::expect` checks component boundaries, yet `simd::blocks` and `::aes_round` still identify whichever matching path entered the trace. Generate a test-only entry identity alongside each `cpu::entry!` wrapper and use an exact identity in the trace. Export named expectations from the owning module for private kernels. Generate level constants from the level rows and reserve strings for environment input and display. Treat entry, completion, and unavailability as distinct evidence. The GCM completion counters already demonstrate the extra information a test can demand.

## 2. Decisions with more than one owner

### Which digest does an identifier denote?

`hash/mod.rs` declares `HashId`, matches its OID, hand-lists the inverse search in `from_oid`, dispatches the type in `with_digest!` and independently supplies the names to `sha2_identities!` for `IdentifiedDigest::ID` and output length. These agree for SHA-256, SHA-384 and SHA-512. Adding a variant forces several exhaustive matches but leaves the inverse search free to omit it. `keys/pss.rs` consumes that search. `rsa/digest_info.rs` already derives its SHA-2 prefix from the identity.

Use one row per identified digest in `hash`, generating the enum, all-values slice, type dispatch, identity implementations and OID projection. Reverse lookup should use that slice and check OID uniqueness. Keep the OID constants themselves in `algorithm_oid`. In TLS, `x509/ocsp.rs` independently writes the same three OID and digest associations in `OcspHash::{oid,from_oid,digest}`, plus SHA-1. Delegate the shared subset and retain an explicit OCSP allowlist. Likewise retain the smaller `HashAlg` in TLS `crypto/schedule.rs`. Its `with_suite_hash!` already derives `id` through the concrete digest. Do not let a new signature hash automatically become a suite or CertID hash.

### Which key representation, primitive and size belong to an AEAD?

`cipher/aead.rs` spells this out in `AeadAlgorithm`, `KeyBytes`, the three whole-key constructors, `zeroed`, `bytes_mut`, `algorithm` and `Aead::new`. The AES schedule rows in `cipher/aes/mod.rs` own the corresponding AES input sizes. TLS `crypto/suite.rs` repeats the identity in `AeadAlg::{algorithm,of}`. TLS `crypto/schedule.rs::key_iv` chooses the constructor and expansion width again. TLS 1.2 already asks the key for its width. The mappings agree. The two tests in `cipher/aead.rs` and TLS suite mapping tests catch today's permutations, including the two 32-byte variants.

Generate the key variants, exact storage, constructors, introspection and expansion from one crypto declaration using the primitive key types. Keep the two operational cipher variants where the AES schedules converge. Use the crypto identity directly in TLS with TLS-owned functions for record limits and nonce rules. If a proper subset becomes necessary, define one checked projection to that subset. TLS 1.3 should supply the label and context to a destination of the selected size.

Separately, TLS `crypto/aead12.rs::fixed_iv_len` and `RecordCrypter12::new` independently classify both AES variants as four-byte explicit-nonce salt and ChaCha as twelve-byte XOR IV. They agree. The assertion in `new` checks the first answer. The second match constructs the actual representation. Put length and binding on one TLS 1.2 nonce layout selected once per algorithm.

### How much output can HKDF produce?

`kdf/hkdf.rs::try_hkdf_expand`, TLS `crypto/schedule.rs::expand_label` and `tls_exporter` each spell out 255 times the digest length. They agree. The checks have different jobs, including compile-time validation of fixed lengths and giving output length precedence over label errors. Keep all three checks. Put the arithmetic in a crypto-owned const operation such as `Prk::<D>::MAX_OUTPUT_LEN`, available inside TLS digest dispatch. The separate TLS two-byte length constraint belongs to TLS. Retain the independent boundary expectations in the exporter tests.

### Which PBES2 PRF does this OID select?

In `der/pkcs8/pbes2.rs` the PBKDF2 parameter reader maps two OIDs to `KdfChoice`, `encode_pbkdf2_algid` reconstructs the inverse and `derive_key` chooses the concrete digest. These agree. Use a PBES2-owned PRF identity with one OID and digest per allowed row, paired with the validated count. The generic KDF should have no DER dependency. The optional keyLength check against 32, the output array in `derive_key` and the AES-256 destinations in both envelope directions agree today. Derive the expected size from the selected cipher before accepting an explicit length. Keep the absent-PRF decision and accepted parameter encodings in the envelope reader.

### Where does ChaCha payload processing start and end?

`chacha20.rs::ietf_fits` computes the available blocks for an arbitrary starting counter. `chacha20poly1305.rs` fixes block zero in `poly_key`, declares `MAX_PLAINTEXT_LEN`, starts `stitched_body` at one, advances by sixteen, and reconstructs the tail counter in both `encrypt_inner` and `decrypt_inner`. The rollback closure and bench-only `ChaChaPoly1305Parts::chacha20` also use one. These agree. The standalone stream's range check remains appropriate. Give the stream a checked counter range with capacity and whole-block splitting, then give the AEAD one payload start and derive its bound and continuations from that range. Keep the test of the last legal block independent.

### What completes a GCM tag and allows plaintext to be kept?

`Gcm::ghash` plus `tag`, `seal_fused` and `open_fused` all finish the ciphertext field, incorporate the length block and combine with the mask. The fused routes consume a tail where the fallback consumes the entire field. `open_fused`, fallback `decrypt_j0` and ChaCha `decrypt_inner` each implement the full-tag verdict. They agree. Put GCM field completion on the accumulator and the comparison on the tag, then require successful verification to commit the pending prefix. Keep the two-pass option of authenticating before any transform. The independent serial GHASH and two-pass test references should stay independent.

One concrete cost is visible in `open_fused`. It computes `tag_mask` before `fused_bulk` can return `None`. The fallback then calls `tag`, which computes it again. This is a redundant AES operation in the source on the software GHASH route, including AES-only x86. Choose the route first or pass one mask to both continuations. No timing claim.

### Which accelerated GCM implementation is available?

`cipher/aes/mod.rs::{detect_backend,gcm_accelerated,bench_kernels}`, `ghash/mod.rs::Ghash::new` via `AesKey::{wide_tier,hardware}`, and `gcm/mod.rs::fused_bulk` via `Ghash::{clmul,pmull}` together encode the capability-to-mode mapping. They agree on software, AES-only x86, the three wide tiers, and accelerated Arm. The token query is shared. What is independently inferred is whether that AES choice entails hardware GHASH and a fused loop. The GCM probe's `GcmBlocks::observe` instead predicts a tier directly from `Tier::get`, intentionally checking execution.

Put a plan in GCM with a two-pass case that can still use hardware AES and hardware variants carrying the proof and table construction they need. Let acceleration reporting, benchmark names and key construction project from that plan. Keep the actual completion check independent. This also removes the need for plain AES schedules used by CBC to know a GCM vector width. Keep the selected plan with the key as `gcm_keeps_key_tier` requires.

### Which SHAKE batches run, in which order?

`hash/keccak_x4.rs::kernels` returns two optional proofs. `mlkem/indcpa.rs::{gen_matrix,fill_noise}` each schedule groups of eight, then four, then singles. `hash/mod.rs::bench_kernels` separately chooses a widest name. They agree as a preference. The reported name describes availability, not every workload. Six noise streams on an eight-way capable host take four plus two singles. Have a hash-owned batch planner consume the stream count and visit typed batches, with scalar as a real case. Use the same planner for reporting and distinguish widest available from the actual batch mix.

The two matrix paths `gen_matrix_batched` and `gen_matrix` also choose the order of the two coordinate bytes independently. `getnoise` and `getnoise_xn` assemble the same seed and nonce separately. They agree. Keep those input constructors in ML-KEM, shared by the scalar and batch consumers. Preserve the public matrix's per-lane rejection loop there.

### How does a final digest block fit?

`hash/block.rs::MdBuffer::finalize` owns ordinary padding. `hmac_iterate` checks the output against `LENGTH_START` and supplies a pre-encoded length to `hmac_iterate_with`. `hmac_short` passes a maximum and a length writer to `hmac_short_with`. Both helpers in `hash/hmac.rs` independently position the marker and form the padded block. They agree for the enabled implementations. Let the block module supply a one-block finalization template from a prefix length, tail and compression descriptor. Preserve the reusable prebuilt block in the iteration loop. The tests' independently calculated 55 and 111 byte boundaries are useful oracles.

## 3. Structural changes

### Organize authenticated modes around their operations

Move `Rollback`, tag verification and the pending-open result together under `cipher/aead`. Leave CBC and raw block processing outside that contract. Group GCM orchestration with GHASH and its fused backends. Today the x86 fused implementation reaches into AES schedules, GHASH table internals and `wide_x86`, while AES itself describes the resulting mode to benches. The mode is the natural parent of those joint operations. Keep the AES primitive independently usable. PBES2 currently constructs `Gcm::new(Aes256::new(...))` directly in both directions. It can use the same typed AEAD import and expansion as TLS while retaining its own envelope formatting and CBC branch.

Split the large inline ChaCha and Poly1305 architecture modules into files along their existing kernel boundaries. Put the stitched operation with the AEAD. `OneTimeKey` currently lives in the AEAD module and Poly1305 consumes it, while the AEAD imports Poly1305's backend and IFMA stitch state. Keep minting authority with the block-zero derivation. Expose only the typed operation needed to start and finish a stitched pass. Preserve the no-clone, consuming key contract.

### Give fixed-output digests one source of shape

`Digest` asks each implementation for block and output types, two length constants and two zero constructors. SHA-1 and SHA-256 independently spell the array widths in `Digest`, the compression buffer and fast-path signatures. The SHA-512 family, SHA-3 and legacy macros already reduce some repetition. Use a sealed byte-array trait implemented for arrays with a length and zero constructor, derive both from the associated types and bind the compression descriptor to the same shape. The KDF chunk sizes and HMAC key normalization then cannot consult different descriptions of one digest.

Move the raw compression optimizations behind a prepared-MAC implementation. Today `hash/mod.rs::sealed::FastPaths` makes every digest participate in a PBKDF2-specific iteration interface, the SHA wrappers forward it to `MdBuffer`, and the buffer calls back into HMAC with callbacks for compression, output and length writing. The simpler direction is a prepared MAC using either ordinary digest operations or a block implementation with access to its own padding and compression. Keep PBKDF2 in charge of indexing, iteration counts and output truncation. Keep the existing fast-versus-generic HMAC tests across already-fed prefixes and fallback digests.

### Make the sponge boundary usable without knowing the CPU

Put scalar and batched SHAKE behind the same hash module. `KeccakXn<K,L>` already relates lane count to capability through `Permute<L>`. Carry the SHAKE variant through to the output shape as well. Today `squeeze_blocks` takes `MAX_RATE` buffers and only writes the rate prefix. SHAKE256 leaves 32 bytes outside that prefix. Current noise consumers read only 128 bytes. Return exact rate arrays or views, with short-input validation at construction. Let a shared padding operation own domain and terminal-bit placement for `Keccak::finalize` and `KeccakXn::new`. The latter already reuses the SHAKE domain and rates. Keep scalar arbitrary-length absorption and batched single-block admission distinct. Rename the four-way module when it becomes the batch implementation for both widths.

### Separate CPU capability, execution policy and evidence

Keep `cpu.rs` responsible for feature implications, detection, proof construction and the generated safe entry boundary. The `tokens!` rows, compiler implication comparison and missing-feature tests are a strong design to preserve. Keep length-dependent kernel choices with each algorithm. ChaCha and Poly1305 already have a shared selector for execution and individual benchmark reporting. Do not move all thresholds into a global CPU table.

Move vector memory conversion and wiping into a CPU submodule. Separate the level catalogue and scoped mask from trace collection and the external probe harness. The harness deliberately deduplicates by observed answers while the probe deduplicates by effective masks. Those answer different questions. One smaller ownership issue is that `host()` caches the detected process mask while `probe::left` re-reads detection and the environment. Use the same immutable process snapshot for the effective mask, keeping independent detector comparisons in the detector tests. No divergence is evident under a fixed environment.

Move workspace configuration parsing in `workspace_cpu_masks_resolve` to workspace test tooling. It currently depends on literal TOML formatting and silently has no workspace file to inspect in a packaged crate. Expose a test/probe catalogue for that integration check. Keep the architecture-specific mask assertions in crypto.

### Test observable contracts at the boundary that promises them

* Keep the independent primitive vectors and direct kernel comparisons. Run the public AEAD mapping and unchanged-buffer cases through the level harness with keys created inside each run. Today `cipher/aead.rs` uses the active process choice, while the GCM and ChaCha Wycheproof adapters call concrete implementations. In `wycheproof/aead.rs::aead_case`, both refusal branches return before checking that the ciphertext survived. Assert preservation there as well. Retain the separate variable-nonce GCM adapter.
* Reuse the x86 GCM distinction between entering a function and completing work for stitched ChaCha and Arm GCM. Exercise zero, just below, exactly at and just above a full pass. For each available route check both the transformed extent and the public result. Keep completion observation non-panicking in the interval before rollback is armed.
* Keep literal known-answer fixtures independent of generated identity rows. Generate coverage obligations for every row, including round trips through OID lookup, and require an independent expected primitive or fixture for each. A self-round-trip alone can preserve a swapped association.
* For batching, test counts on both sides of four and eight, mixed remainders and repeated squeezes against scalar streams. For KDF boundaries, keep output untouched on rejection and preserve TLS exporter's length-before-label outcome. These are observable properties that should survive the proposed ownership changes.
