# Hygiene hunt - crypto-keys

Static review of the working tree, including in-module tests. Paths below are relative to `crates/straumr-crypto/src` unless qualified. I followed callers into the concrete key codecs, TLS signature registry, base and the test harness. No builds, tests or measurements. The enforcement suggestions below are proposals. In particular, the tests named below are evidence of intent, not results from this review.

## Settings and errors at the key boundary

### An invalid envelope policy can look like a bad file

`der/pkcs8/pbes2.rs` exposes all four fields of `Pbes2Limits`. Both minimum checks silently raise zero to one. An iteration maximum below the effective minimum is representable, as is a salt minimum above `Pbes2Params::MAX_SALT_LEN`. The former can produce an error quoting an empty accepted interval. The latter can call a salt weak even when it exceeds the absolute maximum. `PrivateKeyReadOptions::limits` stores those settings unchanged. A plaintext load never exercises them. This library has no application startup event. The point to refuse is when the caller builds the policy.

Make the effective bounds private, construct them fallibly, and distinguish an impossible configuration from a refusal of an envelope. If zero means the smallest legal value, give that choice a name and return the effective value from the getter. Give writers a checked parameter type too. Today even the key export macro in `der/pkcs8.rs` serializes the key before `encrypt` checks the settings. Enforce by signature, with construction tests for zero, reversed intervals, equality at both endpoints and the absolute salt cap. Keep the current checks before drawing entropy.

### The default reader also configures the writer, in part

In `encrypt`, struct update from `Pbes2Limits::DEFAULT` imports the read salt floor and iteration ceiling, overrides the iteration floor, and imports an unused `allow_cbc`. The cipher match never consults that flag. The documented promise that default reading accepts everything written currently holds for the parameter choices. A change to the default cipher policy would break it silently. The different iteration floors are deliberate.

The inventory today is spread across `Pbes2Params` constants, its `Default`, `Pbes2Limits::DEFAULT`, two validators and `encrypt`. Writes default to SHA-256, 600,000 iterations, 16 salt bytes and GCM. They require at least 10,000 iterations. Reads default to at least 1,000 iterations and permit CBC. The shared default ceiling is 10,000,000 iterations, the shared default salt floor is 8 bytes and the absolute salt cap is 1,024 bytes. `docs/tls-trust.md` points only to the reader type. JOSE has a separate policy in `jose.rs` and RSA bounds live in `rsa/mod.rs`.

Give the envelope module one policy table with explicit read and write profiles and a shared range type. Publish the table with the key loading API. As in 75be4664, check the documentation against the code. Assert containment of the write intervals and cipher set in the default read profile without doing millions of iterations. Keep actual round trips for each combination. Keep JOSE's independent 2,048-bit requirement even though generation currently starts there too. Its upper bound follows the parser default, so check the 16,384 in the signer documentation against that default.

### Several routes to the same envelope expose different controls

`decrypt_with_limits` accepts a policy, while `decrypt_pem` calls `decrypt` with defaults. The concrete encrypted readers in `rsa/codec.rs` and `ec/key.rs` hardwire the same defaults. Even RSA's `from_pkcs8_der_encrypted_with_policy` controls only RSA. Both concrete readers document the detour through `AnyPrivateKey`. The generic reader accepts custom limits but also accepts plaintext and ignores a supplied password there. Its `limits` documentation explains that distinction. These are different contracts. A caller wanting both a required encrypted key of one kind and custom limits has to assemble the checks.

Use a single configured reader with explicit envelope requirements, an expected key kind and common PEM and DER entry points. Keep raw decryption separate from loading a key. Have default conveniences delegate to that reader. Extend `keys/envelope_tests.rs` with a format × key kind × policy matrix checking the same custom refusals, plaintext requirements and error kinds. A dependency rule can confine direct use of the default limits to construction.

### Parameter refusals lose their subject

In `pbes2::parse_kdf`, `parse_cipher` and `decrypt_with_limits`, unsupported scheme, KDF, PRF, declared key size, cipher, tag size and disabled CBC can all become `UnsupportedAlgorithm`. In particular, a cipher known to the library and disabled by the caller gets the same remedy in the message as an unknown algorithm. `WeakKdfParameters` means short salt, while `ExcessiveKdfParameters` covers both long salt and an iteration integer wider than 32 bits. Neither carries the bound. Compare `IterationsOutOfRange`, which carries both bounds and the count.

`keys/private.rs::decrypt_pkcs8` then replaces even the envelope origin of `UnsupportedAlgorithm` with the same unit variant used for an unsupported inner key or curve. The concrete readers retain the PBES2 cause. `keys/public.rs` similarly collapses `PssParamsError::UnsupportedAlgorithm`, and `jose.rs::Ps256Verifier::new` gives one answer for a key of the wrong kind and an RSA-PSS restriction incompatible with PS256.

Use closed reasons for the public parameter or policy involved, retain these causes in key errors and print only known field names and safe numeric bounds. Preserve the deliberate common decryption error for password, damaged ciphertext, padding and invalid decrypted envelope. Test the error chain at each entry point including that equivalence. Extend `known.rs` and the family formatting tests for any new error types. No need for a logger in the decoder.

### The encrypted key envelope is parsed twice

`pbes2::decrypt_private_key` parses `PrivateKeyInfo` to apply the common decryption error and returns only the bytes. `AnyPrivateKey::load` parses them again, as do the RSA and EC paths through their DER readers. That repeats the attribute walk and leaves two stages dependent on using exactly the same parser. Use a scoped callback receiving the parsed view while the guarded plaintext lives. Map only the first framing error there and pass the typed key error through. The borrow enforces lifetime, and `encryption_hides_only_a_broken_envelope` in `keys/envelope_tests.rs` is the contract to keep. A test counter can check one parse per load.

## Representations and ownership

### PSS has a field with one supported value and a writer for others

`keys/pss.rs` reads only trailer 1 and constructs 1 in both ordinary constructors. Public fields allow other values. `encode` writes those values, and `AnyPublicKey::to_spki_der` can therefore write parameters its reader refuses. TLS checks 1 again in `signature_registry/algorithm.rs` and `resolve.rs`. Tests in the registry construct 2, so the alternate path has real test callers. I would remove the field from the validated representation, keep the wire rule in the decoder and put deliberately invalid construction in raw test fixtures. Keep tests of refusal at the wire boundary. Round-trip every constructible profile. The default salt length 20 is also spelled separately in omission, rejection, encoding and diagnostic text. Give it one named constant and retain independent DER examples.

### The OID table owns numbers, while callers own both directions of several mappings

`algorithm_oid.rs` and `oid-owner` already centralize production arcs. In PBES2, the two PRF mappings are repeated in `parse_kdf` and `encode_pbkdf2_algid`. Iterations are extracted again in `encrypt`, and `derive_key` matches again to select the digest. The cipher has a parallel set of choices in `CipherChoice`, `CipherParams`, parsing, encryption and the two identifier writers. No conflicting production mapping found. Put the iteration count once beside a PRF enum with forward and reverse mapping. Let each cipher profile own its identifier, parameter encoding and parsing. Enforce with exhaustive matches and independent encoded fixtures for each variant.

The general writer `der/algorithm.rs::algorithm_identifier_with` appends arbitrary bytes, including an empty slice for unrestricted PSS in `keys/public.rs`. Its documentation calls for one encoded element. The reader guarantees zero or one. Represent absence, NULL and a checked single element explicitly in the normal writer. Keep raw concatenation in fixture construction. Test the reader against every writer form and keep rejection of multiple elements.

### Size rules have several owners

PBES2 splits a tag with `AeadTag::LEN` but validates and emits the ICV length with independent 16s. The omitted wire default 12 is a separate value. CBC block alignment, padding calculation and `ct/pkcs7.rs::pkcs7_unpad` each state 16. AES key buffers, `derive_key` and the optional PBKDF2 key length check state 32. Nonce arrays repeat the width of `Nonce96`. Array signatures already catch some mismatches. Numeric comparisons and encoded integers do not get that check. Use associated sizes from the corresponding types and one CBC block size for padding and alignment. Keep the early length check before derivation. Pin wire values independently in tests. The same distinction applies to the JOSE digest-sized salt and its 32-byte prose.

### Public and guarded DER writers repeat the encoding rules

`der/writer.rs` shares `integer_magnitude`, `MAX_HEADER` and `encode_length`, but ordinary and guarded TLV writers each emit a header and body. `encode_unsigned` and `der_integer` independently decide when to add a sign octet. The different buffer lifetimes are necessary. Share a sized emission routine into an already reserved destination, with the guarded owner in place before writing. Do not route the guarded case through an ordinary temporary vector. Check byte equality for empty, zero, leading zeros, high bits and header length boundaries, plus existing allocation and freed-buffer checks.

### Two primitive lists cross the crate boundary

`straumr-base/src/wipe.rs::plain!` and `zeroize.rs::impl_default_is_zeroes!` enumerate the same 16 primitive types. Base owns the sealed safety claim and cannot depend on crypto. Crypto also supports downstream implementations with a different default path. The lists agree. A crypto addition without base support fails to compile at `wipe::slice`, while a base addition can be missed by crypto. Keep the sealed trait in base. Use a base-owned macro to enumerate the types for both implementations or compare the two sets in a build check. Retain the independent primitive default tests. The architecture-specific fill and portable volatile implementation have a genuine platform reason to coexist and base tests exercise the fallback explicitly.

### The private PEM rule misses a private reader

`jose.rs::Ps256Signer::from_pem` correctly uses `only_private_key` and `block.decode_secret()`. It independently selects the two RSA labels also handled in `AnyPrivateKey::from_pem`. The `private-key-readers-decode-secrets` lint covers keys/private and PKCS#8, leaving JOSE out. The wider label-based rule cannot see a change to `block.decode()` there. Move private selection behind a private-block type offering only guarded decode and let JOSE specify its accepted formats. Until then include JOSE in the path rule. Keep tests for mixed bundles, unwanted labels and the guarded output type. The exact-label raw PEM helper and the one-private-key selector intentionally count different sets of blocks.

## Caller input and resource use

### Public writers assert on caller values

`der/pem.rs` documents a panic for invalid custom labels. Both writers compute capacity and allocate before `push_document` asserts validity. `der/mod.rs::tag::{context,context_primitive}` assert the tag number is below 31, `encode_context` inherits that assertion, and `der/writer.rs::encode_enumerated` asserts a value below 128. These are public runtime arguments. A panic can terminate an aborting application. Use checked custom labels, short tag numbers and one-octet enumerated values with fallible conversions. Preserve infallible construction for known labels and checked constants. Test both sides of the boundaries and invalid text through the public API. The compile-time rejection in `oid!` is a different case.

`ct/mod.rs::Choice::from(u8)` documents nonzero semantics but debug builds assert a bit first. Its all-byte test exercises the private normalization helper. Give the two contracts separate names and types, with an infallible public normalization for arbitrary bytes and a bit-only constructor for internal invariants. Check all 256 values through the public conversion in both build profiles.

### Input size and output size are separate budgets

`der/pem.rs::base64_decode_into` reserves three bytes per rounded group of four raw input bytes, including whitespace. The spare capacity is eventually wiped too. `pem_blocks` already validates a body without copying it, then the selected block traverses it again to decode. PBES2 bounds the KDF but copies the ciphertext into a vector without an envelope byte limit. Encryption also builds multiple full-sized intermediate vectors. These costs scale with a slice the caller already holds. I found no accumulating background queue here.

Give the key reader explicit input and decoded byte budgets, checked before allocating, including for encrypted envelopes. Carry the decoded length from validation into the selected block. Keep general DER and Base64 helpers usable for callers with different budgets. Use checked length arithmetic and fallible reservation for fallible APIs, including the combined label and body calculation in `document_len`. Test allocation counts for whitespace-heavy bodies and early refusal with a counting entropy source or derivation hook. A build rule can require key entry points to go through the configured reader.

### Debugging a borrowed structure can print the whole input field

`der/algorithm.rs::AlgorithmIdentifier` derives Debug over arbitrary parameter bytes. `keys/mod.rs::SubjectPublicKeyInfo` derives it over that identifier and the full key slice. Only framing is established. Even ordinary public keys make long lines. `der/oid.rs` implements Debug via Display, which first materializes a vector of u128 arcs and may print the whole body in hex. Compare the deliberately opaque Debug of `Reader`, PEM blocks, `Choice`, private keys and secret buffers. I found no production log call here emitting these structures or evidence of an actual secret in a log.

Use bounded Debug with known names and lengths, and keep full encodings available by explicit request. Stream OID display if full rendering is needed. Test a sentinel byte sequence and a long field for bounded output. A lint can reject derived Debug on the borrowed input types. It cannot determine the sensitivity of arbitrary bytes a caller formats separately.

## Tests and host assumptions

### Policy fixtures and independent expectations have different jobs

`der/pkcs8/pbes2/tests.rs` and `keys/private.rs` repeatedly use 10,000 for ordinary round trips. `keys/envelope_tests.rs` already uses `Pbes2Params::MIN_ITERATIONS`. The weak fixture in `pbes2.rs` encodes 999 and consumers know 999 and 1,000. Keep one independent contract test with literal expected defaults and boundaries, including 10,000,000. Supply ordinary encryption fixtures through one minimum-cost accepted profile and derive the weak fixture from the read floor. Check the fixture's parsed reason. A narrow lint on test parameter construction can enforce the helper. Keep independent external vectors unchanged.

Similarly, the PKCS#8 attribute test spells the Ed25519 arcs and the private key tests spell PBES2 arcs despite the production table. The OID lint explicitly skips tests so they can check the table. Use names for incidental scaffolding and retain literal arcs where equality to an independent encoding is the assertion. Review is needed to distinguish those purposes.

### A fabricated missing path and real entropy enter unit tests

`rng/mod.rs::a_failure_of_the_system_keeps_its_cause` opens `/straumr/no/such/file` and unwraps both the failure and its OS number. A readable file there fails the test. It needs only an OS error with a number. Construct one with `std::io::Error::from_raw_os_error` and compare to that platform's rendering. A text rule can forbid absolute-path probes in crypto unit tests.

`jose.rs` uses `sign` and direct `OsRng` draws in tests of key suitability and signature profiles. An unavailable system source can decide those tests before the intended assertion. Use the existing deterministic test generator through `sign_with_rng` and the lower-level signing calls. Keep an explicit OS integration test such as `rng/mod.rs::os_rng_fills_and_varies` and a failing-source forwarding test. Restrict OS draws in tests to named integration cases. Production `sign` delegates to the injectable method, and production OS access already has one owner. The RNG contract assigns event reporting to higher layers.

### Memcheck child configuration is split

`memcheck.rs::launch` supplies the default string `haswell` to `cpu.rs::child_level`. The latter reads `STRAUMR_TEST_CPU` as an OS string and forwards any present value. `cpu.rs::process_level` independently names it, requires Unicode and resolves the level, defaulting to host. The different defaults are intentional. An empty value is forwarded, and non-Unicode input is rejected only by the resolving path. The Haswell default is also described in `reference/releasing.md`. Share the variable name and a fallible resolver taking a typed default, validate before launch and pass the canonical name. Test absent, empty, unknown, valid and non-Unicode inputs without mutating the process environment. Keep a distinct Memcheck default and check its release documentation.

### Memcheck relies on several unrelated text contracts

`launch` spells exit code 97 in both the Valgrind option and the status comparison. It derives the test name from a compiler-rendered closure path, assumes a crate prefix and closure suffix, and looks for an English libtest summary. The child marker is a second exact filter. The current count check is valuable because running zero tests must fail. The parent captures all output with `output()`, prints the entire stderr with `eprintln!` and has no local deadline. A stalled child waits for an outer guard, and noisy output accumulates until exit. This is a manual test diagnostic, outside the application event channel.

Use one exit constant, pass an explicit test identity from the test harness, and require a child completion record tied to that identity in addition to the exit status. Keep the expected diagnostic checks and C locale. Use a supervised test peer with a deadline and bounded capture that continues draining both pipes. Test missing completion, wrong status, expected report, excess output and timeout with a controlled child. The actual Valgrind client request numbers and instruction sequence are an external ABI. Keep the positive and negative instrument tests as the independent check.

### The last two releases have no operation boundary

`memcheck.rs::RELEASED` retains two lengths per thread. `ec/memcheck.rs` reads both and `rsa/memcheck.rs` reads the last. Thread locality prevents interference between threads but a read alone cannot establish which call produced the recorded lengths. Compare the before/after measurement in `ct/barrier.rs::count_masks`. Return a scoped observation with a count and the lengths produced during that operation. Test consecutive observations including an empty one. This concerns test evidence only.

## Other checks

I found no production lock ordering dependency, mutable process configuration reader, direct output channel, filesystem write or demonstrably dead module in this scope. The relative `key.pem` write in `zeroize.rs` is a `no_run` documentation example. The Valgrind subprocess and thread-local instruments are test code. The version-2 PKCS#8 case without a public key has an explicit compatibility rationale in `der/pkcs8.rs` and envelope coverage. This checkout gives no evidence that all such stored files have disappeared. I would keep that case documented and tested. I also kept the DRBG request and reseed bounds separate from operator tuning, and the fixed scan width in `ct/last_nonzero.rs` separate from protocol limits. The latter already has a compile-time shape assertion and bytewise comparison tests.
