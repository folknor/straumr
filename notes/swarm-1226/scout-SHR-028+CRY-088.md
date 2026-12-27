# SHR-028 and CRY-088 | Scout inventory

Snapshot 6062431 on main. Work began at 80023dd. TLS-008 was treated as landed throughout and was committed as b9fa872 during the read. The shared notes and changelog followed in 6062431. All lists and sweeps are best effort. Source paths below abbreviate crates/straumr-{crypto,tls,server}/src by crate. No build, test, benchmark, probe or tracker change. The registers below carry the individual source histories, test names, dates, documentation hits and callers.

## What is already decided and where the entries came from

**SHR-028** in notes/hygiene-shared.md brings together several different asks. One is refusal with an accurate diagnosis. Others are common ownership of labels, marker recognition and key dispatch. Two are requests for new public entry points. In the ledger under The user's rulings, "Entries that ask for something new and break no claim go to `notes/todo.md`, and the user is told which." No separate user disposition of the proposed bundle or general private-key API appears in the ledger or account-1 through account-6. The ledger's Next section queues the new diagnosis alongside the original item. The names, signatures and enforcement ideas in the hunt are proposals.

Read the four raw reports in b8f9701^ (= a22706d), before b8f9701 filed and removed them on Dec 25.

- notes/hunt-tls-x509.md 22 lists five scanners, proposes a borrowed block iterator, Label, AnyPrivateKey::from_pem and a production-only BEGIN ownership rule. Its 10 also records losses in EC, generic private, X25519, PBES2 and ML-DSA imports. Its 23 and 24 concern Base64 duplication and options. The EC label diagnosis paragraph now under this attribution was absent in the hunt.
- notes/hunt-tls-trust.md 22 explicitly cross-references X.509 22. It describes the contrast between the tolerant file reader and single-item add_pem, proposes add_pem_bundle returning a report and a marker lint. It names both stores but illustrates private CAs. Sections on installed roots and CRL growth have separate settlements below.
- notes/hunt-tls-pubkey.md 1.5 gives the commented PKCS#1 example, a PemLabel argument and pem_kind, and either a signature or a private-key-literal lint. 4.3 records cause loss in typed import. Its enforcement summary includes PemLabel. No hunt ruling on mixed documents accompanies the example.
- notes/hunt-server-core.md 43 calls for sharing the split with private roots. Adjacent 42 is identity rotation, now HTTP-099.

**Drift.** Compared the bounded entry at b8f9701 with successive patches to notes/hygiene-shared.md and the working diff. At filing, TLS still owned der, rsa/jose and x509/{pubkey,privkey}. The three RSA plain and three RSA legacy private label uses, two of each EC label and two X25519 plain uses were already present counting codec arguments, excluding docs and tests. The original server already used substring search for END, despite the entry saying lines. The original native scanner already allowed horizontal indentation and initial BOM. The single reader already checked a repeated expected label specifically. Thus the qualifications below apply at filing too. 5d254ba added the partial bench annotation (roots-load pem/directory, no identity or key PEM timing). 458edfa updated key and JOSE paths after 4a2e9c5. 7dbfc6b moved the code into crypto and changed the surrounding notes guidance. 0d2e90f qualified paths, owner and lint exclusions inside the entry, leaving some bare relative names. No decision rewrite in those changes. Accountant 5 prepended the wrong-label paragraph in the working copy, now 6062431. The same commit first filed CRY-088 (git log -S and diff). Its bench annotation is N/A. There is no intervening committed rewrite of that filing.

**CRY-088** in notes/hygiene-crypto.md and the new SHR paragraph come from account-5.md, TLS-008+CRY-083 leftovers 3 and 4, independently recorded by scout-TLS-008.md at 0d7bb2b under L4 and L5. The scout lists all collapsed ML-DSA arms. The accountant limits the demonstrated case to InvalidKey, specifically length. L6 concerned a test-only encrypted EC reader and was absorbed. The accountant explicitly records deletion of the joint leftovers. The ignored briefs directory has no history under git log --all, so the joint file itself cannot be recovered here. I read scout-TLS-008.md and leftovers-TLS-008.md before account-6.md recorded their deletion. The latter concerned the ECDSA signing text in TLS-070 only. Account 6 confirms L4 and L5 were filed under this pair, L6 absorbed, ECDSA settled by b9fa872 with the RSA fallbacks still separate, and CRY-056 and crypto-split.md updated for the closure.

### Ledger and accounting applied to the source snapshot

- First batch 60abfb9, shared e720c17, account 1. One reader each for signed envelopes, extension lists and identifiers, lazy Certificate and separate verification, unknown or explicit curves unsupported. The first narrowing left the RSA envelope and account 1 filed TLS-112. TLS-004 6cb6c54 subsequently held typed builders to reader limits. af7eb10 made OCSP parsing eager, and 6bc23e9 applies the unreadable-staple refusal at configuration. No PEM policy change in those rulings.
- Second batch f4b6f11, shared fd26bee, account 2. TLS-005, TLS-022, TLS-112 settled. PrivateKeyInfo::parse owns version, attributes and tags. Attributes are ignored, order is envelope then algorithm then parameters then keys. v2 requires a public key, implicit outer [1], v1 without it. Explicit inner EC rules remain separate. UnexpectedAlgorithm is another identifier. A differing embedded public key is InvalidKey. After decryption a broken inner envelope is hidden, later type errors survive. PublicKeyError stays closed. The ledger records no answer to the question on v2 EC/X25519 without a public key. Source refuses them. Account 2 calls AnyPrivateKey the public reader, filed CRY-084/085, widened CRY-083 and narrowed TLS-008 (0d7bb2b).
- **The old public result was explicit.** The f4b6f11 commit message states "An ML-DSA public key of
the wrong length is PublicKeyError::Malformed, as an X25519 one is." The same result appears in CHANGELOG.md Unreleased. The test below pins it twice. Account 5 then filed CRY-088. No change to X25519 is requested there.
- Fifth batch cd6040e and a74eea2. EC carries DER/PEM through Der, a separate rule on valid DER through Malformed, mismatched embedded public key through InvalidKey. The initial InvalidInput for an off-curve point has since become InvalidPoint. Test comments and ec map_err_ignore policy landed here. The ledger's sixth batch, commit-TLS-008.txt and b9fa872 supersede the earlier signing and PBES2 descriptions. ECDSA DER causes survive, signing returns RngError reported as Entropy, outer PBES2 decoding retains Der. Wrong password, damaged ciphertext and unreadable decrypted PKCS#8 envelope remain indistinguishable in key import. keys/public.rs changes only the EC test variant in this follow-up.
- ee88718 moved shared error printing and safe Debug recognition to base. New vouched-for errors belong in known once safe, with no caller-controlled text, and a wrapper around arbitrary IO uses Around. 5e103fa's pattern exception covers registration only. 8dfdb1c distinguishes judgement events from returned failures. 0b308d2 applies the selected system path's extra-root constraints and leaves native system limits to the system. 8260b16 admits the leaf key before the platform checks. These rulings do not equate explicit private roots with installed bundles.
- Account 3 distinguishes of_key and of_fields deliberately. Account 4 records TLS-009 9ca92f6 as fuzzer coverage, no crate defect there. Account 5 covers the joint EC landing once, including its earlier scout, and files CRY-087 and SHR-042 separately. The ledger's SHR-037 (c6ab1ad) touches peer tests in mldsa/tests.rs, TLS pki and server tests. Missing interop programs fail on Unix and skip on Windows, an unusable installed program fails, independent assertions remain. The clock landing a755975 touches those neighbors too. The refreshed ledger confirms the sixth batch landed and reports 5748 passing on the settled tree. That was the batch gate, not a run by this scout. The next TLS-027+TLS-024 implementer is working in x509, tls/pki and identity.

## Tracker

bz search --closed in straumr covers titles, bodies and comments. Terms included PEM, SPKI, PKCS, SEC1, PublicKeyError, ML-DSA, mldsa, base64, private key, public key, trust anchor, RootCertStore, roots.rs, ps256, key error, key file, bundle and cause. No ticket for the two exact diagnoses surfaced. Relevant results from bz show, including closing comments, follow.

- Open #190 distinguishes duplicate roots across overlapping sources from directory duplicates already found by hash. The comment explains why a single-source roots-load does not answer it. #187 is a separate unverified cost question on plain/encrypted keys and issuer parsing. #25 leaves profile adoption and policy open, separate from recognizing the three key OIDs. Its historical plan is in 4e755f9:notes/post-quantum-plan.md. #24 is hardware coverage, #4 CA policy, #198 outstanding bench runs.
- Closed #89 from jaerlogg records the need for one full source-chain printer and the risk of printing foreign causes. 72fc795 introduced WithCauses, later moved by ee88718. #40 and #41 from whistle cover the Ps256Signer path, public-key pairing, size policy and redacted Debug. b478c7f provided constructor, verifier, public_key and compiled example. The current module is crypto::jose. #49 in the same commit requires CryptoRng for encrypted PEM writers too. #42 concerns generating RSA keys.
- Closed #48 and #50 from whistle, 2d62662, separate structure from algorithm support and require accounting for omitted bundled roots. The latter added WebpkiRoots and the skipped-count event. The whistle references are context in these tickets, outside this tracker. #12 settled EC point encodings in distrust in 58580f2, leaving exact certificate pins. #1 concerns platform name verification. #20, #22 and #23 are arithmetic or wiping, outside the reader decisions.

## Current implementations and their histories

### Text and typed readers

- crypto/der/mod.rs privately declares pem and exports four functions. Its non-exhaustive Copy error documents missing boundaries, mismatched label and invalid Base64 together under Pem. Display is "malformed PEM document". crypto/der/pem.rs accepts arbitrary &str labels including the tests' TEST KEY and DATA. pem_decode builds two literal boundaries, finds the first expected start anywhere, rejects any subsequent identical start, finds the matching end after it and decodes only that span. It does not count unrelated labels outside it. A complete block with a different label and no expected start fails before body inspection. No DER validation here. base64_decode skips ASCII whitespace, checks quartet length, final padding and residual bits, returning plain bytes from a pre-sized Zeroizing buffer. Encoding writes LF, 48 bytes per full line, 64 characters, one exact-capacity String. These are public Base64 methods too.
- ca9263a imported that scanner and duplicate check (crypto/NOTICE identifies purecrypto 965061f748f8891731e45e747e82ee3830e65556). 77e90bb touched Base64 decoding, b1d2a3a changed allocation and wiping, 7dbfc6b moved the file. The pem_decode body has no intervening change in the followed range. There is no revert in the corresponding history search.
- crypto/ec/boxed.rs selects EC PRIVATE KEY for SEC1 and PRIVATE KEY for PKCS#8. The respective DER readers handle curve, scalar and point checks. The encrypted PEM importer here is cfg(test). ec/x25519.rs uses PRIVATE KEY and its own X25519Error. rsa/codec.rs uses RSA PUBLIC KEY and RSA PRIVATE KEY for PKCS#1 and PRIVATE KEY for PKCS#8, with default and explicit policies. Private plaintext temporaries are guarded. EC and RSA encrypted writers call der/pkcs8/pbes2.rs, which owns ENCRYPTED PRIVATE KEY. Its public decrypt_pem decodes then calls decrypt. Key import uses the distinct decrypt_private_key path. See CRY-085 below. The low-level formats trace to ca9263a, the older RSA boxed and encoding modules to d650303 and d637202 splits, unified codecs and guards to 4fb8974, RNG constraints to b478c7f, policy forms to f8db1f4. cd6040e removed the EC reader's outer Malformed collapse. X25519's own error came with f4b6f11.
- crypto/keys/private.rs AnyPrivateKey::from_pkcs8_pem tests the presence of both complete headers via contains. Neither or both gives Der(Pem). Exactly one selects the label and encryption flag. It checks that the DER sequence begins with INTEGER versus SEQUENCE as advertised. Disagreement is PrivateKeyError::Malformed. Plain ignores password, encrypted requires it and honors Pbes2Limits. The algorithm dispatch is RSA with supplied policy, EC with unsupported curve distinguished, ML-DSA or X25519. PrivateKeyError already exposes MlDsa as a source. The module's generic promise concerns PKCS#8. ca9263a searched for the encrypted phrase alone, 58580f2 introduced the two-header and body agreement checks, 34d4370 adjusted inner framing, 4a2e9c5 separated key errors. b1d2a3a and 9f35d47 changed password/parameter reporting and OpenSSL defaults.
- crypto/jose.rs Ps256Signer::from_pem uses trim_start and starts_with for RSA PRIVATE KEY and otherwise the typed PKCS#8 reader. Both use POLICY (2048 to 16384 bits), unencrypted, rsaEncryption for PKCS#8. The commented-key difference described by the hunt concerns this choice before pem_decode. 0e42ac7 already has this prefix test, 4fb8974 moved JOSE out of X.509, b478c7f changed policy calls, de2c225 separated the JOSE floor from TLS, 4a2e9c5 moved the module above keys. Verifier::new consumes AnyPublicKey and uses PublicKeyError, without matching the error.
- crypto/keys/public.rs wraps SPKI as PUBLIC KEY with default and supplied RSA policies. In TLS x509/{cert/parse,csr,crl,ocsp}.rs each from_pem/to_pem pair delegates to the shared decoder/encoder with CERTIFICATE, CERTIFICATE REQUEST, X509 CRL or OCSP RESPONSE. The original wrappers date to ca9263a. Bodies go to their respective from_der functions. A certificate can be inspected lazily, a request or CRL or successful OCSP response has its own structure rules. CRL error and encoding changes include 41aa0df and 3c12fbd, OCSP af7eb10. An input bearing the expected label with invalid DER reaches a different layer from a missing header.

### Bundles, identities and trust

- TLS tls/pki/store.rs RootCertStore::add_pem goes through Certificate::from_pem, decode_checked and TrustAnchor::new, with StoreError::Certificate for parse failures. tls/pki/crls.rs CrlStore::add_pem uses CertificateRevocationList::from_pem, StoreError::Crl and add, deduplicating exact DER by issuer. The shared reader refuses a second start of the requested label. Neither wrapper counts unrelated blocks. Both originate in ca9263a with the PKI split and typed failures in a590e60/e758a60. Store changes include 7700941, CRLs 3c12fbd and 60abfb9. There is no add_pem_bundle in the HEAD crate sources.
- TLS roots.rs native::load calls add_file for a bundle or sorted hashed directory file. add_native_roots_reporting, add_native_roots_from, add_native_roots and native are available with native-roots or system-trust. configured adds installed sources with native-roots, webpki-roots supplies bundled DER independently. Default features are webpki-roots and public-suffix. Source read limits and regular-file checks precede parsing. load stages a clone, rolls back explicit unreadable sources, and reports installed skips. NativeRoots separates newly loaded count, usable input even if redundant, sources, skipped and source_error. An unreadable source can take precedence over parse failures.
- First byte 0x30 chooses one DER file. Otherwise conversion is lossy UTF-8, stripping an initial BOM. Starts are literal BEGIN followed by space, after start/CR/LF and optional spaces or tabs. Each candidate ends at the next such start regardless of kind. Label comes before the first five hyphens after BEGIN. Only labels containing CERTIFICATE consume zero-based certificate positions. Missing END prefix is UnterminatedPem before unsupported label classification. Only CERTIFICATE is supported. TRUSTED CERTIFICATE settings cannot be honored. Search for END is a substring search, with the span passed to pem_decode ending before the next LF or at block end. MalformedPem holds the DER error, Refused the store error. No candidates gives NoCertificate for borrowed text or UnknownFormat for replaced text. Whole-file reports have no index. The SHA-256 map caches success or refusal per load but reports each refused occurrence.
- Installed and bundled DER use add_imported with imposed_names. Explicit additions use the certificate's own constraints. Neither the syntax nor the fact of iteration decides this distinction. The historical sequence in roots.rs is ea7e110 native discovery, 611397b and 81fc0c9 integration and bounds, a590e60/e758a60 store/error changes, e6e83a6 typed reasons without label text, acb99cb recovery at line starts and error precedence, 06b191d caching, 5ef86da recovery across non-UTF-8 text, d43d148 imposed names, 7dbfc6b crate qualification. 065c604 and 83fd261 cover surrounding source handling, limits and diagnostics.
- Server tls.rs under feature tls. Identity::from_pem consumes through each literal CERTIFICATE footer, indexing decoding failures by number already collected. A remaining certificate start gives an unterminated-block reason. Key counting splits on BEGIN and counts PRIVATE KEY and any label ending in space plus PRIVATE KEY, including unsupported forms. Multiple keys fail before decoding. EC PRIVATE KEY and RSA PRIVATE KEY use the respective typed readers. The fallback uses AnyPrivateKey with default options and no password. Identity::checked accepts RSA/ECDSA/ML-DSA signing keys, rejects X25519 and delegates leaf, order and chain checks to TLS. The IO error wraps IdentityError with Certificate(index), PrivateKey or LeafAndKey and the source. SEC1 and PKCS#1 currently box their algorithm error directly, PKCS#8 boxes PrivateKeyError. certificate_pem emits every DER certificate in order. from_der is PKCS#8 only. 37472d4 introduced the server reader with contains-based key choice, 611397b added subject reporting, 4df1b75 made different-format keys ambiguous, ee88718 changed error handling. d6a595f added ML-DSA use. Chain output evolved in 8445099 and 3f9adbe.

### Public keys and error conversion

- crypto/keys/mod.rs SubjectPublicKeyInfo::from_der checks one complete sequence, AlgorithmIdentifier, aligned BIT STRING and exhaustion. keys/public.rs default and PEM forms converge on from_spki_der_with_rsa_policy. rsaEncryption requires NULL, PSS distinguishes absent restrictions from a restricted parameter sequence, EC selects named curves, X25519 requires absent parameters and 32 bytes. Its length failure still constructs Malformed. keys/pss.rs also uses Malformed for separate rule violations.
- ML-DSA is selected by ParameterSet::from_oid for 44, 65 or 87. mldsa/encoding.rs PublicKey::from_spki calls from_algorithm, then mldsa/mod.rs from_bytes. The typed reader can say UnexpectedAlgorithm for an unknown set. The generic arm already recognized that same OID. Extra parameters go through no_parameters and Der, wrong length through InvalidKey. The typed reader has no signature verification call here. PublicKeyError::Der keeps the DER cause directly. The explicit match maps InvalidKey, UnexpectedAlgorithm, MalformedSignature and Verification to Malformed. The enum, Display and source are in keys/public.rs. Der, Rsa and Ec expose causes, UnsupportedAlgorithm and Malformed expose none.
- TLS x509/mod.rs From<PublicKeyError> is the cross-crate exhaustive match, mapping each existing case individually. Its separate x509::Error::MlDsa already has source but is documented and displayed for signatures only ("an ML-DSA signature cannot be used"). signature_registry/mldsa.rs verification uses it. Its file log is 0d2e90f, 0ddd8a7, 7dbfc6b, 5538000 (4/0 by the register criterion). No wildcard in the public conversion. Crypto known.rs already recognizes der::Error, both keys errors and mldsa::Error.
- TLS certificate subject_public_key and its RSA policy variant, CSR public_key, cert/parse/checked.rs read_subject_key and signature_registry/mod.rs SignaturePolicy::key_from_spki cross that conversion. The last two import with LEGACY before policy. tls/identity.rs with_signer transposes an optional declared key, using LEGACY for comparison, into ConfigError::SignerKey. x509/sigalg.rs uses a synthesized SPKI in a test. x509/sct.rs CtLog::from_spki_der uses LOG_KEYS, preserving a parse error as CtLogError::Key, and separately rejects even a sound ML-DSA key as a log key. tls/pki/error.rs of_key treats RSA size, unsupported algorithm and disallowed key as policy refusals, remaining errors as Malformed(Some(error)) with source. of_fields differs for UnsupportedAlgorithm. This decision also appears in account 3.
- ca9263a had generic SPKI readers, a590e60 introduced explicit RSA policy forms, 03b9211 centralized reading/admission, 4fb8974 retained RSA and EC causes, 8445099 changed key representation and 370dea4 removed Ed25519. 3fc960f typed ML-DSA from_spki_der originally collapsed from_bytes into der::Error::Malformed. 5538000 added generic dispatch through that typed reader. 34d4370 changed shared DER reading, 2037d2f moved registry work, 4a2e9c5 introduced the closed public error, b95c5b5 removed upper-layer references and 0ddd8a7 typed OIDs. 60abfb9 reused borrowed SPKI. **f4b6f11** moved the loss to the generic conversion while preserving the typed error. The new filing postdates all of these. No later committed change in that arm at the snapshot.

## Standing documents and procedure

The contract register lists each matching line including fixtures, platform, CPU and policy mentions. The following sections constrain interpretation.

- reference/error-model.md Rules 1, 5, 6, 7, 9 and Who decides. "A cause survives until the caller has it." A typed cause can distinguish events. Display gives one layer, transparent pass-through uses the inner sentence and source, rejected input is neither retained nor printed. Public errors are Send and Sync. PublicKeyError is explicitly closed. docs/timeouts-and-errors.md Reading errors describes WithCauses and foreign text. notes/crypto-split.md The line, The interface and Slice 2 record lower-layer ownership, one-to-one X.509 conversion and the private/public split. The transient decision is corroborated by keys/mod.rs and x509/mod.rs.
- docs/tls-trust.md Choosing whom to trust, webpki-roots, native-roots, Private roots, pins, and client authentication, Name constraints and CRLs and private CRL stapling distinguish explicit anchors, imported restrictions, trust source selection, trust checks and CRL policy. Crypto README What is here and Signing, TLS README Certificate trust and X.509 and keys, server README TLS and root README Runnable examples describe existing entry points. CHANGELOG.md Unreleased records the exact public error, private server source, envelope and trust distinctions. TLS HANDSHAKE.md Private authentication concerns negotiated use, separate from decoding.
- docs/lints.md The clippy and rustc lints, The documentation, Writing an exception, Text conventions and Formatting. Workspace Cargo.toml lint inheritance is enforced, including cast checks and unfulfilled expectations. Narrow reasoned expectations, rustfmt defaults, warning-free rustdoc for each feature shape, compiled examples. brokkr.toml has no PEM owner rule. It explicitly declines a blanket map_err pattern and names module-level clippy::map_err_ignore as in ec. http2-preface-owner demonstrates string-region matching, require_live_paths, exclusions and test_code skip. oid-owner and extension-list-owner are code-region rules. Raw text also sees rustdoc such as the RSA and EC headers. Other relevant rules include crypto-wipe-owner, no-audit-labels, no-allow-dead-code, doc-examples-compile, foreign-error-debug-owner, test-trust-owner, test-skip-owner. The fixtures script compares testdata to inventories. docs/test-environment.md and SHR-037 govern installed peers.
- docs/security.md What exists today, devtools/fuzz/src/readers.rs and reference/releasing.md Checks selected by hand. 9ca92f6 added every_public_reader_is_reached, a_reader_is_found_by_its_name and the_list_has_no_gaps. The inventory scans public functions in crypto and TLS src, omitting test-only code. Names beginning from_, parse, decrypt, add_ or sct_list_from with a der/pem/sec1/sct component qualify, plus PKCS#8 decrypt functions. Thus the proposed from_pem and add_pem_bundle names there would be picked up. Bare blocks and pem_decode do not meet that naming rule. READERS associates each with Mark or Through ending at a declared seed mark. Server is outside the scan. main.rs pem covers certificate and Base64 round trips. keys.rs covers default and policy SPKI, typed ML-DSA, private DER/PEM parity, JOSE, PBES2. x509.rs covers object/store readers. fixtures.rs decodes both key forms. seeds_and_regressions dates to f8db1f4. The release command recorded for this parser directory is `cd devtools/fuzz && python3 run_all.py 10`. No run here. reference/fuzzes.md records earlier runs.

## Test impact

The register gives file and introduction by name. Earlier same-name hits often predate test-file moves. In particular ca9263a's RSA tests moved through d650303 or 4fb8974. The ec_spki_roundtrip_and_verify verification test moved in 2037d2f and ec_spki_roundtrip was added separately.

- Direct expectation conflicts with the described diagnoses are crypto/der/pem.rs pem_roundtrip (OTHER), ec/boxed.rs a_refused_key_says_why (both SEC1/PKCS#8 directions), der/pkcs8/pbes2.rs rejects_bad_pem (the wrong-label row now expects Der(Pem) alongside missing PEM), and mldsa/tests.rs a_public_key_says_what_is_wrong_with_it (short by one and wrong set for the length both expect generic Malformed). Its two parameter rows expect Der(TrailingData). It compares variants, without walking source. TLS-008 adds only_outer_decoding_errors_have_a_der_source in pbes2.rs in b9fa872. The raw decoder tests also use arbitrary TEST KEY, OTHER and DATA labels. Changing label argument type touches the direct call sites listed below, including test and fuzz code.
- Existing distinction and source tests to extend include keys/public.rs spki_keeps_policy_and_encoding_errors_distinct, family-tests/tests/errors.rs every_public_error_can_be_sent_and_shared and an_unusable_private_key_keeps_its_cause, plus a_printed_chain_has_every_cause (72fc795). The private test checks nested types by downcast. The adjacent X25519 and PSS Malformed expectations are separate. No explicit ML-DSA InvalidKey source-chain assertion found in the PublicKeyError references across tracked Rust tests.
- keys/private.rs pkcs8_pem_uses_the_encapsulation_label checks a comment containing the encrypted phrase, label/body contradiction and both PKCS#8 forms. Server a_key_file_never_selects_between_private_keys checks both mixed orders, failures.rs an_identity_says_which_part_is_wrong covers bad chain/key attribution. roots.rs tests cover interrupted blocks, commented starts, non-UTF-8, duplicates, skip positions, withheld label text, rollback, constraints and read errors. X.509 trailing-data tests are about bytes inside the decoded body. TLS tests/pki.rs pki_ps256_and_thumbprints includes signer PEM policy cases. No commented PKCS#1 signer assertion surfaced in the JOSE, PKI or fuzzer call-site reads.
- Additional tests reached through helpers or adjacent contracts, beyond direct references in the register. Crypto keys/envelope_tests.rs f4b6f11 introduced one_envelope_for_every_type_of_key, every_octet_of_the_public_key_counts, an_x25519_key_has_32_octets, a_key_of_another_type_is_called_that, each_type_has_its_parameters, encryption_hides_only_a_broken_envelope. keys/private.rs unsupported_algorithm_is_reported ca9263a, unsupported_encryption_algorithm_is_reported 58580f2, a_refused_envelope_says_why b1d2a3a, the_version_comes_before_the_algorithm f4b6f11. keys/public.rs public_named_curve_oids_match_curve_registry c0b4ffd. jose.rs a_key_that_is_unfit_makes_no_signer, only_ps256_verifies and debug_shows_no_key b478c7f. TLS tests/limbo.rs compare_limbo 0e42ac7 exercises both stores and direct certificate decoding.
- Crypto mldsa/tests.rs strict_der and openssl 3fc960f, mldsa/vectors.rs level_answers 3fc960f and acvp_and_wycheproof_1, _2, _3, _4 d508b29. Crypto wycheproof/rsa.rs pkcs1v15_verify and pss_verify ca9263a and pkcs1v15_at_every_level 539806d. wycheproof/ecdsa.rs ecdsa_secp256r1_sha256, ecdsa_secp256r1_sha512, ecdsa_secp384r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp384r1_sha512, ecdsa_secp521r1_sha512 are vector macro cases from ca9263a, moved in 29bbad9. These are import or policy surroundings, not assertions on the proposed diagnoses.

## Neighbours and settled work

Current notes and session overlaps, beyond the ledger entries above.

- hygiene-shared.md SHR-023 Base64 ownership, SHR-024 wiping, SHR-034 repeated test identities, SHR-039 manual error inventories and SHR-042 stale test labels. SHR-005/006/008 concern reporting and observers. hygiene-http.md HTTP-099 concerns replacing the identity held by the acceptor.
- hygiene-tls.md TLS-012 limits, TLS-023 private key return buffers including pem_decode/base64_decode and encoders, TLS-027 with TLS-024 in the session for repeated certificate and CRL work, TLS-065 configurable limits, TLS-108 signature refusal causes and the TLS-069 group on refusals. structural.md STR-914 concerns the point at which an extra root is refused.
- hygiene-crypto.md CRY-084 high tags in ignored structures, CRY-085 public CBC decryption versus inner parsing, CRY-087 PBES2 test prose, CRY-006 randomness, CRY-056 differences between key-operation errors (rewritten by accountant 6 in the working tree, no change to CRY-088), CRY-033 algorithm dispatch, CRY-059 signature failures. These are different decisions even where the files coincide. notes/todo.md Settled leaves ML-DSA opt-in. No separate matching item in the current hygiene-tooling.md search.

The following is the best-effort settlement trail from full-context deleted lines in notes/*.md, matched back to the heading before the edit. IDs are local to their file and period. Removal commits that bundled work are distinguished from the source changes. A path rewrite alone did not settle a finding.

- Early notes/hygiene.md 611397b removed HYG-036 and HYG-050 on missing trust and server identity subjects. Per-certificate and private-key reporting landed, with later typed causes in e758a60, e6e83a6 and 30b9d10. HYG-009/070/071 moved fixture handling and example output away from the tree. HYG-096's Base64 overlap survives under SHR-023. cb9fd46 removed early bugs.md BUG-020/021 on explicit-source fallback and limbo discards. Native loading now stages and reports failure, limbo records refused anchors. HYG-035/037 source and growth discussion narrowed there and left in 6476f02, along with HYG-011/012/015/016 on RSA floors, identifier ownership, constructor checks and limits. Policy forms and bounded source files survive, application stores remain application-controlled. This BUG-020 predates the ledger's reused number.
- b8beed6 removed earlier bugs.md BUG-002/003/004 on RSA size and different SPKI walks. a590e60 policy readers and 03b9211 centralized SPKI/admission. structural.md STR-019/021/022 on registry separation and RSA families were closed or narrowed in b8beed6, 20cf401 and 598912f. STR-016 moved from 2257949 through 20cf401 to a4bdfac, JOSE out of X.509. STR-013/014 concerned checked leaves and verifier ownership, narrowed across those batches, verified leaves in 8445099. 598912f narrowed BUG-005 and STR-029 after d637202, then a4bdfac removed both and types.md TYP-030 after 4fb8974. This covers borrowed PKCS#8 dispatch, guarded decryption in der/pkcs8 and distinct RSA policy/EC errors. Later envelope differences were resolved in f4b6f11. BUG-396 in a4bdfac concerned distrust of unchecked DER, now using checked certificates. STR-031 in 598912f concerned secret containers, now Zeroizing, with export differences still TLS-023.
- consolidations.md CON-031 removed in bdc96c9 concerned PBES2 limits by direction. types.md TYP-040 removed in 2257949 concerned typed cipher parameters. The later todo.md low-iteration entry was removed by 9f35d47 when OpenSSL default inputs became readable. W6-design.md moved through 5538000 to deletion d6a595f with strict set-specific keys, X.509 and optional private TLS. post-quantum-plan.md and post-quantum.md retired aed6428, profile questions in #25. bifrost-migration.md removed 687d42c recorded former import locations, identity checks and CryptoRng, superseded by the split. error-model-design.md in e6e83a6 explicitly removed untrusted labels from skip reasons. reference/error-model.md is the standing contract. structural.md STR-420 removed a394b1c concerned CRL error classification. STR-907 and STR-913 removed 6eadc7f and 0b308d2 cover consistent extra-root admission and path constraints, distinct from STR-914.
- Later hygiene-tls.md TLS-011 tags (065c604), TLS-016 primitives (de2c225 then 34d4370), TLS-029 PBES2 builders (de2c225), TLS-010/030/044/045 (9e7ebdd) concern shared tags, DER helpers, key-bit extraction, typed fingerprints and CRL deduplication/retain. bugs.md BUG-013 (de2c225) distinguishes out-of-range counts. hygiene-crypto.md CRY-037 (de2c225) split the JOSE floor, CRY-050/064 (de2c225/34d4370) covered limited Debug and secret-key checks. TLS-018 and CRY-038 removed f8db1f4 gave private readers policy options and clarified size ceilings. BUG-017 removed 182c337 after RSA construction/export changed. CRY-046/081 in 83fd261 documented limits and intentionally independent policy bounds. TLS-037 there added installed skip diagnostics and named-directory reporting. TOOL-021 removed 4715896 brought fixture provenance into testdata inventories. TOOL-014 removed 182c337 concerns the manual checks now in reference/releasing.md.
- 5d254ba removed the later bugs.md BUG-004/006/031 after d43d148 imposed Mozilla restrictions, separated file and machine trust and kept configured loads alive. TLS-092 removed a8a9da2 concerns empty trust configurations. BUG-012 removed 0ddd8a7 typed long OIDs. BUG-015/016 removed 0d2e90f separated CT key failures and signature diagnostics. The split's path changes in 2037d2f, 4a2e9c5, 458edfa, b95c5b5, ada0757, 7dbfc6b and 0d2e90f did not resolve marker ownership. a8a9da2 also retired the crypto-split test-name snapshot.
- e720c17 removed TLS-002/021 and narrowed TLS-005. fd26bee closed TLS-005/022 and the intervening TLS-112 work. TLS-008's earlier broad text narrowed in 182c337, 0d7bb2b and a74eea2, then disappeared in 6062431 after b9fa872. a74eea2 also removed TLS-009, CRY-083 and the CRY-025/027 cipher and declassification items. The latter two concern PBES2's underlying AES paths and secret handling. No new scanner or later reversal of f4b6f11's length mapping appeared in the post-filing Rust patch sweep. The dated register covers test, fixture, policy and import hits as well.

## Lateral findings

### L1. Directory benchmark preparation has another splitter

devtools/bench/src/pki/load.rs split_bundle, introduced in 2779ba1 after SHR-028, splits the UTF-8 fixture at the exact CERTIFICATE footer with LF using split_inclusive, writing numbered hash files. This is directory setup, outside both the crate-source proposal and a BEGIN-only search. The pem source uses the bundle. Neither is an additional production trust policy.

### L2. A Base64 comment gives the same residual bit count for both padding lengths

crypto/der/pem.rs base64_decode says the residual count is always four for either one or two padding characters. The code adds six per data character and removes eight per output byte. Three characters leave two bits and two leave four. The check uses the computed count. This is a discrepancy in prose in the imported file, not a reported change in acceptance.

### L3. The RSA test helper still discards the outer error

crypto/rsa/tests/fixtures.rs from_pkcs8_pem_encrypted maps every decrypt_pem failure to der::Error::Malformed. This was already in the split at d637202 and retained in 4fb8974. It is a test helper, unlike the public pbes2 function. Account 5's absorbed L6 covered only the analogous EC test reader. No production RSA PEM decryption claim follows from this helper.

## File and test register

Best effort, grouped by path. Each file gives touches / fixes by message followed by its full newest-first git log --follow at 6062431. A star marks a changed line inside a selected definition on either side of a full-context patch, or a changed marker, reader or error expression. This includes surrounding callers, test fixtures and mechanical moves. Unstarred hashes retain other file changes, including pure renames. Function ranges use indentation through the closing brace. Test origins use added definitions, with the first same-name addition across Rust sources as a cross-check for splits. Numbers count a case-insensitive whole word fix, fixes, fixed or fixing in the message, a proxy only. For comparison the busiest exact paths without rename folding, including retired paths, are
- crates/straumr-tls/src/tls/conn/client.rs 68/8
- crates/straumr-tls/src/tls/config.rs 61/5
- notes/structural.md 61/4
- crates/straumr-tls/src/tls/conn/client12.rs 59/7
- crates/straumr-tls/src/tls/conn/server.rs 58/8
- crates/straumr-server/src/web/drive.rs 58/4
- crates/straumr-http/src/session.rs 57/1
- crates/straumr-server/README.md 57/3
- brokkr.toml 56/6
- crates/straumr-proxy/src/connector.rs 56/2

~~~text

crates/straumr-crypto/src/der/mod.rs 21 / 1
  60abfb9 0ddd8a7 7dbfc6b 95d63d2 4a2e9c5 d71c52b 34d4370 de2c225 065c604 d1608b3 91d7eda 2d62662 58580f2 4fb8974 d637202 e7a2034 3bc7b23 611397b 0e42ac7 29bbad9 ca9263a*

crates/straumr-crypto/src/der/pem.rs 4 / 0
  7dbfc6b b1d2a3a* 77e90bb* ca9263a*
  range base64_encode b1d2a3a ca9263a
  range base64_decode b1d2a3a 77e90bb ca9263a
  range pem_encode b1d2a3a ca9263a
  range pem_decode ca9263a
  test base64_rejects_invalid ca9263a
  test base64_rfc4648_vectors ca9263a
  test pem_documents_are_allocated_at_their_size b1d2a3a
  test pem_line_wrapping ca9263a
  test pem_roundtrip ca9263a

crates/straumr-crypto/src/der/pkcs8.rs 9 / 2
  f4b6f11 60abfb9 0ddd8a7 7dbfc6b 34d4370 065c604 370dea4 4fb8974 d637202

crates/straumr-crypto/src/der/pkcs8/pbes2.rs 30 / 4
  b9fa872* 60abfb9* 0ddd8a7* 7dbfc6b ada0757 b95c5b5 182c337 d71c52b 9e7ebdd 34d4370 de2c225 4ec3e54 b478c7f* 9f35d47 b1d2a3a* 58580f2* 4fb8974* d637202 50a1b34 c63e764 4918e12 02f68ec* 954fca3 3bc7b23 c0b4ffd* abb4f27 77e90bb 611397b 29bbad9* ca9263a*
  range decrypt_pem b9fa872 4fb8974 ca9263a
  range encrypt_pem b478c7f c0b4ffd ca9263a
  range try_encrypt_pem 29bbad9 ca9263a
  range decrypt_pem_authenticated 29bbad9 ca9263a
  test only_outer_decoding_errors_have_a_der_source b9fa872
  test pem_roundtrip ca9263a
  test rejects_bad_pem ca9263a

crates/straumr-crypto/src/ec/boxed.rs 39 / 5
  b9fa872 cd6040e* f4b6f11* 60abfb9* 0ddd8a7* 7dbfc6b ada0757* b95c5b5* 4a2e9c5* d43d148 4715896 9e7ebdd* 34d4370 de2c225* 4ec3e54 b478c7f* 9f35d47* aed6428* 5d05c4d* b1d2a3a* 66549eb 370dea4* 8445099* 4fb8974* d637202* 954f8a0* e376631 03b9211 e05306e* 1464517 dcecf29* e7a2034 3bc7b23* a590e60 c0b4ffd* 611397b* 29bbad9* f52a442* ca9263a*
  range from_sec1_pem cd6040e ca9263a
  range from_pkcs8_pem cd6040e 9e7ebdd ca9263a
  range from_pkcs8_pem_encrypted cd6040e 4fb8974 ca9263a
  range to_pkcs8_pem_encrypted b478c7f 4fb8974 c0b4ffd ca9263a
  range to_sec1_pem ca9263a
  range to_pkcs8_pem ca9263a
  test a_refused_key_says_why cd6040e
  test ec_encrypted_pkcs8_roundtrip ca9263a
  test ec_pkcs8_openssl_interop ca9263a
  test ec_pkcs8_roundtrip ca9263a
  test ec_private_key_sec1_roundtrip ca9263a
  test private_key_encodings_are_pinned ca9263a

crates/straumr-crypto/src/ec/mod.rs 21 / 1
  b9fa872* cd6040e* c6d7441 f4b6f11 60abfb9 7dbfc6b 9e7ebdd 34d4370 b1d2a3a 370dea4 8445099 954f8a0 03b9211 e7a2034 3bc7b23 a590e60 c0b4ffd 611397b 29bbad9 f52a442* ca9263a*

crates/straumr-crypto/src/ec/parameters.rs 17 / 2
  cd6040e* f4b6f11* 60abfb9* 0ddd8a7 7dbfc6b ada0757 b95c5b5 9e7ebdd 34d4370 aed6428 5d05c4d d637202 954f8a0* e7a2034 29bbad9* f52a442* ca9263a*
  test a_curve_that_is_not_here_is_called_unsupported 60abfb9
  test explicit_named_parameters_map_to_curve_id ca9263a

crates/straumr-crypto/src/ec/x25519.rs 27 / 4
  cd6040e* c6d7441 f4b6f11* 0ddd8a7 7dbfc6b ada0757* b95c5b5* 4715896 d71c52b 9e7ebdd* de2c225 065c604 4ec3e54 aed6428 66549eb 370dea4 539806d 8445099* 4fb8974* d637202* 03b9211 3bc7b23 a590e60 c0b4ffd 611397b 29bbad9 ca9263a*
  range from_pkcs8_pem f4b6f11 ca9263a
  range to_pkcs8_pem ca9263a
  test openssl_pkcs8_interop ca9263a
  test pkcs8_round_trip ca9263a

crates/straumr-crypto/src/jose.rs 8 / 0
  0d2e90f* 7dbfc6b 95d63d2* 4a2e9c5* 83fd261 de2c225 b478c7f* 4fb8974*
  range from_pem b478c7f 4fb8974
  test a_key_that_is_unfit_makes_no_signer b478c7f
  test a_key_that_is_unfit_makes_no_verifier b478c7f
  test debug_shows_no_key b478c7f
  test only_ps256_verifies b478c7f

crates/straumr-crypto/src/keys/envelope_tests.rs 2 / 0
  cd6040e* f4b6f11*
  test a_key_of_another_type_is_called_that f4b6f11
  test an_x25519_key_has_32_octets f4b6f11
  test each_type_has_its_parameters f4b6f11
  test encryption_hides_only_a_broken_envelope f4b6f11
  test every_octet_of_the_public_key_counts f4b6f11
  test one_envelope_for_every_type_of_key f4b6f11

crates/straumr-crypto/src/keys/mod.rs 4 / 0
  f4b6f11 60abfb9* 7dbfc6b 4a2e9c5*

crates/straumr-crypto/src/keys/private.rs 28 / 2
  b9fa872* f4b6f11* 60abfb9* 0ddd8a7* 7dbfc6b ada0757 b95c5b5* 4a2e9c5* 182c337* f8db1f4* d71c52b 34d4370* de2c225* 9f35d47* b1d2a3a* 58580f2* 5538000* 6410be5 370dea4* 8445099* 4fb8974* e05306e* 3bc7b23* c0b4ffd* 77e90bb* 611397b* f52a442* ca9263a*
  range from_pkcs8_pem 4a2e9c5 58580f2 ca9263a
  range is_encrypted_pkcs8 4a2e9c5 34d4370 ca9263a
  range decrypt_pkcs8 4a2e9c5 9f35d47 b1d2a3a 58580f2 4fb8974 ca9263a
  test a_refused_envelope_says_why b1d2a3a
  test dispatch_ecdsa ca9263a
  test dispatch_rsa ca9263a
  test encrypted_roundtrip_and_password_errors ca9263a
  test openssl_interop ca9263a
  test pkcs8_pem_uses_the_encapsulation_label 58580f2
  test the_version_comes_before_the_algorithm f4b6f11
  test unsupported_algorithm_is_reported ca9263a
  test unsupported_encryption_algorithm_is_reported 58580f2

crates/straumr-crypto/src/keys/pss.rs 7 / 1
  60abfb9* 0ddd8a7* 7dbfc6b* ada0757* 95d63d2* b95c5b5* 4a2e9c5*
  test a_salt_length_is_read_in_its_only_encoding ada0757

crates/straumr-crypto/src/keys/public.rs 31 / 3
  b9fa872* f4b6f11* 60abfb9* 0ddd8a7* 7dbfc6b ada0757* 95d63d2* b95c5b5* 4a2e9c5* 2037d2f* d71c52b 9e7ebdd 34d4370* de2c225* b1d2a3a 58580f2* 5538000* 17fa5bc* 370dea4* 8445099* 4fb8974* 03b9211* e05306e* 1464517* 3bc7b23* a590e60* c0b4ffd* 77e90bb* 29bbad9 f52a442* ca9263a*
  range from_spki_der_with_rsa_policy f4b6f11 60abfb9 0ddd8a7 b95c5b5 4a2e9c5 34d4370 5538000 370dea4 8445099 4fb8974 a590e60
  range PublicKeyError 4a2e9c5
  range from_spki_der 4a2e9c5 a590e60 ca9263a
  range from_spki_pem 4a2e9c5 ca9263a
  range from_spki_pem_with_rsa_policy 4a2e9c5 a590e60
  range from_spki_der_insecure a590e60 ca9263a
  range from_spki_der_rsa_floor a590e60 c0b4ffd f52a442 ca9263a
  range from_spki_pem_insecure a590e60 ca9263a
  range to_spki_pem ca9263a
  test ec_spki_roundtrip 2037d2f
  test public_named_curve_oids_match_curve_registry c0b4ffd
  test rsa_pss_spki_roundtrip_preserves_restriction ca9263a
  test rsa_spki_roundtrip ca9263a
  test spki_keeps_policy_and_encoding_errors_distinct 4fb8974
  test spki_rsa_requires_null_params ca9263a

crates/straumr-crypto/src/known.rs 1 / 0
  ee88718*

crates/straumr-crypto/src/mldsa/encoding.rs 11 / 0
  f4b6f11* 60abfb9* 0ddd8a7 7dbfc6b 95d63d2 b95c5b5 9e7ebdd 34d4370* 065c604 5538000 3fc960f*
  range from_spki_der f4b6f11 60abfb9 34d4370 3fc960f
  range from_spki f4b6f11 60abfb9

crates/straumr-crypto/src/mldsa/mod.rs 5 / 0
  c6d7441 f4b6f11* 7dbfc6b de2c225 3fc960f*

crates/straumr-crypto/src/mldsa/tests.rs 9 / 1
  c6ab1ad* f4b6f11* 7dbfc6b ada0757 4715896* f8db1f4* de2c225* 4ec3e54* 3fc960f*
  test CryptoRng 3fc960f
  test Fail 3fc960f
  test a_public_key_says_what_is_wrong_with_it f4b6f11
  test compact_debug de2c225
  test decoder_mutations 3fc960f
  test entropy_failure 3fc960f
  test openssl 3fc960f
  test rfc9881_encodings 3fc960f
  test sizes_and_round_trips 3fc960f
  test small_stack 3fc960f
  test strict_der 3fc960f

crates/straumr-crypto/src/mldsa/vectors.rs 4 / 1
  7dbfc6b ada0757 d508b29* 3fc960f*
  test level_answers 3fc960f

crates/straumr-crypto/src/rsa/codec.rs 14 / 1
  f4b6f11* 0d2e90f* 0ddd8a7* 7dbfc6b b95c5b5 4a2e9c5* 182c337* f8db1f4* b478c7f* 9f35d47* b1d2a3a* e2bed9c* 4fb8974* d637202*
  range from_pkcs1_pem f8db1f4 4fb8974 d637202
  range from_pkcs1_pem_with_policy f8db1f4 4fb8974 d637202
  range to_pkcs8_pem_encrypted b478c7f 4fb8974 d637202
  range to_pkcs1_pem 4fb8974 d637202
  range to_pkcs8_pem 4fb8974 d637202
  range from_pkcs8_pem 4fb8974 d637202
  range from_pkcs8_pem_with_policy 4fb8974 d637202

crates/straumr-crypto/src/rsa/emsa.rs 20 / 4
  162053d 7dbfc6b ada0757 95d63d2 f8db1f4 d71c52b de2c225 4ec3e54 00569a7 4e755f9 e2bed9c 4fb8974 d637202 1464517 954fca3 3bc7b23 a590e60 611397b 29bbad9 ca9263a*

crates/straumr-crypto/src/rsa/mod.rs 27 / 3
  c6d7441 f4b6f11 162053d 0d2e90f 7dbfc6b ada0757 95d63d2 b95c5b5 4a2e9c5 83fd261 182c337 f8db1f4 9e7ebdd de2c225 065c604 b478c7f 00569a7 b1d2a3a e6e83a6 4fb8974 d637202 03b9211 a590e60 c0b4ffd 611397b 29bbad9 ca9263a

crates/straumr-crypto/src/rsa/pss.rs 12 / 2
  162053d 7dbfc6b ada0757 95d63d2 182c337 de2c225 b478c7f 00569a7 e2bed9c 4fb8974 29bbad9 ca9263a*

crates/straumr-crypto/src/rsa/tests/boxed.rs 29 / 3
  b9fa872 cd6040e f4b6f11 162053d* 0d2e90f* 0ddd8a7 7dbfc6b ada0757* 95d63d2* b95c5b5 4a2e9c5* 4715896 182c337* d71c52b 9e7ebdd* 34d4370 de2c225* 065c604 b478c7f* ba43113 00569a7 4e755f9 b1d2a3a bfabd38 e2bed9c 8445099 4fb8974* d637202* d650303*
  test insecure_parsers_accept_512_bit_openssl_key d650303 earlier name hit ca9263a
  test legacy_floor_is_256_bits d650303 earlier name hit a590e60
  test rejects_public_exponent_above_256_bits d650303 earlier name hit ca9263a
  test rsa_encrypted_pkcs8_pem_roundtrip d650303 earlier name hit ca9263a
  test rsa_private_key_pkcs8_pem_roundtrip d650303 earlier name hit ca9263a
  test three_prime_pkcs1_and_pkcs8_roundtrip d650303 earlier name hit ca9263a

crates/straumr-crypto/src/rsa/tests/encoding.rs 11 / 0
  cd6040e f4b6f11 0d2e90f 0ddd8a7 7dbfc6b 95d63d2* b95c5b5 4a2e9c5 d71c52b e2bed9c 4fb8974*
  test pkcs8_pem_roundtrip 4fb8974
  test private_key_der_pem_roundtrip 4fb8974 earlier name hit ca9263a
  test public_key_der_pem_roundtrip 4fb8974 earlier name hit ca9263a
  test serialized_keys_still_work 4fb8974 earlier name hit ca9263a

crates/straumr-crypto/src/rsa/tests/fixtures.rs 11 / 2
  162053d 0d2e90f 7dbfc6b 182c337 9e7ebdd b478c7f 4e755f9 e2bed9c 8445099 4fb8974* d637202*
  range from_pkcs8_pem_encrypted 4fb8974 d637202

crates/straumr-crypto/src/rsa/tests/pkcs1.rs 8 / 2
  162053d 7dbfc6b 9e7ebdd 4fb8974 d637202 a590e60 29bbad9 ca9263a*

crates/straumr-crypto/src/test_util.rs 2 / 1
  7dbfc6b ada0757*

crates/straumr-crypto/src/wycheproof/ec_agree.rs 15 / 1
  0ddd8a7* 7dbfc6b 4a2e9c5* d71c52b 370dea4* 539806d 8445099* 4fb8974 3bc7b23* 77e90bb 8042440* ea7e110* 29bbad9* f52a442* ca9263a*
  test ec_prime_order_curves ca9263a
  test x25519_asn ca9263a

crates/straumr-crypto/src/wycheproof/ecdsa.rs 8 / 1
  7dbfc6b 4a2e9c5* 065c604* 8445099* 1464517 3bc7b23 77e90bb 29bbad9*

crates/straumr-crypto/src/wycheproof/rsa.rs 11 / 1
  7dbfc6b 4a2e9c5* 182c337 d71c52b 539806d 4fb8974 d637202 03b9211* 77e90bb 29bbad9 ca9263a*

crates/straumr-family-tests/tests/entropy.rs 2 / 0
  b72d956 bc01cf4*

crates/straumr-family-tests/tests/errors.rs 30 / 0
  cd6040e* af7eb10* f4b6f11* ee88718* e720c17* 0d2e90f* 72fc795* a8a9da2* 7dbfc6b* 82c2863* 4d4edc8* 4a2e9c5* 37ad965* 182c337* d71c52b* 9e7ebdd* 34d4370* de2c225* 5a05f64* f5cf740* 701317a* bdaf7b5* 0e533a7 8b70e50 791f4c6* ae696e2* 6e395cf* 13dc571* 3f9adbe* 1e3e2b5*
  test a_certificate_that_is_not_trusted 1e3e2b5
  test a_printed_chain_has_every_cause 72fc795
  test an_unusable_private_key_keeps_its_cause 4a2e9c5
  test every_public_error_can_be_sent_and_shared 1e3e2b5
  test process_and_identity_errors_read_well d71c52b

crates/straumr-family-tests/tests/family.rs 25 / 0
  a8a9da2* c1dea5f fbdc9ab 2b0c41d 701317a* 0e533a7 791f4c6 1c9ddfc 3f9adbe a0ebbae 30b9d10 1033a17 349c617 521f963 2a34830 4726a60 1f5b5b6 f5271a6 3e65359 c76db64 a590e60 119e907 0530f59 611397b 4101b57*

crates/straumr-family-tests/tests/signals.rs 7 / 0
  0212f85* a8a9da2* c016578* d71c52b 065c604* 0e533a7 414011c*
  test a_write_goes_on_after_its_timeout_without_loss_or_repetition 414011c
  test an_opening_over_tls_gets_its_deadline c016578
  test the_keepalive_of_a_websocket_ticks_over_tls 414011c

crates/straumr-http/src/tls.rs 38 / 1
  a755975* 344a6fb* a8a9da2* 7dbfc6b f109896 b95c5b5 4a2e9c5 d43d148 182c337 f8db1f4 d71c52b 0e533a7 ae696e2 1474135 1c9ddfc 178e374 3f9adbe d3e849b ead41d9 cf75ee1 e6e83a6 c4feaf1 856a5fe 4e2dc33 81cba9d 349c617 521f963 3c610ab 954f8a0 a590e60 e3c7223 77e90bb 611397b 3a06c10 8c53236 ad76903 d855d90 2b7ce3f

crates/straumr-http/tests/interop.rs 21 / 2
  c6ab1ad a8a9da2 7dbfc6b 84bd618 fbdc9ab 182c337 cf75ee1 c4feaf1 856a5fe 81cba9d b42f97b cbd275f e05306e 483df55 2a861a1 6476f02 a590e60 77e90bb 611397b d855d90* cc568ce

crates/straumr-proxy/tests/shared.rs 3 / 0
  6f057a6* a8a9da2* 78f7237*
  test the_trust_of_the_machine_or_none 78f7237

crates/straumr-server/examples/tls_server.rs 5 / 0
  30b9d10 349c617* 119e907 611397b* 4101b57*

crates/straumr-server/src/tls.rs 32 / 2
  a755975* ee88718* a8a9da2* 7dbfc6b* b95c5b5 4a2e9c5* 34d4370 32adef5 3ffda37 2b0c41d 701317a 6b66ade 2ce0dce 4df1b75* d6a595f* 1c9ddfc* bc0f11d 3f9adbe* d0c0a5b 30b9d10* 370dea4* ac120ab 349c617 8445099* 521f963 d563efc a590e60* d878684 77e90bb* 611397b* fa06eed 37472d4*
  range from_pem ee88718 4df1b75 611397b 37472d4
  range certificate_pem 3f9adbe 8445099 37472d4
  test a_key_file_never_selects_between_private_keys 4df1b75
  test mldsa_identities_load_and_rotate_under_the_chosen_policy d6a595f

crates/straumr-server/src/tls/stream.rs 31 / 2
  a755975* 6521311 ee88718 a8a9da2* 4715896 d71c52b 065c604 2a0dc9b 47920ef* 701317a 26f5981 6b66ade a6ea75a eaa344a 791f4c6 d0c0a5b 30b9d10 9682b60 1c01bab ecf4be5 ac120ab 2a34830 d563efc 2a861a1 a590e60 d878684 77e90bb 611397b 39f46f5 fa06eed 37472d4
  test a_look_does_not_wait_for_a_client_that_takes_nothing 47920ef
  test a_stream_goes_by_the_clock_of_whoever_drives_it a755975

crates/straumr-server/tests/disconnect.rs 8 / 0
  a8a9da2* c1dea5f c15048b 713573c 47920ef* 0e533a7* 6b66ade* f84ed7b*
  test a_client_that_leaves_tls_and_reads_no_answer_has_left 6b66ade
  test a_client_that_leaves_tls_ends_its_request 47920ef
  test a_client_that_leaves_tls_has_left f84ed7b

crates/straumr-server/tests/failures.rs 17 / 0
  a755975 c1dea5f 1924484 83fd261 182c337 065c604 32e9c22 2a0dc9b bdb0443 0e533a7 26f5981 4087729 f4b3c3c 1c9ddfc* 3f9adbe* eb2cea4 30b9d10*
  test an_identity_says_which_part_is_wrong 30b9d10

crates/straumr-server/tests/http2.rs 23 / 0
  af1c5b0 a755975 31e3bc0 92d0ace a8a9da2* 82c2863 c1dea5f* 488b620 17459db 4715896 83fd261 d71c52b c15048b 06589e7 753823e d46e415 ae22468 b10d68f 5a0b81b d9b0874 68de15f 2b0c41d* 701317a*
  test a_hook_that_shakes_hands_itself_speaks_http1 2b0c41d

crates/straumr-server/tests/making_room.rs 6 / 0
  a755975 a8a9da2* c1dea5f 0e533a7* a6ea75a eaa344a*

crates/straumr-server/tests/tls.rs 33 / 2
  c6ab1ad* 6521311 a8a9da2* 7dbfc6b 82c2863* c1dea5f 83fd261 10bbcec 32adef5 3ffda37 701317a* 0e533a7 6b66ade* 2ce0dce* 3f9adbe* 17fa5bc d0c0a5b 30b9d10 370dea4* 9682b60 1c01bab ecf4be5 e25f99c 349c617 2a34830 d563efc f5271a6 e05306e a590e60* 77e90bb* 611397b* fa06eed* 37472d4*
  range pem_file 611397b 37472d4
  test a_local_signer_serves_every_listener 2ce0dce
  test identities_from_openssl c6ab1ad
  test node_https 37472d4
  test openssl_s_client 37472d4

crates/straumr-test-support/src/machine.rs 1 / 0
  d43d148*

crates/straumr-tls/src/roots.rs 26 / 0
  ee88718* a8a9da2* 7dbfc6b* d43d148* 83fd261* d71c52b* 9e7ebdd* 065c604* 2d62662* 5ef86da* 06b191d* 413072f* acb99cb* 6410be5 3f9adbe e6e83a6* c4feaf1* 3a6ccd2 e758a60* a590e60* 81fc0c9* 611397b* ea7e110* ad76903* 0e42ac7* ca9263a*
  range add_file 7dbfc6b d43d148 5ef86da 06b191d acb99cb e6e83a6 e758a60 a590e60 81fc0c9 611397b ea7e110
  range pem 7dbfc6b ea7e110
  test a_broken_block_does_not_consume_the_next_certificate acb99cb
  test a_bundled_root_that_is_left_out_is_reported 2d62662
  test a_dangling_hash_link_reports_the_read_error 06b191d
  test a_named_file_is_all_that_is_trusted_on_every_system d43d148
  test a_parse_error_does_not_hide_the_first_read_error acb99cb
  test an_empty_directory_holds_no_usable_root e6e83a6
  test an_empty_entry_names_no_directory 5ef86da
  test an_installed_root_already_in_the_store_is_usable_once 06b191d
  test an_installed_root_has_the_constraint_of_mozilla d43d148
  test an_unreadable_usual_place_is_not_called_missing e6e83a6
  test an_unusable_named_file_says_why 065c604
  test bundled_roots_have_the_constraints_of_mozilla d43d148
  test configured_has_roots_or_fails c4feaf1
  test each_refused_root_is_reported_where_it_was_found acb99cb
  test environment_overrides_each_source_independently 065c604
  test explicitly_named_directory_needs_hash_names 83fd261
  test fingerprint_hex 9e7ebdd
  test hashed_names ea7e110
  test known_locations_are_those_of_unix c4feaf1
  test mozilla_bundle ca9263a
  test named_directory_missing_rolls_back_bundle 81fc0c9
  test named_file_missing ea7e110
  test native_bundle ca9263a
  test native_roots_are_left_out_only_with_nowhere_to_look c4feaf1
  test nothing_from_a_file_is_quoted e6e83a6
  test root_file_limits 065c604
  test skips_and_reports ea7e110
  test text_that_is_not_utf8_costs_no_certificate 5ef86da

crates/straumr-tls/src/signature_registry/mldsa.rs 4 / 0
  0d2e90f 0ddd8a7 7dbfc6b 5538000

crates/straumr-tls/src/signature_registry/mod.rs 37 / 3
  af7eb10* 0ddd8a7* 7dbfc6b* ada0757 95d63d2 b95c5b5* 4a2e9c5* 2037d2f f8db1f4 d71c52b 34d4370 de2c225* 4e755f9* d6a595f 5538000* 6410be5 3f9adbe 2f48dc5* 5c4249e* 17fa5bc* 370dea4* e6e83a6 8445099* 8df72bf 71df306* 954f8a0* e758a60* 03b9211* e05306e 1464517 3bc7b23 c0b4ffd 611397b 2ed8046 0e42ac7 f52a442 ca9263a
  range key_from_spki 5c4249e 03b9211
  test admit_key_owns_the_rsa_size_range 03b9211
  test admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa 03b9211

crates/straumr-tls/src/signature_registry/resolve.rs 7 / 1
  0ddd8a7 7dbfc6b ada0757* 95d63d2 b95c5b5* 4a2e9c5* 2037d2f*
  test ec_spki_roundtrip_and_verify 2037d2f earlier name hit ca9263a

crates/straumr-tls/src/signature_registry/rsa.rs 22 / 2
  0ddd8a7 7dbfc6b* ada0757* 95d63d2 b95c5b5* 4a2e9c5* 2037d2f 4715896 182c337 d71c52b de2c225* b1d2a3a 17fa5bc 8445099* 8df72bf 71df306 e758a60 03b9211* 1464517 e7a2034 77e90bb* ca9263a*
  test pss_pss_sha256_validates_rsassa_pss_params ca9263a

crates/straumr-tls/src/system/path.rs 13 / 0
  8260b16* 8dfdb1c 0b308d2 a8a9da2 7dbfc6b 95d63d2 b95c5b5 4a2e9c5 2037d2f 9e7ebdd 34d4370 5c4249e* 10ed6b1

crates/straumr-tls/src/system/tests.rs 32 / 1
  6cb6c54 8260b16 8dfdb1c 0b308d2 a8a9da2 7dbfc6b d43d148* d71c52b 9e7ebdd 34d4370 a99d798 4ec3e54 2d62662 5ef86da 3f9adbe* 5c4249e 17fa5bc 10ed6b1 e6e83a6 d47f8c3 8d56ba8* 3a6ccd2 81cba9d* 8445099 7700941 954f8a0 e05306e 2a861a1 a188678 a590e60* 77e90bb ad76903

crates/straumr-tls/src/tls/conn/tests/authentication.rs 19 / 2
  a755975 7dbfc6b* ada0757 95d63d2 4a2e9c5 9e7ebdd de2c225 065c604 68a4c14 0829b1e 5c4249e 370dea4* e6e83a6 d47f8c3 41aa0df bc05bec 81cba9d 8445099 c69d3c0
  test ed25519_is_refused_from_either_role 370dea4

crates/straumr-tls/src/tls/crypto/sign.rs 33 / 4
  b9fa872 0d2e90f 7dbfc6b* ada0757* 95d63d2 4a2e9c5 4715896 d71c52b de2c225* 94d7b4f b478c7f 4e755f9 d6a595f 13dc571 3f9adbe* 5c4249e 17fa5bc 370dea4* e6e83a6 8445099 c69d3c0 8df72bf 71df306 954f8a0* 03b9211 e05306e 1464517 ed029df a590e60* 611397b 2ed8046 f52a442 ca9263a*
  test tls12_skips_schemes_a_small_key_cannot_sign 954f8a0

crates/straumr-tls/src/tls/identity.rs 17 / 1
  6bc23e9 60abfb9 a8a9da2 7dbfc6b* ada0757 95d63d2 b95c5b5 4a2e9c5* d71c52b* de2c225 6b66ade* bb6f791* d6a595f* 5538000* 1c9ddfc* c149be2* 3f9adbe*

crates/straumr-tls/src/tls/pki/crls.rs 22 / 2
  8dfdb1c* 60abfb9* 0ddd8a7 7dbfc6b* f8db1f4* 9e7ebdd* 065c604 68a4c14* 0829b1e* 0f93e30* 370dea4* e6e83a6* d47f8c3* 41aa0df* 3c12fbd* e758a60* fabf8a0* 327e7ae* a590e60* 611397b* 0cff545 ca9263a*
  range add_pem 60abfb9 3c12fbd e758a60 a590e60 ca9263a

crates/straumr-tls/src/tls/pki/error.rs 18 / 1
  af7eb10 60abfb9 7dbfc6b a99d798 2d62662 b1d2a3a 3a9fe2b 5538000 10ed6b1 370dea4 e6e83a6 d47f8c3 41aa0df bfabd38 3c12fbd 4fb8974 6fe3fcc e758a60

crates/straumr-tls/src/tls/pki/revocation.rs 36 / 2
  6cb6c54 8260b16* af7eb10* 8dfdb1c 60abfb9* 0ddd8a7 7dbfc6b* ada0757 95d63d2* b95c5b5 4a2e9c5* f8db1f4 d71c52b 9e7ebdd de2c225* 065c604* 68a4c14* 0829b1e* 0f93e30 58580f2 d6a595f 5538000* c149be2 5c4249e* 17fa5bc* e6e83a6* d47f8c3* 967a584 3c12fbd 392cd29 f6bc8e6 8445099* 4fb8974 7700941* 6fe3fcc* e758a60*
  test crl_revokes_leaf_serial e758a60 earlier name hit ca9263a
  test crl_signed_by_wrong_key_fails_closed e758a60 earlier name hit 0cff545
  test expired_crl_fails_closed e758a60 earlier name hit 0cff545

crates/straumr-tls/src/tls/pki/search.rs 44 / 4
  6cb6c54 8260b16 8dfdb1c* 0b308d2 0ddd8a7 7dbfc6b ada0757 4a2e9c5 d43d148 9e7ebdd de2c225 065c604 a99d798 68a4c14 0829b1e 58580f2 3a9fe2b c149be2 5c4249e* 17fa5bc 10ed6b1 e6e83a6* d47f8c3 967a584* 392cd29 f6bc8e6 81cba9d 4fb8974 7700941* 6fe3fcc* e758a60 fabf8a0 327e7ae 03b9211 a886005 87a867c 0a98b75 a590e60 81fc0c9 611397b 0cff545 30563b2 2ed8046 0e42ac7
  test signature_cache_preserves_refusal_and_budget e758a60

crates/straumr-tls/src/tls/pki/store.rs 30 / 1
  6cb6c54 a8a9da2* 7dbfc6b* 4a2e9c5* d43d148* 9e7ebdd* a99d798* 06b191d* 58580f2* 413072f* 5538000* 3f9adbe f9b28b1* 17fa5bc* 370dea4* e6e83a6* 967a584* 4fb8974* 7700941* 6fe3fcc* e758a60* 327e7ae* a886005* b52854b 87a867c a590e60* 81fc0c9* 611397b* 0e42ac7* ca9263a*
  range add_pem 7700941 e758a60 a590e60 ca9263a

crates/straumr-tls/src/tls/pki/verify.rs 53 / 5
  a755975 6cb6c54 8260b16 8dfdb1c 0b308d2 0ddd8a7* 7dbfc6b* ada0757 95d63d2 b95c5b5* 4a2e9c5 2037d2f 9e7ebdd de2c225 68a4c14 5ef86da 58580f2 5538000 5c4249e* 17fa5bc 10ed6b1 370dea4 e6e83a6 d47f8c3 fb5d648 8d56ba8 3a6ccd2 81cba9d 8445099 4fb8974 7700941* 6fe3fcc* e758a60* fabf8a0 327e7ae 03b9211* e05306e a886005 1464517 b52854b afcfac8 87a867c 0a98b75 3bc7b23 a590e60* 81fc0c9 77e90bb 611397b 0cff545* 30563b2 0e42ac7* f52a442 ca9263a*
  test excluded_curves_are_no_keys_for_any_use 5c4249e

crates/straumr-tls/src/tls/tests/options.rs 44 / 4
  a755975 6cb6c54 6bc23e9 8dfdb1c* 60abfb9 0d2e90f a8a9da2 7dbfc6b* ada0757* 4a2e9c5 83fd261 182c337 9e7ebdd de2c225 94d7b4f 68a4c14 b478c7f 0829b1e 3f9adbe* 5c4249e d0c0a5b 10ed6b1 370dea4 e6e83a6* d47f8c3 41aa0df 8d56ba8 bc05bec 3a6ccd2 81cba9d 8445099 c69d3c0* 8df72bf 954f8a0 6bc9703 b8ff8ec e05306e c3cd386 1464517 a590e60* 77e90bb 611397b 30563b2 ca9263a*
  test min_rsa_key_bits_512_admits_openssl_512_bit_certificate ca9263a

crates/straumr-tls/src/tls/tests/profiles.rs 18 / 1
  6cb6c54 0d2e90f* a8a9da2 7dbfc6b* ada0757 b95c5b5 4a2e9c5* d43d148 83fd261 182c337 de2c225 94d7b4f 6b66ade 68a4c14 58580f2 d6a595f* 5538000* c149be2*
  test a_signature_counts_by_scheme_key_and_version c149be2

crates/straumr-tls/src/x509/cert/parse.rs 51 / 2
  6cb6c54 8260b16 af7eb10* 60abfb9* 0d2e90f* 0ddd8a7* 7dbfc6b* ada0757 95d63d2 b95c5b5 4a2e9c5* 2037d2f* d71c52b* 9e7ebdd* 34d4370* de2c225 065c604* d1608b3* 91d7eda* 68a4c14* 2d62662* b1d2a3a* 58580f2* 413072f* 6410be5* 1c9ddfc* 5c4249e* 17fa5bc* 370dea4* 8445099* 4fb8974 7700941* 6fe3fcc* 2325fe4* fabf8a0* 327e7ae* 03b9211* e05306e a886005* b52854b* afcfac8* 87a867c* 0a98b75* 3bc7b23* a590e60* 81fc0c9 77e90bb* 611397b* 0e42ac7* f52a442 ca9263a*
  range from_pem ca9263a
  range to_pem ca9263a
  test from_pem_rejects_trailing_data ca9263a
  test openssl_pss_sha384_fixtures_verify ca9263a
  test parse_and_verify_openssl_ec_cert ca9263a
  test parse_and_verify_openssl_p384_cert ca9263a
  test rsa512_certificate_needs_explicit_policy_opt_in ca9263a
  test self_signed_roundtrip_and_verify ca9263a
  test spki_der_matches_openssl_pin ca9263a

crates/straumr-tls/src/x509/cert/parse/checked.rs 16 / 0
  6cb6c54 60abfb9 0d2e90f* 0ddd8a7 7dbfc6b* 4a2e9c5* f8db1f4 34d4370 d1608b3 91d7eda 68a4c14 2d62662 413072f e6e83a6* 8445099* 7700941*

crates/straumr-tls/src/x509/crl.rs 34 / 2
  af7eb10* 60abfb9* 0d2e90f* 0ddd8a7* 7dbfc6b* 95d63d2 b95c5b5 4a2e9c5 2037d2f* f8db1f4* d71c52b* 9e7ebdd* 34d4370* de2c225* 065c604* d1608b3 68a4c14* 2d62662* 0829b1e* 0f93e30 a3552e4* e6e83a6 41aa0df* bfabd38* 3c12fbd* 392cd29* f6bc8e6* 8445099 6fe3fcc fabf8a0 0a98b75* 3bc7b23 0cff545* ca9263a*
  range from_pem 41aa0df ca9263a
  range to_pem 3c12fbd ca9263a
  test from_pem_rejects_trailing_bytes ca9263a
  test roundtrip_two_entries_and_verify ca9263a

crates/straumr-tls/src/x509/csr.rs 23 / 1
  6cb6c54* af7eb10* 60abfb9* 0ddd8a7* 7dbfc6b ada0757 b95c5b5 4a2e9c5* 2037d2f* 182c337* f8db1f4 d71c52b 34d4370* de2c225* d1608b3* 68a4c14* 2d62662* b1d2a3a* 58580f2* 8445099 e05306e c0b4ffd* ca9263a*
  range from_pem ca9263a
  range to_pem ca9263a
  test csr_roundtrip_and_verify ca9263a
  test from_pem_rejects_trailing_bytes ca9263a

crates/straumr-tls/src/x509/mldsa_tests.rs 14 / 1
  6cb6c54 60abfb9 0d2e90f 0ddd8a7 7dbfc6b* ada0757 4a2e9c5* 2037d2f de2c225 a99d798 68a4c14 4ec3e54 0829b1e 5538000*
  test containers_preserve_the_set_and_the_strict_public_field 5538000

crates/straumr-tls/src/x509/mod.rs 37 / 1
  af7eb10* 60abfb9 0d2e90f* 0ddd8a7 7dbfc6b* b95c5b5 4a2e9c5* 182c337* 9e7ebdd 34d4370 d1608b3* 68a4c14 2d62662* a3552e4* b1d2a3a* 5538000* 5c4249e 10ed6b1 370dea4 e6e83a6 41aa0df 8445099 4fb8974* 7700941 6fe3fcc 2325fe4 fabf8a0 327e7ae a886005 b52854b 87a867c 0a98b75 3bc7b23 81fc0c9 611397b* 0e42ac7 ca9263a*

crates/straumr-tls/src/x509/ocsp.rs 45 / 3
  6cb6c54 6bc23e9* af7eb10* 60abfb9* 0d2e90f* 0ddd8a7* 7dbfc6b* ada0757 95d63d2 b95c5b5 4a2e9c5* 2037d2f* 182c337* f8db1f4 d71c52b 9e7ebdd* 34d4370* de2c225* 065c604* 68a4c14 4ec3e54 0f93e30* a3552e4* 5c4249e 17fa5bc* 370dea4 e6e83a6 d47f8c3* 8445099* 7700941* 6fe3fcc* e758a60* fabf8a0* 03b9211* a886005* b52854b* afcfac8* 87a867c* 0a98b75* 81fc0c9* 77e90bb* 611397b* 0cff545 0e42ac7* ca9263a*
  range from_pem af7eb10 ca9263a
  range to_pem ca9263a
  test from_pem_rejects_trailing_bytes ca9263a
  test good_roundtrip_and_verify ca9263a

crates/straumr-tls/src/x509/sct.rs 20 / 2
  6cb6c54 60abfb9* 0d2e90f* 0ddd8a7* 7dbfc6b* ada0757* 95d63d2 b95c5b5* 4a2e9c5* 2037d2f* d71c52b 34d4370 de2c225* 065c604 0f93e30 a3552e4* e05306e* 1464517 77e90bb ca9263a*
  range from_spki_der 60abfb9 0d2e90f ca9263a
  test a_log_has_a_key_that_can_be_used 0d2e90f

crates/straumr-tls/src/x509/sigalg.rs 16 / 1
  60abfb9* 0ddd8a7* 7dbfc6b* b95c5b5* 4a2e9c5* 2037d2f d71c52b 9e7ebdd 34d4370* de2c225 b1d2a3a* 1c9ddfc 370dea4 8445099 3bc7b23* ca9263a*
  test keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent 4a2e9c5

crates/straumr-tls/src/x509/signer.rs 18 / 2
  b9fa872 0ddd8a7 7dbfc6b* 95d63d2* b95c5b5 4a2e9c5 2037d2f 4715896 de2c225 00569a7 5538000 370dea4 8445099 4fb8974 1464517 3bc7b23 f52a442 ca9263a
  test pss_issuance_says_that_a_key_is_too_small 95d63d2

crates/straumr-tls/tests/diagnostics.rs 6 / 0
  a8a9da2* 7dbfc6b* b95c5b5 4715896* 83fd261* a84aab6*
  test the_observer_hears_of_failed_draws_key_logs_and_skipped_roots 83fd261

crates/straumr-tls/tests/limbo.rs 14 / 0
  60abfb9 0ddd8a7 7dbfc6b* 182c337* 5538000* e6e83a6* 41aa0df fb5d648* 8d56ba8* 81cba9d* a590e60* 81fc0c9* 611397b* 0e42ac7*
  test compare_limbo 0e42ac7

crates/straumr-tls/tests/openssl.rs 28 / 2
  c6ab1ad* 6cb6c54* a8a9da2* 7dbfc6b* 4a2e9c5* 4715896* 83fd261* 0e533a7 b4c1d6a* d6a595f* e034d09* 3f9adbe* 5c4249e* d0c0a5b* 370dea4* e6e83a6* d47f8c3* fb5d648* 8445099* 8df72bf* 2a861a1 a590e60* 81fc0c9* 611397b* 3a06c10* 2ed8046* 29bbad9* eedc4a3*
  test openssl_clients_that_refuse_the_certificate_are_understood b4c1d6a
  test openssl_clients_with_a_psk_get_a_full_handshake 370dea4
  test openssl_ed25519_identities_find_no_scheme 370dea4
  test openssl_staples_for_the_whole_chain d47f8c3

crates/straumr-tls/tests/pki.rs 25 / 1
  c6ab1ad* 6cb6c54* a8a9da2* 7dbfc6b* 95d63d2* 4a2e9c5 182c337 0e533a7 68a4c14 4ec3e54 b478c7f* 3f9adbe* d0c0a5b 10ed6b1 e6e83a6 fb5d648* 8d56ba8* 81cba9d* 8445099* 4fb8974* e05306e a590e60* 611397b* 30563b2* 0e42ac7*
  test pki_names_and_loopback 0e42ac7
  test pki_openssl_accepts_generated_rsa_keys b478c7f
  test pki_openssl_differential 0e42ac7
  test pki_ps256_and_thumbprints 0e42ac7

crates/straumr-tls/tests/probe.rs 3 / 1
  0d2e90f* 7dbfc6b* ada0757*
  test a_client_whose_own_key_fails_shows_no_certificate ada0757 earlier name hit 7c57d84
  test deterministic_pss_issuance_does_not_repeat_the_blinding ada0757 earlier name hit 00569a7
  test issuing_with_pss_is_repeatable ada0757

crates/straumr-tls/tests/support/mod.rs 6 / 1
  7dbfc6b* d6a595f* 370dea4* 8445099* e05306e* eedc4a3*

crates/straumr-ws/src/dial.rs 48 / 0
  085ec43* 0212f85 47f1bfc* ee88718 bc01cf4* a8a9da2* 458edfa fbdc9ab b6b387e c016578 8e2577e 4715896 83fd261 f8db1f4 d71c52b 9e7ebdd 34d4370 9f6963d 791f4c6 e001919 64ab29b 6410be5 da11ae3 a0ebbae ead41d9 cf75ee1 9682b60 f9c89b9 7552a02 e1bf72e 892bffd e388c35 6a0d8cc 81cba9d 349c617 3c610ab b42f97b ea63d18 1f5b5b6 cbd275f 76cc52c 1311ed5 6476f02 a590e60 f9ef3fa 77e90bb 611397b f5babe9

devtools/bench/src/crypto/signature.rs 5 / 0
  7dbfc6b 95d63d2 b95c5b5 4a2e9c5 937b54f*

devtools/bench/src/fixtures.rs 13 / 1
  6cb6c54 0d2e90f 7dbfc6b* 4a2e9c5 2779ba1* d71c52b de2c225* 18dd6ff 68a4c14 b478c7f* 0829b1e bfabd38 f6bc8e6*

devtools/bench/src/fixtures/web.rs 4 / 0
  6cb6c54 0ddd8a7 7dbfc6b 2779ba1*

devtools/bench/src/pki.rs 14 / 1
  60abfb9 7dbfc6b 95d63d2* 4a2e9c5 2779ba1 e6e83a6 24eb656 41aa0df 279100e 8d56ba8 bfabd38* 3c12fbd 392cd29* f6bc8e6*

devtools/bench/src/pki/load.rs 3 / 0
  7dbfc6b 4a2e9c5 2779ba1*

devtools/fuzz/src/fixtures.rs 2 / 0
  6cb6c54 9ca92f6*

devtools/fuzz/src/keys.rs 1 / 0
  9ca92f6*

devtools/fuzz/src/main.rs 25 / 0
  9ca92f6* 92d0ace 0ddd8a7* 7dbfc6b* 4a2e9c5 f8db1f4* d71c52b de2c225 065c604 6eadc7f 87f0161 68a4c14 2d62662 d6a595f a0ebbae aabc15e 89cc544 29e1783 a8b3a3e* 3c12fbd 3f7aee9* 349c617* 521f963 0530f59 611397b*
  range pem 9ca92f6 3f7aee9 611397b
  test seeds_and_regressions f8db1f4

devtools/fuzz/src/pq.rs 9 / 0
  9ca92f6* a8a9da2 7dbfc6b b95c5b5 83fd261 9e7ebdd de2c225 6b66ade d6a595f*

devtools/fuzz/src/readers.rs 1 / 0
  9ca92f6*
  range from_pem 9ca92f6
  range add_pem 9ca92f6
  test a_reader_is_found_by_its_name 9ca92f6
  test every_public_reader_is_reached 9ca92f6
  test the_list_has_no_gaps 9ca92f6

devtools/fuzz/src/x509.rs 2 / 0
  6cb6c54* 9ca92f6*
~~~
## Dated index of range and expression hits
Commit subjects identify the wider change. Dates are author dates. The filing point is b8f9701. The new accountant findings were committed in 6062431. The separate expression sweep also includes files later removed or moved.
A plus indicates a post-filing expression hit for SHR-028. The Rust git log -G pattern covers BEGIN and END with space, pem_decode, pem_encode, PublicKeyError, Error::InvalidKey, from_spki, add_pem and from_([a-z0-9_]+_)?pem. CRY-088 has no subsequent commit at this snapshot.

~~~text
  2026-12-27 c6ab1ad tests: the platform decides whether an interop program has to be there
+ 2026-12-27 b9fa872 crypto, tls: an ECDSA signature, its making and an encrypted key keep the cause of a failure
+ 2026-12-26 a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
  2026-12-26 6cb6c54 x509: a builder of an extension refuses what our own reader would not take
+ 2026-12-26 cd6040e crypto: ec::Error says what was wrong with a key and keeps the cause
  2026-12-26 6bc23e9 Reject unreadable and unsuccessful OCSP staples at server configuration
  2026-12-26 085ec43 ws: validate and retain the connector origin while parsing a dialable URL
+ 2026-12-26 c6d7441 crypto: where a secret becomes public is one marker, and Memcheck checks it for every family
+ 2026-12-26 9ca92f6 fuzzers: a target says how far its input got, and every public DER reader is held to one
+ 2026-12-26 8260b16 tls: what a system accepted is checked with one allowance, and what a staple could not say is told
  2026-12-26 0212f85 ws: a large refusal is read as one, and a blocking opening can have no limit
+ 2026-12-26 af7eb10 tls: OCSP responses and requests are read once, and a refusal names what happened
  2026-12-26 8dfdb1c tls: a refused peer is told once, whoever refuses it, and so are checks that run out of threads
+ 2026-12-26 f4b6f11 crypto: one envelope around every private key, and a key of another type is called that
  2026-12-26 47f1bfc ws: a dial that is given up closes the connection it had
+ 2026-12-26 ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
  2026-12-26 e720c17 all crates: what ten changes made at the same time have in common
  2026-12-26 344a6fb tls: blocking certificate checks share their threads, and those given up have a limit
+ 2026-12-26 60abfb9 tls, crypto: one reader each for signed objects, extensions and algorithm identifiers
+ 2026-12-26 162053d crypto: bignum exports the number of an RSA key alone, and RSA padding knows no key
+ 2026-12-26 bc01cf4 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
  2026-12-26 6f057a6 Guard shared proxy connectors against accidental machine trust in tests
+ 2026-12-26 0d2e90f tls, crypto: nothing is signed that its reader refuses, and a refused signature says why
  2026-12-26 72fc795 all crates: WithCauses prints an error with every cause behind it
+ 2026-12-26 a8a9da2 tls, ws: a client's trust is one value that cannot be empty, and straumr-ws needs no straumr-tls
+ 2026-12-26 0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
+ 2026-12-26 7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
+ 2026-12-26 ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
  2026-12-26 82c2863 server: requests without room are told with the reason, and setup errors are typed
+ 2026-12-26 95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
  2026-12-26 4d4edc8 server: handlers can have typed arguments, content says whether it is malformed, and unknown parameters of a multipart part are passed over
  2026-12-25 c1dea5f server: a path can be rewritten before the match, a layer can watch an upload, and each route says who takes its connection on Tokio
+ 2026-12-25 b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
+ 2026-12-25 4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
+ 2026-12-25 2037d2f tls: the signature registry resolves and verifies, and the public key does not know it
  2026-12-25 78f7237 proxy: one shared connector per process for the system's proxy settings and trust
+ 2026-12-25 c016578 ws, time: timers that run while a blocking call waits, a write timeout, a keepalive that can be changed, and a limit on every opening
  2026-12-25 37ad965 server: layers on a set of routes and on one route, sets mounted in each other, values between layers and handlers
+ 2026-12-25 d43d148 tls: limits of Mozilla on roots, file trust without SystemTrust, one ECDHE check, configs from the plan
+ 2026-12-25 937b54f bench: handshakes of every version, signatures and key agreement by themselves
+ 2026-12-25 2779ba1 bench: allocation counts, and certificates as they are on the web
+ 2026-12-25 4715896 Hygiene wave 9: rules that several crates had, in one place each
+ 2026-12-25 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
+ 2026-12-25 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
+ 2026-12-25 f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
+ 2026-12-25 d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
+ 2026-12-25 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
+ 2026-12-25 34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
  2026-12-25 de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
+ 2026-12-25 065c604 Hygiene wave 1: small defects and duplicated rules across the family
  2026-12-25 a99d798 straumr-tls: an extra root passes the same check on every platform
  2026-12-25 a84aab6 straumr-tls: a panic ends a blocking stream too, and a signer's failed draw is reported
  2026-12-25 5a05f64 straumr-http, straumr-http-core: a response cut off after a GOAWAY says why
  2026-12-25 f5cf740 Keep the typed reason for HTTP/2 stream resets
  2026-12-24 47920ef straumr-server: a pending handler ends with its client on every driver
  2026-12-24 2b0c41d straumr-server: repairs from a review of HTTP/2
  2026-12-24 701317a straumr-server: HTTP/2 on both web servers, and trailers on replies
  2026-12-24 bdaf7b5 straumr-server: a concurrency limit whose callers wait, without a thread
  2026-12-24 0e533a7 No test sets an option of a socket whose peer can be gone
  2026-12-23 d1608b3 straumr-tls: a request is signed, shown and certified with the same names
  2026-12-23 91d7eda straumr-tls: a CA has a subject, and a subjectAltName names somebody
  2026-12-23 b4c1d6a straumr-tls: a server hears why a client refuses its certificate
  2026-12-23 414011c straumr-time: a socket for blocking code whose timeouts hold whatever signals come
  2026-12-23 6b66ade straumr-tls, straumr-server: a handshake that waits for a signer hears its peer
  2026-12-23 68a4c14 straumr-tls: a name read from a certificate is the same name when it is used to issue
  2026-12-23 4ec3e54 straumr-tls: a source of random bytes has to say when it fails
  2026-12-23 2d62662 straumr-tls: one reader judges a certificate's structure, lost roots are named, and a host name can have an underscore
  2026-12-23 b478c7f straumr-tls: RSA keys can be generated, and PS256 is verified as plainly as signed
  2026-12-23 f84ed7b straumr-server: a client that leaves can end the work on its request
  2026-12-23 eaa344a straumr-server: peers that send no request make room for those that wait
  2026-12-23 0829b1e straumr-tls: a CRL without a nextUpdate revokes and never vouches
  2026-12-23 9f35d47 straumr-tls: read encrypted keys as OpenSSL writes them by default
  2026-12-23 d508b29 straumr-tls: the ML-DSA vectors are checked in four tests, each well within its time
  2026-12-23 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
  2026-12-23 aed6428 straumr-tls: read the short EC scalars and coefficients of old OpenSSL, and wipe signing leftovers
  2026-12-23 4e755f9 Check all RSA signing results and enforce signature capacity
  2026-12-23 5d05c4d straumr-tls: enforce SEC1 encodings and retry unusable ECDSA nonces
  2026-12-23 ae696e2 straumr-tls, straumr-ws, straumr-http: after a failed write the reactor has a turn for each input that came
  2026-12-23 5ef86da straumr-tls: ureq takes no cut connection for the end of a body, and roots load past odd text
  2026-12-23 06b191d Keep TLS read failures final, check buffered input before reuse and deduplicate roots
  2026-12-23 0f93e30 straumr-tls: a CRL counts however it spells its issuer
  2026-12-23 a3552e4 Enforce complete CRL reasons and SCT wire limits, report OCSP nonce failures
  2026-12-23 b1d2a3a straumr-tls: names under a constraint are compared without new crates or a search, and a key that is not decrypted says why
  2026-12-23 58580f2 straumr-tls: compare directory names and EC keys consistently, keep CSR subjects and report PKCS#8 failures
  2026-12-23 413072f straumr-tls: a name constraint that cannot be compared excludes, and two rules for names and policies hold
  2026-12-23 acb99cb Recover native roots after broken PEM entries and preserve load errors
  2026-12-23 2ce0dce straumr-server: a long keepalive no longer fails every connection, and a dropped shutdown sender is no stop
  2026-12-23 4df1b75 Enforce server admission, upload and close deadlines and reject ambiguous PEM keys
  2026-12-23 bb6f791 Report TLS negotiation, shutdown and signer state accurately
  2026-12-23 6e395cf The error model and the migration note are true for ML-DSA and signers
  2026-12-22 d6a595f straumr-tls: opt into ML-DSA authentication in private TLS 1.3
  2026-12-22 5538000 straumr-tls: ML-DSA in keys, certificates, CRLs and OCSP
  2026-12-22 e034d09 straumr-tls: opt into SecP384r1MLKEM1024 on either side of TLS 1.3
  2026-12-22 6410be5 Release readiness: straumr-tls, straumr-proxy and straumr-ws, and a check that builds the family it has just packed
  2026-12-22 1c9ddfc straumr-tls: what we sign with and show is checked here first; the ureq connector takes a built configuration
  2026-12-22 13dc571 straumr-tls: an alert for a hello is the client's, a failed signer says so, and a wrong RSA signature stays here
  2026-12-22 c149be2 straumr-tls: what a profile forbids is refused at every place, also from a peer that ignores the offer
  2026-12-22 3fc960f straumr-tls: ML-DSA-44, -65 and -87
  2026-12-22 3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer
  2026-12-22 2f48dc5 straumr-tls: a client policy starts from a profile, can only be narrowed, and says what it offers
  2026-12-22 5c4249e straumr-tls: an offer is worked out as a whole and says only what is accepted
  2026-12-22 1e3e2b5 The error model is written down in reference/, one test holds it across the crates, and each crate has to build alone
  2026-12-22 f9b28b1 straumr-tls: a scheme is held against the offer it was made in; no request for staples that nobody could sign
  2026-12-22 17fa5bc straumr-tls: offers and checks of signatures mean the same; a silent peer answers one key update; a failed write no longer hides what the peer said
  2026-12-22 d0c0a5b straumr-tls: P-384 before the 256-bit curves; a server asks for its best group; the application sees which group was used
  2026-12-22 30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel
  2026-12-22 370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
  2026-12-22 e6e83a6 straumr-tls: a refused certificate says why and which one, and a check that could not be made refuses nobody
  2026-12-22 d47f8c3 straumr-tls: a stapled OCSP response is judged on every certificate of the path; a client certificate type is named only on request
  2026-12-22 c4feaf1 straumr-tls: every extension of a TLS 1.3 server is judged; native-roots adds nothing where there is no bundle
  2026-12-22 41aa0df straumr-tls: a stapled CRL is asked for, never dropped unread, and judged again on resumption
  2026-12-22 fb5d648 straumr-tls: the x509-limbo and public-host tests run again, and say what they check
  2026-12-22 8d56ba8 TLS: a verifier's own policy judges at the handshake's time, on the handshake's evidence
  2026-12-22 bfabd38 brokkr fmt over the files it had not reached
  2026-12-22 a8b3a3e HTTP/1.1: one reader each for field lines, chunk sizes and hop-by-hop names, fuzzed against the reference parser
  2026-12-21 967a584 Chain search: hash each issuer key once, not per memo lookup
  2026-12-21 e2bed9c RSA: the private key holds its public half; public_key() is a copy
  2026-12-21 3c12fbd CRL: parse the entries once, look serials up by binary search
  2026-12-21 392cd29 Benches measure time only: drop the evidence mode and its counters
  2026-12-21 f6bc8e6 Benchmarks for every performance finding: straumr-bench and 13 script benches
  2026-12-21 3f7aee9 Move the fuzzers into devtools/ as workspace members
  2026-12-21 81cba9d Carry validated TLS identities and expose origin certificate alerts in HTTP
  2026-12-21 349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
  2026-12-21 8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
  2026-12-21 c69d3c0 Share TLS engine configuration and type authentication, limits and stream failures
  2026-12-21 4fb8974 straumr-tls: unify RSA keys and PSS operations, guard agreement and PKCS#8 outputs
  2026-12-21 8df72bf straumr-tls: drive negotiation and resumption from typed TLS registries
  2026-12-21 71df306 straumr-tls: one cipher-suite table; typed scheme and certificate-type lists
  2026-12-21 d637202 straumr-tls: curve dispatch at the key; typed exponents; one PKCS#8 envelope
  2026-12-21 7700941 straumr-tls: checked certificates keep their DER; macOS decisions testable
  2026-12-21 954f8a0 straumr-tls: one signing negotiation; typed CA alerts; curves by CurveId
  2026-12-21 d650303 straumr-tls: ship the ML-KEM and ct APIs the tests used; RSA tests apart
  2026-12-21 6fe3fcc straumr-tls: validate PKI times and type certificate role and name checks
  2026-12-21 2325fe4 straumr-tls: split certificate issuance, parsing and name constraints
  2026-12-21 e758a60 straumr-tls: separate PKI checks and retain typed verification failures
  2026-12-21 fabf8a0 straumr-tls: preserve mapped issuer policies and share PKI verification limits
  2026-12-21 327e7ae straumr-tls: anchor-first path search with branch-local validation state
  2026-12-21 03b9211 straumr-tls: one SPKI reader, one key-admission rule, registry out of the primitives
  2026-12-21 e05306e Remove panicking boxed EC key generation wrappers
  2026-12-21 a886005 straumr-tls: CaStatus and one may-issue policy for every certificate role
  2026-12-21 1464517 straumr-tls: one handshake progress API, curve-bound ECDSA signatures, checked RSA keys
  2026-12-21 dcecf29 straumr-tls: bounded EC key generation
  2026-12-21 b52854b straumr-tls: one extended-key-usage policy for every certificate role
  2026-12-21 02f68ec straumr-tls: PBES2 encrypt and decrypt share one parameter policy
  2026-12-21 afcfac8 Share X.509 validity and revocation time windows
  2026-12-21 87a867c straumr-tls: keyUsage as a KeyUsage type with named bits
  2026-12-21 0a98b75 Use a shared X.509 serial number for revocation matching
  2026-12-21 3bc7b23 straumr-tls: doc truths, dead-code expectations, feature check; restore a blinding test
  2026-12-21 a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
  2026-12-21 81fc0c9 tls-protocol: consolidate peer limits and certificate policy
  2026-12-21 c0b4ffd tls-crypto: consolidate constant-time helpers and validate crypto parameters
  2026-12-21 77e90bb GREEN: reconcile workspace lints and restore the full gate
  2026-12-21 611397b PSL through AMBIENT: integrate the networking workspace changes
  2026-12-20 3a06c10 TLS-ASYNC, PROXY-AUTH: one async TLS stream for the family; Digest and NTLMv2 proxy logins
  2026-12-20 0cff545 PKI-TRUST: fail closed on revocation lists, refuse public-suffix wildcards, check delegated OCSP responders
  2026-12-20 8042440 WYCHE: split the slowest Wycheproof tests without skipping vectors
  2026-12-20 ea7e110 TLS-NEXT: installed roots like OpenSSL and Go, staples for the platform verifier, blocking trust off the async thread
  2026-12-20 fa06eed straumr-server: serve web::App on plain threads
  2026-12-20 30563b2 TLS-FIX: build with serde_json present, tell certificate failures apart, refuse plain text
  2026-12-20 ad76903 TLS-WIN: Windows certificate verification through CryptoAPI, and one SystemTrust option for every platform
  2026-12-20 4101b57 Finish umbrella networking features and family coverage
  2026-12-20 37472d4 SRV-FULL, SRV-REV, SRV-TLS: application layer, Tokio listener and HTTPS in straumr-server
  2026-12-20 2ed8046 TLS-HS: RFC conformance of the handshake and record layer, and a tokio TLS stream
  2026-12-20 d855d90 HTTP-REV: HTTPS, ALPN and forward proxies in straumr-http, and the defects a cold review found
  2026-12-20 0e42ac7 TLS-PKI: strict certificate identities, path building and revocation of trust
  2026-12-20 29bbad9 TLS-CPU: gate acceleration on CPU and OS support and prune unused primitives
  2026-12-20 eedc4a3 Deliver fatal alerts and exercise blocking TLS, ureq deadlines and OpenSSL interop
  2026-12-20 f52a442 Limit EC and ML-KEM implementations to the TLS profile and remove obsolete transport options
  2026-12-20 ca9263a Vendor purecrypto TLS, X.509 and cryptography with a restricted TLS profile, roots and blocking drivers
~~~
## Contract search register

Best effort. One source line per hit in the working copy, grouped by file and section, including incidental mentions. Searched tracked Markdown outside notes plus docs and reference for case-insensitive (?i)pem\b|pem_|publickeyerror|InvalidKey|keys/public.rs|roots.rs|mldsa::Error|SPKI|ML-DSA|PKCS#8|SEC1. The adjacent procedure and source-chain reads are described separately.

~~~text

AGENTS.md / Layout
  | `crates/straumr-crypto` | AEADs, digests, ECDH and ML-KEM, ECDSA, RSA and ML-DSA, randomness, constant time and wiping, keys and their DER |

CHANGELOG.md / Unreleased
  `add_pem` trust a root as its certificate says.
  and `Ps256Verifier::new`, fail with `keys::PublicKeyError`, which converts into `x509::Error`,
  malformed ECDSA signature, which was `Error::Decode`. `x509::Error::MlDsa` says why an ML-DSA signature is
  `Error::LimitExceeded` with `ParseLimit::Scts`. `CtLog::from_spki_der` fails with a `CtLogError` for a
  - **straumr-tls**: A certificate, CRL, OCSP response, request or PKCS#8 key with a number beyond 64 bits in
  are made, as a CRL is, so `from_der` and `from_pem` refuse one with a fault in its structure. A key, an
  `Verification`, which is gone, and `SignaturePolicy::admit_key` and `key_from_spki` said
  - **straumr-crypto**: **Breaking changes**: the PKCS#8 structure around a private key has one set of
  and X25519 took an explicit one as well. The one inside an EC key of SEC 1 keeps its own. An ML-DSA
  key of another type, where it spoke of damage: `rsa::Error`, `ec::Error`, `mldsa::Error` and
  `ec::x25519::X25519Error` have it. For that, `from_pkcs8_der` and `from_spki_der` of the ML-DSA
  keys fail with `mldsa::Error`, and `from_pkcs8_der` and `from_pkcs8_pem` of `X25519PrivateKey` with
  public key beside a private one that is not its own is `InvalidKey` for RSA, X25519 and ML-DSA.
  `PrivateKeyError` has `X25519` and `MlDsa`, and an ML-DSA public key of the wrong
  length is `PublicKeyError::Malformed`, as an X25519 one is.
  A key file that is not valid DER or PEM is `Der`, with the cause as its source. A private scalar out of
  `InvalidKey`. ECDH with a key on another curve is `CurveMismatch`. A point off its curve is
  - **straumr-crypto** preserves outer DER and PEM errors in `der::pkcs8::pbes2::Error::Der`.
  A wrong password, damaged ciphertext and a failed inner PKCS#8 parse still give `Decryption`.
  that of an ML-DSA key does. Clone it where you need to own it. The output of a `hash::Digest` can
  - **straumr-server**: **Breaking change**: the source of an `IdentityError` over a PKCS#8 key is a
  ML-DSA root with a key usage that such a key cannot have. For the latter there is
  `CertSha256` and `distrust_spki_sha256` a `SpkiSha256`. Both parse and print 64 hex digits.
  `BoxedRsaPublicKey::from_pkcs1_pem_with_policy` and
  A PKCS#8 key that cannot be parsed can be `x509::Error::Der` with the reason in place of

CHANGELOG.md / 0.0.1 - 2026-12-23
  validation and certificate issuing, hybrid post-quantum key exchange, and opt-in ML-DSA

README.md / Crates
  | [straumr-tls](crates/straumr-tls) | TLS 1.2 and 1.3, X.509 and trust roots, with hybrid post-quantum key exchange and opt-in ML-DSA authentication for private TLS 1.3 connections |

README.md / Runnable examples
  | `tls_server` | `straumr-server` | `tls` | Binds to `127.0.0.1:8443` and prints its self-signed certificate to stdout. Redirect stdout to `localhost.pem` and run `curl --cacert localhost.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/`. |

README.md / Acknowledgements
  - ACVP vectors for ML-KEM and ML-DSA of the National Institute of Standards and

crates/straumr-crypto/CPU.md / Secret-dependent work
  and final success/failure are outside that claim. ML-DSA signing scans whole
  that the search for one was given up. The expansion of an ML-DSA seed samples by
  zero, ECDSA, ECDH, X25519, ML-KEM, ML-DSA signing, and making and using RSA keys. The

crates/straumr-crypto/README.md / What is here
  | `mlkem`, `mldsa` | ML-KEM-768 and ML-KEM-1024, and the three sets of ML-DSA |
  | `keys` | `AnyPrivateKey` for PKCS#8, encrypted or not, and `AnyPublicKey` for `SubjectPublicKeyInfo` |
  | `der` | A strict DER reader and writer, PEM, PKCS#8 and PBES2 |

crates/straumr-crypto/README.md / Signing
  let stored = key.to_pkcs8_pem();
  let read = AnyPrivateKey::from_pkcs8_pem(&stored, Pkcs8ReadOptions::new())?;

crates/straumr-crypto/testdata/README.md / Test inputs of the cryptography
  The tests of straumr-tls read rsa2048_test_a.pem, rsa2048_test_b.pem,
  rsa2048_composite_factor.pem and rsa512_selfsigned_key.pem from here as well.
  gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204.
  rsa2048_composite_factor.pem is a private key whose "p" is the product of two

crates/straumr-crypto/testdata/README.md / OpenSSL fixtures
  openssl ecparam -name prime256v1 -param_enc explicit -genkey -noout -out key-prime256v1-explicit.pem
  openssl pkcs8 -topk8 -in p256.key -passout pass:swordfish -out p256_pkcs8_openssl_default.pem
  openssl genrsa -traditional -out rsa2048_test_a.pem 2048
  openssl genrsa -traditional -out rsa2048_test_b.pem 2048
  rsa512_selfsigned_key.pem comes from the command that makes its certificate, in the README
  two all-zero 32-byte seeds in the interop test, exported as public.pem.
  openssl pkeyutl -encap -pubin -inkey public.pem -out ct -secret secret

crates/straumr-server/README.md / async fn run(listener: tokio::net::TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
  print!("{}", identity.certificate_pem());

crates/straumr-server/README.md / }
  The web servers offer HTTP/2 there, see below. Use `Identity::from_pem(chain, key)` for real certificates and

crates/straumr-tls/HANDSHAKE.md / Negotiation
  | Handshake signatures | RSA from 2048 bits, P-256, P-384 | P-384 with SHA-384 by default, optional ML-DSA modes below |

crates/straumr-tls/HANDSHAKE.md / Private authentication
  | `P384OrMlDsa` | ML-DSA-87, -65, -44, P-384 with SHA-384 |
  | `MlDsa` | ML-DSA-87, -65, -44 |
  assigns `0x0904`, `0x0905` and `0x0906` to ML-DSA-44, -65 and -87 respectively.
  [Use of ML-DSA in TLS 1.3 §3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06#section-3)
  CertificateVerify input, including the TLS context string, with pure ML-DSA,
  Neither TLS 1.2 list can authorize an ML-DSA signature, even in a mixed offer.
  ML-DSA subject key or signature, even if self-signed or missing its issuer, or

crates/straumr-tls/README.md / Quick start
  `loopback_mldsa` generates an ML-DSA pair).

crates/straumr-tls/README.md / Certificate trust
  - `RootCertStore::new()` starts empty; use `add_pem` / `add_der` for private

crates/straumr-tls/README.md / Policies and post-quantum profiles
  For private TLS 1.3 deployments using `SecP384r1MLKEM1024` or ML-DSA

crates/straumr-tls/README.md / X.509 and keys
  PBES2-encrypted PKCS#8 keys (RSA, ECDSA, ML-DSA, X25519), `keys::AnyPublicKey` reads and
  - `x509::Certificate` supports DER/PEM parsing (`parse_der`, `from_der`,
  `from_pem`), CSR issuance (`issue_from_csr`), and loopback test pairs.

crates/straumr-tls/testdata/README.md / OpenSSL fixtures
  Run in a separate working directory with OpenSSL 3.6. rsa512_selfsigned_key.pem, which
  is made here, and rsa2048_test_a.pem, which is read, are in crates/straumr-crypto/testdata.
  openssl genrsa -traditional -out rsa1024_test_a.pem 1024
  openssl genrsa -traditional -out rsa1024_test_b.pem 1024
  openssl req -x509 -newkey rsa:512 -nodes -sha256 -not_before 20261029121219Z -not_after 20461024121219Z -subj /CN=tls.example -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:tls.example -addext extendedKeyUsage=serverAuth,clientAuth -keyout rsa512_selfsigned_key.pem -out rsa512_selfsigned_cert.pem
  openssl req -x509 -key restricted.key -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=PSS -sha384 -sigopt rsa_pss_saltlen:48 -out rsa_pss_pss_sha384_openssl.pem
  openssl req -x509 -key rsa2048_test_a.pem -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=RSA -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -out rsa_pss_sha384_openssl.pem
  For ed25519_*.pem the two chains isolate the leaf and intermediate refusal.
  openssl req -x509 -key p256.key -subj '/CN=Ed25519 refusal root' -addext basicConstraints=critical,CA:TRUE -not_before 20240101000000Z -not_after 20450101000000Z -out ed25519_refusal_root.pem
  openssl x509 -req -in "$1.csr" -CA "ed25519_$2.pem" -CAkey "$3.key" -extfile "$4.ext" -not_before 20240101000000Z -not_after 20450101000000Z -out "ed25519_$5.pem"

docs/security.md / `straumr-crypto` and `straumr-tls`
  only), and opt-in ML-DSA (`ML-DSA-44`, `-65`, `-87`) for private TLS 1.3

docs/security.md / Secure defaults and policies
  key exchange, and P-384 or ML-DSA authentication). Policies can only be

docs/security.md / What exists today
  ML-DSA. `straumr-tls` has the RFC 8448 TLS 1.3 handshake vectors.
  PEM, TLS ClientHello, ML-DSA, P-384+ML-KEM-1024
  public readers of DER, PEM and SCTs in `straumr-crypto` and `straumr-tls`

docs/tls-trust.md / Choosing whom to trust
  | Private CAs and pins (`RootCertStore::new()`) | None | All | Starts empty. Add DER/PEM roots or exact leaf pins with `add_der` / `add_pem`, and optional distrust entries with `distrust_spki_sha256` / `distrust_cert_sha256`. |

docs/tls-trust.md / `webpki-roots`
  with `add_der` or `add_pem` is trusted as its certificate says, even if a bundle has it too.

docs/tls-trust.md / `native-roots`
  `/etc/ssl/cert.pem`).
  - **macOS** reads `/etc/ssl/cert.pem`, not the keychain trust settings. Roots

docs/tls-trust.md / Private roots, pins, and client authentication
  `native()?`) and call `add_der` or `add_pem`. An issuing v3 anchor must carry
  An ML-DSA root is also refused if its `keyUsage` asserts encryption or key
  - **Distrust lists:** `RootCertStore::distrust_spki_sha256` refuses a public key
  uncompressed encodings for EC keys and exact SPKI bytes for other keys.
  Use `SpkiSha256` for a key and `CertSha256` for a certificate. Both parse

docs/tls-trust.md / Name constraints
  parsed is rejected by `add_der` / `add_pem`.

docs/tls-trust.md / CRLs and private CRL stapling
  CRLs are opt-in per issuer via `CrlStore` (`add_der` / `add_pem`). Unlike path

reference/error-model.md / Rules
  `VerifierError` and `PublicKeyError` are closed on purpose:

reference/fuzzes.md / Fuzz runs
  | 2026-12-26 14:44:51 | straumr-fuzz | pem | 10 | e720c170235c | yes | passed | 149435 runs in 10.000460171s, 134 inputs, 178 of 336732 edges |

reference/releasing.md / Checks selected by hand
  | ML-DSA arithmetic, decoding or signing | `brokkr test -p straumr-crypto FILTER` with `all_coefficients` and `decoder_mutations`. |
~~~

## Call sites by containing function

Best effort. Working tree, including fixtures, tests and non-production programs. The right side lists references to the shared codec, typed PEM methods and SPKI entry points within the function. Definition lines omitted. An enclosing function can include a local helper.

~~~text

crates/straumr-crypto/src/der/pem.rs
  pem_decode -> base64_decode
  base64_rfc4648_vectors -> base64_decode, base64_encode
  base64_rejects_invalid -> base64_decode
  pem_roundtrip -> pem_decode, pem_encode
  pem_documents_are_allocated_at_their_size -> base64_decode, pem_decode, pem_encode
  pem_line_wrapping -> pem_decode, pem_encode

crates/straumr-crypto/src/der/pkcs8/pbes2.rs
  encrypt_pem -> pem_encode
  decrypt_pem -> pem_decode
  pem_roundtrip -> decrypt_pem, encrypt_pem
  rejects_bad_pem -> decrypt_pem

crates/straumr-crypto/src/ec/boxed.rs
  to_sec1_pem -> der::pem_encode
  from_sec1_pem -> der::pem_decode
  to_pkcs8_pem -> der::pem_encode
  from_pkcs8_pem -> der::pem_decode
  to_pkcs8_pem_encrypted -> pbes2::encrypt_pem
  from_pkcs8_pem_encrypted -> der::pem_decode
  ec_private_key_sec1_roundtrip -> BoxedEcdsaPrivateKey::from_sec1_pem, to_sec1_pem
  ec_pkcs8_roundtrip -> BoxedEcdsaPrivateKey::from_pkcs8_pem, to_pkcs8_pem
  a_refused_key_says_why -> BoxedEcdsaPrivateKey::from_pkcs8_pem, BoxedEcdsaPrivateKey::from_sec1_pem, to_pkcs8_pem, to_sec1_pem
  ec_pkcs8_openssl_interop -> BoxedEcdsaPrivateKey::from_pkcs8_pem, BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted
  ec_encrypted_pkcs8_roundtrip -> BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted, to_pkcs8_pem_encrypted
  private_key_encodings_are_pinned -> der::pem_decode, to_pkcs8_pem, to_sec1_pem

crates/straumr-crypto/src/ec/parameters.rs
  explicit_named_parameters_map_to_curve_id -> BoxedEcdsaPrivateKey::from_sec1_pem
  a_curve_that_is_not_here_is_called_unsupported -> AnyPublicKey::from_spki_der

crates/straumr-crypto/src/ec/x25519.rs
  to_pkcs8_pem -> der::pem_encode
  from_pkcs8_pem -> der::pem_decode
  openssl_pkcs8_interop -> X25519PrivateKey::from_pkcs8_pem
  pkcs8_round_trip -> X25519PrivateKey::from_pkcs8_pem, to_pkcs8_pem

crates/straumr-crypto/src/jose.rs
  from_pem -> BoxedRsaPrivateKey::from_pkcs1_pem_with_policy, BoxedRsaPrivateKey::from_pkcs8_pem_with_policy
  small -> BoxedRsaPrivateKey::from_pkcs8_pem_with_policy

crates/straumr-crypto/src/keys/private.rs
  from_pkcs8_pem -> pem_decode
  dispatch_ecdsa -> AnyPrivateKey::from_pkcs8_pem, to_pkcs8_pem
  pkcs8_pem_uses_the_encapsulation_label -> AnyPrivateKey::from_pkcs8_pem, der::pem_encode, pem_encode
  dispatch_rsa -> AnyPrivateKey::from_pkcs8_pem, BoxedRsaPublicKey::from_pkcs1_pem_with_policy, to_pkcs1_pem, to_pkcs8_pem_encrypted
  encrypted_roundtrip_and_password_errors -> AnyPrivateKey::from_pkcs8_pem, to_pkcs8_pem_encrypted
  openssl_interop -> AnyPrivateKey::from_pkcs8_pem, pem_decode

crates/straumr-crypto/src/keys/public.rs
  to_spki_pem -> pem_encode
  from_spki_der -> Self::from_spki_der_with_rsa_policy
  from_spki_der_with_rsa_policy -> PublicKey::from_spki
  from_spki_pem -> Self::from_spki_der, pem_decode
  from_spki_pem_with_rsa_policy -> Self::from_spki_der_with_rsa_policy, pem_decode
  spki_keeps_policy_and_encoding_errors_distinct -> AnyPublicKey::from_spki_der
  rsa_spki_roundtrip -> AnyPublicKey::from_spki_pem, to_spki_pem
  ec_spki_roundtrip -> AnyPublicKey::from_spki_der
  spki_rsa_requires_null_params -> AnyPublicKey::from_spki_der
  rsa_pss_spki_roundtrip_preserves_restriction -> AnyPublicKey::from_spki_der, AnyPublicKey::from_spki_pem, to_spki_pem

crates/straumr-crypto/src/mldsa/encoding.rs
  from_spki_der -> Self::from_spki

crates/straumr-crypto/src/mldsa/tests.rs
  sizes_and_round_trips -> PublicKey::from_spki_der
  a_public_key_says_what_is_wrong_with_it -> AnyPublicKey::from_spki_der, PublicKey::from_spki_der
  decoder_mutations -> PublicKey::from_spki_der

crates/straumr-crypto/src/mldsa/vectors.rs
  run -> PublicKey::from_spki_der

crates/straumr-crypto/src/rsa/codec.rs
  to_pkcs1_pem -> pem_encode
  from_pkcs1_pem -> Self::from_pkcs1_pem_with_policy
  from_pkcs1_pem_with_policy -> pem_decode
  from_pkcs1_pem -> der::pem_decode
  from_pkcs1_pem_with_policy -> der::pem_decode
  to_pkcs1_pem -> der::pem_encode
  to_pkcs8_pem -> der::pem_encode
  from_pkcs8_pem -> der::pem_decode
  from_pkcs8_pem_with_policy -> der::pem_decode
  to_pkcs8_pem_encrypted -> pbes2::encrypt_pem

crates/straumr-crypto/src/rsa/tests/boxed.rs
  rejects_public_exponent_above_256_bits -> AnyPublicKey::from_spki_der
  rsa_private_key_pkcs8_pem_roundtrip -> BoxedRsaPrivateKey::from_pkcs8_pem, to_pkcs8_pem
  rsa_encrypted_pkcs8_pem_roundtrip -> from_pkcs8_pem_encrypted, to_pkcs8_pem_encrypted
  three_prime_pkcs1_and_pkcs8_roundtrip -> BoxedRsaPrivateKey::from_pkcs1_pem, BoxedRsaPrivateKey::from_pkcs8_pem, to_pkcs1_pem, to_pkcs8_pem
  insecure_parsers_accept_512_bit_openssl_key -> AnyPublicKey::from_spki_pem, AnyPublicKey::from_spki_pem_with_rsa_policy, BoxedRsaPrivateKey::from_pkcs1_pem, BoxedRsaPrivateKey::from_pkcs1_pem_with_policy, BoxedRsaPrivateKey::from_pkcs8_pem, BoxedRsaPrivateKey::from_pkcs8_pem_with_policy, to_pkcs1_pem, to_pkcs8_pem, to_spki_pem
  legacy_floor_is_256_bits -> AnyPublicKey::from_spki_der_with_rsa_policy

crates/straumr-crypto/src/rsa/tests/encoding.rs
  public_key_der_pem_roundtrip -> BoxedRsaPublicKey::from_pkcs1_pem, to_pkcs1_pem
  private_key_der_pem_roundtrip -> BoxedRsaPrivateKey::from_pkcs1_pem, to_pkcs1_pem
  serialized_keys_still_work -> BoxedRsaPrivateKey::from_pkcs1_pem, priv_pem, to_pkcs1_pem
  pkcs8_pem_roundtrip -> BoxedRsaPrivateKey::from_pkcs8_pem, to_pkcs8_pem

crates/straumr-crypto/src/rsa/tests/fixtures.rs
  from_pkcs8_pem_encrypted -> pbes2::decrypt_pem

crates/straumr-crypto/src/test_util.rs
  rsa_test_key_a -> BoxedRsaPrivateKey::from_pkcs1_pem
  rsa_test_key_b -> BoxedRsaPrivateKey::from_pkcs1_pem
  rsa_key_with_a_composite_factor -> BoxedRsaPrivateKey::from_pkcs1_pem

crates/straumr-crypto/src/wycheproof/ec_agree.rs
  ecdh_spki -> AnyPublicKey::from_spki_der
  ec_prime_order_curves -> AnyPublicKey::from_spki_der
  x25519_asn -> AnyPublicKey::from_spki_der

crates/straumr-crypto/src/wycheproof/ecdsa.rs
  public_key -> AnyPublicKey::from_spki_der

crates/straumr-crypto/src/wycheproof/rsa.rs
  public_key -> AnyPublicKey::from_spki_der

crates/straumr-family-tests/tests/entropy.rs
  config -> add_pem, certificate_pem

crates/straumr-family-tests/tests/errors.rs
  process_and_identity_errors_read_well -> Identity::from_pem
  an_unusable_private_key_keeps_its_cause -> Identity::from_pem, der::pem_encode
  a_certificate_that_is_not_trusted -> add_pem, certificate_pem

crates/straumr-family-tests/tests/family.rs
  identities -> add_pem, certificate_pem

crates/straumr-family-tests/tests/signals.rs
  the_keepalive_of_a_websocket_ticks_over_tls -> add_pem, certificate_pem
  a_write_goes_on_after_its_timeout_without_loss_or_repetition -> add_pem, certificate_pem
  an_opening_over_tls_gets_its_deadline -> add_pem, certificate_pem

crates/straumr-proxy/tests/shared.rs
  the_trust_of_the_machine_or_none -> to_pem

crates/straumr-server/examples/tls_server.rs
  main -> certificate_pem

crates/straumr-server/src/tls.rs
  from_pem -> AnyPrivateKey::from_pkcs8_pem, BoxedEcdsaPrivateKey::from_sec1_pem, BoxedRsaPrivateKey::from_pkcs1_pem, pem_decode
  certificate_pem -> pem_encode
  a_key_file_never_selects_between_private_keys -> Identity::from_pem, to_pem, to_pkcs8_pem, to_sec1_pem
  mldsa_identities_load_and_rotate_under_the_chosen_policy -> Identity::from_pem, der::pem_encode, to_pem

crates/straumr-server/src/tls/stream.rs
  a_look_does_not_wait_for_a_client_that_takes_nothing -> add_pem, certificate_pem
  a_stream_goes_by_the_clock_of_whoever_drives_it -> add_pem, certificate_pem

crates/straumr-server/tests/disconnect.rs
  a_client_that_leaves_tls_and_reads_no_answer_has_left -> add_pem, certificate_pem
  a_client_that_leaves_tls_ends_its_request -> add_pem, certificate_pem
  a_client_that_leaves_tls_has_left -> add_pem, certificate_pem

crates/straumr-server/tests/failures.rs
  an_identity_says_which_part_is_wrong -> Identity::from_pem, certificate_pem

crates/straumr-server/tests/http2.rs
  stream_on -> add_pem, certificate_pem
  a_hook_that_shakes_hands_itself_speaks_http1 -> add_pem, certificate_pem

crates/straumr-server/tests/making_room.rs
  client_on -> add_pem, certificate_pem

crates/straumr-server/tests/tls.rs
  trust_under -> add_pem, certificate_pem
  a_local_signer_serves_every_listener -> Identity::from_pem, to_pem, to_pkcs8_pem
  with_device -> Identity::from_pem, to_pem, to_pkcs8_pem
  pem_file -> certificate_pem
  identities_from_openssl -> Identity::from_pem, certificate_pem

crates/straumr-tls/src/roots.rs
  load -> add_file
  add_file -> der::pem_decode
  pem -> der::pem_encode
  an_installed_root_has_the_constraint_of_mozilla -> der::pem_encode
  an_installed_root_already_in_the_store_is_usable_once -> add_pem
  read_bundle -> add_file
  text_that_is_not_utf8_costs_no_certificate -> add_file
  each_refused_root_is_reported_where_it_was_found -> der::pem_encode
  native_roots_are_left_out_only_with_nowhere_to_look -> der::pem_decode
  a_named_file_is_all_that_is_trusted_on_every_system -> der::pem_encode

crates/straumr-tls/src/signature_registry/mod.rs
  key_from_spki -> AnyPublicKey::from_spki_der_with_rsa_policy
  admit_key_owns_the_rsa_size_range -> key_from_spki
  admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa -> key_from_spki

crates/straumr-tls/src/signature_registry/resolve.rs
  ec_spki_roundtrip_and_verify -> AnyPublicKey::from_spki_der

crates/straumr-tls/src/signature_registry/rsa.rs
  pss_spki -> AnyPublicKey::from_spki_der
  pss_pss_sha256_validates_rsassa_pss_params -> AnyPublicKey::from_spki_der

crates/straumr-tls/src/system/path.rs
  key -> key_from_spki

crates/straumr-tls/src/tls/conn/tests/authentication.rs
  ed25519_is_refused_from_either_role -> der::pem_decode

crates/straumr-tls/src/tls/crypto/sign.rs
  tls12_skips_schemes_a_small_key_cannot_sign -> BoxedRsaPrivateKey::from_pkcs8_pem_with_policy, der::pem_decode

crates/straumr-tls/src/tls/identity.rs
  with_signer -> AnyPublicKey::from_spki_der_with_rsa_policy

crates/straumr-tls/src/tls/pki/crls.rs
  add_pem -> CertificateRevocationList::from_pem
  rsa_a -> BoxedRsaPrivateKey::from_pkcs1_pem

crates/straumr-tls/src/tls/pki/revocation.rs
  of -> key_from_spki
  crl_revokes_leaf_serial -> BoxedRsaPrivateKey::from_pkcs1_pem
  expired_crl_fails_closed -> BoxedRsaPrivateKey::from_pkcs1_pem
  crl_signed_by_wrong_key_fails_closed -> BoxedRsaPrivateKey::from_pkcs1_pem

crates/straumr-tls/src/tls/pki/search.rs
  signature_cache_preserves_refusal_and_budget -> key_from_spki

crates/straumr-tls/src/tls/pki/store.rs
  add_pem -> Certificate::from_pem

crates/straumr-tls/src/tls/pki/verify.rs
  is_self_signed -> key_from_spki
  excluded_curves_are_no_keys_for_any_use -> key_from_spki

crates/straumr-tls/src/tls/tests/options.rs
  small_rsa_keys -> BoxedRsaPrivateKey::from_pkcs1_pem
  min_rsa_key_bits_512_admits_openssl_512_bit_certificate -> BoxedRsaPrivateKey::from_pkcs8_pem, BoxedRsaPrivateKey::from_pkcs8_pem_with_policy, Certificate::from_pem

crates/straumr-tls/src/tls/tests/profiles.rs
  a_signature_counts_by_scheme_key_and_version -> AnyPublicKey::from_spki_der

crates/straumr-tls/src/x509/cert/parse.rs
  from_pem -> pem_decode
  to_pem -> pem_encode
  subject_public_key -> AnyPublicKey::from_spki_der
  subject_public_key_with_rsa_policy -> AnyPublicKey::from_spki_der_with_rsa_policy
  spki_der_matches_openssl_pin -> Certificate::from_pem
  from_pem_rejects_trailing_data -> Certificate::from_pem, pem_encode, to_pem
  self_signed_roundtrip_and_verify -> Certificate::from_pem, to_pem
  parse_and_verify_openssl_ec_cert -> Certificate::from_pem
  openssl_pss_sha384_fixtures_verify -> Certificate::from_pem
  parse_and_verify_openssl_p384_cert -> Certificate::from_pem
  rsa512_certificate_needs_explicit_policy_opt_in -> AnyPublicKey::from_spki_der, AnyPublicKey::from_spki_der_with_rsa_policy, Certificate::from_pem, key_from_spki

crates/straumr-tls/src/x509/cert/parse/checked.rs
  read_subject_key -> AnyPublicKey::from_spki_der_with_rsa_policy

crates/straumr-tls/src/x509/crl.rs
  from_pem -> pem_decode
  to_pem -> pem_encode
  rsa_a -> BoxedRsaPrivateKey::from_pkcs1_pem
  rsa_b -> BoxedRsaPrivateKey::from_pkcs1_pem
  from_pem_rejects_trailing_bytes -> CertificateRevocationList::from_pem, pem_encode, to_pem
  roundtrip_two_entries_and_verify -> CertificateRevocationList::from_pem, from_pem, to_pem

crates/straumr-tls/src/x509/csr.rs
  from_pem -> pem_decode
  to_pem -> pem_encode
  public_key -> AnyPublicKey::from_spki_der
  csr_roundtrip_and_verify -> CertificationRequest::from_pem, to_pem
  from_pem_rejects_trailing_bytes -> CertificationRequest::from_pem, pem_encode, to_pem

crates/straumr-tls/src/x509/mldsa_tests.rs
  containers_preserve_the_set_and_the_strict_public_field -> AnyPrivateKey::from_pkcs8_pem, AnyPublicKey::from_spki_der, AnyPublicKey::from_spki_pem, pbes2::encrypt_pem, pem_encode, to_spki_pem

crates/straumr-tls/src/x509/ocsp.rs
  from_pem -> pem_decode
  to_pem -> pem_encode
  rsa_a -> BoxedRsaPrivateKey::from_pkcs1_pem
  rsa_b -> BoxedRsaPrivateKey::from_pkcs1_pem
  from_pem_rejects_trailing_bytes -> OcspResponse::from_pem, pem_encode, to_pem
  good_roundtrip_and_verify -> OcspResponse::from_pem, from_pem, to_pem

crates/straumr-tls/src/x509/sct.rs
  from_spki_der -> AnyPublicKey::from_spki_der_with_rsa_policy
  make_test_log -> CtLog::from_spki_der
  a_log_has_a_key_that_can_be_used -> AnyPublicKey::from_spki_der_with_rsa_policy, CtLog::from_spki_der

crates/straumr-tls/src/x509/sigalg.rs
  keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent -> AnyPublicKey::from_spki_der

crates/straumr-tls/src/x509/signer.rs
  pss_issuance_says_that_a_key_is_too_small -> BoxedRsaPrivateKey::from_pkcs8_pem_with_policy

crates/straumr-tls/tests/diagnostics.rs
  the_observer_hears_of_failed_draws_key_logs_and_skipped_roots -> BoxedRsaPrivateKey::from_pkcs1_pem

crates/straumr-tls/tests/limbo.rs
  validate -> add_pem, pem_decode

crates/straumr-tls/tests/openssl.rs
  scenario -> to_pem
  openssl_staples_for_the_whole_chain -> to_pem, to_pkcs8_pem
  openssl_clients_with_a_psk_get_a_full_handshake -> to_pem
  openssl_clients_that_refuse_the_certificate_are_understood -> to_pem
  openssl_ed25519_identities_find_no_scheme -> to_pem

crates/straumr-tls/tests/pki.rs
  pki_names_and_loopback -> add_pem, to_pem
  pki_ps256_and_thumbprints -> BoxedRsaPrivateKey::from_pkcs1_pem, Ps256Signer::from_pem, to_pkcs8_pem
  pki_openssl_accepts_generated_rsa_keys -> to_pkcs8_pem
  pki_openssl_differential -> to_pem

crates/straumr-tls/tests/probe.rs
  rsa_key -> BoxedRsaPrivateKey::from_pkcs1_pem

crates/straumr-tls/tests/support/mod.rs
  identity -> BoxedRsaPrivateKey::from_pkcs1_pem, der::pem_encode, pem_encode, to_pkcs8_pem

devtools/bench/src/crypto/signature.rs
  load -> BoxedRsaPrivateKey::from_pkcs1_pem

devtools/bench/src/fixtures.rs
  draw -> BoxedRsaPrivateKey::from_pkcs1_pem
  rsa_fixtures -> BoxedRsaPrivateKey::from_pkcs1_pem

devtools/bench/src/fixtures/web.rs
  roots_fixture -> to_pem

devtools/bench/src/pki.rs
  rsa_public_key -> BoxedRsaPrivateKey::from_pkcs1_pem

devtools/fuzz/src/fixtures.rs
  openssl_envelope -> pem_decode

devtools/fuzz/src/keys.rs
  public_keys -> AnyPublicKey::from_spki_der, AnyPublicKey::from_spki_der_with_rsa_policy, AnyPublicKey::from_spki_pem, AnyPublicKey::from_spki_pem_with_rsa_policy, BoxedRsaPublicKey::from_pkcs1_pem, BoxedRsaPublicKey::from_pkcs1_pem_with_policy, CtLog::from_spki_der, PublicKey::from_spki_der, to_pkcs1_pem, to_spki_pem
  private_keys -> AnyPrivateKey::from_pkcs8_pem, BoxedEcdsaPrivateKey::from_pkcs8_pem, BoxedEcdsaPrivateKey::from_sec1_pem, BoxedRsaPrivateKey::from_pkcs1_pem, BoxedRsaPrivateKey::from_pkcs1_pem_with_policy, BoxedRsaPrivateKey::from_pkcs8_pem, BoxedRsaPrivateKey::from_pkcs8_pem_with_policy, X25519PrivateKey::from_pkcs8_pem, pem_encode, to_pkcs1_pem, to_sec1_pem
  signer -> Ps256Signer::from_pem
  encrypted_keys -> AnyPrivateKey::from_pkcs8_pem, by_pem, pbes2::decrypt_pem, pem_encode

devtools/fuzz/src/main.rs
  pem -> der::base64_decode, der::base64_encode, der::pem_decode, der::pem_encode

devtools/fuzz/src/pq.rs
  der -> PublicKey::from_spki_der

devtools/fuzz/src/x509.rs
  certificate -> Certificate::from_pem, add_pem, to_pem
  request -> CertificationRequest::from_pem, to_pem
  crl -> CertificateRevocationList::from_pem, add_pem, to_pem
  ocsp -> OcspResponse::from_pem, to_pem
~~~

## Checklist

- Done | bz. Project bz search --closed on the terms above and bz show including comments and resolutions. No other project searched.
- Incomplete | Provenance. Read b8f9701^:notes/hunt-{tls-x509,tls-trust,tls-pubkey,server-core}.md, scout-TLS-008 L4/L5, account-5 and the ledger. The deleted joint leftovers text itself is unrecoverable from find briefs, git log --all and git check-ignore. Both findings survive independently in the scout.
- Done | Item drift. git show b8f9701, bounded notes comparisons, git log -p and -S through 6062431, plus working diff. CRY-088 first filed at HEAD.
- Done | Standing procedure. Read docs/lints.md, manifests, brokkr.toml, fuzz readers and release checks. No builds or tests run.
- Done | Standing decisions. Ledger, account-1 through account-6 and full document scan by the contract register pattern, with error, trust and split sections above.
- Done | History. git log --follow -U99999 on the registered paths, old-path patches and b8f9701..6062431 git log -G. Compared HEAD and the original working delta, including b9fa872.
- Done | Churn. Per-path log counts and message matches versus repository git log --name-only --no-renames, as defined in the register.
- Done | Implementations. Whole-file source scans, git grep on both boundaries, PEM functions, SPKI readers, PublicKeyError and conversions, with feature and caller register.
- Done | Tests. Function-body and added-definition scans of Rust history, macro case and helper searches, plus the explicit variant expectations above.
- Done | Neighbours. Ledger in-flight and Next sections, account reports and current notes search on the contract terms plus key types, PBES2, roots, sources and JOSE.
- Done | Settled work. git log -p and full-context removal scan over notes Markdown, predecessor reads and source follow-through by heading, including older reused IDs.
- Done | Lateral findings. Three, L1 through L3, from the END sweep, Base64 source and RSA fixture history.
