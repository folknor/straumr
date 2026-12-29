# The tests of the crates: evidence, fixtures, time and hosts

Work on the tests themselves: those that can pass without showing what they claim, fixtures and helpers with several copies, waits that measure the scheduler, assumptions about the machine, and how the tests should be arranged. No production code has to change for most of it. Benches, fuzzers, CI and the shared test crates are in `tooling.md`; older entries are in `hygiene-tooling.md`.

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

# Helpers with several copies

## TST-001 - The time that a test waits is set in several places that do not follow the environment

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Patience already differs.** D/thread.rs uses a marked 10 seconds. D/process.rs `eventually` uses an inline 30 seconds and polls at the production first pause. Neither follows `STRAUMR_TEST_PATIENCE` from test-support/src/wait.rs. The dependency boundary is real because test support builds on time and optionally diagnostics. The name-based `test-patience-owner` misses the inline comparison. Extract a dependency-free test wait helper below these crates and keep environment parsing there. Check elapsed-time assertions as well as named constants. Replace the sleep in the simultaneous startup test with a barrier and explicit release. The present sleep cannot prove that the other callers arrived.

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`lib.rs::tests::PATIENCE` is ten seconds, as in diagnostics and the default of `straumr-test-support/src/wait.rs`. Only the latter resolves `STRAUMR_TEST_PATIENCE`, validates a positive u32 and caches it on first use. Raising it does nothing here. `docs/lints.md` acknowledges the dependency boundary and `test-patience-owner` allows the marked definition. There is no check that the defaults agree. `sleeper.rs::ends` repeats the watched worker, and the socket test writes its own shutdown guard. The socket test explains the risk of linking a second time crate with distinct types and thread-local state.

Factor clock-independent patience, worker and wake guards into a small unpublished leaf with no dependency on the family. Have support and these tests use it. Validate the environment in the test launcher before selecting work. Enforce the dependency direction and remove the local exception, or check the copied defaults and explicitly list the unaffected crates in the environment guide.

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

In `wait.rs` patience is a cached positive u32 seconds with default 10. Diagnostics and time use separate 10-second constants under the documented dependency exception and ignore the override. `family.rs::ureq_agent` uses a literal ten seconds while proxy_variables uses patience. The family SFTP helper has an independent 20-second LIFE, 15-second session bounds and 10/12-second elapsed assertions. Increasing patience cannot extend that process. Move guard resolution below the dependency cycle into a small test-only leaf, or check the exception values against the default. Pass the peer a lifetime derived from the whole test plan. Keep actual timeouts being tested independent. Exercise reduced and raised patience and extend the name-based lint to timeout builder calls.

## TST-002 - That a child test ran is proven by the English of the test harness, in many copies

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Subprocess tests share an implicit libtest protocol.** B/lock.rs and D/thread.rs independently re-exec current_exe with hardcoded exact names, ignored flags and captured output. One checks absence of a summary and the other an English success substring. Both wait without a parent deadline. A renamed test, changed harness wording or hung child affects these tests independently of the invariant. Share a small dependency-free child harness with an explicit start token, completion token where appropriate, timeout and cleanup. Check the expected abort separately from a generic unsuccessful exit where the platform permits it. B/lock.rs also loops on repeated 100 ms waits with no total limit and has a second untimed wait. Give the test a common outer hang guard.

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Child harness.** `body::tests::a_blocking_read_that_nobody_waits_for_ends_no_process` and `straumr-diagnostics/src/thread.rs` both invoke the current executable with an ignored exact test and parse the same English success fragment. `straumr-test-support/src/machine.rs` uses a longer fragment for its own child. The shorter check catches zero tests but all depend on libtest formatting. Put subprocess execution, hang guarding and an explicit completion marker in test support where dependency direction permits. Test a nonexistent child and a child that exits successfully before completing. A text rule can restrict copies of the success fragment.

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The shared-connector subprocess duplicates environment ownership.** `tests/shared.rs::run_application` enumerates proxy variable names and both cases plus the CGI switch, independently of `resolver.rs`. It also recognizes execution by an English libtest summary substring. The subprocess is justified by the process singleton. Share the variable inventory or check it against the resolver's recognized names, and use a dedicated child completion marker checked alongside process status. Keep an independent test of precedence and empty values. Document the private child variables separately from user knobs.

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Tests duplicate process isolation and can hang differently.** `tests/shared.rs::run_application` and family `proxy_variables.rs::run_again` copy nine environment removals, libtest arguments and a literal success sentence. Both wait with unbounded output(). `tests/diagnostics.rs::alone` has a patience deadline but polls before draining piped output, so a verbose child can block on its pipe. Its marker accepts any preexisting ALONE_IN_PROCESS. Move this into test support with an exact case marker, concurrent bounded capture, timeout, reap and positive evidence the intended test ran. Share the removal inventory and check against the resolver variable set. A lint can restrict new self-launches. Keep the guide cases independent of the implementation.

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`machine.rs` runs a closure by parsing its type name, checking a literal English libtest summary and setting a sibling TLS data path and SSL_CERT_DIR to a colon. `is_test_machine` accepts any present marker, even empty, whereas on_test_machine requires the test name. A matching inherited value skips setup without checking roots. Family `proxy_variables.rs` repeats the summary and invocation, uses UTF-8 CASE for row selection but mere presence for agent mode. An inherited CASE can select just one row or skip construction of the test proxy. Use an explicit child case and acknowledgement tied to the expected configuration. Centralize test re-exec, bound captured output and wait, verify root and directory settings, and test stale markers, zero matches and child failure. Retain native trust on macOS and Windows where the test calls for it.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-test-support/src/machine.rs`, `straumr-family-tests/tests/proxy_variables.rs` and `straumr-proxy/tests/{diagnostics,shared}.rs` look for a libtest success summary with one pass, zero failures and zero ignored. `straumr-http/src/body.rs`, `straumr-diagnostics/src/thread.rs` and `straumr-crypto/src/memcheck.rs` use a shorter one-pass prefix. The predicates differ even if the usual exact runs agree. A successful zero-test process is a real concern already covered by the nested closure test in `machine.rs`.

Put exact-test selection and completion evidence in a small dependency-light child-test helper. Make the child acknowledge the selected case on completion and require success as well. Allow wrapping the process for a memory checker. Keep environment edits, machine setup and checker-specific evidence local. Avoid deriving an executable test ID from a closure's diagnostic type name. The signals test's interactive child has its own synchronization needs.

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`launch` spells exit code 97 in both the Valgrind option and the status comparison. It derives the test name from a compiler-rendered closure path, assumes a crate prefix and closure suffix, and looks for an English libtest summary. The child marker is a second exact filter. The current count check is valuable because running zero tests must fail. The parent captures all output with `output()`, prints the entire stderr with `eprintln!` and has no local deadline. A stalled child waits for an outer guard, and noisy output accumulates until exit. This is a manual test diagnostic, outside the application event channel.

Use one exit constant, pass an explicit test identity from the test harness, and require a child completion record tied to that identity in addition to the exit status. Keep the expected diagnostic checks and C locale. Use a supervised test peer with a deadline and bounded capture that continues draining both pipes. Test missing completion, wrong status, expected report, excess output and timeout with a controlled child. The actual Valgrind client request numbers and instruction sequence are an external ABI. Keep the positive and negative instrument tests as the independent check.

## TST-003 - Several tests decode hex by themselves

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**One local hex decoder survived consolidation.** `crypto/aead12.rs::tests::hex` slices strings in pairs and unwraps radix conversion for the OpenSSL capture. `crypto/aead.rs`, `crypto/sign/tests.rs` and `conn/server/tests.rs` use `straumr_test_support::from_hex_vec`. The local decoder fails on whitespace and can fail by indexing on an odd length. The shared helper accepts line breaks and diagnoses odd lengths explicitly. Use the shared vector and fixed-size functions. A test-code rule for local pairwise radix decoding outside test support can hold this, with an exception for tests of hex itself.

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**NTLM fixtures still have a private hex decoder.** `auth/ntlm.rs` tests define `unhex` beside the vectors. `straumr-test-support/src/hex.rs::from_hex_vec` already accepts their multiline form. The private version removes Unicode whitespace and slices strings by byte offsets, while the common one skips ASCII whitespace and explicitly diagnoses odd lengths. Use the shared decoder and check test code for new private hex decoders. Retain the fixture bytes.

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Hex adapters.** `unhex` in ML-KEM tests, `from_hex` in EC key tests and `hex32` in X25519 tests only forward to test support. Direct imports preserve the helper's caller location on failure. `ec/tests/ecdh.rs::be32` goes through the production P-256 integer decoder and serializer to construct external vector bytes. Use test support's exact-width decoder there to keep input conversion independent. A narrow lint can detect forwarding functions. Retain the const parameter decoder and helpers that actually construct integers.

## TST-004 - Changed process limits are not put back after a panic, and the helpers differ

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Process limit restoration differs between tests.** `tests/no_descriptors.rs::without_descriptors` restores the limit only after normal return. `tests/no_threads.rs::NoThreads` has a drop guard and checks whether the restriction took effect. Both isolate the experiment in a single-test binary, limiting the impact. The descriptor test also assumes descriptors zero through two are occupied. Use one scoped resource-limit guard with an effectiveness check and explicit handling of an unsupported host. Test restoration during a caught unwind in an isolated binary. Keep the process isolation.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`tests/no_descriptors.rs` assumes descriptors 0 through 2 are occupied and that NSS needs another one. A closed standard descriptor leaves an available slot under a limit of three. A panic skips restoration. Keep process isolation, use a restoring guard and establish the actual descriptor precondition before attributing the outcome to glibc. Test the guard on early return. A deterministic injected failure remains necessary alongside this host test.

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Family no_descriptors restores the process file limit only on normal return. Entropy uses one process-wide observer and an unbounded event vector. Wiped credentials relies on the allocator's single-test convention. Enforce process-global tests in dedicated child entry points, restore mutable limits by guard, bound event capture and have the gate check binary isolation. Test panic restoration. In dialling the resolver callback holds the receiver mutex across recv. Move the receiver out of an Option first and give the wait a bound.

## TST-005 - Heads of HTTP are read by helpers of each test

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**HTTP head readers are still local in integration tests.** `tests/dials.rs::an_origin_that_makes_room` reads a Tokio byte at a time up to the terminator. `tests/protocols.rs::head` has a blocking variant allowing clean EOF only before the first byte. `straumr-test-support/src/head.rs` has strict and partial blocking readers, neither matching both contracts. Share termination and EOF handling with explicit modes and thin async and blocking readers. Check initial EOF, partial EOF, read failure and preservation of the first body byte. A text rule can flag new terminator loops outside the helper.

## TST-006 - The same stream of numbers is written three times

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The same number stream appears three times.** The async model and `tests/soak.rs` implement the same xorshift64* step also embedded in `straumr-test-support/src/random.rs::fill`. Its public xorshift has different shifts. Extract the starred step there and keep each caller's seed handling and bit selection. Pin output sequences and guard the multiplier outside the owner with a test-source rule.

## TST-007 - Tests read the thread names of the system in several ways

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`tests/abandoned_checks.rs::threads` assumes readable Linux `/proc/self/task`, unwraps directory and entry errors and treats every failed `comm` read like a departed thread. `straumr-server/tests/concurrency.rs::workers` repeats the walk and also drops entry errors. Both reconstruct names owned by `NamedThread`. Missing procfs panics and restricted reads undercount. Put the observation in test support, distinguish vanished tasks from denied access, and report an unavailable observation through the host-dependency convention. Keep the functional assertions unconditional. Share the name rendering or check it against the production name. A path rule can confine test procfs reads to that helper.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Thread names determine whether tests exercise their subject.** `park/tests.rs::a_clock_that_panics_costs_a_pause_and_nobody_the_poller` checks for the literal straumr-poll, sleeps 20 ms and resets the panic count without asserting it was consumed. Renaming the thread can turn the test into an ordinary readiness check. `tests/runtime/moved_bodies.rs` recognizes straumr-worker too. `tests/concurrency.rs::workers` reads Linux /proc/self/task/*/comm and ignores entry and read errors. A missing procfs fails the initial unwrap, but unreadable names or a rename can produce a passing undercount. Production names are assembled by NamedThread from poll and worker. Use a role-aware test hook, acknowledge actual entry and count injected panics. Observe workers on the specific pool. If retaining a host smoke test, distinguish vanished tasks from unreadable procfs and assert a positive control first. A text rule can confine thread-name and procfs observation to that harness.

## TST-008 - Loopback names and identities are built again and again

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Loopback names and identities are rebuilt.** `conn/mod.rs::loopback` parses a literal that also appears in the RSA and P-384 helpers of `conn/tests/mod.rs`, both client test modules and the alerts, handshake, signing, authentication and records tests. The two RSA server helpers repeat key, common name, validity, SAN and DER setup. Share the name and a deterministic identity factory in `conn/tests/fixtures.rs` or a sibling accessible to all engine tests. Keep independent name bytes where the wire spelling itself is asserted and distinct identities where the test requires them. A text rule can require the fixture name outside those examples. Verify the common identity against the same reference name in both versions.

## TST-009 - Two helpers make a PEM certificate

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The two `pem()` helpers in `roots/tests.rs` and `roots/native/tests.rs` independently generate a fresh loopback certificate. One uses `to_pem` and the other repeats the certificate label in `pem_encode`. Move the fixture to one test helper, retaining fresh keys for distinct-root cases. Check that two calls produce two store entries.

## TST-010 - The dates of fixtures have several owners

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Fixture time has several owners.** Commit `75be4664` centralized validity dates. The two adapters in `src/test_dates.rs` and `tests/support/dates.rs` convert the same test-support seconds to TLS types across the unit/integration boundary. Keeping TLS types out of test support avoids a dependency back into the crate. The common instant in `test_support::now` is still written directly in `issuers.rs`, `store.rs`, `verify/tests`, `search/tests.rs`, constraint and revocation tests. `tests/pki.rs::now` chooses January 2027 instead of January 2026. Both fit the shared validity. Give ordinary checks one in-range second in test support and assert its relation to the validity endpoints. Flag repeated ordinary instants with a fixture exception for actual date cases. Keep the May 2026 OCSP check time tied to its own April-June window, currently repeated in good, revoked and delegated response builders in `revocation/ocsp_tests.rs`. A shared window fixture can enforce the ordering.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/tests.rs::wall` reads the wall clock minus a minute independently of `recent_validity`. The latter is converted to X.509 dates both here and in `tests/system.rs`. `names` draws random names, and several pure report tests generate fresh keys. Keep unique names for native cache isolation and recent dates for OS tests. Hand pure decision tests a fixed instant and deterministic fixtures. Provide a common recent validity and verification instant from one reading. Enforce ambient calls only in designated host fixtures. The fixed 2026 verification instant in `a_named_file_is_all_that_is_trusted_on_every_system` should be tied to the shared validity interval or asserted to lie within it.

## TST-011 - Fixtures of X.509 name files of another crate

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Fixture coupling and stale explanation.** `../../tests/pki.rs::pki_ps256_and_thumbprints` names a sibling crypto crate's PEM by a relative include_str path. It depends on workspace layout at compile time. Expose the fixture from one test-support owner and restrict sibling testdata includes to that owner. The OpenSSL differential test repeats issuer.pem and leaf.pem in writes and command arguments. Bind those names once in the fixture helper and exercise the invocation in the existing interop test. Its directory belongs to the test scratch helper. I found no production write into another tool's directory.

## TST-012 - Trust for system tests is set up in two ways

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/tests.rs::test_trust` and `straumr-test-support/src/machine.rs` build different relative paths to the same ed25519 refusal fixture. `tls/conn/tests/authentication.rs` also embeds it. The first two choose OS trust on Windows and macOS independently. The child-process helper and `straumr-proxy/tests/shared.rs` both set SSL_CERT_FILE and a literal colon for SSL_CERT_DIR. That separator works on the Unix tests, while the native loader uses platform splitting. Share a test fixture path and a command configurator using `join_paths`. Keep a literal-name contract test independent of production constants. Check that the child loaded only the fixture. The current machine helper checks file existence and the variable spelling.

## TST-013 - The HTTP client's TLS tests include a file of another crate

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`tls.rs` includes the sibling TLS crate's test support by relative path for system trust. This assumes the workspace layout for that test feature combination. Move the shared fixture into straumr-test-tls if dependencies permit, or one dedicated test-support owner below both consumers. Check for cross-crate source inclusions and run the relevant workspace feature combinations. The fixed validity interval in a_root and the manual signer test serves configuration-only tests. The live verification tests already use recent_validity. Keep that distinction explicit.

# Cryptography

## TST-014 - The test for a real machine can pass on a simulated one

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The real-machine assertion can see a simulated machine.** In `cipher/gcm/fused_x86.rs`, `a_long_message_takes_the_stitched_kernel_of_each_level` says the host itself must have only XMM kernels when `STRAUMR_EXPECT_XMM=1`. Its `Tier::get()` goes through `cpu.rs::host`, which already intersected detection with `STRAUMR_TEST_CPU`. On a baseline build on a wider host, setting the mask to sandybridge can satisfy the assertion. The separate compile-time checks do nothing to distinguish those hosts. Even unmasked, XMM alone identifies a kernel tier, not a CPU model. Make the manual lane reject a process mask and assert the tier from raw detection before walking any levels. Test the assertion as a predicate with synthetic wide detection and an XMM cap, without granting synthetic tokens. State exactly what it proves in the test and guide.

## TST-015 - The setting for a simulated CPU is read at several places

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The process mask has several lifetimes.** `cpu.rs::host` freezes the effective features on first use. `process_level` reads and parses the environment afresh for `levels::probe::left`, `cpu_profile_tier` and the Mac assertion. `child_level` repeats the variable name and forwards raw OS bytes. Unset means host for dispatch and Haswell for the Memcheck child. Empty and malformed values fail in the parser but can be passed to the child before validation. The different defaults are intentional. An explicit host value and an absent value must remain distinguishable. No in-tree mutation observed. Resolve a single optional validated level per process, preserve the independent hardware comparison in the probe, and derive the child setting from that option. Validate at instrument startup, including runs that never ask for a kernel. Restrict reads to the resolver and table-test absent, empty, unknown, explicit host and non-Unicode inputs.

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`memcheck.rs::launch` supplies the default string `haswell` to `cpu.rs::child_level`. The latter reads `STRAUMR_TEST_CPU` as an OS string and forwards any present value. `cpu.rs::process_level` independently names it, requires Unicode and resolves the level, defaulting to host. The different defaults are intentional. An empty value is forwarded, and non-Unicode input is rejected only by the resolving path. The Haswell default is also described in `reference/releasing.md`. Share the variable name and a fallible resolver taking a typed default, validate before launch and pass the canonical name. Test absent, empty, unknown, valid and non-Unicode inputs without mutating the process environment. Keep a distinct Memcheck default and check its release documentation.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

One smaller ownership issue is that `host()` caches the detected process mask while `probe::left` re-reads detection and the environment. Use the same immutable process snapshot for the effective mask, keeping independent detector comparisons in the detector tests. No divergence is evident under a fixed environment.

## TST-016 - The CPU level for Memcheck gives way to an inherited one

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The Memcheck default is only a fallback.** `memcheck.rs` explains why its Valgrind version stops at SHA or VAES and passes `child_level("haswell")`. An inherited alderlake or host selection replaces that fallback outright. On supporting hosts the child can therefore stop on an instruction before the intended check finishes. `CPU.md` correctly qualifies this as the default. Give this tool its own declared supported feature set and intersect the requested level with it, or refuse an incompatible explicit request before launching, naming both levels. Test all named levels against the tool policy, separately from the existing baseline-build requirement. The installed tool's actual coverage still needs a real run.

## TST-017 - Two switches take fewer values than the guide says

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The switches reject more values than the guide spells out.** `docs/test-environment.md` says only 1 enables `STRAUMR_EXPECT_XMM` and `STRAUMR_NATIVE_BUILD`. In `cpu.rs::switch`, 0 and empty both panic. Each switch is validated only if its particular x86 test runs. Keep strict parsing, document "unset or 1", and check the lane environment before filtering tests. A shared switch parser with table tests and a check of the guide's accepted values can hold this.

## TST-018 - Reports of coverage call a kernel run that could have run

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Coverage messages describe eligibility as execution.** `cpu/levels.rs::Coverage::expect` calls `report_kernel` with `can_run` before it even computes `reached`. A missing required kernel prints RUNNING then fails. A host with the SHA token but lacking other Alder Lake features can enter SHA under the intersected mask and still print SKIPPED. The assertion requires the entire named level, a different question from whether the kernel ran. Keep the requirement, report both facts and include the effective features when they differ. Test the four eligibility/entry combinations with synthetic traces. Route the two walkers' repeated level messages through one test reporter too. These are harness messages, with no reason to introduce application logging into crypto.

## TST-019 - Levels and kernels are named by text

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Kernel expectations and the registry speak different languages.** `hash/sha1.rs` and `hash/sha256.rs` independently assign SHA_LEVEL to alderlake or armv8-crypto. Many `expect` calls spell levels and kernel path suffixes by hand. Unknown levels fail, but a misspelled kernel on a permanently skipped level need never fail. The existing suffix test rejects partial path components, yet two modules can have the same final component. Share the SHA test profile, generate typed kernel identities with the entry declarations and require expectations to reference them. Keep expected assignments independent of actual dispatch. Compile-time references check spelling even on a host that cannot execute a compiled kernel.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cpu/levels.rs` uses strings for both the level and a suffix of a kernel path. `Coverage::expect` checks component boundaries, yet `simd::blocks` and `::aes_round` still identify whichever matching path entered the trace. Generate a test-only entry identity alongside each `cpu::entry!` wrapper and use an exact identity in the trace. Export named expectations from the owning module for private kernels. Generate level constants from the level rows and reserve strings for environment input and display. Treat entry, completion, and unavailability as distinct evidence. The GCM completion counters already demonstrate the extra information a test can demand.

## TST-020 - Tests at the edges of a kernel do not follow its numbers

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Boundary coverage can silently stop following tuning.** CBC's window test runs through 40 blocks and splits at 1 and 17. GCM's differential lengths include 1023-1025. Poly1305 tests name 384 and sweep through 1100. They cover the current choices, but a larger window or threshold can move outside the sweep. Add generated below/at/above and two-window-plus-tail cases alongside independent fixed vectors. Assert the selected path as well as output, following the direct ChaCha tests that already read MAX_TAIL. A test-only const-generic window can exercise several legal sizes without changing production configuration.

## TST-021 - A counter of GCM proves less than it says

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The GCM observation contract exceeds its instrumentation.** `cipher/gcm/fused_x86.rs::GcmBlocks::observe` expects all-zero completions when Tier::get returns None. In that case a no-op and a successful portable operation are indistinguishable to this counter. Even with a tier it counts fused completions, not every high-level invocation. The long-message test separately verifies the round trip, and the probe checks for a detector query. Neither makes this counter an operation count. Document the narrower evidence or instrument the AEAD boundary separately for probes. Test a no-op, one portable operation and an extra portable operation under the portable mask. Keep the existing tier-specific negative tests.

## TST-022 - What tests of the symmetric code should pin

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

* Keep the independent primitive vectors and direct kernel comparisons. Run the public AEAD mapping and unchanged-buffer cases through the level harness with keys created inside each run. Today `cipher/aead.rs` uses the active process choice, while the GCM and ChaCha Wycheproof adapters call concrete implementations. In `wycheproof/aead.rs::aead_case`, both refusal branches return before checking that the ciphertext survived. Assert preservation there as well. Retain the separate variable-nonce GCM adapter.
* Reuse the x86 GCM distinction between entering a function and completing work for stitched ChaCha and Arm GCM. Exercise zero, just below, exactly at and just above a full pass. For each available route check both the transformed extent and the public result. Keep completion observation non-panicking in the interval before rollback is armed.
* Keep literal known-answer fixtures independent of generated identity rows. Generate coverage obligations for every row, including round trips through OID lookup, and require an independent expected primitive or fixture for each. A self-round-trip alone can preserve a swapped association.
* For batching, test counts on both sides of four and eight, mixed remainders and repeated squeezes against scalar streams. For KDF boundaries, keep output untouched on rejection and preserve TLS exporter's length-before-label outcome. These are observable properties that should survive the proposed ownership changes.

## TST-023 - The test of the sieve knows the window of RSA

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**The sieve test knows the RSA search window.** `bignum/prime.rs::sieve_matches_trial_division` promises coverage through the end of a window and samples `32_400..32_768`. The end belongs to `rsa/keygen.rs::WINDOW`. Changing just that constant silently moves the end away from the test. Put the boundary case in the RSA test using the real window and the existing independent arithmetic comparison. Keep generic carry cases in bignum. A const assertion can also bind the window to the documented delta range of `TrialDivision::passes`. In the same module the test helper `is_prime` spells the sieve's exact-coverage width as 28 separately from the bound of 2^14. Derive that width from the bound and assert the power-of-two premise. Keep the independent prime count and last-prime checks.

## TST-024 - Two helpers run OpenSSL, without a limit

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Two OpenSSL runners.** `mldsa/tests.rs::openssl` and `mlkem/tests.rs::mlkem1024_openssl_both_directions` independently build a command, set its working directory, collect all output, unwrap launch errors and check status. One returns stdout and the other discards it. The failure message includes arguments and stderr but omits exit status, and launch failure loses the command. Both wait for process completion and buffer both streams without a local bound. A stalled or noisy peer can occupy the test until an outer guard intervenes or exhaust memory. Put a checked runner on the existing test-support host program, with per-call expected binary output bounds, bounded diagnostic capture, a deadline and kill/reap on expiry. Drain both streams safely. Return binary stdout only to the caller since ML-DSA key generation puts private DER there. Enforce with a scoped ban on direct peer `.output()` and helper tests for exit, timeout and excess output. Retain `test_peer` for availability policy and `Scratch` for all peer files.

## TST-025 - Tests draw from the system's randomness and cannot be repeated

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Ambient entropy in repeatable tests.** `mldsa/tests.rs` uses `OsRng` for round trips, the small-stack test and the ignored mutation sweep, even when the seed is fixed. `rsa/tests/fixtures.rs::raw_private` internally requests system salt. Its callers cannot select the source. Use the existing test DRBG or scripted draws at the test boundary, and accept an RNG or salt in the fixture. Keep explicitly named OS integration tests, including a real signing convenience-path check. A test-only owner rule can restrict direct OS draws to such cases. Production `rsa/key.rs::sign_pkcs1v15` already delegates to an injectable form.

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`jose.rs` uses `sign` and direct `OsRng` draws in tests of key suitability and signature profiles. An unavailable system source can decide those tests before the intended assertion. Use the existing deterministic test generator through `sign_with_rng` and the lower-level signing calls. Keep an explicit OS integration test such as `rng/mod.rs::os_rng_fills_and_varies` and a failing-source forwarding test. Restrict OS draws in tests to named integration cases. Production `sign` delegates to the injectable method, and production OS access already has one owner. The RNG contract assigns event reporting to higher layers.

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Reproducibility.** `../../tests/pki.rs::key` generates fresh P-256 fixtures. `pki_alternate_paths_and_mutations` draws another 1024 bytes from OsRng and reports only the byte index on a failed assertion. Neither the certificate nor the selected bit is reproducible from that report. Use deterministic fixture generation and the shared fixed stream for choices, reporting case and bit. Reserve real entropy for explicit system-source coverage. The direct OsRng arguments in CSR tests with ECDSA currently draw nothing, whereas RSA signing in `crl/tests.rs` really does ask for blinding randomness. Pass test sources explicitly. A test-only lint can catch direct OsRng use, while a failing/counting source is needed to catch indirect calls.

## TST-026 - The digests of ML-DSA fixtures are kept twice

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-DSA fixture identity and failures.** Both digest strings in `mldsa/vectors.rs` agree with `crates/straumr-crypto/testdata/SHA256SUMS`. The runtime input may come from `STRAUMR_TEST_ROOT`, so its expected digest must stay anchored in the checkout independently of that directory. Read the trusted manifest at compile time if packaged, or make the fixtures gate compare both pins by filename. Do not take an expected digest from the override. The current read error names neither resolved path nor file, and a digest mismatch prints only arrays. Include path and operation in both failures. Test missing and mismatched files using a supplied root. The shared resolver already owns empty and absent variable handling.

## TST-027 - Each part of the ML-DSA corpus reads all of it

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-DSA full corpus cost.** Each of four `full` partitions reads and hashes the same file, builds the blob index, walks all rows and fills its own ID set before filtering work by partition. The all-row count in each partition is intentional. Where tests share a process, a single immutable validated corpus can own bytes and offsets. Separate test processes require independent reads unless the fixture producer partitions the data. A partition coverage test can enforce disjoint IDs and complete counts. No timing claim follows from this reading.

## TST-028 - ML-KEM fixtures are embedded and read more than once

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**ML-KEM fixtures.** `mlkem/tests.rs` embeds the 768 OpenSSL ciphertext twice and the 1024 key-generation file both in the vector invocation and in `acvp_seed`. The latter reads two fields across file whitespace while the main test parses rows. Both key-check loops repeat verdict parsing. Define each fixture once, use one typed row reader per format and include file, record number and field in failures. Keep the independent record counts, strict trailing-field checks and external expected outputs. A duplicate-path check and malformed fixture unit cases can enforce this.

## TST-029 - One EC fixture is found by its position

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Positional EC fixtures.** `ec/parameters.rs` uses 24 as the array count, index 23 for prime256v1 and `[..23]` for unsupported curves in two tests. Split out the named positive fixture and iterate a separate slice of unsupported ones. The compiler checks the current total but cannot express the meaning of the last position. A fixture inventory check can cover every named file once.

## TST-030 - Generated tables are checked, and their generators print

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Generated tables are live duplicates.** P-256, P-384 and Edwards base tables trade checked-in data for runtime construction. The ignored generators print Rust source deliberately. `gen_table_matches_computed`, `table_and_every_signed_gather` and `base_table_matches_computed` check the data against computations. Keep those independent tests in the gate and restrict stdout exceptions to generator functions. The ignored ML-DSA mutation and exhaustive arithmetic tests also have explicit consumers in `reference/releasing.md`. I found no evidence warranting a dead-code deletion.

## TST-031 - Failed comparisons of keys print all bytes

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

I found no production environment resolution, wall-clock dependency, filesystem write, direct operator output or growing global collection in these modules. CPU dispatch and system entropy already have owner rules in `brokkr.toml`. The peer tests use test-owned scratch directories. I found no misplaced write requiring relocation. The compact public-key Debug implementations vary in whether they identify a curve, widths or a digest prefix. I found no private-key bytes in those production renderings. Public vector assertions can produce very large byte dumps on failure. For the ML-KEM vector and peer comparisons above, use a test helper that reports the case, field, lengths and first differing offset while comparing every byte. A helper test can bound the message and ensure it excludes the compared buffers.

## TST-032 - Tests of public keys do not follow the contracts

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

Reshape tests by the contract they exercise. In RSA, `tests/fixtures.rs::try_generate` is a configurable test generator with a legacy floor and arbitrary exponent. `tests/key_construction.rs` has tests named for generation that exercise this helper. Production `keygen.rs::RsaPrivateKey::try_generate` fixes the exponent and uses `GENERATION`, and has its own tests. Name the fixture operation explicitly and separate its input tests from the public generator suite. Keep small and odd fixture coverage. Pair the DER and component import expectations in one contract suite so their intentional difference is visible.

For EC, move backend comparisons from `key/tests.rs` to engine tests, retain RFC answers at the public signing boundary and keep the small synthetic retry case with signing. For ML-DSA and ML-KEM, separate independent vectors and installed-peer interop from packed-format and container tests. Keep the independent oracles independent. Generating expected encodings from the new layout would make round trips easier to pass while removing the evidence that the layout matches an external implementation.

## TST-033 - The check that private keys have no Debug sits with the curves

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

One misplaced cross-family check also deserves moving. `ec/mod.rs::secret_debug` asserts the absence of Debug on EC, ML-DSA and ML-KEM private types. Put the assertion helper at crate test scope and invoke it beside each private type or family declaration. RSA deliberately supplies a redacted Debug implementation and needs its own output contract. No curve module should have to enumerate the lattice keys.

## TST-034 - Fixtures and expectations of envelopes use the same literals

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/pkcs8/pbes2/tests.rs` and `keys/private.rs` repeatedly use 10,000 for ordinary round trips. `keys/envelope_tests.rs` already uses `Pbes2Params::MIN_ITERATIONS`. The weak fixture in `pbes2.rs` encodes 999 and consumers know 999 and 1,000. Keep one independent contract test with literal expected defaults and boundaries, including 10,000,000. Supply ordinary encryption fixtures through one minimum-cost accepted profile and derive the weak fixture from the read floor. Check the fixture's parsed reason. A narrow lint on test parameter construction can enforce the helper. Keep independent external vectors unchanged.

Similarly, the PKCS#8 attribute test spells the Ed25519 arcs and the private key tests spell PBES2 arcs despite the production table. The OID lint explicitly skips tests so they can check the table. Use names for incidental scaffolding and retain literal arcs where equality to an independent encoding is the assertion. Review is needed to distinguish those purposes.

## TST-035 - A unit test opens a path that should not exist

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`rng/mod.rs::a_failure_of_the_system_keeps_its_cause` opens `/straumr/no/such/file` and unwraps both the failure and its OS number. A readable file there fails the test. It needs only an OS error with a number. Construct one with `std::io::Error::from_raw_os_error` and compare to that platform's rendering. A text rule can forbid absolute-path probes in crypto unit tests.

## TST-036 - What was released to the world is remembered without its operation

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`memcheck.rs::RELEASED` retains two lengths per thread. `ec/memcheck.rs` reads both and `rsa/memcheck.rs` reads the last. Thread locality prevents interference between threads but a read alone cannot establish which call produced the recorded lengths. Compare the before/after measurement in `ct/barrier.rs::count_masks`. Return a scoped observation with a count and the lengths produced during that operation. Test consecutive observations including an empty one. This concerns test evidence only.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

In `memcheck.rs`, `RELEASED` is a rolling pair of counts. `ec/memcheck.rs` interprets them as r and s and `rsa/memcheck.rs` uses the last as a signature. Earlier events disappear and a count has no identity. Use a scoped test recorder with named release events and an expected sequence for the operation under observation. Retain the negative instrument controls, hidden-neighbour checks and release-build requirement. Separate the Valgrind request backend from the child-process runner. The latter currently depends on compiler closure spelling, a fixed CPU ceiling and the test harness's English success text.

## TST-037 - A new kind of key can lack tests without a failure

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

**Make coverage follow the inventories.** `keys/envelope_tests.rs` is the right home for cross-family behavior, but `samples() -> [Sample; 4]` and its test-side dispatch can stay green when a family is added. Require a fixture for every private-capable row and a public fixture for every public row. Keep independent expected encodings and refusal cases, including unsupported forms. Move PEM selection cases shared with JOSE into a matrix by selection mode, retain JOSE-specific suitability tests, and keep OpenSSL interop separate from dispatch tests. Preserve independent DRBG reference code and OID arc vectors. Deriving expected bytes from the registry being tested would defeat their purpose.

# TLS and certificates

## TST-038 - A shared pump can end without a completed handshake

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**A shared pump exists but progress and success have diverged.** `tests/pair.rs::try_drive_pair` requires both endpoints complete and quiet and panics on exhaustion. `conn/tests/mod.rs::pump12_with` returns `Ok(())` both on silence with no completion check and after exhausting 16 rounds. Several helpers assert `!is_handshaking()`, which `conn/engine.rs` explicitly distinguishes from completion after an early end. Some callers also exchange data, so these observations alone do not establish a false pass. Extend the shared pump with a flight callback, named direction and separate outcomes for completion, rejection and stall. Require positive completion in success helpers. Exercise a deliberately idle incomplete endpoint and a nonquiescing one to enforce both failure cases.

## TST-039 - Tests that wait for one side drop the error of the other

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Error-side tests discard evidence.** Two loops in `conn/tests/client_auth.rs` drop the client processing result while waiting for a server error. One subsequently unwraps an optional server error. `conn/tests/negotiation.rs` instead unwraps client processing and handles the server result. A client failure can thus present as a missing server result in the first tests. Generalize the existing two-sided `tests/pair.rs::Outcome` to engine endpoints, retain the first error per side and distinguish the expected returned alert from an earlier local failure. Require an explicit expected side. A test-only text rule can flag dropped packet-processing results with a documented exception for deliberate discard.

## TST-040 - The number of rounds has several owners

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Round guards have multiple owners.** `Endpoint::ROUNDS` defaults to 16 and the facade chooses 64, but `try_drive_pair` consults the client alone. `drive_until_client_error` hardcodes 16, `run` hardcodes 64, and local loops in `conn/tests/{client_auth,negotiation,records}.rs` use 16. `key_shares.rs::meet` has 8 with special step instrumentation. Choose a budget from both endpoints, allow a named override for a test of flight counts, and use the same step runner for observation and mutation. Exercise mixed endpoint types in both orders. A narrow lint for packet-driving loops outside the shared helper is feasible, with exceptions for tests of individual transitions.

## TST-041 - Some literals are a contract and others are setup

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Some test literals are useful independent contracts, others are setup.** `conn/tests/conformance.rs` pins 64/65 certificates, 32 empty records and 1024 quiet events, including the expression 1024 minus 32. The test named `chain_limit_matches_path_builder` compares to a literal, never to the path builder's value. `crypto/aead.rs` pins 23,726,566 and also uses it to position a test writer. `conn/tests/key_update.rs` instead derives its run size from the owner. Keep explicit contract assertions and independent wire fixtures. Derive setup and neighboring cases from the relevant bound, including `pki::MAX_CERTIFICATE_ENTRIES`, and check the relationship to the path budget directly. Tests can enforce equality. A blanket ban on test literals would lose independent evidence.

## TST-042 - The room for ALPN is computed again in a test

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**The ALPN reserve has a second formula.** `tests/negotiation.rs::a_hello_has_room_for_every_accepted_alpn_list` subtracts the cookie allowance and a literal 8 KiB from the u16 maximum just as `limits.rs::MAX_ALPN_BYTES` does. The test uses the result to construct input, and explicitly leaves the cookie out. Its remainder minus one also assumes a particular shape of the limit. Use the owner to size the fixture, partition into valid names even at remainders zero and one, and independently assert the published value if it is a contract. Exercise a retry with the largest supported cookie, longest name and largest supported share offer together. Check the encoded length against the actual outer limits. `tls-limits-owner` skips tests and misses inline arithmetic. A narrow check for the reserve computation outside limits would work.

## TST-043 - The tests of the engines are not arranged by what they show

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Use tests at the seam they specify.** Keep codec shape and first-fault tests next to the codec, independent vectors beside crypto, and role-pair tests for externally visible behavior. Group selection cases now split among `peek.rs`, `connection/opening_tests.rs`, `conn/tests/retry.rs` and role-local tests by the decision they exercise. Feed one corpus through applicable one-shot, incremental, pinned and spanning paths with explicit expected differences. Compare consumed bytes, alert output, reported version and queued data as well as errors. Keep independent expected values for wire layouts and signatures. Tests using `conn/engine/hooks.rs::handle_handshake_for_test` exercise a step directly and cannot establish framing, budget or alert behavior. Keep fixtures for intentionally impossible keys and messages separate from production constructors. The existing phase, signing, records, key-update, exporter and OpenSSL tests give useful independent observations for the rewrites.

## TST-044 - Hostile fixtures and tests of configuration need boundaries

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

Keep selector transition and same-read ownership tests in `connection/opening_tests.rs`. Group the message-format cases in its submodule with the shared hello decoder, running the same wire cases through pinned and spanning connections. Keep device cancellation and unwinding in `connection/signer_tests.rs`, especially the panicking destructor cases. Put identity suitability, request planning and the effective offer matrix beside the compiler. Retain end-to-end tests in `tls/tests/configs.rs`, `signing.rs` and `versions.rs` as checks on what the peer sees. Restrict hostile identities, widened policies and unchecked staples to explicit test constructors at the boundary they intend to bypass.

## TST-045 - Several PKI tests own the numbers that they test

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Several tests still own the numbers they exercise.** `mod.rs::peer_pool_bounds_are_inclusive` specifies 64, 128 KiB and an implicit 512 KiB as four full entries. `policy.rs::policy_extension_entry_caps` repeats 256 and 257 in construction, slices and assertions. `revocation/tests.rs::crl_verification_budget_is_bounded_but_not_tight` splits at 32 and ends at 64. Its second expectation also depends on the signature spent on the chain. All are consistent with today's settings. The CRL test can stay green over a range of budgets. Build exact and one-over inputs from the limits, allowing a partial final entry for aggregate bytes and accounting explicitly for prior work. Follow `depth_limit_reserves_space_for_leaf_and_allows_shorter_paths`. Keep independent values in the checked guide to catch accidental retuning. The trust lint skips tests. A fixture API plus a targeted check on these boundary tests is feasible. The independent policy tree model and its enumeration sizes should stay independent.

## TST-046 - Fixtures of the path tests fix a policy that is not the default

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

One low-cost cleanup is to retire the test-only `Verifier::new` policy shortcut and `identity::verify_hostname` string adapter in favor of fixtures building the actual request. The former fixes issuer policy to accept P-256 even if the production default changes. The latter turns reference parsing and SAN reading into the same unspecified malformed-certificate error. Keep isolated matcher tests for wildcard and suffix behavior, including both public-suffix feature configurations. These helpers currently make it too easy for a test to exercise a different contract from its caller.

## TST-047 - PKI tests are not arranged by contract

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

**Organize tests around contracts.** Retain the independent policy tree and generated comparisons in a dedicated policy test module. Move the depth and alternative-path cases currently in `policy.rs` to traversal tests and the extension entry-cap cases to decoding tests. Share small graph fixtures across `verify/tests/anchors.rs`, `issuers.rs`, `search/tests.rs` and `system/tests/supplied_roots.rs`. Keep the independent OpenSSL and Limbo consumers in the integration suite. Extend the selected-path comparisons to cover first versus later staple positions, platform-only intermediates, exact versus issuing grants, and limit precedence. Compare the same fixed path only where contracts coincide. A search may find a different valid route, and machine trust has a different OCSP contract. Keep tests for these differences alongside the shared cases.

## TST-048 - The Limbo corpus is not checked against its digest

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**The Limbo pin is prose only in the runner.** `docs/test-environment.md` specifies a revision and SHA-256. `tests/limbo.rs::compare_limbo` reads the selected file directly into JSON without checking that digest. It checks known disagreements, special ML-DSA cases and loader refusals in both directions, but losing an ordinary agreeing case need not affect any of those. Put the pin in a manifest, check bytes before parsing, and verify documentation against the manifest. Require unique case IDs. Keep a separately labeled mode for surveying other revisions.

## TST-049 - The Limbo comparison depends on the date and guesses at fields

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Limbo depends on the machine and on permissive field interpretation.** `validate` reads SystemTime per case without a string validation time, even for a mistyped value. A pre-epoch time panics and a later date can change the answer for the same corpus. Explicit timestamps use the first 19 bytes and a suffix check. Every non-SERVER kind goes down the client path and every non-SUCCESS expectation counts as failure. Deserialize closed enums and optional typed timestamps and reject unsupported cases with their IDs. For reproducible evidence record a reference instant for cases that ask for current time, expose a live mode if desired and sample once per run. Test missing, malformed and unknown fields separately.

## TST-050 - A failure of the harness can pass for a refusal

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**The comparison can count a harness failure as a negative verdict.** `limbo.rs::bad` substitutes Malformed(None) for peer PEM decoding, name conversion, leaf rereading and client mail expectations. The separate loader ledger covers roots and CRLs only. `REFUSED` also depends on Debug strings except for selected OIDs. Keep phase, input index and typed cause in the result, explicitly ledger expected input failures, and fail on unexpected harness errors even when rejection was expected. Use stable reason fields in the ledger. Similarly `tests/pki.rs::pki_openssl_differential` equates any unsuccessful OpenSSL exit with expected rejection on negative rows. Check for a completed verification diagnostic, distinguish process failure and name each row. Test the classifier with captured success, ordinary refusal and tool-error output. The two verifiers already use the same instant via `-attime`.

## TST-051 - Tests against public hosts have no limit on the whole

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Public peer tests disagree on what ten seconds buys.** In `tests/pki.rs`, `pki_public_hosts` uses blocking connect to port 443 before wrapping the socket. `survey` sets ten seconds anew per resolved address. Both set the same literal on `Peer`, which documents a timeout per read and write. Neither bounds resolution or the whole visit. The fixed public cases duplicate host as verification name except where deliberately testing a mismatch. Use a common public-peer helper with a total deadline, bounded resolution, explicit port and optional name override. Keep survey pacing separate from that deadline. Test the helper against scripted resolution and a manual clock. The public Internet tests are ignored and live by design.

## TST-052 - The survey of hosts reads, dials and prints without checks

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

- **The survey validates after contacting the host.** It splits the last colon itself, resolves and connects, optionally speaks SMTP, then builds the TLS configuration. A bracketed IPv6 socket address retains brackets in the reference name, which `ReferenceName::parse` explicitly does not take. A bad list entry or configuration becomes a printed failure and the survey continues. Parse and validate the whole list upfront into host, port and protocol, build the configs before network activity and distinguish input errors from peer outcomes. Test IPv6, missing ports, whitespace and invalid groups. `straumr-test-support` already owns environment selection. Keep that single reader.
- **The survey has no input or reply size policy.** It reads the entire host file, then SMTP `reply` uses an unlimited String per line and loops without a total reply bound. The per-read timeout does not bound a conversation making progress. It accepts any matching code prefix as a continuation unless the fourth byte is space. Use bounded lines, a total reply allowance and deadline, explicit terminal and continuation syntax and phase-specific errors. Test with an in-memory reader and fixture limits. A bounded parsed list can still be validated before connecting. The one-second sleep also runs after the last entry. Pace between visits only and check the number of waits with a fake scheduler.
- **Survey output is ad hoc and identifies its inputs.** The ignored tests print raw entries, Debug of I/O errors and acceptance details to stderr. A private survey list therefore appears in captured output. The refusal branch prints only the certificate position and omits the OCSP entry. `pki_public_hosts` prints issuer Debug, which lists attribute OIDs through `NameAttribute`, so it cannot identify the issuer by name. Use one test report formatter with case IDs, escaped opt-in host display, both positions and the error-chain printer. Test output with control characters and a private host sentinel. Keep intentional test output separate from production events.

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Ignored survey.** In `../../tests/pki.rs::survey`, test support resolves the list path. Address parsing, the ten-second per-address connect allowance, socket limit and one-second pacing live in the loop's helpers. Entries are interpreted as the survey runs. A bad later entry is discovered after earlier network calls. The SMTP reply loop uses read_line into a growing String and has no total line or byte count. Give the survey a prevalidated target list, explicit pacing and per-target budget, and a bounded reply reader. Test parsing without networking and use a local scripted peer for completion and limits. Its eprintln output includes the raw entry and on some failures both Display and Debug. This is an explicit test report, outside the production diagnostic facade. Use one escaped target formatter and one rendering of causes, with snapshot tests. Keep live surveys opt-in.

## TST-053 - Tests of X.509 should cross the views

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Keep tests around contracts.** `structure_tests.rs` already exercises common framing across containers. Keep those independent wire cases, the raw CSR attribute tests, OCSP issuer-hash vectors, SCT millisecond and duplicate-log tests, and mixed ML-DSA issuance. Move codec cases beside their families. Add a cross-view suite covering partial inspection, structural checks, strict reading, local issuance and external assembly with explicit expected differences. Include simultaneous list faults, multiple CNs, unknown and partially understood critical values, and multiple responder candidates with exhausted work. Test reported failure stages as well as acceptance. Keep independent expected values even where the registry generates exhaustive dispatch. A round trip through two consumers of the same declaration cannot check the declaration itself.

## TST-054 - Tests of the key log print secrets and check too little

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`tls/conn/tests/keylog.rs` includes whole lines, the full log and both secrets in failure messages. Equality assertions also print operands. These are loopback test secrets. The production sink deliberately emits only error kinds. Use a test comparator that reports label, side, lengths and mismatch position only. Test its panic text against markers. The TLS 1.3 test checks that expected labels occur twice but allows additional labels and compares only secret values, without checking that both client randoms agree. Assert the exact label set, client random and encoded widths. Retain independent expected NSS spellings as format evidence. Remove the stale `Arc::try_unwrap` comment, since both tests use the guard.

## TST-055 - A unit test loads the roots of the machine

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`roots/tests.rs::configured_has_roots_or_fails` reads actual environment and files with native roots enabled and accepts either outcome. Only `native_bundle` is ignored. The gate can therefore touch arbitrary host paths while gaining little coverage of the feature combination. Test the union with injected source plans and require an isolated process for the environment entry point. Extend `test-trust-owner` to cover native and configured constructors. The ignored test's eprintln is test-only and can become assertion context.

## TST-056 - System and ureq tests have limits of different kinds

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`tests/system.rs` uses six times `patience()` for sockets and a fixed 60 seconds for ureq. These agree only at the default ten seconds. `Peer::accept` and `Peer::connect` apply the passed limit after the blocking accept or connect. The ureq projects harness already uses `accept_within`. Share one system-peer budget, use bounded setup and test with a nondefault patience. The system tests bind IPv4 but several URLs resolve localhost through the host resolver. Supply an IPv4 loopback resolver for tests about trust and leave host resolution to explicit resolver tests.

## TST-057 - Two ureq tests measure real time

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`tests/ureq_projects/proxies.rs::ureq_has_one_limit_for_the_proxy_and_the_server_behind_it` sleeps 800 ms against 1600 ms and asserts wall time below their sum. The global limit inherited from `config()` is patience, so one second of valid configured patience changes which timeout wins. `ureq_projects_transport_timeouts` also sleeps twice a 250 ms deadline. Use the existing measured connection details for arithmetic, derive the global guard from the tested interval and keep a bounded real-clock integration test where ureq owns the clock. A lint can require marked real-time exceptions. Scheduler delay cannot be ruled out mechanically.

## TST-058 - Tests of the connector build chains that nobody ships

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`tests/ureq_projects.rs::agent`, `tests/system.rs::http::get` and the public agent assemble different chains. The first omits SOCKS and the named wrappers, the second uses TCP alone. Custom-chain tests are valuable, but tests intended to cover the shipped agent should call it. Name the custom fixtures for the missing stages and check both paths for the documented lookup and dial distinction. Keep the ignored public-host test separate from local trust tests, since its two domains, internet access and HTML assumption are host dependencies.

## TST-059 - Waits of the stream tests measure the scheduler

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

* `src/stream/tests/sides/handshake.rs::finish` loops 10,000 times with a 1 ms sleep outside the shared patience setting. `a_server_that_goes_on_is_held_back_until_the_client_has_signed` takes 50 unchanged observations after half the threshold as evidence of backpressure. A delayed verifier can satisfy that condition. Use wake-driven polling with `patience()` and signal the exact no-more-room transition. Keep the bound on bytes and verify the pending read count is stable across controlled polls. A lint can flag sleeps in bounded test loops even with a real-time marker.
* `crew.rs::a_reserved_thread_outlasts_its_time_and_an_idle_one_ends` spins up to five times 20 ms and sleeps three times 20 ms. The worker can still be unscheduled when the sleep ends. Inject the idle timeout notification and acknowledge the retirement decision before giving the reserved hand work. Keep a separate real `recv_timeout` smoke test guarded by shared patience.
* `Checks::take` reads `Instant::now` while holding the load lock. `Refusals::add` already accepts an instant, but the event test asserts it ran in under a minute. Pass an instant into the accounting operation, sampling outside the lock if a caller clock is used. Test the emitted events at the exact boundary with synthetic time. Preserve monotonic accounting if samples arrive out of order.

## TST-060 - A test of error codes takes every system but Linux for one

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`src/stream/failure.rs::a_code_is_repeated_and_survives_a_conversion` assumes Unix timeout errno 110 on Linux and 60 everywhere else. On a target with a different mapping it tests the wrong error. The value 104 called reset is only tested for round-trip identity. Use the existing Unix `rustix::io::Errno` constants for named cases and label arbitrary round-trip codes as such. Assert the initial kind and retain raw-code checks in platform CI.

## TST-061 - Tests bind a port that they do not need

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`tests/drivers.rs::local` binds IPv4 loopback even when the listener is immediately discarded, including `drivers_reject_bad_name_and_dates` and `drivers_tamper`, which drive two connections in memory. A host without permission to bind fails those tests before reaching TLS. Separate identity and configuration from listener construction. Require socket tests to request the listener explicitly. A source check can catch a discarded listener from the old tuple.

## TST-062 - A test of dates could pass for a wrong name

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

The date test uses 2023, 2030 and 2050 against `support::identity`, which uses shared validity. It checks only for some certificate error, so a validity change could let a date failure stand in for the bad name. Derive times from `VALID_FROM`, `VALID_UNTIL` and `EXPIRED` and assert the specific reason for every row. This extends the shared-date work in 75be4664.

## TST-063 - Manual tests repeat their host and settings

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

The ignored `public_versions` repeats example.com in the server name, endpoint, Host field and printed status. `tests/drivers/http.rs::public_https` repeats the URL. Both depend on external service behavior. Keep the explicit opt-in and derive all representations from one fixture. The printed line belongs to a manual test, and can be derived from the observed result or removed. The ureq test's `check_timeout` and `agent` also spell out the same 8 s, 500 ms and 2 s. Pass one test settings value to both and check what the transport actually received.

## TST-064 - Two tests of key updates leave room for several answers

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

The blocking and async key-update backlog tests use a slack of 64 bytes in `tests.rs` and `tests/sides.rs`. This permits multiple small answers under the byte threshold. Capture the size after one answer and assert no further growth under the same transport conditions. Keep the peer's update count as an independent check.

## TST-065 - The stream tests should run the same events through both drivers

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream/tests.rs` combines the Pipe transport, signer and verifier fixtures, blocking behavior and general state tests. Async handshake tests sit under `tests/sides/handshake.rs` even when they never involve split tasks. Move shared scripted transport and device fixtures into test support within the module. Organize scenarios by handshake, acceptance and drainage, close and handoff, loss, and executor behavior. Run the shared event sequences against both adapters with explicit expected differences. Keep real runtime integration in `tests/drivers*` and process-global admission isolation in `tests/abandoned_checks.rs`.

The most useful additions would be a handoff partway through quiet accounting, a local closure versus a transport BrokenPipe versus a replayed panic in diagnostics, simultaneous peer input and signer failure through both execution paths, and transfer with unread plaintext and a peer close. Preserve the existing tests of zero room, first failure, abandoned outcomes, interrupted polls and cross-task wakes. A shared test can verify the externally visible order while exhaustive internal types enforce coverage of new cases.

# Time, base and diagnostics

## TST-066 - Some timing tests can miss the event that they are about

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

- `system.rs` uses a 5 ms gap between constructing a sleep and asserting its first poll is pending in the panic and nested-wake tests. Descheduling can make that first poll ready. The refusal tests also assume a first poll before half the cooldown elapses. The startup race sleeps for four short intervals and may never exercise the intended ordering. The helper leaks a separate timer service and detached waiting thread for each successful test instance until process exit.
- `socket.rs::meanwhile` sleeps 50 ms without proving the waiter entered poll. The shutdown and exchange tests can pass when shutdown or data came first. Several joins and unlimited waits have no local hang guard. The two Unix shutdown checks use literal 20 s limits. The takeover test compares requested 40/80 ms kernel options to readback, so a host rounding to coarser ticks can fail a correct snapshot.
- `unix.rs::full` treats the first pending write as a full socket and asserts a look was armed, although `written` deliberately skips that when Tokio's cooperative budget is exhausted. `a_wait_looks_now_and_then` counts polls under a real timeout, whose final poll can supply the second observation even if no look woke the task. Other tests correctly place the write in a separate task. The HTTP async-io tests repeat much of the fill, shutdown and byte-accounting fixture.
- `system.rs::the_system_clock_knows_the_date` requires the machine to be past 2020. That neither verifies the conversion near the epoch nor covers the documented unavailable result.

Use registration barriers, a controllable keeper and sample timer, and wake-counting guards independent of the future under test. Give private test keepers a stop and join path. Compare takeover against actual pre-wrap readback. Share the socket scenario table across reactor adapters while keeping Tokio budget cases specific. Test epoch conversion as a pure function and keep a host smoke check relative to bracketing system readings. Enforce with the existing sleep and timeout lints plus explicit checks on the number of observed wakes. No lint can establish that the kernel had actually parked a thread.

## TST-067 - Tests of time should follow the contracts

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

The first additional cases I would require are a deferred last read with no empty observation, two transports cut in one direction with the earlier error returned, equal ends carrying different marks within and across exchange steps, and a discarded loss whose destructor speaks inside an enclosing poll. Include a compile-fail check that a read plan cannot produce a room error. Keep the existing full-range finite-time, no-clock-read-when-off, pause-at-expiry, nested scope, and stopped-process cases as independent oracles. These are proposed checks only.

## TST-068 - A test asks for more than an allocator promises

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**A test checks allocator behavior beyond the encoding result.** B/base64.rs `another_implementation_writes_the_same` requires String capacity to equal length. The implementation asks for that much capacity. The allocation contract permits more. Check encoded length and content there and use a separate allocation-count check if no growth is the real requirement. This avoids a false failure on an allocator or library that rounds up.

# HTTP

## TST-069 - Suites for the server vanish without the client feature

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

Cargo.toml has no default features. `tests/linearity.rs`, `tests/head_only.rs` and `tests/prop_httparse.rs` each gate the entire suite on client despite using the server surface. The workspace gate enables client, which can mask the omission. Remove those gates and follow the per-test pattern in `tests/upgrade.rs` for mixed suites. Require the three named server tests to be discovered in a default-feature test inventory. A successful build of an empty test binary cannot enforce that.

The linearity test compares header results and checks there are over 200. Its assertions would also pass for repeated full rescanning. Keep it as a split-equivalence test and measure work with a test-only examined-byte counter if it is to guarantee linearity. A deterministic bound across sizes and splits is enforceable without wall time.

## TST-070 - Tests of heads compare printed text

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`tests/head_only.rs::after` compares formatted poll results and persistence. Redacted events can display alike when their data differ. `tests/prop_stateless.rs::request_facts` and response_facts build positional strings from many accessors, including raw bytes. The latter comparisons depend on formatting choices even where the values are available. Use owned comparable observations with named fields and explicit event variants. Keep formatting assertions in redaction and error-text tests. Exhaustive conversion forces a decision on new event variants.

## TST-071 - The reference parser is independent, and its numbers are compared in one direction

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`tests/common/reference.rs` deliberately duplicates the body default, field count, digit count, forbidden trailer vocabulary and grammar. The differential tests and fuzz targets share this file. Calling production parsing functions from the oracle would defeat the comparison. The current defaults agree. `tests/trailers.rs` enumerates the reference list against both writers and the reader. That direction alone cannot catch every new production-only exclusion.

Keep the oracle independent. In a separate test compare MAX_BODY and MAX_FIELDS to the actual default getters for both heads and trailers. Exercise the digit boundary on each implementation. Check the forbidden list in both directions through a test-only inventory of the production union. Keep explicit contract examples in `limits/tests.rs` and `tests/rfc_cases.rs` where a changed default should fail. Derive ordinary near-limit fixture sizes from getters where the number is incidental, such as the near-16-KiB head in `tests/prop_roundtrip.rs`.

## TST-072 - Two differential suites have copies of one harness

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`tests/prop_httparse.rs` and `tests/prop_httparse_response.rs` repeat trim_trailing_ows, the edit operation generator with the same 3-to-1 sampling choice, mutate and the 8192-case budget. The line shapes and allowed disagreements do differ. Move the common machinery into a test module parameterized by the side's corpus. Keep the two verdicts explicit. Share a named case profile across the other 8192-case suites only if their budgets are meant to change together. Test the common edits with fixed inputs. A duplicate-definition lint can enforce the module boundary.

`tests/common/mod.rs` allows dead_code across the module tree because different integration binaries and fuzz targets consume subsets. That also hides a helper once its last consumer goes away. Compile one combined consumer with dead-code checking or split the harness by consumer and narrow allowances. Check fuzz imports before deleting anything. The blanket allowance alone proves no individual helper dead.

## TST-073 - Decisions of HTTP/1.1 to test at their boundaries

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

* Keep the independently written grammar oracle in `tests/common/reference.rs`, split-input properties, allocation checks, linearity tests and external parser comparisons independent of production registries. They test different things from completeness of a closed classification.
* Move the protocol comparison examples from `parse/interpret.rs` beside the offer relation. Use one matrix with explicit send and receive expectations for bare, versioned, mixed-case, multiple and deprecated products. Run the same advertisement cases through borrowed, owned, prepared and removed-field response paths, including bare 426.
* Add QUERY to the method policy cases and compare the exact Method semantics with the projection. Test zero-length defaults through all three producers. Keep explicit-zero and absent inputs separate. For persistence, vary direct and absolute GET as well as CONNECT across stateless, incremental and queued parsing, including HTTP/1.0 proxy keep-alive.
* Extend the structural corruption cases in `raw/tests.rs` with valid-layout edits that change semantics. Verify imports recompute facts and immutable pooled copies remain allocation-reusable. Test the upgrade scanner's ownership boundary independently from its existing shorter-buffer, changing-budget and re-interpretation cases.
* Keep `tests/pipelining_reuse.rs`, `tests/interim.rs`, `tests/trailers.rs` and `tests/adversarial/early_responses.rs` as externally observable exchange tests. Add transition cases for a last payload byte before end notification, pending trailer release, an early final response during upload and an error reply still streaming. Check events, progress, untouched output on refusal, residual input and reuse together. A shared state representation should remove impossible combinations without hiding any of those observable distinctions.

## TST-074 - Drivers of the HTTP/2 tests end in different ways

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Test drivers disagree on how to finish.** `conn/client/tests.rs::pump` stops after 64 passes and returns the accumulated events even if the last pass still moved bytes. Its `headers` helper and `client` ignore the number fed. `conn/server/tests.rs::run_chunked` advances by the accepted count, but has no no-progress failure if input remains and polling returns nothing. Consolidate delivery and progress accounting. Require either full consumption or an explicit expected terminal outcome. Fail on exhaustion with pending lengths and states. Exercise a transfer larger than a feed buffer and a deliberately small pass budget. Scope the server tests' module-wide `allow(unused_results)` to chaining helpers or make those return unit where chaining is unnecessary.

## TST-075 - HTTP/2 fixtures repeat the initial values

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Fixture setup repeats initial values outside the lint.** The server test client, client test helpers, response tests and field mapping tests repeatedly construct 4096-byte codecs and 16,384-byte initial frames. Multiple helpers use `1 << 24` to request the widest frame, which the writer clamps to 16,777,215. `sid` is repeated in frame, outgoing, client and server tests. Share ordinary wire helpers and use the frame constants. Keep deliberate malformed cases, RFC vectors and independent default assertions literal. The existing `http2-initial-values-owner` skips tests. A fixture-specific rule can enforce constructor use without making protocol oracles self-referential.

## TST-076 - A fixture always refuses with 431

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The server refusal fixture always chooses 431.** `conn/server/tests.rs::run_refusing` passes only stream and end state to `refuse`, discarding the oversized reason for this decision. The helper always sends `REQUEST_HEADER_FIELDS_TOO_LARGE`. The production contract also includes 414. Use the stored reason's status or name this as a deliberately fixed budget fixture. Assert the emitted status for both causes in the shared helper's tests. This is a fixture discrepancy, not an observed production response.

## TST-077 - Some repeated values of HTTP/2 are evidence and should stay

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Some redundant values serve as independent evidence.** `documented_config_defaults`, the setter range test, the manual tables in `docs/timeouts-and-errors.md`, prose in `docs/security.md` and public rustdoc all repeat defaults. Wire examples and the HPACK RFC vectors need an external expected answer. Keep these independent of implementation constants. The Rust tests pin numerical behavior, but `documented_config_defaults` itself never reads the manual. Check the published table against an emitted configuration inventory in the gate and link prose to that table. The web server deliberately overrides output to twice its own `OUTPUT`, while the client uses the core default. Preserve those separate owners and test the effective values at the adapter boundary.

## TST-078 - HTTP/2 tests should follow contracts

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

The client and server test roots each own a peer harness and cover much more than their role. The outgoing suite builds another pair of fixtures, sometimes using the production Section to construct its input. Extract shared wire capture, fragmentation, partial drain and event recording fixtures. Keep independent raw-wire fixtures and RFC vectors alongside round trips. Organize the shared contracts around stream transitions, frame classification, settings sequences, refusal accounting, output retirement, and field projection. Keep role-specific suites for admission, interim responses, extended CONNECT and forwarding.

Most useful additions would be a table of terminal transitions asserting code, event sequence, retained credit, slot ownership and response evidence together, paired trailer precedence cases, response preparation across different stream methods, and boundary tests distinguishing queued from consumed probe positions. Preserve the existing differential HTTP/1 response test, the HPACK long-name and oversize synchronization cases, and tests for reverse retirement, settings extrema and tunnel half-close. Agreement tests remain useful external checks after the duplicated production decisions are gone.

## TST-079 - Session tests use durations that are equal by chance

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Test defaults.** `session/tests.rs` uses default settings but spells out HEAD 120, IDLE 30 and PING 10 in seconds. Deadline, shutdown and dispatch tests also use IDLE for the independent ping interval, currently 30. Upload tests advance one second for continue. These agree today. Pass the actual durations from the harness, or explicitly install independent fixture times. Use distinct idle and ping intervals and subsecond values. `session/http2.rs::a_ping_deadline_is_never_in_the_past` already reads its configuration.

## TST-080 - HTTP/2 session tests repeat budgets and frame values

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**HTTP/2 test numbers.** `session/http2.rs` expects retirement at 201 and 1,000 pings to exceed unread answers including the SETTINGS acknowledgement. `session/tests/retirement.rs` repeats index 200. Read `get_reset_budget` and `get_max_unread_answers` from the effective core config. Keep independent default assertions in the core. Helpers repeatedly pass 16,384, 4,096 and 65,535 where frame constants already exist. Extend `http2-initial-values-owner`, which skips tests, to helper arguments. Preserve independent literal wire vectors for protocol checks. Share the identical PING in failures and uploads and the existing SETTINGS fixture where retirement repeats it.

## TST-081 - The session fixture has two numbers for one connection

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Test identity and settings.** `wired(h2)` calls `connection()` inside `h2`, again for `Entry::open`, then claims a separately numbered slot. Production uses the slot ID throughout. The fixture also allows closures to change only the engine config while the session retains the original settings, as in the small read-ahead tests. Claim the slot first and pass one settings object and identity to the engine and session. Assert GOAWAY, progress and retirement name the same connection. This is a current discrepancy.

## TST-082 - A property of the decoder tests its own cap

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**A property tests its own cap.** `decode::tests::arbitrary_codings_are_bounded` wraps the reader in `.take(4096)`, discards the result and asserts at most 4096 bytes. That assertion survives removing the production wire check. It still exercises decoding for panics. Keep a safety cap but instrument input consumption, assert the exact wire-limit result when reached, and exercise the real decoded budget with generated valid expanding data. Iterate the advertised coding set in generic properties. Keep independent known vectors per codec.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`decode::tests::arbitrary_codings_are_bounded` wraps the reader in `take(4096)`, ignores the outcome and asserts at most 4096 bytes. That bound follows from the test adapter even if wire accounting disappears. It still exercises decoder execution. Add a counted input and assert the wire limit plus one probe, the typed failure when crossed, and the delivered limit through the real response budget. Retain the complete-stream, split-input, gzip envelope and sticky response failure tests.

## TST-083 - What tests of the session should tell apart

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

* Keep the scripted duplex and manual time in `session/tests.rs`. Replace the four-position interruption arrays and numeric selectors with named read, write, flush and close operations. Retain the deadline, loss and shutdown suites as tests of observed ordering. Move the white-box stage and offer tests alongside admission, and the departed-output tests alongside evidence.
* Exercise preparation through both adapters with supplied empty bytes, verified empty streams, known positive and unknown streams. Check redirect and stale replay separately. Combine an overdue Expect with a pending read or zero H2 window, then a final response. Existing upload, exchange and driver body tests supply the relevant pieces.
* Test the same opening stamp before, equal to and after a loss through checkout, offer and finished-dial handover. Test that two route tables with the same numeric waiter ID cannot spend each other's offers.

Keep the reentrant wake and long handoff tests in `offload.rs`. Add producer disappearance with a live waiter and cancellation during permit handoff. The observable facts are completion, permit availability and wake order.

## TST-084 - Tests of the client wait out real time

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Tests still spend real timeout budgets.** `tests/dials.rs::a_dial_that_is_given_up` waits 50 ms on an unreleased semaphore and accepts either presence or absence of a timeout event. `tests/replay.rs::a_second_attempt_that_fails_is_the_last` gives a silent response 50 ms of head time on real sockets, including the first pooled attempt. Move the semaphore case to a manual clock and arrange both completion orders separately. In replay, advance only after the second peer confirms receipt of its head. Keep real-time hang guards from test support. A text check can flag short literal waits for review, but cannot prove a peer reached the intended point.

## TST-085 - Tests of the client are arranged by files

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Test domain transitions independently of file layout.** The 1,596-line pool test module covers path learning, scheduling, eviction, runtime isolation and hostile wake/drop behavior. Split by those contracts. The dial Scene manually constructs Connecting and Hop just to drive acquisition. Give it an acquisition harness independent of request history. Move the probed-reader replay case from body_tests alongside replay and pair it with a preserved-method redirect. Retain the end-to-end peers in `tests/replay.rs` and `tests/driver`, especially the tests of evidence after redirects and shared failures. `client/defaults.rs` exhaustively destructures fields, which is valuable, but parses source layout and manually renders the defaults. Keep the consumer-facing consistency check separate from a typed setting inventory. A field added to the inventory should require a unit, validation choice and public name.

## TST-086 - A TLS peer of a test never ends

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`tls.rs::issuers_are_judged_by_the_client_policy_alone` discards the thread handle and loops over `listener.incoming().flatten()` forever. The moved listener has no shutdown signal. It continues accepting after the five cases, skips accept errors, and drops all handshake outcomes. Persistent accept errors can spin. Use a test-support peer server with a stop guard, bound accepts to the case table, distinguish expected handshake refusals and join. Check completed case count and termination even on early exit. A lint can catch dropped spawn handles and flattened incoming iterators.

## TST-087 - The guard of the reactor test cannot be disarmed

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`tests/reactor.rs` deliberately isolates an unbounded reactor wait. Its separate watchdog sleeps 60 seconds repeatedly, prints two lines, exits the process with 1 and never disarms. Preserve the independent thread and lack of reactor timers. Add a progress-aware test-support guard with shared patience, one diagnostic including phase and round, and explicit disarm and join. Test it with a process-isolated stalled case and a successful short case. Production diagnostics cannot be a dependency for reporting a stalled reactor. The peer drain loop treats every read error as EOF. Accept expected disconnects explicitly and surface others via the joined peer.

## TST-088 - Two socket tests wait for real time, and one cannot fail for its reason

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`socket.rs::queued_lookup_timeout_has_a_local_cause` waits out 100 ms of real time with an intentionally held permit. Use Config.clock and a controlled advance after observing admission. `a_dead_address_gives_way` checks elapsed time under five seconds after awaiting completion. This can pass even if the ordinary 250 ms stagger was needlessly paid and cannot end a hang. Use MAX delay and an external patience guard for the real refusal, and assert immediate replacement on a stationary hand clock in the scheduler test. The one-second target helper in transport.rs also covers real certificate handshakes. Separate synthetic deadlines from peer patience. A test lint can flag new elapsed-time assertions or unguarded block_on calls, with exceptions for deterministic futures.

## TST-089 - Transport tests are gated by drivers that they do not use

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

Several pure tests are under `cfg(all(test, feature = "blocking"))` in transport, socket and TLS. Move origin normalization, ALPN offer and selection, address ordering and policy composition tests outside that gate. Keep real socket and peer tests gated by the reactor they use. The simultaneous-failure test inside the blocking socket module additionally requires Tokio. Give the race a driver-independent scripted fixture and use the existing manual clock. Retain the Windows missed-wake test, descriptor exhaustion test, keepalive checks on both drivers, and the real TLS and protocol tests in `tests/established.rs`, `tests/tls_errors.rs` and `tests/protocols.rs`.

The highest-value new cross-crate cases are resolver port choice on the two direct paths, zero-port admission at each boundary, and route recall for identical paths with different queries. Then exercise a plain origin over a TLS proxy, TLS inside proxy TLS and a forwarder with proxy TLS, checking both the owner of a stream failure and the presence of an origin handshake event. Verify the no-selection fallback and a factory that narrows the offer. Make invalid settings tests assert the client field and the underlying bounds. Replace the resolver test's Debug-prefix comparison in `tests/driver.rs::a_resolver_says_whose_failure_it_was` with variant matching. Those are observable contracts that should survive the module moves.

# Proxies

## TST-090 - A child of the proxy tests writes to paths from its environment

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The child uses ambient trust paths as write destinations.** The two system-trust tests in that file remove `SSL_CERT_FILE` and one renames `SHARED_CONNECTOR_ROOTS` over it. The normal parent supplies files in its own `straumr_test_support::Scratch`. The child decides its role solely by an inherited test-name variable and has no independent ownership check on those paths. Have the parent perform all file changes using its retained Scratch handle, synchronized with child readiness. Enforce with a test that unrelated inherited paths stay untouched and a scoped rule against mutating files named by environment reads. I found no production filesystem writes in the connector scope.

## TST-091 - The loopback proxy drops the failures of its peers

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The loopback proxy drops fixture failures.** `tests/support/mod.rs::proxy` discards the entire tunnel or TLS result. `splice` also detaches one copy thread and drops both copy and shutdown results. `relay` treats most read errors as an ordinary end but unwraps one write direction. This makes an unexpected peer failure look like an application EOF or timeout. Give the harness ownership of both directions and an expected-disconnect policy, retaining unexpected errors for the test thread. Inject a failed relay in each direction and check the operation and original kind. The raw handshake logs used by these tests contain fixture credentials and should remain local to assertions.

## TST-092 - A test peer can spin after the end of input

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**A test peer can wait forever after EOF.** In `tests/tunnel.rs::tls_traffic_without_data_comes_to_an_end` the server handshake loop feeds an empty slice after a zero-length read and has no EOF branch. If the engine still wants input, the peer can spin instead of ending. Use a shared handshake driver or explicitly stop on EOF and check early client closure in a harness test. The later deliberate stream of key updates serves the test and should remain.

## TST-093 - Tests of proxies should use one set of scenarios

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

Use the same scenario data for custom, anonymous, Basic, Digest, late challenge, write failure and refusal across CONNECT and forwarding. Assert the request, remembered state, next admission time and observer outcome separately. Preserve independent wire tests and the intentional difference in replay. Add a provider that changes its answer between calls with a remembered winner, and assert one selection per candidate. Exercise route policy with resolver order different from launch and completion order, including duplicate endpoints, through the existing fake network and hand clock. Current coverage is divided among `tests/logins.rs`, `tests/http/forwarding.rs`, `tests/network/forwarding.rs`, `tests/network/failover.rs`, `tests/tunnel/socks.rs`, `down/tests.rs` and inline tests. Keep socket, TLS and cancellation cases at those boundaries. Move the policy matrices to the owners so each row specifies the external outcome independently of adapter layout.

## TST-094 - Tests of the proxy search depend on time and host

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Timing and host assumptions remain in tests.** `pac/script/cache/tests/execution.rs` starts a real engine within 200 ms, uses an elapsed three-second assertion as evidence of quarantine and waits 20 ms on a held turn. The FIFO tests in cache and POSIX settings use real 50 ms budgets. The Unix DNS adapter test assumes localhost and both literal families work on the host. Use a manual clock and worker-start counter to prove quarantine and turn expiry, synchronize file entry before advancing time, and isolate actual host probes under the project's host-dependency conventions. Keep real process polls and native run-loop slices where only the OS can tell of completion. Text rules can flag new elapsed assertions, but correct synchronization still needs review.

## TST-095 - Tests of plans should be independent of the build

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

Add plan-level tests independent of the implementation's availability constants. Cover Windows text with and without pac, Apple detection with two snapshots, portable file versus web options, unreadable versus absent, live versus fixed, outer bypass and actual URL disclosure. Assert both the plan projection and the backend actually called. Keep `tests/config.rs`, `tests/http/pac.rs` and `resolver/tests.rs` for external effects. Keep the candidate order and provenance tests now under `pac/script/cache/tests/discovery.rs` with search, and leave cancellation, overlapping budgets and eviction with Flight and cache. Add explicit cross-family prefix expectations and localhost-subdomain cases. Preserve the Board tests for parked callers, equal wakers and reentrant drops. Agreement tests remain useful for vendor examples after the compiler enforces completeness.

# Server

## TST-096 - A skipped test is told in a private way

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Skipped coverage uses a private spelling.** In `tests/no_threads.rs`, when the process limit does not apply to this user the helper prints lowercase "skipped" and returns. `straumr_test_support::skipped` already owns the uppercase marker and a fallible stderr write. Use it and lint direct skip messages across the server tests. The two informational prints in `tests/blocking.rs` about permitted over-cap upload outcomes are test observations, not server diagnostics. Give them a shared test output path if those observations are to be collected.

## TST-097 - Stub tests can wait for ever, and one can pass for a wrong reason

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Several fixture tests can wait indefinitely and a delay assertion can pass for the wrong reason.** `tests/stub.rs` uses raw stream reads through EOF in the retry and retention tests and an unbounded read after advancing the clock in `connection_deadline_bounds_scripted_delay`. Other tests in the same file already use `straumr_test_support::Peer` and `patience()`. `delays_head_and_each_chunk` compares all three minima to one wall-clock start. A long first scheduling delay can satisfy every assertion even if later delays disappear. Use bounded peers and advance a hand clock one observed wait at a time, asserting each next byte remains pending until its own advance. A text rule can flag raw fixture connections for review. The behavior needs a test.

## TST-098 - Interop tests need UTF-8 paths and certain peers

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Interop tests assume UTF-8 paths and locally installed peer behavior.** `tests/tls/interop.rs` converts scratch paths through `into_string().unwrap()` and `to_str().unwrap()`. A valid non-UTF-8 scratch root panics before OpenSSL can use it. Pass paths as OS strings and keep Node's text requirements explicit. The Node script embeds a 4000 ms timeout, uses host resolution of localhost with IPv4, and installs no timeout handler to end the request. The Rust parent waits with `output` or `wait_with_output` without a local child deadline. OpenSSL success checks also depend on English console strings. Use a common bounded child runner that reaps on expiry, pass the shared patience budget to the script and explicitly end timed-out requests. Check exit status and protocol output first and isolate console-specific expectations in a peer adapter. Test a stalled child and a non-UTF-8 scratch path where supported.

## TST-099 - A failed interop test can print a private key

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Interop failure formatting can expose test key material.** In `identities_from_openssl` the command helper formats the entire process output on a failed exit, including stdout for private-key conversion. A failure after partial output could print generated key bytes. The OpenSSL client test also combines full stdout and stderr into assertion messages. Use a key-producing command wrapper that never formats stdout, and bounded, filtered failure summaries for the peer. Test with sentinel output on a failing command. The generated files themselves are under test-support-owned `Scratch`, which is the appropriate owner.

## TST-100 - Server tests to keep and to move

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

* Keep the pure queue and ticket tests near admission and the cross-driver `../tests/making_room.rs` scenarios. Move the driver-independent first-reason, preconfiguration stop, reentrant clock and clean drain cases from blocking listener tests to Hall tests using the fake driver already present in `admission/door/tests.rs`. Leave descriptor and poll behavior with the adapters.
* Put head outcome, error origin and close disposition tables beside their shared owners. Keep integration cases checking observable status, exact event count, phase and absence of a second dispatch. The callback fake streams, `blocking/tests/goodbye.rs`, `../tests/blocking.rs` and `../tests/failures.rs` already supply useful independent oracles.
* Keep cancellation cases for an answer racing abort, a swallowed cancellation, a truncated upload and loss of monitoring descriptors. Add a probe failure distinct from EOF and an output-debt failure. Keep `stop.rs` tests that allow arbitrary waker behavior and caller-clock reentrancy.
* Separate scripted response serialization tests from fixture accounting tests. Check snapshots during a callback, after a panic, after deliberate disconnect and after an invalid response. Keep the existing retention and zero-cutoff cases.
* Keep protocol offer order, snapshot contention, signer destruction outside the lock, per-leaf warnings and socket close replay as distinct tests. A single end-to-end TLS success cannot establish any of those invariants.

## TST-101 - Tests of parking and locks repeat waits and names

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Test time and naming copies.** The park backend test macro repeats a 20 ms wait at several sites. The local restart test uses a 100 ms negative receive to infer lock contention, and lock tests and the observer fixture repeat the sibling name. Use one backend probe duration, actual lock-attempt notification and an injected retry clock. Derive fixture paths with the production name constructor and retain one independent literal assertion for the public filename contract. Keep real readiness and filesystem integration checks. Changing the constants alone cannot make scheduling deterministic.

## TST-102 - Tests of the web drivers by contract

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

- `../../tests/conformance.rs` is a valuable exact HTTP/1 transcript matrix. Keep byte assertions there. Add a protocol-independent outcome matrix for handler calls, worker admission, source polls, cancellation, phase and failure identity. Use separate encoders and expectations for HTTP/2 resets, body suppression and trailers. Include memory, standalone streams and both listeners. Agreement between live drivers alone misses the memory discrepancy.
- Keep `h2/tests/{head_timeouts,shutdown,uploads,refusals}.rs` as state-machine tests. Move the flow-control tests in `h2/job.rs` to the producer/consumer contract and retain real-window coverage. Add a test that releasing the socket leaves surviving work able to finish without an engine. Preserve the cancellation tests in `../../tests/http2/cancellation.rs` for the cross-thread lifetime.
- Separate timer/index tests in `park/tests.rs` from backend and thread-exhaustion tests. Exercise every wait purpose against each signal including a stale generation and failed watch. Keep the existing stale-readiness, frozen-clock, wake-before-park and single-claim cases. Pair outbox tests with session-level tests for calls made on and off the owner thread, deferred input and a pump failure during session teardown.
- Keep drop-order and worker-panic tests close to the owning guards. `sync/tests.rs` as a whole is gated on both Tokio and compression, including tests about worker ownership. Split out cases that do not need compression and use the minimal feature gate per group. Keep public route semantics in `../../tests/concurrency.rs`, and put cancellation before and after a grant, expiry, and release of body reservations next to the queue model.
- Keep the Unix path tests with the single shared binder. Both listeners already use it. Test error identity and path omission together, including an inconclusive probe. Keep process-level restart and replacement tests independent of the async runtime.

## TST-103 - File tests depend on what the host can do

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**File tests depend on host facilities.** `local_tags_are_opaque_and_repeatable` gets metadata via current_exe, unnecessarily requiring a discoverable executable. Use a test-owned Scratch file. `web_contract_file_names_at_the_filesystem_limit` assumes a Unix component limit of 255 bytes. A smaller limit fails fixture creation and a larger one misses the intended branch. Determine the limit or inject InvalidFilename for the optional sibling. `disk_variants_and_traversal` accepts Windows privilege error 1314 and then tests names that may simply be absent. Record a capability skip explicitly and require a Windows job that creates the links. A test fixture can enforce successful setup where capabilities are promised.

## TST-104 - Web tests build their own listeners

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**The harness rule catches a name only.** `server-test-harness-owner` bans another struct Running. `tests/web.rs::wire` and `tests/web/parts.rs::a_form_can_be_read_in_both_ways_by_turns` still repeat loopback bind, raw TcpStream, server thread, shutdown and join. Their final reads have no peer timeout. `tests/streams.rs::get_seen` and `tests/filter.rs::serve` also arrange listeners locally, though they use Peer and some cases need a caller-owned stream. Use `tests/support::loopback`, Running and Peer for the common portions. Check direct binds and unbounded connects outside support, with narrow exceptions for tests of the listener itself.

## TST-105 - Some sleeps of the web tests show nothing

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Sleeps do not establish the asserted ordering.** The alternating multipart test sleeps 30 ms for every piece after notification before a read. It can pass without the read ever waiting. `tests/extract.rs::synchronous_arguments_are_made_where_the_handler_runs` sleeps 1 ms but compares thread IDs, which require no sleep. `tests/filter.rs::a_silent_filter_does_not_keep_a_worker` continually sends start notifications to an unbounded channel and sleeps 1 ms to pace them even though only one is consumed. Use a pending-read signal, remove the unnecessary delay and send the start signal once. The existing real-time markers explain why the lint permits these. Assert the state reached, with shared patience only as a hang guard.

## TST-106 - Web tests are gated and grouped by accident

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

* `tests/web.rs` includes `web/coding.rs` only with compression. Inside it `no_field_and_an_empty_one_are_not_the_same` is gated for files **or** compression. A files-only build never reaches that test. Put preference tests in a module enabled whenever coding is built. Keep `coding_aliases_exclusions_and_ties_agree` as cross-provider coverage. It exercises shared ranking and independently produced response metadata.
* Move the unrelated forwarding, session, extraction, conditional, admission and shutdown cases out of the root web test file into suites by behavior. Keep the wire helper that compares in-memory exchange with a blocking peer. Share the response cases across `tests/filter.rs`, `tests/in_process.rs`, `tests/streams.rs` and wire suites where the expected outcome really is common. Explicitly vary unspecified versus zero, length-changing filters, pending trailers, HEAD, replacement after upload failure and caught producer errors.
* Add construction tests for invalid and duplicate asset validators, coding slots independent of preference permutation, typed registration failures across execution modes, and nested decoration. Keep `conditional`'s full-precision ranges, multipart's all-cut oracle, SSE's split BOM and heartbeat tests, and DEFLATE's independent inflate, flush and reuse checks. Those test observable behavior or independent implementations. They should survive the ownership changes.

# WebSocket

## TST-107 - Tests of WebSocket know private batch sizes

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Tests depend on private batch and buffer choices.** tests/backpressure.rs assumes 256 keys and 255 remaining after one Pong. tests/opening_responses.rs selects a failing entropy draw by 16 or 1024 bytes. The unit tests in keys.rs already use OS_BATCH / 4. Record the requested batch size or select by draw number, and derive the fragment count. tests/memory.rs repeats the output compaction slack of 64 KiB and counts it in a loop that never advances output, so that loop cannot exercise compaction. Add a partial-drain case and calculate the bound in a crate-local test with access to OUT_COMPACT. tests/feed_all.rs calls 70 KiB larger than the default window. Set the window explicitly or derive the fixture size. A test for the intended boundary is stronger than linting every literal in fixtures.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Tests repeat the numbers they aim to exercise.** `ending/tests.rs` LATE, `tests/blocking_driver.rs` CLOSING, the paused closing cases and diagnostics' 6000 and 60000 ms encode current defaults. `tests/async_driver/closing.rs` sweeps 56 through 72 around the private TURN of 64 and separately divides by 64. A budget change can silently move the boundary outside the sweep. `tests/async_driver/sink.rs` assumes 64 KiB and 60 through 66 feeds. The dial draw test repeats OS_BATCH as 1024 and ending tests repeat SEARCH_READ. Use the public constants for dependent expectations, move private boundary sweeps into crate tests or configure explicit local budgets, and keep independent pins for the actual public promises. The guide's 1 KiB minimum search charge is not checked by the close_search getter alone. Check it against SEARCH_READ.

## TST-108 - The audit of allocations sees less than it claims

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Allocation audit scope is narrower than its claim.** tests/budget_audit.rs carries the last recognized comment forward within a function and matches selected strings. For example `protocol.map(str::to_owned)` in ClientOpening::feed, `bytes.into()` in ControlPayload::new and `frames.into()` in prepared.rs do not match its method-call patterns. It also skips three test modules by exact path. Infallible constructors under max_head are allowed. Use audited buffer constructors, restrict direct allocations in protocol modules and add audit fixtures for conversions, function pointers and multiple unrelated growth sites in one function. A syntax check can enforce the API surface. Only review and allocator tests can establish that the named budget actually covers the allocation. The audit's println is test output.

## TST-109 - Helpers of the WebSocket tests drop outcomes

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Test helpers discard outcomes.** tests/memory.rs::drive treats errors and Closed alike and can repeat without progress if feed returns zero and poll needs input. Several steady-state loops discard the count and tick result. Its fill-until-error loop accepts any send failure. Require progress, expected counts, Tick outcomes and OutputFull. tests/common/mod.rs::drive has a separate ten-million-turn guard and explicit progress assertion. tests/feed_all.rs::run_reads repeats event conversion but stops on any unknown successful variant, while common::drive panics on one. Share a checked event conversion and progress assertion, keeping independent feeding strategies and an allocation-free memory harness. Also bound the RequestEnd polling loop in upgrade.rs's comparison test. These checks can fail immediately with the phase and remaining bytes.

## TST-110 - Work and randomness of the WebSocket tests have no names

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Test workload knobs and host dependence.** tests/prop.rs repeats 512 cases in three blocks and shares a 2048-case choice with tests/handshake.rs. Give intentional workload classes names in test support and reference them from the property blocks. keys.rs and tests/attacks.rs separately sample OS keys and count distinct values with a tolerance of fewer than ten repeats. These check different paths, refills and new connections. Distinctness is a smoke check only. Keep named OS integration checks and use the existing injected sources for deterministic sequence, refill and formatting assertions. A host with unavailable OS entropy gets a typed production failure and an unwrap failure in these tests. No environment lookup, working-directory dependency, production filesystem write, CPU-topology assumption or system clock read surfaced in the protocol core. The blocking handshake's Instant calls belong to the adjacent driver and its guide explicitly names that clock.

## TST-111 - Blocking openings of WebSocket can only be tested in real time

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Blocking opening tests must wait for the system.** `blocking/handshake.rs` uses Instant directly in the default, cap and expiry paths, and always puts SystemClock into Bound. This is justified for an OS socket. It also applies to the scripted Broken stream. The late-answer test sleeps past LAST_ANSWER_TIME and another spins through the test helper until expiry. Split deadline arithmetic from actual socket waiting and give the scripted adapter a HandClock, keeping real socket coverage. In `blocking.rs::bound` a close that wakes early sleeps on the thread for PACE even with a supplied clock. The comment explains the need for an independent progressing clock. Give that pacing operation a test seam and check that an early wake neither spins nor extends the close deadline. Guard direct sleeps and clock reads with the existing real-time lint.

## TST-112 - A queue test can loop on an error

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The queue test can loop on errors.** `test_async_queue_is_bounded_and_oversized_refused` counts any Ready, including Ready(Err), as an accepted message and stops only at Pending. A persistent immediate refusal can hang the test. Match Ready(Ok), fail on Err and impose an iteration bound derived from the configured allowance. The earlier cancelled-feed test also ignores the peer's read_exact result. Assert both halves of the join.

## TST-113 - The async model can run no case at all

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The model's coverage is a manually maintained partition.** `tests/async_model.rs` uses step_by(6) and six hand-written test starts. They agree. `tests/support/test_env.rs` accepts zero seeds and each batch reads the environment again, so all six tests can pass without running a case. Generate starts and stride from one list, validate a positive count once per process and test coverage for counts smaller than, equal to and above the stride. The shared environment module already owns the names and missing-value defaults. Empty or malformed values fail parsing.

## TST-114 - Settings of the soak can make it show nothing

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Nearby soak settings can invalidate the result.** Zero pairs with positive runtime reaches indexing of an empty vector. Zero seconds runs no checks. Fewer than twenty samples skips the trend assertion silently. Samples grow for the entire configured duration. The header also suggests running outside the lock, contrary to this checkout's instructions. Validate the workload before allocating, distinguish a short bounds-only run from a trend run, require sufficient samples for the latter, and use fixed time buckets with running totals. Check invalid inputs and sample thresholds with synthetic data. Keep the invocation under brokkr and remove the conflicting advice.

## TST-115 - Evidence to keep in the protocol tests

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

* Keep independent wire vectors in `frame.rs`, `tests/autobahn.rs`, `tests/closing.rs` and the mask reference. Round trips alone can agree on an incorrect mapping. Add compile-time coverage of opcode meanings and literal boundary cases for length forms and status classes.
* Organize opening tests around one attempted exchange across raw, incremental, HTTP and driver handoffs. Assert the selected protocol observed at both ends, single consumption, fresh attempts, terminal rejection, host attribution, double slashes, cumulative informational heads and 426 field semantics. Keep the independent grammar and policy oracles in `tests/handshake.rs`, `tests/opening_responses.rs` and `tests/prop.rs`.
* Split `conn/tests.rs` by transition under test. Run the same delivery cases through borrowing, detach, owned and reusable paths, including control interruption, split UTF-8, limit changes, and replacement of a pending Pong before and after a partial write. Keep allocation and wiping instrumentation isolated as in `tests/memory.rs` and `tests/wipe.rs`. The source-text checks in `tests/budget_audit.rs` check annotations, so retain measured bounds too.
* For timers, compare the projected action with the next observation over the same scripted inputs, including full output versus failed optional Ping, buffered completion behind controls, live setting changes, fractional starts, blocked flush and close drain. Keep real transport tests for last answers and refusal shutdown separate from the deterministic protocol cases.

## TST-116 - Tests of the drivers should use one transcript

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Organize tests by evidence and keep real adapters in the loop.** ending/tests.rs constructs Attempts and injects completions directly, sometimes preloading shutdown. This is useful for priority rules but can bypass request legality. Drive a shared transcript through emitted requests and typed completions. Cover both roles, dirty versus queued output, loss plus peer explanation, cancellation at each operation, close expiry and shutdown fallback. Assert bytes, returned outcomes in order, reports and the absence of further stream calls. Reuse the same scenarios at the blocking and Tokio boundaries where their contracts agree. Keep distinct adapter tests for socket timing, blocking exchange, inline wakes, deferred admission, observer reentry, panic and runtime changes. tests/async_model.rs checks wake progress under scheduling variation. Extend that model with reservation, reconfiguration and retirement transitions. Keep tests/dial_goodbye.rs for ownership and drop order and tests/dial/deadlines.rs for stage and clock provenance. Agreement tests remain useful after the decision itself has one owner.

# SFTP

## TST-117 - Wire vectors are needed, and other copies of numbers are not

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Independent wire vectors are necessary, incidental numeric copies are not.** The exemptions for `tests/wire.rs` and `tests/wire/session.rs` preserve independent layout evidence. But those tests also use `tests/common/mod.rs` builders that read production kind constants, so a shared builder alone cannot pin a number. Keep literal complete vectors in the wire suite. Ordinary scripted tests use a mixture of StatusCode and raw 0, 4 and 8, extension names paired with handwritten version strings, and a literal 3 in the common version builder and INIT check. Examples include `tests/hostile/uploads.rs`, `tests/changes/transfers.rs`, `tests/upload_mode.rs` and `tests/tokio/cancellation.rs`. Change fixture signatures to accept StatusCode and Extension, with distinct raw helpers for malformed or deliberately different versions. Extend the existing kind and extension text rules to those raw helpers. The separate family process peer in `crates/straumr-family-tests/src/bin/sftp_peer.rs` also handwrites VERSION and STATUS. Check its bytes against the independent vectors at that process boundary.

## TST-118 - Transfer tests rely on the default sizes

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Several transfer tests assume the production default indirectly.** `tests/interop.rs` builds boundary sizes from 32 KiB and 64. `tests/hostile/downloads.rs` waits for exactly sixteen reads for 500,000 bytes. `tests/hostile/uploads.rs` and `tests/tokio.rs` multiply write counts by 32 KiB. A changed chunk or window can make a server wait for requests that will never come or move a test off its intended boundary. Set explicit fixture parameters where the schedule matters and derive other sizes from effective transfer limits. Retain dedicated literal default and fallback tests. Run the schedule tests with a second, non-power-of-two chunk and a small window. `tests/interop.rs::the_server_offers_what_we_use` checks extension names with get while production checks any matching version with supports. Assert the latter for required capabilities. Preserve the independent duplicate-version test.

## TST-119 - A peer of a test can fail unseen

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Test peers can fail without failing their tests.** `common::scripted` drops the thread handle and its io::Result. `scripted_async_with` drops the Tokio JoinHandle. An assertion inside an answer closure can look like the expected EOF to the client. The blocking peer checks INIT while the async peer reads nine bytes without validating them. Both allocate from request lengths before checking bounds, and the async path reparses a copied frame. Return an owned peer guard with explicit completion and expected-disconnect handling, propagate panics and unexpected I/O failures, and share bounded framing and INIT checks. Add harness self-tests where the peer panics or receives a truncated frame. A must-use guard and a rule against discarding these spawn results can enforce the join.

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Detached peers can make failures invisible.** In tests/common/mod.rs scripted discards a thread returning io::Result and scripted_async_with discards a Tokio JoinHandle. Assertions after a final response or an intended disconnect can fail without failing the test. The blocking fixture checks INIT, the async one reads nine bytes without checking them. Return a supervised peer guard with explicit completion, expected disconnect handling and a hang guard. Test the harness with a failing script after its last answer and a wrong opening. A lint can require retained handles in fixture builders.

## TST-120 - Timeouts and sleeps of the SFTP tests are guesses

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Timeout fixtures and sleeps encode scheduling assumptions.** `common::quick` writes five seconds twice and `common::on` inherits it. Hand-clock tests in `tests/hostile.rs` and `tests/tokio/deadlines.rs` advance a literal five seconds. Derive advances from the configured phase and distinguish a hang guard from a protocol budget. `local.rs` sleeps 30 ms after observing a gate reference, `tests/hostile/uploads.rs` sleeps 50 ms per source read hoping the pipe reader has seen EOF, and `tests/tokio/cancellation.rs` samples an external process with 200 microsecond sleeps. The local exceptions have reasons under the existing Clippy policy. Replace internal timing guesses with a gate-wait or EOF observation and use the staged peer for exact cancellation points. Keep process sampling as interop evidence only. Enforce new exceptions through the existing method bans and run deterministic cases with the hand clock.

## TST-121 - Unused helpers of the SFTP tests are hidden

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

A blanket fixture exemption obscures unused helpers.** `tests/common/mod.rs` allows dead_code because each harness compiles a different subset. That is a real compilation boundary. Move shared builders into one compiled test-support target with a workspace usage check, or audit references across all harnesses before removing any helper. I found no evidence sufficient to declare a public protocol feature obsolete.

## TST-122 - SFTP tests should follow contracts

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

* Retain the independent byte constructions and property tests in `tests/wire.rs`. Use a compile-time exhaustive operation inventory to require a fixture for each row. Keep the expected bytes independent of the production registry. `every_typed_call_takes_its_wire_reply` and `check_requests` currently enumerate separate lists.
* Group frame-position and terminal-delivery cases from session unit tests, `client/end_tests.rs`, `tests/changes/pipes.rs`, `changes/blocking.rs` and `hostile.rs` by the evidence being tested. Run shared traces against the core and each applicable driver. Keep scheduling-specific fixtures separate.
* Exercise the journal and publication machine directly over admission, drop, reply, shutdown and report collection. Use the existing `changes/publication.rs`, `changes/closes.rs` and `changes/transfers.rs` as integration checks for polling order. Include repeated temporary names, late creation evidence and a reply immediately followed by a terminal error.
* Keep independent interop coverage. Add boundary tables for a negotiated packet too small for a write, a maximum handle, unknown size at the last offset, bad name content versus cardinality, and zero versus excessive sink counts. These distinguish the decisions above without requiring a particular file layout.

## TST-123 - Process tests repeat one conversation

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Several process tests repeat one conversation.** tests/interop.rs and tests/tokio/process.rs repeat "went wrong", exit 7, the inherited stderr probe and timeout assertions. The family peer has FAILURE, EXIT, FINAL, VERSION and HEIR_PAUSE in its own contract. tests/diagnostics.rs and the Tokio process test embed shell VERSION bytes already in common, and driver unit tests embed the packet separately. The published crate cannot rely on an unpublished peer binary. Keep independent wire vectors as oracles, share the shell builders within the crate and run common process assertions over both drivers. Compare the shared scripted opening with the protocol encoder in one test. The family harness already exercises both platforms.

## TST-124 - Time is the synchronization of some process tests

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Timing is sometimes the synchronization.** The inherited-pipe shell waits 0.5 s before probing against a 100 ms last-words budget and a 1 s wall bound. tests/changes/process.rs assumes a collector ran within 700 ms and elsewhere infers its exit from exactly one runtime task. tests/tokio/process.rs cancels after 200 ms and tests/diagnostics.rs after 300 ms. The blocking thread tests use a 50 ms opening timeout, and drop_later sleeps 200 ms to count looks. Slow scheduling or adding a background task changes what these tests measure. Signal collection, watch registration and pipe release explicitly, advance HandClock for session limits and use test-support patience for hangs. Retain separate real process latency and no-polling observations where elapsed time is the subject. Extend the sleep review to shell fragments, which Rust Clippy cannot see.

## TST-125 - Commands in fixtures rely on layout and quoting

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Fixture commands rely on host layout and quoting.** Blocking tests use /nonexistent and interop uses /nonexistent/ssh. The configuration tests also expect a bare qu3ry to be missing. Use an uncreated child of Scratch and an explicit empty search environment. tests/openssh.rs resolves tools via test support but invokes /bin/sh scripts, embeds utility names in shell, assumes executable scratch, UTF-8 paths and an account from id -un without checking exit success. World::proxy escapes apostrophes in the program but interpolates scratch paths through RemotePath display, and the wrapper script test inserts ssh.display() inside single quotes. A valid temporary root can therefore break the fixture. Centralize shell argument passing and SSH option quoting, check command status, exercise spaces and apostrophes, and record genuine host prerequisites in docs/test-environment.md.

## TST-126 - Fixtures of sshd hide failures and print whole logs

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**OpenSSH fixture cleanup and failure output.** On macOS Loopback keeps every server and stream until World drops, ignores shutdown, kill and wait failures, and reduces a failed accept thread to "no server". World::drop prints the entire sshd log on panic and treats a read failure as empty. This is a test failure channel, separate from production diagnostics. Reap completed servers as they finish, preserve thread and cleanup causes without a second panic, and print a bounded escaped tail with the read error if needed. Check repeated connections, cleanup failure and missing log cases. The scratch directory is the right owner of the log.

## TST-127 - The environment that SSH tests need is enforced in part

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Test environment drift is only partly enforced.** docs/test-environment.md requires marked SSH diagnostics, while process::require_end_of also demands Linux 5.3 and permission to open process descriptors for selected tests. The OpenSSH tests explicitly select the test-support SSH path, whereas production prefers /usr/bin/ssh. A passing interop run need not cover the default executable. Record the actual peer identity in the test harness, exercise the default selection separately when distinct, and make the descriptor prerequisite visible in the host gate. The distinct test and production search policies are intentional. A shared resolver that silently changed either would erase useful coverage.

## TST-128 - Tests of the SFTP drivers by contract

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

* Put a shared table of transport decisions next to the new owner. Cover read end with queued data, a writer failing before and after a complete request, the last reply arriving alongside failure, dirty shutdown, a simultaneous deadline and child exit, and a pending in-flight write at stop. Assert the public result, change certainty and diagnostic sequence together. Retain actual scheduling tests in `driver/blocking/thread_tests.rs`, `driver/blocking/tests.rs`, `driver/tokio/child.rs` and `driver/tokio/stderr.rs`.
* Consolidate process contract cases scattered among `tests/interop.rs`, `tests/tokio/process.rs`, `tests/changes/process.rs`, `tests/diagnostics.rs` and `tests/clock.rs`. Run the same child fixtures through both front ends for exit status, redirected handles, inherited streams and bounded last words. Keep executor cancellation and synchronous interruption tests backend-specific. The existing `tests/changes/pipes.rs` cross-driver write-count case is a useful model.
* Keep `tests/openssh.rs` as independent evidence for emitted arguments and recognized messages. Generate coverage of all known option and place rows, but keep independently written line fixtures, wrong PID, cut and overlong lines, post-login text and chunk boundaries. A test deriving both expected and actual spelling from the same table cannot establish agreement with the installed program.
