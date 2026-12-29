# Chosen numbers, their homes and the texts that repeat them

Work on the numbers that somebody chose: limits, budgets, thresholds and defaults, where each is written, which rule of `brokkr.toml` guards it, and what checks the copies in guides and rustdoc. It touches every crate, but each entry can be done by itself. A number that is wrong today is in `bugs.md`.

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

# Inventories

## SET-001 - The performance choices of the ciphers and digests have no list

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

12. **There is no inventory of performance choices.** The ownership checks described in `docs/lints.md` and exemplified by 75be4664 cover other crates. Here the following choices are scattered, several inside functions.

| Owner today | Choice |
|---|---|
| `cipher/cbc.rs::decrypt` | W of 16 AES blocks per scratch window |
| `cipher/gcm/mod.rs::gctr` | WINDOW of 1024 bytes |
| `cipher/gcm/fused_x86.rs` and `cipher/wide_x86.rs` | LAG of two groups and G of eight vectors |
| `cipher/chacha20.rs` | Scalar tails up to 64 bytes for AVX-512 and 128 each for AVX2, XMM and NEON |
| `cipher/poly1305.rs` | Two and four stripes at 64 and 512 bytes, AVX2 and IFMA at 256 and 384 |
| `hash/sha512.rs::x86_backend` | AVX2 from two blocks |

Give independent tuning choices a crate-private home with units, architecture, rationale and benchmark names. Keep structural widths with the kernels and list them separately where changing them entails rewriting a schedule. Equal cutoffs measured for different backends need not move together. Enforce ownership with a scoped source rule for dispatch thresholds and scratch windows, plus const checks for nonzero windows, whole blocks and minimum group counts. For example, GCTR rounds a chunk up to 16 inside an array of WINDOW bytes. A nonmultiple would panic on a full window. Express it in blocks. No production environment knobs are needed.

## SET-002 - The work budgets of RSA are spread over four files

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**RSA work budgets.** A reader of `rsa/mod.rs` finds the accepted and generated key sizes in `RsaPolicy`. The rest of the work limits take a search through `rsa/keygen.rs` (64 rounds, a window of 32,768, eight windows and 512 pairs), `bignum/prime.rs` (sieve bound and 128 draws, also used by EC through `ec/values.rs`), and `rsa/private_op.rs` (refresh every 64 uses and an unrelated literal 64 in `find_blinder`). The last two can change independently. Give each budget a name under its operation, with one internal index of limits and their rationale. Keep the common sampler under bignum. Put its draw budget there with it. Keep algorithm requirements fixed. No application setting is needed. A scoped brokkr owner rule like the ones introduced in 75be4664 can catch new limit declarations and literal retry ranges outside the owners. Use the existing rejection callbacks to test the final permitted attempt and exhaustion separately. Keep the ML-DSA 821-attempt expectation in `mldsa/sign.rs::last_attempt` independent of `ATTEMPTS` as a check on the chosen specification revision.

## SET-003 - The time crate's numbers are spread over six files

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

| Owner today | Choice |
|---|---|
| `lib.rs` | One day per arm, 100 ms sampling |
| `loss.rs` | One second for a last answer |
| `system.rs` | 100 ms between thread attempts, 1 ms blocking fallback per poll |
| `waits.rs` | 10 ms readiness threshold and pause, pause on the second consecutive miss |
| `sockets.rs` | 64 interrupted calls, Windows send slice of 65,536 bytes, platform wait step |
| `tcp.rs` | 60 s idle default, 32,767 s ceiling, Windows probe interval of one second |

Some of these already have one well-used definition. The missing piece is an inventory and a rule that keeps additions in it. The send cap, miss threshold, keepalive cap and probe interval are embedded in functions. `socket.rs::readiness_that_leads_nowhere_does_not_spin` restates the 10 ms pause in the script and its arithmetic. The Unix stream docs here, in HTTP and in the guide restate the tenth of a second. The family settings tests pin the day and check several consumers' defaults, but do not cover the whole inventory.

Use a time tuning module with named choices, separate OS constraints and derived platform steps. Keep independent policy decisions independent. For instance thread retry and socket sampling happen to agree, and the server's 1 ms `PAUSE` deliberately differs from `PACE` for partial records. Use the existing HTTP named-time and limits-owner lint pattern, with exceptions for unit conversions and arithmetic identities. Extend the family settings checks to generated or checked prose and test independent OS boundary expectations. Give the scripted tests a supplied pace or express the trace in units of it.

## SET-006 - The process service's settings share values that have nothing to do with each other

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Timing and queue knobs have no checked inventory.** D/process.rs owns 1 ms initial polling, doubling, a 1 s ceiling reused for reporter retry, 5 s to warn and 256 messages. The ceiling couples unrelated policies. `cfg!(test)` changes the warning time to 50 ms for every unit test. The queue test also hardcodes 257. Put independent settings in a process policy with a production constant, pass it to the desk and derive test expectations from the injected capacity. Keep real OS waits at the edge, pass the same time source into `stop` and `turn`, and test the actual production thresholds with synthetic instants. The existing closure in `turn` already supports most of this. A dependency on straumr-time would cycle.

## SET-007 - The limits of SFTP leave out the defaults of a session

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The limits file leaves out part of the policy.** `src/limits.rs` owns the maximum timeout, default chunk, window and entry count. `SessionOptions::default` in `src/types.rs` supplies 30, 60, 5 and 2 seconds and 256 MiB directly. It bypasses the timeout constructor and unwraps the two transfer constructors. A change can silently install an invalid timeout or make default construction panic. The timeout values agree with the guide today. The field docs and doctest also repeat the values. `sftp-limits-owner` sees declarations with particular names, so it sees none of these initializers. Make one const-validated set of typed defaults in limits, including the byte budget, and copy from it. Check all ranges there at compile time. Extend the rule to duration constructors and size expressions in production defaults. Keep the doctest as an independent public contract and check the SFTP guide table against the defaults as for the tables added in 75be4664.

## SET-008 - Some choices of SFTP are made where they are first used

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Some choices still live at first use.** The 120-byte excerpt in `src/text.rs` also controls how many bytes the codec captures for `NotSftp`. The codec subtracts `PREFIX` from it. Changing presentation thus changes evidence kept and assumes the excerpt is at least a prefix. The three examples per category in `Error::Unsettled` are independently repeated in two `take` and two `skip` calls in `src/error.rs`. Unknown-length reads start at one and double in `client/transfer/download.rs`. Name the capture and display policies, assert their size relationships, use one split for shown and omitted items, and place the read ramp beside the window policy. Test odd excerpt lengths, split UTF-8, totals shown plus omitted, and the ramp up to a non-power-of-two window. Fixed wire widths and the two dot names need no operator knob.

## SET-009 - The rules for SFTP's limits go by names

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The limits rule is name-dependent.** `sftp-limits-owner` catches MAX_*, MIN_*, MOST_* and certain suffixes. It misses `Secret::checked`'s MAX of 1023, the 253-byte host threshold, the 100-byte passphrase cut repeated in the boundary check, formatter and `SettingFault::CutByPrompt`, and the 3 repeated in both take and skip for Unsettled. `text::QUOTED_TEXT` is 120. `types::SessionOptions::default` owns 30/60/5/2 seconds alongside other defaults imported from limits.rs. Put external format bounds, display budgets and driver defaults in named groups there. Extend the lint to bare MAX and duration constructors, use one summary iterator for displayed and omitted counts, and compare the guide with the defaults as in 75be4664. Keep independent 1023/1024 interop cases and exact wording tests. Those copies check a contract.

## SET-010 - The labels of SFTP's buffers are thresholds and not sizes

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Buffer labels describe thresholds, not total retained bytes.** Blocking `read_loop` reads a whole IO_BUFFER before waiting, checks the previous length against RECEIVE_BUFFER and then appends the whole result. At one byte below the threshold the shared queue can reach RECEIVE_BUFFER + IO_BUFFER - 1, plus another read in the worker. The outgoing vector can refill up to SEND_BUFFER while the writer owns another swapped batch of that size. The session queue is additional. These are finite. Document the aggregate allocation model or enforce byte credits across worker and queue. Test near-full short reads and a held writer. Preserve `a_full_receive_buffer_does_not_delay_the_end_of_input` when changing read-ahead.

## SET-014 - The rules on TLS limits miss the connector, tables and platform codes

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The existing limits lints cover declared numeric constants in selected modules. They do not cover connector code, inline literals, path tables, signed platform codes or the excluded Windows key-log file. Extend them narrowly by ownership domain and use behavior tests for the cross-crate and external contracts. I found no production stdout or stderr write in the scoped modules, no automatic SSLKEYLOGFILE environment lookup, and no evidence that their test scratch files belong in another tool's directory.

# Numbers with more than one owner

## SET-015 - The limits on RSA keys are outside both lists of TLS

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`src/signature_registry/mod.rs` owns `DEFAULT_MIN_RSA_BITS` at 2048 and `SignaturePolicy::MAX_RSA_BITS` at 8192. Neither owner lint in `brokkr.toml` covers this directory. The ceiling repeats `straumr_crypto::rsa::RsaPolicy::GENERATION.max_bits` with a compile-time equality assertion. The direction of dependencies prevents crypto reading the TLS policy. TLS can read the crypto value directly if equality is the contract, or retain the assertion for independently chosen limits. The default floor also matches generation today but governs a separate decision. The CT log floor in `x509/sct.rs` is explicitly independent.

Put chosen verification limits in the trust inventory, keep the public associated constant as its projection, and extend `tls-trust-limits-owner` and the guide checks to the registry. Preserve the generation assertion and size boundary tests. Check the 2048 claims in `policy.rs`, `docs/security.md` and `docs/tls-trust.md` against the public policy. Avoid coupling the log policy to profile tuning.

## SET-019 - Sizes of SFTP that depend on each other are checked unevenly

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Related sizes have different levels of enforcement.** `ChunkSize::MAX` spells 255 KiB independently of `MAX_PACKET - OVERHEAD`, with a good equality assertion. `Client::read_chunk` computes it again. The default window assertion and `TransferWindow::MAX` both use half the outstanding slots. `UNSTATED_LIMIT` and `DEFAULT_CHUNK` are both 32 KiB but answer different questions. Keep them separate. Derive the two maxima once and use those in validation, negotiation and assertions. Tie the 34,000-byte compatibility rationale to an assertion with the actual worst WRITE framing and `MAX_HANDLE`. Check that `OVERHEAD` covers that framing. The existing send-buffer assertion alone cannot establish this. Exercise a maximum handle at the negotiated boundary.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`types.rs` hardcodes ChunkSize::MAX and asserts equality with MAX_PACKET minus OVERHEAD. `Client::read_chunk/write_chunk` recompute that room, with different peer constraints. `limits.rs` already owns the constants. Derive the maximum there. `api.rs::transfer_limits` correctly delegates to the same calculations as the transfers.

## SET-029 - The five seconds for revocation lose fractions, and bound less than they seem to

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The five-second Windows revocation allowance and root file sizes already live in `x509/limits.rs`. `REVOCATION_MILLIS` checks nonzero and fit but silently floors fractional milliseconds. Require exact conversion with a const assertion. `scripts/check_tls_evidence.py` checks the guide's sizes and duration. The repeated sizes in `roots.rs` rustdoc need the same check or a link. The Windows request timeout does not interrupt the OS call or govern all fetching. macOS also delegates fetching to the host. Test driver behavior with a blocking `PathVerifier` substitute and cap outstanding work. A hard limit on native call duration cannot be enforced by the current synchronous interface.

# Texts and checks of texts

## SET-030 - The limit on details is repeated in prose that nothing checks

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**The limit on details has an unchecked prose copy.** `x509/limits.rs::DETAILS`, `docs/timeouts-and-errors.md` and the rustdoc on `straumr-diagnostics::Event::TlsDetailOmitted` all say 32. `scripts/check_tls_evidence.py` checks the guide and `judgement.rs` tests use the constant. The event lives below TLS in the dependency graph and cannot import TLS. Describe the event without the number or check its rustdoc with the same script. Keep the existing omission-event test.

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Numbers cross documentation boundaries unchecked by the local tests.** D/lib.rs repeats five seconds and 256 from process.rs, 32 from TLS x509/limits.rs `DETAILS`, and a minute from TLS tls/limits.rs `VERIFIER_REFUSALS_QUIET`. The guide repeats them. They agree with production today. Diagnostics cannot import TLS to obtain its constants. Have each owning crate check its event documentation and guide fragments against the value or generate the fragments in a workspace check. Include which messages consume the queue. Follow the existing limits evidence pattern.

## SET-031 - The limits of the peeker are repeated in several sentences

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Peeker bounds are copied into several sentences.** The 64 KiB message cap, 64 extensions and 407 KiB decision bound in `peek.rs` have different owners. `limits.rs::published_limits_match_the_engines` checks one matching KiB limit phrase and the computed decision bound. It does not check every 64 KiB mention or the extension count in peek. The guide script checks the extension row elsewhere. `the_longest_undecided_buffer` independently pins 407 KiB minus two and constructs the boundary. These values agree. Keep that independent example. Put each numeric claim in one documented place per interface, cross-link the rest and check each remaining sentence against its own owner. The public docs and the independent fixture have good reasons to repeat values.

## SET-032 - The pauses for a signer are repeated where no check looks

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`SIGNER_FIRST_PAUSE`, `SIGNER_LONGEST_PAUSE` and `SIGNER_PAUSE_PART` are the runtime owners. `src/stream/signing.rs` repeats 50 microseconds, 10 milliseconds and an eighth in prose and in an independent sequence test. The guide repeats them too. The test pins actual behavior, but the evidence script checks `SIGNER_LISTEN_BYTES` alone among signer settings. Its duration reader handles seconds. The owner lint also misses `NonZeroU32`.

Extend the evidence reader to the two smaller units and the nonzero divisor, check the complete polling row and rustdoc, and include nonzero integer types in the lint. Keep the numeric sequence as an independent regression oracle. These copies currently agree.

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`SignerPause` already reads the three constants and shares `straumr_time::Backoff`. Its two rustdocs, the example sequence in `signing.rs` and `straumr-family-tests/tests/settings.rs::guide_signer` repeat 50 us, one eighth and 10 ms. The tests pin the implementation and the guide, but the rustdoc copies can drift. Link the method to the type's one description and check that description in the evidence script.

## SET-033 - The numbers of the verifier limits are repeated in a test and a rustdoc

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

The 64 and 1,024 copies in rustdoc, the handbook and the guides already have coverage through `a_limit_has_the_numbers_it_says`, `published_limits_match_the_engines` and `scripts/check_tls_evidence.py`. The test in `tests/abandoned_checks.rs` spells 64 again as `LIMIT`, and repeats 60 seconds in a conditional assertion. The event's rustdoc in `straumr-diagnostics/src/lib.rs` says a minute. The unit timeline in `crew.rs` independently pins the minute. The integration test has no access to private constants and skips its warning count check entirely when slow. Have the evidence script check these cross-crate copies too, or expose a read-only description of the policy. Keep an independent expected schedule in one test.

## SET-034 - Caps of X.509 are written out in prose and fixtures

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Copies beyond the owner lint.** Commit 75be4664 removed literal caps from ParseLimit variant docs and added a checked example. The literal "64 extensions" remains in `cert/build.rs`, both CSR creation and reading docs, and the CRL and OCSP readers. `structure_tests.rs`, `cert/build/tests.rs` and `csr.rs` build fixtures with 64 and 65, and the policy test above repeats 256 and 257 in counts and slices. A changed cap requires editing each of these. Link prose to the relevant variant and size boundary fixtures from its max, as `sct/tests.rs` does with MAX_SCTS. Keep a single independent contract assertion per published number. The guide needs readable numbers outside Rust. Keep the settings and tls-evidence checks described by `docs/lints.md` and add a text check for stray numeric cap prose. The existing `tls-trust-limits-owner` checks declarations, skips tests and cannot catch these copies.

