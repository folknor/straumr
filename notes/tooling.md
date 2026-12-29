# Benches, fuzzers, shared test crates, the gate and CI

Work on what builds, measures, fuzzes and checks the crates: `devtools/`, `brokkr.toml` and `brokkr.d/`, the scripts, the workflows, and the unpublished crates of test tools. Defects of these tools are in `bugs.md`; older entries are in `hygiene-tooling.md`.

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

# Benches

## KIT-001 - Each error of the instruments has an exit code of its own choosing

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The documented exit contract in `main.rs` gives usage 2. Pair syntax, duplicate flags and unknown commands get 2, but missing required flags, bad choices, bad numbers and leftover flags get 1 along with runtime failures. Both this binary and the fuzz engine collect `env::args()`, which can panic on an OS path that is valid but not Unicode. The SFTP family peer unwraps missing arguments and expects a known role. Use OS strings for paths, typed usage errors for text and ranges, and one exit mapping per CLI. Assert the codes for each class, including Unix non-UTF-8 paths.

## KIT-002 - Parameters of the benches are described several times

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The same SFTP driver, transport, clock, server override, RTT and chunk/window descriptions recur across tables. Defaults live variously in help prose and Lua, with conversion from MiB, GiB or KiB before Rust sees bytes. The child and brokkr need independent validation because a child can run directly and an older revision can be measured. Define the units, choices, conditional defaults and ranges in one machine-readable inventory. Generate the shared parameter groups and Rust readers or compare normalized plans in a pre-test script. Keep tests for historical argument omission, such as the optional idle driver, and bump the bench version on a change of measured work.

## KIT-003 - The list of benches is spread over four places

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The registry is split between the root include list, family TOMLs, Lua paths and `FAMILIES` with first-match wins. `ws-idle` lives with HTTP in TOML and Lua and with WS in Rust. `sftp-files` uses the transfer instrument. A directory-name comparison alone would be wrong. Record the mapping including aliases, internal peers and feature requirements. Check uniqueness, referenced scripts, orphan tables, recipe coverage and an explicit exception for helpers against a dispatch inventory. Keep the Lua checks of negotiated results independent.

## KIT-004 - What "none" does to the CPU mask is not known, and builds and masks are repeated

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Omitting an override and unsetting it are different contracts.** The test environment guide says none unsets the mask. `benches/lib/result.lua::options` omits the environment entry, and `benches/tests/crypto.lua` checks absence in that options table. Neither establishes what the child inherits. I did not establish whether the external runner clears it. Verify with an inherited portable mask and a child reporting its resolved setting. If the runner inherits, explicitly remove it or pass the already supported host level and document the semantics. An end-to-end runner check can enforce this.

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`bench_params.build` and `crypto_build` repeat the choices in prose with deliberately different defaults. `crypto_mask` is a subset of crypto's CPU levels, also named by the portable and Sandy Bridge lanes. `benches/lib/result.lua::options` omits the variable for none, whereas the test environment guide says it unsets it. Omission depends on the launcher's inherited environment policy. I did not establish that an inherited value survives brokkr. Test the actual child environment with a pre-existing mask, require explicit clearing or a documented clean environment, and check the subset and recipe flags against the CPU owner. Keep the different defaults explicit.

## KIT-005 - Whether allocations are really counted is not tested

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The gate's `bench-timing` sweep selects `straumr_bench`. The allocation recipe alone adds `straumr_bench_allocations`. The allocator body is compiled normally, but the installed global allocator and the recipe itself are different evidence. `alloc.rs` expects unexpected cfgs for the whole file. Give both cfg names checked declarations and compile a recipe-derived sweep. Require a small known-allocation control from the installed allocator. Lua's COUNTED check verifies numeric fields, not that counting worked.

## KIT-006 - The times of the benches have no plan

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Time policy is distributed across HTTP idle's setup, backstop and shutdown, HTTP client 60 s and its peer 30 s, WS wire 60 s, TLS connect 2/5/10 s, SFTP sessions 30 s and server idle 120 s. A day is independently used for effectively inactive deadlines in HTTP, server and SFTP. The SFTP idle holder starts its hold at connection, before the measured close window starts, and `started_late` has a separate two-second threshold. The holder can expire during setup even with a legal one-second hold. Preserve the evidence from `holders_alive`. Give each plan explicit setup, observation, shutdown and outer guard budgets, distinguish disabled from deliberately distant timers, and start holders on a barrier. Check the relationships with a fake clock and the Lua deadlines. Lint new literal guard sleeps outside these definitions.

## KIT-007 - The phases of a measurement can be opened twice, and formatting falls into the window

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`common::Phases` uses independent options, permits repeated opens and closes, and panics for missing transitions. `alloc::Totals` has one global start and no exclusive window token. A second opener overwrites it. Size formatting after closing the allocator happens before WINDOW_END, so sidecar and elapsed windows differ by that work. Use consuming setup/window/teardown types and a unique allocation guard. Capture counts at the boundary and format afterwards. Test ordering with a marker recorder and rejected overlapping windows.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**Window lifecycle.** `common.rs::Phases` uses independent options for opening, length, allocation totals and sizes. Closing leaves the opening present, so a second close works, and reopening can retain an old length. `finish` discovers some illegal sequences by panic. Use consuming transitions from setup through measuring and teardown to a completed measurement. Own the process-wide allocation window with an exclusive guard that disarms on early return. Return duration, totals and size snapshot together. Permit peer-only and fixture commands to complete without a window by construction.

There are three clocks for the same interval. Opening emits WINDOW_START before enabling accounting and taking the instant. Closing samples elapsed, closes accounting, copies and formats the size list, then emits WINDOW_END. That formatting is in the sidecar window and in elapsed teardown, outside allocation counts. Move rendering past the marker and retain raw snapshots. Document the unavoidable boundary costs, and distinguish missing markers from a measured zero. `Markers::open` permits proceeding without a FIFO.

## KIT-008 - The counting allocator relies on closures that do not allocate, and its table can overflow

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`alloc::Counting::with` relies on every closure avoiding allocation and unwinding. The spin flag is released only on normal return. The unit test for sizes allocates inside such a closure on a separate heap, which is safe only because that heap is not installed. Limit the locked API to fixed operations, use a release guard and test failure recovery on the private heap. The table's 4096 slots, 64 probes and 32 displayed sizes can combine sizes before the table is full and omit others from the display. OTHERS is weighted as usize::MAX before printing as size zero. Report overflow and omitted totals separately, test collisions and truncation, and keep these limits with the report definition.

## KIT-009 - Every instrument starts and ends its child in its own way

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

HTTP, HTTP client, WS, TLS idle, proxy, server idle and server load independently launch the current executable, wire pipes, exempt peers from the marker FIFO and decide when a child is done. `ws/idle.rs` omits the FIFO removal for ws-client. That process runs the same main and opens the FIFO even though it emits no phases. HTTP, HTTP client, proxy and server idle drops check wait errors but ignore a non-success status. WS peer kills and waits even after finish and discards both errors. TLS idle has an explicit end but no guard on early return. HTTP client's reader-thread spawn can fail before Peer owns the child. Install one child guard immediately on spawn, remove the FIFO in its constructor, require explicit checked finish and bounded close, kill and reap on failure. Exercise startup failure, bad handshake, exit after valid output, stalled close and unwinding with a local test child. Lint raw child launches outside the owner, including the explicit namespace and SFTP exceptions.

## KIT-010 - Reading from a peer can block and grow without a limit

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Reading the HTTP or WS peer port and proxy counts can block indefinitely and grow a String until newline. WS finish reads everything to EOF. HTTP client's `map_while(Result::ok)` drops the read error, forwards to an unbounded channel, and reports timeout and disconnect alike. Give control records byte, queue and time limits, preserve the I/O cause and child status, and test truncated, oversized, delayed and missing lines. An outer brokkr deadline cannot explain which exchange failed.

## KIT-011 - A missing counter is read as zero

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`http_client/stats.rs::Snapshot` accepts an empty snapshot body. Both it and `proxy/peer.rs::Reading` collect pairs into a map that overwrites duplicates and returns zero for absent fields. A missing bad counter can therefore pass a zero assertion. Span saturates a backwards count, Reading subtracts unchecked. The proxy peer treats every command other than restart like counts. Require typed commands and distinct required cumulative counters, resettable gauges and sparse size buckets. Only the sparse bins should default to zero. Round-trip the serializers and reject duplicates, missing fields, regressions and unknown commands.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**A missing reading is currently a number.** `http_client/stats.rs` already has a useful `counts!` declaration for cumulative fields. `http_client/peer.rs` sends those fields plus ticks and special counters. `Snapshot::parse` collects arbitrary names into a map, overwriting duplicates. `get` substitutes zero for absence and `Span::get` saturates a decrease to zero. A missing final `sent` can therefore appear as zero encoded bytes per request in `body.rs`. A missing initial value instead charges all earlier traffic to the window. Sparse histogram buckets really do omit zeros. Scalar fields are always printed.

Extend the declaration through decoding, aggregation and reporting. Distinguish cumulative counters with checked deltas, resettable maxima and usage, point observations such as pending frames and stream window, and sparse bucket arrays. Require each scalar exactly once. Only bucket absence means zero. Give restart an epoch so a delta cannot straddle an unintended reset. `callers.rs`, `cancel.rs` and `body.rs` already know which fields require endpoint reads. Make subtraction unavailable for those fields.

## KIT-012 - The HTTP peer wakes and writes with locks held

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`http_client/peer.rs::Shared::announce` wakes under the connections mutex, unlike `fence`, which takes a list first. `Slot::wake` takes a waker in an if-let scrutinee and calls it in the success arm while the temporary guard can remain alive. `arrived` can flush stdout while its caller holds counters, and totals takes the connections lock before counters. Extract callbacks and announcements under lock and perform them after release. Test a reentrant waker and a blocked output sink. Document and check the lock order in debug builds.

## KIT-013 - The markers can block or be lost without a word

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`common::Markers` opens a supplied path for blocking write before dispatch and before network re-exec. No reader can stall open, a slow reader can stall measurement, and failed or short writes are silently lost. Open failure gives a note but no recorded validity field. A regular file would also be opened for writing. Let the launcher own a verified FIFO, open once after re-exec with bounded I/O, and record whether a complete marker sequence was delivered. Test absent, empty, wrong-type, closed and full sinks. Keep wall-only results explicitly distinguishable.

## KIT-014 - The report of a bench is lines of text that lose their types

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`Report` checks keys with an assertion and only checks duplicates on emission. WS peer results feed those keys from another process. Values can contain newlines, and Lua scans every matching line in the stderr tail, coercing numeric-looking text. Peer stdout protocols are intentional, as are synthetic stderr in the SFTP tests and direct skip notices. Separate these from a framed, bounded final report and a diagnostic writer that includes command, peer and phase. Reject bad keys and multiline values fallibly. Test embedded equals, newlines, duplicate keys, tail truncation and leading-zero strings across Rust and Lua.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**The outer report loses types again.** `common.rs::Report` accepts any Display value, checks keys and duplicate names but allows embedded line endings. `benches/lib/result.lua` scans the stderr tail and converts anything numeric-looking with `tonumber`. For ordinary required fields it tests only presence. Text identifiers can become numbers and malformed numeric readings can remain text. Use a versioned result schema with metric name, unit, value kind and required build mode, including the operation count and its unit for `per_op`. Generate a strict decoder for the script side, reject line breaks or encode values, and preserve existing duplicate and allocation-build checks. Explicitly distinguish an unsupported revision from a measured zero. Keep workload-specific assertions about observed work independent of the producer.

## KIT-015 - Errors of the instruments lose their causes

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Errors lose causes through `common::Failure = String`, SFTP `open::say`, WS idle's conversion and many bare I/O conversions. Proxy settings already uses WithCauses. HTTP peer logs errors from detached workers, while HTTP client peer has a fatal give_up path. A line saying error does not reliably invalidate a sample. Preserve typed causes until a single rendering boundary with the operation and safe subject. Classify expected disconnects explicitly and return peer failures to the measured parent. Test nested errors and the exit result, and lint direct diagnostic writes outside the boundary. Whether an individual message is helpful still needs review.

## KIT-016 - Several instruments read procfs, and drop what they cannot read

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`common.rs`, `server/load/stats.rs`, TLS idle Resident and proxy PAC separately parse procfs or reset peak memory. Both stat parsers use rsplit(...).next(), which also succeeds without a closing parenthesis. Thread enumeration silently discards every comm/stat read failure as an exited thread. Server load's TCP diagnostic turns unreadable procfs into an empty table. Centralize a Linux sampler with injected files and tick rate, check units and structure, tolerate only confirmed vanished tasks, and test permission errors, malformed data, names with parentheses and a non-100 rate.

## KIT-017 - Benches find threads by names written by hand

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

HTTP idle and SFTP open match `straumr-http-`, `straumr-read` and `straumr-stderr` independently of diagnostics' NamedThread prefix and 15-byte visibility rule. Family dialling expects `straumr-offload`. A rename can look like a retired thread. Keep independent assertions of externally promised names, derive measurement selectors from the thread definitions or check them against actual live threads before measuring disappearance.

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Worker names cross crate boundaries.** Blocking owns read/write/stderr/intr, diagnostics adds the straumr- prefix, and devtools/bench/src/sftp/open.rs reconstructs full names for counters. `process::reaper` independently calls the diagnostics worker "reaper" in WorkerSpawn. A rename can break measurements or misidentify a refusal. Share named worker descriptors and formatting in diagnostics or check the external names in a workspace test. The instrument's observed counts help detect drift only when it runs.

## KIT-018 - Pinning takes a partial set of CPUs for whole cores

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Server load pinning reads Linux sibling lists and groups only allowed logical CPUs. A partial cpuset still counts as a whole core. A single group refuses all runs. Missing topology files fail, CPU numbering alone says nothing about NUMA placement, and the generator always gets the last half. `stats::Count` maps threads modulo 64 with 128-byte alignment while load permits 128 workers. The claim of no contention cannot hold for more than 64 active writers. Record partial groups and placement, check requested affinity after setting it, validate parsed peer CPU indices before CpuSet::set, and size shards for the participating workers or state the sharing. Test sparse, partial, odd and large topologies with supplied data.

## KIT-019 - Isolation depends on tools of Linux, and elsewhere it is none

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`network::own` depends on Linux user/network namespaces, procfs, unshare, sh and ip. Elsewhere it returns success on the host network despite the blanket bench description. Proxy isolation additionally needs mount privileges inside the namespace, the resolver and NSS files, /run layout and executable scratch. `proxy/settings.rs` guesses /usr/bin/sleep or /bin/sleep by existence, uses /bin/sh and fractional sleep. Missing or incompatible helpers cause late setup or workload failures. Resolve executable capabilities before measurement and report isolation mode, refuse unsupported comparisons. Extend test-peer-resolution beyond literal Command::new to the launcher inventory and generated scripts. Test hosts with missing tools and denied namespaces.

## KIT-020 - The WebSocket bench takes ports and addresses for granted

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

WS idle assumes 10,000 available ephemeral ports per source address and up to 255 loopback addresses, plus descriptors on both sides and host-selected Tokio worker counts. The TOML maximum of 2,550,000 follows that arithmetic. Restricted hosts can fail after substantial setup. Check actual resource limits, probe loopback availability and record worker counts. Test planning with small supplied limits.

## KIT-021 - What a WebSocket workload may be is decided in two layers

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`brokkr.d/benches-ws.toml` declares spellings and numeric bounds. `benches/ws/ws-messages.lua` decides frame and batch validity, divisibility, receive/send combinations, empty polls, prepared messages and Ping constraints. `ws/shape.rs::Plan::parse` repeats the shared wire subset and `ws/messages.rs` supplies the rest. `Plan::args` and `Side::name` spell the options back to the peer. The constraints inspected agree for normal inputs. The Lua layer compares empty polls with the spelling `"0"`, Rust with numeric zero. Whether alternate spellings reach Lua depends on normalization upstream.

Own the domain in one workload declaration. Generate choice parsers and renderers together, avoiding wildcard fallbacks such as any remaining string meaning echo. Represent ping separately from data, receive-only without send options and fragmentation as whole or a validated payload. Generate front-end validation and TOML projections from that declaration. Keep cost estimation in Lua and keep the independent peer's framing and observed count assertions. Both processes parsing the same plan is a deliberate check.

## KIT-022 - Manifests of fixtures are read and written by two loose formats

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`pki.rs::Manifest::read` and `fixtures.rs::manifest` implement parts of JSON independently. The reader ignores missing or repeated braces and optional commas, and the writer interpolates unescaped strings. Duplicate rejection is useful. Define one strict flat format, retain duplicate rejection and test malformed delimiters, escaping and all committed manifests. Cap fixture reads by kind before `common::read_fixture` loads a whole file. The current fixtures are committed test data.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**PKI inputs.** `fixtures.rs::manifest` writes pairs of strings. `pki.rs::Manifest` reads a map and the CRL, chain, `pki/load.rs` and `pki/web.rs` consumers each recover the applicable fields. The claimed flat JSON grammar is looser in practice. Braces can be absent or repeated, commas are optional and quoted interiors are stripped without JSON decoding. The CRL policy even assigns meaning to an absent `p256_issuers`. Define separate typed manifests for each fixture kind, with checked time, reference name, counts and expected outcome, an explicit format version and a single reader/writer. Require an explicit issuer choice when regenerating the fixtures. Preserve independent counts from the actual DER and bundle digest checks. They establish that the files match the declarations.

## KIT-023 - Commands, reports, measurement and fixtures of the benches are one program

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Split the bench binary internally into a command layer, a measurement library, workload modules and fixture authoring. Give the generator a separate executable so ordinary command dispatch cannot reach it. Keep shared typed fixture formats below generator and consumer. The current `common.rs` owns CLI grammar, error text, report formatting, phases, observer policy, proc inspection and fixture I/O. Moving proc sampling and statistics together would resolve the rank and tick discrepancies without coupling workload implementations. Keep measured programs and peers on opposite sides of the explicit wire contract. In particular the independent frame construction in `ws/shape.rs` is valuable.

Move host discovery to a leaf test utility without diagnostics. The bench currently takes `straumr-test-support-unobserved` through a renamed workspace dependency and aliases it back in `main.rs` to avoid the default observer. Test-support's program lookup need not pull socket clocks or event observation into the dependency decision. Retain `check_observer` as a build-level confirmation even after the split. Move the machine root fixture dependency out of generic support or pass it in. `machine.rs` reaches into a sibling TLS testdata directory despite having no Cargo edge to it. The separate test-TLS crate is the right side of the boundary for constructors using finished TLS types.

# Files and scratch space

## KIT-024 - The script tests write into the build directory

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The root `script-tests` rule explicitly permits writes under target. `scripts/tests/test_checks.py::scratch` creates the checkout's target directory and uses it for temporary directories including a test Git repository. Cargo owns that directory, can clean it, and can even be configured to build elsewhere. Use a private TemporaryDirectory under a test-owned scratch root outside checkout and build trees, with cleanup on exceptions. Keep writes declared. Extend test-scratch-outside-build-dir beyond two Rust spellings to Python and devtools file creation, and check resolved scratch parents. Cargo's own instrumented build outputs and nextest's own JUnit report are legitimate uses of their output trees.

## KIT-025 - Scratch trusts the folder that it is given

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Test support Scratch takes temp_dir on each creation, trusts it even when relative or under the checkout, and retries collisions forever with a line per attempt. A long root fails only at socket bind. A relative path can change meaning at cleanup. Resolve a short absolute private root once, validate it against project and build roots, cap retries, and retain the existing exclusive creation and unwind cleanup. Test relative, long, unwritable and colliding roots. The tests own each created child directory, never the parent.

## KIT-026 - SFTP benches work in the current directory

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

SFTP ops and transfer assume cwd is brokkr's iteration directory. A direct call puts local and remote under whatever directory the operator is in. Exclusive mkdir protects existing directories, but failure creating the second, an invalid target, or a failed session leaves earlier output. Make the iteration directory explicit as proxy and roots-load do, create one instrument-owned child there and use a guard on all paths. Use synthetic names for in-memory operations. Test a pre-existing remote, partial setup and a failed transfer without disturbing unrelated files.

## KIT-027 - Some benches write into a folder that may be in use

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Proxy isolation writes resolv.conf and nsswitch.conf before making home, roots-load writes numbered files, and settings appends starts. Reusing a supplied scratch directory can overwrite files, retain extra roots or count old starts. Give each a freshly created private subdirectory under the runner's iteration root and exclusive file creation. Validate the resolved root before covering /run. Check reuse and a symlinked parent. The fixture generator's explicit output belongs to the fixture maintainer. Stage a complete set beside that destination and validate before replacing existing files, with a failure test that preserves the original.

# Fuzzers

## KIT-028 - The configuration of the fuzz packages is compared loosely

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Directory-local cargo configs must be repeated for coverage and separate build directories, as must the brokkr project/profile files. `scripts/check_workspace.py::fuzz_errors` compares normalized TOML. Its checks for project and target-dir are conditional on presence. Deleting one such key can disappear in normalization, and matching wrong profiles pass equality. Require the keys, package names from manifests, distinct directories, coverage flags and the assertion/overflow profile. Keep the runtime counter check. Test missing keys on one and both sides. The host restriction is x86-64 GNU Linux for timed coverage, distinct from portable seed replay.

## KIT-029 - Which sources a pass covers is approximated

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`sources` approximates Cargo by dependency name, following even inactive optional or target dependencies, and includes whole crate directories. The WS wrapper imports the sibling fuzz runner outside its own package and the engine subdirectory. Runner changes there can change interpretation without invalidating a WS pass. Compare source inventories to workspace metadata, explicitly include runner and out-of-package inputs, and test renames and a changed shared runner. A before/after Git check cannot detect an edit undone during the run. Bind a result to the actual build snapshot if that assurance is needed.

## KIT-030 - The outcome of a fuzz run is read from prose

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The CLI and wrapper communicate via prose prefixes. An expired initial queue emits time expired and exits 1, but the log only says no result, exit status 1. Seed failures, missing coverage and unsuccessful saves also lose detail. `logged` can lose the original failure if the final Git query or append fails. Define a bounded machine result with separate expiry, seed, target, I/O and runner outcomes and a single human renderer. Extend the existing mock child tests to malformed, repeated, missing and interrupted records. Keep the exit-status cross-check.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**A timed run has more outcomes than a boolean.** In `devtools/fuzz/engine/src/lib.rs`, `run_status` knows replay exhausted the budget without mutation, including the boundary where zero initial inputs remain. The test `expiry_during_replay_or_on_its_last_input` pins that distinction. `fuzz` prints it then returns the same false as for a saved failure. Python recognizes only `passed, ` and `FAILED ` plus exit status. Expiry becomes "no result / exit status 1", indistinguishable in the log from a build failure with that status. A seed mismatch or failure to save an artifact also travels by a different route. Use a terminal record with variants for completed mutation, expired during initial work, failed input, invalid seed suite and infrastructure error. Include runs, remaining inputs, elapsed time, seed and artifact status where applicable. Require exactly one matching terminal record and compatible process status. Preserve a missing record as its own outcome for process death. The exit status is a valuable independent confirmation.

## KIT-031 - The log of runs is read and written without a lock

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The log is read in full and reversed per target, malformed rows silently disappear and append happens after the brokkr subprocess releases its lock. Two wrappers can decide to run the same work. Tail position, complete rows and edits by a human are conventions. Use a runner-owned lock around log updates and recheck eligibility when admitted, validate the table and index it once with refresh. Test concurrent writers and malformed tails. The durable append-only log belongs in reference as specified. Corpus and artifacts belong under their respective fuzz package directories.

## KIT-032 - The time limit of an input is checked after it returns, and not alike in each mode

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The engine's five-second input limit is checked only on return. Fuzz and minimise time the target again around mark validation, unlike replay and smoke. Seed checks and loading the entire queue precede the timed loop. A stuck target never returns to the check, and the wrapper blocks reading stdout. Use one deadline policy with an injectable clock, an external watchdog that can stop and reap a wedged worker, and preserve the current input before work that might never return. Test exact expiry, hung worker, slow seeds and timeout during initial replay. Keep the existing requirement of at least one mutation.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

In the fuzz engine `marks_of` calls `check_time` around the target. `minimise` times `run_other` again, including the milestone difference, and `fuzz` adds the unwind boundary. Both repeat the strict greater-than comparison. Smoke and explicit replay use only the inner verdict. An input just inside the limit can therefore be saved as slow and replay successfully even at identical target cost. The boundary test exercises only `check_time`. Have one invocation return elapsed time, observations and typed failure for every mode. Keep coverage capture and artifact disposition outside that decision. An elapsed check after return cannot interrupt a hung call. A process watchdog, if required, is a separate outcome.

## KIT-033 - Stored inputs have no limit on their size

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

MAX_INPUT bounds generated mutations. Disk corpus, regression and replay paths use unrestricted reads. `inputs` sorts every entry, including non-files, `fuzz` queues all bytes and minimise keeps all hit vectors. Some targets truncate independently, others assume the cap. Define separate generated and stored input policies allowing intentional large seeds, reject non-regular files, budget bytes and entries, stream the initial replay in the same order and bound minimisation storage. Test oversized fixtures and an exhausted budget with a named path.

## KIT-034 - Saving an input can overwrite or leave half of it

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`save` writes directly to a 64-bit content-derived name, overwriting anything present without comparing contents. Interrupted writes can leave a partial corpus item. Minimise assumes the directory stays idle through deletion. Use a per-package corpus guard shared by the tools, compare an existing file, publish complete files atomically and refuse to remove a changed entry. Test an injected name collision and interrupted write. Attach target, path and operation to bare filesystem errors. A panic during minimisation currently has no preceding per-file announcement.

## KIT-035 - Coverage relies on every worker having ended

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The engine's global MODULES mutex protects registration, while clear and snapshot rely on all instrumented workers having ended. Target's function signature cannot enforce this. Keep instrumented work within a scoped execution boundary and require a quiescence check before counter access. Ban detached spawns in targets and review transitive executors. A source lint alone cannot establish quiescence. `fuzz-ws/src/line.rs::fire` already separates extracting wakers and calling them, a useful precedent for the test clock.

## KIT-036 - Dates and random numbers of the fuzzers are copies

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`fuzz/src/pq.rs` duplicates fixtures' 2024-2044 validity and 2030 verification instant twice. These are different from test support's 2049 expiry and deliberately pinned in simulated time. Use fixtures::validity and fixtures::now within fuzz, with a check for non-scenario literals. Keep the individual CRL and staple windows independent. Test support random::fill and engine Rng also duplicate a xorshift64* step but seed normalization and byte selection differ. Share only the step in a small dependency-free owner or pin both sequences with vectors. Seed zero aliases u64::MAX in the engine. Document and test that mapping.

## KIT-037 - One guard of the engine can never be needed

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

One provably redundant branch is the empty-seed guard in `engine/src/lib.rs::fuzz`. Successful check_seeds requires a nonempty union of marks, impossible for zero seeds. Return a validated nonempty seed set and test empty and all-refused sets. I found no evidence to retire short.py, the WS wrapper, the internal peer commands or the manual cross-target sweeps. Their callers or distinct debug, directory and platform roles are visible. Check reachability against the dispatch inventory and documented manual entry points before deleting whole tools.

## KIT-038 - A target can have the name of a command, and a milestone can vanish

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**Target identity and milestones.** `Target.name` serves CLI, log and directory naming. `check_targets` checks uniqueness and a nonempty list but allows an empty name and reserved verbs. For example a target named `minimise` collides with the two-argument command. Introduce a validated single-component target name disjoint from command syntax. Give each target a closed milestone enum for `Marks`, `Seed.reaches` and counts, erasing to printable identifiers at registration. Currently the union of strings in seeds is the whole known vocabulary. A mark removed from both a seed and the run can vanish without a failure if other marks remain. Require each declared mark to have a seed witness. Retain exact equality against independently written seed expectations and the check on novel inputs.

## KIT-039 - Scripted input has two vocabularies

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`devtools/fuzz/src/tls_stream/script.rs` decodes header bits, cues, peer deeds and application operations. `tls_stream/seeds.rs` imports the broad tags but independently assigns driver bits, TLS version, phase flags, cue numbers, read modes, brief polls and peer operations. Examples that agree today include update at application selector 7 and panic at failure scale 3. Seed mark equality can survive selecting an unintended operation reaching the same marks. Define the canonical encoder alongside the total byte decoder and use typed instructions in seeds. Retain aliases in arbitrary input decoding and fixed raw regressions. Check decode of canonical encodings, including size scaling and patience sharing argument bits.

`script.rs::PANIC` also borrows `ErrorKind::Unsupported` as an instruction. Both read and output handling in `world.rs` interpret that failure as a throw. Use a distinct scripted action crossing the simulated wire boundary so a genuine unsupported error remains observable. Replace `tls13` and `at_server` with version and endpoint choices in the plan passed to the world and driver. The real peer and the independent witness should keep judging actual behavior separately.

## KIT-040 - A block size of the encoder is written in a harness

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`devtools/fuzz/src/gzip.rs` uses its own 65,535 in an output bound based on the number of blocks and cuts. `straumr-server/src/web/compress/deflate.rs` publishes the same `BLOCK` to the module already compiled by that harness. Use the encoder's block capacity for that implementation-dependent bound. Keep independent decompression with zlib-rs and independently chosen boundary cases.

## KIT-041 - The engine belongs to one of the packages that use it

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Move the shared engine and Python runner to sibling tooling locations. Today `devtools/fuzz-ws/run_all.py` imports its sibling package's runner and both use an engine nested under the general fuzzer. The general package directory includes the engine and runner in its source identity while the WebSocket source walk reaches the engine through Cargo but omits the imported runner. Decide explicitly whether a runner protocol change invalidates evidence. Give it a version independent of the target source list. Split engine execution and seed contracts, coverage capture, corpus storage/minimization and CLI reporting. The timer and verdict belong to execution.

Reduce both binary roots to registration and entry points. In particular `devtools/fuzz/src/main.rs` mixes DER, PEM, ClientHello, HPACK, H2 client/server driving, proxy properties and seed creation. Put seeds and properties beside their respective target definitions. The WS root similarly embeds frame and event observation. Keep `engine/src/wire.rs` as a shared simulation primitive, with driver-specific scheduling and expectations in each suite.

Replace cross-tree Rust source imports with explicit test APIs. `fuzz/src/http1.rs` compiles HTTP-core's integration test common module and `fuzz-ws/src/main.rs` compiles WS test masks. Extract only the shared test vocabulary into unpublished helper libraries. `fuzz/src/gzip.rs` recompiles private deflate and Huffman files with a dead-code exception. Give low-level construction a narrow test instrumentation entry in the owning crate and keep the public reply exercise alongside it. The build's `no-included-code` pattern addresses `include!` and gives no inventory of these path dependencies.

# Shared test crates and family tests

## KIT-042 - Programs of the host are looked up and judged apart

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`test-support/src/lib.rs::find` rereads PATH and probes fixed OpenSSH directories. Unset PATH becomes empty and can search cwd. Metadata and absolute-path errors become missing, any Unix execute bit suffices, and Windows can skip a program that could not be inspected. `checked_program` caches one OpenSSL verdict globally without its path, while resolution happens afresh. `host_peers_are_installed` calls require_path, skipping that check entirely. Resolve a host program and its capability verdict together, separate absent, inaccessible and incompatible, check actual capability once per selected path and use the same inventory in CI. Test unset, empty and relative PATH, two candidate executables, failing version commands and Windows skips. Bound output and runtime of the probe.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-test-support/src/lib.rs` accepts an arbitrary program name. The name selects search directories, optionality at the call site and whether version validation runs. `host_peers_are_installed` uses `require_path`, so finding OpenSSL there proves presence alone. `checked_program` caches one refusal or success for all OpenSSL paths in the process. Bind a resolved program and its validation to the same path. A host tool declaration should own the name, search hints and capability probe. Keep required, platform-optional and explicit-path requests separate. Report missing, unrunnable, unsuitable and usable distinctly.

## KIT-043 - Who owns a variable of the test environment is enforced in part

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Environment ownership is partly enforced. `test-environment-owners` and `environment_errors` match only quoted STRAUMR names made of uppercase letters and underscores and compare a set from exempt files to the guide. They miss digits, duplicate owners and non-prefixed control variables. Test root, survey inputs and patience are interpreted on first use, sometimes in a worker. Relative paths depend on cwd. Use a typed environment snapshot per selected command or test group, validating only the external inputs that group needs. Check names, multiplicity, empty and non-Unicode behavior and the guide against that schema. Keep an explicit list of private re-exec markers.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Keep `brokkr.toml` as assembly and separate dependency/feature policy, platform execution, test-environment ownership and crate-specific source rules. The payoff comes from generating repeated decisions, beyond splitting files. For example `test-environment-owners` excludes five files as a group. `environment_errors` unions their string literals using another copy of the same character pattern. Moving a variable into the wrong excluded file or declaring it in two owners leaves the union unchanged. A digit in a new name falls outside both patterns. Declare variable, exact owner and value domain together, generate the ownership rules and check declarations individually. Use textlint for lexical bans and actual typed or execution evidence for semantic requirements.

## KIT-044 - The reader of the proxy guide stops at a blank line

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The proxy guide reader takes a table until the first non-row and only requires it to be nonempty. A blank line can silently drop later cases. It ignores text outside backticks and removes a handwritten list of proxy environment spellings. Validate the complete section and variable inventory, including case behavior on Windows, and test an interrupted table and stray assignment. The two resolver results are independent evidence and should remain so.

## KIT-045 - Helpers of peers poll and wait without a common rule

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`eventually`, its async counterpart, peer accept/peek, server next and clock run_out repeat 1 ms polling. Server retries interruptions and aborted accepts, accept_until returns them. Peer connect/connect_as block before installing the limit and accept inherits listener behavior. A caller can mistake a per-read guard for an establishment bound. Give test peers explicit establishment and operation deadlines, share polling and transient-error handling, keep an intentional unbounded API visibly separate. Test expired-but-queued, interrupted and silent cases. `arrived` in full.rs sees only a 1024-byte prefix, so a larger expected message can only time out. Accept an explicit expected bound and report the observed size.

## KIT-046 - Guards of tests can leave their thread behind

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`watched` sends completion before joining the worker. Thread-local destruction can still block the join after success. On timeout it deliberately detaches the worker. `guarded` depends on a successful interrupt and skips joining on work panic. `HandClock::run_out` detaches and prints on expiry without failing its caller. Use owned guards with failure propagation and explicit cancellation, and subprocess isolation for genuinely uninterruptible work. Test a stuck destructor, failed interrupt, worker panic and a missing sleep. No in-process timeout can forcibly join arbitrary Rust code.

## KIT-047 - The test server and the family's own end in different ways

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Test Server::concurrent starts one scoped thread per connection. Stop is effective only when accept returns WouldBlock, so more connections can extend drop forever. A handler can keep making progress within per-read budgets indefinitely. Family common::serve has a separate count-limited accept loop and raw join handle. Provide one harness with counted, serial and bounded concurrent modes, a finite drain policy and checked completion. Test continuous arrivals, a stuck handler and concurrent panic, preserving service to connections known to be queued at normal shutdown.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`tests/common/mod.rs::serve` returns an address and a detachable join handle with an I/O result. `straumr-test-support::Server` instead drains pending connections on drop and propagates panics. These are different completion contracts. Add an exact-count server handle with an explicit finish that joins and propagates errors, and bounded cleanup on abandonment. Keep exact-count and drain-until-empty policies distinct. The existing test for serving everyone queued belongs to the latter. A socket operation timeout alone does not bound an entire handler or a join.

## KIT-048 - Heads are read without a limit and printed whole

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`head.rs` reads until CRLFCRLF with no byte cap, prints the entire partial head on failure, and head_so_far conflates EOF, interruption and other I/O errors. Family common::tunnel and no_descriptors have more unbounded line readers. Use one bounded reader preserving bytes after the delimiter and returning a typed partial outcome. Show length, stage and safe field names only. A partial Authorization, Proxy-Authorization or Cookie value can reach panic output and CI JUnit today. The fixtures I saw were synthetic. I found no evidence of live credentials in the reports. Test with sentinel values, malformed UTF-8, interrupted reads and missing terminators.

## KIT-049 - The hand clock still reads the wall clock

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

HandClock::at still samples wall time, even for dated and undated construction that overwrites it. SkewedClock uses unchecked addition and a private 5 ms recheck. Paused time detection spins up to 50 million system reads and assumes the host clock advances. Supply both initial times explicitly, check arithmetic and move runtime construction and paused-time proof into one owner. Test overflow, unavailable wall time and a stationary source. Real system measurements still need real clocks.

## KIT-050 - Dates and keys of test certificates are plain values from the system

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Test TLS properly converts shared date seconds because support cannot depend on TLS. Its equality test pins the intended dates. Recent validity now spans exactly 90 days in the working file. It still reads SystemTime directly and subtracts a day unchecked. Localhost generates an OS-backed P-256 key and loopback invokes the generating constructor. Expose supplied-time and supplied-entropy fixture builders with convenience wrappers and test boundary dates and entropy failure. Keep system-verifier tests on actual recent dates. Extend test-validity-owner to fixture constructors beyond its current literal UTC spelling.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-test-support/src/dates.rs` hands out bare Unix seconds and a pair. `straumr-test-tls/src/lib.rs::between` assigns order and units. Put a named inclusive validity interval of Unix seconds below TLS, with checked construction and first-expired derived from its end. Keep the X.509 conversion above TLS. The calendar assertion and recent span test check different properties and should stay.

`ServerCertificate` has independently writable public certificate and key fields. The constructors establish a matching pair but `identity` later assumes one and unwraps. Make the pair private with borrowing accessors and explicit consuming parts. Give tests needing mismatches a separate raw construction path. Keep the distinction between DNS-only localhost and loopback with an IP address.

## KIT-051 - The search for freed memory is one per process

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`freed.rs::search` leaks each marker set for reader lifetime, has two process-global atomics, permits nested or overlapping searches and leaves monitoring active on panic. A single-test binary does not guarantee a single invocation. Use exclusive scoped registration and unwind reset, with reader quiescence before reclamation or a single immutable installation per child. Test overlap, panic and a second search. Its unconditional unsupported-architecture compile_error also excludes every support user on RISC-V even when nobody uses Freed. Gate the special instrument and dependent evidence explicitly, check an ordinary support build there and ensure unsupported evidence is reported separately.

## KIT-052 - The signals test can lose its child

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Family signals::Reader installs its cleanup owner after blocking accept and the initial byte. A child that exits before connecting can strand setup. `said` reads to EOF without checking exit status and drop ignores kill and wait failures. Linux task state inspection depends on readable procfs and stable task entries. Use the guarded process owner, timed handshake and explicit status plus a bounded transcript, and test a child dying at each stage. Include PID and operation in procfs errors.

## KIT-053 - Roles of the SFTP peer are spelled twice

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Family SFTP roles use Debug as a protocol and a separate parse list. The VERSION bytes in sftp_contract recur in entropy's fake session. The peer allocates the declared packet size, indexes the body without checking minimum length and treats any prefix read failure as normal end. Give the family crate a shared protocol module with a single role table, version packet, explicit length bounds and clean EOF handling. Test every role and short frames. The private reap interval is checked by source spelling against HEIR_PAUSE, a useful cross-boundary check but sensitive to formatting. Check the duration relation in the owning crate against a shared fixture value instead.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Make `src/sftp_contract.rs` a library module shared by the peer binary and integration tests through Cargo. `Role::argument` uses Debug and `Role::parse` separately lists nine variants. A new role can print but fail round-trip. Generate stable spelling and exhaustive parsing from a single role declaration. Give roles requiring a callback address a payload in the launch plan. Keep the process behavior in the executable and the independent session assertions in the tests.

## KIT-054 - Private defaults are checked by searching the source

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`settings.rs` is strong where it compares guide rows to public defaults and resolves method tokens. For private settings it searches flattened source including comments and checks literal initializers, as for WS goodbye and proxy tuning. Dead text can satisfy a search and harmless expression changes can fail one. Put private-value assertions in crate-local tests or generate an inventory from the actual definitions. Retain strict table shape and independent behavior checks. Mutation fixtures for the checker should move a former value into a comment and change a live initializer.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Move private-default checks beside their crate's constructors. `tests/settings.rs` reads source text, flattens whitespace, checks bindings and builds display strings, including the proxy tuning, connector and resolver checks. Code spelling can change without behavior changing, while a later override can leave the expected initializer intact. Export a test-only typed projection of effective defaults or check them inside the owning crate. Let the family layer compare typed settings and units to the guide tables. Keep the existing public field and method bindings and the live two-reader comparison in `proxy_variables.rs`. Those exercise externally visible behavior.

## KIT-055 - Family tests of several subjects share a file

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-family-tests/tests/family.rs` combines app and origin construction, TLS/ALPN variants, blocking and runtime clients, WebSocket handoff corpora, framing and proxy refusal causes. Separate the HTTP/WS grammar handoff corpus from end-to-end transport scenarios and group proxy cause checks with the typed failure cases of `errors.rs`. Keep that file's display expectations distinct from source-chain and retry assertions. Put origin, trust and ALPN selection in a fixture returning named fields instead of `(Acceptor, Acceptor, RootCertStore)`. Swapping the two acceptors changes negotiation without a type error.

# Gate, lints and CI

## KIT-056 - The gate's lists are repeated, and checked in parts

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

brokkr's all, doctests, windows-all and macos-all need explicit package and feature lists because the virtual workspace and separate invocations require them. `check_workspace.py` checks the four inventories against manifests. Keep that check, generate repeated lists if possible and verify lane-specific environment and target settings separately. The local native declaration is unconditional because of the owner's Cargo config. A host building the baseline locally still opts out of the baseline assertion. Bind it to an explicit native recipe and retain the baseline CI check.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

Cargo manifests determine workspace membership and available features. `brokkr.toml` enumerates them in all, doctests, windows-all and macos-all. `scripts/check_workspace.py` reconstructs them and compares sets, catches duplicates and handles the deliberately different alone sweep. The three workflows select the Cargo workspace with all features. Generate the four explicit projections from the inventory where Brokkr requires lists. Keep package-local feature unification, default/minimal builds and forbidden dependency edges as explicit distinct policies. The inventory check alone does not guarantee that a named doctest lane still runs doctests.

`devtools/{fuzz,fuzz-ws}/.cargo/config.toml` and their Brokkr configs repeat the instrumented build. `check_workspace.py::fuzz_errors` compares them after removing project and target directory. It validates those keys only when present. Removing a key from just one file can pass normalization, and losing coverage flags from both would preserve equality. Generate from one coverage specification with required per-package paths. Keep the engine's runtime check for actual coverage. The two thin Python entry points should obtain package identity from their manifests.

## KIT-057 - Probe lanes do not have to be different

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`brokkr.toml` names the same probe tests in three lanes. `scripts/ci_required_tests.py` splits PROBE and PROBE_X86_64, maps architectures to reports and recognizes source cfgs by regex. `check_probe` checks three lists and substring uniqueness. It does not require the three distinct CPU environments, correct package or test binary. Three copies with the same mask could satisfy that check. The two crypto mask lanes separately repeat their own pair of filters. Define a lane as suite, binary, cfg, CPU profile, architecture predicate and evidence requirements. Expand the profile matrix once. Keep checking actual per-platform execution through JUnit. Source presence alone cannot prove it.

## KIT-058 - The workflows repeat their steps, and checks go by indentation

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

All three workflows repeat checkout and upload pins, Rust toolchains, nextest installation, peer setup, workspace/probe tests, artifact locations and timeout policy. OS archives and hashes necessarily differ. `ci_errors` already checks Rust version, a single nextest version across workflows, step versus global timeout and total job budget. It relies on indentation and does not bind the hashes to version/target, check action pin equality or verify that each job still invokes required-test validation. Check a per-platform manifest or generate the common steps, preserving native shell status handling. Test a missing validation step and a divergent pin. A checksum mismatch is currently caught only during installation.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`.github/workflows/{macos,windows,rust-1.95}.yml` independently sequence workspace build, nextest, report copy and validation, probe build and validation, doctests and artifact collection. macOS and Windows separately schedule the ignored proxy settings test. The report location is shared by successive invocations, with workspace and probe distinguished by when the copy happens. `.config/nextest.toml` supplies the path and success-output retention. `scripts/check_workspace.py::ci_errors` checks indentation-shaped budgets, toolchain and nextest pin agreement. It cannot establish that each required step still runs. Use a common stage runner that owns command, environment, fresh result destination, validation and archive as one operation. Keep OS provisioning and shell adapters in workflows. Test that a missing fresh report cannot reuse the preceding one. No failed CI run is inferred here.

## KIT-059 - Reports of two lanes have one path

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The workflows copy the same target/nextest/ci/junit.xml twice, relying on order and removal before the probe despite a separate probe Cargo directory. Windows suppresses every removal error. Linux and macOS use rm -f, which can still fail. Nextest config and the workflow paths must agree. Use distinct report paths per lane or verify removal and freshness before copying. Keep nextest as owner of its report and CI as owner of the archived copy. Check report paths against the profile and test stale, missing and wrong-lane reports.

## KIT-060 - That a test was skipped is known from its output

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Passing output is retained so `ci_required_tests.py` can find the exact SKIPPED prefix. The test-skip-owner lint and the single Rust writer are useful. The Python reader prints all skips but fails only required tests. Direct stderr errors are discarded, and the English prefix is a second protocol definition. Add a cross-language fixture for skip, duplicate, absent and successful cases and an explicit policy for optional skips. Archive bounded redacted output, including child summaries. Doctest timeout reporting similarly relies on DOCTEST_TIMEOUTS in every workflow and a writable log. Preflight the sink and require evidence that the runner was invoked, since an absent file alone cannot distinguish a working guard from a missing one.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-test-support::skipped`, the `test-skip-owner` textlint and `ci_required_tests.py` agree on a line prefix. The checker reads captured output and rejects skips for required tests. Loss of success-output retention would remove this evidence while an otherwise passing JUnit case could still satisfy the checker. Make a required capability return explicit completion evidence or require a positive completion marker for conditional cases. Check the report configuration as part of the stage contract.

## KIT-061 - The lints for production leave the tools without rules

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

The build's lock, thread, process and panic ownership rules intentionally exclude much of this tooling. A blanket application of production diagnostics would interfere with tests of observers and measured allocation windows. Add narrower rules for subprocess guards, scratch creation, control output and callbacks under locks in these directories. Use negative examples in script tests for each rule. Protocol-specific expected answers, measurement validity on a new host and the usefulness of operator prose still require human review.

## KIT-062 - Names of CPU masks are checked by the layout of a file

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Mask names cross a packaging boundary through a formatting-dependent test.** `cpu/levels.rs` lists common names twice because x86 profiles have to resolve to portable elsewhere. `brokkr.toml` spells the two sweep masks again. `brokkr.d/benches-crypto.toml` offers a subset plus the Lua sentinel none. The current subset agrees. `workspace_cpu_masks_resolve` splits on exact TOML layout and silently skips the file if absent, intentionally allowing a packaged crate to run. It checks choices in one direction and never reads the actual sweep declarations. Generate the common profile names once with per-architecture features. Move workspace conformance to a required repository check using a TOML reader, checking sweep values, default, choices and sentinel handling on every target. Leave the packaged crate independent. The Lua tests already check the options constructed for none and named masks.

*Design hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Move workspace configuration parsing in `workspace_cpu_masks_resolve` to workspace test tooling. It currently depends on literal TOML formatting and silently has no workspace file to inspect in a packaged crate. Expose a test/probe catalogue for that integration check. Keep the architecture-specific mask assertions in crypto.

## KIT-063 - The comparison with the compiler assumes one

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The compiler comparison assumes a compiler and a target.** `cpu.rs::implied_features_match_the_compiler` chooses runtime RUSTC or rustc on PATH and queries Linux GNU x86 or Linux musl Arm regardless of build target. Its baseline subtraction means only differences visible above that target's baseline are checked. A different toolchain can give a misleading pass or failure. A launch error omits the executable, and an unsuccessful query omits the target and requested feature from the assertion. Have the build runner pass the compiler identity and target, record both with the feature on failure, and retain the synthetic targets as explicit additional controls. Check command construction with injected paths and targets and compare compiler identities in CI.

## KIT-064 - The guard of the baseline has a list of its own

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The baseline guard has a second feature inventory.** The generated COMPILED_IN covers the dispatch table. `build_stays_within_sandy_bridge` adds a hand list of unprobed features. The source and `CPU.md` acknowledge the limit. A newly enabled compiler feature outside both lists escapes this test. A native binary can execute unsupported instructions before any dispatch decision. Keep the unit test and have the distributable build check the compiler's full target-feature cfg under the effective build flags against an approved baseline for that target. Exercise the check with an extra feature outside the token table. A runtime mask cannot enforce build flags.

## KIT-065 - The lint exceptions for casts cover too much

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**Lint scope.** `docs/lints.md` lists arithmetic modules with broad cast exceptions and omits ML-DSA. `mldsa/mod.rs` allows truncation for the whole subtree, including the DER code alongside polynomial packing in `mldsa/encoding.rs`. The packing cast there has an arithmetic purpose. Split packing from DER or scope the allowance to packing and arithmetic only. Enforce with a module-allowance inventory and a deny on the DER reader. No incorrect cast is claimed.

## KIT-066 - What a redesign of the tools should show

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

1. Exercise the scheduler with a pass followed by a failure, invalid requests against a warm history, unknown provenance, expired replay, missing terminal record and a later resolving pass. Assert both the decision and the recorded reason.
2. Round-trip every command and peer record. Inject duplicate and missing scalar fields, a sparse histogram, counter regression and mismatched epochs. Confirm malformed fixture requests have no side effects.
3. Pin percentile ranks and missing-value behavior across all families. Supply a synthetic non-100 tick rate and verify CPU duration. Check phase ordering including early error and marker loss.
4. Generate lane fixtures with one omitted mask, a repeated mask, the wrong binary, a missing report, missing success output and a required test that skipped. Each should fail for its own reason.
5. Exercise child selection with zero matches, wrong case, child panic and confirmed completion. Exercise exact-count peer teardown independently of queue draining. Keep independent wire observations, fixture contents and execution checks as the final evidence.
