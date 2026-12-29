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

## SET-004 - The client's defaults have several owners

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Defaults have several owners.** `client.rs` supplies 120, 30, 600 and 1 second for the head, idle, total and continue timers, 30 and 10 seconds for pings, 60 seconds and 8 entries for idle retention and 64 per origin. `limits.rs` owns body limits, the total connection count, other protocol limits and scheduling intervals. Socket tuning owns connect and keepalive. The four policy enums have derived defaults and `Config::default` names the same four variants again. They agree today. Move client choices to the existing limits module, consume the enum defaults, and continue using socket defaults from their owner. Apply the chosen-number rules used for HTTP core in `brokkr.toml` to client production modules, including indirect calls like `secs(120)`. Test equality of the enum defaults with the effective config.

## SET-005 - The transport's chosen numbers have no complete list

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`src/limits.rs` collects many client limits. `socket/tuning.rs` owns connection timeout, stagger and default DNS places. Other choices sit in `socket/connect.rs` (three port attempts), `socket/unix.rs` (16 immediate read retries), `socket/reactor.rs` (1 ms Windows timer), `tls/roots.rs` (16 concurrent loads), `ClientLimits::default` (100 response fields, 32 streams, 8 MiB connection window, 32 MiB buffered bodies, 256 connections) and `src/client.rs::Config::default` (timeouts, idle pool and per-host counts). Port retries have a useful injection seam for outcomes but the test repeats the count. The Unix read loop makes up to 17 interrupted calls before yielding, while TCP uses poll_stream on the first interruption and straumr-time's at_once uses 64 attempts with a different terminal meaning. These policies need named rationales. A common literal alone does not establish common intent. In particular H1_READ_AHEAD expressly has its own meaning, and DNS and trust jobs have independent resource pools.

Use an always driver-enabled tuning module and a high-level section under the high-level feature. Keep the public settings and checked constructors as the interface. Give fixed implementation choices names and reasons, including why any are platform-specific. Use a nonzero port attempt count because the loop decrements before trying. Use `Limits::new().max_headers()` if the 100 is meant to track the core's HEADERS as interim already does, otherwise name the independent client choice. Add HTTP client equivalents of the tuning-owner and named-value rules in brokkr.toml described in docs/lints.md, scoped to production with explicit protocol and OS exceptions. Test interrupt and retry boundaries with injected results. Do not turn every scratch buffer into a public setting.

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

## SET-011 - The rule for WebSocket's numbers misses the public ones

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**The tuning rule misses several kinds of chosen number.** In `brokkr.toml`, `ws-tuning-owner` matches private or restricted-visibility numeric constants and the short spelling of Duration. The public defaults and input bounds in `src/limits.rs`, the public `OPENING_TIMEOUT` in `src/opening.rs` and an inline initial response capacity of 160 in `Acceptor::finish` are outside it. Even the qualified type and initializer used for `GOODBYE_TIME` would escape it if moved. The 160 is a reservation hint, not a bound on the response. `src/tuning.rs` has the internal thresholds and opening budgets, while `Keepalive` in the adjacent driver scope has two more public defaults. Adopt the inventory pattern in commit 75be4664's server tuning module. Put choices there and derive public constants from them, or explicitly index the public owners there. Extend the rule to public and qualified declarations with exceptions for wire constants, and require a named capacity or computed size at allocation sites. A lint can check the spellings. Review must still decide whether two equal numbers mean the same thing. The three 64 KiB defaults for input, retention and send-ahead are independent.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The tuning rule misses public defaults.** `src/tuning.rs` holds private budgets. `Dialer::DEFAULT_TIMEOUT` in `src/dial.rs` owns 30 seconds, `Keepalive` in `src/keepalive.rs` owns 5 and 60 seconds, and `src/opening.rs` owns the 10 second `OPENING_TIMEOUT`. These are distinct policies. The `ws-tuning-owner` pattern in `brokkr.toml` misses plain `pub const`, qualified duration names and inline constructor expressions. The numbers section of `docs/lints.md` omits this rule. Put the values and rationale in tuning, derive the public constants therefrom, cover both visibility forms and qualified paths, and add lint fixtures. Keep the API table checks in `straumr-family-tests/tests/settings.rs::guide_websocket`. They already compare most public values correctly. The dial default check, however, depends on two initializer fields being adjacent in the source. A crate-local assertion on the constructed dialer or an inspectable settings value would test what actually takes effect.

## SET-012 - Two choices of the server's certificates are not in its list

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Two TLS lifetime choices bypass the tuning inventory.** `tls.rs::Identity::self_signed_with_sources` uses one day of backdating and `365 * DAY` after issuance. `tls/aging.rs::stage` encodes the warning fraction as multiplication by 10. A day is a unit explicitly excepted in `brokkr.toml`. The number of days and fraction are policy. Neither the named-duration nor the named-size pattern catches these expressions. Name them in `tuning.rs`, distinguish backdating from forward lifetime and keep the strict inequality. Extend the aging boundary tests with a generated certificate checked against the supplied wall clock. Check the fraction in the diagnostics rustdoc and guide against the named policy, or generate their wording. The existing time and entropy injection points are useful.

## SET-013 - Some numbers of the proxy search escape the rule

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Some chosen numbers evade the owner rule.** `proxy-tuning-owner` matches typed const declarations. The 1024-byte hostname buffer, two NetworkManager attempts and UDP probe endpoints are inline. `POLL_PART` is fixed to NonZeroU32::MIN. Its rationale records a deliberate schedule, so give the helper backoff a named constructor and test the schedule. `guide_proxy` and `guide_proxy_limits` in `straumr-family-tests/tests/settings.rs` already check many bindings and prose claims. They do not tie the 8-script cache, 256-name cache, 5-second unknown-name pause, helper OUTPUT, PAC_ROUTES, PAC_PLACE_BYTES, glob budgets and redirect count together with their documentation. In particular helper OUTPUT, files BYTES and SCRIPT_BYTES happen to be 1 MiB but cover different resources. Publish an inventory by owner and unit, extend the checks from commit 75be4664 and lint inline sizes and retries. Preserve independent boundary assertions such as the 32-route test. OS codes and grammar widths belong to their respective adapters.

## SET-014 - The rules on TLS limits miss the connector, tables and platform codes

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The existing limits lints cover declared numeric constants in selected modules. They do not cover connector code, inline literals, path tables, signed platform codes or the excluded Windows key-log file. Extend them narrowly by ownership domain and use behavior tests for the cross-crate and external contracts. I found no production stdout or stderr write in the scoped modules, no automatic SSLKEYLOGFILE environment lookup, and no evidence that their test scratch files belong in another tool's directory.

# Numbers with more than one owner

## SET-015 - The limits on RSA keys are outside both lists of TLS

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`src/signature_registry/mod.rs` owns `DEFAULT_MIN_RSA_BITS` at 2048 and `SignaturePolicy::MAX_RSA_BITS` at 8192. Neither owner lint in `brokkr.toml` covers this directory. The ceiling repeats `straumr_crypto::rsa::RsaPolicy::GENERATION.max_bits` with a compile-time equality assertion. The direction of dependencies prevents crypto reading the TLS policy. TLS can read the crypto value directly if equality is the contract, or retain the assertion for independently chosen limits. The default floor also matches generation today but governs a separate decision. The CT log floor in `x509/sct.rs` is explicitly independent.

Put chosen verification limits in the trust inventory, keep the public associated constant as its projection, and extend `tls-trust-limits-owner` and the guide checks to the registry. Preserve the generation assertion and size boundary tests. Check the 2048 claims in `policy.rs`, `docs/security.md` and `docs/tls-trust.md` against the public policy. Avoid coupling the log policy to profile tuning.

## SET-016 - The time to drain after a refusal is written by the server and by WebSocket

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Two owners for the end of a refusal.** `GOODBYE_TIME/BYTES` explicitly follow `straumr-server/src/tuning.rs::DEFAULT_LINGER_TIMEOUT/BYTES`. Both are 1 s and 1 MiB. The family test pins WebSocket source text to literals, with no equality check against the server. The protocol crate has no server dependency. Keep that boundary and put a shared refusal-drain default in a common HTTP layer, or have a family test compare both effective defaults. The private WebSocket pair cannot be varied per test or application. Give the shared drain operation a budget parameter so tests can exercise exhaustion with a small allowance and an injected deadline. The outer opening deadline already caps it.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Two copies of the refusal drain policy agree today.** `GOODBYE_TIME/BYTES` explicitly promise the server defaults. `straumr-server/src/tuning.rs` spells them again as `DEFAULT_LINGER_TIMEOUT/BYTES` (one second and one MiB). Neither driver should have to depend on the server for these. Put the pair in the shared HTTP layer or compare both against each other in a family test. The present family test pins the WS declarations, both cap expressions and prose by source strings. `tests/refusals.rs` exercises the behavior. Pass a drain policy into the shared opening routine so tests can vary either dimension independently. Keep the whole opening as the outer bound. The equal-sized late Close search and the one-second wait for a final answer have different jobs.

## SET-017 - Parked sessions and WebSocket have the same limit on output by hand

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Shared numeric defaults and derived limits.** The 32 MiB parked-session default in server tuning explicitly tracks `straumr-ws/src/limits.rs::DEFAULT_MAX_OUTPUT`. They agree today. Separate crate ownership avoids coupling the server to WebSockets. Add a direct cross-crate equality assertion to the family settings test alongside the existing guide checks, or remove the equality promise if these are independent budgets. The same test already compares worker idle defaults across drivers. `Ahead::MOST = BLOCK` is a deliberate name for a derived size, explicitly allowed by server-tuning-owner and tested using MOST. No second literal is needed. `quiet::Patience::of` centralizes the half-silence rule and its one-nanosecond zero interval is explicitly tested. Preserve those derivations.

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Some copies are justified and have different levels of protection.** `straumr-family-tests/tests/settings.rs` checks the guide tables against live settings and the admission summary in `docs/security.md`. Independent expected values in `lib.rs::server_timeouts_and_retries` also pin a subset. Keep these external contracts. The callback server rustdoc separately spells ten idle seconds and 32 spare bells, and `blocking::Config` spells 256 connections, 1 MiB each and their product. Link to the checked inventory or add documentation assertions for these prose copies. `tuning::web::DEFAULT_SESSION_OUTPUT` says it follows the WebSocket default and spells 32 MiB independently of `straumr_ws::Limits::DEFAULT_MAX_OUTPUT`. They agree. The server only needs WebSocket as a dev dependency here. Use that dependency for a direct equality test instead of checking another literal in `web/blocking/tests.rs` if parity is intended. Equal unrelated durations in tuning do not need coupling.

## SET-018 - The default frame of WebSocket is a constant that changes nothing

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**The public default frame constant is descriptive.** `Limits::DEFAULT_MAX_FRAME` aliases DEFAULT_MAX_MESSAGE. `new` stores None and `max_frame` uses the current message limit with a control-payload floor. Changing the advertised constant alone changes no behavior. Derive it from the effective default getter and assert equality at compile time. The frame and send-frame setters also duplicate the same lower-bound check and InvalidLimit construction. Use a validated payload-budget type or a shared const constructor keyed by Budget, and table-test both setters and the dependent default.

## SET-019 - Sizes of SFTP that depend on each other are checked unevenly

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Related sizes have different levels of enforcement.** `ChunkSize::MAX` spells 255 KiB independently of `MAX_PACKET - OVERHEAD`, with a good equality assertion. `Client::read_chunk` computes it again. The default window assertion and `TransferWindow::MAX` both use half the outstanding slots. `UNSTATED_LIMIT` and `DEFAULT_CHUNK` are both 32 KiB but answer different questions. Keep them separate. Derive the two maxima once and use those in validation, negotiation and assertions. Tie the 34,000-byte compatibility rationale to an assertion with the actual worst WRITE framing and `MAX_HANDLE`. Check that `OVERHEAD` covers that framing. The existing send-buffer assertion alone cannot establish this. Exercise a maximum handle at the negotiated boundary.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`types.rs` hardcodes ChunkSize::MAX and asserts equality with MAX_PACKET minus OVERHEAD. `Client::read_chunk/write_chunk` recompute that room, with different peer constraints. `limits.rs` already owns the constants. Derive the maximum there. `api.rs::transfer_limits` correctly delegates to the same calculations as the transfers.

## SET-020 - The policies of the decoder are numbers in its code

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Decoder policy.** `decode.rs` owns window log 24 and a literal 16 polls before yielding, away from `limits.rs` and its decoder buffer. The README's 16 MiB agrees. The oversized-window tests use the same 32 MiB fixture and would also pass with a smaller permitted window. A bad edit to the log becomes an invariant failure only on the first nonempty zstd response. Locked mzstd 0.2.20 offers `DecodeLimits::DEFAULT` and const `with_max_window_log`. Validate the fixed limit at compile time, name the yield budget separately, check the guide and test the exact accepted boundary, next larger window and a no-output stream yielding and waking. Extend the tuning-owner lint to the client.

## SET-021 - The refill threshold is computed in the test too

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Refill policy.** `Session::read_room` and `small_http1_body_reads_refill_in_blocks` both compute half the pipe capped at `READ_BLOCK`. The test duplicates the rounding choice. Give the threshold one named owner in limits and check independent examples for a one-byte pipe, odd size and both sides of the block cap. Keep the existing end-to-end buffered-count assertions.

## SET-022 - One number limits several kinds of work of the pump

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Unrelated work limits move together.** `PUMP_STEPS_PER_POLL` controls pump steps, the deadline judgement cadence across polls, shutdown retries and empty upload chunks per reader poll. Changing one changes all, and the upload allowance multiplies across streams and steps. Keep the deliberate pump cadence relationship explicit. Give empty chunks and shutdown their own budgets or debit one shared work allowance. Test bounded polls with many ready streams and pending timers. A lint can limit references to the respective owners.

## SET-023 - One interval governs four waits of the pool

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Several waits share a tuning decision implicitly.** `OFFER_TIME` is described as the lifetime of a place on a connection. It also determines when a dial gets help in `Dial::help`, how long a turn stays open in `Gate::duty`, and how long the leader waits for room in `Pool::admit`. Changing one changes all four. Keep a single explicit scheduling policy if they must move together, document that coupling and the relation to `HANDOVER_TIME`, and pass the policy to both pool and session. Exercise with paused time and a non-default interval. The current clocks already make these waits testable without sleeping. Whether the four should be equal is a design decision a lint cannot make.

## SET-024 - The memory of short waits uses the lifetime of a mark

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The memory of short waits borrows the default lifetime of a different decision.** `down.rs` uses `DOWN_TTL` directly in `Chain::is_over` for the gap between short waits. `ProxyConnector::on` also uses it to initialize the reader's configurable lifetime of a mark or a preference. The gap stays 300 s even for a clone given a different lifetime. This agrees with the two rules in `docs/proxy-discovery.md`. Tuning the reader default would silently change the shared accumulation rule for *all* readers. Give the gap its own name in `tuning.rs` and keep it on the shared list. Test a pair of readers with different TTLs just below and at the gap using the hand clock. Keep the existing tests for the lifetime of completed marks.

## SET-025 - The budget classes of proxies do not say what they need

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The budget classes have an unstated ordering requirement.** `down::class` uses `partition_point` on `tuning::BUDGETS`. The comment calls these upper bounds. Equality actually goes to the next class, so the bounds are exclusive. The 1500 ms breakpoint is also the value of `FAIR_WAIT`. There is no indication whether the two must move together. Specify that decision, reference the constant if coupled, and assert strict increase at compile time. Table-test each breakpoint and its two neighbours. The guide describes similar budgets but gives no way to tell which requests share evidence. Generate or check the interval list there.

## SET-026 - The block of the server is also a rule for compression, for time and for copies

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**A timing and allocation constant doubles as compression policy.** The eager compression cutoff in `compress_for` is the driver's `BLOCK`, ultimately the server's 16 KiB transfer size. Changing transfer size changes which bodies get a known length, a size comparison and eager work for HEAD. Give this decision a named tuning value even if derived from BLOCK, document the coupling and test both sides independently of the read chunk size. `tests/web/coding.rs::a_small_body_is_compressed_ahead_of_its_head` is the natural boundary test.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`tuning::BLOCK` is the public unit of progress in Pace, a buffering unit for web producers, a compression cutoff and the callback threshold for copying a body into the head buffer. Changing a copy threshold should not silently change time allowed per byte. Give independently tunable thresholds their own names even if their defaults are derived from BLOCK.

## SET-027 - Two frames of input is a choice outside the list

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The input buffer policy escaped the tuning inventory.** `Connection::feed` allows twice the sum of the header and maximum frame sizes. Two frames is a buffering choice described on the method. It is absent from `../tuning.rs`, whose inventory explicitly includes buffer sizes. The numeric text rules miss this form. Put the frame count there, derive the capacity in one place, assert that a complete maximum frame fits and test partial feeds at the cap. A focused text rule can catch a multiplier reintroduced at this site. No need for a public setting just to name the choice.

## SET-028 - The encoder's exception covers more than its algorithm

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**The encoder exception covers more than the algorithm.** After 75be4664, `server-tuning-owner` and `http-named-sizes` exempt every `web/compress/*.rs`, including cache policy in `spares.rs`. The cache constants currently are in tuning. Narrow the exception to the codec files. In `compress/deflate.rs`, changing MIN_MATCH changes sequence capacity and retained charge, while the five-byte hash and comparison separately encode it as a shift of 24. SLACK and the literal copy width also spell sixteen independently. Derive the shifts and copy width or assert the relationships at compile time. Give the search step policy (32, shift 5, threshold and modulus 256, increment 35) one named definition beside the encoder. Keep format tables local and use the existing differential and cut tests for changes.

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

## SET-035 - The relation of a setting, its limit and its getter is written several times

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`limits.rs` spreads a setting across Setting, its Display match, bounds, LimitKind, the setting mapping, the over macro's getter, status and message. Exhaustive matches cover missing arms but a pairing with another getter of the same type compiles. The builder tests cover endpoints. The diagnostic test samples three errors. Declare the mapping once and generate a test per limit with distinguishable effective values. Preserve multiple reasons per setting and settings with no peer refusal.

The guide necessarily repeats the public defaults. `straumr-family-tests/tests/settings.rs` already compares its rows with getters. That check cannot establish the prose about inheritance. In particular, lowering only max_head_bytes leaves the separate header, start-line and dependent trailer, extension and interim getters alone. The last sentence below the table in `docs/timeouts-and-errors.md` should name the separate settings that lower other budgets. Extend `limits/tests.rs` with a combined-only change and a matrix of unset, explicitly lower and explicitly higher dependent values. A test can enforce the behavior. Prose still needs review.

## SET-036 - The table of the client's defaults checks some lines against themselves

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The default inventory tests some descriptions against themselves.** `client/defaults.rs::actual` discards `connector` and `dns`, prints "direct" and reads `DEFAULT_LOOKUPS` regardless of which pool was installed. It checks absence of explicit resolver and clock, then writes their fallback descriptions by hand. A private DNS pool with the same permit count would still pass. Make the direct choice inspectable, check pool identity and capacity against the default pool, and test the fallback behavior through the driver. Retain the exhaustive field destructuring. The table and rustdoc comparisons are useful for the numeric fields.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`src/client/defaults.rs` exhaustively compares Config and ClientLimits rustdoc and the HTTP client defaults table. Its DNS row reads DEFAULT_LOOKUPS while discarding the actual pool. Its direct connector row is a literal. Neither would detect replacing the default pool or connector. The separate timeout table, socket/options.rs rustdoc, DnsPool prose and README repeat portions of those defaults outside that test. The README repeats the root limit too. I found agreement on 10 s, 250 ms, 60 s and both counts of 16. Keepalive rounding, the 32,767 s cap and Windows interval belong to `straumr-time/src/tcp.rs`. The 32,767 and one-second expectations in tests/keepalive.rs are useful independent observations across the socket2 boundary. The Windows unsupported-family number in socket/connect.rs tests likewise checks an OS contract owned in straumr-time.

Keep independent OS assertions. For project choices expose immutable pool capacity and test default sharing by identity without counting available permits. Exercise the default connector with a loopback peer. Extend the documentation comparison to DialOptions and the separate table or link repeated prose to the checked table. Rustdoc, external guides and feature-specific builds require some duplication. A generated inventory or tests can hold those copies together.

## SET-037 - The wait of a full Unix socket is described with a number of the time crate

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

The Unix Look timer likewise intentionally uses system time. Its tenth-of-a-second description duplicates straumr-time's SAMPLE. Link to the owner or check the prose against it. Provide an internal controllable due signal for deterministic pending-write tests alongside the real OS checks.

## SET-038 - Some copies of the client's defaults are in no check

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Other published copies escape that comparison.** The test reads only "HTTP client defaults" in `docs/timeouts-and-errors.md`. The earlier setting table repeats the durations. `IdlePool::max_per_host` and that table give `EXCESS_TIME` in prose. `docs/proxy-discovery.md` repeats `KNOWN_PATHS` and `KNOWN_PATH_BYTES` as 256 and 1,024. Those agree today. Include those rows in a checked inventory or refer to one table. Document that a path key includes the runtime, so the same path on two runtimes consumes two places. A two-home test at the capacity boundary can hold that detail.

## SET-039 - The guide on WebSocket is checked in part

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**The guide is partly checked already.** `straumr-family-tests/tests/settings.rs::guide_websocket` checks live default getters, opening head defaults and security text, and even inspects the source for the refusal limits. It does not derive the prose ranges for opening heads, the input buffer range or the minimum charge per close-search read from those definitions. The request budget test in `tests/handshake.rs` pins 256 and 16 MiB, and `tests/opening_responses.rs` repeats 64 KiB for the default. These agree today. Check ranges and charges in the guide from the same definitions, using crate-local tests for private constants. Keep independent assertions only where the test deliberately freezes a published contract.

## SET-040 - Defaults of the proxies are checked by reading their source

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

The existing `proxy-tuning-owner` rule catches named constants of selected types. The family suite's `tests/settings.rs` checks actual handshake defaults against the timeout table and pins many other values by matching source and guide text, including the 1.5 s threshold and the login capacities. Those are deliberate second spellings across a documentation boundary. Keep the checks, but expose a read-only defaults record for the settings now tested by Rust source fragments. For example the suite recomputes the connector timeout from the HTTP default and margin and supplies the string "4" for SOCKS addresses. Reading the constructed settings would allow implementation changes and still catch drift. This follows the ownership and guide checks of 75be4664.
