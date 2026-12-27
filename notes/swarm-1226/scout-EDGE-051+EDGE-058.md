# EDGE-051 + EDGE-058 | best effort at d884178

## Record and drift
b8f9701 deleted hunt-sftp.md. Its parent D2 and F3 supply both entries, G2 also flags the old warning alongside read failure and implicit Debug defaults. D2 proposed shared owner and kind and a possible kill lint. F3 proposed a count after seconds and an event test. These are hunter proposals. Filing already had the blocking thread and Unix orphan list, the proxy Running drop and the warning. git log -G on the entries shows de2c225 and 83fd261 touching related terms elsewhere. The entry delta below records bench annotations.

## Tracker
bz search --closed kill/helper/orphan/reap/child and bz show including comments. Open #205 two leftover sleeps, comment narrows bench sleep to proxy-settings linger and leaves tests unresolved. #161 open measures delayed observation after stdout closes under backoff. #163 open questions retry on reader exhaustion and 16 to 64 growth. All three unverified. #33 open Windows descendants keep blocking read/write workers, renamed in 4715896, distinct from child wait. Closed #39 moved interrupt startup ahead of I/O and reaping to existing stderr worker in 8a2b28b. Closed #37 same commit provides caller stderr file in both drivers and covers missing pipe and worker startup cleanup. Its #32 link concerns login.

## Implementations and settlement
526f8ad process::stop centralizes shutdown. At HEAD blocking Pipes::stop takes the child, probes, kills if needed and probes again via stop. Chore::Reap on the existing worker waits for a late exit. Unix Tokio child stop aborts watch once and hands Killed to a runtime task for ended. ebd49c5 establishes ownership through registration failure and runtime loss. Killed drop adopts only Ok(None), including cancellation. Static waiting vector retained under lock by one named worker, errors removed and reported after unlock, empty ends worker, failed spawn clears flag for another reap on adoption or startup. Backoff ceiling one second in limits.rs. No stored adoption age in that vector.

b72d956 supersedes EDGE-051's event spelling. process::stop hands off before SftpProcessStopRequested then emits via PipeFailure::new for each failed Reap/Kill/Reap, returning first. Deferred wait errors use report_reap_failure. diagnostics/src/lib.rs Event::level assigns SftpPipeFailed Warn and stop request Debug. Ledger EDGE-060+070 closed, cleanup outside process locks after handoff, shared operation and timeout types, first session end and final startup verdict. docs/lints.md clock rule and child.rs reason "the orphan reaper outlives the runtime and has no session clock". docs/timeouts-and-errors.md shutdown_timeout kill alone permits successful close.

b63a168 introduced Running. Unix system process execute for gsettings/nmcli goes via command and aside to supervise. Arc slot shared with stdout reader through descendant pipe retention, helper::READERS uses BLOCKING_READERS 64 (de2c225 capacity work). Deadline can return before spawn finishes. Supervisor keeps exclusive handle for PID reuse reasons, polls with alarm and backoff, returns Wait on probe error. Running drop calls kill and wait even on successful return, discards both. classify records missing and accepted absence codes. 84f6382 discovery reporting, a755975 clock consolidation and d884178 EDGE-076 ledger ruling constrain delivery after publication outside lookup time per helper. Ledger helper absence ruling distinguishes missing Warn and nmcli 8 Debug. Account 3 identified EDGE-076, account 6 records SFTP closure. SHR-037 ee88718 shared locks and panic handling, 4715896 thread naming. Nearby notes/hygiene-shared.md around 628 covers thread sites. EDGE-003 capacity settled wave 2, EDGE-060/070 settled b72d956 and shared docs 6062431. Both requested entries remain open.

## Tests
process.rs cleanup_retains_kill_error_and_requests_deferred_reap 526f8ad exercises refusal and handoff. driver/blocking.rs a_process_is_reaped_without_another_thread 8a2b28b covers late cleanup. driver/tokio/child.rs a_process_that_cannot_be_registered_is_killed_and_reaped and a_process_that_outlives_its_runtime_is_reaped ebd49c5 cover fallback. tests/diagnostics.rs both_drivers_report_session_and_pipe_events b72d956 overlaps event changes. proxy system/process.rs the_cutoff_of_the_caller_ends_a_helper 9fb1d23 checks eventual disappearance with either stdout state, a_helper_can_exit_after_closing_output_with_the_clock_still 83fd261 checks backoff. These cover adjacent behavior, elapsed survivor count is outside their assertions.

## L1
The proxy permit can survive the direct child through stdout ownership. Reader saturation and surviving direct children therefore count different populations (supervise).

## L2
Killed::drop probes again on destruction and suppresses errors to avoid duplicate reporting per its comment. Its adoption criterion differs from stop's handoff on probe error.

## Evidence appendices

---
+++
@@ -10,3 +10,5 @@
 Move: one event `ProcessStopFailed { owner, kind }` for both.
 Enforce: nothing mechanical that is worth it. `Child::kill` in `disallowed_methods` for both
 crates would at least make each site give a reason.
+
+Bench: N/A

---
+++
@@ -14,3 +14,5 @@
 Move: nothing can be done for the process, so tell: an event with the count when a
 process has not ended some seconds after its kill.
 Enforce: nothing beyond a test of the event.
+
+Bench: NONE - needs processes that outlive their kill, with the wake-ups of whoever asks after them. Those of sftp-close all die of it.

Busiest paths by git log --name-only [('', 638), ('crates/straumr-tls/src/tls/conn/client.rs', 68), ('crates/straumr-tls/src/tls/config.rs', 61), ('notes/structural.md', 61), ('crates/straumr-tls/src/tls/conn/client12.rs', 59)]

### crates/straumr-proxy/src/system/process.rs 22 touches, 0 subject substring fix
- d884178 proxy: events of a shared read come after it, and a SOCKS 5 proxy is asked for the other family
- 84f6382 proxy: discovery says when it goes on with less, and a slow name is not a missing one
- 7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
- f109896 proxy: a lookup says what became of its PAC script, helpers can be given their environment, and a script is reached only by its turn
- ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- 34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
- b63a168 straumr-proxy: a file server that is gone holds up no lookup past its time
- 807457c straumr-proxy: a setting that is misread no longer sends traffic past the proxy or to another one
- cf75ee1 straumr-http, straumr-proxy, straumr-ws: an error keeps its cause, names the limit, and says whose TLS failed
- 818a65b straumr-proxy: WPAD goes on only past an address known to have no script
- 9fb1d23 straumr-proxy: a PAC script that fails on macOS is an error; untried addresses blame nobody
- 892bffd One clock per deadline: a Cutoff carries both, in HTTP, proxies and WebSockets
- 6a0d8cc One rule for timeouts: Duration::MAX is off, anything else is finite and can be armed
- 2bd195a straumr-proxy: budgets use the injected clock
- a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
- e28d177 proxy: unify resolver policy and redact credentials
- 77e90bb GREEN: reconcile workspace lints and restore the full gate
- 611397b PSL through AMBIENT: integrate the networking workspace changes
- 2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels

### crates/straumr-proxy/src/tuning.rs 19 touches, 1 subject substring fix
- a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
- 6540878 proxy: what is remembered of a proxy orders the routes and decides about none
- 84f6382 proxy: discovery says when it goes on with less, and a slow name is not a missing one
- f109896 proxy: a lookup says what became of its PAC script, helpers can be given their environment, and a script is reached only by its turn
- ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
- 02be464 straumr-proxy: a PAC script held as text in the macOS settings is run
- b63a168 straumr-proxy: a file server that is gone holds up no lookup past its time
- ca3e592 straumr-proxy: PAC scripts keep to their time, and the README says whom the crate trusts
- 892bffd One clock per deadline: a Cutoff carries both, in HTTP, proxies and WebSockets
- 5fcf497 straumr-proxy: count accepted login bytes and check macOS on its own target
- 4f9693a straumr-proxy: no work or blame after the deadline; callers share a blocked lookup
- 6a0d8cc One rule for timeouts: Duration::MAX is off, anything else is finite and can be armed
- 2bd195a straumr-proxy: budgets use the injected clock
- 2a861a1 CI-FIX: what the first Windows and macOS runs found
- a188678 proxy, server, tls system trust: platform code split and tidy-ups
- a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work

### crates/straumr-sftp/src/process.rs 19 touches, 0 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- c772375 sftp: one search for the ssh program, an environment that can be supplied, and more to tell from a failed connection
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- ebd49c5 straumr-sftp: a process on Tokio is owned from the moment it runs
- 7e424ab straumr-sftp: only the ssh that was started here says how the login went
- 8a2b28b straumr-sftp: the stderr of a process can go to a file of the caller
- 12c3972 straumr-sftp: the server cannot add lines to the log of ssh, and no descendant keeps a thread
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
- 4b869d4 straumr-sftp: an error says what is known of a change, and a dropped call can be asked about
- fa31eea straumr-sftp: a session waits on its own clock, and that clock can wake it
- 0ac88c0 straumr-sftp, straumr-http: a refused setting is never quoted, Debug shows no header values, and a failed body stays failed
- 57b2edd straumr-sftp: protocol apart from model; drivers, transfers and atomic upload split
- 0e54215 straumr-sftp: dropped files close their handles; writes checked before sending
- 173ac8b straumr-sftp: typed paths, handles, open options, limits and timeouts
- 526f8ad straumr-sftp: one process supervisor; startup classified once

### crates/straumr-sftp/src/error.rs 34 touches, 1 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- bc01cf4 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
- c772375 sftp: one search for the ssh program, an environment that can be supplied, and more to tell from a failed connection
- dd24aa2 sftp: a public checked constructor for RemoteName
- ad56151 sftp: a refused close of a dropped file that was open for writing is reported
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
- 065c604 Hygiene wave 1: small defects and duplicated rules across the family
- ebd49c5 straumr-sftp: a process on Tokio is owned from the moment it runs
- 72ba672 straumr-sftp: a refused rename whose file is gone is an unknown outcome
- 7e424ab straumr-sftp: only the ssh that was started here says how the login went
- 8a2b28b straumr-sftp: the stderr of a process can go to a file of the caller
- dcdc7a7 straumr-sftp: an upload can give permissions for a new file only
- 12c3972 straumr-sftp: the server cannot add lines to the log of ssh, and no descendant keeps a thread
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
- 285464e straumr-sftp: extra options replace neither port nor user, and an impossible read count is a failure
- 9ca6eae Fix SFTP transfer boundaries and account for writes through shutdown
- 4b869d4 straumr-sftp: an error says what is known of a change, and a dropped call can be asked about
- fa31eea straumr-sftp: a session waits on its own clock, and that clock can wake it
- 0ac88c0 straumr-sftp, straumr-http: a refused setting is never quoted, Debug shows no header values, and a failed body stays failed
- 57b2edd straumr-sftp: protocol apart from model; drivers, transfers and atomic upload split
- 173ac8b straumr-sftp: typed paths, handles, open options, limits and timeouts
- 79ef489 straumr-sftp: session liveness comes from the session, not the error
- b542d4f straumr-sftp: status codes as a StatusCode enum
- c4b4fcf straumr-sftp: checkpoint, extension and directory rules in one place
- f498294 Land the SFTP pass and HYG-106 operation and cleanup diagnostics
- 611397b PSL through AMBIENT: integrate the networking workspace changes
- e24f874 SFTP: build straumr-sftp, an SFTP client over the system ssh

### crates/straumr-sftp/src/driver/blocking.rs 26 touches, 1 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- bc01cf4 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
- c772375 sftp: one search for the ssh program, an environment that can be supplied, and more to tell from a failed connection
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
- ebd49c5 straumr-sftp: a process on Tokio is owned from the moment it runs
- 7e424ab straumr-sftp: only the ssh that was started here says how the login went
- 8a2b28b straumr-sftp: the stderr of a process can go to a file of the caller
- 12c3972 straumr-sftp: the server cannot add lines to the log of ssh, and no descendant keeps a thread
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
- 285464e straumr-sftp: extra options replace neither port nor user, and an impossible read count is a failure
- 9ca6eae Fix SFTP transfer boundaries and account for writes through shutdown
- 167f72f straumr-sftp: a dropped download cannot change its local file behind the next one
- 4b869d4 straumr-sftp: an error says what is known of a change, and a dropped call can be asked about
- fa31eea straumr-sftp: a session waits on its own clock, and that clock can wake it
- bfabd38 brokkr fmt over the files it had not reached
- 18a3789 SFTP: the blocking stderr worker waits in poll, not on a 50 ms backoff
- 392cd29 Benches measure time only: drop the evidence mode and its counters
- f6bc8e6 Benchmarks for every performance finding: straumr-bench and 13 script benches
- 57b2edd straumr-sftp: protocol apart from model; drivers, transfers and atomic upload split

### crates/straumr-sftp/src/driver/tokio.rs 20 touches, 1 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- bc01cf4 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
- c772375 sftp: one search for the ssh program, an environment that can be supplied, and more to tell from a failed connection
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
- ebd49c5 straumr-sftp: a process on Tokio is owned from the moment it runs
- e610ece straumr-sftp: a process that never stops writing holds up nobody on Tokio
- 7e424ab straumr-sftp: only the ssh that was started here says how the login went
- 8a2b28b straumr-sftp: the stderr of a process can go to a file of the caller
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
- 9ca6eae Fix SFTP transfer boundaries and account for writes through shutdown
- 167f72f straumr-sftp: a dropped download cannot change its local file behind the next one
- 4b869d4 straumr-sftp: an error says what is known of a change, and a dropped call can be asked about
- fa31eea straumr-sftp: a session waits on its own clock, and that clock can wake it
- 7552a02 straumr-ws, straumr-sftp: deadlines at their edges, honest retry advice, and tests that hold on macOS
- 57b2edd straumr-sftp: protocol apart from model; drivers, transfers and atomic upload split

### crates/straumr-sftp/src/driver/tokio/child.rs 6 touches, 0 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- ebd49c5 straumr-sftp: a process on Tokio is owned from the moment it runs

### crates/straumr-sftp/src/limits.rs 7 touches, 0 subject substring fix
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- 0e54215 straumr-sftp: dropped files close their handles; writes checked before sending
- 173ac8b straumr-sftp: typed paths, handles, open options, limits and timeouts
- af9b7b3 Centralize SFTP phase deadline selection
- f498294 Land the SFTP pass and HYG-106 operation and cleanup diagnostics
- e26a923 sftp: centralize protocol limits and validate SSH settings

### crates/straumr-diagnostics/src/lib.rs 43 touches, 0 subject substring fix
- 0d34a4c ws: report engine failures and opening policy refusals at their source
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- 8260b16 tls: what a system accepted is checked with one allowance, and what a staple could not say is told
- 87f6521 proxy: an event says which route, list or source it is about, and comes when there is news
- 8dfdb1c tls: a refused peer is told once, whoever refuses it, and so are checks that run out of threads
- ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
- 84f6382 proxy: discovery says when it goes on with less, and a slow name is not a missing one
- 72fc795 all crates: WithCauses prints an error with every cause behind it
- a8a9da2 tls, ws: a client's trust is one value that cannot be empty, and straumr-ws needs no straumr-tls
- 82c2863 server: requests without room are told with the reason, and setup errors are typed
- 95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
- 84bd618 http: a request lost with a pooled connection can be made again, and a builder reports its first mistake when it is sent
- ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
- c016578 ws, time: timers that run while a blocking call waits, a write timeout, a keepalive that can be changed, and a limit on every opening
- 4715896 Hygiene wave 9: rules that several crates had, in one place each
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
- f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
- d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
- 9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
- 34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
- d88b517 straumr-proxy: MATE's proxy is read from the schema it shares with GNOME
- bdaf7b5 straumr-server: a concurrency limit whose callers wait, without a thread
- 18dd6ff straumr-server: an app compresses its replies, with a gzip encoder of its own
- 2d62662 straumr-tls: one reader judges a certificate's structure, lost roots are named, and a host name can have an underscore
- eaa344a straumr-server: peers that send no request make room for those that wait
- 0829b1e straumr-tls: a CRL without a nextUpdate revokes and never vouches
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
- bc0f11d Release readiness: every package can be made and built from its contents, and the procedure is written down
- a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
- ead41d9 straumr-http, straumr-proxy, straumr-ws: a failed dial says whose failure it was, and a timeout whose limit
- 10ed6b1 straumr-tls: a rule for the keys of certificate authorities; P-256 issuers can be refused
- 370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
- e6e83a6 straumr-tls: a refused certificate says why and which one, and a check that could not be made refuses nobody
- c9bc9a7 straumr-diagnostics: let any emitted log level enable diagnostics
- d47f8c3 straumr-tls: a stapled OCSP response is judged on every certificate of the path; a client certificate type is named only on request
- 1b1f195 straumr-http: an abandoned exchange makes room at once; a slot waits for its caller
- 7893a56 Dial, HTTP sessions: local socket failures are final, idle expiry respects reservations
- b42f97b straumr-http: one connect stack; typed body budgets; public dispatch progress
- e758a60 straumr-tls: separate PKI checks and retain typed verification failures
- 37b94bd straumr-proxy: a typed Error with closed reasons; exhaustive adapters
- a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
- 611397b PSL through AMBIENT: integrate the networking workspace changes

### crates/straumr-sftp/tests/diagnostics.rs 3 touches, 0 subject substring fix
- b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
- 83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
- 791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
## Document hits including incidental matches
HEAD:docs/lints.md:85:`tokio::time::sleep` for session waits. The orphan reaper runs independently of every
HEAD:docs/proxy-discovery.md:183:Desktop helper programs (`gsettings`, `nmcli`) inherit the application's
HEAD:docs/timeouts-and-errors.md:201:| `shutdown_timeout` | 5 s | Flushing output and waiting for the peer during `close`. When it is over the process is killed. That alone is no failure of `close`, since every request had its answer before. |
HEAD:docs/timeouts-and-errors.md:747:- `SftpShutdownTimedOut`: closing a session took longer than `shutdown_timeout`.

## Checklist
- Incomplete bz. bz search --closed and show above, remaining synonyms and linked #32.
- Incomplete provenance. hunt-sftp D2 F3 G2 read, wider hunt context pending.
- Done item drift. git show b8f9701 and HEAD entry diffs above.
- Incomplete procedure. docs/lints clock hit, wider enforcement pending.
- Incomplete decisions. git grep appendix, ledger and account keyword reads only, full reads pending.
- Incomplete history. git log path lists and -S origins, per-range patch reads and broader post-filing sweep pending.
- Incomplete churn. git log counts above, busiest fix comparisons pending.
- Incomplete implementations. proxy process read whole, SFTP sections read, full file and caller coverage pending.
- Incomplete tests. git log -S origins above, remaining tests pending.
- Incomplete neighbours. rg notes and ledger, wider findings pending.
- Incomplete settled work. git log -G notes partial, remaining deleted entries pending.
- Lateral count 2 from supervise and Killed::drop reads.
