# Fuzz tools

From the repository root on x86-64 Linux with glibc, use Python 3.11 or later.
The runner starts Brokkr in the selected package so Cargo sees its coverage settings.
Each binary depending directly on the engine declares its targets in
`devtools/fuzz-NAME/milestones.txt` and takes NAME as its selector.
Use `general` for `devtools/fuzz` or `ws` for `devtools/fuzz-ws`.

```sh
devtools/fuzz-runner/fuzz_runner.py general list
devtools/fuzz-runner/fuzz_runner.py ws history openings
devtools/fuzz-runner/fuzz_runner.py ws status --all --seconds 10
devtools/fuzz-runner/fuzz_runner.py ws short openings --seconds 2
devtools/fuzz-runner/fuzz_runner.py ws replay openings devtools/fuzz-ws/regressions/openings/a-loss-that-says-timeout
devtools/fuzz-runner/fuzz_runner.py ws minimise openings
devtools/fuzz-runner/fuzz_runner.py ws run openings http_pump --seconds 10
devtools/fuzz-runner/fuzz_runner.py ws run openings --again --seed 123
devtools/fuzz-runner/fuzz_runner.py general run --all
```

- `history` reads the [log](../../reference/fuzzes.md), newest first. `status` checks the
  current inventory and explains reuse for one or more names or `--all`. Neither runs targets.
- Only `run` writes the log. Follow the log's rules on when to run. Give one or more
  targets or explicitly select `--all`. Each gets its own Brokkr turn and a positive duration up to the limit advertised by the engine
  (default 10). A failure or missing result makes the batch exit nonzero. A pass
  requires at least one mutation after replaying the local corpus, seeds and empty input.
- `short` uses a debug build and caps the request at 20 seconds. It shares the local
  corpus. Both modes print a fresh seed unless given `--seed`. Reuse ignores the seed,
  so use `--again` to force a logged run. Repeating a sequence also depends on the corpus.
- `replay` checks the seeds first, then runs the file in debug mode. Paths are relative
  to the caller. `minimise` uses the logged run's build profile and **deletes** redundant
  files from `corpus/TARGET`. Keep other writers out. Back up local corpora and
  `artifacts/TARGET` before cleaning ignored files.
- `run`, `short` and `replay` have a worker for each of a few CPUs, one after the other: this
  one, a Sandy Bridge and one without any of the features that `straumr-crypto` looks for. Its
  kernels for these are otherwise never fuzzed here. The workers of a timed run share its
  seconds and its seed, and each replays the corpus. The run passes with the last of
  them. Only `short` and `replay` accept
  `STRAUMR_TEST_CPU` for a single worker. The probe checks the mask before running any
  target. A binary built without `straumr_probe` accepts only an unset mask and runs once. Unset it for `run` and `minimise`, even if empty. `minimise` counts
  the edges of this CPU alone, and so can delete an input that only another one had a use for.
- The supervisor watches each input, including seed checks and gate replay. A worker
  stuck on an input for over five seconds is killed and reaped. On a timeout or
  unexpected exit during an input, the supervisor saves the bytes under
  `artifacts/TARGET`. Timed runs report the random seed and count the input as
  failed. During seed checks they report `seeds` instead, which gives no result.
  Checkpoint write errors during seed checks report `error`. The timed budget
  starts after seed checks. If the supervisor dies, the worker exits and
  releases the corpus lock. There is then no supervisor to save the input.
  An artifact has no recorded state and once resolved is either copied to
  `regressions/TARGET` or deleted.

## What the simulated drivers wait for

The body and signer targets leave a hand clock still. Each body clock reading
counts a turn. The signer script chooses when work resumes. In the server,
advancing the hand clock wakes due timers, while the wire wakes its own
readers and writers separately. Advancing by `HandClock::slip` would leave
sleepers parked. Both `Virtual::advance` and `Virtual::slip` wake due sleepers
on the WebSocket line, including when a deferral costs time.

The body, pool and nested TLS transports keep the last waker registered by
`Nothing` until a reply or input takes it. The pool wakes outside the world
lock. The body driver checks for an idle runtime, the pool for requests with
nothing left to do, and the tunnel checks a fresh wake flag on each poll.
The TLS stream instead tracks each direction until progress or a wake and
can replace the task waker between polls. The form reader wakes itself before
a part, while the server keeps one readiness flag for the task.

The WebSocket message comparison polls repeatedly with a no-op waker and
relies on the turn limit. The asynchronous opening and loss checks run woken tasks and
advance to the next sleep when idle. The HTTP pump records the first wake
of a poll at a boundary between calls. A trace with no calls has one possible
boundary and no last call.

## Which reference readings can be shared

- The PKI alternate-path integration test could ask the path judge about a
  single anchor and server path. It also checks host identity and specific
  outcomes that the judge leaves open. A PKI unit test linking that judge
  through a helper depending on PKI would build PKI twice.
- TLS connection tests can use record framing for complete flights. Tests
  that split or construct partial hellos need the fragments themselves. The
  proxy tunnel peer consumes just the first record from a live stream.
- Proxy handshake tests supply challenges and expect particular exchanges.
  Their fixed expectations remain independent of the challenge policy model.
  The NTLM connection test could share the answer field offsets, but its
  timestamp and random bytes vary. The complete proof check uses fixed
  values for both.
- The HTTP/2 observer already shares frame and HPACK readings with tests.
  It compares events against a transcript, whereas the HTTP driver peer
  reads a frame at a time and the core tests also check fragmented input.
- Server forwarding and conditional field tests could compare generated
  lists with the request model. Their current cases state the expected
  sender or response directly. These tests supply no second field parser
  to consolidate.

## Results

The engine lists its limit and names with `--list` and accepts `run TARGET SECONDS [SEED]`,
`replay TARGET FILE` and `minimise TARGET`. All three report a single tab-separated
`@fuzz-v2` record with command, target, random seed (a dash for replay or minimisation),
outcome and detail. The runner requires the matching record and successful exit for a pass.
An input failure, a seed failure and a harness error are distinct even for an existing file.

Edge totals cover the entire instrumented build, including the reference readings.
Generic code from the crate under test can be instantiated in those same modules.
The corpus keeps inputs on the strength of any such edge. Selection favours the
newer half without weighing rarity, size or time.

## Add a target

1. Add a `Target` to a module's `TARGETS`. For a new module also declare it and include
   its slice in `src/main.rs`'s `targets()`. Pick a unique ASCII name using letters,
   digits and underscores. The binary supplies the runner's inventory.
2. Compare with a second reading that uses nothing of the crate under test. The ones in
   `straumr-test-wire` are shared with the tests of the crates.
3. Begin every `loop`, `while` and open range with `straumr_fuzz_engine::turn()`, also what the
   code under test can call without an end. That is how an input without an end is found, and a
   test looks for loops that lack it. An input that is longer than the target takes is
   turned away whole and not cut.
4. Put the property, dictionary words and seeds together. Give each seed a unique
   name within its target and keep it within the mutation limit (`MAX_INPUT`). Join all workers
   before returning. Call `marks.reached` only after checking the property it names.
   Give each `Seed::new` the exact marks expected, including none for deliberate
   rejection. Every possible mark needs a seed witness. Supply a custom mutator
   when ordinary byte edits seldom reach the property.
5. Run `brokkr test --debug -p straumr-fuzz seeds_and_regressions` (use
   `-p straumr-ws-fuzz` for WebSocket targets). Review the complete difference between
   declared and witnessed marks. Edit the package's `milestones.txt` deliberately,
   keeping targets and marks sorted. The gate never rewrites expectations.
6. Say in `devtools/fuzz-engine/tests/inventory/readers.txt` which readers the target has. A test
   there finds the readers of all published crates in their source, and fails for one that has
   neither a target nor a reason why not.
7. Save a reproducer as raw bytes under `regressions/TARGET/NAME` and check it
   with `replay`. Give it one sorted line in the package's `regressions.txt`,
   such as `bodies/zstd-reserved-bits-in-the-modes | corrupt`. Use just
   `TARGET/NAME` for no marks. Separate sorted marks with ` | `. The gate
   compares every path and its full set of marks, including unexpected additions.
   Review changes against the original failure before editing the list. Put
   assertions about a specific decoded value in the crate's tests.
   Run `brokkr check` for the full gate.
