# Fuzz tools

From the repository root on x86-64 Linux with glibc, use Python 3.11 or later.
The runner starts Brokkr in the selected package so Cargo sees its coverage settings.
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
  them. Set `STRAUMR_TEST_CPU` for a single worker with that CPU. `minimise` counts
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
   `straumr-test-support` are shared with the tests of the crates.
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
