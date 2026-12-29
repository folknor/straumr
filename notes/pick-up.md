# Where work stopped on 29 December 2026

0.0.2 (b827e24) is still the last release. The later work is on main, unreleased and unpushed.

## What happened on 29 December

- The first sweep landed in nine commits, `fbef8cc6..4d88902d`. Start with `bz show 212` for the review still owed,
  the 15 scopes with partial or missing coverage and the locations of the reports on bygg. Its last comment records the
  x509-limbo comparison with 0009f313 in the tree. Later changes overlap the ticket, so check its list against main
  before applying anything from a report.
- The hygiene and design findings were filed in 2f5eed33. The first evaluation list in `todo.md` covers the findings
  round. The gate now overlaps waiting tests with crypto (35012e47).
- A separate group of nine agents then worked through all 70 entries of `bugs.md`. The list was retired. Read the
  original with `git show 35012e47:notes/bugs.md`. The second evaluation list in `todo.md` records the agents' reports
  of changes to public APIs and behavior. Check both lists against the code before writing the missing changelog entries.
  The agents ran narrow tests. After integration fixes, the full local `brokkr check` passed all 20 sweeps with
  7,360 tests passed, 43 ignored and 1,907 filtered out. An independent review is still outstanding.

## Earlier sessions

The three sessions of 26 to 28 December began at 914383c. The first two are in 0.0.2. These files record the decisions and reviews.

- `swarm-1226/rulings.md` for the first session. Beside it, `review-TLS-027.md` is a review of f790a1d, 60 rules one by one.
- `briefs/swarm-1227/ledger.md` and `briefs/swarm-1228/ledger.md` for the other two. They are gitignored, so only the checkout
  on bygg has them.

## Earlier work without a recorded second reader

The earlier handoff listed c276dd9 (documentation of straumr-http-core), c6ab1ad and 6f057a6 (tests and a lint), which are in
0.0.2, and 08a0dff (one reservation in straumr-ws, two benches and texts), which is not.

## Checks still due

- Windows, macOS and the oldest Rust we promise passed on b827e24, the release. Run the workflows again before release. Local cross-target
  Clippy checks do not exercise either OS. `gh workflow run FILE --ref main` does it, for what has been pushed. The changes that
  lean on it most: 0e7b60a (the wake-up socket of the server, which is another kind on macOS now, and is made by a handler
  while it waits, over TCP on Windows) and dddfe94 (the poller of the blocking server). No workflow covers a BSD.
- These benches were left over, and none had run on 28 December. The machine is shared, and the lock of brokkr shares it: they
  wait their turn, and then run undisturbed. Look in `brokkr results` first, since some may have run since. Runs from the host
  plantasjen do not compare with runs from bygg.
  - `brokkr bench --rounds 6 --commit a74eea2 --commit a755975 http-callers --protocol h1 --callers 64 --idle 64 --driver
    blocking`, for the clock that all crates share.
  - `signature --key ecdsa-p384 --op sign,verify,keygen` and `key-agreement --group p384`, around 2d97ee0.
  - `signature --key rsa2048 --op verify`, around 162053d.
  - `ws-messages --transport memory --driver tokio,tokio-split --keepalive off,armed` and `ws-messages --content ping
    --size 8 --driver tokio,tokio-split`, around fe10543.
  - `tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000`, around 344a6fb.
- Before release run `python3 run_all.py 10` once in `devtools/fuzz` and once in `devtools/fuzz-ws`. The runner rules
  changed from 1 to 2, so every target needs a new pass. Both packages now carry a `milestones.txt`. Gate replay is
  separate from timed fuzzing. See `reference/fuzzes.md` for the record and `AGENTS.md` for when to start a run.
- Keep `ws-idle` version 3 results separate from older ones. The idle sample and broadcast timing changed.
- Nothing has run against OpenSSH 10.7. What a6c69218 says of it is from its source, and it was tested with 10.6p2. On the first
  machine that has 10.7 (`ssh -V`), on Linux, run `brokkr test --debug -p straumr-sftp FILTER` with these filters. Each looks
  for itself at what is installed, and passes on an older version without having shown it:
  - `a_port_without_a_host_key_goes_by_the_bare_host`: a key that is `@revoked` for the bare host is refused on every port;
  - `files_without_a_meaningful_size_can_be_read`: `sftp-server` opens `/proc` only with `-O allow-procfs`.

  No test makes a real `ssh` write a log line of over 1,024 bytes, as 10.7 can by escaping. Only made-up text was read. Run the
  other tests of the crate there too: `sshd` has new rules for locked and expired accounts. Do not compare runs of the
  `sftp-*` benches over `sftp-server` across the upgrade.

## The queue

- Look at both 29 December sections of `todo.md` for owner decisions, including the TCP keepalive default on OpenBSD,
  Haiku and Vita and whether to supervise fuzz inputs from another process.
- `bz ls` includes the sweep review (#212), a per-reply server write timeout (#213) and pre-test script locking (#211).
  The platform and release tickets are still there too.
- The remaining findings are in `performance.md`, `structural.md`, `hygiene-shared.md`, `hygiene-tooling.md` and
  `tooling.md`. Compare them with the code before starting. In particular, check the fuzz coverage reports against
  the new milestones and replay checks.

## How the loop runs

`orchestrate resolve swarm` prints the procedure, on top of `orchestrate resolve spar`. It begins with questions about the
roster and about how many agents may run at once. Six to ten at once on separate files worked well, and these things cost
the most time:

- The footprint of an item names real files. An agent stopped at once when whole folders were reserved for others.
- What is finished and waits to be committed blocks the next items. Land it before anything else is launched.
- Files that all touch (`CHANGELOG.md`, `docs/`, `reference/`, `notes/`) go into one commit at the end of a batch.
- Have what one model wrote read by another that has not seen the discussion, before it lands and not after.
