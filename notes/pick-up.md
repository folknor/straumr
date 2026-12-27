# Where the work of 26 and 27 December 2026 stopped, and how to go on

Start here. The entries of `notes/` and some tickets were worked in a loop of agents, from 914383c on. Everything that
was begun has landed on main and nothing is half done in the tree. It stopped because too much of it had not been read by
somebody who set out to break it, not because the list was empty.

Beside this page, `swarm-1226/` has:

- `scout-*.md`: the reports on items that are scouted and not begun. A scout reads the code and the entry, says what is
  still true, what the item touches and what has to be decided. They were written between the commits of those two days, so
  check a claim before building on it.
- `rulings.md`: what was decided on the way, item by item, with the commits.
- `review-TLS-027.md`: a review of f790a1d, 60 rules one by one. Its gaps in the tests are closed.

## First: the adversarial review that is missing

Every commit had the full gate green in the end, on Linux. What most of them did not have is a reader who looked for a wrong
accept, a lost error or a race and who had not taken part. None of it is in a release yet, so this is the time for it.

Read by an independent second session, from the source alone, with no difference found that was not announced: 189029f
(TLS-081, the server's reading of an offer) and f790a1d (TLS-027 and TLS-024, the model of a certificate).

Written by codex with nobody beside it, in the order in which I would review them:

| Commit | Items | Why |
|---|---|---|
| c276dd9 | HTTP-160 | Small |
| c6ab1ad, 6f057a6 | SHR-037, TOOL-043 | Tests, a lint |

All others were written by Claude and argued over with codex. The commits that codex wrote and that are not in this table
have been reviewed, and 60abfb9, the one reader of certificates, CRLs and OCSP responses, with them.

## What has never run

- Nothing of these commits has run on Windows, macOS or a BSD. No workflow has been started on
  them: `gh workflow run FILE --ref main` does it, for what has been pushed. The test `system_extra_root_limits` is required there and has run on neither. straumr#26 is the ticket. The changes that lean on
  it most: 0b308d2, 8260b16, a755975, f6353e0.
- These benches were left over. The machine is shared, so run them when it is quiet.
  - `brokkr bench --rounds 6 --commit a74eea2 --commit a755975` for the shared clock, with each of: `sftp-ops`;
    `http-callers --protocol h1 --callers 64 --idle 64 --driver blocking`; `tls-connect --signer polled --driver tokio`;
    `server-reply --driver blocking`. Known already: the HTTP/2 server got about 5% slower on Tokio's current-thread
    runtime and 2 to 3% on the multi-thread one.
  - `tls-connect --signer polled,descriptor --wait-us 1000`, for the same change.
  - `signature --key ecdsa-p384 --op sign,verify,keygen` and `key-agreement --group p384`, around 2d97ee0.
  - `signature --key rsa2048 --op verify` and `--op sign`, around 162053d.
  - `ws-messages --transport memory --driver tokio,tokio-split --keepalive off,armed` and `ws-messages --content ping
    --size 8 --driver tokio,tokio-split`, around fe10543.
  - `tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000`, around 344a6fb.
- Before a release, a fuzz run of what changed: `cd devtools/fuzz && python3 run_all.py 10 - x509 csr crl client_hello`.
  `reference/fuzzes.md` says what ran and when, and `AGENTS.md` that agents do not start such runs by themselves.

## The queue

Scouted, so an implementer can start from the report. Those in one line belong together:

1. TLS-006, then TLS-069: the rest of the TLS error work, in this order, one after the other. The design is in
   `TLS-069-design.md`.
2. HTTP-012, HTTP-022, HTTP-024, HTTP-025: the HTTP core and its callers.
3. HTTP-077, HTTP-119: what the server does not report, and ids that collide.
4. SHR-024, EDGE-022 (with SHR-043): which secrets are wiped, and what the documentation promises.
5. SHR-028: the reading of PEM. Of its report the part on CRY-088 is done.
6. CRY-033: the registry of signature algorithms.

Not scouted, and picked as the next ones worth it: HTTP-004, SHR-005, SHR-006, TOOL-046, and in `todo.md` the
lookup in a PAC script that tells a temporary failure from a missing name.

A small one that can go along with anything near it: TOOL-048.

The other entries of `notes/` have not been scouted. All were compared with the code when the work stopped. Some can only be
settled on a Mac, on Windows or on a real Sandy Bridge and say so. CRY-047 and TLS-035 in `todo.md` are there to stay. The open
`bz` tickets are nearly all questions about performance that nobody has measured. `bz ls` has them.

## How the loop runs

`orchestrate resolve swarm` prints the procedure, on top of `orchestrate resolve spar`. It begins with questions about the
roster and about how many agents may run at once. Last time six to ten ran at once on separate files, and these things cost
the most time:

- The footprint of an item names real files. An agent stopped at once when whole folders were reserved for others.
- What is finished and waits to be committed blocks the next items. Land it before anything else is launched.
- Files that all touch (`CHANGELOG.md`, `docs/`, `reference/`, `notes/`) go into one commit at the end of a batch.
- Have what one model wrote read by another that has not seen the discussion, before it lands and not after.
