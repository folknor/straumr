# Where the work of 26 and 27 December 2026 stopped, and how to go on

Start here. The entries of `notes/` and some tickets were worked in a loop of agents, from 914383c on. Everything that
was begun has landed on main and nothing is half done in the tree. It stopped because too much of it had not been read by
somebody who set out to break it, not because the list was empty.

Beside this page, `swarm-1226/` has:

- `scout-*.md`: the reports on items that are scouted and not begun. A scout reads the code and the entry, says what is
  still true, what the item touches and what has to be decided. They were written between the commits of those two days, so
  check a claim before building on it.
- `rulings.md`: what was decided on the way, item by item, with the commits.
- `review-TLS-027.md`: a review of f790a1d, 60 rules one by one. Its gaps in the tests are the entry TLS-117.

## First: the adversarial review that is missing

Every commit had the full gate green in the end, on Linux. What most of them did not have is a reader who looked for a wrong
accept, a lost error or a race and who had not taken part. None of it is in a release yet, so this is the time for it.

Read by an independent second session, from the source alone, with no difference found that was not announced: 189029f
(TLS-081, the server's reading of an offer) and f790a1d (TLS-027 and TLS-024, the model of a certificate).

Written by codex with nobody beside it, in the order in which I would review them:

| Commit | Items | Why |
|---|---|---|
| c7a3dfb | TLS-080 | The client's hello and offer are handed over between the versions |
| 6cb6c54 | TLS-004 | The builders of extensions refuse more, and IP constraints are encoded in another way |
| a22f982 | TLS-057 | All encoding of handshake messages moved into the codec |
| 2d97ee0 | CRY-070, CRY-071, CRY-086, CRY-087 | The engines of the P-256 and P-384 curves became types, and an erased one is gone |
| b9fa872 | TLS-008 | What signing and decryption tell of a failure |
| d50e1cf | CRY-025 | Which AES kernels run on which CPU |
| c4741e8 | CRY-088 | What an unusable ML-DSA key is called |
| 6bc23e9 | TLS-114 | Stapled responses are checked where a server is configured |
| b72d956 | EDGE-060, EDGE-070 | How an SFTP session ends and what is told of it |
| 80023dd, 085ec43, c276dd9, 5e103fa | HTTP-159, HTTP-153 with HTTP-163, HTTP-160, HTTP-161 | Small |
| c6ab1ad, a21e35b, 6f057a6, 8dd7a49 | SHR-037, tests of the offer, TOOL-043, STR-908 with HTTP-097 | Tests, a lint, two error kinds |

Written by codex, with a second codex session that argued about the design and the finished change:

| Commit | Items | Why |
|---|---|---|
| fe10543 | HTTP-147, HTTP-148, HTTP-149, HTTP-164 | The split Tokio WebSocket was rewritten to run outside its locks: look for a lost wake and for messages out of order |
| debb69a | TLS-070 | Which faults are ours and which the peer's, with their alerts |
| f6353e0 | EDGE-078, EDGE-006, EDGE-036 | When a proxy is passed over, and the limits of discovery |
| d884178 | EDGE-076, EDGE-077 | Reports outside the settings lock, SOCKS 5 without IPv6 |
| 0d34a4c | HTTP-141 | What the WebSocket and HTTP/2 engines report, and when |
| af1c5b0 | straumr#118 | Workers of synchronous handlers are admitted for the whole app |
| ba904dd | BUG-079 | A test only |

All others were written by Claude and argued over with codex. Of those one is worth a second look: 60abfb9, the one reader of
certificates, CRLs and OCSP responses, because codex declined to search the finished change for wrong accepts.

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

## Questions for the owner

- May the workflows for Windows, macOS and the oldest Rust be started, once main is pushed as far as it goes?
- f4b6f11 refuses private key files of EC and X25519 in version 2 of PKCS#8 that have no public key in them. They loaded
  before. Should they again?
- Are the names `straumr-base` and `straumr-crypto` free on crates.io? Nobody has looked.
- `crypto-split.md` describes a move that is finished. Every step was checked against the code: all are done but the timing
  comparison, which was cancelled. Can the file go?

## The queue

Scouted, so an implementer can start from the report. Those in one line belong together:

1. TLS-068, then TLS-006, then TLS-069: the rest of the TLS error work, in this order, one after the other. The design is in
   `TLS-069-design.md`, its first step TLS-070 has landed.
2. HTTP-012, HTTP-022, HTTP-024, HTTP-025: the HTTP core and its callers.
3. HTTP-077, HTTP-119: what the server does not report, and ids that collide.
4. SHR-024, EDGE-022 (with SHR-043): which secrets are wiped, and what the documentation promises.
5. EDGE-051, EDGE-058: processes that survive their kill.
6. SHR-028: the reading of PEM. Of its report the part on CRY-088 is done.
7. CRY-033: the registry of signature algorithms.

Not scouted, and picked as the next ones worth it: TLS-117 (the tests that the review found missing), TLS-115 (an identity
reads its certificates several times), TLS-116 (a refused ML-DSA key is told as a failed signature), EDGE-079 (a logger
that asks the proxy resolver can wait for itself), EDGE-080, EDGE-081, HTTP-004, SHR-005, SHR-006, TOOL-046, and in `todo.md` the
lookup in a PAC script that tells a temporary failure from a missing name.

Small ones that can go along with anything near them: CRY-089, HTTP-165, SHR-044, TOOL-047, TOOL-048.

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
