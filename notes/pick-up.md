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
- These benches were left over. The machine is shared, and the lock of brokkr shares it: they wait their turn, and then
  run undisturbed. Look in `brokkr results` first, since some may have run since. Runs from the host plantasjen do not
  compare with runs from bygg.
  - `brokkr bench --rounds 6 --commit a74eea2 --commit a755975` for the shared clock, with each of:
    `http-callers --protocol h1 --callers 64 --idle 64 --driver blocking`; `server-reply --driver blocking`. Known already:
    the HTTP/2 server got about 5% slower on Tokio's current-thread runtime and 2 to 3% on the multi-thread one, and
    `sftp-ops` is level.
  - `signature --key ecdsa-p384 --op sign,verify,keygen` and `key-agreement --group p384`, around 2d97ee0.
  - `signature --key rsa2048 --op verify` and `--op sign`, around 162053d.
  - `ws-messages --transport memory --driver tokio,tokio-split --keepalive off,armed` and `ws-messages --content ping
    --size 8 --driver tokio,tokio-split`, around fe10543.
  - `tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000`, around 344a6fb.
- Before a release, a fuzz run of what changed: `python3 run_all.py 10` in `devtools/fuzz` and in `devtools/fuzz-ws`, which
  runs every target that has not passed since its code changed. These matter most:
  - `client_hello`, and `x509`, `path`, `csr` and `crl` for the model of a certificate, for 48d2e763 (how roots and
    revocation lists are held) and for 0dd83ef2 (the reader of extensions and dates), with `der`, `ocsp` and `http_date`;
  - `http1_server` and `reference_diff` for 0de45465 (the parser's buffer);
  - `server_connection` for 0de45465 (uploads) and 8258ffcd (joined pieces, turns of the streams, the input buffer), and since
    the target itself now joins pieces and lets the time of the connection run out;
  - `form`, which is new and has never had a run: `python3 run_all.py 10 form` in `devtools/fuzz` runs it alone;
  - `hpack`, `h2_client` and `h2_server` for 47747698 (Huffman strings, the adaptive window) and 8258ffcd (heads of responses);
  - `http_pump` in `devtools/fuzz-ws` for dc496be6 (the session of a connection that is used again);
  - `tls_stream`, `tls13_client`, `tls13_server`, `tls12_client` and `tls12_server` for e92c9d43 (record buffers) and
    fad2fa89 (the ALPN list of a server goes with its handshake);
  - `crl` for b54374c1 too (how the serial numbers are sorted);
  - `private_keys` for aa65e6f2 (RSA keys).

  `reference/fuzzes.md` says what ran and when, and `AGENTS.md` that agents do not start such runs by themselves.
- Memcheck has not run since aa65e6f2, which rewrote the constant-time inversion and the private operation of RSA. The partner
  of that work read the arithmetic and declined to judge leakage and faults, so this is the check that is missing. It needs
  a release build and Valgrind: `RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --release --sweep all -p straumr-crypto memcheck`,
  as `reference/releasing.md` asks before a release.
- Nothing has run against OpenSSH 10.7. What a6c69218 says of it is from its source, and it was tested with 10.6p2. On the first
  machine that has 10.7 (`ssh -V`), on Linux, run `brokkr test --debug -p straumr-sftp FILTER` with these filters. Each looks
  for itself at what is installed, and passes on an older version without having shown it:
  - `a_port_without_a_host_key_goes_by_the_bare_host`: a key that is `@revoked` for the bare host is refused on every port;
  - `files_without_a_meaningful_size_can_be_read`: `sftp-server` opens `/proc` only with `-O allow-procfs`.

  No test makes a real `ssh` write a log line of over 1,024 bytes, as 10.7 can by escaping. Only made-up text was read. Run the
  other tests of the crate there too: `sshd` has new rules for locked and expired accounts. Do not compare runs of the
  `sftp-*` benches over `sftp-server` across the upgrade.

## The queue

Not scouted, and picked as the next one worth it: TOOL-046.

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
