# Where the work of 26 to 28 December 2026 stopped, and how to go on

Start here. The entries of `notes/` and the tickets were worked in a loop of agents in three sessions, from 914383c on.
Everything that was begun has landed on main and nothing is half done in the tree. 0.0.2 (b827e24) has the work of the first
two. What came after it is in no release and had not been pushed when this was written.

What was decided on the way, item by item, with the commits, so that nobody opens it again without a reason:

- `swarm-1226/rulings.md` for the first session. Beside it, `review-TLS-027.md` is a review of f790a1d, 60 rules one by one.
- `briefs/swarm-1227/ledger.md` and `briefs/swarm-1228/ledger.md` for the other two. They are gitignored, so only the checkout
  on bygg has them.

## What nobody else has read

Nearly all of it was argued over by two models before it landed. Codex wrote these with nobody beside it, and no review of them
is on record. They are small: c276dd9 (documentation of straumr-http-core), c6ab1ad and 6f057a6 (tests and a lint), which are in
0.0.2, and 08a0dff (one reservation in straumr-ws, two benches and texts), which is not.

## What has never run

- Windows, macOS and the oldest Rust we promise passed on b827e24, the release. Nothing after that has run there, and clippy
  alone has seen it for Windows and macOS. `gh workflow run FILE --ref main` does it, for what has been pushed. The changes that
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
- Before a release, a fuzz run of what changed: `python3 run_all.py 10` in `devtools/fuzz` and in `devtools/fuzz-ws`, which
  runs every target that has not passed since its code changed. All that there were passed for 0.0.2. These matter most:
  - `x509` and `path` for 48d2e763 (how roots and revocation lists are held), and with `csr`, `crl`, `der`, `ocsp` and
    `http_date` for 0dd83ef2 (the reader of extensions and dates);
  - `crl` for b54374c1 too (how the serial numbers are sorted);
  - `http1_server` and `reference_diff` for 0de45465 (the parser's buffer);
  - `form`, which is new and has never had a run;
  - `server_connection` for 0de45465 (uploads), 8258ffcd (joined pieces, turns of the streams, the input buffer) and 8ee59983
    (when a connection lets go of its buffers, and the block that HTTP/2 reads into), and since the target itself now
    joins pieces and lets the time of the connection run out;
  - `hpack`, `h2_client` and `h2_server` for 47747698 (Huffman strings, the adaptive window) and 8258ffcd (heads of responses),
    and `h2_server` for 8ee59983 (what the engine frees while it is quiet);
  - `gzip`, `huffman` and `accept_encoding` for c0c648b3 (the encoder flushes, and small replies are encoded ahead of the head);
  - `http_pump` in `devtools/fuzz-ws` for dc496be6 (the session of a connection that is used again);
  - `tls_stream`, `tls13_client`, `tls13_server`, `tls12_client` and `tls12_server` for e92c9d43 (record buffers) and
    fad2fa89 (the ALPN list of a server goes with its handshake);
  - `private_keys` for aa65e6f2 (RSA keys).

  `reference/fuzzes.md` says what ran and when, and `AGENTS.md` that agents do not start such runs by themselves.
- Nothing has run against OpenSSH 10.7. What a6c69218 says of it is from its source, and it was tested with 10.6p2. On the first
  machine that has 10.7 (`ssh -V`), on Linux, run `brokkr test --debug -p straumr-sftp FILTER` with these filters. Each looks
  for itself at what is installed, and passes on an older version without having shown it:
  - `a_port_without_a_host_key_goes_by_the_bare_host`: a key that is `@revoked` for the bare host is refused on every port;
  - `files_without_a_meaningful_size_can_be_read`: `sftp-server` opens `/proc` only with `-O allow-procfs`.

  No test makes a real `ssh` write a log line of over 1,024 bytes, as 10.7 can by escaping. Only made-up text was read. Run the
  other tests of the crate there too: `sshd` has new rules for locked and expired accounts. Do not compare runs of the
  `sftp-*` benches over `sftp-server` across the upgrade.

## The queue

What is left in `bz` waits for something from outside: another machine, a push, a newer brokkr, a release of ureq or a date.
`bz ls` has it, and each ticket says what it waits for.

Of the entries of `notes/`, these can be worked at once: PERF-186, PERF-187, HTTP-194 and TOOL-046, none of them scouted. Many
of the others can only be settled on a Mac, on Windows or on a real Sandy Bridge and say so. Compare an entry with the code
before you build on it.

## How the loop runs

`orchestrate resolve swarm` prints the procedure, on top of `orchestrate resolve spar`. It begins with questions about the
roster and about how many agents may run at once. Six to ten at once on separate files worked well, and these things cost
the most time:

- The footprint of an item names real files. An agent stopped at once when whole folders were reserved for others.
- What is finished and waits to be committed blocks the next items. Land it before anything else is launched.
- Files that all touch (`CHANGELOG.md`, `docs/`, `reference/`, `notes/`) go into one commit at the end of a batch.
- Have what one model wrote read by another that has not seen the discussion, before it lands and not after.
