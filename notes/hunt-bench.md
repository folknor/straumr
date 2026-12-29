# Design hunt: `bench`

Scope read: all of `devtools/bench/src`, `brokkr.d/benches*.toml`, `benches/**/*.lua` (scripts, `lib`, `tests`), and the
scripts that hold them together (`scripts/ws_workload.py`, `scripts/bench_inventory.py`, the bench part of
`scripts/check_workspace.py`). Nothing was built or run. Everything below comes from reading.

Not verified: what the measured crates currently have as defaults and constants (issuer policy, pool retention, reset
budgets, SFTP and proxy limits). Two searches of the crates for these were refused by the permission check and I did not
get the answers another way. Where a finding rests on such a default, I quote what the bench code says about it.

Paths without a prefix are below `devtools/bench/src`.

## Summary

The instruments are careful one by one. The weak part is that **no bench has a definition**. What a bench is (its name, parameters,
bounds, cross-parameter rules, peer, isolation, window, report keys, units) is spread over four places in four languages:
TOML, Lua, Rust and Python that regexes the other three. The recommended move is one large rewrite of that layer:

1. A declarative registry in Rust, one typed entry per bench, from which the TOML parameters, the Lua validation and the
   report contract are projected (section S1).
2. A typed result record that knows value type, unit and *provenance* (asked / observed / derived) (A1, A2).
3. One peer-process module with typed messages in place of nine private line protocols (S3).
4. A runner that owns the order "validate, isolate, pin, start phases, window, teardown, report", which every workload
   now writes out for itself, one of them wrongly (B1).

Order to act in: the bugs in the next section, then S1 and A1 together (they change the same boundary), then S3.

## Bugs and defects found on the way

**B1. `proxy-settings` starts its phases before it re-executes itself.** `proxy/settings.rs::run` calls
`Phases::start(markers)` and then `isolate::enter(..)`, which `exec`s. So `SETUP_START` goes to the marker FIFO from the
process that is about to be replaced, and a second one comes from the new process, whose marker clock starts over. All other
isolated workloads (`down`, `http`, `open`, `pac`, `tunnel`, and everything using `network::own`) do it the other way round, and
`proxy/isolate.rs` states that no phase includes the namespace start. It also opens the FIFO before the exec, which
`Markers::open` ("delay opening until the first marker, after any namespace re-exec") is written to avoid. Fix: swap the two
lines. Real fix: S2.

**B2. A server load window longer than 12 patiences (120 s by default) fails.** `server/load/serving.rs`:
`Generator::hear("done")` goes through `Generator::line`, which waits `patience() * 12`. The generator says nothing between `go`
and `done`, so the hang guard for one control message is also a cap on the measured window of `server-reply`,
`server-upload` and `server-connect`. The defaults (5 to 30 s) stay below it. A larger `--requests` ends in "timed out waiting for
load generator" after the work was done. The generator's own watchdog (`client.rs::watch_dog`) already detects a stall
properly, by progress. The wait for `done` should have no fixed limit, or one derived from the work.

**B3. `tls-idle` reports usage errors as runtime failures.** `tls_stream/idle.rs::run` moves the raw words into a second, nested
`Args` and calls `Shared::take(&mut Args::parse(..)?)`. A bad `--side`, `--connections`, `--history` and so on sets
`usage` on the temporary `Args`, which is dropped, so `main` asks the outer one and exits 1 instead of 2.

**B4. More usage errors that exit 1.** Exit status 2 depends on whoever wrote the check remembering `args.reject`. Plain `Err` for a
refused command line: `crypto.rs::whole_units` and `to_usize` (`tls-bulk`, `digest`, `chacha20poly1305`),
`crypto/negotiation.rs` ("a refusal needs the default groups", next to a check that does use `reject`), `crypto/signature.rs`
(`--pem is required`), `ws/handshake.rs::Plan::parse` (more than 1024 entries or 64 offers), `server/load/reply.rs` (more callers
than workers), `http/compress.rs` (`--bytes` beyond the file), `proxy/tunnel.rs` (no work or too much; blocking in memory),
`proxy/isolate.rs::isolated_root`, `common.rs::Iteration::create`. See A3 for the cause.

**B5. The `ws-idle` script does not notice an allocations build that counted nothing.** `benches/http/ws-idle.lua` is
`function bench(params)` and calls `result.parse(r, {...})` without `keys`, so the check in `benches/lib/result.lua` for the
allocations recipe is skipped. It is the only script that does this, although the bench takes `build`.

**B6. TLS in the HTTP client and server load families leaves the P-256 issuer policy to the crate's default.**
`crypto.rs::client_config`, `crypto/negotiation.rs`, `tls_stream.rs` and `pki.rs` set `IssuerPolicy` explicitly, and all of
them say why: the fixture's issuer is P-256, the default will refuse that one day, and runs before and after must compare.
`http_client.rs::Bench::config` (`TlsPolicy::with_trust`) and `server/load/client.rs::target` (`ClientPolicy::public().tls13_only()`)
do not. On the day the default changes, every `--tls yes` run of `http-*` and `server-*` with the default identity
`ecdsa-p256` fails, while the other families carry on.

**B7. The type of a report value depends on the host.** `Report::put` tags a value as number or string by trying to parse its
text. `serving.rs` puts `server_cpus`, `client_cpus` and `excluded_partial_cpus` that way: `0,12` is a string, but a side with
one CPU gives `3`, a number, and none gives an empty string. A label that spells `inf` or `nan` fails the whole report. See A1.

**B8. Peer options that do not mean what they say.** `http_client/peer.rs::Script::from_args`: `--unsized` is read as
`optional("unsized")?.is_some()`, so `--unsized no` means yes. `--close ANYTHING` other than `behind` means `unanswered`.
Only the parent passes them today, so nothing goes wrong yet.

**B9. Instruments that allocate for themselves inside the window they count.**
- `http_client/stats.rs::Latencies` is an unreserved `Vec` that grows during the window in `http-callers`, `http-burst`, `http-cancel`,
  `http-connect` and `http-stale`. Growth is in the timed wall, and in `reallocations_per_op` and `bytes_per_op`.
- `tls_stream/connect.rs`: `Slot::on_a_thread` and `on_a_task` create `Tally::new(self.count)` after the release, so each slot's
  latency buffer is allocated in the window. The neighbouring `entries` and `late` are allocated in setup.
- `sample_budget::<Duration>(args, count, 1)` there budgets one vector, but there are up to three of that length, and
  `Checks::new(count)` reserves a `HashSet<ThreadId>` for `count` entries (up to 2^24) though it holds a few thread ids, even if no
  verifier blocks. `http_client` appends all callers' vectors into another one, which can need twice the budget.

**B10. `sftp-decode --arm session` cannot see wrong data.** The sink (`sftp/session.rs::Counting`) only counts bytes. The contents
repeat every 1 MiB, a power of two and a multiple of every chunk size, which `sftp/server.rs` names as the thing to avoid
("a prime, so that data moved by any number of whole chunks is wrong"). `sftp-transfer` checks the ends of each piece at next to no
cost.

**B11. `http-send` and `http-idle` measure against a peer made of the code under test.** `http/peer.rs` is
`straumr_server::blocking::Server` for HTTP/1.1 and `straumr_http_core::h2::conn::ServerConn` for HTTP/2.
`http_client/peer.rs` explains at length why its origin is neither: "a change in the core would move both ends at once and nothing
could be told from the counts". `http-send` is a ranked wall over that same core, so a change to frames, HPACK or flow control
moves both ends. The independent origin already answers a two-byte body; it lacks `100 Continue`, a path that is never answered and
an exact connection hold.

**B12. Stale text.**
- `fixtures.rs`, module comment: "Each manifest is a flat JSON object of string values ... which is what the instruments parse". They are
  tagged serde documents with integers (`manifest.rs`).
- `benches-server.toml`, header: "The four benches here load ... servers". There are five, and `server-cancel` has no load, no peer
  and no CPU split.
- The version 2 changelog notes of `sftp-ops`, `sftp-list` and `sftp-release` speak of "synthetic names for memory transfers";
  these benches transfer nothing.
- The text in `http-body.lua` on when credit is returned describes the crate's current policy in prose, with a version number.

**B13. Latent: a prepared HPACK block assumes short values.** `server/load/h2.rs::request_block` writes a value's length as one
byte, `u8::try_from(len).unwrap_or(0x7f)`. From 127 bytes on that is a wrong encoding, not a refusal. Today's longest value, the
multipart content type, is about 50 bytes.

## Question 1: axes that should be types

### A1. A report value has no type and no unit

`Report::put(&str, impl Display)` takes text and guesses. The consequences are visible all over:

- workarounds for the guess: `digest_prefix` is `x` plus hex "so the record keeps it as text", `scheme` is `x0403` *and* uses `text()`,
  `protocol` is sometimes `text()` and sometimes `put()`; B7 is one nobody noticed;
- precision and scaling are written out by hand at every call: `format!("{:.3}", secs * 1e6 / n)` occurs in some twenty places,
  with 0 to 6 decimals;
- the unit is only a suffix in the key. `server/load/stats.rs::us(f64)` formats any float with three decimals, and is used for
  `client_cpu_ms`, `requests_per_s` and `held_kib_per_body`. Nothing would object to a wrong suffix;
- rates have five spellings: `mib_per_s`, `mb_per_s`, `gib_per_s`, `decoded_mib_per_s`, `payload_mb_per_s`, two of them decimal;
- the same quantity has several names: `rss_open_kib`, `start_rss_kib`, `resident_baseline_kib`; `connections_dialed`, `window_dials`;
  `p50_us` in `http_client`, `latency_p50_us` in `server`, `round_p50_us` in `ws`;
- `observation_s` is the *asked* number of seconds in `http-idle`, `server-idle` and `ws-blocking-idle`, but the *measured* length in
  `sftp-idle`. The three scripts that compare it with the parameter therefore compare the parameter with itself.

Wanted: sealed value types (`Count`, `Bytes`, `Kib`, `Micros`, `PerSecond`, `Ratio`, `Label`, `Choice`) with one renderer each. Key
suffix, tag and decimals follow from the type. `put(key, "literal")` for a number should not compile.

### A2. What was asked for, what was observed and what was derived look the same

Most scripts end with "the child ran N, not M". In most instruments N is the argument printed back:

- the clearest case is `server/load/cancel.rs`: `for field in ["connections", "completed", "cancelled", "retired"] { report.put(field, count) }`.
  `server-cancel.lua` then checks all four against `count`. The Lua test is called "requires every cancellation and retirement". No failure of
  the instrument to count could ever show there. (The instrument does check each cycle. The four fields are no evidence of that.)
- likewise `count` in `mlkem`, `key-agreement`, `p256-arithmetic`, `signature`, `ct-eq` and all of `pki`; `bytes`/`updates` in `digest`;
  `bytes`/`sends` in `tls-bulk`; `requests` in `http-send`, `http-reply`, `http-compress`, `http-decode`, `http-fields`, `http-stale`,
  `proxy-http`; `blocks` in `hpack-decode`; `handshakes` in `ws-handshake` and `tls-handshake`.
- really counted: `http-callers`, `http-burst`, `http-cancel`, `http-connect` (`latencies.len()`), `tls-connect`, the server's
  `answered`, everything prefixed `peer_` and `server_`.

A reader of a record cannot tell which is which, and scripts spend about a third of their lines on the echo. Make provenance part
of the record: `report.asked(&plan)` writes the whole typed plan once, `observed(..)` and `derived(..)` the others. The echo check then is one
generic function in `result.lua`, and what remains in a script are real checks.

### A3. `Failure = String`

`common.rs`: `pub type Failure = String; pub type Outcome = Result<(), Failure>`. The class of failure is known only as a side effect
(`Args::usage`), which is lost with the wrong `Args` (B3) or by forgetting it (B4). A caller that wants to branch gets 0, 1, 2 and prose.
At least these are different for whoever runs a comparison:

| Class | Examples now in prose |
|---|---|
| usage | see B4 |
| not possible on this host | not Linux, no user namespaces, too few cores (`pin.rs`), too few descriptors or ports (`ws/idle.rs`), no `sftp-server` |
| wrong build | without `straumr_bench`, without `pac`, `needs_observer`, `check_observer`, another root bundle (`roots-load`) |
| fixture | manifest and file disagree |
| peer | did not start, ended early, silent |
| the crate did something else than expected | all "negotiated ...", "N requests were retried" |
| the measurement is void | observation too long, setup overlaps the first ping, CPU mask or thread names not as expected |

The second, third and last are no regression of the revision under test; the sixth may well be one. An enum with these variants, an exit
code each and a `failure=` line in the frame would let `result.lua`, or a bisect, skip instead of condemn.

### A4. Protocol, TLS and other switches as `bool` and string

- `h2: bool` in `server/load.rs::Common`, `server/load/wire.rs::Target`, `Conn::new(io, h2)`, `alpn(h2)`, `server/idle.rs::Plan`,
  `server/idle/peer.rs::Connection::open(address, h2)`, `http_client.rs::Wire { h2, tls }`, `http_client/peer.rs::Script`, while
  `http.rs` has a proper `enum Wire { H1, H2 }`. Each has its own mapping to `"h1"`/`"h2"`; ALPN identifiers come from
  `straumr_tls::ALPN_*` in one place and from literals in `wire.rs`.
- `--protocol` means an HTTP version in four families and a TLS version in `tls-idle`. `protocol` in a `tls-bulk` record is `TLSv1_3`,
  a `Debug` spelling that `tls-bulk.lua` and `tls-negotiation.lua` compare against.
- `Shape { sized, close, wanted_sized: bool }`, `Work { down, peer }`, `Run::one_end(.., client: bool)`, `Setup { client, blocks }`.
- `tls_stream/connect.rs::all(.., window: impl FnMut(bool))`: `true` opens the window and `false` closes it.

### A5. A route of the proxy peer is a number, a string and a key

`proxy/peer.rs` has `ROUTES: [&str; 5]`, `const DIRECT: usize = 0 ...` as indices into it, a separate list `SCALARS` with the same names
again (plain and with `warm_`), and `Reading::get(&str)`. `proxy/http.rs` and `down.rs`, `open.rs` and `tunnel.rs` pass `"connect"` and
`"direct"` as text. The six `u16` of `Ports` can be swapped freely, and `PORTS` lists them once more in the same order as an array.
Wanted: `enum Route`, `PerRoute<u64>`, `struct ProxyPort(u16)` and `OriginPort(u16)`.

### A6. Counters become strings between two halves of one program

`http_client/stats.rs` generates a typed `Counts` by macro, prints it, parses it back into `BTreeMap<String, u64>`, and all readers ask
`span.get("updates_stream")`, which panics on a typo. `Span::ENDPOINTS` lists as strings which counters are no differences and is kept apart from
the macro that defines them. The same binary is on both ends, and `serde_json` is a dependency already. Related positional tuples: `ws/wire.rs::Counts::now() -> [u64; 3]`,
`ws/rest.rs::Sums = [u64; 6]`, `server/idle.rs` `(usize, usize)` for entered and left, `Cell<(u64, u64)>` for handled and layers or
evictions in `reply.rs` and `connect.rs`, `chain_files(.., counts: [u32; 3])` in `fixtures.rs`.

### A7. The phase machine is checked at run time only

`Phases` panics if the calls come in the wrong order, and its comment says callbacks forced that. The callers then build their own
machines around it: `pki/web.rs::State { Ready, Running, Closed }` in a mutex, `ws/messages.rs::Window`, `serving.rs::Plan { opens, closes }`.
`Setup`, `Open` and `Closed` as separate values (consumed on transition; a callback holds `Option<Setup>`) make "finished without a window"
unrepresentable, and `Closed` would carry the duration, so that a derived rate cannot be taken from another clock.

### A8. The size limit of a fixture is decided by its file name

`common.rs::read_fixture` matches `manifest.json`, `crl.der | crls.der`, `roads.json` and everything else. The caller knows what it reads. A
`Fixture<Kind>` with the limit in the kind also gives the Rust side the thing TOML has: which files belong together.

### A9. Arguments to a peer

`Shape::to_args`/`parse`, `ws Plan::args`/`parse`, `Quiet`, `ws/handshake.rs Plan`, `Script::from_args` (some twenty options with silent
defaults) and the `SHARED` list of `tls_stream/idle.rs` are each a serializer written by hand. `ws/messages.rs` even fills its report by
walking its own argv: `for [name, value] in plan.args().as_chunks::<2>()`. One serde struct per peer, sent as the first line on stdin,
removes B8 and the round-trip tests.

## Question 2: decisions made in more than one place

### D1. Which values and combinations a bench accepts

Owners today: `integer/min/max/choices` in TOML, `validate()` in Lua, `Args::bounded`/`choice` and hand-written checks in Rust, and for
`ws-messages` `scripts/ws_workload.py`. `benches.toml` says so itself: "Keep parameter bounds and choices aligned with
devtools/bench/src ... A mismatch rejects a value at one boundary."

They already differ:

| Bench | Only in TOML or Lua | Only in Rust |
|---|---|---|
| `http-burst` | `pause-ms` <= 50000 | a pause of 800 to 1200 ms is refused (`callers.rs::UNDECIDED`). The script's comment mentions it, `validate` does not, so it fails only after build and start |
| `ws-blocking-idle` | `read-timeout`, `ping-interval` <= 600000; `interval` below half of `seconds` | |
| `tls-connect` | `wait-us` <= 1000000, `abandoned` <= 1024 | |
| `http-body` | `read` <= 1 MiB, `pause-us` <= 1 s, `peer-window` <= 16 MiB | |
| `http-cancel` | `complete` <= 1000, `lag` <= 100000 | |
| `http-callers`, `http-stale` | `size` <= 16 MiB, `after` <= 1000000 | |
| `signature`, `tls-bulk` | `threads` <= 256, `record-bytes` <= 16384 | |
| `server-bodies` | at most 4096 MiB held in all | |
| `tls-handshake` | identity must be `ecdsa-p256` | any ECDSA identity will do, P-384 included |
| `tls-negotiation` | all rules on private profiles and hybrid groups | checks only that the versions came out as asked |
| `tls-bulk` and others | `mldsa65` refused by five scripts, each in its own `validate` | |
| `http-*`, `server-*` | nothing: `--tls yes --identity mldsa65` passes validation and fails late | `http_client.rs::identity` refuses it |

Rules written twice, in agreement for now: `server-idle` (state/server/protocol/connections), `http-reply` (512 fields a batch),
`http-cancel` (25000, 65535, 1024), `server-connect`, `server-upload`, `http-callers`, `proxy-tunnel`, `tls-stream`, `ws-handshake`, all
of `sftp-*`.

What keeps them in step is weak. `bench_inventory.py::sftp_errors` looks for literal source text such as
`args.bounded("rtt-ms", 0, 1000)` and `chunk = tonumber(params.chunk) * plan.kib,`. It covers one family and breaks on formatting. The projection for `ws-messages` is the right idea with the wrong owner: Python holds rules as strings, turns `&&` into `and` by
replacement, and generates `ws/domain.rs` with `flow: &str, content: &str, side: &str`, so `Plan` turns its enums back into strings to have them
judged.

Single owner: S1.

### D2. What `--driver tokio` means

The same word selects different things, and every family decides for itself:

| Family | `tokio` | other spellings |
|---|---|---|
| `http_client.rs` | multi-thread, 4 workers | `tokio-current` is one thread |
| `server/load.rs` | current-thread | `tokio-multi` is multi-thread |
| `server/idle.rs`, `http/reply.rs`, `sftp`, `ws/messages.rs`, `ws/handshake.rs` | current-thread | `tokio-split` |
| `tls_stream/data.rs` | none in memory; 2 workers over TCP | `futures-io` |
| `tls_stream/connect.rs` | up to 4 workers | `futures-io` |
| `proxy/tunnel.rs` | current-thread, and the parameter is `--api` | `async` |
| `ws/idle.rs` | all CPUs, no parameter | |

So `tokio` in `http-callers` is what `server-reply` calls `tokio-multi`. There are seven enums named `Driver` or `Kind`, and four
workloads that match on the raw string. Only the load benches and `ws-idle` report how many workers there were. Owner: one
`Runtime { Blocking, CurrentThread, MultiThread { workers } }` beside the crate-specific interface axis, one spelling, one constructor, always in the
record. Runs under the old spelling do not pair, so this goes with a version bump.

### D3. What kind of key this is, and what it is called

- `crypto/signature.rs::key_name` lowercases `Debug` output, unknown is `unknown`;
- `pki.rs::key_name` spells the names out, unknown is `other`;
- `crypto.rs::Identity::kind` says `ecdsa`, `rsa`, `mldsa`;
- `fixtures.rs::Kind::name` says `ecdsa`, `ecdsa-p384`, `rsa`, `rsa3072`, `mldsa65`, where `rsa` is 2048 and `ecdsa` P-256;
- directories, TOML keys, and tables in `signature.lua` (`SCHEMES`, also in `signature.rs::Kind::scheme`), `web-verify.lua` (`ISSUER_KEY`),
  `tls-negotiation.lua`, `cert-issue.lua`, `key-load.lua`.

They disagree now: `identity` in a record is `ecdsa` from `tls-bulk`, `tls-handshake` and `tls-key-exchange`, and `ecdsa-p256` from
`tls-negotiation`, for the same file. The first cannot tell `rsa2048` from `rsa3072` runs. `tls-stream`, `tls-connect`, `tls-idle`, `http-*` and
`server-*` do not say at all which key was used. Owner: `enum KeyKind` in the bench library, with name, scheme and fixture directory,
derived from the loaded key.

### D4. Who may sign with a key, and how an identity is loaded

Five loaders: `crypto.rs::Identity::load`, `tls_stream.rs::Party::load`, `http_client.rs::identity`, `pki/web.rs`,
`server/load/serving.rs::identity`. The question they each answer is "which keys may be a TLS identity here": the first takes ML-DSA, the
second to fourth refuse it, the last leaves it to `Identity::from_der`. The related question, whether the issuer's P-256 key is acceptable, is
answered in `manifest.rs` (`p256_issuers`, for CRL fixtures only), hard-coded in `pki.rs::chain_verify` and `pki/web.rs`, set in `crypto.rs`,
`negotiation.rs`, `tls_stream.rs`, and forgotten in B6. Owner: `TlsFixture { root, leaf, key, client .. }` with `client_policy()` and
`server_policy()`, the only way to a config in a bench.

### D5. When two in-memory sessions are done

`crypto.rs::handshake` (until both are complete; the callers then add two more passes themselves in `tls_bulk`, or none in `tls_handshake`
and `tls_key_exchange`), `crypto/negotiation.rs::Exchange::run` (until neither has more to say), `tls_stream.rs::handshake` (the same, and then checks
completion), `pki/web.rs::Server::handshake` (until both are complete). So `tls-handshake` leaves whatever follows the handshake unsent and
uncounted, while `tls-negotiation` includes it. Both call the result a whole handshake, and both report allocations and time for one.
Whichever is meant should be decided once and named.

### D6. How long until a peer counts as stuck

`patience() * 6` (`http.rs`, `http_client.rs`, `proxy/peer.rs`, `ws/wire.rs`, `process.rs::Lines::rest`), `* 12` (`serving.rs`, `server/idle.rs`), `* 3`
(`http_client/peer.rs`, `callers.rs`, `sftp/sessions.rs`, `sftp/idle.rs`), `* 1` (`Process::finish`, `cancel.rs`), 60 s fixed (`server/load/client.rs::STUCK`),
90 s fixed (`ws/idle.rs`), 30 s fixed (`http/reply.rs`, `proxy/pac.rs`), 10 s fixed (`proxy/tunnel.rs`, `server/idle.rs::RETIRED`). The fixed ones ignore
`STRAUMR_TEST_PATIENCE`. A longer patience meant for a slow machine leaves the generator's 60 s watchdog in force. B2 is the case where the guard is
applied to something that is not a step. Owner: `peer::Step { Start, Reply, Drain }` with a duration each, and "during the window" as a separate state
judged by progress.

### D7. Whether a run is isolated, and by what

Each workload calls `network::own` or `isolate::enter` at a place of its own choosing. There are two mechanisms for one question: an environment
variable with the old namespace id against `--map-current-user --keep-caps`, and an argument `--inside` against `--map-root-user`. Whether TCP
means isolation is decided per workload: `ws/messages.rs`, `ws/handshake.rs` and `tls_stream/data.rs` test `transport == "tcp"`. The evidence is the string
`linux_net` or `linux_net_mount`. A run that is not isolated says nothing, so an old record and one that needs no network look alike. Some workloads validate
after the re-exec (`http-body`, `http-callers`, `ws-handshake`), others before. Owner: an `Isolation` value on the registry entry, applied by the runner, always
reported (`none` too).

### D8. Whether a thread has ended, and how `/proc/*/stat` is read

`procfs.rs::task_file` says a task is gone if its directory is, and reports any other error. `server/idle.rs::switches` treats *every* failed read as "the
thread ended while we looked", so a permission or format problem silently shortens the list from which `voluntary_switches` and the thread counts
are made. `procfs::stat_ticks` and `switches` also split `stat` around the name in two different ways. `resident_kib` exists twice with different integer types
(`procfs.rs` `usize`, `server/load/stats.rs` `u64`), and `tls_stream/idle.rs::Resident` reads the same file a third way. Owner: `procfs::Task { id, started, ticks,
switches }` and one `Memory` sample.

### D9. Facts of the crates copied into the benches

Each of these is a decision of a measured crate, restated:

- compression from 256 bytes: `MIN_LENGTH` in `http-compress.lua`, while `http/compress.rs` reads `Compression::default().min_length`. The script calls it
  a rule both "work out each by itself". It is still a copy: a new default in the crate fails good runs in Lua only;
- 1 MiB connection window: `server/load/upload.rs::CONNECTION_WINDOW` and `server-upload.lua`;
- 128 workers: `server/load.rs::MAX_WORKERS`, a literal in `server-reply.lua`, `max = 128` in TOML three times;
- 100 streams (`MAX_STREAMS`, TOML three times); 256 remembered resets (`peer_h2.rs::RECORDS`), reset budgets in the prose of `http-cancel.lua`;
- pool retention of one second: `callers.rs::UNDECIDED` and `expected_dials`; the script notes that a change must be repeated in the instrument;
- 16 shared lookups (`proxy/open.rs::SHARED`), 9 s connector limit (`down.rs::MAX_DEADLINE_MS`), 3 s lookup (`settings.rs::MAX_LINGER_MS`);
- thread names as evidence: `straumr-http-`, `straumr-read`, `straumr-stderr`. `sftp/open.rs` says these are deliberately independent, and they
  are checked before use, so I would leave them.

Where the crate can expose the number (`Compression` already does), the instrument should read it and put it into the record as a `knob_`, as
`server-idle` does with `idle_buffer_bytes`; the script then compares against the record and holds no copy. This also survives `--commit` runs of
revisions with other values, which literals in a script do not.

### D10. Fixture facts written in several places

- "few is 3 names, many is 100": `fixtures/web.rs` (twice), `manifest.json`, `web-verify.lua::DNS_NAMES`. The instrument is not told which was asked for and
  accepts either (`pki/web.rs`: `names != names_few && names != names_many`), so only the Lua constant notices the wrong leaf.
- a listing page has 100 names: `sftp/server.rs::PAGE` and `/ 100` in `sftp-list.lua`.
- the body `ok`, the `Content` pattern of 251 bytes in five variants, `x-bench-*` fields: duplicated code only, harmless.

### D11. What is a valid reply

Five hand-written readers judge HTTP/1.1 replies: `server/load/h1.rs`, `http/reply.rs::Client`, `server/idle/peer.rs`, and as origins `http_client/peer_h1.rs` and
`proxy/peer.rs`. They disagree on what they accept. `load/h1.rs` takes any case of a header name and refuses double framing; `http/reply.rs` wants the exact lower-case line;
`idle/peer.rs` looks for a substring and would not see a second `content-length`. Writing them apart from the crates is right (see B11). Writing them apart from each
other is not. `crates/straumr-test-http1` already owns a reference parser for this purpose, and no bench uses it. The two HTTP/2 framings (`http_client/peer_h2.rs`,
`server/load/h2.rs`) and three HPACK string writers (`http/hpack.rs`, `http_client/heads.rs`, `load/h2.rs`, the last with B13) are the same case: one small
independent `wire` module for peers.

### D12. Quantiles and latency recording

`common::rank` is one owner for the rank, which is good. Around it: per mille in `common`, percent in `tls_stream/connect.rs::percentile` and
`ws/peer.rs::percentiles` with a `* 10` each; exact vectors in `http_client`, `tls_stream` and `ws`, a histogram accurate to 1/64 in `server/load/stats.rs`; an empty
sample is left out in three of them and reported as 0.0 by the histogram. One `Latencies` with storage reserved before the window (fixing B9), and with
its resolution in the record.

### D13. Whether `sftp-server` can be run

Eight scripts carry the same `preflight` that starts it with `-h` and only looks at `start_error`; `sftp/open.rs::sftp_server` uses `executable()` and has its own search path. The
instrument's answer is the one that counts. If the early refusal is worth keeping, it belongs in `benches/lib/sftp.lua`, as the rest of what they
share does, together with the `--clock tokio` and `--sftp_server` rules that six scripts repeat.

## Question 3: structure

### S1. One registry, everything else projected from it

Today: `main.rs::FAMILIES` tries nine `run` functions in turn, each with a string `match`; `bench_inventory.py` regexes those matches out of the
source, with its own lists `ALIASES`, `FEATURES` and `PEERS`; TOML names target, features, `uses`; Lua names the command again and copies each parameter into argv
by hand; Lua lists the report keys it needs. The last contract is checked by nothing: the Lua tests feed report blocks they made up, nearly all in the *unframed*
format that `result.lua` calls historical (only one test in `tests/ws.lua` uses the current frame), and `serving.rs` notes that "no gate runs a bench". I compared the
`REQUIRED` lists with the Rust by eye and found no mismatch, but renaming a key would pass the gate and fail the next bench run.

Proposal, a big rewrite of the boundary and not of the workloads:

```
Bench {
  name, family, summary,
  params: Params type  -> name, unit, min, max, choices, default, fixture binding
  rules:  typed predicate + message, in a form that can be printed as Lua
  needs:  Isolation, features, Platform, observer, cpu mask
  peer:   Option<PeerRole>
  report: keys with type, unit, provenance, and condition ("only with mode evict")
  run:    fn(Plan, &mut Setup) -> Result<Record, Failure>
}
```

- A small binary beside `straumr-fixtures` writes the projections: the `params.*` and `features` lines in TOML, `validate`, argv and `REQUIRED` in Lua. The gate
  compares them, as it does now for `ws-messages`. `ws_workload.py`, `sftp_errors`, `ALIASES`, `PEERS` and the dispatch regexes go away.
- Scripts keep what is theirs: default amounts of work, checks between figures, and the header prose, which is excellent and should stay.
- Note one constraint that the code only hints at: scripts come from the working tree and drive instruments built from *older* commits (`--commit`,
  `[[bench.*.before]]`). That interface is versioned for the report (`@straumr-v1`) and not for argv. Compatibility decisions are therefore scattered as
  oddities: `mlkem --set` has only the choice `1024`, `sftp-idle` has a driver without a default "so that runs from before it was there still pair", `result.lua` accepts
  bare lines. Giving the instrument a `describe` command that prints its registry entry would let `result.lua` ask an old child what it takes, and say
  "this revision has no parameter X" instead of "unknown argument".

### S2. A runner that owns the sequence

About forty workloads write out: parse, finish args, isolate, pin, observe, start phases, start peer, warm up, open, close, collect, finish peer, finish phases, put. The order
varies without a reason: `pki` and `sftp` start the phases before reading arguments, `crypto` between arguments and fixtures, `http_client` after isolation. So `setup_ms` is not
the same thing across families, and B1 happened. `server/load/serving.rs::run(Plan)` shows what it looks like when it is owned once. The four benches on top of it are the
clearest in the crate. Generalize that.

### S3. One peer module

`process.rs` owns starting, reaping and bounded lines. Above it nine peers have a protocol each: `port N` (`http`, `ws`), `port N heads D` / `gathered N` / `snapshot R`
(`http_client`), `ready/go/held/release/done/probe/k=v/end` (`server/load`), orders echoed back (`server/idle`), `name=port` and `counts/restart` (`proxy`), key=value at exit and single bytes
for phases (`ws/rest`), `workers=`/`broadcast_ms=` (`ws/idle`), a framed socket (`tls_stream/idle`), `!` on a TCP connection (`sftp` holders). Two of them copy whatever key the peer
prints straight into the report (`ws/peer.rs::Peer::finish`, `stats::put_all`), so a peer can add, or collide with, any key of the measured side. Twelve call sites find
`current_exe` for themselves.

Wanted: `Peer<Plan, Command, Event>` with serde lines, the role as an enum, a `Hello { ports }`, and results that are typed and merged under a `peer_` namespace. The
peer roles should also leave the list of public subcommands.

### S4. Family boundaries do not follow the seams

- `http`/`http_client` are two client families with their own `Peer`, `Dialer`, `Wire`, `config` and `finish`; `http` also has two *server* benches (`http-reply`,
  `http-compress`) and a codec (`hpack-decode`). By seam: `http_client` (all client benches, on the independent origin, B11), `server` (reply, compress, idle, load), and
  `codec` for `hpack-decode` with `sftp-decode --arm decoder`.
- `ws-idle` lives in `ws/idle.rs`, but in `benches-http.toml` and `benches/http/`; `server-idle` in `server/idle.rs`, but in the same two `http` places. A comment in
  `benches-ws.toml` points the reader to the other file.
- `server/load/cancel.rs` is in-memory and shares nothing with `load`, yet is Linux-only because the module is.
- TLS is split into `crypto` (sessions in memory) and `tls_stream` (drivers), which is a real seam, but the common half (identity, policies, pump: D4, D5) belongs to neither.
  `data.tls_identity` lies in `benches-crypto.toml` though three other families bind it.
- `--end early` in `http-cancel` (Tokio only, in rounds), `mode` in `server-connect`, `arm` in `sftp-decode` and `case` in `sftp-idle` are different benches behind one name: other parameters, other
  report keys, other defaults. With a registry they can be separate entries sharing code. The scripts would lose most of their conditional checks.

### S5. `common.rs` and the library split

`common.rs` holds the frame format, FIFO markers, phases, quantiles, a parser of peer counters, sample budgets, observer checks, fixture reading with its limits, scratch directories
and `write_new`. Suggested: `record`, `window` (phases, markers, `alloc`), `stats` (rank, latencies, histogram, from `server/load/stats.rs` too), `fixture` (reading, manifests, `KeyKind`,
`TlsFixture`), `peer` (`process`, S3), `isolation` (`network` and `proxy/isolate`), `host` (`procfs`, `pin`). `lib.rs` exists only for the fixture author, so `process`, `network` and the rest are
compiled into the binary, and modules reach the library both as `crate::common` and as `straumr_bench::procfs`. Put everything but the workloads into the library.

`server/idle.rs` (926 lines) is five things: plan, three servers, their handlers, a `/proc` sampler, the observation. The sampler and the server starters have siblings in `load/serving.rs` and
`http/reply.rs::Running`; these are three answers to "start a server of either kind and stop it".

### S6. Dependency edges

- `crypto/signature.rs` and `fixtures.rs` both include `crates/straumr-crypto/src/fixture_drbg.rs` with `#[path = "../../../../crates/..."]`, and `fixtures.rs` includes test keys from that
  crate's `testdata`. A source file of a published crate is thus compiled into two foreign modules, outside its own API. It should be in `straumr-test-support`.
- The committed inputs have three homes: `devtools/bench/fixtures`, `benches/http-client/fixtures` (the compressed forms of a file in the first) and `benches/proxy/*.pac`. Only the first is
  written, staged and validated by `straumr-fixtures`, and nothing ties `roads.json.gz` to `roads.json` before `http-decode` runs.
- The TOML bindings of the fixtures (well over a hundred `file =` entries with a table header each) repeat the directory layout that `fixtures.rs` creates. They can be projected from the generator's own table (S1).
- `alloc.rs` and `straumr-test-support/src/counting.rs` are two counting allocators. They answer different questions (all threads and size classes against one thread), so this is a duplicate of code and
  not of a decision. Leave it, but use one definition of whether a reallocation is an allocation: `counting.rs` counts it as one, `alloc.rs` does not. Figures from tests and benches with the
  same name do not agree.

### S7. Tests follow the accident

Many Rust tests here are named `peer_*` whether they concern a peer or not (`peer_ranks_agree_at_boundaries`, `peer_usage_is_distinct_from_runtime_failure`,
`peer_public_arithmetic_agrees`), apparently for a filter. The name says how they are selected, not what they check. The Lua tests mirror each script's copy of the argv. With S1 and A2 most become
unnecessary, and the test worth having becomes possible: run every registered bench in process with its smallest plan, for real, and hold the record against its declared contract. The
in-memory workloads (`crypto`, `pki`, `hpack-decode`, `http-compress`, `ws-*` and `tls-stream` in memory, `sftp-*` over `io`, `server-cancel`) need neither network nor namespaces for that and would take seconds.

## Smaller observations

- `match` on strings after `args.choice` always ends in `_ =>` for the last choice (`"shake128"`, `"decapsulate"`, `"multipart"`, `"unread"`). A choice added to the list and not to the match runs the last arm
  under the new name. `ws/shape.rs::choices!` generates enum, parser and spelling together. Use that, or the table style of `KINDS`/`ENDS`, everywhere.
- `--identity` is bound also with `--tls no` in `http-*` and `server-*`. It changes nothing then, but splits runs that did the same into groups that do not pair.
- `tls_stream/idle.rs::certificates` splits concatenated DER with two-byte lengths only, `pki.rs::split_der` handles all lengths. Same job, different acceptance.
- `crypto.rs::count_records` and `tls_stream/transport.rs::Walker` both count TLS records. The first is quiet about a partial record.
- `tls_stream/connect.rs` reads all threads with `threads_with_prefix("")`. A function named for that would say it.
- `MOST_WORKERS = 4` in `tls-connect.lua` copies `WORKERS`, `TOLERANCE_MS` in `server-idle.lua` copies `TOLERANCE` ("As in the instrument").
- `http/clock.rs`, `sftp/open.rs::Counted` and `straumr-test-support::clock` each count timers. The first reports fired and cancelled ones, which the SFTP one could use: `timers_armed` alone was not enough for `http-idle`, as its header tells.

## What is good and should survive a rewrite

- Peers that share no protocol code with the measured crate (`ws`, `http_client`, `sftp/server.rs`), with checks that sample data at the ends of pieces.
- The rule that every workload proves its path (route counters, listen-queue drops, evictions compared from both sides, live thread names checked before they are used as evidence).
- `server/load/serving.rs::Plan` as the model for a runner, and `server/load/pin.rs`, whose planning is separate from the system and tested.
- The allocator: a window with an owner, all totals under one lock, and no code in the timing build.
- Fixture staging with rollback, and digests bound by the runner.
- The script headers, which say what a figure cannot show.
