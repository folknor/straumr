# Design reading: `fuzzers`

Scope: `devtools/fuzz`, `devtools/fuzz-ws`, `devtools/fuzz-engine`, `devtools/fuzz-runner`.
Read from code only. Nothing was built, run or fuzzed, so every defect below is argued from the
source and not reproduced. I read most of the scope line by line. I only skimmed or partly read
`bodies/zstd.rs` (past the block reader) and its tests, `tls_stream/blocking.rs`,
`tls_stream/seeds.rs`, and the middle of `losses.rs`.

## The short version

The targets themselves are strong: real second readings, live peers, virtual time. The weak part is
what lies under and between them.

1. **The engine throws away the input of a crash.** A stack overflow, an abort, a double panic or an
   OOM kill in a target loses the reproducer, although it is on disk at that moment (B1).
2. **A committed regression can stop testing what it was saved for, and nothing notices** (B2).
3. **An input format is written down twice for every target**, once as a decoder and once as numeric
   offsets in its seeds. This is the largest maintenance cost in the scope, and it causes finding 2 (T1).
4. **The two packages are split along an accident.** Two of the three targets for the HTTP client live in
   the WebSocket package because the virtual clock does (S1).
5. **The reference readers are locked inside a binary crate**, except that of HTTP/1.1, which is shared.
   The scripted transport is locked inside the engine (S2, S3).
6. **"This never ends" is decided about ten times with ten budgets**, and one of them passes in silence (D1).

If only one large thing is done, I would do this rewrite: one fuzz package, a harness library (`Wire`,
one virtual clock, one executor, one step budget, one input codec), and the references moved to test
crates. Most findings below disappear in it.

---

## Defects

### B1. A worker that dies takes its reproducer with it

`fuzz-engine/src/watchdog.rs`. `Watch::input` writes each input to the checkpoint file before the
target runs. `monitor` uses that only for a **timeout**. If the child ends by itself without success
(`try_wait` gives a status), it returns `"worker stopped ({status})"`, and `launch` then deletes the
checkpoint file unread.

Ordinary panics are caught in the worker and saved there. What is lost is everything
`catch_unwind` cannot stop:

- a stack overflow in a recursive parser;
- a panic in a `Drop` during unwinding, which aborts;
- an allocation failure;
- the OOM killer.

These are among the most valuable things a fuzzer finds. The sequence word already tells whether the
worker was inside an input: nonzero, and not `u64::MAX`.

The runner makes it worse. No terminal record was printed, so `fuzz_runner.fuzz` logs `no result`,
`missing record`, **without the seed**. A crash of the code under test is filed as an infrastructure
problem. The seed appears only on the console.

Fix: on an unsuccessful exit with a live sequence number, take the path of `timeout`: save the input
and emit `failed` (or `seeds`) with the seed. This falls out if the checkpoint gets a type (T4).

### B2. Regressions are raw bytes whose meaning can move, and their marks are ignored

`run.rs::replay` replays `regressions/TARGET/*` and discards what they reached
(`let _ran = replay_input(...)`). For most targets a regression is not a wire capture but a program in
a private byte format:

- `tls_handshake`: a scenario **index**, a cut, a seed, then 8-byte changes that name items by index;
- `losses`, `openings`, `pump`: a plan byte, ten fault bytes, then parts;
- `bodies`: nine setting bytes.

Insert a scenario in `scenarios.rs`, reorder `Conduct::of`, or change a modulus, and
`regressions/tls13_client/two-requests-for-new-keys-before-its-own-data` still replays and still
passes, but as another conversation. Seeds are protected from this, since their marks have to match
exactly. Regressions, the inputs with proven value, are not.

Fix: a regression states its marks as a seed does, in a sidecar or a manifest per target, and `replay`
compares them. Better still, author regressions through the typed scripts of T1, so a change of format
either rewrites them or fails to compile.

### B3. The seed of `h2_client` for a growing window can never be mutated

`http2.rs`, seed "a window that grows", holds three DATA frames of 16,384 bytes, about 49 KB in all.
`mutation::edit` ends in `input.truncate(MAX_INPUT)`, which is 4096, and the target has no mutator of its
own. So every mutant of this seed is cut to its first 4 KB, and the `grown` path (adaptive window after
a measured round trip) is only ever run by the seed itself. The end of a run would show `grown 0`, but
nothing fails on that.

`Seed::new` and `check_targets` should refuse a seed longer than the limit of its target (D2). This one
should become a script with a repeat count, as `gzip.rs` does for the same reason.

### B4. A proxy handshake without an end passes

`proxy.rs::proxy_reply` runs `for _ in 0..10_000` and falls out of the loop without a word. A handshake
that alternates forever between two steps is a pass. Every comparable loop in the scope panics there.
One line fixes it. D1 has the general form.

### B5. A checkpoint I/O error is reported as a bad seed

`run.rs::fuzz` maps **every** error of `check_seeds` to `io::ErrorKind::InvalidData`, and `cli::finish`
turns that kind into the tag `seeds`. But `check_seeds` also passes on errors of writing the checkpoint
(`watch.input(...)?`), so a full disk is logged as `seeds`. The comment on `measured` says that a
checkpoint error is distinct from a target failure. It is, until here. See T3.

### B6. Possible false alarm in the check for other threads

`coverage.rs::quiescent` asserts that `/proc/self/task` has one entry right after the target returns.
On Linux a joined thread is released to its joiner before the kernel has removed it from
that directory, so a target that correctly joins a thread could trip the assertion now and then. It lies
outside `catch_unwind`, so it would be a worker death (B1). I found no target that spawns threads
itself today, so this is a trap and not a live fault. Retry for a few milliseconds before failing.

### B7. Smaller ones

- If the supervisor alone is killed, the worker goes on without a watchdog, holds `corpus/.lock`, and
  leaves `.worker-*` behind. A worker that hangs then hangs forever. A parent-death check in the worker,
  or a pipe that closes, would do.
- `openings.rs` gives many seeds the same name (about a dozen each for "connect", "dial" and "blocking dial").
  `check_seeds` identifies a failing seed by name alone. `check_targets` should require unique names.
- `mutate_scts` in `x509.rs` tests `list.len() < MAX_INPUT` and then adds two bytes by framing, so at
  4095 bytes its result is over the limit and is silently replaced by a byte edit.
- `artifacts/` locally holds inputs for `hpack` and `server_connection` with no regression directory for
  either. They may well be resolved, but nothing records that. An artifact has no state between "found"
  and "somebody copied it".

---

## 1. Axes that should be types

### T1. The input of a target: layouts by byte offset

The same fact, "byte 13 modulo 6 chooses the gap", is written once in a decoder and once more as a
number in every seed that uses it.

| Where | Decoder | Seeds |
|---|---|---|
| `server.rs` | `self.0[13] % 6`, `self.0[1] % 3`, `self.0[1] / 3`, `self.0[2] % 8`, `self.0[2] / 8` | `(1, 2 + 3 * 0b11_1111)`, `(2, 8 * 4)`, `(14, 0)` in `h1.rs`, `h2.rs`, `talk.rs` |
| `forms.rs` | `Setup::small(at, scale)`, `cuts`, `short` | `&[(0, 4), (6, 27)]` |
| `fuzz-ws` `line.rs` | `Faults::read`, ten fields in order | `[3, 7, 0, 0, 5, 20, 0, 0, 0, 0]` in three files |
| `http1.rs`, `heads.rs` | `setup.map(usize::from)`, positional | escaped bytes |
| `challenge.rs` | `byte >> 3 & 3`, `byte >> 5 & 3` | `b"\xa7Basic..."` |
| `pool.rs`, `tls_tunnel.rs`, `tls_signer.rs` | flags and moduli | local constants, partly named |

Consequences:

- `line.rs::FAULTS = 10` is a hand count of what `Faults::read` consumes. Two targets pack unrelated
  settings into one byte so tightly that `server.rs` has to say "Not every pattern of the highest three
  can be had".
- The scale of time differs without a name: `Input::time` is 10 ms per unit, `Setup::rough` 4 ms,
  `Setup::time` 125 ms and then 5 s.
- `openings.rs::answered`, `losses.rs::seed` and `pump.rs::seed` each write the same `Faults` + answers +
  `Parts` format by hand.

`tls_stream/script.rs::encoding` is halfway there: canonical tags and a test. Its reader and its
constants are still two things.

Proposal: a small codec in the harness, where one declaration gives both directions:

```rust
trait Script: Sized { fn read(from: &mut Bytes) -> Self; fn write(&self, to: &mut Vec<u8>); }
```

Seeds become values (`Faults { breaks: Some(..), ..Faults::none() }.write()`), a test holds
`read(write(x)) == x` for every seed, and mutators can work on values. Existing corpora are local and may
be thrown away. The few regressions have to be converted by hand once.

### T2. How a stream answers: a `u8` whose table is private to the engine and copied outside

`Wire::answer` in `wire.rs` decides 0..=19 is yielded, 20..=39 put off, 40..=59 interrupted, 60..=159
short, and the rest whole. Two callers know this table and rewrite the bytes:

- `line.rs::Faults::wire`: `if *byte < 20 { *byte += 20 }`
- `pool.rs::pool`: the same loop, for the same reason

If someone rebalances the table, both go on compiling and quietly stop doing what they are for. Then
targets that must not see a yield get one, and report false hangs. Every `HOLDS`, `ANSWERS` and
`ALL_KINDS` constant in the seeds depends on the table as well.

Proposal: `Wire::new(Answers)`, with `Answers::from_bytes(&[u8])` in the engine, a method
`without_yields()`, and authored seeds that say `Held::PutOff` and not `25`. The enum `Cue` exists
already. The cyclic form should use it too.

### T3. How a run ended

There are three vocabularies for one thing, all strings or stand-ins:

- `End` (enum) and `Failure` (enum) inside the engine;
- `"passed" | "expired" | "failed" | "seeds" | "error"`, as `&str` into `cli::terminal`, chosen in
  `cli::finish` **and** in `watchdog::timeout`;
- `"passed" | "failed" | "no result"` in the runner, spelt in `fuzz`, `entries`, `reuse`, `batch` and
  `main`.

`io::ErrorKind::InvalidData` carries "a seed is wrong" from `run.rs` to `cli.rs` (B5). `replay` and
`minimise` flatten a typed `Failed` into `io::Error::other(format!(..))`, so neither can say to a
machine caller that a corpus file now fails, which is a finding and not an error.

Proposal: `enum Outcome { Passed, Expired, Failed(Reproducer), Seeds(..), Harness(io::Error) }`, one
function that prints it, one function that gives the exit code, for all three commands. In Python, a
`StrEnum` for result and for `uncommitted` (`yes`/`no`/`unknown`), and a dataclass for a row of the log.

### T4. The checkpoint: a file format with sentinels

`watchdog.rs` keeps the state of the worker in one `u64`: 0 is idle, `u64::MAX` is finished, anything
else is a running input. The frame behind it (seed flag, length, name, NUL, bytes) is written in
`Watch::input` and parsed in `timeout`. Make it `enum Checkpoint { Idle, Running { seq, seed, target,
input }, Finished }` with one `write` and one `read`. Then the missing arm of `monitor` in B1 is visible.

### T5. Which end is which, as four different things

In the TLS targets the role is:

- `client: bool` in `Engine`, `Listener`, `Heard`, `Parties::of`, `finished12`, `RecordKey::tls12`,
  `Talk::{key, finished, largest}`, and in `said: Vec<(bool, Vec<u8>)>`;
- `serves: bool`, the **opposite** polarity, in `tls_signer.rs` and `tls_tunnel.rs`;
- `server: bool` in `tls_wire::verify_content`, opposite again and next to `client: bool` siblings;
- `enum Endpoint { Client, Server }` in `tls_stream/script.rs`.

So the code has `verify_content(!client, ..)` in `prove` and `verify_content(self.engine.client, ..)` in
`is_signed_by`. Both are right, and both must be worked out by the reader. `Keys::P256.parties().of(!serves)`
is another. In an oracle for authentication a swapped role is the worst mistake to make easy.

The version has the same problem: `tls13: bool` in `tls_wire`, `tls_tunnel` and `Engine`, but
`ProtocolVersion` in `tls_stream` and `Setup`.

Proposal: `enum Role { Client, Server }` with `peer()`, and `ProtocolVersion` throughout.

### T6. Raw wire numbers that share a type

Fuzzers must be able to send any number, so a closed enum is wrong. Newtypes are not. In `tls_wire.rs`
the content type and the handshake type are both `u8`, and their values collide:

- `CHANGE_CIPHER_SPEC = 20` and `kind::FINISHED = 20`
- `HANDSHAKE = 22` and `kind::CERTIFICATE_STATUS = 22`

`wire::message(kind, body)` and `wire::plain(content, version, body)` take the first argument alike.
Transcripts are `(u8, Vec<u8>)` with a content type in front. Use `ContentType(u8)`, `MessageKind(u8)`,
`Extension(u16)` and `Scheme([u8; 2])`.

`Item.level: Option<Option<Level>>` belongs here too. The outer `None` means "whatever is due", the inner
one "a key that nobody has". That is `enum Protection { Due, At(Level), Foreign }`.

### T7. Three units in one record (fuzz-ws)

`line.rs`, `losses.rs`, `openings.rs` and `pump.rs` reason with call numbers (`usize`), byte counts
(`usize`) and milliseconds (`u64`):

- `read_by(calls, last) -> usize` takes a call and gives bytes; `read_of(calls, n) -> Option<usize>`
  takes bytes and gives a call;
- `Heard { before, before_calls, after, calls, ended: (usize, usize), at, .. }`;
- `Did { from, to, start, end, flushed }`, two calls, two times and one byte count.

These oracles are the subtlest code in the scope and are the hardest to review for exactly this reason.
Newtypes `CallNo`, `Bytes` and `Millis` would let the compiler check most of it. Milliseconds in `u64`
also exist only here: the wire below takes `Duration`, so every boundary converts. `SECOND` is a `u64` in
`openings.rs` and a `Duration` in `server.rs`.

### T8. Marks

A mark is a `&'static str` that has to be spelt the same in the target, in `Seed::reaches`, in
`milestones.txt`, and for DER readers in `readers.rs`. A typo is caught when the seeds run, or as
`Failure::Unstated` in a fuzz run. An enum per target, declared in `Target`, moves that to the compiler,
and `readers.rs` could then name `keys::Mark::Pkcs1`. The stated purpose of `milestones.txt`, that
deleting a witness together with its mark must be noticed, is a fair one. It survives as a generated and
compared list. It need not be the place where names are defined.

---

## 2. Decisions made in more than one place

### D1. "When is this taken for work without an end?"

| Site | Answer |
|---|---|
| `bodies.rs` | 1,000,000 looks at the clock, and 1,000,000 polls |
| `server.rs` | 400,000 polls, answers made plain after 20,000, no wait past 48 h |
| `forms.rs::arrive` | not woken is a failure; no limit if it is woken forever |
| `tls_stream` | `Script::calls()`, worked out from the script |
| `tls_tunnel.rs` | 200,000 steps |
| `fuzz-ws` `drivers.rs` | 200,000 loops, twice as a literal |
| `fuzz-ws` `line.rs` | 200,000 calls |
| `fuzz-ws` `losses.rs` | 10,000 turns, 10,000 records |
| `pool.rs`, `pump.rs` | a paused Tokio sleep that wins the race |
| `proxy.rs` | 10,000 steps, **and then it passes** |
| `http2.rs`, `challenge.rs` | none, only the watchdog |

They disagree today (B4). Where there is none, an endless loop shows after 5 seconds as a killed worker
without a stack trace. One owner in the harness: `Steps::new(n)` with a `tick()` that panics with a common
message, and one executor (S3) that has the rule "only polled when woken; asleep with nothing pending is a
hang".

### D2. "How long may an input be?"

`MAX_INPUT` is applied by `mutation.rs`. Files may have 16 MiB, on purpose. So these six cut again, each
by itself: `basic.rs` (one half of the target only), `fields.rs::lines`, `forms.rs`, `heads.rs::capped`,
`http1.rs::capped`, `server.rs::connection`. The rest do not.

The two `capped` have a second meaning. `http1.rs` says the reference parser does not model the default
byte budgets, and the cap keeps inputs below them. So the correctness of an oracle depends on a constant
for mutation speed in another crate. Raise `MAX_INPUT` past the smallest default budget and the
differential targets report false bugs. Nothing states the relation, not even a `const` assertion.

Owner: `Target::max_len`, enforced in `execution::execute` for every way an input can get there, with
seeds checked against it (B3). The dependence on the budgets becomes an assertion next to the reference.

### D3. "How long does a second reading of the last answer wait?"

`straumr_time::LAST_ANSWER_TIME` is public. `losses.rs` (`ANSWER`), `pump.rs` (`ANSWER`) and
`openings.rs` (`SECOND`) each restate it as `1_000`, each with a comment that names the constant. One
restatement would be a deliberate independent expectation. Three in one crate is a copy. Put one in
`line.rs`, either derived or deliberately literal.

### D4. The longest run, the names of targets, the tags

- `MAX_SECONDS = 120`: `cli.rs`, `fuzz_runner.py`, and as text in the help ("1-120"). The two constants
  are held together by a comparison in `inventory`, so this is a pair kept in step by a check. The engine
  already prints the value, so the runner could just take it. It also uses its copy to validate **old**
  rows of the log, so lowering the limit makes the history malformed.
- What a valid target name is: `target.rs::check_targets` and `fuzz_runner.py::valid_name`, both with the
  reserved words `minimise` and `replay`, which are a third time in the dispatch of `cli::main`. With real
  subcommands (`run NAME`), no name is reserved and the rule can go.
- The version `RULES = 3` and the file `rules`: two copies compared at run time. Read the file.

### D5. The gzip envelope and its encoder, compiled in from the server's private source

`gzip.rs` includes `crates/straumr-server/src/web/compress/deflate/mod.rs` by `#[path]`, and
`expected` rebuilds the envelope (the ten header bytes, CRC, length, order of calls) beside it. The
comment says what is wrong: "whoever gives the server another encoder, or the encoder another builder, has
to bring this along." The `huffman` target would go on testing a builder that nobody ships, and pass.

The encoder knows nothing of HTTP and has a clean interface (`push`, `flush`, `finish`, `reset`). It wants
to be a crate of its own, or a public module, which the server and the fuzzer both depend on. The policy
against making things public for a fuzz target is reasonable, but it is met better by a real boundary
than by a file path. `straumr-crypto` has a `bench` module for its instruments, so there is precedent for a
declared door.

### D6. The deterministic DRBG for fixtures: six includes

`crates/straumr-crypto/src/fixture_drbg.rs` is included by path in `pq.rs`, `devtools/bench` twice,
`straumr-tls/tests` twice, and in the crypto tests. In the fuzzer it belongs to `pq.rs`, and
`tls_peers.rs` and `tls_wire.rs` fetch it from there as `crate::pq::fixture_drbg`, which is an owner by
accident. A `straumr-test-crypto` crate can hold it for all but the unit tests of `straumr-crypto` itself,
which would otherwise see two copies of the crate. The PEM files reached by `include_str!` across crates
could move there too; `straumr-test-support::pem` has some of them already.

### D7. HTTP/2 framing on the test side

Writers and readers of frames, each on its own: `http2.rs::frame` (stream as `u8`), `server/h2.rs`
(`frame`, `built`, `resize`, `frames`), `pump.rs` (`Script::frame`, `streams`), two in `devtools/bench`,
and four in `crates/straumr-http/tests`. The code is small and that alone would not matter. What does is
that the frame numbers are named only in `server/h2.rs`, and privately. Its own neighbour `talk.rs` writes
`h2::built(8, 0, stream, ..)` and `h2::built(1, 5, ..)`. S2 has the home for it.

### D8. Small ones

- `LONGEST_HELLO` in `tls_handshake.rs` stands for two limits of `straumr-tls` that happen to be equal:
  `MAX_CLIENT_HELLO` in `hear`, and `MAX_HS_PEEK` in `run` (`talk.undecided > LONGEST_HELLO`). If either
  moves, one use is wrong. Two constants.
- `path.rs::RUNGS = 10` and `reference.rs::INTERMEDIATES = 9` say the same thing. Derive the first.
- Whether output is lost, and who found out, is tracked by `Wire` (`lost`, `after_loss`) and again by
  `tls_stream::World`, `line.rs::Inner::call` and `server.rs::Line`, since `Wire` does not say it per
  call. `Answer` could carry it.
- When a side can go on: `Wire::next` mixes input and room, so `line.rs::Inner::next` takes `full` out of
  the wire, asks, and puts it back, and `server.rs` works the room out by comparing `full.until`. Give
  `Wire` a `next(Way)`.

---

## 3. Structure

### S1. Two packages, split by history

`fuzz/src/main.rs` says that `fuzz` has everything but `straumr-ws`, "which has its own package". It does
not hold:

- `http_pump` and `http_pool` in `fuzz-ws` test `straumr-http` and nothing of WebSocket;
- `bodies`, the other target for the same client, is in `fuzz`;
- the reason is `line.rs`: `Virtual`, `drive`, `Faults`, `Parts` and the call record live in `fuzz-ws`,
  and the pump needs them.

Meanwhile the three targets of one client find a hang in three ways, and `bodies` built its own clock and
idle detector.

Each package also has three names: `ws` for the runner, `fuzz-ws` as a directory, `straumr-ws-fuzz` for
Cargo. The `.cargo/config.toml` files are copies, as are the `brokkr.toml` files, and every list of
packages in the root `brokkr.toml` names both.

I would merge them into one package with modules by crate under test: `crypto/`, `tls/`, `http_core/`,
`http/`, `server/`, `proxy/`, `ws/`. What the split buys is a smaller instrumented build for WebSocket
runs and a finer source set for the reuse of logged passes. If the latter matters, the runner should
derive the sources per **target** and not per package. That would be a better rule than today's, where a
change to the server already invalidates the passes of every X.509 target.

### S2. The references belong beside the tests, as HTTP/1.1 already shows

`straumr-test-http1::reference` is used by the fuzzers **and** by property tests, conformance tests and
smuggling tests of `straumr-http-core`. Every other second reading is private to a binary crate:

| Oracle | Where it is | Who else could use it |
|---|---|---|
| RFC 5280 path judgement | `path/reference.rs` | tests of `straumr-tls` |
| TLS records, key schedule, hello parser | `tls_wire.rs` | tests of `straumr-tls` |
| HTTP/2 frames, client and server observers | `server/h2.rs` | `straumr-http`, `straumr-server`, `straumr-bench` |
| DEFLATE and zstd readers | `bodies/{inflate,zstd}.rs` | `straumr-http`, `straumr-server` |
| Multipart reader | `forms.rs::plain` | `straumr-server` |
| Challenges and the login policy | `challenge.rs` | `straumr-proxy` |
| Dates | `date.rs` | `straumr-http-core` |

A reference that only runs in the seeds and in timed runs earns much less than it could. Move them to
unpublished crates in the pattern that exists: `straumr-test-http2`, `straumr-test-tls-wire`,
`straumr-test-pki`, `straumr-test-codings`. The targets shrink to a decoder, a run and a comparison. It
also makes the independence of an oracle visible as a dependency edge.

That independence is not complete today, and not always disclosed:

- **`forms.rs`** takes `is_token` from `straumr_http_core::grammar`, the very function that
  `web/multipart.rs` uses. A wrong `is_token` is invisible. `challenge.rs` wrote its own `in_token`; use
  that.
- **`server/h2.rs`** decodes both directions with `straumr_http_core`'s HPACK `Decoder`, and `talk.rs`
  encodes with its `Encoder`. The module comment claims readers "that know nothing of the state of the
  server", which is true of the state and not of the codec. The `hpack` target checks only that a list
  stays within its budget. So within the fuzzers HPACK and its Huffman code have **no** independent
  second reading at all. A small table-and-integer decoder from RFC 7541 would close the most obvious
  oracle gap in the scope, and would give `hpack` a differential property.
- **`server/h1.rs`** reads the server's answers with `straumr_http_core::ClientConn`, so a framing mistake
  shared by both halves of that crate cancels out. `response_verdict` in the reference covers heads only.

### S3. The engine crate holds a transport, and depends on the code under test for it

`fuzz-engine/src/wire.rs` is by far the largest file of the engine, and no other module of the engine uses it.
It is why the engine depends on `straumr-time` (`come_again`, `say_loss`), which is itself code that the
targets test. Take it out, into `straumr-test-wire`, with the rest of the simulation that every target
now builds for itself:

- **Clocks.** `Still` in `bodies.rs`, another `Still` in `tls_signer.rs`, `Virtual` in `line.rs`,
  `Counting` in `pump.rs`, and `HandClock` from `straumr-test-support` in `server.rs` and `forms.rs`.
  `HandClock::slip` moves the time **without** waking anybody and `Virtual::slip` moves it **and** wakes.
  Same name, opposite contract. `HandClock` with a parking mode could be the only one.
- **Executors.** `server.rs::run`, `forms.rs::arrive`, `tls_tunnel.rs::finish`,
  `tls_stream/asynchronous.rs::Tasks`, `line.rs::drive`, and the parked runtime of `bodies.rs`. Wake flags
  exist four times (`Woken` twice, `Flag` twice), and `forms.rs` imports the one of `server.rs`.
- **Trait adapters.** Around ten `AsyncRead`/`AsyncWrite`/`Read`/`Write` wrappers over `Wire`. The bodies
  are harmless duplicates. The bookkeeping in them, whose waker is kept and what clears it, is a decision,
  and only `tls_stream` says what it is ("Keeps the last waker of each direction").

The crates' own tests hand-write scripted pipes many times over as well, in `straumr-ws`, `straumr-http`,
`straumr-tls`, `straumr-server`, `straumr-proxy` and `straumr-time`. A shared `Wire` would be of use there.

After that the engine is what its first paragraph says it is: mutate, run, count, keep.

### S4. Files that do several jobs

- `server.rs` with `talk.rs`: a settings codec, a scripted transport, an application, an executor, and the
  checks. The application and the executor are the parts worth reading on their own.
- `tls_handshake.rs`, over 2000 lines: recorder, live peer, listener, judge, cut comparison, mutator and
  300 lines of seeds. `Conversation` has some thirty fields, half for the peer it plays and half for what
  it knows of the subject. Splitting it into `Peer` and `Ledger` is the seam. `contents` near the end is a
  second `Listener`, with its own handling of key changes, kept only because `Listener` asserts as it reads.
- `pq.rs`: three ML-DSA targets, two targets for a hybrid key share, a DRBG, and a second TLS peer
  setup beside `tls_peers.rs`. `mutate_share` finds lengths by hand (`wire[43]`, `at - 4`, `1665`) in the
  same package that has `tls_wire::extensions_at` and `end_with`. The two share targets belong with the
  handshakes. They also check nothing but the absence of a panic.
- `pump.rs`: the model in `expected` and the after-the-fact check in `has_a_reason` are two oracles for one
  question, one for exact time and one for loose. That is defensible, but they are interleaved through
  `Case`. Two types would show which rules hold where.

### S5. The inventory of readers covers two crates and works by scanning text

`readers.rs` is a good idea: no public DER reader without a target. But it finds functions by reading
source lines as rustfmt lays them out, covers `straumr-crypto` and `straumr-tls` only, goes by name
patterns, and cannot tell two types with one name apart (`PublicKey`, `PrivateKey`).

The same question for the rest of the tree has no answer, and there are gaps that show on inspection.
Neither package depends on `straumr-sftp`, so **what an SFTP server sends is not fuzzed**, although it is a
sans-IO reader of foreign bytes and `main.rs` claims to cover "what takes bytes from the network". I also
found no target for PAC scripts, for the server's form and query parameters, `Forwarded`, media types or
ranges, or for `EntityTag`. (Whether those deserve a target is a judgement. That nobody has to make it is
the finding.)

Extend the inventory to every published crate, built on rustdoc's JSON or on an explicit marker in the
source, with an entry `NotFuzzed("why")` as a third kind of evidence.

### S6. The runner

It is careful code, and most of it exists to decide whether an old pass still counts. Two remarks:

- The log of passes is a Markdown table that is parsed, validated and appended to by the program. It is a
  database. Keep it as JSON lines and render the table.
- The engine is already the process supervisor. The runner parses its stdout for one tagged line. If the
  engine wrote the record itself, as a file given on the command line, there would be no protocol to test
  from both sides (`test_protocol.py`, and the re-entrant `runner_protocol` test in `cli.rs`), and B1 would
  not have become "missing record".

---

## Other observations

- **Only one CPU path is fuzzed.** Fast paths are chosen at run time, so a run exercises those of the host.
  The mask `STRAUMR_TEST_CPU` applies, by the comment in `straumr-crypto/src/bench.rs`, to benchmark builds
  and tests only. Enabling it for fuzz builds would let the portable paths of AEAD, hashes and big
  numbers be reached by the TLS and key targets.
- **Coverage counts the oracles.** Every crate in the build is instrumented, the references, the
  engine and third-party decoders among them, so "N of M edges" does not say much about the crate under
  test, and the corpus also grows by the edges of an oracle. A filter by crate (a rustc wrapper that leaves
  the flags off for others) would sharpen both.
- `run.rs` picks "the newer half" of the corpus with preference but gives no weight to rare edges, size or
  time. Fine for its size. Worth knowing before anyone concludes that a target has run dry.
- `http2.rs::h2_client` and `h2_server` check almost nothing beyond the absence of a panic. The much
  stronger observers of `server/h2.rs` exist in the same package and could judge them.
- In `bodies.rs`, `Verdict::Disputed` has a mark ("not compared"), so a run says how often it happened.
  `Verdict::Unknown`, which waives even more, only prints a line.

## In what order

1. B1 to B5: small, independent, and they affect what a run is worth today.
2. T3 and T4 with them, since they are the same lines.
3. `straumr-test-wire`: wire, one clock, one executor, `Steps` (S3, D1, T2).
4. The codec, then seeds and regressions as values with marks (T1, B2).
5. Merge the packages (S1), references into test crates (S2), with `Role` and the newtypes on the way
   (T5, T6, T7).
6. An independent HPACK reader, a target for SFTP, and the wider inventory (S2, S5).

## Looked at, and left alone

- `tls_wire.rs`, `path/reference.rs`, `bodies/inflate.rs`, `bodies/zstd.rs`, `date.rs` and
  `accept_encoding.rs` restate rules of the crates. That is their purpose.
- `INPUT_LIMIT` is checked in the worker and in the supervisor. That is one answer confirmed twice.
- `check_targets` runs in the CLI and in the smoke test for the same reason.
- The several small random generators (`Rng`, `Noise`, those of `straumr-test-support`) and the two
  `pattern` functions decide nothing.
