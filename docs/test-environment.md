# Test environment

The all-feature gate on Unix requires OpenSSL 3.6 or later, curl, Node.js,
gzip, zstd, and OpenSSH's ssh, sshd, ssh-keygen and sftp-server. The curl has to speak
HTTP/2, which its `Features:` line says. OpenSSL 3.6 is
the first whose `s_server` staples for a whole chain (`-status_all`). `straumr-test-base`
refuses an older one, or another project's `openssl`. Node.js has to
be 22.15 or later for the HTTP zstd cases and live WebSocket clients. The CI workflows use the Node.js
of the runner image and print its version with those of the other peers. The OpenSSH
tests also use the usual Unix utilities, /bin/sh and a UTF-8 scratch path on a
filesystem that allows executable scripts. On Linux the SFTP notification tests
require Linux 5.3 or later and permission to open process descriptors with
`pidfd_open`. The host gate checks these prerequisites. The OpenSSH suite
checks the peer selected by `straumr-test-base` and the default SSH executable, which
prefers an executable `/usr/bin/ssh` on Unix. The checks of `straumr-crypto` for
secret-dependent work, which are started by hand, require Valgrind.
Resolve host tools with `straumr_test_base` in unit tests, integration tests and benchmarks.
The `test-peer-resolution` lint checks bare program literals in these trees. On Unix
`host_peers_are_installed` in `straumr-test-base` looks for every peer in the full
sweep, and the Linux and macOS workflows require that test. Its resolver searches PATH and the customary OpenSSH
server directories. The host inventory still requires `sftp-server`. The
SFTP transfer tests use a Rust peer over pipes and in-memory streams. The
`sftp-peer` sweep sets `--cfg straumr_sftp_peer` for the repository entry
`straumr_sftp::test_peer`. The ordinary doctest build checks that it is absent.
The OpenSSH process tests need an ssh that marks messages with its
process ID for login failure classification. See the version requirements in
[straumr-sftp](../crates/straumr-sftp/README.md). Use `straumr_test_base::test_peer` for cross-platform
interop tests. A missing program fails even an individual test on Unix. On Windows
the helper prints `SKIPPED` and returns `None`. A curl without HTTP/2, like the one that
comes with Windows, is treated in the same way, by `straumr_test_base::lacking`: it fails
the test on Unix, and on Windows the HTTP/2 part is skipped. A program that is there and does
not work fails the test everywhere. A test that goes without a program keeps the checks that
do not need it. Nextest can hide the output of
passing tests. Windows CI checks the programs separately before testing.
The Windows SFTP suite requires native OpenSSH `ssh`, `ssh-keygen` and `sshd`
ahead of Git for Windows in PATH. The refusal test runs a separate `sshd -i`
on pipes with a temporary host key. It needs no running service.
The proxy tests need `::1` as well as `127.0.0.1` on the
loopback interface, and on Linux a TLS test needs `127.0.0.2`.

Where trust comes from files, no test of the gate needs installed roots: those that take
some `SystemTrust` bring the roots. Most run again in a process of their own, whose installed
root is checked in. `straumr_test_support::on_test_machine` gives its closure a borrowed
`TestMachine`. Pass it to `straumr_test_tls::test_trust!` to check the bundle and load trust. The unit tests of `straumr-pki` can also hand that
root to the verifier without a process, and the test of the shared proxy connector has a process
whose bundle it makes, installs and removes. On Windows and macOS the tests of
`SystemTrust` ask the system. The tests of `RootCertStore::configured` with
`native-roots` use files on every platform. They set both `SSL_CERT_FILE` and
`SSL_CERT_DIR` in child processes to select a checked-in bundle or an unusable
file and disable the default certificate directories.
`brokkr test -p straumr-pki native_bundle` loads the roots of a Linux host. The gate
leaves it out.

For a gate run use `python3 -IB scripts/test_scratch.py check`. It starts
`brokkr check` with a fresh private directory under `STRAUMR_TEST_SCRATCH`
or the OS temporary directory if unset. Both Rust and Python create their
own directories in it and remove them on scope exit. The launcher removes
its directory when brokkr returns, including files left by killed tests.
A direct run uses the same setting and fallback without the outer cleanup.
Nothing scans for old directories if the launcher itself dies.

Choose a short writable path outside the checkout and Cargo's target and
build directories. Unix socket paths have room for about 100 bytes including
the canonical directory name. Allow 50 bytes for the run, test and socket names.

Each suite reads its fixture and survey setting once per process when first
needed. Paths can contain non-Unicode characters. Relative paths resolve against
the working directory at first use. Each survey group must have a nonempty name.

| Variable | Owner | Meaning |
|---|---|---|
| `STRAUMR_TEST_SCRATCH` | `straumr-test-base` and Python script tests | Absolute directory for private test directories. Defaults to the OS temporary directory. |
| `STRAUMR_TEST_ROOT` | `straumr-test-base` | Nonempty directory containing `testdata/wycheproof` and `testdata/mldsa`. Defaults to the directory of `straumr-crypto`. |
| `STRAUMR_LIMBO_JSON` | PKI limbo tests | Required path to the external x509-limbo JSON corpus for `compare_limbo`, `limbo_unpinned` and `limbo_live`. |
| `STRAUMR_SURVEY_HOSTS` | TLS survey | Required path to the server list for the ignored public internet surveys. |
| `STRAUMR_SURVEY_GROUPS` | TLS survey | Comma-separated UTF-8 group names for the custom survey. Unset uses the public policy. |
| `STRAUMR_TEST_PATIENCE` | `straumr-test-wait` | Positive whole number of seconds that a test waits for what has to happen before it calls it stuck, default 10. Some wait a multiple of it. Raise it on a slow or busy machine. No limit that is itself under test depends on it. `brokkr check` refuses any other value before it runs a test. Otherwise the first test that needs the number fails. |
| `STRAUMR_TEST_CPU` | CPU probes of `straumr-crypto` | Capability level for the unit tests of `straumr-crypto`, for builds that tests look into from outside (`--cfg straumr_probe`, the `tls-probe` lanes of `brokkr.toml` and the fuzzers, whose engine sets it for each worker) and for bench builds (`--cfg straumr_bench`, see `brokkr.d/benches.toml`). Unset uses the host. Use `host` or a name from `crates/straumr-crypto/src/cpu/levels/profiles.rs` to cap detected features. Unknown names fail, whatever asks for the CPU first, and so does an empty value. The Memcheck checks take `haswell` if it is unset and refuse a level that has more. The shared `crypto_mask` in `brokkr.d/benches-crypto.toml` offers a subset across architectures. Its `none` sets `host` explicitly so an inherited mask cannot cap the child. Outside x86-64 its x86 masks select portable paths. Other builds ignore it, those of the unit tests of `straumr-tls` included. The unit tests of `straumr-crypto` and the probe also walk levels by themselves, and never above this one. |
| `STRAUMR_EXPECT_CPU` | CPU probes of `straumr-crypto` | For a run by hand on a real machine: the level, from the same `LEVELS`, that its CPU is. The unit tests of `straumr-crypto` and the builds with `--cfg straumr_probe` read it, bench builds do not. What it asks for is below. |
| `STRAUMR_NATIVE_BUILD` | CPU probes of `straumr-crypto` | Unset or `1`. `1` declares the test build native, so the baseline-CPU unit test accepts target features beyond Sandy Bridge (AVX2, BMI, SHA, AVX-512 and the others it lists). Local native lanes set it alongside the explicit build flag `-Ctarget-cpu=native`; leave it unset for builds that ship. |
| `STRAUMR_WS_MODEL_SEEDS` | WebSocket test environment | Number of async model seeds, default 3000 and at least 6, one for each test that shares them. |
| `STRAUMR_WS_SOAK_PAIRS` | WebSocket test environment | Number of pairs in the ignored soak, default and least 1000. |
| `STRAUMR_WS_SOAK_ROUNDS` | WebSocket test environment | Length of the ignored soak in rounds of as many steps as there are pairs, default 1000 and at least 500. The first hundred or so warm up and are not compared. It goes by steps and not by time, so that a run can be repeated exactly. |

A process reads its CPU settings together, when something first asks what the CPU has. If one
of them is wrong, every test that asks fails. An empty value is wrong, and so is `0` for
`STRAUMR_NATIVE_BUILD`, which the unit tests read on x86-64 alone. A run whose filter leaves
out all tests that ask checks none of them.

`STRAUMR_EXPECT_CPU` fails the same tests unless the CPU shows exactly the features that the
level lists, no fewer and no more. `STRAUMR_TEST_CPU` has to be unset. The build may use no
optional feature that the detector looks for, nor one of the others that the test of the
baseline lists, or the choice of a kernel would not be put to the test. `host` and `portable` are
refused, as they say nothing. On a Sandy Bridge:

`STRAUMR_EXPECT_CPU=sandybridge brokkr test --sweep crypto-baseline-cpu -p straumr-crypto a_long_message_takes_the_stitched_kernel_of_each_level`

A pass means that the 128-bit AES-GCM kernel ran on a CPU with those features. That it was
that model, and no guest or other CPU with the same features, is for whoever ran it to say.

## Crypto comparisons

`brokkr test -p straumr-crypto` runs offline. For each independent check below, run
`brokkr run straumr-live -- run ID` with OpenSSL 3.6 or later.

| ID | Offline coverage | Live comparison |
|---|---|---|
| `crypto.mldsa.openssl` | `mldsa::vectors_tests`, `rfc9881_encodings`, `sizes_and_round_trips` and `a_signature_takes_one_draw` | Import and export keys, verify signatures both ways and compare exact signatures with controlled randomness for all three sets. |
| `crypto.mlkem1024_openssl_both_directions` | `mlkem1024_openssl_answers` and ACVP vectors | Compare the public key and exchange secrets in both directions. |
| `crypto.openssl_accepts_generated_rsa_keys` | `generated_keys_round_trip_through_pkcs8` | OpenSSL checks the primes and CRT fields of fresh 2048-, 2049- and 3072-bit keys. |

## TLS comparisons

`brokkr test -p straumr-pki pki_` checks local certificate chains and mutations offline.
For the independent comparison run `brokkr run straumr-live -- run pki.pki_openssl_differential`.
It checks the same nine chains as `pki_chain_policy` with OpenSSL 3.6 or later, using only
the generated root. Both verifiers must identify the expected fault and certificate.

All three x509-limbo comparisons require the default `public-suffix` feature to judge
wildcards. `compare_limbo` checks the pinned corpus offline. Download
[limbo.json](https://raw.githubusercontent.com/C2SP/x509-limbo/5a527272010712a5f27ba70eaacb3cc3e72f30cd/limbo.json)
to a place outside the source tree. Then run
`STRAUMR_LIMBO_JSON=/path/to/limbo.json brokkr test -p straumr-pki compare_limbo`. The test takes
only bytes matching the SHA-256 in `crates/straumr-pki/testdata/limbo-pin.json`.
It also has the instant at which the test judges the cases that leave the time to the clock, so the
date of the run changes nothing.

The test checks every outcome. `crates/straumr-pki/testdata/limbo-policy.txt` has each divergence by
ID, direction and reason, and `crates/straumr-pki/tests/limbo/ledger.rs` has the rest: the inputs that
do not get to the verifier, such as a root that a store refuses or a name that is none, the cases
with a request that the verifier has no option for, the cases that have to be refused for a
certain reason, and how many are refused for which reason. A new difference from any of these
fails the comparison, and so does one that is gone. So does a case that lacks a field, has an unknown
one or one of another type, or asks for something that the test cannot put to the verifier.

Two more tests take the same variable. Neither is evidence for a release, and both say so in what
they print:

- `limbo_unpinned` compares a file of any revision, to see what another one would change. It holds
  it to the ledgers of the pinned one, so new cases that are rightly refused show as other numbers
  of refusals, and any change in the text of a case that a ledger names shows as well. To
  change over to it, read the cases it names, then update the ledgers, `limbo-pin.json`, the changed inputs in
  `SHA256SUMS`, the URL above and `crates/straumr-pki/NOTICE`.
- `limbo_live` compares the pinned file and judges the cases that leave the time to the clock at the
  present time of the machine, read once for the run.

## External WebSocket conformance suite

The full gate runs the in-tree Autobahn-derived tests. For an independent
run of the upstream case files, build the peer with
`brokkr build autobahn`. Pass the printed binary
path to `brokkr run autobahn-suite CASES BINARY`. This runs the
Python 3 harness under the global lock.
`CASES` is the `autobahntestsuite/autobahntestsuite/case` directory from the
[upstream checkout](https://github.com/crossbario/autobahn-testsuite).
The harness accepts only the revision that `SUITE_REVISION` in
`devtools/autobahn/all.py` names, and uses ephemeral loopback ports.
The gate runs the unit tests of the harness itself,
`devtools/autobahn/test_all.py`, which need neither the suite nor a peer.

The gate runs `crates/straumr-ws/tests/driver_echo.rs` against the blocking and Tokio
echo servers. It checks the opening, text and binary frames, Close and EOF on the wire.
To exercise the same servers with Node.js and its built-in `WebSocket`, run
`brokkr run straumr-live -- run ws.blocking_echo` and
`brokkr run straumr-live -- run ws.tokio_echo` with Node.js 22.15 or later.
