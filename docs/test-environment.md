# Test environment

The all-feature gate on Unix requires OpenSSL 3.6 or later, curl, Node.js,
gzip, zstd, and OpenSSH's ssh, sshd, ssh-keygen and sftp-server. The curl has to speak
HTTP/2, which its `Features:` line says. OpenSSL 3.6 is
the first whose `s_server` staples for a whole chain (`-status_all`). The test support
crate refuses an older one, or another project's `openssl`. Node.js has to
be 22.15 or later: `crates/straumr-ws/tests/node.rs` runs its built-in `WebSocket`, which
is on by default since 22.0, and the HTTP tests its zstd. The CI workflows use the Node.js
of the runner image and print its version with those of the other peers. The OpenSSH
tests also use the usual Unix utilities. The checks of `straumr-crypto` for
secret-dependent work, which are started by hand, require Valgrind, and the macOS
SDK header test uses xcrun. Resolve host tools with `straumr_test_support` in unit tests, integration tests and benchmarks.
The `test-peer-resolution` lint checks bare program literals in these trees. On Unix
`host_peers_are_installed` in the test support crate looks for every peer in the full
sweep, and the Linux and macOS workflows require that test. Its resolver searches PATH and the customary OpenSSH
server directories. The SFTP tests need an ssh that marks messages with its
process ID for login failure classification. See the version requirements in
[straumr-sftp](../crates/straumr-sftp/README.md). Use `straumr_test_support::test_peer` for cross-platform
interop tests. A missing program fails even an individual test on Unix. On Windows
the helper prints `SKIPPED` and returns `None`. A curl without HTTP/2, like the one that
comes with Windows, is treated in the same way, by `straumr_test_support::lacking`: it fails
the test on Unix, and on Windows the HTTP/2 part is skipped. A program that is there and does
not work fails the test everywhere. A test that goes without a program keeps the checks that
do not need it. Nextest can hide the output of
passing tests. Windows CI checks the programs separately before testing.
The proxy tests need `::1` as well as `127.0.0.1` on the
loopback interface, and on Linux a TLS test needs `127.0.0.2`.

Where trust comes from files, no test of the gate needs installed roots: those that take
some `SystemTrust` bring the roots. Most run again in a process of their own, whose installed
root is checked in. `straumr_test_support::on_test_machine` does that, and the trust is that of
`crates/straumr-tls/tests/support/trust.rs`. The unit tests of `straumr-tls` can also hand that
root to the verifier without a process, and the test of the shared proxy connector has a process
whose bundle it makes, installs and removes. On Windows and macOS the tests ask the system.
`brokkr test -p straumr-tls native_bundle` loads the roots of a Linux host. The gate
leaves it out.

Tests create private scratch directories under the OS temporary directory and
remove them on scope exit, including during unwinding. Set the platform's
temporary-directory variable (TMPDIR on Unix) to a writable directory outside
the checkout and Cargo's target directory when the default is unsuitable. Keep it
short: some tests put Unix sockets in there, and the system limits the whole path of a
socket to about 100 bytes, less on macOS than on Linux. The names of the scratch
directories and sockets need up to about 50 of them, whatever the test is called.

| Variable | Owner | Meaning |
|---|---|---|
| `STRAUMR_TEST_ROOT` | Test support fixtures resolver | Nonempty directory containing `testdata/wycheproof` and `testdata/mldsa`. Defaults to the directory of `straumr-crypto`. |
| `STRAUMR_LIMBO_JSON` | Test support | Required path to the external x509-limbo JSON corpus for `compare_limbo`. |
| `STRAUMR_SURVEY_HOSTS` | Test support | Required path to the server list for the ignored public internet surveys. |
| `STRAUMR_SURVEY_GROUPS` | Test support | Comma-separated UTF-8 group names for the custom survey. Unset uses the public policy. |
| `STRAUMR_TEST_MACHINE` | Test support | Set by `on_test_machine` alone, for the process it starts: the name of the test that runs there. Never set it by hand. |
| `STRAUMR_TEST_PATIENCE` | Test support | Positive whole number of seconds that a test waits for what has to happen before it calls it stuck, default 10. Some wait a multiple of it. Raise it on a slow or busy machine. No limit that is itself under test depends on it. |
| `STRAUMR_TEST_CPU` | CPU probes of `straumr-crypto` | Capability level for the unit tests of `straumr-crypto`, for builds that tests look into from outside (`--cfg straumr_probe`, the `tls-probe` lanes of `brokkr.toml`) and for bench builds (`--cfg straumr_bench`, see `brokkr.d/benches.toml`). Unset uses the host. Use a name from `LEVELS` in `crates/straumr-crypto/src/cpu/levels.rs` to cap detected features. Unknown names fail. The shared `crypto_mask` in `brokkr.d/benches-crypto.toml` offers a subset across architectures. Its `none` unsets the variable. Outside x86-64 its x86 masks select portable paths. Other builds ignore it, those of the unit tests of `straumr-tls` included. The unit tests of `straumr-crypto` and the probe also walk levels by themselves, and never above this one. |
| `STRAUMR_EXPECT_XMM` | CPU probes of `straumr-crypto` | Only `1` enables the assertion, in the unit test `a_long_message_takes_the_stitched_kernel_of_each_level`, that this CPU has the 128-bit AES-GCM kernels and nothing wider. |
| `STRAUMR_NATIVE_BUILD` | CPU probes of `straumr-crypto` | Only `1` declares the test build native, so the baseline-CPU unit test accepts target features beyond Sandy Bridge (AVX2, BMI, SHA, AVX-512 and the others it lists). The full gate sets it because the owner's cargo config builds with `-Ctarget-cpu=native`; leave it unset for builds that ship. |
| `STRAUMR_WS_MODEL_SEEDS` | WebSocket test environment | Number of async model seeds, default 3000. |
| `STRAUMR_WS_SOAK_PAIRS` | WebSocket test environment | Number of pairs in the ignored soak, default 10000. |
| `STRAUMR_WS_SOAK_SECS` | WebSocket test environment | Duration of the ignored soak in seconds, default 60. |

On x86-64 leave the two CPU flags unset or set them to `1`. Any other value
(including empty or `0`) fails the corresponding test.

## TLS comparisons

`brokkr test -p straumr-tls pki_` compares the certificate checks with those of OpenSSL
and runs mutated chains. It also connects to public hosts, so it needs the Internet.

`compare_limbo` holds the verifier to the x509-limbo corpus and needs no network. Download
[limbo.json](https://raw.githubusercontent.com/C2SP/x509-limbo/5a527272010712a5f27ba70eaacb3cc3e72f30cd/limbo.json)
to a place outside the source tree. Its SHA-256 is
`5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540`. Then run
`STRAUMR_LIMBO_JSON=/path/to/limbo.json brokkr test -p straumr-tls compare_limbo`. The test checks
every outcome. `crates/straumr-tls/tests/limbo-policy.txt` has each divergence by ID,
direction and reason. A new difference fails the comparison, so does one that is gone, and
so does a change in which of the corpus's roots and CRLs a store refuses to load.

## External WebSocket conformance suite

The full gate runs the in-tree Autobahn-derived tests. For an independent
run of the upstream case files, build the peer with
`brokkr build autobahn --features straumr-ws/tokio`. Pass the printed binary
path to `brokkr run autobahn-suite CASES BINARY`. This runs the
Python 3 harness under the global lock.
`CASES` is the `autobahntestsuite/autobahntestsuite/case` directory from the
[upstream checkout](https://github.com/crossbario/autobahn-testsuite).
The harness accepts only the revision that `SUITE_REVISION` in
`crates/straumr-ws/autobahn/all.py` names, and uses ephemeral loopback ports.
The gate runs the unit tests of the harness itself,
`crates/straumr-ws/autobahn/test_all.py`, which need neither the suite nor a peer.

The gate also runs a client that is not ours: `crates/straumr-ws/tests/node.rs` starts
Node.js, whose `WebSocket` sends messages of several sizes to an echo server on the
blocking and on the Tokio driver, and closes.
