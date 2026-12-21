# Test environment

The all-feature gate on Unix requires OpenSSL 3.5 or later, curl, Node.js,
gzip, zstd, and OpenSSH's ssh, sshd, ssh-keygen and sftp-server. The OpenSSH
tests also use the usual Unix utilities. The test support crate checks the peer
paths in the full sweep. Its resolver searches PATH and the customary OpenSSH
server directories. Tests that support standalone skips print a missing-peer
message. Required peers fail with the program name.

Tests create private scratch directories under the OS temporary directory and
remove them on scope exit, including during unwinding. Set the platform's
temporary-directory variable (TMPDIR on Unix) to a writable directory outside
the checkout and Cargo's target directory when the default is unsuitable.

| Variable | Owner | Meaning |
|---|---|---|
| `STRAUMR_TEST_ROOT` | Test support fixtures resolver | Nonempty TLS crate directory containing `testdata/wycheproof`. Defaults to the TLS manifest directory. |
| `STRAUMR_TEST_CPU` | TLS CPU probes | CPU profile for unit tests and for bench builds (`--cfg straumr_bench`, see `brokkr.d/benches.toml`). Unset uses the host; `portable`, `westmere`, `sandybridge` and `haswell` cap detected features. `westmere` clears AVX and everything above it, SHA and BMI1/2; `sandybridge` clears AVX2, FMA, F16C, SHA and BMI1/2; `haswell` clears SHA, AVX-512, VAES and VPCLMULQDQ. Every cap disables NEON on AArch64. Invalid values fail. Other builds ignore it. |
| `STRAUMR_EXPECT_XMM` | TLS CPU probes | Any value enables the XMM dispatch assertion in the TLS GCM unit test. |
| `STRAUMR_NATIVE_BUILD` | TLS CPU probes | Any value declares the test build native, so the baseline-CPU unit test accepts target features beyond Sandy Bridge (AVX2, BMI, ADX, MOVBE, SHA, FMA, AVX-512). The full gate sets it because the owner's cargo config builds with `-Ctarget-cpu=native`; leave it unset for builds that ship. |
| `STRAUMR_WS_MODEL_SEEDS` | WebSocket test environment | Number of async model seeds, default 3000. |
| `STRAUMR_WS_SOAK_PAIRS` | WebSocket test environment | Number of pairs in the ignored soak, default 10000. |
| `STRAUMR_WS_SOAK_SECS` | WebSocket test environment | Duration of the ignored soak in seconds, default 60. |

## External WebSocket conformance suite

The full gate runs the in-tree Autobahn-derived tests. For an independent
run of the upstream case files, build the peer with
`brokkr build autobahn --features straumr-ws/tokio`. Pass the printed binary
path to `brokkr run autobahn-suite CASES BINARY`. This runs the
Python 3 harness under the global lock.
`CASES` is the `autobahntestsuite/autobahntestsuite/case` directory from the
[upstream checkout](https://github.com/crossbario/autobahn-testsuite).
The harness pins revision `9afe7cf359e27cc6bdadc2a3d6926439b215abc9` and
uses ephemeral loopback ports. The Node script is a separate undici smoke test.
