# Test environment

The all-feature gate on Unix requires OpenSSL 3.6 or later, curl, Node.js,
gzip, zstd, and OpenSSH's ssh, sshd, ssh-keygen and sftp-server. OpenSSL 3.6 is
the first whose `s_server` staples for a whole chain (`-status_all`). The OpenSSH
tests also use the usual Unix utilities. The test support crate checks the peer
paths in the full sweep. Its resolver searches PATH and the customary OpenSSH
server directories. Tests that support standalone skips print a missing-peer
message. Required peers fail with the program name. The proxy tests need `::1`
as well as `127.0.0.1` on the loopback interface, and on Linux a TLS test needs
`127.0.0.2`.

Tests create private scratch directories under the OS temporary directory and
remove them on scope exit, including during unwinding. Set the platform's
temporary-directory variable (TMPDIR on Unix) to a writable directory outside
the checkout and Cargo's target directory when the default is unsuitable.

| Variable | Owner | Meaning |
|---|---|---|
| `STRAUMR_TEST_ROOT` | Test support fixtures resolver | Nonempty TLS crate directory containing `testdata/wycheproof`. Defaults to the TLS manifest directory. |
| `STRAUMR_TEST_CPU` | TLS CPU probes | Capability level for unit tests and for bench builds (`--cfg straumr_bench`, see `brokkr.d/benches.toml`). Unset uses the host. A name from the level table in `crates/straumr-tls/src/cpu/levels.rs` allows only that level's features, on the host or not: `portable` has none, `westmere` AES, carry-less multiplies and SSE4.2, `sandybridge` adds AVX, `haswell` adds AVX2, FMA, F16C and BMI1/2, `alderlake` adds SHA, VAES and VPCLMULQDQ. On AArch64 the levels named after x86 CPUs allow nothing. Other values fail. Other builds ignore it. Unit tests also walk all the levels by themselves. |
| `STRAUMR_EXPECT_XMM` | TLS CPU probes | Any value enables the XMM dispatch assertion in the TLS GCM unit test. |
| `STRAUMR_NATIVE_BUILD` | TLS CPU probes | Any value declares the test build native, so the baseline-CPU unit test accepts target features beyond Sandy Bridge (AVX2, BMI, SHA, AVX-512 and the others it lists). The full gate sets it because the owner's cargo config builds with `-Ctarget-cpu=native`; leave it unset for builds that ship. |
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
