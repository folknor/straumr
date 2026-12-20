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
| `STRAUMR_TEST_CPU` | TLS CPU probes | Unit-test profile. Unset uses the host, `portable` and `sandybridge` cap detected features. Both caps disable NEON on AArch64. Invalid values fail. |
| `STRAUMR_EXPECT_XMM` | TLS CPU probes | Any value enables the XMM dispatch assertion in the TLS GCM unit test. |
| `STRAUMR_WS_MODEL_SEEDS` | WebSocket test environment | Number of async model seeds, default 3000. |
| `STRAUMR_WS_SOAK_PAIRS` | WebSocket test environment | Number of pairs in the ignored soak, default 10000. |
| `STRAUMR_WS_SOAK_SECS` | WebSocket test environment | Duration of the ignored soak in seconds, default 60. |
