# Open code items

## Proxy connector may fall through to a direct route

If loading TLS roots fails before an https proxy is reached, the proxy
connector may fall through to a "direct" route listed after it, instead of
failing. A setting that cannot be used must be an error, never a direct
connection. Found while fixing the Windows CI failures (`2a861a1`); not yet
confirmed with a test.

## Windows CI failures still open after `2a861a1`

Run https://github.com/folknor/straumr/actions/runs/50748627772: 4 of the 11
failing targets from the first run remain. The other 7 now pass.

- straumr-proxy `tests/tunnel.rs:388`,
  `a_proxy_that_fails_tls_after_answering_is_final`: `unwrap_err()` got
  `Ok(BlockingTunnel(..))`. A proxy that fails TLS after answering should be
  final, and on Windows the connect succeeds anyway. Possibly the same defect
  as the direct fall-through above (Windows has no root bundle file). Treat as
  a real defect until shown otherwise.
- straumr-server `tests/blocking.rs:387`,
  `test_tcp_backpressure_ends_the_response_write`: `unwrap()` on
  `Err(Timeout)`. The CI-FIX change (fixed 64 KiB client receive buffer) did
  not make Windows apply backpressure the way the test expects.
- straumr-proxy `src/pac/script.rs:893`,
  `pac::script::tests::a_pathological_glob_throws_promptly`: took 4 s or
  more (`start.elapsed() < 4s` failed).
- straumr-proxy `tests/pac.rs:179`,
  `a_pathological_glob_cannot_wedge_the_worker`: took 5 s or more. Both PAC
  glob tests are new failures, not in the first run: either the PAC budget
  does not bound the glob on Windows, or the runner was slow. Check whether
  the budget's deadline is checked inside the glob loop.

## One test unaccounted for

After the test audit (HYG-167) restored three tests, the gate counted 2,681
tests where 2,682 were expected: one of the restorations adds a counted test,
and one other test went missing between `6476f02` and `0782f60` that nobody
has traced. Compare test names across those commits and restore it if it was
lost rather than merged or deleted with its code.
