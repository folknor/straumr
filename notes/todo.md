# Open code items

## Proxy connector falls through to a direct route when roots fail to load

If loading TLS roots fails before an https proxy is reached, the proxy
connector falls through to a "direct" route listed after it, instead of
failing. A setting that cannot be used must be an error, never a direct
connection. Traced by reading, not yet confirmed with a test:

- `straumr-http/src/tls.rs` `TlsPolicy::config` loads roots lazily on first
  connect (`RootCertStore::configured`) and returns a load failure as an
  `io::Error` from `connect`.
- `straumr-proxy/src/connector.rs` `reach` wraps any `connect` error as
  `Error::ProxyTls { certificate: false, .. }` while progress is still
  `Dialing`.
- `error.rs` counts `ProxyTls { certificate: false }` as `unreachable()`.
- `fallback` turns an unreachable error at `Dialing` with no refusal into
  `Failure::Retry`, and the route loop moves on, possibly to `Route::Direct`.

The proxy tests supply their own TLS policy, so none of them exercises root
loading.

## Windows CI failures still open after `2a861a1`

Run https://github.com/folknor/straumr/actions/runs/50748627772: 4 of the 11
failing targets from the first run remain. The other 7 now pass. Nothing
committed since has addressed any of the four.

- straumr-proxy `tests/tunnel.rs`,
  `a_proxy_that_fails_tls_after_answering_is_final`: `unwrap_err()` got
  `Ok(BlockingTunnel(..))`. A proxy that fails TLS after answering should be
  final, and on Windows the connect succeeds anyway. This test supplies its
  own roots, so the root-loading fall-through above is probably not the
  cause. Treat as a real defect until shown otherwise.
- straumr-server `tests/blocking.rs`,
  `test_tcp_backpressure_ends_the_response_write`: `unwrap()` on
  `Err(Timeout)`. The CI-FIX change (fixed 64 KiB client receive buffer) did
  not make Windows apply backpressure the way the test expects.
- straumr-proxy `src/pac/script.rs`,
  `pac::script::tests::a_pathological_glob_throws_promptly` (took 4 s or
  more), and `tests/pac.rs`, `a_pathological_glob_cannot_wedge_the_worker`
  (took 5 s or more). The PAC deadline is checked only before each host
  function runs (`spend` in `script.rs`); inside the glob, `glob_within`
  (`bypass.rs`) is bounded only by the `GLOB_STEPS` step counter
  (`tuning.rs`). A slow runner can spend more than the budget in one glob.
  Poll the deadline every N steps inside `glob_within`, or lower the step
  limit.
