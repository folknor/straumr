# Open code items

## A failing TCP option on the proxy dial still falls through

`straumr-http/src/socket.rs` `connect` applies TCP options, including the
configured keepalive, and a failure there reaches the proxy connector as
`ProxyDial`, which is retryable: a local setting that cannot be applied can
move the lookup on to a direct route. The TLS side of this (roots, the
policy factory, the handshake driver, local timeouts) is final now; the
generic dialer was left alone because changing it touches every dial, not
only proxied ones.

## Windows CI failures still open after `2a861a1`

Run https://github.com/folknor/straumr/actions/runs/50748627772: 4 of the 11
failing targets from the first run remain. The other 7 now pass. Nothing
committed since has addressed any of the four.

- straumr-proxy `tests/tunnel.rs`,
  `a_proxy_that_fails_tls_after_answering_is_final`: `unwrap_err()` got
  `Ok(BlockingTunnel(..))`. Probable cause, from reading only: the fixture
  read at most 1024 bytes of a ClientHello whose default key shares alone
  exceed that, then closed with data unread, which resets the connection on
  Windows; the reset can reach the client before the reply, and a proxy that
  never answered rightly falls through. The fixture now reads the whole
  record. Unconfirmed until a Windows run passes.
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
