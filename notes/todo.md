# Open code items

## A failing TCP option on the proxy dial still falls through

`straumr-http/src/socket.rs` `connect` applies TCP options, including the
configured keepalive, and a failure there reaches the proxy connector as
`ProxyDial`, which is retryable: a local setting that cannot be applied can
move the lookup on to a direct route. The TLS side of this (roots, the
policy factory, the handshake driver, local timeouts) is final now; the
generic dialer was left alone because changing it touches every dial, not
only proxied ones.

## Two HTTP session timer edges, found while removing the idle fallback wake

Both exist with or without the old once-a-second fallback, which never
covered them. Traced by reading `straumr-http/src/session.rs`, not tested.

- A fresh pooled connection whose first reservation is dropped before a job
  is sent never sets `empty_since`, so `tick` never derives its pool expiry
  and the connection idles until the pool drops its entry.
- If an HTTP/2 ping is due and `conn.ping()` refuses to queue it,
  `H2Engine::tick` (`session/http2.rs`) returns the already-passed
  `quiet + interval`, and the pump re-arms a timer that is ready at once:
  a busy loop until the ping can be queued.

## Windows CI failures still open after `2a861a1`

Run https://github.com/folknor/straumr/actions/runs/50748627772: 4 of the 11
failing targets from the first run remain; the other 7 now pass. The two PAC
glob timings among the four should be fixed: the glob matcher is linear for
literal segments and meters its work at memcmp speed, and here the tests take
0.20 s and 0.03 s against bounds of 4 s and 5 s. Unconfirmed until a Windows
run passes. The other two, below, are open.

- straumr-proxy `tests/tunnel.rs`,
  `a_proxy_that_fails_tls_after_answering_is_final`: `unwrap_err()` got
  `Ok(BlockingTunnel(..))`. Probable cause, from reading only: the fixture
  read at most 1024 bytes of a ClientHello whose default key shares alone
  exceed that, then closed with data unread, which resets the connection on
  Windows; the reset can reach the client before the reply, and a proxy that
  never answered rightly falls through. The fixture now reads the whole
  record. Unconfirmed until a Windows run passes.
- Not a failure yet, but never run: straumr-sftp's Windows stderr worker in
  `driver/blocking.rs` was restructured (cfg-gated beside the new Unix poll
  path). It type-checks (`brokkr clippy --sweep windows-all`); no Windows run
  has exercised it.
- straumr-server `tests/blocking.rs`,
  `test_tcp_backpressure_ends_the_response_write`: `unwrap()` on
  `Err(Timeout)`. The CI-FIX change (fixed 64 KiB client receive buffer) did
  not make Windows apply backpressure the way the test expects.
