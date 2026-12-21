# Open code items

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
- Not a failure yet, but never run: straumr-http's own connect sequence
  (`socket/connect.rs`) sets the options before connecting and confirms the
  connect by the peer address. It type-checks for Windows; neither a Windows
  nor a macOS run has exercised it. Look at the keepalive on Windows, which
  socket2 sets with `SIO_KEEPALIVE_VALS`, here on an unconnected socket.
- straumr-server `tests/blocking.rs`,
  `test_tcp_backpressure_ends_the_response_write`: `unwrap()` on
  `Err(Timeout)`. The CI-FIX change (fixed 64 KiB client receive buffer) did
  not make Windows apply backpressure the way the test expects.
