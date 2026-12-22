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

## Unconfirmed findings from the rulings pass

Reported by the agents that wrote the design rulings into the code. **All of
them come from reading; none was reproduced.** Confirm each against the code
first, with a failing test where behaviour is at stake, then fix it. Remove an
entry when it is fixed or shown to be wrong. Paths are relative to the crate's
`src/`.

### straumr-proxy

- [ ] **A PAC script that fails on macOS can be bypassed.**
  `system/cfnetwork.rs`, `answered`, `run` and `evaluate` turn callback errors
  and timeouts into `Pac::Unreachable`, so `PacFailure::NextSource` can go on to
  a manual proxy or a direct connection. The README and `PacFailure` promise
  that a script which runs and fails is always an error. Keep "ran and failed"
  apart from "could not be reached".
- [ ] **A healthy proxy can be marked down after an incomplete dial.**
  `race` in straumr-http's `socket.rs` announces `Wait::Peer` after the first
  address. If that address fails and time runs out before the next is tried,
  `proxy_dial` in `error.rs` makes `DialError::Expired` a `Timeout` while
  `Attempt` in `connector.rs` can still be in `Phase::Network`, and `marks_down`
  counts it. Test the whole path; the present expiry test covers only the error
  conversion.
- [ ] **Desktop helpers restart the deadline on another clock.**
  `settings_with` in `resolver.rs` and `discover` in `pac/wpad.rs` pass the time
  left, and `system/posix.rs::read` and `system/process.rs::run` start a new
  system-clock cutoff from it. Pass the `Cutoff` itself.
- [ ] **The `WorkBudget` comment in `pac/script.rs` claims too much.** It says no
  host function works after expiry, but only paths through `spend` check.
  Cached DNS answers and address literals, among others, do not. Check in every
  host function, or correct the comment.
- [ ] **A test leaves a thread running.**
  `a_fetch_held_up_past_its_end_is_out_of_time` in `pac/script.rs` spawns a
  listener thread that is never joined and has no end. Give it one.

### straumr-tls

- [ ] **Stapled CRLs are not kept for resumption.** `ResumptionSession::valid` in
  `tls/connection/resumption.rs` keeps the chain and the OCSP response only, so a
  TLS 1.3 session first checked with a stapled CRL is checked again with the
  configured CRLs alone. The code says so explicitly. Decide whether that is
  right, and either keep the CRLs or give the reason there.
- [ ] **A malformed stapled CRL disappears silently.** `on_certificate` in
  `tls/conn/client.rs` drops a CRL that `CrlStore::add_der` refuses, so a
  verifier using `verify_server_with` never learns of it. Establish what a policy
  that requires a CRL does then, and make the code and the public docs agree.
- [ ] **Stale `system-trust` docs.** `Cargo.toml` says installed bundles are used
  everywhere but on Windows, while `SystemTrust::build` uses Security.framework
  on macOS. The `SystemTrust` rustdoc places configuration conflicts at
  `Connection::client`, but `ConfigBuilder::build` already refuses them.
- [ ] **Stale raw-key docs.** The header of `tls/connection/engine.rs` says raw
  public keys are TLS 1.3 only; both TLS 1.2 engines have them. The header of
  `tls/conn/client12.rs` links to `ClientConfig12::add_expected_raw_public_key`,
  which does not exist.

### straumr-server

- [ ] **A parked session can go on after a final write timeout.** In
  `web/blocking.rs`, `Stream::output` and `over`, a write timeout that is spent
  before the write starts returns `ConnectionAborted` without recording a
  failure in the outbox, so `parked` sees none. A session with a zero write
  timeout that catches the error and returns `Next::Wait` can be called again.
- [ ] **`Server::serve` describes its return value too narrowly.** The docs in
  `web/blocking.rs` speak of connections whose handlers still run.
  `ShutdownHandle::wait_until` in `blocking/listener.rs` counts every registered
  connection, upgraded and closing ones included.

### straumr-http and straumr-http-core

- [ ] **Reusing a pooled connection can overrun the connect timeout.** In
  straumr-http, `Client::acquire` in `client.rs` and `Pool::checkout` and
  `Pool::enter` in `client/pool.rs`: a slow `path_dependent` call or a wait for
  the pool lock can use up the budget, and the HTTP/1 reuse path returns a
  reservation without checking again. The README counts pool admission in that
  budget.
- [ ] **The `check_value` comment promises too much.** In straumr-http-core,
  `h2/conn/fields.rs` says the HTTP/1 parser later refuses other control bytes.
  Responses, trailers and outgoing fields do not all go through it. Establish
  what those paths accept, then fix the check or the comment.
- [ ] **Stale parser name.** In straumr-http-core, `h2/conn/mod.rs`, `fields.rs`
  and `error.rs` still name `http-net` as the parser and the source of the types.
  It is the crate's own `parse_request_head` and `OwnedRequestHead`.

### straumr-ws

- [ ] **Following the retry advice can send a message twice.**
  `WebSocket::queue` in `blocking.rs` queues the message before draining. After a
  write timeout the docs there and in `error.rs` say to call again, and a second
  `send_text` queues it again. Say that `flush` is what to repeat, or make the
  repeat safe.
- [ ] **A blocking TCP opening can succeed after its deadline.** `tcp_opening`
  and `TcpOpening::remaining` in `blocking.rs` check before each read or write,
  but not once the handshake is complete.
- [ ] **A comment on pending I/O is wrong.** The blocking `wait` in `dial.rs` says
  a pending poll did nothing. `poll_end` in straumr-tls's
  `stream/asynchronous.rs` can start the TLS shutdown and drain output before it
  returns pending. Check that nothing relies on the claim, then correct it.
- [ ] **Two stale docs.** `with_ping_interval` in `keepalive.rs` describes
  inactivity by frames, but `Connection::tick` starts again on any incoming
  bytes. `accept` in `tokio.rs` says later openings need the current runtime's
  clock, but `accept_until` and `connect_until` use the cutoff's.

### straumr-sftp

- [ ] **A very distant deadline can panic.** `Pipes::poll_deadline` in
  `driver/tokio.rs` adds the time left to Tokio's current instant unchecked, and
  `Client::local` in `client.rs` passes any `set_deadline` instant on. Test local
  upload and download I/O with a deadline near the last instant.
