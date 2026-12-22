# Open code items

## Windows and macOS code whose tests have not run there yet

`scripts/ci_required_tests.py` fails either workflow until these have passed.

- straumr-sftp's two stderr workers for Windows, the blocking one in
  `driver/blocking.rs` and `ProcessStderr::read_async` for Tokio. No test that
  started a process ran on Windows. `sftp_process` in straumr-family-tests now
  does, on every platform, and passes on Linux. `verdict: open` from one of the
  `stderr_is_let_go_...` tests on Windows means that a worker keeps its pipe after
  the session is over.
- The keepalive in straumr-http's `socket/connect.rs`. The runs so far show that
  Windows and macOS take it before the connect. They did not show the values.
  Windows was given no interval, which socket2 passes on as zero, and now gets one
  second. `tests/keepalive.rs` reads the values back. That Windows reads back with
  `TCP_KEEPIDLE` what `SIO_KEEPALIVE_VALS` set is documented nowhere. If only that
  fails, set 37 and 3 seconds directly through socket2 and read those, to tell the
  reading from the setting.
