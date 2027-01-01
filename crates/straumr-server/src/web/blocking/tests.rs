use super::*;

/// Every field is named, so that a new one does not compile until somebody has decided whether
/// `docs/timeouts-and-errors.md` lists it.
#[test]
fn every_setting_of_the_server_is_known() {
    let Server {
        startup: _,
        app: _,
        config: _,
        admission: _,
        retries: _,
        listener,
        worker_idle_timeout,
        poll_retry,
        session_output,
        sources: _,
        #[cfg(unix)]
            paths: _,
        events: _,
    } = Server::new(App::default());
    assert_eq!(listener, crate::ListenerId(0));
    assert_eq!(
        worker_idle_timeout,
        straumr_base::time::Timeout::After(std::time::Duration::from_secs(10))
    );
    assert_eq!(poll_retry.get(), std::time::Duration::from_millis(25));
    assert_eq!(session_output, 32 << 20);
    assert_eq!(
        session_output as u64,
        straumr_ws::Limits::DEFAULT_MAX_OUTPUT
    );
}
