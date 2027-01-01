use super::*;

#[cfg(feature = "tls")]
#[test]
fn guide_standalone_stream_timeouts() {
    let limits = StreamTimeouts::standalone();
    assert_eq!(limits.read, straumr_base::time::Timeout::After(MAX_WAIT));
    assert_eq!(limits.write, straumr_base::time::Timeout::After(MAX_WAIT));
}

#[cfg(feature = "web")]
#[test]
fn guide_upgraded_stream_timeouts() {
    let transport = crate::TransportConfig {
        write_timeout: straumr_base::time::Timeout::After(Duration::from_secs(17)),
        ..crate::TransportConfig::default()
    };
    let limits = StreamTimeouts::upgraded(&transport);
    assert_eq!(limits.read, straumr_base::time::Timeout::After(MAX_WAIT));
    assert_eq!(limits.write, transport.write_timeout);
}

#[test]
fn settings_callback_docs() {
    let listener = include_str!("../blocking/listener.rs");
    assert!(listener.contains(&format!("up to {SPARE_BELLS} handlers")));
    assert_eq!(DEFAULT_WORKER_IDLE_TIMEOUT, Duration::from_secs(10));
    assert!(listener.contains("[`Config::worker_idle_timeout`]"));
    let cfg = crate::blocking::Config::default();
    assert_eq!(
        cfg.worker_idle_timeout,
        straumr_base::time::Timeout::After(DEFAULT_WORKER_IDLE_TIMEOUT)
    );
    let n = cfg.admission.max_connections;
    let mb = cfg.collection_limit.0 >> 20;
    let docs = include_str!("../blocking.rs");
    assert!(docs.contains(&format!("{n} connections can each collect {mb} MiB")));
    assert!(docs.contains(&format!("for {} MiB of body data", n as u64 * mb)));
}
