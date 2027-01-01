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
fn callback_worker_idle_timeout() {
    assert_eq!(DEFAULT_WORKER_IDLE_TIMEOUT, Duration::from_secs(10));
    let cfg = crate::blocking::Config::default();
    assert_eq!(
        cfg.worker_idle_timeout,
        straumr_base::time::Timeout::After(DEFAULT_WORKER_IDLE_TIMEOUT)
    );
}

#[cfg(all(feature = "web", feature = "tokio"))]
#[test]
fn web_and_callback_defaults() {
    use crate::{BodyLimit, ExchangeConfig, Limits, TransportConfig, blocking, web};
    use straumr_base::time::Timeout;
    let t = TransportConfig::default();
    let b = blocking::Config::default();
    let w = web::Config::default();
    let sync = web::blocking::Server::new(web::App::default());
    let runtime = web::runtime::Server::new(web::App::default());
    let streaming = ExchangeConfig::streaming().head_timeouts;
    assert_eq!(ExchangeConfig::default().limits, Limits::new());
    assert_eq!(
        ExchangeConfig::streaming().limits,
        Limits::new().with_max_body(BodyLimit(u64::MAX))
    );
    assert_eq!(t.tcp.keepalive, Timeout::After(Duration::from_secs(60)));
    assert_eq!(t.tcp.user_timeout_floor, Duration::from_secs(90));
    let tcp = w.transport.tcp;
    for config in [&w, &sync.config, &runtime.config] {
        assert_eq!(config.transport.tcp.keepalive, tcp.keepalive);
        assert_eq!(
            config.transport.tcp.user_timeout_floor,
            tcp.user_timeout_floor
        );
        assert_eq!(config.exchange.head_timeouts.head, streaming.head);
        assert_eq!(config.exchange.head_timeouts.idle, streaming.idle);
        assert_eq!(config.exchange.limits, ExchangeConfig::streaming().limits);
    }

    assert_eq!(sync.retries, b.retries);
    assert_eq!(sync.worker_idle_timeout, b.worker_idle_timeout);
    assert_eq!(runtime.worker_idle_timeout, b.worker_idle_timeout);
}
