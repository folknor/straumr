use crate::*;
use futures_lite::future;
use socket::{DialError, DialWait, DnsPool};
use std::{sync::Arc, task::Poll, time::Duration};
fn run(connector: &dyn Connector, target: Target) -> ConnectResult<Transport> {
    future::block_on(target.connect(connector))
}
fn target(url: &str) -> Target {
    Target {
        origin: OriginHost::from_url(Url::parse(url).unwrap()).unwrap(),
        address: Some("127.0.0.1:1".parse().unwrap()),
        preferred_protocol: Protocol::Http1,
        context: DialContext::new(DialOptions::default()),
        driver: Driver::Blocking,
        deadline: Cutoff::after(Driver::Blocking.clock(), straumr_test_support::patience()),
        requirement: RouteRequirement::Any,
    }
}
/// The pool gives a failure to all who wait for the dial, and a timeout to the one whose
/// time it was. An address that was still open might have answered the others.
#[test]
fn a_local_failure_is_shared_only_if_there_was_time_for_every_address() {
    let local = || DialError::Local(io::ErrorKind::PermissionDenied.into());
    let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
    let clock = straumr_test_support::HandClock::new();
    for (left, error, kind, shared) in [
        (
            Duration::from_secs(1),
            local(),
            ErrorKind::Local(LocalKind::Socket),
            true,
        ),
        (Duration::ZERO, local(), ErrorKind::ConnectTimeout, false),
        (Duration::ZERO, refused(), ErrorKind::Connect, true),
    ] {
        let told = error.diagnostic();
        let mut target = target("http://example.test");
        target.deadline = Cutoff::after(clock.handle(), left);
        let error = Error::from(target.dial_failed(error));
        assert_eq!((error.kind(), error.is_shared()), (kind, shared));
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
        assert_eq!(error.diagnostic(), told.into());
        assert!(std::error::Error::source(&error).unwrap().is::<DialError>());
    }
}
/// What the driver makes of a connector that does nothing about the deadline, of one
/// that says where it was once the time is over, and of a stream that comes too late.
#[test]
fn whoever_drives_a_connector_holds_it_to_the_deadline() {
    use straumr_test_support::HandClock;
    const DIAL_TIME: Duration = Duration::from_secs(1);
    #[derive(Clone, Copy)]
    enum Do {
        Hang,
        Say,
        Succeed,
    }
    /// The time passes after it has looked at the clock.
    struct Late(Do, Arc<HandClock>, Arc<std::sync::atomic::AtomicUsize>);
    impl Connector for Late {
        fn connect(&self, target: Target) -> Connect<'_> {
            Box::pin(std::future::poll_fn(move |_| {
                self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let expired = target.deadline.expired();
                self.1.advance(DIAL_TIME);
                match self.0 {
                    Do::Succeed => {
                        let io = futures_lite::io::Cursor::new(Vec::new());
                        Poll::Ready(Ok(Transport::origin(io, target.preferred_protocol)))
                    }
                    Do::Say if expired => {
                        let end = target.deadline.end();
                        Poll::Ready(Err(ConnectError::timeout(
                            ConnectorStage::Dial,
                            ConnectLimit::Deadline(end),
                        )))
                    }
                    Do::Hang | Do::Say => Poll::Pending,
                }
            }))
        }
    }
    for (what, stage, polls) in [
        (Do::Hang, ConnectorStage::Connector, 2),
        (Do::Say, ConnectorStage::Dial, 2),
        (Do::Succeed, ConnectorStage::Connector, 1),
    ] {
        let clock = HandClock::new();
        let polled = Arc::default();
        let late = Late(what, Arc::clone(&clock), Arc::clone(&polled));
        let mut target = target("http://example.test");
        target.deadline = Cutoff::after(clock.handle(), DIAL_TIME);
        let error = run(&late, target).err().unwrap();
        assert_eq!(error.kind(), straumr_dial::ErrorKind::ConnectTimeout);
        assert_eq!(Some(error.stage()), Some(stage));
        assert!(!crate::Error::from(error).is_shared());
        assert_eq!(polled.load(std::sync::atomic::Ordering::SeqCst), polls);
    }
}
#[test]
fn construction_checks_policy_before_loading_roots() {
    let policy = TlsPolicy::default()
        .with_client_policy(straumr_tls::tls::ClientPolicy::private())
        .unwrap()
        .require_extended_master_secret(false);
    let config = Config {
        connector: Arc::new(Direct(policy)),
        ..Config::default()
    };
    assert_eq!(config.validate().unwrap_err().kind(), ErrorKind::TlsSetup);
    #[cfg(feature = "tokio")]
    assert_eq!(
        Client::try_tokio(config.clone()).err().unwrap().kind(),
        ErrorKind::TlsSetup
    );
    let error = BlockingClient::try_new(config).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TlsSetup);
}
#[test]
fn queued_lookup_timeout_has_a_local_cause() {
    use crate::{
        BlockingClient, Config, Connect, ConnectStage, Connector, ErrorKind, Request, Target, Tcp,
    };
    use straumr_test_support::{HandClock, patience, watched};

    const LIMIT: std::time::Duration = std::time::Duration::from_millis(100);
    struct Queued(Arc<HandClock>);
    impl Connector for Queued {
        fn connect(&self, target: Target) -> Connect<'_> {
            Box::pin(async move {
                let mut dial = Tcp.connect(target);
                // With the only permit held, plain TCP first yields in the DNS queue.
                assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                assert!(self.0.waiting(straumr_test_support::Wait::One(LIMIT)));
                self.0.advance(LIMIT);
                dial.await
            })
        }
    }

    let clock = HandClock::new();
    let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
    let _guard = pool.try_reserve().unwrap();
    let mut config = Config::default();
    config.dial.dns = pool;
    config.clock = Some(clock.handle());
    config.connector = Arc::new(Queued(clock));
    config.connect_timeout =
        straumr_base::time::Timeout::After(crate::NonZeroDuration::new(LIMIT).unwrap());
    let client = BlockingClient::try_new(config).unwrap();
    let request = Request::get("http://example.invalid/").unwrap();
    let error = watched(patience(), move || client.send(request).err().unwrap());
    assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    let cause = std::error::Error::source(&error).unwrap();
    assert!(matches!(
        cause.downcast_ref::<DialError>(),
        Some(DialError::Expired(DialWait::Local))
    ));
    assert!(format!("{error:?}").contains("Expired(Local)"));
}
