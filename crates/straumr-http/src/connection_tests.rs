//! What the client makes of a connector and of what it reports.
use crate::*;
use futures_lite::future;
use socket::{DialError, DialWait};
use std::{sync::Arc, task::Poll, time::Duration};
fn run(connector: &dyn Connector, target: Target) -> ConnectResult<Transport> {
    future::block_on(target.connect(connector))
}
fn target(url: &str) -> Target {
    Target {
        origin: OriginHost::from_url(Url::parse(url).unwrap()).unwrap(),
        address: Some("127.0.0.1:1".parse().unwrap()),
        preferred_protocol: HttpProtocol::Http1,
        context: DialContext::new(DialOptions::default()),
        driver: Driver::Blocking,
        deadline: Cutoff::after(
            Driver::Blocking.try_clock().unwrap(),
            straumr_test_wait::patience(),
        ),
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
        connector: straumr_base::Shared::new(Arc::new(Direct(policy))),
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
/// Whoever has the password has to hear of it, or sends the refused one again.
#[test]
fn a_refused_login_is_told_also_when_the_total_time_is_over() {
    const TOTAL: Duration = Duration::from_secs(1);
    struct Refusing(Arc<straumr_test_support::HandClock>, Duration, bool);
    impl Connector for Refusing {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async move {
                self.0.advance(self.1);
                Err(ConnectError::new(if self.2 {
                    ConnectReason::AuthenticationRejected
                } else {
                    ConnectReason::AuthenticationRequired
                }))
            })
        }
    }
    for (took, late) in [(Duration::ZERO, false), (TOTAL, true)] {
        for (rejected, refusal, kind) in [
            (
                true,
                LoginRefusal::Rejected,
                ErrorKind::ProxyAuthenticationRejected,
            ),
            (
                false,
                LoginRefusal::Required,
                ErrorKind::ProxyAuthenticationRequired,
            ),
        ] {
            let clock = straumr_test_support::HandClock::new();
            let client = BlockingClient::try_new(Config {
                clock: Some(clock.handle()),
                connector: straumr_base::Shared::new(Arc::new(Refusing(clock, took, rejected))),
                total_timeout: TOTAL.into(),
                ..Config::default()
            })
            .unwrap();
            let request = Request::get("http://example.invalid/").build().unwrap();
            let error = client.send(request).err().unwrap();
            assert_eq!(
                error.kind(),
                if late { ErrorKind::TotalTimeout } else { kind }
            );
            assert_eq!(error.login_refusal(), Some(refusal));
            assert!(error.unprocessed());
            // As a program for 0.0.2 finds it.
            let behind = std::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<crate::Error>());
            assert_eq!(behind.map(crate::Error::kind), late.then_some(kind));
        }
    }
    for reason in [ConnectReason::Proxy, ConnectReason::DigestRenewalExhausted] {
        assert_eq!(Error::from(ConnectError::new(reason)).login_refusal(), None);
    }
    let total = Error::new(crate::Reason::TotalTimeout { waiting: None });
    assert_eq!(total.login_refusal(), None);
}

/// The connector says that the time went by in the queue of lookups, and the client keeps it.
#[test]
fn queued_lookup_timeout_has_a_local_cause() {
    const LIMIT: Duration = Duration::from_millis(100);
    struct Queued(Arc<straumr_test_support::HandClock>);
    impl Connector for Queued {
        fn connect(&self, target: Target) -> Connect<'_> {
            Box::pin(async move {
                self.0.advance(LIMIT);
                Err(ConnectError::from_dial(
                    ConnectorStage::Resolve,
                    DialError::Expired(DialWait::Local),
                    target.deadline.end(),
                ))
            })
        }
    }

    let clock = straumr_test_support::HandClock::new();
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::new(Queued(clock))),
        connect_timeout: Timeout::After(crate::NonZeroDuration::new(LIMIT).unwrap()),
        ..Config::default()
    })
    .unwrap();
    let request = Request::get("http://example.invalid/").build().unwrap();
    let error = client.send(request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    let cause = std::error::Error::source(&error).unwrap();
    assert!(matches!(
        cause.downcast_ref::<DialError>(),
        Some(DialError::Expired(DialWait::Local))
    ));
    assert!(format!("{error:?}").contains("Expired(Local)"));
}
