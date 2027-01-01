//! What the HTTP client is told of a failure.
use crate::error::{
    ConnectError, ConnectFailure as Failure, ConnectStep, DialStep, RouteError, RouteStep,
    TimeLimit,
};
use crate::model::ProxyLookupFailure as Lookup;
use std::sync::Arc;
use straumr_base::time::Deadline;
use straumr_dial::{
    ConnectError as ConnectionError, ConnectLimit, ConnectReason as Reason, ConnectorStage, TlsPeer,
};

/// A failure while opening the connection, before any request on it, with the
/// stage it was in. `end` is that of the client.
pub(super) fn connector_error(error: ConnectError, end: Deadline) -> ConnectionError {
    let stage = stage(error.error());
    map_error(error, Some(end)).at_stage(stage)
}
/// Named as on a direct connection for whatever that has too.
fn stage(error: &Failure) -> ConnectorStage {
    match error.step() {
        Some(ConnectStep::Route(RouteStep::Dial(_, DialStep::Lookup))) => ConnectorStage::Resolve,
        Some(ConnectStep::Route(RouteStep::Dial(_, DialStep::Connect))) => ConnectorStage::Dial,
        Some(ConnectStep::OriginTls) => ConnectorStage::Tls,
        Some(
            ConnectStep::Routes
            | ConnectStep::Route(RouteStep::Login | RouteStep::ProxyTls | RouteStep::Handshake),
        )
        | None => ConnectorStage::Connector,
    }
}
/// A failure on the forward path, where the HTTP client owns the request.
pub(super) fn unstaged_error(error: ConnectError) -> ConnectionError {
    map_error(error, None)
}
fn map_error(error: ConnectError, end: Option<Deadline>) -> ConnectionError {
    let timeout = |limit: TimeLimit, waiting| Reason::Timeout {
        waiting,
        limit: match limit {
            TimeLimit::Connector | TimeLimit::ConnectorShare => ConnectLimit::Connector,
            TimeLimit::Caller => end.map_or(ConnectLimit::Share, ConnectLimit::Deadline),
            TimeLimit::CallerShare => ConnectLimit::Share,
        },
    };
    let kind = match error.error() {
        Failure::EmptyPlan => Reason::Invariant,
        Failure::Clock(_) => Reason::InvalidSettings,
        Failure::LookupTimeout(limit)
        | Failure::BeforeNextRoute(limit)
        | Failure::OriginSetupTimeout(limit)
        | Failure::OriginTimeout { limit, .. } => timeout(*limit, None),
        Failure::ProxyTlsSetup(e) => Reason::Setup(TlsPeer::Proxy, Arc::clone(e)),
        Failure::OriginTlsSetup(e) => Reason::Setup(TlsPeer::Origin, Arc::clone(e)),
        Failure::OriginTls { source, .. } => {
            Reason::Tls(straumr_dial::TlsFailure::new(TlsPeer::Origin, source))
        }
        Failure::Lookup(e) => match e.cause() {
            Lookup::Capacity => Reason::Capacity,
            Lookup::Host => Reason::ProxyLookup,
            Lookup::Internal => Reason::Invariant,
            Lookup::EmptyRoutes
            | Lookup::InvalidTarget
            | Lookup::InvalidSettings
            | Lookup::InvalidEnvironment => Reason::InvalidSettings,
            Lookup::SettingsRead
            | Lookup::MissingEngine
            | Lookup::PacDiscovery
            | Lookup::PacFetch
            | Lookup::PacEvaluation
            | Lookup::PacNative => Reason::Proxy,
            Lookup::Timeout(limit) | Lookup::BeforeNextRoute(limit) => timeout(limit, None),
        },
        Failure::Route(failed) => match &failed.error {
            RouteError::BlockingSetup(_) => Reason::Socket,
            RouteError::BlockingStream => Reason::InvalidSettings,
            RouteError::Dial { source, .. } => Reason::dial(source.error(), ConnectLimit::Share),
            RouteError::ProxyTlsSetup(e) => Reason::Setup(TlsPeer::Proxy, Arc::clone(e)),
            RouteError::ProxyTls(source) => {
                Reason::Tls(straumr_dial::TlsFailure::new(TlsPeer::Proxy, source))
            }
            RouteError::Timeout { limit, waiting, .. } => timeout(*limit, *waiting),
            RouteError::Handshake(e) => {
                use crate::error::HandshakeFault as Fault;
                match e.assess().1 {
                    Fault::Entropy => Reason::Random,
                    Fault::Misuse | Fault::Internal => Reason::Invariant,
                    Fault::Invalid | Fault::Unsupported => Reason::InvalidSettings,
                    Fault::Renewal => Reason::DigestRenewalExhausted,
                    Fault::Required => Reason::AuthenticationRequired,
                    Fault::Rejected => Reason::AuthenticationRejected,
                    Fault::Refused(status) => Reason::Refused(status.into()),
                    Fault::Socks(_) => Reason::Socks,
                    Fault::Provider => Reason::LoginProvider,
                    Fault::Capacity => Reason::Capacity,
                    Fault::Io(_) | Fault::Closed | Fault::Protocol | Fault::UnsupportedLogin => {
                        Reason::Proxy
                    }
                }
            }
        },
    };
    let pac = error
        .tls()
        .and_then(|(peer, e)| (peer == TlsPeer::PacServer).then(|| e.clone()));
    let mut failure = ConnectionError::new(kind).with_source(error);
    if let Some(e) = pac {
        failure = failure.pac_tls(e);
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HandshakeError as Error, LookupError};
    use straumr_dial::{ErrorKind, LocalKind};
    fn failed(error: impl Into<RouteError>) -> ConnectError {
        ConnectError::before(Failure::Route(crate::FailedRoute {
            route: crate::RouteTaken::Direct,
            error: error.into(),
        }))
    }

    #[test]
    fn a_local_setup_failure_is_local_through_every_route() {
        use std::io::{Error as Io, ErrorKind::Other};
        use straumr_dial::TlsSetupError;
        use straumr_tls::{TlsWorkerFault, tls::Error as Tls};
        for (error, kind) in [
            (
                TlsSetupError::Worker(Io::from(std::io::ErrorKind::QuotaExceeded).into()),
                LocalKind::TlsWorker(TlsWorkerFault::Failure),
            ),
            (
                TlsSetupError::Session(Tls::NoVerificationTime),
                LocalKind::Tls,
            ),
        ] {
            let error = Arc::new(error);
            for (peer, e) in [
                (
                    TlsPeer::Proxy,
                    failed(RouteError::ProxyTlsSetup(Arc::clone(&error))),
                ),
                (
                    TlsPeer::Proxy,
                    ConnectError::before(Failure::ProxyTlsSetup(Arc::clone(&error))),
                ),
                (
                    TlsPeer::Origin,
                    ConnectError::before(Failure::OriginTlsSetup(Arc::clone(&error))),
                ),
            ] {
                let evidence = error.tls().map(|t| (peer, t));
                assert_eq!(e.error().io_kind(), Other);
                assert_eq!(e.error().tls(), evidence);
                let failure = unstaged_error(e);
                assert_eq!(failure.kind(), ErrorKind::Local(kind));
                assert_eq!(failure.tls(), evidence);
            }
        }
    }

    #[test]
    fn a_tls_worker_failure_keeps_its_owner_and_cause_through_the_connector() {
        use std::io::ErrorKind::{Other, QuotaExceeded};
        use straumr_tls::{
            TlsWorkerFault::{Capacity, Failure as Failed},
            model::TlsWorkerFailure as Worker,
            tls::Error as Tls,
        };
        for (worker, why, io) in [
            (Worker::Lost, Failed, Other),
            (Worker::SignerWaits, Capacity, QuotaExceeded),
        ] {
            let cause = Tls::Worker(worker);
            for (peer, error) in [
                (
                    TlsPeer::Proxy,
                    failed(RouteError::ProxyTls(cause.clone().into_io().into())),
                ),
                (
                    TlsPeer::Origin,
                    ConnectError::before(Failure::OriginTls {
                        route: crate::RouteTaken::Direct,
                        source: cause.clone().into_io().into(),
                    }),
                ),
            ] {
                assert_eq!(error.error().io_kind(), io);
                let failure = unstaged_error(error);
                assert_eq!(failure.kind(), ErrorKind::Local(LocalKind::TlsWorker(why)));
                assert_eq!(failure.tls(), Some((peer, &cause)));
            }
        }
    }

    #[test]
    fn unsupported_challenge_and_unsupported_configuration_have_different_causes() {
        let challenge = failed(Error::Unsupported(
            crate::Incompatibility::NtlmWithoutUnicode,
        ));
        assert_eq!(unstaged_error(challenge).kind(), ErrorKind::Proxy);
        let settings = ConnectError::lookup(LookupError::Unsupported(
            crate::UnsupportedFeature::SocksHeaders,
        ));
        assert_eq!(unstaged_error(settings).kind(), ErrorKind::Invalid);
    }

    /// A failure is the same one whether a lookup had it alone or through the shared read, and a
    /// shortage of places is ours wherever it was found.
    #[test]
    fn a_shared_read_and_a_nested_shortage_change_no_classification() {
        use crate::{FileFailure, InvalidInput, PacDiscovery, PacFailureCause, ScriptFailure};
        use crate::{SettingsHelper, SettingsProgramFailure, WorkerFailure};
        use std::io::ErrorKind as Io;
        type Make = fn() -> LookupError;
        let capacity = ErrorKind::Local(LocalKind::ProxyCapacity);
        let lookup = ErrorKind::Local(LocalKind::ProxyLookup);
        let rows: [(Make, ErrorKind, Io); 15] = [
            (
                || LookupError::SettingsThread(Io::QuotaExceeded.into()),
                lookup,
                Io::Other,
            ),
            (
                || LookupError::KdeSettings {
                    root: None,
                    cause: FileFailure::Worker(WorkerFailure::Stopped),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::SettingsProgram {
                    program: SettingsHelper::Gsettings,
                    cause: SettingsProgramFailure::Worker(WorkerFailure::Start(
                        Io::QuotaExceeded.into(),
                    )),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::Script(ScriptFailure::Worker(WorkerFailure::Stopped)),
                lookup,
                Io::Other,
            ),
            (
                || LookupError::PacLookup {
                    discovery: PacDiscovery::Inline,
                    cause: PacFailureCause::Evaluate(ScriptFailure::Shortage(
                        crate::model::ProxyPacShortage::NameThread,
                    ))
                    .into(),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::Io(Io::OutOfMemory.into()),
                lookup,
                Io::OutOfMemory,
            ),
            // It is not known to be a failure of this host.
            (
                || LookupError::Script(ScriptFailure::Inconclusive),
                ErrorKind::Proxy,
                Io::Other,
            ),
            (|| LookupError::LookupCapacity, capacity, Io::QuotaExceeded),
            (
                || LookupError::KdeSettings {
                    root: None,
                    cause: FileFailure::Worker(WorkerFailure::Capacity),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::SettingsProgram {
                    program: SettingsHelper::Gsettings,
                    cause: SettingsProgramFailure::Worker(WorkerFailure::Capacity),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::Script(ScriptFailure::Worker(WorkerFailure::Capacity)),
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::PacLookup {
                    discovery: PacDiscovery::Inline,
                    cause: PacFailureCause::Evaluate(ScriptFailure::CacheCapacity).into(),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::Invalid(InvalidInput::ProxyHost),
                ErrorKind::Invalid,
                Io::InvalidInput,
            ),
            (
                || LookupError::Io(Io::PermissionDenied.into()),
                ErrorKind::Proxy,
                Io::PermissionDenied,
            ),
            (
                || LookupError::Script(ScriptFailure::NotText),
                ErrorKind::Proxy,
                Io::Other,
            ),
        ];
        for (make, kind, io) in rows {
            let twice = LookupError::SystemRead(Arc::new(LookupError::SystemRead(make().into())));
            for error in [make(), LookupError::SystemRead(make().into()), twice] {
                assert_eq!(error.cause(), make().cause(), "{error:?}");
                assert_eq!(error.io_kind(), io, "{error:?}");
                assert_eq!(unstaged_error(ConnectError::lookup(error)).kind(), kind);
            }
        }
    }

    #[test]
    fn local_login_and_lookup_failures_keep_the_connection_as_their_source() {
        use std::error::Error as _;
        use straumr_dial::model::ConnectFailure;

        use std::io;
        let provider =
            Error::LoginProvider(straumr_base::SharedCause::from_error(Failure::OriginTls {
                route: crate::RouteTaken::Direct,
                source: io::Error::other("private").into(),
            }));
        for (error, kind) in [
            (failed(provider), LocalKind::LoginProvider),
            (
                failed(Error::DigestCountExhausted),
                LocalKind::ProxyCapacity,
            ),
            (failed(Error::LoginCapacity), LocalKind::ProxyCapacity),
            (
                ConnectError::lookup(LookupError::LookupCapacity),
                LocalKind::ProxyCapacity,
            ),
            (
                ConnectError::lookup(LookupError::SettingsThread(
                    io::Error::other("private").into(),
                )),
                LocalKind::ProxyLookup,
            ),
        ] {
            let reader = error.error().io_kind();
            let failure = unstaged_error(error);
            assert_eq!(failure.kind(), ErrorKind::Local(kind));
            assert_eq!(failure.diagnostic(), ConnectFailure::Local(None));
            assert!(failure.source().unwrap().is::<ConnectError>());
            assert!(failure.tls().is_none());
            assert!(!format!("{failure:?}").contains("private"));
            assert_eq!(
                io::Error::from(straumr_http::Error::from(failure)).kind(),
                reader
            );
        }
        let renewal = Error::DigestRenewalExhausted { remembered: false };
        let failure = unstaged_error(failed(renewal));
        assert_eq!(failure.kind(), ErrorKind::ProxyDigestRenewalExhausted);
        assert_eq!(failure.diagnostic(), ConnectFailure::Proxy);
    }

    /// It is ours, and it is known whose TLS it was.
    #[cfg(feature = "pac")]
    #[test]
    fn a_worker_of_the_tls_of_a_pac_server_is_ours() {
        use straumr_dial::model::ConnectFailure;
        use straumr_tls::{model::TlsWorkerFailure as Worker, tls::Error as Tls};
        for (worker, kind) in [
            (Worker::Lost, LocalKind::ProxyLookup),
            (Worker::SignerWaits, LocalKind::ProxyCapacity),
        ] {
            let error = std::io::Error::other(Tls::Worker(worker));
            let fetch = straumr_dial::ConnectError::from_tls(TlsPeer::Origin, error);
            let cause = crate::PacFailureCause::Fetch(crate::PacFetchFailure::Http(fetch.into()));
            let failure = unstaged_error(ConnectError::lookup(LookupError::PacLookup {
                discovery: crate::PacDiscovery::Named,
                cause: cause.into(),
            }));
            assert_eq!(failure.kind(), ErrorKind::Local(kind));
            let (peer, tls) = failure.tls().unwrap();
            assert_eq!((peer, tls), (TlsPeer::PacServer, &Tls::Worker(worker)));
            assert!(matches!(failure.diagnostic(), ConnectFailure::PacTls(_)));
        }
    }

    #[test]
    fn every_layer_tells_of_a_login_that_was_refused() {
        use straumr_dial::LoginRefusal::{Rejected, Required};
        for (error, refusal) in [
            (Error::AuthenticationRequired, Some(Required)),
            (
                Error::AuthenticationRejected { remembered: false },
                Some(Rejected),
            ),
            (
                Error::AuthenticationRejected { remembered: true },
                Some(Rejected),
            ),
            (Error::HeaderRejected, Some(Rejected)),
            (Error::ExchangeRejected, Some(Rejected)),
            (Error::DigestRenewalExhausted { remembered: false }, None),
            (Error::LoginCapacity, None),
            (Error::Closed, None),
        ] {
            assert_eq!(error.login_refusal(), refusal);
            let error = failed(error);
            assert_eq!(error.login_refusal(), refusal);
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.login_refusal(), refusal);
            assert_eq!(straumr_http::Error::from(error).login_refusal(), refusal);
        }
    }

    #[test]
    fn a_failure_has_the_stage_of_its_step() {
        use crate::{DialTarget, SocksReply};
        for (step, stage) in [
            (
                RouteStep::Dial(DialTarget::Proxy, DialStep::Lookup),
                ConnectorStage::Resolve,
            ),
            (
                RouteStep::Dial(DialTarget::Origin, DialStep::Connect),
                ConnectorStage::Dial,
            ),
            (RouteStep::ProxyTls, ConnectorStage::Connector),
        ] {
            let error = failed(RouteError::Timeout {
                step,
                limit: TimeLimit::CallerShare,
                waiting: None,
            });
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(Some(error.stage()), Some(stage), "{step:?}");
        }
        for (failure, stage) in [
            (
                Failure::OriginSetupTimeout(TimeLimit::Caller),
                ConnectorStage::Tls,
            ),
            (
                Failure::LookupTimeout(TimeLimit::Caller),
                ConnectorStage::Connector,
            ),
        ] {
            let error = connector_error(ConnectError::before(failure), Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.stage(), stage);
        }
        for reply in [
            SocksReply::V4(crate::Socks4Reply::REJECTED),
            SocksReply::V5(crate::Socks5Reply::CONNECTION_REFUSED),
        ] {
            let error = failed(Error::Socks(reply));
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::Socks);
            assert_eq!(Some(error.stage()), Some(ConnectorStage::Connector));
            let own = std::error::Error::source(&error).unwrap();
            let own = own.downcast_ref::<ConnectError>().unwrap();
            assert!(
                matches!(own.error(), Failure::Route(crate::FailedRoute{error:RouteError::Handshake(Error::Socks(same)),..}) if *same == reply)
            );
        }
    }
}
