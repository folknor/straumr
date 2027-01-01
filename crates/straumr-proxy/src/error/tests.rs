use super::*;
use crate::{
    ConnectFailure as F, HandshakeError as H, LookupError as Error, RouteError as R, RouteTaken,
};
use straumr_dial::socket::DialError;

#[test]
fn reachability_for_route_selection_and_pac_fetches() {
    let broken = || io::Error::from(io::ErrorKind::ConnectionReset);
    use crate::testing::routes::{origin_dial, proxy_dial, timed_out};
    for (error, unreachable) in [
        (origin_dial(DialError::Unreachable(broken().into())), true),
        (proxy_dial(DialError::Unreachable(broken().into())), true),
        (proxy_dial(DialError::Silent(broken().into())), true),
        (proxy_dial(DialError::NoRoute(broken().into())), true),
        (origin_dial(DialError::NoRoute(broken().into())), true),
        (
            proxy_dial(DialError::Expired(straumr_dial::socket::DialWait::Local)),
            false,
        ),
        (proxy_dial(DialError::Local(broken().into())), false),
        (origin_dial(DialError::Local(broken().into())), false),
        (R::Handshake(H::Io(broken().into())), true),
        (timed_out(), true),
        (R::Handshake(H::Closed), true),
        (
            R::ProxyTls(straumr_tls::tls::Error::Truncated.into_io().into()),
            true,
        ),
        (
            R::ProxyTls(
                straumr_tls::tls::Error::Certificate(
                    straumr_pki::CertificateReason::Expired.into(),
                )
                .into_io()
                .into(),
            ),
            false,
        ),
        (R::ProxyTls(broken().into()), false),
        (
            R::ProxyTlsSetup(straumr_dial::TlsSetupError::factory(broken()).into()),
            false,
        ),
    ] {
        assert_eq!(error.unreachable(), unreachable, "{error:?}");
    }
    for (error, unreachable) in [
        (
            H::LoginProvider(straumr_base::SharedCause::from_error(H::Io(
                broken().into(),
            ))),
            false,
        ),
        (H::AuthenticationRequired, false),
        (H::HeaderRejected, false),
        (H::ExchangeRejected, false),
        (H::AuthenticationRejected { remembered: false }, false),
        (
            H::LoginDenied {
                identity: crate::LoginIdentity::INDEPENDENT,
                cause: straumr_base::SharedCause::from_error(broken()),
            },
            false,
        ),
        (
            H::Refused {
                status: straumr_http_core::status::BAD_GATEWAY,
            },
            false,
        ),
        (
            H::Socks(SocksReply::V5(crate::Socks5Reply::NETWORK_UNREACHABLE)),
            false,
        ),
        (H::Protocol(ProxyViolation::ReplyTooLong), false),
        (
            H::InvalidConnect(
                straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Connect.field(0)),
            ),
            false,
        ),
    ] {
        let error = R::Handshake(error);
        assert_eq!(error.unreachable(), unreachable, "{error:?}");
    }
}

fn lookup(cause: PacFailureCause) -> Error {
    Error::PacLookup {
        discovery: PacDiscovery::Wpad(None),
        cause: Arc::new(cause),
    }
}

/// What a factory, a resolver or a provider says is for whoever asks.
#[test]
fn foreign_text_is_in_no_debug_and_no_display() {
    const MARKER: &str = "hunter2";
    let foreign = || io::Error::other(MARKER);
    for error in [
        lookup(PacFailureCause::Discovery(WpadFailure::Hostname(
            foreign().into(),
        ))),
        Error::SystemRead(std::sync::Arc::new(Error::SettingsProgram {
            program: SettingsHelper::Nmcli,
            cause: SettingsProgramFailure::Spawn(foreign().into()),
        })),
        Error::KdeSettings {
            root: None,
            cause: FileFailure::Read(foreign().into()),
        },
        Error::SettingsThread(foreign().into()),
        lookup(PacFailureCause::Discovery(WpadFailure::Lease(
            SettingsProgramFailure::Wait(foreign().into()),
        ))),
        lookup(PacFailureCause::Discovery(WpadFailure::Lease(
            SettingsProgramFailure::Reaped(foreign().into()),
        ))),
        lookup(PacFailureCause::Discovery(WpadFailure::Domain {
            file: Some(HostFile::ResolvConf),
            cause: FileFailure::Open(foreign().into()),
        })),
        lookup(PacFailureCause::Fetch(PacFetchFailure::File(
            FileFailure::Worker(WorkerFailure::Start(foreign().into())),
        ))),
        Error::MacOsSettings(NativeSettingsFailure::Worker(WorkerFailure::Start(
            foreign().into(),
        ))),
        Error::Script(ScriptFailure::Worker(WorkerFailure::Start(
            foreign().into(),
        ))),
        lookup(PacFailureCause::Evaluate(ScriptFailure::Worker(
            WorkerFailure::Start(foreign().into()),
        ))),
        lookup(PacFailureCause::Native(NativePacFailure::Worker(
            WorkerFailure::Start(foreign().into()),
        ))),
    ] {
        let shown = format!("{error:?} {error:#?} {error}");
        assert!(!shown.contains(MARKER), "{shown}");
        assert!(std::error::Error::source(&error).is_some());
        let wrapped = io::Error::from(error);
        assert!(!format!("{wrapped:?}").contains(MARKER));
    }
    for error in [
        R::ProxyTlsSetup(straumr_dial::TlsSetupError::factory(foreign()).into()),
        R::ProxyTls(foreign().into()),
        R::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source: crate::DialFailure::new(DialError::Local(foreign().into())),
        },
        R::Handshake(H::Io(foreign().into())),
        R::Handshake(H::LoginProvider(straumr_base::SharedCause::from_error(
            foreign(),
        ))),
        R::Handshake(H::LoginDenied {
            identity: crate::LoginIdentity::INDEPENDENT,
            cause: straumr_base::SharedCause::from_error(foreign()),
        }),
    ] {
        assert!(!format!("{error:?} {error:#?} {error}").contains(MARKER));
        assert!(std::error::Error::source(&error).is_some());
        assert!(!format!("{:?}", io::Error::from(error)).contains(MARKER));
    }
    for failure in [
        F::OriginTlsSetup(straumr_dial::TlsSetupError::factory(foreign()).into()),
        F::OriginTls {
            route: RouteTaken::Direct,
            source: foreign().into(),
        },
    ] {
        assert!(!format!("{failure:?} {failure:#?} {failure}").contains(MARKER));
        assert!(std::error::Error::source(&failure).is_some());
        assert!(
            !format!(
                "{:?}",
                io::Error::from(crate::ConnectError::before(failure))
            )
            .contains(MARKER)
        );
    }
    let known = F::OriginTls {
        route: RouteTaken::Direct,
        source: io::Error::other(straumr_tls::tls::Error::BadRecordMac).into(),
    };
    assert_eq!(
        known.tls(),
        Some((TlsPeer::Origin, &straumr_tls::tls::Error::BadRecordMac))
    );
    assert!(format!("{known:?}").contains("BadRecordMac"));
    let unowned = R::Handshake(H::Io(
        io::Error::other(straumr_tls::tls::Error::BadRecordMac).into(),
    ));
    assert_eq!(unowned.tls(), None);
}

/// What the system said of a thread that it refused is at the end of the chain.
#[test]
fn a_refused_thread_keeps_its_cause() {
    let refused = || io::Error::other("no thread");
    let worker = || WorkerFailure::Start(refused().into());
    let native = || NativePacFailure::Worker(worker());
    for error in [
        Error::KdeSettings {
            root: None,
            cause: FileFailure::Worker(worker()),
        },
        Error::SettingsThread(refused().into()),
        Error::MacOsSettings(NativeSettingsFailure::Worker(worker())),
        Error::SettingsProgram {
            program: SettingsHelper::Gsettings,
            cause: SettingsProgramFailure::Worker(worker()),
        },
        Error::Script(ScriptFailure::Worker(worker())),
        lookup(PacFailureCause::Evaluate(ScriptFailure::Worker(worker()))),
        lookup(PacFailureCause::Native(native())),
    ] {
        let mut last: &(dyn std::error::Error + 'static) = &error;
        while let Some(source) = last.source() {
            last = source;
        }
        let system = last.downcast_ref::<io::Error>();
        let said = system.map(ToString::to_string);
        assert_eq!(said.as_deref(), Some("no thread"), "{error:?}");
    }
}

/// Each of them stands behind a name or a colon, and all are one sentence.
#[test]
fn a_failure_of_a_worker_reads_well_wherever_it_is() {
    let domain = |why| {
        lookup(PacFailureCause::Discovery(WpadFailure::Domain {
            file: Some(HostFile::ResolvConf),
            cause: FileFailure::Worker(why),
        }))
    };
    let chain = |error: &Error| {
        let cause = std::error::Error::source(error).unwrap();
        cause.to_string()
    };
    assert_eq!(
        chain(&domain(WorkerFailure::Capacity)),
        "discovery: the domain of this host cannot be read (/etc/resolv.conf got no turn, \
             as too many others are not over)"
    );
    let stopped = Error::KdeSettings {
        root: None,
        cause: FileFailure::Worker(WorkerFailure::Stopped),
    };
    assert_eq!(
        stopped.to_string(),
        "kioslaverc: was broken off, as its thread is gone"
    );
    let native = lookup(PacFailureCause::Native(NativePacFailure::Worker(
        WorkerFailure::Start(io::ErrorKind::WouldBlock.into()),
    )));
    assert_eq!(
        chain(&native),
        "the evaluation by the system got no turn, as there was no thread for it"
    );
}

/// Whoever prints the chain reads nothing twice.
#[test]
fn a_message_does_not_repeat_its_source() {
    use straumr_http_core::HttpRule;
    for error in [
        H::Protocol(ProxyViolation::HttpResponse(HttpRule::InvalidStatus)),
        H::Entropy(straumr_base::entropy::EntropyError::Unavailable),
    ] {
        check(&R::Handshake(error));
    }
    for error in [
        Error::InvalidConnect(
            straumr_http_core::FieldRule::ReservedHeader
                .at(straumr_http_core::FieldSection::Connect.field(0)),
        ),
        Error::SystemRead(std::sync::Arc::new(Error::WinHttpSettings(
            NativeSettingsFailure::Store(5),
        ))),
        Error::KdeSettings {
            root: None,
            cause: FileFailure::Read(io::ErrorKind::TimedOut.into()),
        },
        lookup(PacFailureCause::Unreachable(PacUnreachable::WinHttp(12029))),
        lookup(PacFailureCause::Discovery(WpadFailure::Lease(
            SettingsProgramFailure::Spawn(io::ErrorKind::PermissionDenied.into()),
        ))),
        lookup(PacFailureCause::Discovery(WpadFailure::Domain {
            file: Some(HostFile::EtcHostname),
            cause: FileFailure::Read(io::ErrorKind::TimedOut.into()),
        })),
        #[cfg(feature = "pac")]
        lookup(PacFailureCause::Fetch(PacFetchFailure::Http(
            straumr_http::Error::from(straumr_dial::ConnectError::from_dial(
                straumr_dial::ConnectorStage::Dial,
                DialError::Local(io::ErrorKind::AddrInUse.into()),
                straumr_base::time::Deadline::Never,
            )),
        ))),
        Error::Io(io::ErrorKind::BrokenPipe.into()),
        Error::SettingsThread(io::ErrorKind::WouldBlock.into()),
        Error::Script(ScriptFailure::Worker(WorkerFailure::Start(
            io::ErrorKind::WouldBlock.into(),
        ))),
        lookup(PacFailureCause::Native(NativePacFailure::Worker(
            WorkerFailure::Start(io::ErrorKind::WouldBlock.into()),
        ))),
    ] {
        check(&error);
    }
    fn check(mut link: &dyn std::error::Error) {
        while let Some(source) = link.source() {
            let (this, below) = (link.to_string(), source.to_string());
            assert!(!this.contains(&below), "{this} / {below}");
            link = source;
        }
    }
}

#[test]
fn a_provider_failure_keeps_its_own_stage_even_with_a_nested_connection_error() {
    let origin = F::OriginTls {
        route: RouteTaken::Direct,
        source: io::Error::other("private").into(),
    };
    assert_eq!(origin.step(), Some(ConnectStep::OriginTls));
    let nested = crate::ConnectError::before(origin);
    let provider = R::Handshake(H::LoginProvider(straumr_base::SharedCause::from_error(
        nested,
    )));
    assert_eq!(provider.step(), Some(RouteStep::Login));
    assert!(provider.tls().is_none());
    assert!(!format!("{provider:?} {provider}").contains("private"));
    assert_eq!(
        F::Lookup(Error::MissingEngine).step(),
        Some(ConnectStep::Routes)
    );
}

#[test]
fn settings_messages_name_the_source_field_and_reason() {
    use crate::{DesktopRoot, Origin, RouteSlot, SettingCause, SettingField, SystemProblem};

    let problem = SystemProblem {
        origin: Origin::Windows,
        field: SettingField::Slot(RouteSlot::Https),
        cause: SettingCause::Invalid(InvalidInput::ProxyLogin),
        index: Some(crate::EndpointIndex(0)),
    };
    assert_eq!(
        Error::InvalidSystemSettings(problem).to_string(),
        "invalid system proxy settings (Windows Internet Options, https proxy at index 0, invalid proxy URL login)"
    );
    assert_eq!(
        SystemProblem::new(Origin::MacOs, SettingField::Pac).to_string(),
        "macOS, PAC script, malformed setting"
    );
    for (root, label) in [
        (DesktopRoot::DefaultShared, "default shared configuration"),
        (DesktopRoot::Shared(2), "XDG_CONFIG_DIRS entry at index 2"),
        (DesktopRoot::ConfigHome, "XDG_CONFIG_HOME"),
        (DesktopRoot::Home, "HOME"),
    ] {
        let error = Error::KdeSettings {
            root: Some(root),
            cause: FileFailure::InvalidUtf8,
        };
        assert_eq!(
            error.to_string(),
            format!("kioslaverc ({label}): is not UTF-8")
        );
    }
}

#[test]
fn tls_setup_is_invalid_input_for_either_peer() {
    for error in [
        F::OriginTlsSetup(straumr_dial::TlsSetupError::factory(io::Error::other("policy")).into()),
        F::ProxyTlsSetup(straumr_dial::TlsSetupError::factory(io::Error::other("policy")).into()),
    ] {
        assert_eq!(
            io::Error::from(crate::ConnectError::before(error)).kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn a_reader_cannot_attribute_local_capacity_failures_to_the_settings() {
    assert_eq!(
        Error::SystemRead(Arc::new(Error::LookupCapacity)).says(),
        Says::Full
    );
}

#[test]
fn a_login_failure_names_the_operation_and_ends_the_search() {
    use crate::model::ProxyRouteFailure as Cause;
    for (failure, cause) in [
        (H::AuthenticationRequired, Cause::AuthenticationRequired),
        (
            H::AuthenticationRejected { remembered: true },
            Cause::PasswordRejected { remembered: true },
        ),
        (H::HeaderRejected, Cause::HeaderRejected),
        (H::ExchangeRejected, Cause::ExchangeRejected),
        (
            H::LoginProvider(straumr_base::SharedCause::from_error(io::Error::other(
                "private",
            ))),
            Cause::LoginProvider,
        ),
        (H::LoginCapacity, Cause::LoginCapacity),
        (H::DigestCountExhausted, Cause::DigestCountExhausted),
    ] {
        let assessment = R::Handshake(failure).assess();
        assert_eq!(assessment.cause, cause);
        assert_eq!(assessment.step, Some(RouteStep::Login));
        assert!(matches!(assessment.retry, Retry::Final));
    }
}

#[test]
fn a_target_and_an_invalid_setting_have_different_lookup_causes() {
    use crate::model::ProxyLookupFailure as Cause;
    for (input, cause) in [
        (InvalidInput::EmptyRouteList, Cause::EmptyRoutes),
        (InvalidInput::ProxyHost, Cause::InvalidSettings),
        (InvalidInput::TargetHost, Cause::InvalidTarget),
    ] {
        assert_eq!(Error::Invalid(input).cause(), cause);
    }
}

/// An answer with too many addresses is over a limit of this host. A port of zero is a setting.
#[test]
fn too_many_addresses_are_no_wrong_setting() {
    use crate::model::ProxyRouteFailure as Cause;
    use straumr_dial::socket::InvalidAddress::{Missing, TooMany, ZeroPort};
    for (address, cause) in [
        (
            TooMany,
            Cause::LocalSocket(io::ErrorKind::QuotaExceeded.into()),
        ),
        (ZeroPort, Cause::Invalid),
        (Missing, Cause::Invalid),
    ] {
        let error = R::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Lookup,
            source: crate::DialFailure::new(DialError::Invalid(address)),
        };
        let assessment = error.assess();
        assert_eq!(assessment.cause, cause);
        assert!(matches!(assessment.retry, Retry::Final));
    }
}

#[test]
fn a_local_tls_worker_keeps_the_system_code_under_its_own_classification() {
    use straumr_dial::TlsSetupError;
    let system = io::Error::from_raw_os_error(2);
    let start = straumr_tls::model::TlsWorkerFailure::Start {
        kind: system.kind(),
        code: system.raw_os_error(),
    };
    for setup in [
        TlsSetupError::Worker(system.into()),
        TlsSetupError::Session(straumr_tls::tls::Error::Worker(start)),
    ] {
        let kind = setup.fault().io_kind();
        let route = R::ProxyTlsSetup(setup.into());
        assert_eq!(
            route.assess().cause,
            crate::model::ProxyRouteFailure::LocalTls(straumr_base::IoCode { kind, raw: Some(2) })
        );
    }
}

/// A timeout that ended the stream must not look like one that can be waited out, and the
/// diagnostics still say that it was one.
#[test]
fn an_ended_stream_has_the_kind_of_its_layer() {
    use crate::model::ProxyRouteFailure as Cause;
    let ended = straumr_host::stream::over(io::ErrorKind::TimedOut.into());
    assert_eq!(ended.kind(), io::ErrorKind::ConnectionAborted);
    let error = H::Io(ended.into());
    assert_eq!(error.io_kind(), io::ErrorKind::ConnectionAborted);
    let cause = error.assess().0.cause;
    assert_eq!(cause, Cause::Io(io::ErrorKind::TimedOut.into()));
}

#[test]
fn a_refusal_keeps_its_code_in_both_reports() {
    use super::stage::HandshakeFault;
    use crate::model::ProxyRouteFailure as Cause;
    let status = straumr_http_core::status::BAD_GATEWAY;
    let (assessment, fault) = H::Refused { status }.assess();
    assert_eq!(
        assessment.cause,
        Cause::HttpRefusal(crate::model::HttpStatusCode(502))
    );
    assert_eq!(fault, HandshakeFault::Refused(status));
    let code = crate::Socks5Reply::NETWORK_UNREACHABLE;
    let reply = SocksReply::V5(code);
    let (assessment, fault) = H::Socks(reply).assess();
    assert_eq!(assessment.cause, Cause::Socks5Refusal(code));
    assert_eq!(fault, HandshakeFault::Socks(reply));
}
