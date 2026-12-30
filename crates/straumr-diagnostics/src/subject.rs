//! What an event is about, so that those about the same thing can be put together.
use crate::{
    ClientConnection, Event, HttpConnectionEnd, Level, ProcessOwner, ProxyHelperExit,
    ProxyLookupFailure, ProxyOriginTlsFailure, ProxyPacShortage, ProxyRouteFailure, ServerCause,
    TlsHandshake, WsFailure,
};

/// What an [`Event`] is about, by its number. Each kind counts for itself, and a number says
/// nothing but that two events that have it are about the same thing in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventSubject {
    /// A connection of a client or of a server, which count together.
    Connection(crate::ConnectionId),
    /// An SFTP session.
    SftpSession(crate::SessionId),
    /// The judgement of a peer's certificate in one handshake.
    Judgement(crate::JudgementId),
    /// A server as a whole, or one of its listeners.
    Server(crate::ServerId),
    Identity(crate::IdentityGeneration),
    SocketBinding(crate::BindingId),
    KeyLog(crate::KeyLogId),
    /// A single invocation, also on late process reports after PID reuse.
    ProxyHelper(crate::HelperId),
}

/// As the events have it. The connection of a client is there once, so what is said of it is said
/// of the one that the event is about.
enum About {
    Client(ClientConnection),
    Other(EventSubject),
}

struct Parts {
    about: Option<About>,
    handshake: Option<TlsHandshake>,
    level: Level,
    judgement: Option<crate::JudgementId>,
}

const fn server_subject(server: Option<crate::ServerId>) -> Option<About> {
    match server {
        Some(id) => Some(About::Other(EventSubject::Server(id))),
        None => None,
    }
}
const fn connection_subject(id: Option<crate::ConnectionId>) -> Option<About> {
    match id {
        Some(id) => Some(About::Other(EventSubject::Connection(id))),
        None => None,
    }
}
const fn parts(
    about: Option<About>,
    (level, judgement): (Level, Option<crate::JudgementId>),
) -> Parts {
    Parts {
        about,
        handshake: None,
        level,
        judgement,
    }
}

pub(crate) const IDENTITY: Level = Level::Warn;
pub(crate) const JUDGEMENT: Level = Level::Debug;

impl Event {
    /// What this is about, if it is about one thing that has a number: the narrowest, so a
    /// connection and not its server. `None` too if that is not known, as for an unnumbered connection served by the application.
    pub const fn subject(self) -> Option<EventSubject> {
        use EventSubject::Connection;
        let about = self.parts().about;
        match about {
            None => None,
            Some(About::Other(subject)) => Some(subject),
            Some(About::Client(connection)) => Some(Connection(connection.id)),
        }
    }

    /// The connection of a client that this is about, with whose client it is. To count what the
    /// application's own do, go by those whose purpose is
    /// [`Application`](crate::ClientPurpose::Application).
    ///
    /// The events of a WebSocket have only a number, since theirs can be a connection of a server
    /// too. This is `None` for them, also if a client has dialled it.
    pub const fn client_connection(self) -> Option<ClientConnection> {
        match self.parts().about {
            Some(About::Client(connection)) => Some(connection),
            _ => None,
        }
    }

    /// What the TLS handshake settled that this tells of, whoever ran it.
    pub const fn handshake(self) -> Option<TlsHandshake> {
        self.parts().handshake
    }

    /// Severity used by the log adapter and available to observers.
    /// Errors indicate bugs, panics, fatal listener failures, or a private key
    /// or processor that gives wrong results. Warnings call for operator attention
    /// to host resources, configuration or data loss, and one of them says that a server has
    /// recovered from what another had warned of, so that whoever hears of the one hears of the
    /// other. Routine activity and
    /// peer-triggered failures stay at debug, including transport timeouts.
    pub const fn level(self) -> Level {
        self.parts().level
    }

    /// The certificate judgement reported directly or through a connection failure.
    pub const fn judgement(self) -> Option<crate::JudgementId> {
        self.parts().judgement
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    const fn parts(self) -> Parts {
        use About::{Client, Other};
        use EventSubject::{Connection, Judgement, SftpSession};
        use Level::{Debug, Error, Warn};
        match self {
            Self::HttpRootLoad { .. } | Self::HttpRootJoined { .. } => parts(None, (Debug, None)),
            Self::ProxyDiscovery {
                cause: crate::DiscoveryCause::Empty,
                ..
            } => parts(None, (Debug, None)),
            Self::ThreadStartFailed {
                role: crate::ThreadRole::Http(id),
                ..
            } => parts(Some(Other(Connection(id))), (Warn, None)),
            Self::HttpTlsEstablished {
                connection,
                handshake,
            }
            | Self::ProxyTlsEstablished {
                route: crate::ProxyRoute { connection, .. },
                handshake,
            } => Parts {
                handshake: Some(handshake),
                ..parts(Some(Client(connection)), (Debug, None))
            },
            Self::ServerTlsEstablished {
                connection,
                handshake,
            } => Parts {
                handshake: Some(handshake),
                ..parts(connection_subject(connection.id), (Debug, None))
            },
            Self::HttpConnectionRetired {
                connection,
                end: HttpConnectionEnd::Failed { failure, .. },
                ..
            }
            | Self::HttpDialFailed {
                connection,
                cause: failure,
                ..
            }
            | Self::HttpReplay {
                connection,
                failure,
                ..
            } => parts(Some(Client(connection)), failure.diagnostic()),
            Self::ServerStubFailed {
                connection, cause, ..
            }
            | Self::ServerFailed {
                connection, cause, ..
            } => parts(
                connection_subject(connection.id),
                match cause {
                    ServerCause::Tls(failure) => (failure.level(), failure.judgement()),
                    ServerCause::Invariant => (Error, None),
                    ServerCause::Internal | ServerCause::Application => (Warn, None),
                    ServerCause::Timeout
                    | ServerCause::Malformed
                    | ServerCause::Http2
                    | ServerCause::Content
                    | ServerCause::Limit
                    | ServerCause::Cancelled
                    | ServerCause::Transport => (Debug, None),
                },
            ),
            Self::ProxyRouteFailed { route, cause } => {
                parts(Some(Client(route.connection)), cause.diagnostic())
            }
            Self::ProxyMarkedDown { route, cause, .. } => {
                parts(Some(Client(route.connection)), (Warn, cause.diagnostic().1))
            }
            Self::ProxyOriginTlsFailed { route, cause, .. } => parts(
                Some(Client(route.connection)),
                match cause {
                    ProxyOriginTlsFailure::Failed(cause) => cause.diagnostic(),
                    ProxyOriginTlsFailure::Timeout(_) => (Debug, None),
                },
            ),
            Self::ProxyLookupFailed { connection, cause } => {
                let about = match connection {
                    Some(c) => Some(Client(c)),
                    None => None,
                };
                let level = if matches!(cause, ProxyLookupFailure::Internal) {
                    Error
                } else {
                    Debug
                };
                parts(about, (level, None))
            }
            Self::ProxyPasswordRefused { route } => {
                parts(Some(Client(route.connection)), (Warn, None))
            }
            Self::ProxyLoginExhausted { route }
            | Self::ProxyPasswordBackoffSkipped { route }
            | Self::ProxyPasswordBackoff { route, .. } => {
                parts(Some(Client(route.connection)), (Debug, None))
            }
            Self::ServerDrained {
                server,
                survivors: 1..,
                ..
            }
            | Self::ServerStopping {
                server,
                forced: true,
                ..
            } => parts(server_subject(server), (Warn, None)),
            Self::TimerRecovered { .. } => parts(None, (Debug, None)),
            Self::TimerFallback | Self::TimerKeeperExited | Self::ReportsOmitted { .. } => {
                parts(None, (Warn, None))
            }
            Self::WsReportsOmitted { warnings, .. } => {
                parts(None, (if warnings == 0 { Debug } else { Warn }, None))
            }
            Self::WsPingAllocationFailed { connection }
            | Self::WsEntropyUnavailable { connection }
            | Self::WsFailed {
                connection,
                cause: WsFailure::AllocationFailed,
                ..
            } => parts(Some(Other(Connection(connection))), (Warn, None)),
            Self::ProxyHelperFailed { helper, code, .. }
                if matches!(helper.query.exit(Some(code)), ProxyHelperExit::Inactive) =>
            {
                parts(
                    Some(Other(EventSubject::ProxyHelper(helper.number))),
                    (Debug, None),
                )
            }
            Self::ProxyPacShortage {
                cause: ProxyPacShortage::NamePending,
                ..
            } => parts(None, (Debug, None)),
            Self::SftpUnsuccessfulExit { session, .. } | Self::SftpWorkerLost { session, .. } => {
                parts(Some(Other(SftpSession(session))), (Warn, None))
            }
            Self::SftpPipeFailed { session, op, .. } => {
                let level = if op.is_transport() { Debug } else { Warn };
                parts(Some(Other(SftpSession(session))), (level, None))
            }
            Self::HttpPortRejected {
                attempt: crate::AddressAttempt { connection, .. },
                ..
            }
            | Self::HttpAlternateAddress {
                attempt: crate::AddressAttempt { connection, .. },
                ..
            }
            | Self::HttpTransportClosed { connection, .. }
            | Self::HttpConnectionOpened { connection, .. }
            | Self::HttpConnectionRetired {
                connection,
                end: HttpConnectionEnd::Retired(_),
                ..
            }
            | Self::HttpDecodeRejected {
                exchange: crate::HttpExchange { connection, .. },
                ..
            }
            | Self::HttpDialFailureReused { connection }
            | Self::HttpGoAway { connection, .. }
            | Self::HttpLookupQueued { connection }
            | Self::HttpRedirect { connection, .. } => {
                parts(Some(Client(connection)), (Debug, None))
            }
            // The one event of a connection whose server is worth naming without it: the
            // layer can sit in an app that several servers share.
            Self::ServerRequestTimeout { connection, .. } => {
                let about = match connection_subject(connection.id) {
                    Some(about) => Some(about),
                    None => server_subject(connection.server),
                };
                parts(about, (Debug, None))
            }
            Self::WsCleanupIncomplete { connection, .. }
            | Self::WsCloseTimeout { connection }
            | Self::WsFailed { connection, .. }
            | Self::WsPongSuppressed { connection }
            | Self::WsRefusalWriteFailed { connection, .. }
            | Self::WsRefused { connection, .. }
            | Self::WsWriteTimeout { connection } => {
                parts(Some(Other(Connection(connection))), (Debug, None))
            }
            Self::ProxyAnsweredAgain { route }
            | Self::ProxyFailedOver { route, .. }
            | Self::ProxyForward407 { route, .. }
            | Self::ProxySilentForTarget { route, .. } => {
                parts(Some(Client(route.connection)), (Debug, None))
            }
            Self::ServerAccepted { connection }
            | Self::ServerEvicted { connection }
            | Self::ServerLingerLimit { connection }
            | Self::ServerRefused { connection, .. }
            | Self::ServerRejected { connection, .. }
            | Self::ServerStubUnmatched { connection } => {
                parts(connection_subject(connection.id), (Debug, None))
            }
            Self::ServerPanicked { connection, .. } | Self::ServerTaskPanicked { connection } => {
                parts(connection_subject(connection.id), (Error, None))
            }
            Self::ServerPollRegistrationFailed { connection, .. }
            | Self::ServerPollRemovalFailed { connection, .. } => {
                parts(connection_subject(connection.id), (Warn, None))
            }
            Self::ServerPollPanicked { server }
            | Self::ServerAcceptFailed { server, .. }
            | Self::ServerPollWaitFatal { server, .. } => {
                parts(server_subject(server), (Error, None))
            }
            Self::ServerHandlerSampling { server, .. }
            | Self::ServerStubWaiting { server, .. }
            | Self::ServerNoThread { server, .. }
            | Self::ServerAcceptRetry { server, .. }
            | Self::ServerEventsDropped { server, .. }
            | Self::ServerPollWaitFailed { server, .. }
            | Self::ServerRecovered { server, .. } => parts(server_subject(server), (Warn, None)),
            Self::ServerDrained { server, .. }
            | Self::ServerListening { server, .. }
            | Self::ServerStopping { server, .. } => parts(server_subject(server), (Debug, None)),
            Self::SftpCloseRefused { session, .. }
            | Self::SftpChangesForgotten { session, .. }
            | Self::SftpUploadEntropyUnavailable { session }
            | Self::SftpHostKeyAccepted { session }
            | Self::SftpKeyExchangeWarned { session }
            | Self::SftpUploadTemporaryRetained { session, .. }
            | Self::ProcessOutlivesKill {
                owner: ProcessOwner::SftpSession(session),
                ..
            }
            | Self::ProcessStopFailed {
                owner: ProcessOwner::SftpSession(session),
                ..
            } => parts(Some(Other(SftpSession(session))), (Warn, None)),
            Self::SftpStarted { session }
            | Self::SftpEnded { session, .. }
            | Self::SftpProcessStopRequested { session, .. }
            | Self::SftpShutdownTimedOut { session, .. } => {
                parts(Some(Other(SftpSession(session))), (Debug, None))
            }
            Self::TlsCertificateRejected { judgement, .. }
            | Self::TlsCrlSkipped { judgement, .. }
            | Self::TlsDetailOmitted { judgement, .. }
            | Self::TlsPathRejected { judgement, .. }
            | Self::TlsPeerRefused { judgement, .. }
            | Self::TlsStapleSkipped { judgement, .. }
            | Self::TlsSystemDetail { judgement, .. }
            | Self::TlsSystemVerdict { judgement, .. } => parts(
                Some(Other(Judgement(judgement))),
                (JUDGEMENT, Some(judgement)),
            ),
            Self::ProcessOutlivesKill {
                owner: ProcessOwner::ProxyHelper(helper),
                ..
            }
            | Self::ProcessStopFailed {
                owner: ProcessOwner::ProxyHelper(helper),
                ..
            }
            | Self::ProxyHelperFailed { helper, .. }
            | Self::ProxyHelperMissing { helper } => parts(
                Some(Other(EventSubject::ProxyHelper(helper.number))),
                (Warn, None),
            ),
            Self::ProxySettingsRead {
                state: crate::ProxySettingsState::Unreadable(..),
                ..
            }
            | Self::EntropyUnavailable
            | Self::HttpRootJoinRefused { .. }
            | Self::ProxyClockUnavailable
            | Self::ProxyBypassEntrySkipped { .. }
            | Self::ProxyDiscovery { .. }
            | Self::ProxyPacShortage { .. }
            | Self::ProxyPacWorkerRetired
            | Self::ProxyPacWorkerQuarantined { .. }
            | Self::ProxySspiCleanupFailed { .. }
            | Self::ProxySettingsReadFailed { .. }
            | Self::ProcessCapacity { .. }
            | Self::ProcessReportsDropped { .. }
            | Self::ThreadStartFailed { .. }
            | Self::TlsBundledRootsSkipped { .. }
            | Self::TlsInstalledRootsSkipped { .. }
            | Self::TlsKeyLogEnabled { .. }
            | Self::TlsSignerWaitLimitReached { .. }
            | Self::TlsVerifierLimitReached { .. } => parts(None, (Warn, None)),
            Self::ServerPathLockUnavailable { binding, .. }
            | Self::ServerSocketCleanupFailed { binding, .. } => parts(
                Some(Other(EventSubject::SocketBinding(binding))),
                (Warn, None),
            ),
            Self::TlsKeyLogFailed { sink, .. } => {
                parts(Some(Other(EventSubject::KeyLog(sink))), (Warn, None))
            }
            Self::HttpInvariant { .. } | Self::RsaFault { .. } => parts(None, (Error, None)),
            Self::HttpOriginEvicted { .. }
            | Self::ProxySettingsRead { .. }
            | Self::ProxyWpadHostUnknown
            | Self::RsaBlindingCacheBusy => parts(None, (Debug, None)),
            Self::ServerIdentityAges { generation, .. } => parts(
                Some(Other(EventSubject::Identity(generation))),
                (IDENTITY, None),
            ),
        }
    }
}

impl ProxyRouteFailure {
    const fn diagnostic(self) -> (Level, Option<crate::JudgementId>) {
        match self {
            Self::ProxyTls(cause) => cause.diagnostic(),
            Self::Internal => (Level::Error, None),
            Self::LocalSocket(_) | Self::Socket(_) | Self::LoginCapacity | Self::Entropy => {
                (Level::Warn, None)
            }
            Self::OriginUnreachable(_)
            | Self::ProxyUnreachable(_)
            | Self::NoRoute(_)
            | Self::Io(_)
            | Self::Timeout(_)
            | Self::AuthenticationRequired
            | Self::PasswordRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied
            | Self::LoginProvider
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::CannotCarry
            | Self::BlockingStream
            | Self::InvalidTarget
            | Self::InvalidCredentials
            | Self::UnsupportedLogin
            | Self::HttpRefusal(_)
            | Self::Socks4Refusal(_)
            | Self::Socks5Refusal(_)
            | Self::Closed
            | Self::Protocol
            | Self::Invalid
            | Self::Misuse => (Level::Debug, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertificateRejection, ClientPurpose, HttpCoding, HttpDecodeRejection, HttpFailure,
        HttpRetiredProtocol, HttpRetirement, Level, ProxyRoute, ProxyScheme, ServerConnection,
        TlsCause, TlsFailure, TlsRole,
    };

    fn client(id: usize) -> ClientConnection {
        static IDS: std::sync::LazyLock<[crate::ConnectionId; 8]> =
            std::sync::LazyLock::new(|| std::array::from_fn(|_| crate::ConnectionId::next()));
        ClientConnection {
            id: IDS[id],
            purpose: ClientPurpose::PacScript,
        }
    }
    fn route(id: usize) -> ProxyRoute {
        ProxyRoute {
            connection: client(id),
            position: crate::RoutePosition::new(1, 2).unwrap(),
            proxy: Some(ProxyScheme::Https),
        }
    }

    #[test]
    fn a_failed_connection_leads_to_the_judgement_behind_it() {
        let cause = CertificateRejection::Expired;
        let id = crate::JudgementId::next();
        let judgement = Some(id);
        let failure = TlsFailure::Certificate {
            judgement,
            cause,
            index: None,
            ocsp_index: None,
        };
        let retired = |end| Event::HttpConnectionRetired {
            connection: client(3),
            protocol: HttpRetiredProtocol::Http2 { last_goaway: None },
            requests: 1,
            end,
        };
        // What came before it hides nothing of a failure.
        for earlier in [None, Some(HttpRetirement::GoAway)] {
            let failed = |failure| retired(HttpConnectionEnd::Failed { earlier, failure });
            let event = failed(HttpFailure::OriginTls(TlsCause::Tls(failure)));
            assert_eq!(
                event.subject(),
                Some(EventSubject::Connection(client(3).id))
            );
            assert_eq!(event.judgement(), judgement);
            let ours = failed(HttpFailure::OriginTls(TlsCause::Tls(TlsFailure::Signer)));
            assert_eq!(ours.level(), Level::Warn);
            assert_eq!(failed(HttpFailure::Protocol).judgement(), None);
        }
        let went = retired(HttpConnectionEnd::Retired(HttpRetirement::GoAway));
        assert_eq!((went.judgement(), went.level()), (None, Level::Debug));
        let refused = Event::TlsPeerRefused {
            judgement: id,
            role: TlsRole::Client,
            cause,
            alert: crate::TlsAlertCode(45),
            index: None,
            ocsp_index: None,
        };
        assert_eq!(refused.subject(), Some(EventSubject::Judgement(id)));
        assert_eq!(refused.judgement(), judgement);
    }

    #[test]
    fn failure_severity_and_judgement_follow_the_cause() {
        use crate::TlsFailureLimit::*;
        let server = |cause| Event::ServerFailed {
            stream: None,
            connection: ServerConnection {
                server: Some(crate::ServerId::next()),
                id: Some(client(2).id),
                listener: crate::ListenerId(0),
            },
            cause,
            phase: crate::ServerPhase::Handshake,
            kind: std::io::ErrorKind::Other,
        };
        let proxy = |cause| Event::ProxyRouteFailed {
            route: route(2),
            cause,
        };
        let http = |cause| Event::HttpDialFailed {
            connection: client(2),
            stage: None,
            cause,
        };
        assert_eq!(server(ServerCause::Invariant).level(), Level::Error);
        assert_eq!(server(ServerCause::Internal).level(), Level::Warn);
        assert_eq!(proxy(ProxyRouteFailure::Internal).level(), Level::Error);
        assert_eq!(proxy(ProxyRouteFailure::Misuse).level(), Level::Debug);
        assert_eq!(
            Event::ProxyLookupFailed {
                connection: None,
                cause: ProxyLookupFailure::Internal
            }
            .level(),
            Level::Error
        );
        for cause in [
            ProxyRouteFailure::LocalSocket(std::io::ErrorKind::Other),
            ProxyRouteFailure::Entropy,
            ProxyRouteFailure::LoginCapacity,
        ] {
            assert_eq!(proxy(cause).level(), Level::Warn);
        }
        for cause in [HttpFailure::Local(None), HttpFailure::TlsSetup] {
            assert_eq!(http(cause).level(), Level::Warn);
        }
        let check = |failure: TlsFailure, level, judgement| {
            let tls = TlsCause::Tls(failure);
            for event in [
                server(ServerCause::Tls(failure)),
                proxy(ProxyRouteFailure::ProxyTls(tls)),
                http(HttpFailure::OriginTls(tls)),
                http(HttpFailure::ProxyTls(tls)),
                http(HttpFailure::PacTls(tls)),
                Event::ProxyOriginTlsFailed {
                    route: route(2),
                    cause: ProxyOriginTlsFailure::Failed(tls),
                },
            ] {
                assert_eq!((event.level(), event.judgement()), (level, judgement));
                assert_eq!(
                    event.subject(),
                    Some(EventSubject::Connection(client(2).id))
                );
            }
        };
        for limit in [
            UnreadPlaintext,
            WriteKeyRecords,
            ReadKeyRecords,
            SentKeyUpdates,
        ] {
            check(TlsFailure::Limit(limit), Level::Warn, None);
        }
        for limit in [
            ClientHello,
            VersionSelection,
            Extensions,
            CertificateMessage,
            HandshakeMessage,
            RetryCookie,
            EarlyDataSkip,
            EarlyDataSkipAfterRetry,
            QuietMessages,
            EmptyApplicationRecords,
            ConsecutiveKeyUpdates,
            QuietBytes,
        ] {
            check(TlsFailure::Limit(limit), Level::Debug, None);
        }
        check(TlsFailure::Internal, Level::Error, None);
        check(
            TlsFailure::Worker(crate::TlsWorkerFailure::Lost),
            Level::Error,
            None,
        );
        check(
            TlsFailure::Worker(crate::TlsWorkerFailure::SignerWaits),
            Level::Warn,
            None,
        );
        assert_eq!(
            Event::TlsSignerWaitLimitReached {
                refused: 1,
                since: None,
            }
            .level(),
            Level::Warn
        );
        let id = crate::JudgementId::next();
        check(
            TlsFailure::Certificate {
                judgement: Some(id),
                index: None,
                ocsp_index: None,
                cause: CertificateRejection::Expired,
            },
            Level::Debug,
            Some(id),
        );
    }

    #[test]
    fn an_anonymous_request_can_still_name_its_server() {
        let request = |server, id| Event::ServerRequestTimeout {
            connection: ServerConnection {
                server,
                id,
                listener: crate::ListenerId(0),
            },
            stream: None,
        };
        let server = crate::ServerId::next();
        assert_eq!(request(None, None).subject(), None);
        assert_eq!(
            request(Some(server), None).subject(),
            Some(EventSubject::Server(server))
        );
        for server in [None, Some(server)] {
            assert_eq!(
                request(server, Some(client(2).id)).subject(),
                Some(EventSubject::Connection(client(2).id))
            );
        }
        let late = |owner| Event::ProcessOutlivesKill {
            refused: None,
            owner,
            pid: crate::ProcessId(1),
            count: 1,
        };
        let session = late(ProcessOwner::SftpSession(crate::SessionId::TEST));
        assert_eq!(
            session.subject(),
            Some(EventSubject::SftpSession(crate::SessionId::TEST))
        );
        let first = crate::HelperInvocation::new(crate::ProxyHelperQuery::GnomeSettings);
        let second = crate::HelperInvocation::new(crate::ProxyHelperQuery::NetworkManagerLease);
        let exit = |helper| Event::ProxyHelperFailed {
            helper,
            pid: crate::ProcessId(1),
            code: 8,
        };
        let delayed = late(ProcessOwner::ProxyHelper(first));
        assert_eq!(
            exit(first).subject(),
            Some(EventSubject::ProxyHelper(first.number))
        );
        assert_eq!(delayed.subject(), exit(first).subject());
        assert_ne!(delayed.subject(), exit(second).subject());
        assert_eq!(exit(second).level(), Level::Debug);
    }

    /// A connection of a server without a number has had its handshake all the same.
    #[test]
    fn every_established_tls_gives_its_handshake() {
        let handshake = TlsHandshake {
            version: crate::TlsVersionCode(0x0303),
            cipher_suite: crate::TlsSuiteCode(0xc02f),
            group: crate::TlsGroupCode(0x0017),
            retried: false,
        };
        let server = |id| Event::ServerTlsEstablished {
            connection: ServerConnection {
                server: Some(crate::ServerId::next()),
                id,
                listener: crate::ListenerId(4),
            },
            handshake,
        };
        let http = Event::HttpTlsEstablished {
            connection: client(5),
            handshake,
        };
        let proxy = Event::ProxyTlsEstablished {
            route: route(5),
            handshake,
        };
        for (event, number, of) in [
            (http, Some(client(5).id), Some(client(5))),
            (proxy, Some(client(5).id), Some(client(5))),
            (server(Some(client(5).id)), Some(client(5).id), None),
            (server(None), None, None),
        ] {
            assert_eq!(event.handshake(), Some(handshake));
            assert_eq!(event.subject(), number.map(EventSubject::Connection));
            assert_eq!(event.client_connection(), of);
            assert_eq!(event.level(), Level::Debug);
        }
        assert_eq!(Event::EntropyUnavailable.handshake(), None);
    }

    /// With the number and the purpose, and no other event has one.
    #[test]
    fn whoever_counts_connections_learns_whose_they_are() {
        let connection = client(6);
        for event in [
            Event::HttpAlternateAddress {
                attempt: crate::AddressAttempt {
                    connection,
                    race: crate::RaceId::next(),
                    ordinal: crate::AddressOrdinal::new(2.try_into().unwrap()),
                },
                ipv6: false,
                staggered: false,
            },
            Event::HttpDecodeRejected {
                exchange: crate::HttpExchange {
                    connection,
                    ordinal: crate::RequestOrdinal::new(std::num::NonZeroU64::MIN),
                    stream: crate::StreamId::new(1),
                },
                coding: HttpCoding::Gzip,
                cause: HttpDecodeRejection::Corrupt,
            },
            Event::HttpDialFailed {
                connection,
                stage: None,
                cause: HttpFailure::Timeout,
            },
            Event::HttpDialFailureReused { connection },
            Event::HttpGoAway {
                connection,
                code: crate::H2ErrorCode(0),
            },
            Event::HttpLookupQueued { connection },
            Event::HttpRedirect {
                connection,
                cross_origin: true,
            },
            Event::HttpReplay {
                connection,
                failure: HttpFailure::Truncated,
            },
            Event::ProxyFailedOver {
                route: route(6),
                failed: 1,
            },
            // The one that is told of goes before the one that it is compared with.
            Event::ProxySilentForTarget {
                route: route(6),
                opened_by: route(7),
            },
        ] {
            assert_eq!(event.client_connection(), Some(connection), "{event:?}");
            assert_eq!(
                event.subject(),
                Some(EventSubject::Connection(client(6).id))
            );
        }
        let socket = Event::WsPongSuppressed {
            connection: client(6).id,
        };
        assert_eq!(
            socket.subject(),
            Some(EventSubject::Connection(client(6).id))
        );
        for event in [
            socket,
            Event::HttpOriginEvicted {
                purpose: ClientPurpose::PacScript,
                connections: 6,
            },
        ] {
            assert_eq!(event.client_connection(), None);
        }
    }
}
