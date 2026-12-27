//! What an event is about, so that those about the same thing can be put together.
use crate::{
    Event, HttpConnectionEnd, ProcessOwner, ProxyOriginTlsFailure, ProxyRouteFailure, ServerCause,
    ServerConnection, TlsHandshake,
};

/// What an [`Event`] is about, by its number. Each kind counts for itself, and a number says
/// nothing but that two events that have it are about the same thing in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventSubject {
    /// A connection of a client or of a server, which count together.
    Connection(u64),
    /// An SFTP session.
    SftpSession(u64),
    /// The judgement of a peer's certificate in one handshake.
    Judgement(u64),
    /// A server as a whole, or one of its listeners.
    Server(u64),
}

impl Event {
    /// What this is about, if it is about one thing that has a number: the narrowest, so a
    /// connection and not its server. `None` too if that is not known, for which some fields
    /// have a zero.
    pub const fn subject(self) -> Option<EventSubject> {
        use EventSubject::{Connection, Judgement, Server, SftpSession};
        let (subject, _) = self.parts();
        match subject {
            None | Some(Connection(0) | SftpSession(0) | Judgement(0) | Server(0)) => None,
            subject => subject,
        }
    }

    /// What the TLS handshake settled that this tells of, whoever ran it.
    pub const fn handshake(self) -> Option<TlsHandshake> {
        let (_, handshake) = self.parts();
        handshake
    }

    /// The subject, also with a zero for its number, and the handshake. Both are in the one match that
    /// has to name every event, so that a new one with a handshake is not forgotten.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn parts(self) -> (Option<EventSubject>, Option<TlsHandshake>) {
        use EventSubject::{Connection, Judgement, Server, SftpSession};
        let subject = match self {
            // Each with all of its fields, and no other event has a handshake.
            Self::HttpTlsEstablished {
                connection,
                handshake,
            } => return (Some(Connection(connection)), Some(handshake)),
            Self::ProxyTlsEstablished { route, handshake } => {
                return (Some(Connection(route.connection)), Some(handshake));
            }
            Self::ServerTlsEstablished {
                connection,
                handshake,
            } => return (Some(Connection(connection.id)), Some(handshake)),
            Self::HttpAlternateAddress { connection }
            | Self::HttpConnectionOpened { connection, .. }
            | Self::HttpConnectionRetired { connection, .. }
            | Self::HttpDecodeRejected { connection, .. }
            | Self::HttpDialFailed { connection, .. }
            | Self::HttpDialFailureReused { connection }
            | Self::HttpGoAway { connection, .. }
            | Self::HttpLookupQueued { connection }
            | Self::HttpRedirect { connection, .. }
            | Self::HttpReplay { connection, .. }
            | Self::ServerRequestTimeout { id: connection, .. }
            | Self::WsCloseTimeout { connection }
            | Self::WsFailed { connection, .. }
            | Self::WsPongSuppressed { connection }
            | Self::WsRefusalWriteFailed { connection, .. }
            | Self::WsRefused { connection, .. }
            | Self::WsWriteTimeout { connection } => Connection(connection),
            Self::ProxyAnsweredAgain { route }
            | Self::ProxyFailedOver { route, .. }
            | Self::ProxyForward407 { route, .. }
            | Self::ProxyMarkedDown { route, .. }
            | Self::ProxyOriginTlsFailed { route, .. }
            | Self::ProxyRouteFailed { route, .. }
            | Self::ProxySilentForTarget { route, .. } => Connection(route.connection),
            Self::ServerAccepted { connection }
            | Self::ServerEvicted { connection }
            | Self::ServerFailed { connection, .. }
            | Self::ServerLingerLimit { connection }
            | Self::ServerPanicked { connection, .. }
            | Self::ServerPollRegistrationFailed { connection, .. }
            | Self::ServerRefused { connection, .. }
            | Self::ServerRejected { connection, .. }
            | Self::ServerStubFailed { connection, .. }
            | Self::ServerStubUnmatched { connection }
            | Self::ServerTaskPanicked { connection } => {
                let ServerConnection { id, .. } = connection;
                Connection(id)
            }
            Self::ServerAcceptFailed { server, .. }
            | Self::ServerAcceptRetry { server, .. }
            | Self::ServerDrained { server, .. }
            | Self::ServerEventsDropped { server, .. }
            | Self::ServerListening { server, .. }
            | Self::ServerPollWaitFailed { server, .. }
            | Self::ServerPollWaitFatal { server, .. }
            | Self::ServerRecovered { server, .. }
            | Self::ServerStopping { server, .. } => Server(server),
            Self::SftpCloseRefused { session }
            | Self::SftpHostKeyAccepted { session }
            | Self::SftpStarted { session }
            | Self::SftpEnded { session, .. }
            | Self::SftpProcessStopRequested { session, .. }
            | Self::SftpPipeFailed { session, .. }
            | Self::SftpShutdownTimedOut { session, .. }
            | Self::SftpUploadTemporaryRetained { session, .. }
            | Self::ProcessOutlivesKill {
                owner: ProcessOwner::SftpSession(session),
                ..
            }
            | Self::ProcessStopFailed {
                owner: ProcessOwner::SftpSession(session),
                ..
            } => SftpSession(session),
            Self::TlsCertificateRejected { judgement, .. }
            | Self::TlsCrlSkipped { judgement, .. }
            | Self::TlsDetailOmitted { judgement, .. }
            | Self::TlsPathRejected { judgement, .. }
            | Self::TlsPeerRefused { judgement, .. }
            | Self::TlsStapleSkipped { judgement, .. }
            | Self::TlsSystemVerdict { judgement, .. } => Judgement(judgement),
            Self::ProcessOutlivesKill {
                owner: ProcessOwner::ProxyHelper,
                ..
            }
            | Self::ProcessStopFailed {
                owner: ProcessOwner::ProxyHelper,
                ..
            }
            | Self::EntropyUnavailable
            | Self::HttpInvariant { .. }
            | Self::HttpOriginEvicted { .. }
            | Self::ProxyBypassEntrySkipped { .. }
            | Self::ProxyDiscoveryEngineMissing
            | Self::ProxyDiscoveryUnavailable
            | Self::ProxyHelperFailed { .. }
            | Self::ProxyHelperMissing { .. }
            | Self::ProxyLoginExhausted
            | Self::ProxyLookupFailed { .. }
            | Self::ProxyPacFallback
            | Self::ProxyPacShortage { .. }
            | Self::ProxyPacWorkerQuarantined { .. }
            | Self::ProxyPasswordBackoff { .. }
            | Self::ProxyPasswordRefused
            | Self::ProxySettingsRead { .. }
            | Self::ProxySettingsReadFailed { .. }
            | Self::ProxyWpadCandidateFailed
            | Self::RsaBlindingCacheBusy
            | Self::RsaFault { .. }
            | Self::ServerIdentityAges { .. }
            | Self::ServerPathLockUnavailable { .. }
            | Self::ServerSocketCleanupFailed { .. }
            | Self::ThreadStartFailed { .. }
            | Self::TlsBundledRootsSkipped { .. }
            | Self::TlsInstalledRootsSkipped { .. }
            | Self::TlsKeyLogEnabled { .. }
            | Self::TlsKeyLogFailed { .. }
            | Self::TlsVerifierLimitReached { .. } => return (None, None),
        };
        (Some(subject), None)
    }

    /// The judgement of a certificate that this is a detail or the end of, or that made the
    /// connection fail which this is about. It leads from the one to the other.
    pub const fn judgement(self) -> Option<u64> {
        match self {
            Self::ServerFailed {
                cause: ServerCause::Tls(failure),
                ..
            } => failure.judgement(),
            Self::HttpConnectionRetired {
                end: HttpConnectionEnd::Failed { failure, .. },
                ..
            }
            | Self::HttpDialFailed { cause: failure, .. }
            | Self::HttpReplay { failure, .. } => failure.judgement(),
            Self::ProxyRouteFailed {
                cause: ProxyRouteFailure::ProxyTls(cause),
                ..
            }
            | Self::ProxyMarkedDown {
                cause: ProxyRouteFailure::ProxyTls(cause),
                ..
            }
            | Self::ProxyOriginTlsFailed {
                cause: ProxyOriginTlsFailure::Failed(cause),
                ..
            } => cause.judgement(),
            _ => match self.subject() {
                Some(EventSubject::Judgement(judgement)) => Some(judgement),
                _ => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertificateRejection, HttpFailure, HttpProtocol, HttpRetirement, Level, ProxyRoute,
        ProxyScheme, TlsCause, TlsFailure, TlsRole,
    };

    #[test]
    fn a_failed_connection_leads_to_the_judgement_behind_it() {
        let cause = CertificateRejection::Expired;
        let judgement = Some(7);
        let failure = TlsFailure::Certificate { judgement, cause };
        let retired = |end| Event::HttpConnectionRetired {
            connection: 3,
            protocol: HttpProtocol::Http2,
            requests: 1,
            end,
            code: None,
        };
        // What came before it hides nothing of a failure.
        for earlier in [None, Some(HttpRetirement::GoAway)] {
            let failed = |failure| retired(HttpConnectionEnd::Failed { earlier, failure });
            let client = failed(HttpFailure::OriginTls(TlsCause::Tls(failure)));
            assert_eq!(client.subject(), Some(EventSubject::Connection(3)));
            assert_eq!(client.judgement(), judgement);
            let ours = failed(HttpFailure::OriginTls(TlsCause::Tls(TlsFailure::Signer)));
            assert_eq!(ours.level(), Level::Warn);
            assert_eq!(failed(HttpFailure::Protocol).judgement(), None);
        }
        let went = retired(HttpConnectionEnd::Retired(HttpRetirement::GoAway));
        assert_eq!((went.judgement(), went.level()), (None, Level::Debug));
        let refused = Event::TlsPeerRefused {
            judgement: 7,
            role: TlsRole::Client,
            cause,
            alert: 45,
            index: None,
            ocsp_index: None,
        };
        assert_eq!(refused.subject(), Some(EventSubject::Judgement(7)));
        assert_eq!(refused.judgement(), judgement);
    }

    #[test]
    fn a_zero_is_no_subject() {
        let timeout = |id| Event::ServerRequestTimeout { id, listener: 0 };
        assert_eq!(timeout(0).subject(), None);
        assert_eq!(timeout(2).subject(), Some(EventSubject::Connection(2)));
        let late = |owner| Event::ProcessOutlivesKill {
            owner,
            pid: 1,
            count: 1,
        };
        let session = late(ProcessOwner::SftpSession(4));
        assert_eq!(session.subject(), Some(EventSubject::SftpSession(4)));
        assert_eq!(late(ProcessOwner::ProxyHelper).subject(), None);
    }

    /// A connection without a number has had its handshake all the same.
    #[test]
    fn every_established_tls_gives_its_handshake() {
        let handshake = TlsHandshake {
            version: 0x0303,
            cipher_suite: 0xc02f,
            group: 0x0017,
            retried: false,
        };
        for connection in [0, 5] {
            for event in [
                Event::HttpTlsEstablished {
                    connection,
                    handshake,
                },
                Event::ProxyTlsEstablished {
                    route: ProxyRoute {
                        connection,
                        index: 1,
                        count: 2,
                        proxy: Some(ProxyScheme::Https),
                    },
                    handshake,
                },
                Event::ServerTlsEstablished {
                    connection: ServerConnection {
                        server: 3,
                        id: connection,
                        listener: 4,
                    },
                    handshake,
                },
            ] {
                assert_eq!(event.handshake(), Some(handshake));
                let numbered = (connection != 0).then_some(EventSubject::Connection(connection));
                assert_eq!(event.subject(), numbered);
                assert_eq!(event.level(), Level::Debug);
            }
        }
        assert_eq!(Event::EntropyUnavailable.handshake(), None);
    }
}
