use straumr_host::ProcessOwner;
#[cfg(test)]
mod tests {
    use super::ProcessOwner;
    use straumr_base::ids::ClientConnection;
    use straumr_base::ids::ClientPurpose;
    use straumr_diagnostics::{Event, EventSubject, Level};
    use straumr_http::model::HttpConnectionEnd;
    use straumr_http::model::{HttpFailure, HttpRetiredProtocol, HttpRetirement};
    use straumr_pki::CertificateRejection;
    use straumr_proxy::model::{ProxyLookupFailure, ProxyOriginTlsFailure, ProxyRouteFailure};
    use straumr_proxy::model::{ProxyRoute, ProxyScheme};
    use straumr_server::FailureCause;
    use straumr_server::model::ServerConnection;
    use straumr_tls::model::{TlsCause, TlsFailure, TlsRole};
    use straumr_tls::tls::Negotiated;

    fn client(id: usize) -> ClientConnection {
        static IDS: std::sync::LazyLock<[straumr_base::ids::ConnectionId; 8]> =
            std::sync::LazyLock::new(|| {
                std::array::from_fn(|_| straumr_base::ids::ConnectionId::next())
            });
        ClientConnection {
            id: IDS[id],
            purpose: ClientPurpose::PacScript,
        }
    }
    fn route(id: usize) -> ProxyRoute {
        ProxyRoute {
            connection: client(id),
            position: straumr_proxy::model::RoutePosition::new(1, 2).unwrap(),
            proxy: Some(ProxyScheme::Https),
        }
    }

    #[test]
    fn a_failed_connection_leads_to_the_judgement_behind_it() {
        let cause = CertificateRejection::Expired;
        let id = straumr_base::ids::JudgementId::next();
        let judgement = Some(id);
        let failure = TlsFailure::Certificate {
            judgement,
            cause,
            index: None,
            ocsp_index: None,
        };
        let retired = |end| {
            Event::new(straumr_http::telemetry::Event::HttpConnectionRetired {
                connection: client(3),
                protocol: HttpRetiredProtocol::Http2 { last_goaway: None },
                requests: 1,
                end,
            })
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
        let refused = Event::new(straumr_tls::telemetry::Event::TlsPeerRefused {
            judgement: id,
            role: TlsRole::Client,
            cause,
            alert: straumr_tls::tls::AlertDescription::CertificateExpired,
            index: None,
            ocsp_index: None,
        });
        assert_eq!(refused.subject(), Some(EventSubject::Judgement(id)));
        assert_eq!(refused.judgement(), judgement);
    }

    #[test]
    fn failure_severity_and_judgement_follow_the_cause() {
        use straumr_tls::tls::TlsLimit::*;
        let server = |cause| {
            Event::new(straumr_server::telemetry::Event::ServerFailed {
                stream: None,
                connection: ServerConnection {
                    server: Some(straumr_base::ids::ServerId::next()),
                    id: Some(client(2).id),
                    listener: straumr_server::model::ListenerId(0),
                },
                cause,
                phase: straumr_server::model::ServerPhase::Handshake,
                kind: std::io::ErrorKind::Other,
            })
        };
        let proxy = |cause| {
            Event::new(straumr_proxy::telemetry::Event::ProxyRouteFailed {
                route: route(2),
                cause,
            })
        };
        let http = |cause| {
            Event::new(straumr_http::telemetry::Event::HttpDialFailed {
                connection: client(2),
                stage: None,
                cause,
            })
        };
        assert_eq!(server(FailureCause::Invariant).level(), Level::Error);
        assert_eq!(server(FailureCause::Internal).level(), Level::Warn);
        assert_eq!(proxy(ProxyRouteFailure::Internal).level(), Level::Error);
        assert_eq!(proxy(ProxyRouteFailure::Misuse).level(), Level::Debug);
        assert_eq!(
            Event::new(straumr_proxy::telemetry::Event::ProxyLookupFailed {
                connection: None,
                cause: ProxyLookupFailure::Internal
            })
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
                server(FailureCause::Tls(failure)),
                proxy(ProxyRouteFailure::ProxyTls(tls)),
                http(HttpFailure::OriginTls(tls)),
                http(HttpFailure::ProxyTls(tls)),
                http(HttpFailure::PacTls(tls)),
                Event::new(straumr_proxy::telemetry::Event::ProxyOriginTlsFailed {
                    route: route(2),
                    cause: ProxyOriginTlsFailure::Failed(tls),
                }),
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
            WriteKeyRecords(1),
            ReadKeyRecords,
            SentKeyUpdates,
        ] {
            check(TlsFailure::Limit(limit), Level::Warn, None);
        }
        for limit in [
            ClientHello,
            VersionSelection,
            Extensions,
            CertificateMessage(1),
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
            TlsFailure::Worker(straumr_tls::model::TlsWorkerFailure::Lost),
            Level::Error,
            None,
        );
        check(
            TlsFailure::Worker(straumr_tls::model::TlsWorkerFailure::SignerWaits),
            Level::Warn,
            None,
        );
        assert_eq!(
            Event::new(straumr_tls::telemetry::Event::TlsSignerWaitLimitReached {
                refused: 1,
                since: None,
            })
            .level(),
            Level::Warn
        );
        let id = straumr_base::ids::JudgementId::next();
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
        let request = |server, id| {
            Event::new(straumr_server::telemetry::Event::ServerRequestTimeout {
                connection: ServerConnection {
                    server,
                    id,
                    listener: straumr_server::model::ListenerId(0),
                },
                stream: None,
            })
        };
        let server = straumr_base::ids::ServerId::next();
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
        let late = |owner| {
            Event::new(straumr_host::telemetry::Event::ProcessOutlivesKill {
                refused: None,
                owner,
                pid: straumr_host::ProcessId(1),
                count: 1,
            })
        };
        let session_id = straumr_base::ids::SessionId::next();
        let session = late(ProcessOwner::SftpSession(session_id));
        assert_eq!(session.subject(), Some(EventSubject::Session(session_id)));
        let first = straumr_proxy::model::HelperInvocation::new(
            straumr_proxy::model::ProxyHelperQuery::GnomeSettings,
        );
        let second = straumr_proxy::model::HelperInvocation::new(
            straumr_proxy::model::ProxyHelperQuery::NetworkManagerLease,
        );
        let exit = |helper: straumr_proxy::model::HelperInvocation| {
            Event::new(straumr_proxy::telemetry::Event::ProxyHelperFailed {
                exit: helper.query.exit(Some(8)),
                helper,
                pid: straumr_host::ProcessId(1),
                code: 8,
            })
        };
        let delayed = late(ProcessOwner::Helper {
            number: first.number,
            name: "gsettings",
        });
        assert!(delayed.line().to_string().contains("gsettings"));
        assert_eq!(
            exit(first).subject(),
            Some(EventSubject::Helper(first.number))
        );
        assert_eq!(delayed.subject(), exit(first).subject());
        assert_ne!(delayed.subject(), exit(second).subject());
        assert_eq!(exit(second).level(), Level::Debug);
    }

    /// A connection of a server without a number has had its handshake all the same.
    #[test]
    fn every_established_tls_gives_its_handshake() {
        let handshake = Negotiated {
            cipher_suite: straumr_tls::tls::SupportedCipherSuite::from_codepoint(0xc02f).unwrap(),
            group: straumr_tls::tls::NamedGroup::Secp256r1,
            retried: false,
        };
        let server = |id| {
            Event::new(straumr_server::telemetry::Event::ServerTlsEstablished {
                connection: ServerConnection {
                    server: Some(straumr_base::ids::ServerId::next()),
                    id,
                    listener: straumr_server::model::ListenerId(4),
                },
                handshake,
            })
        };
        let http = Event::new(
            straumr_http::straumr_dial::telemetry::Event::HttpTlsEstablished {
                connection: client(5),
                handshake,
            },
        );
        let proxy = Event::new(straumr_proxy::telemetry::Event::ProxyTlsEstablished {
            route: route(5),
            handshake,
        });
        for (event, number, of) in [
            (http, Some(client(5).id), Some(client(5))),
            (proxy, Some(client(5).id), Some(client(5))),
            (server(Some(client(5).id)), Some(client(5).id), None),
            (server(None), None, None),
        ] {
            assert_eq!(event.fact::<Negotiated>(), Some(handshake));
            assert_eq!(event.subject(), number.map(EventSubject::Connection));
            assert_eq!(event.client_connection(), of);
            assert_eq!(event.level(), Level::Debug);
        }
        assert_eq!(
            Event::new(straumr_diagnostics::EntropyEvent::EntropyUnavailable).fact::<Negotiated>(),
            None
        );
    }

    /// With the number and the purpose, and no other event has one.
    #[test]
    fn whoever_counts_connections_learns_whose_they_are() {
        let connection = client(6);
        for event in [
            Event::new(
                straumr_http::straumr_dial::telemetry::Event::HttpAlternateAddress {
                    attempt: straumr_http::straumr_dial::model::AddressAttempt {
                        connection,
                        race: straumr_base::ids::RaceId::next(),
                        ordinal: straumr_http::straumr_dial::model::AddressOrdinal::new(
                            2.try_into().unwrap(),
                        ),
                    },
                    ipv6: false,
                    staggered: false,
                },
            ),
            Event::new(straumr_http::telemetry::Event::HttpDecodeRejected {
                exchange: straumr_http::model::HttpExchange {
                    connection,
                    ordinal: straumr_http::model::RequestOrdinal::new(std::num::NonZeroU64::MIN),
                    stream: straumr_base::StreamId::new(1),
                },
                cause: straumr_http::DecodeError::Corrupt(straumr_http::ContentCoding::Gzip),
            }),
            Event::new(straumr_http::telemetry::Event::HttpDialFailed {
                connection,
                stage: None,
                cause: HttpFailure::Timeout,
            }),
            Event::new(straumr_http::telemetry::Event::HttpDialFailureReused { connection }),
            Event::new(straumr_http::telemetry::Event::HttpGoAway {
                connection,
                code: straumr_http::model::H2ErrorCode(0),
            }),
            Event::new(
                straumr_http::straumr_dial::telemetry::Event::HttpLookupQueued { connection },
            ),
            Event::new(straumr_http::telemetry::Event::HttpRedirect {
                connection,
                cross_origin: true,
            }),
            Event::new(straumr_http::telemetry::Event::HttpReplay {
                connection,
                failure: HttpFailure::Truncated,
            }),
            Event::new(straumr_proxy::telemetry::Event::ProxyFailedOver {
                route: route(6),
                failed: 1,
            }),
            // The one that is told of goes before the one that it is compared with.
            Event::new(straumr_proxy::telemetry::Event::ProxySilentForTarget {
                route: route(6),
                opened_by: route(7),
            }),
        ] {
            assert_eq!(event.client_connection(), Some(connection), "{event:?}");
            assert_eq!(
                event.subject(),
                Some(EventSubject::Connection(client(6).id))
            );
        }
        let socket = Event::new(straumr_ws::telemetry::Event::WsPongSuppressed {
            connection: client(6).id,
        });
        assert_eq!(
            socket.subject(),
            Some(EventSubject::Connection(client(6).id))
        );
        for event in [
            socket,
            Event::new(straumr_http::telemetry::Event::HttpOriginEvicted {
                purpose: ClientPurpose::PacScript,
                connections: 6,
            }),
        ] {
            assert_eq!(event.client_connection(), None);
        }
    }
    #[test]
    fn a_replay_keeps_the_level_of_the_first_failure() {
        let connection = ClientConnection::next(ClientPurpose::Application);
        let replay = |failure| {
            Event::new(straumr_http::telemetry::Event::HttpReplay {
                connection,
                failure,
            })
        };
        let tls = |failure| replay(HttpFailure::OriginTls(TlsCause::Tls(failure)));
        assert_eq!(tls(TlsFailure::Internal).level(), Level::Error);
        assert_eq!(tls(TlsFailure::Entropy).level(), Level::Warn);
        assert_eq!(tls(TlsFailure::Truncated).level(), Level::Debug);
        assert_eq!(replay(HttpFailure::Transport(None)).level(), Level::Debug);
    }
}
