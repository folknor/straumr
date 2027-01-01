use super::*;
use straumr_pki::CertificateReason as Reason;
use straumr_tls::tls::{AlertDescription as Alert, Error as TlsError, VerifierUnavailable};

/// The payload of its panic can do the same, and stays here too.
#[test]
fn a_cause_that_panics_when_it_is_dropped_costs_nobody_anything() {
    use straumr_test_wait::hostile::Payload;
    for panics in 0..4 {
        drop(ConnectError::new(ConnectReason::Other).with_source(Payload::depth(panics)));
        // The TLS error is there twice, or only beside the source.
        let failed = || TlsError::from(tls::SignerFailure::new(Payload::depth(panics)));
        drop(Error::from_tls(
            crate::TlsPeer::Origin,
            io::Error::other(failed()),
        ));
        let failure = TlsFailure::new(crate::TlsPeer::Origin, &io::Error::other(failed()));
        drop(ConnectError::new(ConnectReason::Tls(failure)));
    }
}

#[test]
fn a_foreign_error_says_nothing_about_a_request() {
    let sink = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
    assert_eq!(sink.kind(), ErrorKind::Io);
    for error in [
        sink,
        Error::new(crate::Reason::Resume(crate::ResumeError::EntityTag)),
    ] {
        assert_eq!(error.dispatch(), None);
        assert_eq!(error.connection_reused(), None);
        assert!(!error.unprocessed() && !error.redirected());
        assert!(!error.connection_ended_without_input());
    }
    let known = |dispatch, unprocessed| {
        let known = Evidence {
            phase: Phase::Begun {
                connection: ClientConnection::next(crate::ClientPurpose::Application),
                reused: true,
                stream: None,
            },
            dispatch,
            unprocessed,
            redirected: false,
            goaway: None,
            ended_without_input: false,
        };
        let origin = Arc::new(url::Origin::new_opaque());
        Error::new(crate::Reason::PingTimeout).of(&origin, known, None)
    };
    // An early answer can end a request of which nothing had gone.
    for dispatch in [Dispatch::NotSent, Dispatch::MaybeSent, Dispatch::Sent] {
        let ours = Error::from(known(dispatch, false).into_read());
        assert_eq!(ours.kind(), ErrorKind::PingTimeout);
        assert_eq!(ours.dispatch(), Some(dispatch));
        // What a response gave is not that any more once somebody has made
        // another `io::Error` of it.
        for unprocessed in [false, true] {
            let error = Error::from(known(dispatch, unprocessed).into_read());
            let other = Error::from(io::Error::from(error));
            assert_eq!(other.kind(), ErrorKind::Io);
            assert_eq!(other.dispatch(), None);
            assert!(!other.unprocessed() && other.origin().is_none());
            let io = other.source().unwrap().downcast_ref::<io::Error>().unwrap();
            let kept = io.get_ref().unwrap().downcast_ref::<Error>().unwrap();
            assert_eq!(kept.kind(), ErrorKind::PingTimeout);
            assert_eq!(kept.dispatch(), Some(dispatch));
            assert_eq!(kept.unprocessed(), unprocessed);
        }
    }
}

/// Only what ended a connection is said with it, and it is no part of a cause.
#[test]
#[cfg(feature = "h2")]
fn a_goaway_is_told_beside_the_cause() {
    use straumr_http_core::h2::conn::ClientConn;
    let mut conn = ClientConn::new(h2::conn::Config::new());
    conn.feed(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    conn.feed(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 11]);
    while conn.poll().unwrap().is_some() {}
    let goaway = conn.peer_goaway();
    let origin = Arc::new(url::Origin::new_opaque());
    for (kind, said) in [
        (crate::Reason::Transport, true),
        (crate::Reason::Io, false),
        (
            crate::Reason::Decode(crate::DecodeError::DictionaryRequired),
            false,
        ),
    ] {
        let known = Evidence {
            phase: Phase::Reserved(ClientConnection::next(crate::ClientPurpose::Application)),
            dispatch: Dispatch::Sent,
            unprocessed: false,
            redirected: false,
            goaway,
            ended_without_input: false,
        };
        let decode = matches!(kind, crate::Reason::Decode(_));
        let failure = if decode {
            Error::new(kind)
        } else {
            Error::foreign(kind, io::Error::from(io::ErrorKind::ConnectionReset))
        };
        let error = failure.of(&origin, known, None);
        let code = error.peer_goaway().map(|goaway| goaway.code);
        assert_eq!(code, Some(h2::ErrorCode::ENHANCE_YOUR_CALM));
        assert_eq!(error.to_string().contains("ENHANCE_YOUR_CALM"), said);
        let source = error.source().unwrap();
        assert_eq!(source.is::<crate::DecodeError>(), decode);
        assert_eq!(source.is::<io::Error>(), !decode);
    }
}

/// Every way for a request not to be made, and beside it the same kinds from
/// where a request may have been sent.
#[test]
fn a_request_that_could_not_be_made_was_not_sent() {
    use crate::{Body, BuildError as Why, Multipart, Request, resume};
    struct Unserialisable;
    impl serde::Serialize for Unserialisable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("private-marker"))
        }
    }
    const URL: &str = "https://a.test/";
    let get = || Request::get(URL);
    for error in [
        get().json(&Unserialisable).build(),
        get().query(&Unserialisable).build(),
        get().form(&Unserialisable).build(),
    ] {
        let error = error.unwrap_err();
        let detail = error.construction().unwrap();
        assert!(!format!("{error} {error:?} {detail} {detail:?}").contains("private-marker"));
        let raw = match detail {
            crate::ConstructionError::Json(e) => e.to_string(),
            crate::ConstructionError::Form(e) | crate::ConstructionError::Query(e) => e.to_string(),
            _ => panic!(),
        };
        assert_eq!(raw, "private-marker");
    }
    assert!(matches!(
        Request::get("a").build().unwrap_err().construction(),
        Some(crate::ConstructionError::Url(
            url::ParseError::RelativeUrlWithoutBase
        ))
    ));
    let full = || {
        let mut request = get();
        for n in 0.. {
            match request.header(&format!("x-{n}"), "").build() {
                Ok(more) => request = more.into_builder(),
                Err(error) => return error,
            }
        }
        unreachable!()
    };
    let form = Multipart::new;
    fn invalid<T>(result: Result<T>, why: Why) -> (Error, Option<Why>) {
        (result.err().unwrap(), Some(why))
    }
    let part = |form: Multipart, why| invalid(get().multipart(form).build(), why);
    for (error, why) in [
        invalid(Request::builder(http::Method::PUT, "a").build(), Why::Url),
        invalid(Request::get("https://[").build(), Why::Url),
        invalid(get().header("a b", "").build(), Why::HeaderName),
        invalid(get().header("a", "\n").build(), Why::HeaderValue),
        invalid(get().bearer("\n").build(), Why::HeaderValue),
        invalid(get().basic("a:b", "").build(), Why::BasicCredentials),
        invalid(get().query(&Unserialisable).build(), Why::Query),
        invalid(get().json(&Unserialisable).build(), Why::Json),
        invalid(get().form(&Unserialisable).build(), Why::Form),
        invalid(get().range(2, Some(1)).build(), Why::Range),
        part(form().text("\0", ""), Why::PartName),
        part(
            form().part("a", Some("\0"), "a/b", Body::empty()),
            Why::PartName,
        ),
        part(form().part("a", None, "\n", Body::empty()), Why::PartType),
        // The first of two, behind a part that is in order.
        part(
            form()
                .text("a", "b")
                .part("a", None, "\n", Body::empty())
                .text("\0", ""),
            Why::PartType,
        ),
        invalid(
            resume::download("a", resume::ByteOffset(0), "\"e\"").build(),
            Why::Url,
        ),
        invalid(
            resume::download(URL, resume::ByteOffset(0), "e").build(),
            Why::EntityTag,
        ),
        invalid(
            resume::download_sized(
                URL,
                resume::ByteOffset(1),
                "\"e\"",
                resume::CompleteLength(1),
            )
            .build(),
            Why::ResumeOffset,
        ),
        invalid(
            resume::upload(
                URL,
                resume::ByteOffset(0),
                resume::CompleteLength(1),
                Body::empty(),
            )
            .build(),
            Why::UploadChunk,
        ),
        invalid(
            resume::upload(
                "a",
                resume::ByteOffset(0),
                resume::CompleteLength(1),
                Body::bytes("b"),
            )
            .build(),
            Why::Url,
        ),
        invalid(
            resume::drive::probe("a", resume::CompleteLength(1)).build(),
            Why::Url,
        ),
        (full(), None),
        (
            get()
                .header(&"a".repeat(1 << 16), "")
                .build()
                .err()
                .unwrap(),
            None,
        ),
        // The system does not fail to order.
        (
            Unbuilt::Random(straumr_base::entropy::EntropyError::Unavailable).into(),
            None,
        ),
    ] {
        assert_eq!(error.dispatch(), Some(Dispatch::NotSent), "{error:?}");
        assert!(error.unprocessed() && !error.redirected());
        assert_eq!(error.connection_reused(), None);
        assert!(error.origin().is_none() && error.stream().is_none());
        let source = error.source().and_then(|e| e.downcast_ref::<Why>());
        assert_eq!(source, why.as_ref());
    }
    assert_eq!(full().kind(), ErrorKind::Limit(LimitKind::HeaderMap));
    assert_eq!(full().kind().party(), crate::Party::Unknown);

    let answer = resume::graph::next_expected(&serde_json::Value::Null, resume::CompleteLength(1))
        .unwrap_err();
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::RANGE, http::HeaderValue::from_static("x"));
    let mut config = crate::Config {
        scheme_policy: crate::SchemePolicy::HttpsOrLoopback,
        ..crate::Config::default()
    };
    config
        .addresses
        .insert("localhost", "192.0.2.1:80".parse().unwrap())
        .unwrap();
    for error in [
        answer,
        resume::drive::parse_acknowledgement(
            crate::StatusCode::PERMANENT_REDIRECT,
            &headers,
            resume::CompleteLength(1),
        )
        .unwrap_err(),
        config.validate().unwrap_err(),
        // As a connector or a response gives them, until the client knows better.
        Error::new(crate::Reason::Admission(crate::AdmissionRule::Scheme)),
        Error::limit(LimitKind::HeaderMap),
    ] {
        assert_eq!(error.dispatch(), None, "{error:?}");
        assert!(!error.unprocessed());
    }
}

#[test]
fn a_tls_failure_is_named_by_its_owner() {
    use TlsPeer::{Origin, Proxy};
    use straumr_tls::tls::ProtocolFault;
    for (cause, refused) in [
        (TlsError::Certificate(Reason::Expired.into()), true),
        (TlsError::AlertReceived(Alert::UnknownCa), false),
        (TlsError::Truncated, false),
        (TlsError::Protocol(ProtocolFault::NoKeyExchange), false),
    ] {
        for (peer, kind) in [
            (Origin, [ErrorKind::OriginTls, ErrorKind::OriginCertificate]),
            (Proxy, [ErrorKind::ProxyTls, ErrorKind::ProxyCertificate]),
        ] {
            let source = io::Error::new(io::ErrorKind::InvalidData, cause.clone());
            let wrapped =
                ConnectError::new(ConnectReason::Tls(crate::TlsFailure::new(peer, &source)))
                    .with_source(io::Error::from(io::ErrorKind::Other));
            let error = Error::from_tls(peer, source);
            assert_eq!(ErrorKind::from(wrapped.kind()), error.kind());
            assert_eq!(HttpFailure::from(wrapped.diagnostic()), error.diagnostic());
            assert_eq!(wrapped.tls(), error.tls());
            assert_eq!(error.kind(), kind[usize::from(refused)]);
            assert_eq!(error.tls(), Some((peer, &cause)));
            assert!(error.source().unwrap().is::<io::Error>());
        }
    }
    let script = Error::from_tls(
        TlsPeer::PacServer,
        io::Error::other(TlsError::Protocol(ProtocolFault::NoKeyExchange)),
    );
    assert_eq!(script.kind(), ErrorKind::Proxy);
    // The connection under it, and what TLS under the TLS said.
    let error = Error::from_tls(Origin, io::Error::from(io::ErrorKind::BrokenPipe));
    assert_eq!((error.kind(), error.tls()), (ErrorKind::OriginTls, None));
}

#[test]
fn a_root_worker_that_failed_is_no_policy_error() {
    let os = crate::TlsSetupError::Worker(io::Error::from_raw_os_error(24).into());
    let error = Error::from(ConnectError::setup(os));
    assert_eq!(
        error.diagnostic(),
        HttpFailure::Local(Some(straumr_base::IoCode {
            kind: io::ErrorKind::Other,
            raw: Some(24),
        }))
    );
    let cause = crate::TlsSetupError::Worker(io::Error::from(io::ErrorKind::QuotaExceeded).into());
    let failure = ConnectError::setup(cause);
    let expected = HttpFailure::Local(Some(io::ErrorKind::Other.into()));
    assert_eq!(HttpFailure::from(failure.diagnostic()), expected);
    let error = Error::from(failure);
    assert_eq!(
        error.kind(),
        ErrorKind::Local(LocalKind::TlsWorker(straumr_tls::TlsWorkerFault::Failure))
    );
    assert_eq!(error.diagnostic(), expected);
    assert!(error.source().unwrap().is::<crate::TlsSetupError>());
    assert_eq!(io::Error::from(error).kind(), io::ErrorKind::Other);
}

#[test]
fn local_tls_failures_keep_the_peer_only_as_evidence() {
    for cause in [
        TlsError::NoVerificationTime,
        TlsError::VerifierUnavailable(VerifierUnavailable::new("no clock")),
        TlsError::VerifierUnavailable(VerifierUnavailable::new(io::Error::other(
            straumr_tls::VerifierLimit::AtOnce,
        ))),
    ] {
        for peer in [TlsPeer::Origin, TlsPeer::Proxy, TlsPeer::PacServer] {
            let source = || io::Error::new(io::ErrorKind::InvalidData, cause.clone());
            let wrapped = ConnectError::from_tls(peer, source())
                .with_source(io::Error::from(io::ErrorKind::Other));
            let diagnostic = tls_event(peer, TlsCause::Tls(cause.diagnostic()));
            assert_eq!(HttpFailure::from(wrapped.diagnostic()), diagnostic);
            for error in [
                Error::from(wrapped),
                Error::from_tls(peer, source()),
                Error::broken(
                    Some(peer),
                    true,
                    io::Error::new(io::ErrorKind::UnexpectedEof, cause.clone()),
                ),
            ] {
                assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Tls));
                assert_eq!(error.kind().party(), Party::Host);
                assert_eq!(error.kind().connection_loss(), None);
                assert_eq!(error.tls(), Some((peer, &cause)));
                assert_eq!(error.diagnostic(), diagnostic);
                assert!(error.source().unwrap().is::<io::Error>());
                assert_eq!(io::Error::from(error).kind(), io::ErrorKind::Other);
            }
        }
    }
}

#[test]
fn tls_workers_belong_to_this_host_on_every_route() {
    use straumr_tls::{
        TlsWorkerFault::{Capacity, Failure},
        VerifierLimit,
        model::TlsWorkerFailure as Worker,
    };
    let limit = |why| TlsError::VerifierUnavailable(VerifierUnavailable::new(why));
    for (cause, fault) in [
        (
            TlsError::Worker(Worker::Start {
                kind: io::ErrorKind::Other,
                code: None,
            }),
            Failure,
        ),
        (TlsError::Worker(Worker::Lost), Failure),
        (TlsError::Worker(Worker::AlreadyTaken), Failure),
        (TlsError::Worker(Worker::MissingDeadline), Failure),
        (TlsError::Worker(Worker::SignerWaits), Capacity),
        (limit(VerifierLimit::AtOnce), Capacity),
        (limit(VerifierLimit::Abandoned), Capacity),
    ] {
        for peer in [TlsPeer::Origin, TlsPeer::Proxy, TlsPeer::PacServer] {
            let connection = ConnectError::from_tls(peer, cause.clone().into_io());
            let diagnostic = tls_event(peer, TlsCause::Tls(cause.diagnostic()));
            assert_eq!(HttpFailure::from(connection.diagnostic()), diagnostic);
            for error in [
                Error::from(connection),
                Error::from_tls(peer, cause.clone().into_io()),
            ] {
                assert_eq!(error.kind(), ErrorKind::Local(LocalKind::TlsWorker(fault)));
                assert_eq!(error.kind().party(), Party::Host);
                assert_eq!(error.kind().connection_loss(), None);
                assert_eq!(error.tls(), Some((peer, &cause)));
                assert_eq!(error.diagnostic(), diagnostic);
                assert_eq!(io::Error::from(error).kind(), fault.io_kind());
            }
        }
    }
}

#[test]
fn an_answer_that_is_cut_off_is_that_over_any_stream() {
    let cut = || io::Error::new(io::ErrorKind::UnexpectedEof, TlsError::Truncated);
    let mac = || io::Error::new(io::ErrorKind::InvalidData, TlsError::BadRecordMac);
    let origin = Some(TlsPeer::Origin);
    for (peer, reading, error, kind, recorded) in [
        (origin, true, cut(), ErrorKind::Truncated, true),
        (None, true, cut(), ErrorKind::Truncated, false),
        // Reported by a proxy's TLS to that of the origin.
        (
            origin,
            true,
            io::ErrorKind::UnexpectedEof.into(),
            ErrorKind::Truncated,
            false,
        ),
        (origin, false, cut(), ErrorKind::OriginTls, true),
        (origin, true, mac(), ErrorKind::OriginTls, true),
        (
            Some(TlsPeer::Proxy),
            false,
            mac(),
            ErrorKind::ProxyTls,
            true,
        ),
        (None, true, mac(), ErrorKind::Transport, false),
    ] {
        let error = Error::broken(peer, reading, error);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.tls().map(|(peer, _)| peer), peer.filter(|_| recorded));
    }
}

/// The reader can be the response of another request.
#[test]
fn the_reader_of_a_body_says_nothing_about_this_connection() {
    let other = Error::from_tls(
        TlsPeer::Origin,
        io::Error::new(io::ErrorKind::InvalidData, TlsError::BadRecordMac),
    );
    let error = Error::reader(other.into());
    assert_eq!((error.kind(), error.tls()), (ErrorKind::RequestBody, None));
    let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert!(source.get_ref().unwrap().is::<Error>());
    let short = crate::BodyMismatch::Short;
    let error = Error::request_body(RequestBodyFailure::Length(short));
    assert!(error.source().unwrap().is::<crate::BodyMismatch>());
    assert!(matches!(
        error.body_failure(),
        Some(RequestBodyFailure::Length(crate::BodyMismatch::Short))
    ));
    // One that a reader took from elsewhere says nothing of this length.
    let error = Error::reader(io::Error::other(short));
    assert!(matches!(
        error.body_failure(),
        Some(RequestBodyFailure::Reader(_))
    ));
    assert!(error.source().unwrap().is::<io::Error>());
}

/// What the total timeout replaces stays in sight, unless it was the same end.
#[test]
fn the_total_timeout_keeps_what_it_replaces() {
    let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
    let total = Error::from(ConnectError::from_dial(
        ConnectorStage::Dial,
        refused(),
        Deadline::Never,
    ))
    .behind_total(Deadline::Never);
    assert_eq!(total.kind(), ErrorKind::TotalTimeout);
    assert_eq!(total.connect_stage(), Some(ConnectStage::Dial));
    let cause = total.source().unwrap().downcast_ref::<Error>().unwrap();
    assert_eq!(cause.kind(), ErrorKind::Connect);

    let certificate = io::Error::other(TlsError::Certificate(Reason::Expired.into()));
    let total = Error::from_tls(TlsPeer::Origin, certificate).behind_total(Deadline::Never);
    assert_eq!(total.tls().unwrap().0, TlsPeer::Origin);

    let slow = |limit| {
        let cause = io::Error::from(io::ErrorKind::TimedOut);
        Error::from(ConnectError::timeout(ConnectorStage::Tls, limit).with_source(cause))
    };
    let start = std::time::Instant::now();
    let [end, earlier] = [2, 1].map(|s| {
        Deadline::At(
            straumr_base::time::TimeBase::System.reading(start) + std::time::Duration::from_secs(s),
        )
    });
    let wait = crate::socket::DialWait::Local;
    let expired = ConnectError::from_dial(ConnectorStage::Resolve, DialError::Expired(wait), end);
    let total = Error::from(expired).behind_total(end);
    assert!(
        matches!(total.reason(), crate::Reason::TotalTimeout { waiting: Some(w) } if *w == wait)
    );
    // Whether others are told, and whether it was the same end.
    for (error, shared, same) in [
        (slow(ConnectLimit::Deadline(end)), false, true),
        // A connector gave another one a part of the time.
        (slow(ConnectLimit::Deadline(earlier)), false, false),
        (slow(ConnectLimit::Connector), true, false),
        (slow(ConnectLimit::Share), false, false),
    ] {
        assert_eq!(error.is_shared(), shared);
        let total = error.behind_total(end);
        assert_eq!(total.kind(), ErrorKind::TotalTimeout);
        assert_eq!(total.connect_stage(), Some(ConnectStage::Tls));
        assert_eq!(total.source().unwrap().is::<io::Error>(), same);
        assert!(!total.is_shared());
        // That of another request, which a connector made.
        let outer = total.behind_total(end);
        assert!(outer.source().unwrap().is::<Error>());
    }
}

/// Also of what the total timeout replaced and of the attempts before.
#[test]
fn an_error_can_do_without_its_origin() {
    let origin = Arc::new(url::Url::parse("https://o.invalid/").unwrap().origin());
    let of = |error: Error, lost: &[Error]| {
        let evidence = Evidence::unsent();
        error.of(
            &origin,
            evidence,
            (!lost.is_empty()).then(|| Arc::new(lost.to_vec())),
        )
    };
    let lost = of(Error::new(crate::Reason::Truncated), &[]);
    let inner = of(
        Error::from_tls(TlsPeer::Origin, io::Error::other(TlsError::BadRecordMac)),
        &[],
    );
    let whole = of(
        inner.behind_total(Deadline::Never),
        std::slice::from_ref(&lost),
    );
    let known = |error: &Error| {
        let inner = error.source().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(inner.kind(), ErrorKind::OriginTls);
        assert!(inner.source().unwrap().is::<io::Error>());
        [error, inner, &error.lost_attempts()[0]].map(|error| error.origin().is_some())
    };
    assert_eq!(known(&whole), [true; 3]);
    let bare = whole.clone().without_origin();
    assert_eq!(known(&bare), [false; 3]);
    // A copy that somebody else has keeps its own.
    assert_eq!(known(&whole), [true; 3]);
    assert_eq!(bare.kind(), ErrorKind::TotalTimeout);
    assert_eq!(bare.tls(), whole.tls());
    assert_eq!(bare.dispatch(), whole.dispatch());
}

#[test]
fn a_route_failure_cannot_assign_another_requests_connection() {
    let foreign = ClientConnection::next(crate::ClientPurpose::Application);
    let nested = Error::new(crate::Reason::TotalTimeout { waiting: None }).of_dial(foreign);
    let error = Error::from(
        ConnectError::timeout(ConnectorStage::Connector, ConnectLimit::Share).with_source(nested),
    );
    let origin = Arc::new(url::Url::parse("https://o.invalid/").unwrap().origin());
    let evidence = Evidence::unsent();
    let failed = error.clone().of(&origin, evidence, None);
    assert_eq!(failed.connection(), None);
    assert_eq!(failed.connect_stage(), Some(ConnectStage::Connector));
    assert!(failed.unprocessed());

    let ours = ClientConnection::next(crate::ClientPurpose::Application);
    let dial = error.of_dial(ours).of(&origin, evidence, None);
    assert_eq!(dial.connection(), Some(ours));
}

#[test]
fn a_dial_is_named_by_whose_failure_it_was() {
    let io = || io::Error::from(io::ErrorKind::ConnectionRefused);
    let socket = ErrorKind::Local(LocalKind::Socket);
    for (error, kind, reader) in [
        (
            DialError::Local(io().into()),
            socket,
            io::ErrorKind::ConnectionRefused,
        ),
        (
            DialError::NoRoute(io().into()),
            ErrorKind::Connect,
            io::ErrorKind::ConnectionRefused,
        ),
        (
            DialError::Silent(io::ErrorKind::TimedOut.into()),
            ErrorKind::Connect,
            io::ErrorKind::ConnectionAborted,
        ),
        // Nobody asked for so many. A port of zero somebody has set.
        (
            DialError::Invalid(crate::socket::InvalidAddress::TooMany),
            socket,
            io::ErrorKind::QuotaExceeded,
        ),
        (
            DialError::Invalid(crate::socket::InvalidAddress::ZeroPort),
            ErrorKind::Invalid,
            io::ErrorKind::InvalidInput,
        ),
        (
            DialError::Expired(crate::socket::DialWait::Local),
            ErrorKind::ConnectTimeout,
            io::ErrorKind::ConnectionAborted,
        ),
    ] {
        let error = Error::from(ConnectError::from_dial(
            ConnectorStage::Dial,
            error,
            Deadline::Never,
        ));
        assert_eq!(error.kind(), kind);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
        assert!(error.source().unwrap().is::<DialError>());
        if kind != ErrorKind::Invalid {
            assert!(error.to_string().ends_with(", connecting"), "{error}");
        }
        assert_eq!(io::Error::from(error).kind(), reader);
    }
}

/// What a connector's error says by its kind alone is not told of an error made around it.
#[test]
fn an_error_around_a_connectors_keeps_its_own_diagnostic() {
    let failed = |reason| Error::forwarded(ConnectError::new(reason));
    let refused = || io::Error::other("gone");
    for (error, alone, around) in [
        (
            failed(ConnectReason::Proxy),
            HttpFailure::Proxy,
            HttpFailure::Request,
        ),
        (
            failed(ConnectReason::Random),
            HttpFailure::Local(None),
            HttpFailure::Request,
        ),
        (
            Error::from_tls(TlsPeer::Proxy, refused()),
            HttpFailure::ProxyTls(straumr_tls::failure_cause(&refused())),
            HttpFailure::ProxyTls(straumr_tls::failure_cause(&refused())),
        ),
    ] {
        assert_eq!(error.diagnostic(), alone);
        assert_eq!(Error::cut_short(Some(&error)).diagnostic(), around);
    }
}

/// Whoever attached it finds it in `source()`.
#[test]
fn foreign_text_is_in_no_debug_and_no_display() {
    const MARKER: &str = "hunter2";
    let foreign = || io::Error::other(MARKER);
    let nested = |error| Error::broken(None, true, error);
    for error in [
        nested(foreign()),
        Error::from_tls(TlsPeer::Origin, foreign()),
        Error::from(
            ConnectError::new(ConnectReason::Proxy)
                .with_source(io::Error::other(nested(foreign()))),
        ),
        Error::cut_short(Some(&nested(foreign()))),
        Error::reader(foreign()),
    ] {
        let shown = format!("{error:?} {error:#?} {error}");
        assert!(!shown.contains(MARKER), "{shown}");
    }
    #[derive(Debug)]
    struct Named;
    impl fmt::Display for Named {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(MARKER)
        }
    }
    impl StdError for Named {}
    let hidden = ConnectError::new(ConnectReason::Proxy).with_source(Named);
    assert!(!format!("{hidden:?}").contains("Named"));
    #[derive(Debug)]
    struct Promised;
    impl fmt::Display for Promised {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(MARKER)
        }
    }
    impl straumr_base::QuotesNobody for Promised {}
    impl StdError for Promised {
        straumr_base::quotes_nobody!();
    }
    let shown = ConnectError::new(ConnectReason::Proxy).with_source(Promised);
    assert!(format!("{shown:?}").contains("Promised"));
    assert!(!shown.to_string().contains(MARKER));
}

/// A reader of `std` goes on after each of the three.
#[test]
fn no_failure_tells_a_reader_to_go_on() {
    for (kind, below, expected) in [
        (
            crate::Reason::IdleTimeout,
            None,
            io::ErrorKind::ConnectionAborted,
        ),
        (crate::Reason::Truncated, None, io::ErrorKind::UnexpectedEof),
        (
            crate::Reason::Decode(crate::DecodeError::DictionaryRequired),
            None,
            io::ErrorKind::InvalidData,
        ),
        (
            crate::Reason::Transport,
            Some(io::ErrorKind::Interrupted),
            io::ErrorKind::ConnectionAborted,
        ),
        (
            crate::Reason::Transport,
            Some(io::ErrorKind::TimedOut),
            io::ErrorKind::ConnectionAborted,
        ),
        (
            crate::Reason::Transport,
            Some(io::ErrorKind::ConnectionReset),
            io::ErrorKind::ConnectionReset,
        ),
    ] {
        let expected_kind = kind.kind();
        let error = match below {
            Some(below) => Error::foreign(kind, io::Error::from(below)),
            None => Error::new(kind),
        };
        let error = error.into_read();
        assert_eq!(error.kind(), expected);
        assert_eq!(Error::from(error).kind(), expected_kind);
    }
}

#[test]
fn fixed_diagnostics_win_over_a_nested_dial() {
    for (kind, event) in [
        (crate::Reason::Truncated, HttpFailure::Truncated),
        (
            crate::Reason::Connector(Shared::new(Arc::new(ConnectReason::Setup(
                TlsPeer::Origin,
                Arc::new(crate::TlsSetupError::TlsDisabled),
            )))),
            HttpFailure::TlsSetup,
        ),
        (
            crate::Reason::TotalTimeout { waiting: None },
            HttpFailure::Timeout,
        ),
        (
            crate::Reason::Limit(LimitKind::HeaderMap),
            HttpFailure::Limit(LimitKind::HeaderMap),
        ),
    ] {
        let error = {
            let mut e = Error::foreign(kind, DialError::Expired(crate::socket::DialWait::Local));
            e.known = Some(Shared::new(Arc::new(Known::Told(HttpFailure::Proxy))));
            e
        };
        assert_eq!(error.diagnostic(), event);
    }
}

#[test]
fn pool_capacity_is_a_terminal_quota_with_its_own_payload() {
    let limit = PoolLimit::ConnectionsPerHost;
    let error = io::Error::from(Error::new(crate::Reason::PoolFull(limit)));
    assert_eq!(error.kind(), io::ErrorKind::QuotaExceeded);
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<Error>())
            .map(Error::kind),
        Some(ErrorKind::PoolFull(limit))
    );
}

#[test]
fn a_tls12_goodbye_and_a_driver_panic_have_different_replay_rules() {
    use std::io::{Read, Write};
    use straumr_test_host::{Expecting, Peer};
    use straumr_tls::{
        StreamFailure, TlsStream,
        tls::{Connection, ProtocolVersion, ServerConfig, ServerPolicy},
    };

    struct Panics;
    impl Read for Panics {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("driver read")
        }
    }
    impl Write for Panics {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("driver write")
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("driver flush")
        }
    }

    let cert = straumr_test_tls::ServerCertificate::localhost();
    let policy = straumr_dial::TlsPolicy::with_trust(cert.trust());
    let server = ServerConfig::builder(
        ServerPolicy::public().versions(&[ProtocolVersion::TLSv1_2]),
        cert.identity(),
    )
    .build()
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut first = true;
    let peer = Expecting::new(listener, 3.try_into().unwrap(), move |socket| {
        let mut stream = TlsStream::new(socket, Connection::server(&server))
            .map_err(straumr_tls::StreamError::into_io)?;
        if first {
            first = false;
            assert_eq!(stream.read(&mut [0])?, 0);
            return Ok(());
        }
        stream.write_all(b"x")?;
        stream.close()
    });
    let open = || {
        let target = policy
            .target("localhost", &[straumr_dial::HttpProtocol::Http1])
            .unwrap();
        let session = futures_lite::future::block_on(policy.client(target)).unwrap();
        TlsStream::new(Peer::loopback(peer.address()), session.into_connection()).unwrap()
    };
    let mut local = open();
    local.close().unwrap();
    let closed = local.write(b"a").unwrap_err();
    assert!(matches!(StreamFailure::of(&closed), StreamFailure::Closed));
    let error = Error::broken(Some(TlsPeer::Origin), false, closed);
    assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Tls));
    assert_eq!(error.kind().connection_loss(), None);

    let mut stream = open();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"x");
    let closed = stream.write(b"a").unwrap_err();
    assert!(matches!(
        StreamFailure::of(&closed),
        StreamFailure::PeerClosed
    ));
    let error = Error::broken(Some(TlsPeer::Origin), false, closed);
    assert_eq!(
        error.kind().connection_loss(),
        Some(ConnectionLoss::Transport)
    );

    let stream = open();
    peer.finish().unwrap();
    let mut stream = stream.try_map_transport(|_| Ok(Panics)).unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stream.flush())).is_err());
    let panic = Arc::new(stream.flush().unwrap_err());
    assert!(matches!(
        StreamFailure::of(&panic),
        StreamFailure::EarlierPanic
    ));
    for reading in [true, false] {
        let error = Error::broken(Some(TlsPeer::Proxy), reading, Arc::clone(&panic));
        assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Tls));
        assert_eq!(error.kind().connection_loss(), None);
        assert_eq!(
            Error::broken(None, reading, Arc::clone(&panic)).kind(),
            ErrorKind::Transport
        );
    }
}
