use super::*;

/// Nobody may ask it for anything but its kind.
struct Foreign;
impl fmt::Debug for Foreign {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("a foreign Debug was asked");
    }
}
impl fmt::Display for Foreign {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("a foreign Display was asked");
    }
}
impl Error for Foreign {}
fn foreign() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, Foreign)
}

#[cfg(feature = "web")]
#[test]
fn registration_errors_redact_input_even_when_printed_directly() {
    use crate::{Method, router::Router};

    let mut router = Router::default();
    let input = "/private\n";
    let route = router.try_insert(Method::GET, input, ()).unwrap_err();
    let prefix = router.try_mount(input, Router::default()).unwrap_err();
    let mut child = Router::default();
    child.insert(Method::GET, "/:id", ());
    let mounted = router.try_mount("/private/:id", child).unwrap_err();

    for error in [&route as &dyn Error, &prefix, &mounted] {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("private"), "{text}");
            assert!(!text.contains('\n'), "{text}");
        }
    }
    for error in [
        io::Error::other(route),
        io::Error::other(prefix),
        io::Error::other(mounted),
    ] {
        let ended = Failed::application(error).ended(Phase::Response);
        let text = format!("{ended:?}");
        assert!(!text.contains("private"), "{text}");
    }
}

#[test]
fn a_foreign_error_is_not_asked_for_its_text() {
    let body = ReceiveError::Io(foreign().into());
    for nested in [foreign(), body.clone().into()] {
        let ended = Failed::application(nested).ended(Phase::Response);
        let text = format!("{ended:?} {ended} {body:?} {body}");
        assert!(text.contains("NotFound"), "{text}");
    }
    assert!(body.source().unwrap().downcast_ref::<io::Error>().is_some());
}

/// The kind and the payload are the application's to choose, and mean
/// nothing about the connection there.
#[test]
fn who_said_it_decides_whose_it_was() {
    for error in [
        || io::Error::from(io::ErrorKind::TimedOut),
        || Cancelled::Forced.into(),
        || io::ErrorKind::ConnectionReset.into(),
    ] {
        assert_eq!(
            Failed::application(error()).cause,
            FailureCause::Application
        );
        assert_ne!(Failed::wire(error()).cause, FailureCause::Application);
    }
    #[cfg(feature = "web")]
    {
        let body = BodyError::Receive(ReceiveError::Peer(HttpRule::UnexpectedEof));
        let cause = FailureCause::Peer(HttpRule::UnexpectedEof);
        assert_eq!(Failed::handler(body.clone().into()).cause, cause);
        // A reply's source that fails with it had it from somewhere else.
        let source = Failed::application(body.into());
        assert_eq!(source.cause, FailureCause::Application);
    }
}

#[test]
fn a_half_close_differs_from_a_lost_socket() {
    use io::ErrorKind;
    for kind in [
        ErrorKind::BrokenPipe,
        ErrorKind::NotConnected,
        ErrorKind::ConnectionReset,
    ] {
        assert!(straumr_host::failure::departed(&kind.into()));
    }
    assert!(!straumr_host::failure::departed(
        &ErrorKind::ConnectionAborted.into()
    ));
    assert!(!straumr_host::failure::departed(
        &ErrorKind::UnexpectedEof.into()
    ));
    assert!(!straumr_host::failure::departed(
        &ErrorKind::TimedOut.into()
    ));
}

/// An application can return the very error it received from another server.
#[test]
fn only_this_head_wait_can_authorize_a_timeout_reply() {
    use crate::exchange::{Exchange, HeadFailure};
    let idle = crate::ServerConn::new();
    let mut begun = crate::ServerConn::new();
    assert_eq!(begun.feed(b"G"), 1);
    for budget in [Budget::Idle, Budget::Head] {
        let timeout = || Failed::from(Halt::Budget(budget));
        assert!(matches!(
            Exchange::after_read(timeout(), &begun),
            Ok(Some(HeadFailure::Stalled))
        ));
        // Nothing has begun, whichever budget that was.
        assert!(matches!(Exchange::after_read(timeout(), &idle), Ok(None)));
        let replay = Failed::wire(timeout().into_error());
        assert_eq!(replay.cause, FailureCause::Timeout);
        assert!(Exchange::after_read(replay, &idle).is_err());
    }
    for halt in [
        Halt::Over(Cancelled::ConnectionDeadline),
        Halt::Over(Cancelled::Forced),
        Halt::CalledBack,
        Halt::Budget(Budget::Body(UploadLimit::Progress)),
        Halt::Budget(Budget::Write),
        Halt::Budget(Budget::Linger),
    ] {
        let replay = Failed::wire(halt.into_error());
        assert!(!matches!(replay.cause, FailureCause::Cancelled(_)));
        assert!(Exchange::after_read(replay, &begun).is_err());
    }
    assert!(matches!(
        Exchange::after_read(Failed::from(Halt::CalledBack), &begun),
        Ok(None)
    ));
}

#[cfg(feature = "web")]
#[test]
fn sharing_keeps_the_decision_private() {
    use crate::exchange::Exchange;
    for halt in [
        Halt::Budget(Budget::Head),
        Halt::CalledBack,
        Halt::Over(Cancelled::Forced),
    ] {
        let record = Failed::from(halt).record();
        let other = Failed::wire(record.told());
        assert!(Exchange::after_read(other, &crate::ServerConn::new()).is_err());
        let restored = record.restore();
        match restored.error {
            Halt::Over(Cancelled::Forced) => {
                assert_eq!(restored.cause, FailureCause::Cancelled(Cancelled::Forced));
            }
            Halt::Budget(Budget::Head) | Halt::CalledBack => {
                assert!(Exchange::after_read(restored, &crate::ServerConn::new()).is_ok());
            }
            _ => panic!("sharing changed the outcome"),
        }
    }
}

/// Both have the kind of a connection that the client has cut off.
#[test]
fn neither_a_timeout_nor_this_servers_own_end_is_a_departure() {
    use io::ErrorKind::{
        BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, PermissionDenied, TimedOut,
        UnexpectedEof, WouldBlock,
    };
    let leaves = |error| Failed::wire(error).departure();
    assert_eq!(leaves(ConnectionAborted.into()), None);
    assert!(goodbye(Err(ConnectionAborted.into())).is_err());
    for kind in [BrokenPipe, ConnectionReset, NotConnected] {
        assert_eq!(leaves(kind.into()), Some(kind));
        assert!(goodbye(Err(kind.into())).is_ok());
    }
    assert_eq!(leaves(UnexpectedEof.into()), Some(ConnectionAborted));
    for kind in [TimedOut, WouldBlock] {
        let over = || straumr_host::stream::over(kind.into());
        assert_eq!(over().kind(), ConnectionAborted);
        assert_eq!(
            goodbye(Err(over().into())).unwrap_err().cause,
            FailureCause::Timeout
        );
    }
    for error in [
        Halt::CalledBack,
        Cancelled::Forced.into(),
        Cancelled::DrainExpired.into(),
        Cancelled::ConnectionDeadline.into(),
        Halt::Budget(Budget::Write),
        Halt::from(PermissionDenied),
    ] {
        assert!(goodbye(Err(error)).is_err());
    }
    #[cfg(feature = "tls")]
    for (verdict, left) in [
        (straumr_tls::tls::Error::BadRecordMac, false),
        (straumr_tls::tls::Error::Truncated, true),
    ] {
        let error = io::Error::new(UnexpectedEof, verdict);
        assert_eq!(leaves(error).is_some(), left);
    }
    // What the client gave as its reason stays with it.
    #[cfg(feature = "web")]
    #[cfg(feature = "h2")]
    {
        let cancel = ResetCause::Peer(straumr_http_core::h2::ErrorCode::CANCEL);
        let failed = departed(io::Error::other(cancel));
        assert_eq!(failed.departure(), Some(ConnectionReset));
        assert!(failed.into_error().get_ref().unwrap().is::<ResetCause>());
    }
}

#[test]
fn shutdown_only_hides_interrupted_handshakes() {
    let reset = Failed::wire(io::ErrorKind::ConnectionReset.into());
    assert!(reset.handshake_interrupted(true));
    assert!(!reset.handshake_interrupted(false));
    assert!(Failed::from(Halt::CalledBack).handshake_interrupted(false));
    for reason in [Cancelled::DrainExpired, Cancelled::Forced] {
        assert!(Failed::from(reason).handshake_interrupted(true));
        assert!(Failed::wire(reason.into()).handshake_interrupted(true));
    }
    let late = Failed::from(Cancelled::ConnectionDeadline);
    assert!(!late.handshake_interrupted(true));
    assert!(!Failed::internal(io::Error::other("setup")).handshake_interrupted(true));
}

/// By what the operation said and not by its kind, which others have too.
#[test]
fn only_the_servers_own_cut_is_no_failure() {
    assert!(Failed::from(Halt::CalledBack).cut_short());
    for error in [
        io::Error::from(io::ErrorKind::ConnectionAborted),
        io::ErrorKind::ConnectionReset.into(),
        Cancelled::Forced.into(),
        foreign(),
    ] {
        assert!(!Failed::wire(error).cut_short());
    }
}

/// What can be the doing of a server that has called the connection back is
/// taken for that, and for nothing of the kind if it has not.
#[test]
fn only_what_the_server_cannot_have_caused_outlives_its_call() {
    #[cfg(unix)]
    let [reset, dead] = [rustix::io::Errno::CONNRESET, rustix::io::Errno::TIMEDOUT]
        .map(rustix::io::Errno::raw_os_error);
    #[cfg(windows)]
    let [reset, dead] = [10054, 10060];
    let cut = |error: io::Error, called| {
        matches!(
            settle(Err::<(), _>(error.into()), || called),
            Err(Halt::CalledBack)
        )
    };
    for own in [
        || crate::time::expired(),
        || Cancelled::Forced.into(),
        || Cancelled::ConnectionDeadline.into(),
    ] {
        assert!(cut(own(), true) && !cut(own(), false));
    }
    let system = io::Error::from_raw_os_error;
    assert!(cut(system(reset), true) && !cut(system(reset), false));
    assert!(!cut(system(dead), true));
    #[cfg(feature = "tls")]
    for verdict in [
        straumr_tls::tls::Error::BadRecordMac,
        straumr_tls::tls::Error::Truncated,
    ] {
        assert!(!cut(io::Error::other(verdict), true));
    }
    // Input that came with it is not served any more, nor is its end one.
    for n in [0, 1] {
        assert!(matches!(settle(Ok(n), || true), Err(Halt::CalledBack)));
        assert_eq!(settle(Ok(n), || false).unwrap(), n);
    }
}

/// Whether or not the other side still has it.
#[cfg(feature = "web")]
#[test]
#[cfg(feature = "h2")]
fn a_kept_error_is_recognised_the_same_whoever_holds_it() {
    let cancel = ResetCause::Peer(straumr_http_core::h2::ErrorCode::CANCEL);
    let reset = |e: &io::Error| e.get_ref().and_then(|e| e.downcast_ref()).copied();
    let shared: [fn() -> io::Error; 7] = [
        || {
            let code = straumr_http_core::h2::ErrorCode::CANCEL;
            io::Error::new(io::ErrorKind::ConnectionReset, ResetCause::Peer(code))
        },
        crate::time::expired,
        || io::Error::other(crate::UsageError::BodyIncomplete { remaining: 1 }),
        || ReceiveError::TooLarge.into(),
        || BodyError::Receive(ReceiveError::TooLarge).into(),
        || Cancelled::Forced.into(),
        || io::Error::from_raw_os_error(2),
    ];
    for make in shared {
        for held in [false, true] {
            let kept = Kept::new(make());
            let told = held.then(|| kept.clone());
            let error = kept.into_cause().into_io();
            assert_eq!(error.kind(), make().kind());
            assert_eq!(error.raw_os_error(), make().raw_os_error());
            let usage = |e: &io::Error| {
                e.get_ref()
                    .and_then(|e| e.downcast_ref::<crate::UsageError>())
                    .copied()
            };
            assert_eq!(usage(&error), usage(&make()));
            assert_eq!(reset(&error), reset(&make()));
            assert!(reset(&error).is_none_or(|cause: ResetCause| cause == cancel));
            assert_eq!(FailureCause::wire(&error), FailureCause::wire(&make()));
            assert_eq!(
                format!("{:?}", straumr_base::Shown::new(&error)),
                format!("{:?}", straumr_base::Shown::new(&make()))
            );
            assert_eq!(
                BodyError::of(&error).is_some(),
                BodyError::of(&make()).is_some()
            );
            assert_eq!(
                ReceiveError::of(&error).is_some(),
                ReceiveError::of(&make()).is_some()
            );
            assert_eq!(
                crate::time::cancelled(&error),
                crate::time::cancelled(&make())
            );
            drop(told);
        }
    }
    // With any code it is the client's doing, and breaks no rule.
    let cancelled = FailureCause::wire(&io::Error::other(cancel));
    let left = Cancelled::PeerReset(straumr_http_core::h2::ErrorCode::CANCEL);
    assert_eq!(cancelled, FailureCause::Cancelled(left));
    assert!(
        format!("{:?}", straumr_base::Shown::new(&io::Error::other(cancel))).contains("CANCEL")
    );

    let kept = Kept::new(io::Error::new(io::ErrorKind::WouldBlock, Foreign));
    let told = kept.told();
    assert_eq!(told.kind(), io::ErrorKind::Other);
    assert!(format!("{told} {told:?}").contains("WouldBlock"));
    let source = told.get_ref().unwrap().source().unwrap();
    let source = source.downcast_ref::<io::Error>().unwrap();
    assert!(source.get_ref().unwrap().is::<Foreign>());
}

#[cfg(feature = "web")]
fn both_sides(error: io::Error) -> [io::Error; 2] {
    let kept = Kept::new(error);
    let told = kept.told();
    // Whoever holds it on, the other side has something else.
    let _holds = kept.clone();
    [told, kept.into_cause().into_io()]
}

#[cfg(all(feature = "web", any(unix, windows)))]
#[test]
fn a_latched_os_error_never_asks_the_writer_to_retry() {
    #[cfg(unix)]
    let codes =
        [rustix::io::Errno::INTR, rustix::io::Errno::AGAIN].map(rustix::io::Errno::raw_os_error);
    #[cfg(windows)]
    let codes = [10035];
    for code in codes {
        let error = io::Error::from_raw_os_error(code);
        for side in both_sides(error) {
            assert_eq!(side.kind(), io::ErrorKind::Other);
            assert_eq!(unshared(&side).raw_os_error(), Some(code));
        }
    }
}

#[cfg(feature = "web")]
#[test]
fn what_is_copied_is_the_payload_on_both_sides() {
    fn check<T: Error + Send + Sync + 'static>(error: T) {
        let text = format!("{error:?}");
        for side in both_sides(io::Error::new(io::ErrorKind::WouldBlock, error)) {
            assert_eq!(side.kind(), io::ErrorKind::Other);
            let payload = side.get_ref().unwrap();
            assert!(payload.is::<T>(), "{text}: {side:?}");
            assert_eq!(format!("{payload:?}"), text);
            assert!(
                format!("{:?}", straumr_base::Shown::new(&side)).contains(&text),
                "{text}"
            );
        }
    }
    check(crate::web::ProducerPanicked);
    #[cfg(unix)]
    check(crate::UnixBindError::UnsafeParent);
    check(ReceiveError::TooLarge);
    check(BodyError::Receive(ReceiveError::TooLarge));
    #[cfg(feature = "json")]
    check(ContentError::Json {
        problem: crate::ContentProblem::Malformed,
        position: JsonPosition {
            line: 1,
            column: std::num::NonZeroUsize::new(2),
        },
    });
    check(Cancelled::Forced);
    check(crate::HandoffRefused::Missing);
    check(crate::InvalidSetting::NoListener);
    check(crate::blocking::BufferedFinalRequired);
    #[cfg(feature = "h2")]
    check(Http2Error::ResetsSpent);
    check(Silent);
    check(crate::web::NoWorker::Full);
    check(crate::web::Refusal::from(crate::web::NoWorker::Full));
    check(crate::UsageError::BodyIncomplete { remaining: 1 });
    #[cfg(feature = "tls")]
    check(straumr_tls::tls::Error::BadRecordMac);
}

/// It is there as the cause, and sharing it again puts nothing between.
#[cfg(feature = "web")]
#[test]
fn what_cannot_be_copied_is_the_cause_and_shown() {
    let whole = || {
        ListenerError::wrap(
            crate::ListenerId(3),
            crate::ListenerOperation::Accept,
            foreign().into(),
        )
    };
    let [told, reported] = both_sides(whole());
    let [again, _] = both_sides(told);
    for side in [reported, again] {
        assert!(format!("{:?}", straumr_base::Shown::new(&side)).contains("ListenerError"));
        let kept = side.get_ref().unwrap();
        assert!(kept.is::<Kept>());
        let original = kept.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert!(original.get_ref().unwrap().is::<ListenerError>());
    }
}

/// By everybody who asks what has happened, however often it was shared.
#[cfg(feature = "web")]
#[test]
fn a_shared_error_says_what_happened() {
    let shared = |error| {
        let [told, _] = both_sides(error);
        let [_, again] = both_sides(told);
        again
    };
    let cut = Failed::from(Halt::CalledBack).record().restore();
    assert!(cut.cut_short() && cut.departure().is_none());

    let over = |error| shared(straumr_host::stream::over(error));
    let late = Failed::wire(over(io::ErrorKind::TimedOut.into()));
    assert_eq!(late.cause, FailureCause::Timeout);
    assert!(late.departure().is_none());
    // What is behind the end of a stream is not what ended this wait.
    let expired = over(crate::time::expired());
    assert!(
        crate::exchange::Exchange::after_read(Failed::wire(expired), &crate::ServerConn::new())
            .is_err()
    );
    let deadline = Failed::wire(over(Cancelled::ConnectionDeadline.into()));
    assert_eq!(deadline.cause, FailureCause::Timeout);

    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
        let foreign = shared(io::Error::new(kind, Foreign));
        assert_eq!(foreign.kind(), io::ErrorKind::Other);
        assert_eq!(unshared(&foreign).kind(), kind);
    }
}

/// What has gone through TLS, with the sharing above it and below.
#[cfg(all(feature = "web", feature = "tls"))]
#[test]
fn a_shared_error_of_the_transport_says_what_happened() {
    use std::io::Read;
    use straumr_pki::RootCertStore;
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection, Trust},
    };
    /// Reads fail with the error, once there is one.
    struct Fails(std::net::TcpStream, std::sync::mpsc::Receiver<io::Error>);
    impl Read for Fails {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1.try_recv().map_or_else(|_| self.0.read(buf), Err)
        }
    }
    impl io::Write for Fails {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    let identity = crate::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = crate::tls::Acceptor::new(identity).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // What a stream says once its transport has failed like this after the handshake.
    let through = |error: io::Error| {
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let tcp = std::net::TcpStream::connect(address).unwrap();
                TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap()
            });
            let (fail, fails) = std::sync::mpsc::channel();
            let tcp = Fails(listener.accept().unwrap().0, fails);
            let mut stream =
                TlsStream::new(tcp, acceptor.connection(crate::HttpProtocol::Http1).conn).unwrap();
            let _peer = peer.join().unwrap();
            fail.send(error).unwrap();
            stream.read(&mut [0]).unwrap_err()
        })
    };
    let forced = || io::Error::from(Cancelled::Forced);
    assert!(straumr_tls::transport_error(&through(forced())).is_some());
    for side in both_sides(through(forced())) {
        assert_eq!(FailureCause::wire(&side), FailureCause::Transport);
    }
    for side in both_sides(through(Halt::CalledBack.into_error())) {
        assert!(!Failed::wire(side).cut_short());
    }
    let over = || straumr_host::stream::over(io::ErrorKind::TimedOut.into());
    for side in both_sides(over()) {
        assert_eq!(FailureCause::wire(&through(side)), FailureCause::Timeout);
    }
    // Another stream's TLS is not looked into.
    let twice = through(through(forced()));
    assert_eq!(crate::time::cancelled(&twice), None);
}

/// An application can take the payload out. What it says with that is its own.
#[cfg(feature = "web")]
#[test]
fn the_payload_of_a_shared_error_does_not_speak_for_another() {
    let [told, _] = both_sides(io::Error::new(io::ErrorKind::BrokenPipe, Foreign));
    assert!(goodbye(Err(told.into())).is_ok());
    let [told, _] = both_sides(io::Error::new(io::ErrorKind::BrokenPipe, Foreign));
    let other = io::Error::new(io::ErrorKind::InvalidData, told.into_inner().unwrap());
    assert_eq!(unshared(&other).kind(), io::ErrorKind::InvalidData);
    assert!(goodbye(Err(other.into())).is_err());
}

#[cfg(feature = "web")]
#[test]
fn reply_faults_keep_their_reason_in_listener_diagnostics() {
    use crate::web::{MetadataOnly, Reply};
    let mut reply = Reply::promised(crate::FinalStatus::OK, 5);
    reply.for_method(&crate::Method::GET);
    let error = reply.outcome().failure().unwrap();
    let reason = error
        .get_ref()
        .unwrap()
        .downcast_ref::<MetadataOnly>()
        .unwrap();
    assert_eq!(*reason, MetadataOnly);
    let ended = Failed::application(io::Error::other(*reason)).ended(Phase::Response);
    assert!(format!("{ended:?}").contains("MetadataOnly"));
    #[cfg(feature = "compression")]
    {
        use crate::web::{EncoderOperation, ZstdStalled};
        let ended = Failed::application(io::Error::other(ZstdStalled(EncoderOperation::Flush)))
            .ended(Phase::Response);
        assert!(format!("{ended:?}").contains("Flush"));
    }
}

#[test]
fn head_and_body_report_the_same_wire_limit() {
    let peer = HttpRule::OverLimit(crate::OverLimit::CHUNK_DIGITS);
    let body = ReceiveError::Peer(peer);
    assert_eq!(
        body.status(),
        FinalStatus::from(straumr_http_core::RefusalStatus::for_request(peer))
    );
    assert_eq!(body.cause(), FailureCause::from(peer));
    assert_eq!(
        body.cause(),
        FailureCause::Peer(HttpRule::OverLimit(crate::OverLimit::CHUNK_DIGITS))
    );
    assert_ne!(body.cause(), ReceiveError::TooLarge.cause());
}

#[test]
fn completion_cancellation_keeps_its_origin() {
    for (reason, expected) in [
        (Cancelled::Abandoned, Phase::Completion),
        (Cancelled::ConnectionDeadline, Phase::Connection),
    ] {
        let failed = Failed::from(reason)
            .at(Phase::Completion)
            .ended(Phase::Handler);
        assert_eq!(failed.phase, expected);
        assert_eq!(failed.cause, FailureCause::Cancelled(reason));
    }
}

#[cfg(feature = "web")]
#[test]
fn source_silence_survives_sharing_and_differs_from_an_application_timeout() {
    let failed = Failed::from(Silent).shared(|error| {
        assert!(error.told().get_ref().unwrap().is::<Silent>());
    });
    assert_eq!(failed.cause, FailureCause::Application);
    assert!(failed.into_error().get_ref().unwrap().is::<Silent>());
    assert!(io::Error::from(io::ErrorKind::TimedOut).get_ref().is_none());
}

#[test]
fn retained_io_causes_follow_the_last_server_owner() {
    use straumr_test_wait::hostile::Payload;
    let (cause, drops) = Payload::counted();
    let failed = Failed::application(io::Error::other(cause));
    #[cfg(feature = "web")]
    let failed = {
        let saved = failed.record();
        let body = saved.2.body();
        let failed = saved.restore();
        drop(body);
        failed
    };
    let ended = failed.ended(Phase::Handler);
    assert!(unshared(&ended.error).get_ref().unwrap().is::<Payload>());
    let event = crate::Reported::new(ended.into_inner());
    assert_eq!(drops.count(), 0);
    drop(event);
    assert_eq!(drops.count(), 1);
}

#[test]
fn converting_connection_failure_preserves_the_report() {
    let error = io::Error::from(Failed::application(foreign()).ended(Phase::Handler));
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let report = error
        .get_ref()
        .unwrap()
        .downcast_ref::<ConnectionError>()
        .unwrap();
    assert_eq!(report.phase, Phase::Handler);
    assert_eq!(report.cause, FailureCause::Application);
    assert!(report.error.get_ref().unwrap().is::<Foreign>());
}

#[test]
fn only_the_listener_attributes_the_socket_operation() {
    use straumr_host::failure::{OptionName, SocketOperation};
    let operation = SocketOperation::Set(OptionName::Keepalive);
    let error = operation.failed(io::ErrorKind::PermissionDenied.into());
    assert_eq!(FailureCause::wire(&error), FailureCause::Transport);
    let FailureCause::Socket(failure) = FailureCause::socket_setup(&error) else {
        panic!()
    };
    assert_eq!(failure.operation, operation);
    assert_eq!(failure.kind, error.kind().into());
    let reset = operation.failed(io::ErrorKind::ConnectionReset.into());
    assert_eq!(FailureCause::socket_setup(&reset), FailureCause::Transport);
    let refused = operation.failed(io::Error::from_raw_os_error(13));
    assert!(stands(&Halt::from(refused)));
}

#[cfg(feature = "tls")]
#[test]
fn a_wait_can_end_for_a_timeout_or_a_recall() {
    use straumr_host::stream::{over, recalled};
    assert!(wait_timed_out(&io::ErrorKind::TimedOut.into()));
    assert!(wait_timed_out(&over(io::ErrorKind::TimedOut.into())));
    assert!(!wait_timed_out(&recalled()));
}
