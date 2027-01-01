//! One event has one name, one cause and the same evidence, whichever crate and
//! whichever connector it comes through.
use std::{
    error::Error as StdError,
    io,
    sync::{Arc, Mutex},
};
use straumr_dial::{
    ConnectError, ConnectReason, Direct, Dispatch, TlsPeer, TlsPolicy, socket::DialError,
};
use straumr_http::{BlockingClient, Config, ConnectStage, Error, ErrorKind, Request};
use straumr_http_core::HttpRule;
use straumr_pki::{CertificateReason, RootCertStore};
use straumr_server::tls::{Acceptor, Identity};
use straumr_test_host::{ClosedPort, read_head};
use straumr_test_wait::patience;
use straumr_tls::tls::{Error as TlsError, Trust};
use straumr_ws as ws;

use super::routes::{Way, serve, tunnel};
/// In the path of every URL, and so in no message and no `Debug`.
const SECRET: &str = "hunter2";

#[test]
fn the_last_report_of_a_tls_failure_owns_the_original_cause() {
    use straumr_test_wait::hostile::Payload;
    use straumr_tls::tls::{SignerFailure, VerifierUnavailable};
    for signer in [true, false] {
        let failure = |cause| {
            if signer {
                TlsError::SignerFailed(SignerFailure::new(cause))
            } else {
                TlsError::VerifierUnavailable(VerifierUnavailable::new(cause))
            }
        };
        for unwind in [false, true] {
            let (cause, drops) = Payload::counted();
            let first = failure(cause);
            let last = first.clone();
            assert_eq!(first, last);
            assert_ne!(first, failure(Payload::depth(0)));
            assert!(std::ptr::eq(
                first.source().unwrap().downcast_ref::<Payload>().unwrap(),
                last.source().unwrap().downcast_ref::<Payload>().unwrap()
            ));
            drop(first);
            assert_eq!(drops.count(), 0);
            if unwind {
                let outer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _report = last;
                    panic!("outer");
                }))
                .unwrap_err();
                assert_eq!(outer.downcast_ref::<&str>(), Some(&"outer"));
            } else {
                drop(last);
            }
            assert_eq!(drops.count(), 1);
        }
    }
}

#[test]
fn retained_io_causes_survive_lookup_and_stream_reports() {
    use straumr_host::stream::Terminal;
    use straumr_test_wait::hostile::Payload;

    let (cause, drops) = Payload::counted();
    let lookup = straumr_host::dns::LookupError::Unknown(io::Error::other(cause.another()).into());
    let dial = DialError::from(lookup);
    let original = dial.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert!(original.get_ref().unwrap().is::<Payload>());
    assert!(std::ptr::eq(dial.io().unwrap(), original));
    drop(dial);
    assert_eq!(drops.count(), 1);

    let terminal = Terminal::new(io::Error::new(io::ErrorKind::TimedOut, cause.another()));
    let report = terminal.report::<Payload>(|_| unreachable!());
    let original = Terminal::reported_by::<Payload>(&report).unwrap();
    assert!(std::ptr::eq(original, terminal.original()));
    drop(terminal);
    assert_eq!(drops.count(), 1);
    drop(report);
    assert_eq!(drops.count(), 2);

    let held = straumr_sftp::IoCause::from(io::Error::other(cause));
    let last = held.clone();
    drop(held);
    assert_eq!(drops.count(), 2);
    assert!(last.get_ref().unwrap().is::<Payload>());
    drop(last);
    assert_eq!(drops.count(), 3);
}

#[test]
fn sharing_a_cause_preserves_its_type_and_allocation() {
    use straumr_dial::TlsSetupError;
    use straumr_test_wait::hostile::Payload;
    let (cause, drops) = Payload::counted();
    let setup = ConnectError::setup(TlsSetupError::factory(io::Error::other(cause)));
    let shared = setup.shared_source().unwrap();
    assert!(std::ptr::eq(
        shared.downcast_ref::<TlsSetupError>().unwrap(),
        setup
            .source()
            .unwrap()
            .downcast_ref::<TlsSetupError>()
            .unwrap()
    ));
    drop(setup);
    assert_eq!(drops.count(), 0);
    drop(shared);
    assert_eq!(drops.count(), 1);

    let (cause, drops) = Payload::counted();
    let original = Arc::new(io::Error::other(cause));
    let http = Error::from_tls(TlsPeer::Origin, Arc::clone(&original));
    assert!(std::ptr::eq(
        original.as_ref(),
        http.source().unwrap().downcast_ref::<io::Error>().unwrap()
    ));
    drop(original);
    assert_eq!(drops.count(), 0);
    drop(http);
    assert_eq!(drops.count(), 1);
}

#[test]
fn the_test_tunnel_checks_its_destination_and_returns_the_failure() {
    use std::io::Write;
    let closed = ClosedPort::new();
    let (address, task) = tunnel(closed.address(), 1, Way::Tunnel);
    let mut client = straumr_test_host::Peer::connect(address, patience());
    client
        .write_all(b"CONNECT localhost:0 HTTP/1.1\r\n\r\n")
        .unwrap();
    let error = task.finish().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// The failure of a request, and that of a WebSocket to the same place.
fn failures(connector: &Arc<dyn straumr_dial::Connector>, http: &str) -> (Error, ws::DialError) {
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::clone(connector)),
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    })
    .unwrap();
    let request = Request::get(&format!("{http}/{SECRET}")).build().unwrap();
    let failure = client.send(request).err().unwrap();
    let dialer = ws::Dialer::new()
        .with_timeout(straumr_base::time::Timeout::After(patience()))
        .with_connector(Arc::clone(connector));
    let url = format!("{}/{SECRET}", http.replacen("http", "ws", 1));
    let handshake = ws::ClientHandshake::template();
    let dialled = ws::blocking::dial(&url, &handshake, &dialer)
        .err()
        .unwrap()
        .reason;
    for error in [&failure as &(dyn StdError + 'static), &dialled] {
        reads_well(error);
    }
    (failure, dialled)
}

/// Nobody is quoted, and whoever prints the whole chain reads nothing twice.
fn reads_well(error: &(dyn StdError + 'static)) {
    let (mut chain, mut all) = (Vec::new(), String::new());
    let mut next = Some(error);
    while let Some(cause) = next {
        chain.push(cause.to_string());
        all.push_str(&format!("{cause} {cause:?} {cause:#?} "));
        next = cause.source();
    }
    for (i, message) in chain.iter().enumerate() {
        assert!(!message.is_empty(), "{chain:?}");
        for below in &chain[i + 1..] {
            assert!(!message.contains(below.as_str()), "{chain:?}");
        }
    }
    assert!(!all.contains(SECRET), "{all}");
}

/// A socket that a refusal gives back.
fn connected() -> straumr_host::socket::TimedSocket {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    straumr_host::socket::TimedSocket::new(socket).unwrap()
}

/// Somebody else's error, which nobody asks for its text.
struct Foreign;
impl std::fmt::Debug for Foreign {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("a foreign Debug was asked");
    }
}
impl std::fmt::Display for Foreign {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("a foreign Display was asked");
    }
}
impl StdError for Foreign {}

// No foreign payload can enter a replacement refusal.
#[test]
fn the_server_names_the_refused_configuration() {
    use straumr_server::tls::{AcceptorError, ReplaceError};
    let error = ReplaceError::Invalid(AcceptorError::Setting(
        straumr_server::InvalidSetting::Http11Missing,
    ));
    reads_well(&error);
    assert!(format!("{error:?}").contains("Http11Missing"));
}

/// The `Debug` of the errors that anybody can put an I/O error into, in both forms, for one that
/// holds this. And what an error shows that holds them in turn, for which the type has to have said
/// that it quotes nobody.
fn debugs(make: &dyn Fn() -> io::Error) -> Vec<(&'static str, String)> {
    use straumr_pki::{LoadStop, RootSetting, RootSourceIndex, SkipReason};
    let shared = || Arc::new(make());
    let errors: Vec<(&str, Box<dyn StdError + Send + Sync>)> = vec![
        (
            "time",
            Box::new(straumr_host::stream::over(io::Error::new(
                io::ErrorKind::TimedOut,
                make(),
            ))),
        ),
        (
            "setup",
            straumr_host::failure::SocketOperation::Nonblocking
                .check::<()>(Err(make()))
                .unwrap_err()
                .into_inner()
                .unwrap(),
        ),
        (
            "handoff",
            Box::new(straumr_host::socket::HandoffError::Restore(
                straumr_host::socket::NotRestored {
                    kept: connected(),
                    error: make(),
                },
            )),
        ),
        #[cfg(unix)]
        (
            "resolver",
            Box::new(straumr_host::dns::ResolverFailure {
                code: 1,
                system: Some(make().into()),
            }),
        ),
        (
            "lookup",
            Box::new(straumr_host::dns::LookupError::Local(make().into())),
        ),
        (
            "factory",
            Box::new(straumr_dial::TlsSetupError::factory(make())),
        ),
        (
            "worker",
            Box::new(straumr_dial::TlsSetupError::Worker(make().into())),
        ),
        (
            "request body",
            Box::new(straumr_http::RequestBodyFailure::Reader(
                straumr_base::Shared::new(shared()),
            )),
        ),
        (
            "denied",
            Box::new(straumr_proxy::LoginError::denied(make())),
        ),
        (
            "login denied",
            Box::new(straumr_proxy::HandshakeError::LoginDenied {
                identity: straumr_proxy::LoginIdentity::INDEPENDENT,
                cause: straumr_base::SharedCause::from_error(make()),
            }),
        ),
        ("login", Box::new(straumr_proxy::LoginError::other(make()))),
        (
            "login provider",
            Box::new(straumr_proxy::HandshakeError::LoginProvider(
                straumr_base::SharedCause::from_error(make()),
            )),
        ),
        ("skipped", Box::new(SkipReason::Io(shared()))),
        ("dial", Box::new(DialError::Unreachable(make().into()))),
        (
            "http",
            Box::new(Error::from(
                ConnectError::new(ConnectReason::Other).with_source(make()),
            )),
        ),
        (
            "http dial",
            Box::new(Error::from(ConnectError::from_dial(
                straumr_dial::ConnectorStage::Dial,
                DialError::Unreachable(make().into()),
                straumr_http::Deadline::Never,
            ))),
        ),
        (
            "proxy",
            Box::new(straumr_proxy::HandshakeError::Io(make().into())),
        ),
        ("ws", Box::new(ws::Error::from(make()))),
        (
            "server",
            Box::new(straumr_server::BodyError::Receive(
                straumr_server::ReceiveError::Io(make().into()),
            )),
        ),
        (
            "server worker",
            Box::new(straumr_server::web::NoWorker::NoThread(make().into())),
        ),
        (
            "server place",
            Box::new(straumr_server::web::NoPlace::NoThread(make().into())),
        ),
        (
            "signer",
            Box::new(straumr_tls::tls::SignerFailure::new(make())),
        ),
        (
            "verifier",
            Box::new(straumr_tls::tls::VerifierUnavailable::new(make())),
        ),
        (
            "sftp",
            Box::new(straumr_sftp::Error::Spawn {
                session: None,
                program_choice: straumr_sftp::ProgramChoice::DefaultSsh,
                source: make().into(),
            }),
        ),
    ];
    let mut all = Vec::new();
    // No errors by themselves, but what the error of a load shows.
    let unreadable = LoadStop::Unreadable {
        setting: RootSetting::File,
        ordinal: RootSourceIndex(0),
        source: shared(),
    };
    let exhausted = LoadStop::Exhausted {
        named: Some((RootSetting::Dirs, RootSourceIndex(1))),
        source: shared(),
    };
    for stop in [unreadable, exhausted, LoadStop::Resolve(shared())] {
        all.extend([format!("{stop:?}"), format!("{stop:#?}")].map(|shown| ("stop", shown)));
    }
    for (name, error) in errors {
        all.extend([(name, format!("{error:?}")), (name, format!("{error:#?}"))]);
        let holder = straumr_server::BodyError::Receive(straumr_server::ReceiveError::Io(
            io::Error::other(error).into(),
        ));
        if name != "sftp" {
            all.push((name, format!("{holder:?}")));
        }
    }
    all
}

/// One rule for all: what somebody else wrote is not there, at any depth, and that it is there
/// can be seen. What the system said is shown, and so is every error of ours.
#[test]
fn no_debug_asks_a_foreign_error_and_every_one_shows_our_own() {
    let foreign = || io::Error::new(io::ErrorKind::NotFound, Foreign);
    let layers: [&dyn Fn() -> io::Error; 4] = [
        &foreign,
        &|| io::Error::other(foreign()),
        &|| io::Error::other(Arc::new(foreign())),
        &|| io::Error::other(straumr_host::stream::over(foreign())),
    ];
    for make in layers {
        for (name, shown) in debugs(make) {
            assert!(shown.contains("NotFound"), "{name}: {shown}");
        }
    }
    let wrapped = || straumr_host::stream::over(io::Error::new(io::ErrorKind::TimedOut, foreign()));
    for (name, shown) in debugs(&wrapped) {
        assert!(shown.contains("NotFound"), "{name}: {shown}");
    }
    let system = io::Error::from_raw_os_error(2);
    let (code, text) = (format!("{system:?}"), "code: 2");
    assert!(code.contains(text));
    for (name, shown) in debugs(&|| io::Error::from_raw_os_error(2)) {
        assert!(shown.contains(text), "{name}: {shown}");
    }
    // Whether the crate that shows it has ever heard of the one that made it or not.
    type Make = fn() -> io::Error;
    let ours: [(&str, Make); 7] = [
        ("Over", || {
            straumr_host::stream::over(io::ErrorKind::TimedOut.into())
        }),
        ("InvalidDns", || {
            io::Error::other(straumr_pki::ReferenceNameError::InvalidDns)
        }),
        ("BadRecordMac", || io::Error::other(TlsError::BadRecordMac)),
        ("BareLf", || io::Error::other(HttpRule::BareLf)),
        ("HeaderRejected", || {
            io::Error::other(straumr_proxy::HandshakeError::HeaderRejected)
        }),
        ("TooLarge", || {
            io::Error::other(straumr_server::BodyError::Receive(
                straumr_server::ReceiveError::TooLarge,
            ))
        }),
        ("Busy", || io::Error::other(ws::SendRefusal::Busy)),
    ];
    for (text, make) in ours {
        for (name, shown) in debugs(&make) {
            assert!(shown.contains(text), "{name}: {shown}");
        }
    }
}

/// What quotes somebody by its nature is not shown by anybody who holds it, whatever is within.
#[test]
fn an_error_with_paths_is_foreign_to_every_debug() {
    let quotes = || {
        io::Error::other(straumr_sftp::Error::Spawn {
            session: None,
            program_choice: straumr_sftp::ProgramChoice::DefaultSsh,
            source: io::Error::other(TlsError::BadRecordMac).into(),
        })
    };
    for (name, shown) in debugs(&quotes) {
        assert!(
            !shown.contains("DefaultSsh") || name == "sftp",
            "{name}: {shown}"
        );
        assert!(!shown.contains("BadRecordMac"), "{name}: {shown}");
    }
}

/// Anybody can put these into each other as often as they like.
#[test]
fn a_long_chain_of_our_own_errors_is_cut_off() {
    let refused = (0..100).fold(CertificateReason::Expired, |reason, _| {
        CertificateReason::RejectedIssuerCandidate(Box::new(reason))
    });
    let stapled = (0..100).fold(CertificateReason::Expired, |reason, _| {
        CertificateReason::OcspResponse(straumr_pki::OcspRefusal::Responder(Box::new(reason)))
    });
    let read = (0..100).fold(straumr_proxy::LookupError::NamedSearch, |error, _| {
        straumr_proxy::LookupError::SystemRead(Arc::new(error))
    });
    let mixed = (0..100).fold(io::Error::other(TlsError::BadRecordMac), |error, _| {
        io::Error::other(ws::Error::from(straumr_host::stream::over(io::Error::new(
            io::ErrorKind::TimedOut,
            DialError::Unreachable(error.into()),
        ))))
    });
    let mixed = straumr_server::BodyError::Receive(straumr_server::ReceiveError::Io(mixed.into()));
    for text in [
        format!("{refused:?}"),
        format!("{stapled:?}"),
        format!("{read:?}"),
        format!("{mixed:?}"),
    ] {
        assert!(text.contains("...") && text.len() < 4096, "{text}");
    }
}

/// What a connector attached is only shown if its type says that it can be.
#[test]
fn a_foreign_cause_is_shown_if_its_type_makes_the_promise() {
    #[derive(Debug)]
    struct Hidden;
    impl std::fmt::Display for Hidden {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("hidden")
        }
    }
    impl StdError for Hidden {}
    #[derive(Debug)]
    struct Mine;
    impl std::fmt::Display for Mine {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("mine")
        }
    }
    impl straumr_base::QuotesNobody for Mine {}
    impl StdError for Mine {
        straumr_base::quotes_nobody!();
    }
    let shown = |error: ConnectError| {
        [
            format!("{:?}", ws::Error::from(io::Error::other(error.clone()))),
            format!("{:?}", Error::from(error)),
        ]
    };
    for text in shown(ConnectError::new(ConnectReason::Other).with_source(Hidden)) {
        assert!(!text.contains("Hidden"), "{text}");
    }
    for text in shown(ConnectError::new(ConnectReason::Other).with_source(Mine)) {
        assert!(text.contains("Mine"), "{text}");
    }
    for text in shown(ConnectError::new(ConnectReason::Other).with_source(Foreign)) {
        assert!(text.contains("Connect"), "{text}");
    }

    // Also through a crate that knows nothing of the one in between.
    let http = Error::from(ConnectError::new(ConnectReason::Other).with_source(Mine));
    let wrapped = ws::Error::from(io::Error::other(http));
    assert!(format!("{wrapped:?}").contains("Mine"));
    let io = cause::<io::Error>(&wrapped).unwrap();
    assert!(
        io.get_ref()
            .unwrap()
            .downcast_ref::<Error>()
            .unwrap()
            .source()
            .unwrap()
            .is::<Mine>()
    );

    // The errors of a route hold its pattern, which can come from anywhere, and do not show it.
    let mut routes = straumr_server::router::Router::default();
    let refused = routes.try_insert(straumr_http::Method::GET, SECRET, ());
    let body = straumr_server::BodyError::Receive(straumr_server::ReceiveError::Io(
        io::Error::other(refused.unwrap_err()).into(),
    ));
    let shown = format!("{body:?}");
    assert!(
        shown.contains("route") && !shown.contains(SECRET),
        "{shown}"
    );
}

/// The reason is shown by whoever holds the error, and no path by anybody.
#[test]
fn errors_of_installed_roots_read_well() {
    use straumr_pki::{InstalledRootsReason, RootPlan, RootsError, SystemTrustError};
    let scratch = straumr_test_base::Scratch::new("installed-errors");
    let directory = scratch.path().join(SECRET);
    std::fs::create_dir(&directory).unwrap();
    let missing = directory.join("missing");
    let file = directory.join("roots.pem");
    std::fs::write(&file, "nothing").unwrap();
    for (path, reason) in [(&missing, "NotFound"), (&file, "NoCertificate")] {
        let plan = RootPlan::with_overrides(Some(path), Some(&[])).unwrap();
        let error = plan.load(&mut RootCertStore::new()).unwrap_err();
        let stopped = matches!(error.reason(), InstalledRootsReason::Stopped(_));
        assert_eq!(stopped, path == &missing);
        assert_eq!(error.report().skipped()[0].path, *path);
        reads_well(&error);
        reads_well(&RootsError::from(error.clone()));
        reads_well(&SystemTrustError::from(error.clone()));
        let held = io::Error::from(error.clone());
        assert_eq!(held.kind(), error.kind());
        assert!(held.get_ref().unwrap().is::<RootsError>());
        reads_well(&held);
        let system = io::Error::from(SystemTrustError::from(error.clone()));
        assert!(system.get_ref().unwrap().is::<RootsError>());
        let holder =
            straumr_server::BodyError::Receive(straumr_server::ReceiveError::Io(held.into()));
        for shown in [format!("{error:?}"), format!("{holder:?}")] {
            assert!(shown.contains(reason), "{shown}");
            assert!(!shown.contains(SECRET), "{shown}");
        }
    }
}

#[test]
fn process_and_identity_errors_read_well() {
    for program_choice in [
        straumr_sftp::ProgramChoice::Configured,
        straumr_sftp::ProgramChoice::DefaultSsh,
    ] {
        reads_well(&straumr_sftp::Error::Spawn {
            session: None,
            program_choice,
            source: io::ErrorKind::PermissionDenied.into(),
        });
    }
    let input = format!("-----BEGIN CERTIFICATE-----{SECRET}");
    let error = Identity::from_pem(&input, "").err().unwrap();
    reads_well(&error);
    reads_well(&io::Error::from(error));
}

/// The identity says which part of it is at fault, and the reader of the key why.
#[test]
fn an_unusable_private_key_keeps_its_cause() {
    use straumr_crypto::{algorithm_oid, der, keys::PrivateKeyError as KeyError};
    use straumr_tls::tls::IdentityError;
    let encrypted = straumr_test_base::pem::P256_ENCRYPTED;
    let damaged = der::pem_encode(
        straumr_crypto::der::PemLabel::PrivateKey,
        &[0x30, 5, 2, 1, 0],
    );
    // The algorithm has parameters, which neither of these may have.
    let [mldsa, x25519] = [algorithm_oid::ID_ML_DSA_44, algorithm_oid::ID_X25519].map(|oid| {
        let fields = [
            der::encode_integer(&[0]),
            der::algorithm_identifier(oid, straumr_crypto::der::Parameters::Null),
            der::encode_octet_string(&[]),
        ];
        der::pem_encode(
            straumr_crypto::der::PemLabel::PrivateKey,
            &der::encode_sequence(&fields.concat()),
        )
    });
    // And that of this one has none, where the curve has to be.
    let ec = [
        der::encode_integer(&[0]),
        der::algorithm_identifier(
            algorithm_oid::EC_PUBLIC_KEY,
            straumr_crypto::der::Parameters::Absent,
        ),
        der::encode_octet_string(&[]),
    ];
    let ec = der::pem_encode(
        straumr_crypto::der::PemLabel::PrivateKey,
        &der::encode_sequence(&ec.concat()),
    );
    let truncated = |position| {
        KeyError::Der(der::Error::At {
            position,
            expected: Some(der::tag::SEQUENCE),
            fault: der::Fault::Truncated,
        })
    };
    let trailing = |position| {
        KeyError::Der(der::Error::At {
            position,
            expected: None,
            fault: der::Fault::TrailingData,
        })
    };
    // Parameters follow the outer header, version, algorithm header and OID.
    // The OID bodies start at byte 9 and occupy 9, 3 and 7 bytes respectively.
    for (pem, expected) in [
        (encrypted, KeyError::PasswordRequired),
        (&damaged, truncated(0)),
        (&mldsa, trailing(18)),
        (&x25519, trailing(12)),
        (&ec, truncated(16)),
    ] {
        let error = Identity::from_pem("", pem).err().unwrap();
        reads_well(&error);
        assert_eq!(error, IdentityError::PrivateKey(expected));
        let reason = error.source().unwrap();
        assert_eq!(reason.downcast_ref(), Some(&expected));
        let below: Vec<_> =
            std::iter::successors(reason.source(), |&cause| cause.source()).collect();
        match (expected, &below[..]) {
            (KeyError::PasswordRequired, []) => {}
            (KeyError::Der(cause), [root]) => assert_eq!(root.downcast_ref(), Some(&cause)),
            _ => panic!("{expected:?}: {below:?}"),
        }
    }
}

#[test]
fn websocket_opening_errors_read_well() {
    let rule = HttpRule::BareLf;
    reads_well(&ws::RequestRefusal::HttpHead(rule));
    reads_well(&ws::ResponseRejected::HttpHead(rule));
    let entropy = straumr_base::entropy::EntropyError::Unavailable;
    reads_well(&ws::SendRefusal::RandomUnavailable(entropy));
    reads_well(&ws::WsError::ReplyMaskUnavailable(entropy));
    reads_well(&straumr_sftp::Error::RandomUnavailable(entropy));
}

#[test]
fn an_alert_reads_well() {
    let alert = TlsError::AlertReceived(straumr_tls::tls::AlertDescription::BadCertificate);
    reads_well(&alert);
    let stream = io::Error::new(io::ErrorKind::InvalidData, alert);
    reads_well(&ws::Error::from(stream));
}

/// Every crate has the one printer, and what it prints is every link and nothing else.
#[test]
fn a_printed_chain_has_every_cause() {
    let secret = || io::Error::other(SECRET);
    let policy = TlsPolicy::custom(move |_, _| Err(secret()));
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(Direct(policy))),
        ..Config::default()
    })
    .unwrap();
    let request = Request::get("https://origin.test/").build().unwrap();
    let error = client.send(request).err().unwrap();
    let mut links = Vec::new();
    let mut next: Option<&(dyn StdError + 'static)> = Some(&error);
    while let Some(link) = next {
        links.push(link.to_string());
        next = link.source();
    }
    let text = straumr_http::WithCauses(&error).to_string();
    assert_eq!(text, links.join(": "));
    // The last word is the factory's, and only the chain has it.
    assert!(links.len() > 1 && text.ends_with(SECRET), "{text}");
    assert!(!error.to_string().contains(SECRET));

    let printer: straumr_http::WithCauses<&Error> = straumr_base::WithCauses(&error);
    let printer: straumr_http_core::WithCauses<&Error> = printer;
    let printer: straumr_crypto::WithCauses<&Error> = printer;
    let printer: straumr_tls::WithCauses<&Error> = printer;
    let printer: straumr_proxy::WithCauses<&Error> = printer;
    let printer: straumr_server::WithCauses<&Error> = printer;
    let printer: straumr_sftp::WithCauses<&Error> = printer;
    let printer: ws::WithCauses<&Error> = printer;
    assert_eq!(printer.to_string(), text);

    // The payload of an `io::Error` is no link of its own.
    let ended = straumr_host::stream::over(io::Error::new(io::ErrorKind::TimedOut, "silence"));
    let text = straumr_base::WithCauses(&ended).to_string();
    assert_eq!(text.matches("silence").count(), 1, "{text}");

    let entropy =
        ws::SendRefusal::RandomUnavailable(straumr_base::entropy::EntropyError::Unavailable);
    let text = ws::WithCauses(&entropy).to_string();
    assert_eq!(
        text,
        format!(
            "{entropy}: {}",
            straumr_base::entropy::EntropyError::Unavailable
        )
    );
}

fn cause<'a, T: StdError + 'static>(error: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    let mut next = Some(error);
    while let Some(cause) = next {
        if let Some(found) = cause.downcast_ref() {
            return Some(found);
        }
        next = cause.source();
    }
    None
}

/// No I/O error made of a failure asks a reader to go on.
fn is_final(error: Error) {
    let kind = io::Error::from(error).kind();
    let goes_on = [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::TimedOut,
        io::ErrorKind::Interrupted,
    ];
    assert!(!goes_on.contains(&kind), "{kind:?}");
}

#[test]
fn a_refused_connection() {
    let closed = ClosedPort::new();
    let trust = TlsPolicy::default;
    let origin = format!("http://{}", closed.address());
    for way in Way::ALL {
        let connector = way.connector(trust(), closed.address());
        let url = match way {
            Way::Direct | Way::Unproxied | Way::Socks => origin.as_str(),
            Way::Tunnel | Way::Forward => "http://origin.test",
        };
        let (failure, dialled) = failures(&connector, url);
        assert_eq!(failure.kind(), ErrorKind::Connect, "{way}");
        assert_eq!(failure.connect_stage(), Some(ConnectStage::Dial), "{way}");
        assert_eq!(failure.dispatch(), Some(Dispatch::NotSent), "{way}");
        assert!(failure.unprocessed() && !failure.is_timeout(), "{way}");
        assert_eq!(failure.connection_reused(), None, "{way}");
        let ws::DialError::Connect(inner) = &dialled else {
            panic!("{way} {dialled:?}");
        };
        assert_eq!(ErrorKind::from(inner.kind()), failure.kind(), "{way}");
        assert_eq!(Some(inner.stage().into()), failure.connect_stage(), "{way}");
        for error in [&failure as &(dyn StdError + 'static), &dialled] {
            let dial = cause::<DialError>(error).unwrap();
            assert!(matches!(dial, DialError::Unreachable(_)), "{way} {dial:?}");
            let system = cause::<io::Error>(error).unwrap();
            assert_eq!(system.kind(), io::ErrorKind::ConnectionRefused, "{way}");
        }
        is_final(failure);
    }
}

#[test]
fn a_certificate_that_is_not_trusted() {
    let acceptor = Acceptor::new(straumr_test_tls::server_identity!(&["localhost"])).unwrap();
    let (origin, server) = serve(2 * Way::ALL.len(), move |socket| {
        drop(acceptor.accept(socket.into_timed().into_inner().unwrap(), patience()));
        Ok(())
    });
    let mut roots = RootCertStore::new();
    let other = straumr_test_tls::server_identity!(&["localhost"]);
    roots.add_pem(&other.certificate_pem()).unwrap();
    let policy = || TlsPolicy::with_trust(Trust::roots(roots.clone()).unwrap());
    let url = format!("https://localhost:{}", origin.port());
    for way in Way::ALL {
        let tunnels = way.tunnel(origin, 2);
        let connector = way.connector(policy(), tunnels.as_ref().map_or(origin, |pair| pair.0));
        let (failure, dialled) = failures(&connector, &url);
        assert_eq!(failure.kind(), ErrorKind::OriginCertificate, "{way}");
        assert_eq!(failure.connect_stage(), Some(ConnectStage::Tls), "{way}");
        assert_eq!(failure.dispatch(), Some(Dispatch::NotSent), "{way}");
        assert!(failure.unprocessed(), "{way}");
        assert!(
            matches!(&dialled, ws::DialError::Certificate(e)
                if ErrorKind::from(e.kind()) == failure.kind() && Some(e.stage().into())==failure.connect_stage()),
            "{way} {dialled:?}"
        );
        for tls in [failure.tls(), dialled.tls()] {
            let (peer, tls) = tls.unwrap();
            assert_eq!(peer, TlsPeer::Origin, "{way}");
            let reason = tls.certificate().unwrap().reason();
            assert_eq!(*reason, CertificateReason::SelfSigned, "{way}");
        }
        // What the accessor says is the cause as well.
        for (error, known) in [
            (&failure as &(dyn StdError + 'static), failure.tls()),
            (&dialled, dialled.tls()),
        ] {
            let stream = cause::<io::Error>(error).unwrap();
            let tls = TlsError::of(stream).unwrap();
            reads_well(tls);
            assert_eq!(Some(tls), known.map(|(_, tls)| tls), "{way}");
        }
        assert_eq!(dialled.tls(), failure.tls(), "{way}");
        is_final(failure);
        if let Some((_, task)) = tunnels {
            task.finish().unwrap();
        }
    }
    server.finish().unwrap();
}

#[test]
fn an_answer_that_does_not_come() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&lines);
    let (origin, server) = serve(2 * Way::ALL.len(), move |mut socket| {
        let head = read_head(&mut socket);
        let line = head.lines().next().unwrap().to_owned();
        log.lock().unwrap().push(line);
        Ok(())
    });
    let url = format!("http://localhost:{}", origin.port());
    for way in Way::ALL {
        let tunnels = if way == Way::Forward {
            None
        } else {
            way.tunnel(origin, 2)
        };
        let connector = way.connector(
            TlsPolicy::default(),
            tunnels.as_ref().map_or(origin, |pair| pair.0),
        );
        let (failure, dialled) = failures(&connector, &url);
        assert_eq!(failure.kind(), ErrorKind::Truncated, "{way}");
        assert_eq!(failure.connect_stage(), None, "{way}");
        // All of it went out, and nobody knows what became of it.
        assert_eq!(failure.dispatch(), Some(Dispatch::Sent), "{way}");
        assert!(!failure.unprocessed(), "{way}");
        assert_eq!(failure.connection_reused(), Some(false), "{way}");
        assert_eq!(failure.tls(), None, "{way}");
        let eof = cause::<HttpRule>(&failure);
        assert_eq!(eof, Some(&HttpRule::UnexpectedEof), "{way} {failure:?}");
        let observed = std::mem::take(&mut *lines.lock().unwrap());
        if way == Way::Forward {
            let asked = [
                format!("GET {url}/{SECRET} HTTP/1.1"),
                format!("CONNECT {} HTTP/1.1", &url["http://".len()..]),
            ];
            assert_eq!(observed, asked);
            let closed = cause::<straumr_proxy::HandshakeError>(&dialled);
            assert!(
                matches!(&dialled, ws::DialError::Connector(_))
                    && matches!(closed, Some(straumr_proxy::HandshakeError::Closed)),
                "{dialled:?}"
            );
        } else {
            assert_eq!(
                observed,
                vec![format!("GET /{SECRET} HTTP/1.1"); 2],
                "{way}"
            );
            assert!(
                matches!(&dialled, ws::DialError::Io(_,e)
                    if e.truncated()),
                "{way} {dialled:?}"
            );
        }
        is_final(failure);
        if let Some((_, task)) = tunnels {
            task.finish().unwrap();
        }
    }
    server.finish().unwrap();
}

/// The proxy says the same either way, and it is one event with one kind. Only the
/// evidence tells that it had the request itself in one case, and a `CONNECT` in the
/// other.
#[test]
fn connect_refusals_reach_the_client_with_the_proxy_cause() {
    use std::io::Write as _;
    use straumr_http::StatusCode;
    for (status, kind) in [
        (407, ErrorKind::ProxyAuthenticationRequired),
        (403, ErrorKind::ProxyRefused(StatusCode::FORBIDDEN)),
    ] {
        let (addr, peer) = serve(1, move |mut socket| {
            let request = straumr_test_host::read_head(&mut socket);
            assert!(request.starts_with("CONNECT example.invalid:443 HTTP/1.1\r\n"));
            socket.write_all(format!("HTTP/1.1 {status} Refused\r\nProxy-Authenticate: Basic realm=test\r\nContent-Length: 0\r\n\r\n").as_bytes())
        });
        let connector = Way::Tunnel.connector(TlsPolicy::default(), addr);
        let client = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(connector),
            total_timeout: straumr_base::time::Timeout::After(patience()),
            ..Config::default()
        })
        .unwrap();
        let error = client
            .send(Request::get("https://example.invalid/").build().unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        let source = error
            .source()
            .unwrap()
            .downcast_ref::<straumr_proxy::ConnectError>()
            .unwrap();
        match source.route_error().unwrap() {
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired,
            ) => assert_eq!(status, 407),
            straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Refused {
                status: code,
            }) => assert_eq!(code.as_u16(), status),
            other => panic!("unexpected proxy cause {other:?}"),
        }
        peer.finish().unwrap();
    }
}

#[test]
fn a_proxy_that_wants_a_login() {
    use std::io::Write;
    for forward in [false, true] {
        let (proxy, peer) = serve(1, |mut socket| {
            read_head(&mut socket);
            socket.write_all(
                b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=\"r\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
        });
        let way = if forward { Way::Forward } else { Way::Tunnel };
        let connector = way.connector(TlsPolicy::default(), proxy);
        let client = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(connector),
            total_timeout: straumr_base::time::Timeout::After(patience()),
            ..Config::default()
        })
        .unwrap();
        let url = format!("http://origin.test/{SECRET}");
        let request = Request::builder(straumr_http::Method::POST, &url)
            .build()
            .unwrap();
        let failure = client.send(request).err().unwrap();
        reads_well(&failure);
        assert_eq!(
            failure.kind(),
            ErrorKind::ProxyAuthenticationRequired,
            "{way}"
        );
        assert!(
            matches!(
                cause(&failure),
                Some(straumr_proxy::HandshakeError::AuthenticationRequired)
            ),
            "{way} {failure:?}"
        );
        let (dispatch, stage, reused) = if forward {
            (Dispatch::Sent, None, Some(false))
        } else {
            (Dispatch::NotSent, Some(ConnectStage::Connector), None)
        };
        assert_eq!(failure.dispatch(), Some(dispatch), "{way}");
        assert_eq!(failure.connect_stage(), stage, "{way}");
        assert_eq!(failure.connection_reused(), reused, "{way}");
        assert_eq!(failure.unprocessed(), !forward, "{way}");
        is_final(failure);
        peer.finish().unwrap();
    }
}

/// What a factory says is somebody else's text. It is the cause, and nobody else's
/// message or `Debug` has it.
#[test]
fn a_tls_policy_that_cannot_be_used() {
    let policy = || TlsPolicy::custom(|_, _| Err(io::Error::other(SECRET)));
    let closed = ClosedPort::new();
    for way in Way::ALL {
        let connector = way.connector(policy(), closed.address());
        let client = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(Arc::clone(&connector)),
            ..Config::default()
        })
        .unwrap();
        let request = Request::get("https://origin.test/").build().unwrap();
        let failure = client.send(request).err().unwrap();
        let dialer = ws::Dialer::new().with_connector(connector);
        let handshake = ws::ClientHandshake::template();
        let dialled = ws::blocking::dial("wss://origin.test/", &handshake, &dialer);
        let dialled = dialled.err().unwrap().reason;
        // Not a failed dial, though nobody could have been reached.
        assert_eq!(failure.kind(), ErrorKind::TlsSetup, "{way}");
        assert!(failure.unprocessed(), "{way}");
        assert!(
            matches!(&dialled, ws::DialError::TlsSetup(e)
                if ErrorKind::from(e.kind()) == failure.kind() && Some(e.stage().into())==failure.connect_stage()),
            "{way} {dialled:?}"
        );
        for error in [&failure as &(dyn StdError + 'static), &dialled] {
            let mut next = error;
            while !next.is::<io::Error>() {
                let shown = format!("{next} {next:?} {next:#?}");
                assert!(!shown.contains(SECRET), "{way} {shown}");
                next = next.source().expect("the factory's error");
            }
            assert_eq!(next.to_string(), SECRET, "{way}");
        }
    }
}
