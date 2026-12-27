//! One event has one name, one cause and the same evidence, whichever crate and
//! whichever connector it comes through.
use std::{
    error::Error as StdError,
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use straumr_http::{
    BlockingClient, Config, ConnectStage, Direct, Dispatch, Error, ErrorKind, Request, TlsPeer,
    TlsPolicy, socket::DialError,
};
use straumr_http_core::PeerError;
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver};
use straumr_server::tls::{Acceptor, Identity};
use straumr_test_support::ClosedPort;
use straumr_tls::tls::{CertificateReason, Error as TlsError, RootCertStore, Trust};
use straumr_ws as ws;

mod common;
use common::{LIMIT, serve, tunnel};
/// In the path of every URL, and so in no message and no `Debug`.
const SECRET: &str = "hunter2";

/// An error goes to whoever reports it, on whatever thread.
#[test]
fn every_public_error_can_be_sent_and_shared() {
    const fn error<T: StdError + Send + Sync + 'static>() {}
    error::<straumr_base::SaidByPeer>();

    error::<straumr_http_core::HeaderMapError>();
    error::<straumr_http_core::InvalidLimit>();
    error::<straumr_http_core::OverLimit>();
    error::<straumr_http_core::ParseError>();
    error::<straumr_http_core::PeerError>();
    error::<straumr_http_core::UsageError>();
    error::<straumr_http_core::h2::FrameError>();
    error::<straumr_http_core::h2::HpackError>();
    error::<straumr_http_core::h2::conn::ConnError>();
    error::<straumr_http_core::h2::conn::Malformed>();
    error::<straumr_http_core::h2::conn::PeerGoAway>();
    error::<straumr_http_core::h2::conn::Rejection>();
    error::<straumr_http_core::h2::conn::ResetCause>();
    error::<straumr_http_core::h2::conn::StreamError>();
    error::<straumr_http_core::h2::conn::SendError>();

    error::<Error>();
    error::<DialError>();
    error::<straumr_http::BodyMismatch>();
    error::<straumr_http::DecodeError>();
    error::<straumr_http::InvalidJson>();
    error::<straumr_http::InvalidRequest>();
    error::<straumr_http::InvalidSetting>();
    error::<straumr_http::ReservedHeader>();
    error::<straumr_http::ResumeError>();
    error::<straumr_http::tls::PolicyBesideFactory>();
    error::<straumr_http::tls::UnofferedProtocol>();
    error::<straumr_http::tls::WrongServerName>();

    error::<straumr_proxy::ConfigError>();
    error::<straumr_proxy::Error>();
    error::<straumr_proxy::ConnectError>();
    error::<straumr_proxy::LoginError>();
    error::<straumr_proxy::PacFailureCause>();
    #[cfg(windows)]
    error::<straumr_proxy::SspiFailure>();

    error::<straumr_server::BodyError>();
    error::<straumr_server::Cancelled>();
    error::<straumr_server::ConnectionError>();
    error::<straumr_server::ContentError>();
    error::<straumr_server::HandoffRefused>();
    error::<straumr_server::InvalidSetting>();
    error::<straumr_server::ListenerError>();
    error::<straumr_server::Http2Error>();
    error::<straumr_server::blocking::BufferedFinalRequired>();
    error::<straumr_server::tls::IdentityError>();
    error::<straumr_server::tls::ReplaceError>();
    error::<straumr_server::router::MountError>();
    error::<straumr_server::router::RouteError>();
    error::<straumr_server::web::NoPlace>();
    error::<straumr_server::web::NoValue>();
    error::<straumr_server::web::NoWorker>();
    error::<straumr_server::web::Refusal>();
    error::<straumr_server::web::extract::PathError>();
    error::<straumr_server::web::forwarded::WalkError>();

    error::<straumr_sftp::Error>();
    error::<straumr_sftp::InvalidConfig>();

    error::<TlsError>();
    error::<CertificateReason>();
    error::<straumr_tls::ExtraRootError>();
    error::<straumr_tls::InvalidFingerprint>();
    error::<straumr_tls::PlatformError>();
    error::<straumr_tls::RootsError>();
    error::<straumr_tls::SkipReason>();
    error::<straumr_tls::VerifierLimit>();
    error::<straumr_crypto::der::Error>();
    error::<straumr_crypto::der::PemError>();
    error::<straumr_tls::PemRootsError>();
    error::<straumr_crypto::der::InvalidOidArcs>();
    error::<straumr_crypto::der::pkcs8::pbes2::Error>();
    error::<straumr_crypto::ec::Error>();
    error::<straumr_crypto::ec::x25519::X25519Error>();
    error::<straumr_crypto::kdf::HkdfError>();
    error::<straumr_crypto::kdf::Pbkdf2Error>();
    error::<straumr_crypto::keys::PrivateKeyError>();
    error::<straumr_crypto::keys::PssParamsError>();
    error::<straumr_crypto::keys::PublicKeyError>();
    error::<straumr_crypto::mldsa::Error>();
    error::<straumr_crypto::mlkem::KeyValidationError>();
    error::<straumr_crypto::rng::RngError>();
    error::<straumr_crypto::rsa::Error>();
    error::<straumr_tls::tls::CertificateError>();
    error::<straumr_tls::tls::ConfigError>();
    error::<straumr_tls::tls::OcspRefusal>();
    error::<straumr_tls::tls::StoreError>();
    error::<straumr_tls::tls::VerifierError>();
    error::<straumr_tls::tls::VerifierUnavailable>();
    error::<straumr_tls::tls::SignerFailure>();
    error::<straumr_tls::x509::CrlError>();
    error::<straumr_tls::x509::CtLogError>();
    error::<straumr_tls::x509::Error>();
    error::<straumr_tls::x509::OcspError>();
    error::<straumr_tls::x509::ocsp::OcspCheckError>();

    error::<ws::ConfigError>();
    error::<ws::DialError>();
    error::<ws::Error>();
    error::<ws::HeadReadError<ws::RequestRefusal>>();
    error::<ws::HeadReadError<ws::ResponseRejected>>();
    error::<ws::InvalidLimit>();
    error::<ws::RequestRefusal>();
    error::<ws::ResponseRejected>();
    error::<ws::UrlError>();
    error::<ws::WsError>();
}

/// Up to the empty line, or to the end of the stream.
fn head(stream: &mut impl Read) -> Vec<u8> {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    head
}
#[test]
fn the_test_tunnel_checks_its_destination_and_returns_the_failure() {
    use std::io::Write;
    let closed = ClosedPort::new();
    let (address, task) = tunnel(closed.address(), 1);
    let mut client = straumr_test_support::Peer::connect(address, LIMIT);
    client
        .write_all(b"CONNECT localhost:0 HTTP/1.1\r\n\r\n")
        .unwrap();
    let error = task.join().unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// How the connections are made.
fn direct(tls: TlsPolicy) -> (&'static str, Arc<dyn straumr_http::Connector>) {
    ("direct", Arc::new(Direct(tls)))
}
fn unproxied(tls: TlsPolicy) -> (&'static str, Arc<dyn straumr_http::Connector>) {
    let routes = ProxyConnector::new(Resolver::direct()).with_origin_tls(tls);
    ("no proxy", Arc::new(HttpConnector::new(routes)))
}
fn through(
    proxy: SocketAddr,
    tls: TlsPolicy,
    forward: bool,
) -> (&'static str, Arc<dyn straumr_http::Connector>) {
    let resolver = Resolver::explicit(&ProxyConfig {
        all: format!("http://{proxy}").into(),
        ..ProxyConfig::default()
    })
    .unwrap();
    let connector = HttpConnector::new(ProxyConnector::new(resolver).with_origin_tls(tls));
    if forward {
        ("forwarded", Arc::new(connector.forward_http()))
    } else {
        ("tunnel", Arc::new(connector))
    }
}

/// The failure of a request, and that of a WebSocket to the same place.
fn failures(connector: &Arc<dyn straumr_http::Connector>, http: &str) -> (Error, ws::DialError) {
    let client = BlockingClient::new(Config {
        connector: Arc::clone(connector),
        total_timeout: LIMIT,
        ..Config::default()
    });
    let request = Request::get(&format!("{http}/{SECRET}")).unwrap();
    let failure = client.send(request).err().unwrap();
    let dialer = ws::Dialer::new()
        .with_timeout(LIMIT)
        .with_connector(Arc::clone(connector));
    let url = format!("{}/{SECRET}", http.replacen("http", "ws", 1));
    let handshake = ws::ClientHandshake::template();
    let dialled = ws::blocking::dial(&url, &handshake, &dialer).err().unwrap();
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

/// The `Debug` of the errors that anybody can put an I/O error into, in both forms, for one that
/// holds this.
fn debugs(make: &dyn Fn() -> io::Error) -> Vec<(&'static str, String)> {
    use straumr_tls::{RootSetting, RootsError, SkipReason};
    let shared = || Arc::new(make());
    let errors: Vec<(&str, Box<dyn std::fmt::Debug>)> = vec![
        (
            "time",
            Box::new(straumr_time::over(io::Error::new(
                io::ErrorKind::TimedOut,
                make(),
            ))),
        ),
        ("skipped", Box::new(SkipReason::Io(shared()))),
        (
            "unreadable",
            Box::new(RootsError::Unreadable {
                setting: RootSetting::File,
                source: shared(),
            }),
        ),
        (
            "unusable",
            Box::new(RootsError::Unusable(Some(SkipReason::Io(shared())))),
        ),
        ("dial", Box::new(DialError::Unreachable(make()))),
        (
            "http",
            Box::new(Error::with_source(ErrorKind::Connect, make())),
        ),
        (
            "http dial",
            Box::new(Error::with_source(
                ErrorKind::Connect,
                DialError::Unreachable(make()),
            )),
        ),
        ("proxy", Box::new(straumr_proxy::Error::Io(make()))),
        ("ws", Box::new(ws::Error::from(make()))),
        ("server", Box::new(straumr_server::BodyError::Io(shared()))),
        (
            "server worker",
            Box::new(straumr_server::web::NoWorker::NoThread(shared())),
        ),
        (
            "server place",
            Box::new(straumr_server::web::NoPlace::NoThread(shared())),
        ),
        (
            "server configuration",
            Box::new(straumr_server::tls::ReplaceError::Invalid(make())),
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
                default_program: true,
                source: make().into(),
            }),
        ),
    ];
    let both = |(name, error): (_, Box<dyn std::fmt::Debug>)| {
        [(name, format!("{error:?}")), (name, format!("{error:#?}"))]
    };
    errors.into_iter().flat_map(both).collect()
}

/// One rule for all: what somebody else wrote is not there, at any depth, and that it is there
/// can be seen. What the system said is shown, and so is what a crate below has said itself.
#[test]
fn no_debug_asks_a_foreign_error_and_every_one_shows_our_own() {
    let foreign = || io::Error::new(io::ErrorKind::NotFound, Foreign);
    let layers: [&dyn Fn() -> io::Error; 5] = [
        &foreign,
        &|| io::Error::other(foreign()),
        &|| io::Error::other(Arc::new(foreign())),
        &|| io::Error::other(straumr_time::over(foreign())),
        &|| straumr_time::over(io::Error::new(io::ErrorKind::TimedOut, foreign())),
    ];
    for make in layers {
        for (name, shown) in debugs(make) {
            assert!(shown.contains("NotFound"), "{name}: {shown}");
        }
    }
    let system = io::Error::from_raw_os_error(2);
    let (code, text) = (format!("{system:?}"), "code: 2");
    assert!(code.contains(text));
    for (name, shown) in debugs(&|| io::Error::from_raw_os_error(2)) {
        assert!(shown.contains(text), "{name}: {shown}");
    }
    // Of the crates that these are made on top of, every one knows the errors.
    for (name, shown) in debugs(&|| straumr_time::over(io::ErrorKind::TimedOut.into())) {
        assert!(shown.contains("Over"), "{name}: {shown}");
    }
    for (name, shown) in debugs(&|| io::Error::other(TlsError::BadRecordMac)) {
        // These two are not made on top of TLS.
        let without = ["time", "sftp"].contains(&name);
        assert_eq!(shown.contains("BadRecordMac"), !without, "{name}: {shown}");
    }
}

/// What a connector attached is only shown if it says that it can be.
#[test]
fn a_foreign_cause_is_shown_if_somebody_vouches_for_it() {
    #[derive(Debug)]
    struct Mine;
    impl std::fmt::Display for Mine {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("mine")
        }
    }
    impl StdError for Mine {}
    let shown = |error: Error| format!("{:?}", ws::Error::from(io::Error::other(error)));
    assert!(!shown(Error::with_source(ErrorKind::Connect, Mine)).contains("Mine"));
    assert!(shown(Error::with_plain_source(ErrorKind::Connect, Mine)).contains("Mine"));
    assert!(shown(Error::with_source(ErrorKind::Connect, Foreign)).contains("Connect"));

    // The errors of a route quote its pattern, which can come from anywhere.
    let mut routes = straumr_server::router::Router::default();
    let refused = routes.try_insert(straumr_http::Method::GET, SECRET, ());
    let body = straumr_server::BodyError::Io(Arc::new(io::Error::other(refused.unwrap_err())));
    assert!(!format!("{body:?}").contains(SECRET));
}

#[test]
fn process_and_identity_errors_read_well() {
    for default_program in [false, true] {
        reads_well(&straumr_sftp::Error::Spawn {
            default_program,
            source: io::ErrorKind::PermissionDenied.into(),
        });
    }
    let input = format!("-----BEGIN CERTIFICATE-----{SECRET}");
    let error = Identity::from_pem(&input, "").err().unwrap();
    reads_well(straumr_server::tls::IdentityError::of(&error).unwrap());
}

/// The server says which part of an identity is at fault, and the reader of the key why.
#[test]
fn an_unusable_private_key_keeps_its_cause() {
    use straumr_crypto::ec::x25519::X25519Error;
    use straumr_crypto::{algorithm_oid, der, ec, keys::PrivateKeyError as KeyError, mldsa};
    use straumr_server::tls::{IdentityError, IdentityField};
    let encrypted = include_str!("../../straumr-crypto/testdata/p256_pkcs8_openssl_default.pem");
    let damaged = der::pem_encode("PRIVATE KEY", &[0x30, 5, 2, 1, 0]);
    // The algorithm has parameters, which neither of these may have.
    let [mldsa, x25519] = [algorithm_oid::ID_ML_DSA_44, algorithm_oid::ID_X25519].map(|oid| {
        let fields = [
            der::encode_integer(&[0]),
            der::algorithm_identifier(oid, true),
            der::encode_octet_string(&[]),
        ];
        der::pem_encode("PRIVATE KEY", &der::encode_sequence(&fields.concat()))
    });
    // And that of this one has none, where the curve has to be.
    let ec = [
        der::encode_integer(&[0]),
        der::algorithm_identifier(algorithm_oid::EC_PUBLIC_KEY, false),
        der::encode_octet_string(&[]),
    ];
    let ec = der::pem_encode("PRIVATE KEY", &der::encode_sequence(&ec.concat()));
    let trailing = der::Error::TrailingData;
    for (pem, expected) in [
        (encrypted, KeyError::PasswordRequired),
        (&damaged, KeyError::Der(der::Error::Truncated)),
        (&mldsa, KeyError::MlDsa(mldsa::Error::Der(trailing))),
        (&x25519, KeyError::X25519(X25519Error::Der(trailing))),
        (&ec, KeyError::Ec(ec::Error::Der(der::Error::Truncated))),
    ] {
        let error = Identity::from_pem("", pem).err().unwrap();
        let error = IdentityError::of(&error).unwrap();
        reads_well(error);
        assert_eq!(error.field(), IdentityField::PrivateKey);
        let reason = error.source().unwrap();
        assert_eq!(reason.downcast_ref(), Some(&expected));
        let below: Vec<_> =
            std::iter::successors(reason.source(), |&cause| cause.source()).collect();
        match (expected, &below[..]) {
            (KeyError::PasswordRequired, []) => {}
            (KeyError::Der(cause), [root]) => assert_eq!(root.downcast_ref(), Some(&cause)),
            (KeyError::MlDsa(cause), [key, root]) => {
                assert_eq!(key.downcast_ref(), Some(&cause));
                assert_eq!(root.downcast_ref(), Some(&trailing));
            }
            (KeyError::X25519(cause), [key, root]) => {
                assert_eq!(key.downcast_ref(), Some(&cause));
                assert_eq!(root.downcast_ref(), Some(&trailing));
            }
            (KeyError::Ec(cause), [key, root]) => {
                assert_eq!(key.downcast_ref(), Some(&cause));
                assert_eq!(root.downcast_ref(), Some(&der::Error::Truncated));
            }
            _ => panic!("{expected:?}: {below:?}"),
        }
    }
}

#[test]
fn websocket_opening_errors_read_well() {
    let rule = PeerError::BareLf;
    reads_well(&ws::RequestRefusal::HttpHead(rule));
    reads_well(&ws::ResponseRejected::HttpHead(rule));
    let entropy = straumr_crypto::rng::RngError::Unavailable;
    reads_well(&ws::WsError::RandomUnavailable(entropy));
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
    let client = BlockingClient::new(Config {
        connector: Arc::new(Direct(policy)),
        ..Config::default()
    });
    let request = Request::get("https://origin.test/").unwrap();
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
    let ended = straumr_time::over(io::Error::new(io::ErrorKind::TimedOut, "silence"));
    let text = straumr_base::WithCauses(&ended).to_string();
    assert_eq!(text.matches("silence").count(), 1, "{text}");

    let entropy = ws::WsError::RandomUnavailable(straumr_crypto::rng::RngError::Unavailable);
    let text = ws::WithCauses(&entropy).to_string();
    assert_eq!(
        text,
        format!("{entropy}: {}", straumr_crypto::rng::RngError::Unavailable)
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
    let dead = (
        "http://origin.test".to_owned(),
        through(closed.address(), trust(), false),
    );
    for (url, (way, connector)) in [
        (origin.clone(), direct(trust())),
        (origin, unproxied(trust())),
        // The proxy refuses here, and so it is one of the same kind.
        dead,
    ] {
        let (failure, dialled) = failures(&connector, &url);
        assert_eq!(failure.kind(), ErrorKind::Connect, "{way}");
        assert_eq!(failure.connect_stage(), Some(ConnectStage::Dial), "{way}");
        assert_eq!(failure.dispatch(), Some(Dispatch::NotSent), "{way}");
        assert!(failure.unprocessed() && !failure.is_timeout(), "{way}");
        assert_eq!(failure.connection_reused(), None, "{way}");
        let ws::DialError::Connect(inner) = &dialled else {
            panic!("{way} {dialled:?}");
        };
        assert_eq!(inner.kind(), failure.kind(), "{way}");
        assert_eq!(inner.connect_stage(), failure.connect_stage(), "{way}");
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
    let acceptor = Acceptor::new(Identity::self_signed(&["localhost"]).unwrap()).unwrap();
    let (origin, server) = serve(6, move |socket| {
        drop(acceptor.accept(socket, LIMIT));
        Ok(())
    });
    let mut roots = RootCertStore::new();
    let other = Identity::self_signed(&["localhost"]).unwrap();
    roots.add_pem(&other.certificate_pem()).unwrap();
    let policy = || TlsPolicy::with_trust(Trust::roots(roots.clone()).unwrap());
    let url = format!("https://localhost:{}", origin.port());
    let (proxy, tunnels) = tunnel(origin, 2);
    for (way, connector) in [
        direct(policy()),
        unproxied(policy()),
        through(proxy, policy(), false),
    ] {
        let (failure, dialled) = failures(&connector, &url);
        assert_eq!(failure.kind(), ErrorKind::OriginCertificate, "{way}");
        assert_eq!(failure.connect_stage(), Some(ConnectStage::Tls), "{way}");
        assert_eq!(failure.dispatch(), Some(Dispatch::NotSent), "{way}");
        assert!(failure.unprocessed(), "{way}");
        assert!(
            matches!(&dialled, ws::DialError::Certificate(e)
                if e.kind() == failure.kind() && e.connect_stage() == failure.connect_stage()),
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
    }
    tunnels.join().unwrap().unwrap();
    server.join().unwrap().unwrap();
}

#[test]
fn an_answer_that_does_not_come() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&lines);
    let (origin, server) = serve(8, move |mut socket| {
        let head = String::from_utf8(head(&mut socket)).unwrap();
        let line = head.lines().next().unwrap_or_default().to_owned();
        log.lock().unwrap().push(line);
        Ok(())
    });
    let url = format!("http://localhost:{}", origin.port());
    let (proxy, tunnels) = tunnel(origin, 2);
    let trust = TlsPolicy::default;
    for (way, connector) in [
        direct(trust()),
        unproxied(trust()),
        through(proxy, trust(), false),
        // The WebSocket gets a tunnel here too, which this one does not make.
        through(origin, trust(), true),
    ] {
        let (failure, dialled) = failures(&connector, &url);
        assert_eq!(failure.kind(), ErrorKind::Truncated, "{way}");
        assert_eq!(failure.connect_stage(), None, "{way}");
        // All of it went out, and nobody knows what became of it.
        assert_eq!(failure.dispatch(), Some(Dispatch::Sent), "{way}");
        assert!(!failure.unprocessed(), "{way}");
        assert_eq!(failure.connection_reused(), Some(false), "{way}");
        assert_eq!(failure.tls(), None, "{way}");
        let eof = cause::<PeerError>(&failure);
        assert_eq!(eof, Some(&PeerError::UnexpectedEof), "{way} {failure:?}");
        if way == "forwarded" {
            let lines = lines.lock().unwrap();
            let asked = [
                format!("GET {url}/{SECRET} HTTP/1.1"),
                format!("CONNECT {} HTTP/1.1", &url["http://".len()..]),
            ];
            assert_eq!(lines[lines.len() - 2..], asked);
            let closed = cause::<straumr_proxy::Error>(&dialled);
            assert!(
                matches!(&dialled, ws::DialError::Connector(_))
                    && matches!(closed, Some(straumr_proxy::Error::Closed)),
                "{dialled:?}"
            );
        } else {
            assert!(
                matches!(&dialled, ws::DialError::Io(e)
                    if e.kind() == ErrorKind::Truncated && e.connect_stage().is_none()),
                "{way} {dialled:?}"
            );
        }
        is_final(failure);
    }
    tunnels.join().unwrap().unwrap();
    server.join().unwrap().unwrap();
}

/// The proxy says the same either way, and it is one event with one kind. Only the
/// evidence tells that it had the request itself in one case, and a `CONNECT` in the
/// other.
#[test]
fn a_proxy_that_wants_a_login() {
    use std::io::Write;
    for forward in [false, true] {
        let (proxy, peer) = serve(1, |mut socket| {
            head(&mut socket);
            socket.write_all(
                b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=\"r\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
        });
        let (way, connector) = through(proxy, TlsPolicy::default(), forward);
        let client = BlockingClient::new(Config {
            connector,
            total_timeout: LIMIT,
            ..Config::default()
        });
        let url = format!("http://origin.test/{SECRET}");
        let request = Request::new(straumr_http::Method::POST, &url).unwrap();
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
                Some(straumr_proxy::Error::AuthenticationRequired)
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
        peer.join().unwrap().unwrap();
    }
}

/// What a factory says is somebody else's text. It is the cause, and nobody else's
/// message or `Debug` has it.
#[test]
fn a_tls_policy_that_cannot_be_used() {
    let policy = || TlsPolicy::custom(|_, _| Err(io::Error::other(SECRET)));
    let closed = ClosedPort::new();
    for (way, connector) in [
        direct(policy()),
        unproxied(policy()),
        through(closed.address(), policy(), false),
    ] {
        let client = BlockingClient::new(Config {
            connector: Arc::clone(&connector),
            ..Config::default()
        });
        let request = Request::get("https://origin.test/").unwrap();
        let failure = client.send(request).err().unwrap();
        let dialer = ws::Dialer::new().with_connector(connector);
        let handshake = ws::ClientHandshake::template();
        let dialled = ws::blocking::dial("wss://origin.test/", &handshake, &dialer);
        let dialled = dialled.err().unwrap();
        // Not a failed dial, though nobody could have been reached.
        assert_eq!(failure.kind(), ErrorKind::TlsSetup, "{way}");
        assert!(failure.unprocessed(), "{way}");
        assert!(
            matches!(&dialled, ws::DialError::TlsSetup(e)
                if e.kind() == failure.kind() && e.connect_stage() == failure.connect_stage()),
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
