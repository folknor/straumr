use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    time::Duration,
};
use straumr_server::{
    BodyLimit, ReceiveError, Response,
    blocking::{self, Decision},
    tls::{Acceptor, Identity, Info},
    web::{self, App, runtime},
};
use straumr_test_host::Peer;
use straumr_test_server::{self as support, AnyStop, BEYOND, Running, drivers::Listener as Kind};
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::{ClientPolicy, ClientTargetBuilder, Connection},
};
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const LAST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
type Finish = fn(
    Result<Vec<u8>, ReceiveError>,
    &blocking::Context<'_>,
) -> Result<Response, straumr_server::Cancelled>;
type ContextAnswer = Decision<Finish>;

fn identity() -> Identity {
    Identity::self_signed_loopback(&["localhost", "::1"]).unwrap()
}

fn describe(info: Option<&Info>) -> String {
    let info = info.expect("TLS info");
    format!(
        "group={}{} sni={} alpn={} certs={} {:?}",
        info.handshake.group().name(),
        if info.handshake.retried() {
            "(retried)"
        } else {
            ""
        },
        info.server_name.as_deref().unwrap_or("-"),
        String::from_utf8_lossy(
            info.alpn
                .map(straumr_server::HttpProtocol::alpn)
                .unwrap_or(b"-")
        ),
        info.client_certificates
            .as_ref()
            .map_or(0, |chain| chain.as_slice().len()),
        info.handshake.version(),
    )
}

fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            Response::text(
                straumr_server::FinalStatus::OK,
                &describe(req.info().tls.as_deref()),
            )
        }),
    );
    app
}
fn start(kind: Kind, acceptor: Acceptor) -> Running<AnyStop> {
    let handshake = BEYOND;
    let connections = 8;
    match kind {
        Kind::CallbackServer => {
            let config = blocking::Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission: straumr_server::Admission {
                    handshake_timeout: straumr_base::time::Timeout::After(handshake),
                    max_connections: connections,
                    max_pending: 1,
                    ..straumr_server::Admission::default()
                },
                ..blocking::Config::default()
            };
            let server = blocking::Server::bind("127.0.0.1:0", config)
                .unwrap()
                .with_tls(acceptor);
            let addr = server.local_addr().unwrap();
            let stop = server.shutdown_handle();
            let serve = move || {
                let left = server.serve_with_context(
                    straumr_server::blocking::Monitoring::Off,
                    |_, ctx| -> ContextAnswer {
                        Decision::Respond(Response::text(
                            straumr_server::FinalStatus::OK,
                            &describe(ctx.tls()),
                        ))
                    },
                );
                left.unwrap().survivors()
            };
            Running::on_thread(addr, stop, serve).any()
        }
        Kind::WebServer => {
            let (listener, addr) = support::loopback();
            let app = app();
            let mut server = web::blocking::Server::new(app).tls(listener, acceptor);
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(handshake);
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            Running::on_thread(addr, server.shutdown_handle(), move || {
                server.serve().unwrap().survivors()
            })
            .any()
        }
        Kind::TokioServer => {
            let (listener, addr) = support::loopback();
            let app = app();
            let mut server = runtime::Server::new(app);
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(handshake);
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            Running::on_runtime(addr, |stopped| async move {
                let listener = support::on_tokio(listener);
                server.tls(listener, acceptor, stopped).await
            })
            .any()
        }
    }
}
fn trust(identity: &Identity) -> ClientTargetBuilder {
    support::trusting(ClientPolicy::public(), identity)
}

fn tcp(addr: SocketAddr) -> Peer {
    Peer::loopback(addr)
}

#[expect(
    clippy::unwrap_in_result,
    reason = "Invalid fixture configuration must fail independently of the transport result"
)]
fn connect(addr: SocketAddr, config: ClientTargetBuilder) -> io::Result<TlsStream<Peer>> {
    TlsStream::new(
        tcp(addr),
        Connection::client(&config.build().unwrap()).unwrap(),
    )
    .map_err(straumr_tls::StreamError::into_io)
}

/// One keep-alive exchange whose body ends in the negotiated version.
fn ask(stream: &mut TlsStream<Peer>) -> String {
    stream.write_all(GET).unwrap();
    let mut out = String::new();
    while !out.contains("TLSv1_") || !out.ends_with(['2', '3']) {
        let mut buf = [0; 1024];
        let n = stream.read(&mut buf).unwrap();
        assert_ne!(n, 0, "{out}");
        out.push_str(std::str::from_utf8(&buf[..n]).unwrap());
    }
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    out
}

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use straumr_test_wait::child::PeerOutput;

fn exchange(command: &mut Command, input: &[u8], limit: Duration) -> io::Result<PeerOutput> {
    straumr_test_wait::child::exchange(command, input, 1024 * 1024, limit)
}

fn openssl_pem(command: &mut Command) -> Result<String, String> {
    let out = exchange(command, &[], patience()).map_err(|error| error.to_string())?;
    out.success()?;
    String::from_utf8(out.into_stdout()).map_err(|_| "OpenSSL emitted invalid PEM text".to_owned())
}

fn pem_file(root: &Path, name: &str, id: &Identity) -> PathBuf {
    let path = root.join(format!("{name}.pem"));
    std::fs::write(&path, id.certificate_pem()).unwrap();
    path
}

// These diagnostics describe s_client's console format. Keep them separate
// from the HTTP response, which must be on stdout.
fn check_console(out: &PeerOutput, required: &str, clean_close: bool) {
    assert!(
        out.console_contains(required),
        "missing {required}: {}",
        out.summary()
    );
    if clean_close {
        assert!(
            !out.console_contains("unexpected eof"),
            "unexpected EOF: {}",
            out.summary()
        );
    }
}

pub(super) fn openssl_s_client() {
    for &kind in Kind::ALL {
        let id = identity();
        let scratch = straumr_test_base::Scratch::new("server-ca");
        let ca = pem_file(scratch.path(), &format!("s-client-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap());
        let run = |version: &str, alpn: &str, input: &[u8]| {
            let mut command = Command::new("openssl");
            command
                .args(["s_client", "-connect", &server.addr.to_string()])
                .arg("-CAfile")
                .arg(&ca)
                .arg("-verify_return_error")
                .args(["-servername", "localhost", "-verify_hostname", "localhost"])
                .args([version, "-alpn", alpn, "-ign_eof"]);
            exchange(&mut command, input, patience()).unwrap()
        };
        for (flag, version) in [("-tls1_2", "TLSv1_2"), ("-tls1_3", "TLSv1_3")] {
            let web = kind != Kind::CallbackServer && flag == "-tls1_3";
            // It has no HTTP/2 to go on with, and is served what it says.
            let offer = if web { "http/1.1" } else { "h2,http/1.1" };
            let out = run(flag, offer, LAST);
            out.success().unwrap();
            let text = String::from_utf8_lossy(out.stdout());
            let body = format!("sni=localhost alpn=http/1.1 certs=0 {version}");
            assert!(
                text.contains("HTTP/1.1 200") && text.contains(&body),
                "missing {body}: {}",
                out.summary()
            );
            check_console(&out, "Verify return code: 0 (ok)", true);

            let out = run(flag, "h2", LAST);
            if web {
                check_console(&out, "ALPN protocol: h2", false);
                continue;
            }
            assert!(out.success().is_err(), "accepted h2: {}", out.summary());
            assert!(
                !out.console_contains("HTTP/1.1 200"),
                "served HTTP/1.1: {}",
                out.summary()
            );
            if kind != Kind::TokioServer {
                check_console(&out, "no application protocol", false);
            }
        }
        server.finish();
    }
}

pub(super) fn node_https() {
    for &kind in Kind::ALL {
        let id = identity();
        // Node argv is text. Give it the PEM on stdin so no path needs decoding.
        let ca = id.certificate_pem();
        let server = start(kind, Acceptor::new(id).unwrap());
        let script = r#"
const https = require('https');
const [port, ms] = process.argv.slice(1);
const timeout = Math.min(Number(ms), 2147483647);
const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ca: require('fs').readFileSync(0) });
const get = () => new Promise((ok, fail) => https.get(
  { host: '127.0.0.1', servername: 'localhost', headers: { Host: 'localhost' },
    port, agent, timeout, ALPNProtocols: ['http/1.1'] },
  r => { let s = ''; const from = r.socket.localPort; r.on('data', d => s += d); r.on('end', () => ok([s, from])); }
).on('timeout', function () { this.destroy(new Error('request timed out')); }).on('error', fail));
(async () => {
  const [a, b] = [await get(), await get()];
  if (a[1] !== b[1]) throw new Error('connection was not reused');
  process.stdout.write(b[0]);
  agent.destroy();
})().catch(e => { console.error(e); process.exit(1); });"#;
        let out = exchange(
            Command::new("node")
                .args(["-e", script])
                .arg(server.addr.port().to_string())
                .arg(patience().as_millis().to_string()),
            ca.as_bytes(),
            // Two sequential requests plus startup and teardown.
            patience() * 3,
        )
        .unwrap();
        out.success().unwrap();
        assert!(
            String::from_utf8_lossy(out.stdout()).contains("sni=localhost alpn=http/1.1"),
            "wrong HTTPS response: {}",
            out.summary()
        );
        server.finish();
    }
}

pub(super) fn identities_from_openssl() {
    let scratch = straumr_test_base::Scratch::new("server-identity");
    let path = scratch.path().join("identity-key.pem");
    for kind in ["P-256", "rsa:2048"] {
        let mut req = Command::new("openssl");
        req.args(["req", "-x509", "-nodes", "-subj", "/CN=localhost"])
            .args(["-addext", "subjectAltName=DNS:localhost", "-keyout"])
            .arg(&path)
            .arg("-newkey");
        let tool = if kind == "P-256" {
            req.args(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
            "ec"
        } else {
            req.arg(kind);
            "rsa"
        };
        let cert = openssl_pem(&mut req).unwrap();
        let pkcs8 = std::fs::read_to_string(&path).unwrap();
        let mut convert = Command::new("openssl");
        convert.args([tool, "-in"]).arg(&path);
        if tool == "rsa" {
            convert.arg("-traditional");
        }
        let forms = [pkcs8, openssl_pem(&mut convert).unwrap()];
        assert!(forms[1].contains(&format!("{} PRIVATE", tool.to_uppercase())));
        for key in forms {
            let id = Identity::from_pem(&cert, &key).unwrap();
            let server = start(Kind::CallbackServer, Acceptor::new(id.clone()).unwrap());
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            server.finish();
            let chain = format!("{cert}{}", identity().certificate_pem());
            let two = Identity::from_pem(&chain, &key).unwrap().certificate_pem();
            assert_eq!(two.matches("BEGIN CERTIFICATE").count(), 2);
            assert!(Identity::from_pem(&identity().certificate_pem(), &key).is_err());
            assert!(Identity::from_pem("", &key).is_err());
            assert!(Identity::from_pem(&cert[..cert.len() / 2], &key).is_err());
        }
        assert!(Identity::from_pem(&cert, &cert).is_err());
    }
}

// Apple filesystems can reject invalid UTF-8 before OpenSSL sees the path.
#[cfg(all(unix, not(target_vendor = "apple")))]
pub(super) fn non_utf8() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let scratch = straumr_test_base::Scratch::new("server-ca");
    let root = scratch.path().join(OsStr::from_bytes(b"ca-\xff"));
    std::fs::create_dir(&root).unwrap();
    let id = identity();
    let ca = pem_file(&root, "localhost", &id);
    let cert = openssl_pem(Command::new("openssl").args(["x509", "-in"]).arg(ca)).unwrap();
    assert_eq!(cert.trim(), id.certificate_pem().trim());
}
#[cfg(not(all(unix, not(target_vendor = "apple"))))]
pub(super) fn non_utf8() {
    panic!("non-UTF8 path case needs a Unix release host accepting non-UTF8 paths");
}
