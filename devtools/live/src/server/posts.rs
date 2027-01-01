use std::{io::Read, net::TcpListener, process::Command, thread};
use straumr_server::{BodyLimit, Response, blocking::Socket, web::*};
use straumr_test_server::bind::Loopback as _;
use straumr_test_wait::{child::checked, patience};
fn socket() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::loopback();
    let addr = l.local_addr().unwrap();
    (l, addr)
}
fn config() -> Config {
    Config {
        exchange: straumr_server::ExchangeConfig {
            keep_alive: false,
            ..straumr_server::ExchangeConfig::streaming()
        },
        ..Config::default()
    }
}
fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(4096),
        straumr_server::web::Handler::limited(&straumr_server::web::Concurrency::new(2), |req| {
            let mut data = Vec::new();
            req.body().blocking().read_to_end(&mut data).unwrap();
            Reply::reader(
                straumr_server::FinalStatus::OK,
                None,
                std::io::Cursor::new(data),
            )
        }),
    );
    app
}
/// Serves one connection, and gives the URL that echoes.
fn echo_once() -> (thread::JoinHandle<()>, String) {
    let (listener, addr) = socket();
    let server = thread::spawn(move || {
        let stream = Socket::new(listener.accept().unwrap().0).unwrap();
        serve_connection(
            stream,
            &app(),
            config(),
            ContextInfo::default(),
            Default::default(),
        )
        .unwrap();
    });
    (server, format!("http://{addr}/echo"))
}
pub(super) fn curl_posts() {
    let (server, url) = echo_once();
    let got = checked(
        Command::new("curl").arg("-q").args([
            "--noproxy",
            "*",
            "--max-time",
            "5",
            "--fail",
            "--silent",
            "--show-error",
            "-H",
            "Expect: 100-continue",
            "--data-binary",
            "abc",
            &url,
        ]),
        4096,
    );
    assert_eq!(got, b"abc");
    straumr_test_wait::joined("server", straumr_test_wait::patience(), server);
}
pub(super) fn node_posts() {
    let (server, url) = echo_once();
    let got = checked(
        Command::new("node").args([
            "-e",
            r#"const http=require('http');
 const req=http.request(process.argv[1],{method:'POST',agent:false},r=>r.pipe(process.stdout));
 req.setTimeout(5000,()=>req.destroy());req.write('one');req.end('two');"#,
            &url,
        ]),
        4096,
    );
    assert_eq!(got, b"onetwo");
    straumr_test_wait::joined("server", straumr_test_wait::patience(), server);
}
pub(super) fn callback() {
    use straumr_server::{
        ReceiveError,
        blocking::{Config, Decision, Server},
    };
    type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
    let config = Config {
        exchange: straumr_server::ExchangeConfig {
            keep_alive: true,
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|req| -> Answer {
                if req.method_str() == "GET" {
                    return Decision::Respond(Response::new(straumr_server::FinalStatus::OK));
                }
                Decision::ReadBody(|body| {
                    Response::new(straumr_server::FinalStatus::OK).body(body.unwrap())
                })
            })
            .unwrap()
    });

    let got = checked(
        Command::new("curl").arg("-q").args([
            "--silent",
            "--show-error",
            "--fail",
            "--noproxy",
            "*",
            "--http1.1",
            "--max-time",
            "3",
            "-H",
            "Expect: 100-continue",
            "--data-binary",
            "curl-body",
            &format!("http://{addr}/"),
        ]),
        4096,
    );
    assert_eq!(got, b"curl-body");
    stop.shutdown();
    straumr_test_wait::joined("server", patience(), join);
}
