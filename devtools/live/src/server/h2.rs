use std::{io, process::Command, sync::mpsc};
use straumr_server::{
    BodyLimit, FinalStatus, Method, Response,
    tls::{Acceptor, Identity},
    web::{App, Body, OnDisconnect, Reply, Trailers, blocking, runtime},
};
use straumr_test_server::{self as support, Running, drivers::WebListener as Kind};
const LARGE: usize = 1 << 20;
fn ok() -> Response {
    Response::new(FinalStatus::OK)
}

/// The body as it comes, block by block.
fn echo(body: Body) -> impl futures_lite::Stream<Item = io::Result<Vec<u8>>> + Send {
    futures_lite::stream::unfold(body, |mut body| async move {
        let mut block = vec![0; 8 * 1024];
        match futures_lite::AsyncReadExt::read(&mut body, &mut block).await {
            Ok(0) => None,
            Ok(n) => {
                block.truncate(n);
                Some((Ok(block), body))
            }
            Err(error) => Some((Err(error), body)),
        }
    })
}

/// An app with what most of the tests ask for.
fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let head = req.head();
            let host = head.host().unwrap().as_bytes().to_vec();
            ok().body(host)
        }),
    );
    app.routes.add(
        Method::POST,
        "/echo",
        BodyLimit(1 << 24),
        straumr_server::web::Handler::future(|req| async move {
            Reply::chunks(FinalStatus::OK, None, echo(req.body()))
                .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
        }),
    );
    app.routes.add(
        Method::GET,
        "/large",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { ok().body(vec![7; LARGE]) }),
    );
    app
}
pub(super) fn node_speaks_with_both_servers() {
    const SCRIPT: &str = r#"
const http2 = require('http2');
const url = process.argv[1], ca = require('fs').readFileSync(0);
const client = http2.connect(url, ca.length ? { ca } : {});
client.on('error', fail);
function fail(e) { console.error(e); process.exit(1); }
const ask = (head, parts) => new Promise((ok, bad) => {
  const r = client.request(head, { endStream: !parts });
  let status, trailers, body = '';
  r.setEncoding('latin1');
  r.on('response', h => status = h[':status']);
  r.on('trailers', h => trailers = h['grpc-status']);
  r.on('data', d => { body += d; if (parts && parts.length) r.write(parts.shift()); else if (parts) { r.end(); parts = null; } });
  r.on('end', () => ok([status, trailers, parts === undefined ? body.length : body]));
  r.on('error', bad);
  if (parts) r.write(parts.shift());
});
setTimeout(() => fail('too slow'), 8000).unref();
(async () => {
  const all = [ask({ ':path': '/large' }), ask({ ':path': '/lost' })];
  for (let i = 0; i < 20; i++) all.push(ask({ ':path': '/' }));
  all.push(ask({ ':path': '/echo', ':method': 'POST' }, ['one', 'two', 'three'].map(s => s.repeat(1000))));
  process.stdout.write(JSON.stringify(await Promise.all(all)));
  client.close();
})().catch(fail);"#;
    for at @ (kind, tls) in support::drivers::http2() {
        let identity = tls.then(|| Identity::self_signed_loopback(&["localhost"]).unwrap());
        let acceptor = identity.clone().map(|id| Acceptor::new(id).unwrap());
        let (listener, addr) = support::loopback();
        let (tx, events) = mpsc::sync_channel(256);
        let mut config = straumr_server::web::Config::default();
        config.http2.as_mut().unwrap().prior_knowledge = true;
        config.on_disconnect = OnDisconnect::EndRequest;
        let server = match kind {
            Kind::WebServer => {
                let server = blocking::Server::new(app()).with_events(tx);
                let mut server = match acceptor {
                    Some(acceptor) => server.tls(listener, acceptor),
                    None => server.tcp(listener),
                };
                server.config = config;
                Running::on_thread(addr, server.shutdown_handle(), move || {
                    server.serve().unwrap().survivors()
                })
                .any()
            }
            Kind::TokioServer => {
                let mut server = runtime::Server::new(app()).with_events(tx);
                server.config = config;
                Running::on_runtime(addr, |stopped| async move {
                    let listener = support::on_tokio(listener);
                    match acceptor {
                        Some(acceptor) => server.tls(listener, acceptor, stopped).await,
                        None => server.tcp(listener, stopped).await,
                    }
                })
                .any()
            }
        };
        let mut command = Command::new("node");
        command.args(["-e", SCRIPT]);
        let ca = if let Some(identity) = identity {
            command.arg(format!("https://localhost:{}", addr.port()));
            identity.certificate_pem()
        } else {
            command.arg(format!("http://{addr}"));
            String::new()
        };
        let out = straumr_test_wait::child::exchange(
            &mut command,
            ca.as_bytes(),
            1 << 20,
            straumr_test_wait::patience(),
        )
        .unwrap();
        out.success().unwrap();
        // Node names the port as well, which has as many digits.
        let host = server.addr.to_string().len();
        let gets = format!("[200,null,{host}],").repeat(20);
        let echo = ["one", "two", "three"].map(|s| s.repeat(1000)).concat();
        let want = format!("[[200,null,{LARGE}],[404,null,0],{gets}[200,\"0\",\"{echo}\"]]");

        assert_eq!(
            String::from_utf8(out.into_stdout()).unwrap(),
            want,
            "{at:?}"
        );
        server.finish();
        let events = support::without_the_end(events);
        assert!(events.is_empty(), "{at:?} {events:?}");
    }
}
