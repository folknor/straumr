//! `http-peer --protocol h1|h2 --continue no|yes`: the loopback server the
//! HTTP workloads drive, in a process of its own so that none of its work
//! lands in the client's process. It answers every request with `200` and
//! the two-byte body `ok`, once the request's body (if any) has arrived,
//! and never answers a request for the hold path. It prints `port N` on
//! stdout once it listens, then serves until its stdin reaches EOF.
//!
//! HTTP/1.1 is `straumr_server::blocking::Server`, keep-alive, with head and
//! idle budgets far beyond any window, so the server never closes a pooled
//! connection; it sends `100 Continue` itself when it collects a body that
//! asked for one. HTTP/2 is `straumr_http_core::h2::conn::ServerConn` on a
//! thread per connection: read, feed, poll its events, answer, write its
//! output. With `--continue yes` it answers each request that has a body
//! with `100 Continue` before the body is sent, which is what a client that
//! sent `expect: 100-continue` waits for.

use super::{ANSWER, HOLD_PATH, Wire};
use crate::common::{Args, Failure, Outcome};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;
use straumr_http_core::h2::conn::{self, Event, ResponsePlan, ServerConn};
use straumr_http_core::h2::frame::StreamId;
use straumr_http_core::h2::hpack::HeaderField;
use straumr_server::BodyError;
use straumr_server::blocking::{Config, Decision, Server};
use straumr_server::{ExchangeConfig, FinalStatus, HeadTimeouts, RequestHead, Response};

/// Longer than any observation window, so no server budget ends a pooled
/// connection or answers a held request while a workload runs.
const LONG: Duration = Duration::from_secs(24 * 3600);

/// Connections the HTTP/1.1 server admits at once; above every workload's.
const MAX_CONNECTIONS: usize = 8192;

/// Serves until stdin closes.
pub fn run(args: &mut Args) -> Outcome {
    let wire = Wire::parse(args)?;
    let send_continue = args.choice("continue", &["no", "yes"])? == "yes";
    let addr = match wire {
        Wire::H1 => h1()?,
        Wire::H2 => h2(send_continue)?,
    };
    let mut out = std::io::stdout().lock();
    writeln!(out, "port {}", addr.port()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    drop(out);
    // The instrument closes our stdin in teardown; returning then ends the
    // process and every connection thread with it.
    std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink())
        .map_err(|e| format!("reading stdin: {e}"))?;
    Ok(())
}

fn h1() -> Result<SocketAddr, Failure> {
    let mut config = Config {
        exchange: ExchangeConfig::streaming(),
        ..Config::default()
    };
    config.exchange.head_timeouts = HeadTimeouts {
        head: LONG,
        idle: Some(LONG),
    };
    config.admission.max_connections = MAX_CONNECTIONS;
    let server = Server::bind("127.0.0.1:0", config).map_err(|e| format!("bind: {e}"))?;
    let addr = server.local_addr().map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("peer-h1".into())
        .spawn(move || {
            if let Err(e) = server.serve(answer_h1) {
                eprintln!("error: the HTTP/1.1 peer stopped: {e}");
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(addr)
}

/// What the HTTP/1.1 peer does with a head: collect a body when there is
/// one (the server sends `100 Continue` first if it was asked for), then
/// answer. A held request's connection thread sleeps instead.
fn answer_h1(head: &RequestHead<'_>) -> Decision {
    if head.path() == HOLD_PATH {
        std::thread::sleep(LONG);
    }
    if head.content_length().is_some_and(|n| n > 0) {
        Decision::ReadBody(collected as Collect)
    } else {
        Decision::Respond(ok())
    }
}

/// The body callback, as the type `Decision` names by default.
type Collect = fn(Result<Vec<u8>, BodyError>) -> Response;

#[expect(
    clippy::needless_pass_by_value,
    reason = "the server's body callback type takes the result by value"
)]
fn collected(body: Result<Vec<u8>, BodyError>) -> Response {
    match body {
        Ok(_) => ok(),
        Err(_) => Response::new(FinalStatus::BAD_REQUEST),
    }
}

fn ok() -> Response {
    Response::new(FinalStatus::OK).body(ANSWER)
}

fn h2(send_continue: bool) -> Result<SocketAddr, Failure> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("peer-h2".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(e) => {
                        eprintln!("error: the HTTP/2 peer could not accept: {e}");
                        std::process::exit(1);
                    }
                };
                let spawned = std::thread::Builder::new()
                    .name("peer-h2-conn".into())
                    .spawn(move || {
                        if let Err(e) = h2_connection(&mut stream, send_continue) {
                            eprintln!("error: an HTTP/2 peer connection failed: {e}");
                        }
                    });
                if let Err(e) = spawned {
                    eprintln!("error: the HTTP/2 peer cannot start a connection thread: {e}");
                    std::process::exit(1);
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(addr)
}

/// What one poll of the HTTP/2 connection asks of the peer, taken out of
/// the event so the connection can be borrowed again to act on it.
enum Action {
    Nothing,
    Continue(StreamId),
    Answer(StreamId),
    Release(StreamId, usize, bool),
}

fn h2_connection(stream: &mut TcpStream, send_continue: bool) -> Result<(), Failure> {
    #[expect(clippy::disallowed_methods, reason = "the run is over if it fails")]
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let mut conn = ServerConn::new(conn::Config::new());
    let mut buf = vec![0; 64 * 1024];
    loop {
        flush(stream, &mut conn)?;
        if conn.is_done() {
            return Ok(());
        }
        let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        let Some(mut rest) = buf.get(..n).filter(|read| !read.is_empty()) else {
            return Ok(());
        };
        // The connection may take less than it is offered until its
        // events are polled; offering again after a poll that changed
        // nothing is a stall.
        let mut stalled = false;
        while !rest.is_empty() {
            let used = conn.feed(rest);
            rest = rest.get(used..).unwrap_or_default();
            serve(&mut conn, send_continue)?;
            flush(stream, &mut conn)?;
            if used == 0 {
                if stalled {
                    return Err("the connection stopped taking input".to_owned());
                }
                stalled = true;
            } else {
                stalled = false;
            }
        }
    }
}

/// Answers every event the connection has.
fn serve(conn: &mut ServerConn, send_continue: bool) -> Result<(), Failure> {
    loop {
        let action = match conn.poll().map_err(|e| format!("HTTP/2: {e}"))? {
            None => return Ok(()),
            Some(Event::Request {
                stream,
                request,
                end_stream,
                ..
            }) => {
                let request =
                    request.map_err(|over| format!("an oversized request: {}", over.error()))?;
                if request.projection().view().path() == HOLD_PATH {
                    Action::Nothing
                } else if end_stream {
                    Action::Answer(stream)
                } else if send_continue {
                    Action::Continue(stream)
                } else {
                    Action::Nothing
                }
            }
            Some(Event::Data {
                stream,
                data,
                end_stream,
            }) => Action::Release(stream, data.len(), end_stream),
            Some(Event::Trailers { stream, .. }) => Action::Answer(stream),
            Some(_) => Action::Nothing,
        };
        match action {
            Action::Nothing => {}
            Action::Continue(stream) => {
                let plan = conn
                    .send_headers(stream, straumr_http_core::status::CONTINUE, &[], false)
                    .map_err(|e| format!("100 Continue: {e}"))?;
                assert_eq!(plan, ResponsePlan::Interim);
            }
            Action::Answer(stream) => answer_h2(conn, stream)?,
            Action::Release(stream, n, end) => {
                conn.release(stream, n);
                if end {
                    answer_h2(conn, stream)?;
                }
            }
        }
    }
}

fn answer_h2(conn: &mut ServerConn, stream: StreamId) -> Result<(), Failure> {
    let length = ANSWER.len().to_string();
    let plan = conn
        .send_headers(
            stream,
            straumr_http_core::status::OK,
            &[HeaderField::new(b"content-length", length.as_bytes())],
            false,
        )
        .map_err(|e| format!("response head: {e}"))?;
    if plan == ResponsePlan::Ended {
        return Ok(());
    }
    assert_eq!(plan, ResponsePlan::Body);
    let sent = conn
        .send_data(stream, straumr_http_core::h2::conn::DataOffer::End(ANSWER))
        .map(|progress| progress.accepted)
        .map_err(|e| format!("response body: {e}"))?;
    if sent != ANSWER.len() {
        return Err("the response body did not fit the stream's window".to_owned());
    }
    Ok(())
}

/// Writes everything the connection has queued.
fn flush(stream: &mut TcpStream, conn: &mut ServerConn) -> Result<(), Failure> {
    while !conn.output().is_empty() {
        let n = stream
            .write(conn.output())
            .map_err(|e| format!("write: {e}"))?;
        if n == 0 {
            return Err("the socket took no bytes".to_owned());
        }
        conn.consume_output(n);
    }
    Ok(())
}
