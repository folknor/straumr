//! What one exchange looks like must not depend on the driver that serves it.
//!
//! Each row is a conversation with one small application: what the peer sends,
//! the exact bytes it gets back, how often the application ran, the failures
//! the driver reported, and the error that ended the connection, if any. Every
//! driver runs every row it can. A row says what it needs where that is not
//! all of them, and why a driver lacks it is said at [`Needs`].
//!
//! One test, because the diagnostics observer belongs to the whole process.
use crate::bind::Loopback as _;
use futures_lite::{AsyncReadExt as _, future::block_on};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, ready},
    thread,
    time::Duration,
};
use straumr_server::model::ServerRefusal;
use straumr_server::telemetry::Event;
use straumr_server::{
    Admission, BodyLimit, Clocks, ConnectionError, EventSink, ExchangeConfig, FailureCause,
    FinalStatus, HeadErrors, HeadTimeouts, ListenerEvent, Method, Phase, ReceiveError, RequestHead,
    Response, TransportConfig,
    blocking::{self, Decision},
    router::Router,
    stub::{self, Rule, Stub},
    web::{self, App, ContextInfo, Reply, runtime},
};
use straumr_test_host::{Peer, SkewedClock};
use straumr_test_server::bind;
use straumr_test_server::script;
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, join_woken, patience, woken_within};

/// Of every phase that a row does not limit itself. None of them is to run out.
const UNUSED_BUDGET: Duration = Duration::from_secs(10);
/// The budget that runs out in a row about running out.
const SHORT: Duration = Duration::from_millis(200);
/// The upload budget that `/late` jumps past, on a clock it moves itself.
const JUMPED: Duration = Duration::from_secs(5);
const PANIC: &str = "the row asks for it";
static SKEW: AtomicU64 = AtomicU64::new(0);
/// What the application collects at most.
const LIMIT: u64 = 8;
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

use Driver::*;
use drivers::Driver;
use straumr_test_server::drivers;

use Delivery::*;
use drivers::{Delivery, HTTP1};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Needs {
    Nothing,
    /// To answer, or route, before the body is read. The stub always collects.
    HeadDecision,
    /// To send a body in pieces. The callback driver only buffers.
    Streaming,
    /// To leave the body to the driver, which hands over what it collected.
    Collector,
    /// To read the body itself, which only a web handler does.
    WebBody,
    /// To hand the connection over, with the bytes that came along.
    Taker,
    /// A real socket under a listener that reports what ends it.
    Listener,
    /// To have no taker for a handoff. The standalone web drivers return one.
    NoTaker,
    /// Content in the same read as the head. TCP does not promise it.
    Together,
    /// The caller's Tokio runtime. The blocking drivers have none.
    Runtime,
    /// Connections that may have to wait for each other.
    Admission,
    /// A synchronous body that needs a worker. The blocking server runs it on
    /// the connection's thread.
    Worker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Eof,
    /// The peer stays, silent, until the budget for this phase runs out
    /// (setup stands for the wait between two requests). An
    /// in-memory driver has no such peer.
    Stall(Phase),
    /// The peer resets the connection.
    Reset,
}

enum Want {
    Wire(&'static str),
    /// The reply stops short of this one. How much of it left is up to the
    /// driver's blocks, but the peer can tell that it is not all.
    Cut(&'static str),
}

type Failure = (Phase, ErrorKind);

struct Row {
    name: &'static str,
    needs: Needs,
    /// Each segment after the first waits for a 100. `\n` stands for CRLF.
    send: &'static [&'static str],
    end: End,
    head_errors: HeadErrors,
    route_expect: bool,
    max_body: u64,
    /// Budget for the whole upload, and for its next piece.
    upload: Option<Duration>,
    max_workers: usize,
    want: Want,
    /// Requests that reached the application.
    calls: usize,
    /// Invocations and drops of tracked producers.
    producers: (usize, usize),
    /// Failures the driver answered.
    failures: &'static [Failure],
    /// Why a request found no room.
    refused: &'static [ServerRefusal],
    /// The upload fails by a limit of the application's, not of HTTP.
    over: bool,
    /// The error that ended the connection: returned by a standalone driver,
    /// reported by a listener.
    ends: Option<Failure>,
    /// The application panics in this phase, which ends the connection.
    panics: Option<Phase>,
    write_timeout: straumr_base::time::Timeout,
    /// Bytes handed over with the connection.
    leftover: Option<&'static str>,
    /// Another connection holds the only slot first, with an upload that
    /// takes longer than this one has to send its head.
    queued: bool,
    /// What every budget is set to, instead of what the row says.
    budgets: Option<straumr_base::time::Timeout>,
}

const fn row(
    name: &'static str,
    send: &'static [&'static str],
    want: &'static str,
    calls: usize,
) -> Row {
    Row {
        name,
        needs: Needs::Nothing,
        send,
        end: End::Eof,
        head_errors: HeadErrors::Detailed,
        route_expect: false,
        max_body: u64::MAX,
        upload: None,
        max_workers: 8,
        want: Want::Wire(want),
        calls,
        producers: (0, 0),
        failures: &[],
        refused: &[],
        over: false,
        ends: None,
        panics: None,
        write_timeout: straumr_base::time::Timeout::After(UNUSED_BUDGET),
        leftover: None,
        queued: false,
        budgets: None,
    }
}

const INVALID: &str = "HTTP/1.1 500 Internal Server Error\ncontent-length: 16\nconnection: close\nDATE\ncontent-type: text/plain; charset=utf-8\n\nInvalid response";

#[rustfmt::skip]
const ROWS: &[Row] = &[
    row("one request, then the peer is done",
        &["GET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1),
    row("nothing at all", &[""], "", 0),
    row("pipelined requests are answered in order",
        &["GET /text HTTP/1.1\nHost: a\n\nPOST /echo HTTP/1.1\nHost: a\nContent-Length: 2\n\nabHEAD /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhelloHTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nabHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\n", 3),
    row("a stray empty line after a request asks for nothing",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 2\n\nab\n"],
        "HTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nab", 1),
    row("nor do empty lines alone", &["\n\n"], "", 0),
    row("a peer that asks for close gets nothing more",
        &["GET /text HTTP/1.1\nHost: a\nConnection: close\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nconnection: close\nDATE\n\nhello", 1),
    row("HTTP/1.0 closes",
        &["GET /text HTTP/1.0\n\nGET /text HTTP/1.0\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nconnection: close\nDATE\n\nhello", 1),
    row("HTTP/1.0 may ask to stay",
        &["GET /text HTTP/1.0\nConnection: keep-alive\n\nGET /text HTTP/1.0\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nconnection: keep-alive\nDATE\n\nhelloHTTP/1.1 200 OK\ncontent-length: 5\nconnection: close\nDATE\n\nhello", 2),
    row("chunks and trailers are decoded, and the connection stays",
        &["POST /echo HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n2\nab\n1;x=y\nc\n0\nT: 1\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabcHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2),
    row("HEAD is told a length only if one was declared",
        &["HEAD /bare HTTP/1.1\nHost: a\n\nHEAD /empty HTTP/1.1\nHost: a\n\nGET /bare HTTP/1.1\nHost: a\n\nHEAD /bare HTTP/1.0\nConnection: keep-alive\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\nconnection: keep-alive\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 5),
    Row { needs: Needs::HeadDecision, ..row("an unknown path keeps the connection",
        &["GET /missing HTTP/1.1\nHost: a\n\nPOST /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 404 Not Found\ncontent-length: 0\nDATE\n\nHTTP/1.1 405 Method Not Allowed\ncontent-length: 0\nDATE\nallow: GET, HEAD\n\n", 0) },

    // Bodies that fail. Three limits answer 413, each at its own place.
    Row { over: true, failures: &[(Phase::Body, ErrorKind::InvalidData)], ..row("chunks over the application's limit",
        &["POST /echo HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n9\n123456789\n0\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { needs: Needs::Collector, over: true, failures: &[(Phase::Body, ErrorKind::InvalidData)], ..row("a declared length over the collection limit is a failed body",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 9\nExpect: 100-continue\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { needs: Needs::WebBody, ..row("a declared length over the route's limit is no route",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 9\nExpect: 100-continue\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 0) },
    Row { max_body: 4, failures: &[(Phase::Head, ErrorKind::InvalidData)], head_errors: HeadErrors::Empty,
        ..row("a declared length over the parser's limit never reaches the application",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\nExpect: 100-continue\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 0) },
    Row { max_body: 4, failures: &[(Phase::Body, ErrorKind::InvalidData)], ..row("chunks over the parser's limit",
        &["POST /echo HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n5\n12345\n0\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { failures: &[(Phase::Body, ErrorKind::InvalidData)], ..row("a malformed chunk",
        &["POST /echo HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\nZ\n"],
        "HTTP/1.1 400 Bad Request\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { failures: &[(Phase::Body, ErrorKind::InvalidData)], ..row("an upload cut off by the peer",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\n\nab"],
        "HTTP/1.1 400 Bad Request\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Handler, ErrorKind::InvalidData), (Phase::Body, ErrorKind::InvalidData)],
        ..row("a handler that passes a failed upload on failed as well",
        &["POST /pass HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\nZ\n"],
        "HTTP/1.1 400 Bad Request\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { needs: Needs::Listener, write_timeout: straumr_base::time::Timeout::After(Duration::ZERO), ends: Some((Phase::Continue, ErrorKind::TimedOut)),
        ..row("an interim that cannot be written ends the connection",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\nExpect: 100-continue\n\n"], "", 1) },
    Row { needs: Needs::Listener, end: End::Reset, ends: Some((Phase::Body, ErrorKind::ConnectionReset)),
        ..row("an upload that is reset has nobody to answer",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\nExpect: 100-continue\n\n", "ab"],
        "HTTP/1.1 100 Continue\n\n", 1) },
    Row { end: End::Stall(Phase::Body), upload: Some(SHORT), failures: &[(Phase::Body, ErrorKind::TimedOut)], ..row("an upload that stalls",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\n\nab"],
        "HTTP/1.1 408 Request Timeout\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { upload: Some(Duration::ZERO), ..row("a request without a body has no upload to time",
        &["POST /echo HTTP/1.1\nHost: a\n\nPOST /echo HTTP/1.1\nHost: a\nContent-Length: 0\nExpect: 100-continue\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 0\nDATE\n\n", 2) },

    // 100 Continue.
    row("the interim goes out once the body is wanted",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 2\nExpect: 100-continue\n\n", "abGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nabHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2),
    Row { needs: Needs::Together, ..row("content that came along needs no interim",
        &["POST /echo HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\nExpect: 100-continue\n\n2\nab\n0\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nab", 1) },
    Row { needs: Needs::HeadDecision, ..row("a refusal at the head sends no interim",
        &["POST /early HTTP/1.1\nHost: a\nContent-Length: 2\nExpect: 100-continue\n\n"],
        "HTTP/1.1 403 Forbidden\ncontent-length: 2\nconnection: close\nDATE\n\nno", 1) },
    row("an unknown expectation is refused",
        &["GET /text HTTP/1.1\nHost: a\nExpect: odd\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 417 Expectation Failed\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1),
    Row { route_expect: true, ..row("an unknown expectation is routed on request",
        &["GET /text HTTP/1.1\nHost: a\nExpect: odd\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1) },

    // Heads that fail.
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], head_errors: HeadErrors::Empty, ..row("a malformed head after a good one",
        &["GET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhelloHTTP/1.1 400 Bad Request\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("a malformed head in detail",
        &["GET /text HTTP/1.1\n\n"], "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("a malformed HEAD gets no content",
        &["HEAD /text HTTP/1.1\n\n"], "HTTP/1.1 400 Bad Request\nDETAIL HEAD", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("two hosts",
        &["GET /text HTTP/1.1\nHost: a\nHost: b\n\n"], "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("two framings",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 4\nTransfer-Encoding: chunked\n\n"], "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("a chunked CONNECT fails at the head",
        &["CONNECT any.test:443 HTTP/1.1\nHost: any.test:443\nTransfer-Encoding: chunked\n\nZ\n"],
        "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("a CONNECT declaring content fails before Continue",
        &["CONNECT ok.test:443 HTTP/1.1\nHost: ok.test:443\nContent-Length: 1\nExpect: 100-continue\n\n"],
        "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("what follows a CONNECT with content is no request, on HTTP/1.0 either",
        &["CONNECT ok.test:443 HTTP/1.0\nConnection: keep-alive\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("a head cut off by the peer",
        &["GET /te"], "HTTP/1.1 400 Bad Request\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], head_errors: HeadErrors::Empty, ..row("a head cut off, in silence",
        &["GET /te"], "", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], ..row("an HTTP/2 preface",
        &["PRI * HTTP/2.0\n\nSM\n\n"], "HTTP/1.1 505 HTTP Version Not Supported\nDETAIL", 0) },
    Row { failures: &[(Phase::Head, ErrorKind::InvalidData)], head_errors: HeadErrors::Empty, ..row("an HTTP/2 preface, in silence",
        &["PRI * HTTP/2.0\n\nSM\n\n"], "", 0) },
    Row { end: End::Stall(Phase::Head), failures: &[(Phase::Head, ErrorKind::TimedOut)], ..row("a head that stalls",
        &["GET /te"], "HTTP/1.1 408 Request Timeout\ncontent-length: 0\nconnection: close\nDATE\n\n", 0) },
    Row { end: End::Stall(Phase::Head), failures: &[(Phase::Head, ErrorKind::TimedOut)], head_errors: HeadErrors::Empty, ..row("a head that stalls, in silence",
        &["GET /te"], "", 0) },
    Row { end: End::Stall(Phase::Setup), ..row("an idle connection ends in silence, which is no failure",
        &["GET /text HTTP/1.1\nHost: a\n\n"], "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1) },
    Row { end: End::Stall(Phase::Setup), ..row("and so does one that got a stray empty line",
        &["GET /text HTTP/1.1\nHost: a\n\n\n"], "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1) },
    Row { end: End::Stall(Phase::Head), ..row("one that never says anything was idle all along",
        &[""], "", 0) },
    Row { end: End::Stall(Phase::Head), ..row("also if that was an empty line",
        &["\n"], "", 0) },
    Row { end: End::Stall(Phase::Head), failures: &[(Phase::Head, ErrorKind::TimedOut)], ..row("a head that stalls behind a request has the time for a head",
        &["GET /text HTTP/1.1\nHost: a\n\n\nGET /te"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhelloHTTP/1.1 408 Request Timeout\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },

    Row { needs: Needs::Admission, queued: true, upload: Some(Duration::from_secs(60)), write_timeout: straumr_base::time::Timeout::After(Duration::from_secs(60)), ..row("waiting for a slot costs nothing of the time for a head",
        &["GET /text HTTP/1.1\nHost: a\n\n"], "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },

    // Budgets that are off, or end past the end of the clock.
    Row { budgets: Some(straumr_base::time::Timeout::Off), ..row("no budget runs out if all of them are off",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 2\nExpect: 100-continue\n\n", "abGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nabHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { budgets: Some(straumr_base::time::Timeout::After(Duration::MAX)), ..row("nor if all of them are as long as can be",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 2\nExpect: 100-continue\n\n", "abGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\nabHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },

    // Replies the driver cannot send.
    Row { failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("an invalid header",
        &["GET /invalid HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("a 204 with content",
        &["GET /full204 HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("a tunnel without a taker",
        &["CONNECT ok.test:443 HTTP/1.1\nHost: ok.test:443\n\n"], INVALID, 1) },
    Row { failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("a 204 opens a tunnel too, also after an ordinary request",
        &["GET /text HTTP/1.1\nHost: a\n\nCONNECT nc.test:443 HTTP/1.1\nHost: nc.test:443\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhelloHTTP/1.1 500 Internal Server Error\ncontent-length: 16\nconnection: close\nDATE\ncontent-type: text/plain; charset=utf-8\n\nInvalid response", 2) },
    Row { needs: Needs::HeadDecision, ..row("a refused tunnel leaves nothing behind",
        &["CONNECT no.test:443 HTTP/1.1\nHost: no.test:443\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 403 Forbidden\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Handler, ErrorKind::NotFound)], ..row("a handler's own error keeps the connection",
        &["GET /fail HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 500 Internal Server Error\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { needs: Needs::WebBody, panics: Some(Phase::Handler), ..row("a handler that panics", &["GET /panic HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, panics: Some(Phase::Response), ..row("a body declared empty that panics before the head",
        &["GET /zero-panic HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, panics: Some(Phase::Response),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nabc\n0\n\n"),
        ..row("a body that panics after its head", &["GET /cut-panic HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, panics: Some(Phase::Response),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a body that panics after its last byte", &["GET /full-panic HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::Collector, failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("an attempted switch through a reserved header",
        &["GET /switch HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: demo\n\n"], INVALID, 1) },
    Row { needs: Needs::NoTaker, failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("a switch without a taker",
        &["GET /switch HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: demo\n\n"], INVALID, 1) },

    row("a 426 names the protocol it asks for and switches nothing",
        &["GET /outdated HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: demo\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 426 Upgrade Required\ncontent-length: 0\nDATE\nconnection: upgrade\nupgrade: demo\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2),

    Row { needs: Needs::Taker, leftover: Some("LEFT"), ..row("a switch once the upload is read",
        &["POST /switch-read HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: demo\nTransfer-Encoding: chunked\n\n1\nx\n0\n\nLEFT"],
        "HTTP/1.1 101 Switching Protocols\nDATE\nconnection: upgrade\nupgrade: demo\n\n", 1) },

    // Streamed replies.
    Row { needs: Needs::Streaming, ..row("a stream of unknown length is chunked",
        &["GET /stream HTTP/1.1\nHost: a\n\nHEAD /stream HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nabc\n3\ndef\n0\n\nHTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n", 2) },
    Row { needs: Needs::Streaming, ..row("a stream of unknown length ends with an HTTP/1.0 connection",
        &["GET /stream HTTP/1.0\nConnection: keep-alive\n\n"],
        "HTTP/1.1 200 OK\nconnection: close\nDATE\n\nabcdef", 1) },
    Row { needs: Needs::Streaming, ..row("a stream of known length keeps the connection",
        &["GET /stream6 HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 6\nDATE\n\nabcdefHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nabc\n0\n\n"),
        ..row("a stream that fails", &["GET /cut HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a stream that fails after its last byte", &["GET /full HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ..row("a stream declared empty",
        &["GET /zero HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::Other)], ..row("a writer declared empty that is not",
        &["GET /zero-writer HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::Other)], producers: (1,1), ..row("a reader declared empty that is not, asked once",
        &["GET /zero-reader HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::Other)], producers: (2,3), ..row("a 205 says that it is empty, and is",
        &["GET /reset HTTP/1.1\nHost: a\n\nHEAD /reset-lie HTTP/1.1\nHost: a\n\nGET /reset-lie HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 205 Reset Content\ncontent-length: 0\nDATE\n\nHTTP/1.1 205 Reset Content\ncontent-length: 0\nDATE\n\nHTTP/1.1 500 Internal Server Error\ncontent-length: 16\nconnection: close\nDATE\ncontent-type: text/plain; charset=utf-8\n\nInvalid response", 3) },
    Row { needs: Needs::WebBody, max_workers: 0, failures: &[(Phase::Response, ErrorKind::InvalidInput)],
        producers: (0,1), ..row("a 205 of unknown length is a 500 before its body runs",
        &["GET /reset-stream HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 6\nDATE\n\nabcdef"),
        ..row("a stream that falls short", &["GET /short HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::Worker, max_workers: 0, refused: &[ServerRefusal::Workers], ..row("no worker for the body is a 503, not a broken 200",
        &["GET /packed HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\nHEAD /packed HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\n"],
        "HTTP/1.1 503 Service Unavailable\ncontent-length: 0\nDATE\n\nHTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\nvary: Accept-Encoding\ncontent-encoding: gzip\n\n", 2) },
    Row { needs: Needs::WebBody, max_workers: 1, ..row("a finished body has given its worker back",
        &["GET /piped HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\nGET /piped HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\nHEAD /text HTTP/1.1\nHost: a\n\n"],
        "TWICE GZIP", 3) },

    Row { needs: Needs::WebBody, max_workers: 0, failures: &[(Phase::Response, ErrorKind::InvalidInput)],
        ..row("an invalid header is a 500 whether or not the body finds a worker",
        &["GET /packed-invalid HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::InvalidInput)],
        ..row("a body declared empty is not asked for behind an invalid header",
        &["GET /zero-invalid HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::Runtime, ..row("a handler behind a synchronous layer has the caller's runtime",
        &["GET /timer HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1) },
    Row { needs: Needs::Runtime, ..row("and so has a body written on a worker",
        &["GET /timer-writer HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 1) },

    // Filters around a body.
    Row { needs: Needs::WebBody, ..row("a filter of unknown length",
        &["GET /filter HTTP/1.1\nHost: a\n\nHEAD /filter HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nABC\n4\nDEF!\n0\n\nHTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n", 2) },
    Row { needs: Needs::WebBody, ..row("a filter of known length",
        &["GET /filter6 HTTP/1.1\nHost: a\n\nHEAD /filter6 HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 7\nDATE\n\nABCDEF!HTTP/1.1 200 OK\ncontent-length: 7\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 3) },
    Row { needs: Needs::WebBody, ..row("a filter around a buffered body",
        &["GET /filter-text HTTP/1.1\nHost: a\n\nHEAD /filter-text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 6\nDATE\n\nHELLO!HTTP/1.1 200 OK\ncontent-length: 6\nDATE\n\n", 2) },
    Row { needs: Needs::WebBody, ..row("filters around a response without a body fill it, and tell HEAD nothing",
        &["GET /filter-bare HTTP/1.1\nHost: a\n\nHEAD /filter-bare HTTP/1.1\nHost: a\n\nHEAD /filter-empty HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 2\nDATE\n\n!?HTTP/1.1 200 OK\nDATE\n\nHTTP/1.1 200 OK\ncontent-length: 1\nDATE\n\n", 3) },
    Row { needs: Needs::WebBody, ..row("a 204 has nothing to filter",
        &["GET /filter204 HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 204 No Content\nDATE\n\n", 1) },
    Row { needs: Needs::WebBody, ..row("a filter may fill a body declared empty",
        &["GET /fill HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 1\nDATE\n\n!", 1) },
    Row { needs: Needs::WebBody, ..row("a head does not wait for a body that a filter takes away",
        &["GET /take HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n0\n\n", 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::Other)],
        ..row("a source declared empty that is not, behind a filter",
        &["GET /fill-lie HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::Other)],
        ..row("a filter that adds to what it has announced as empty",
        &["GET /empty-lie HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, max_workers: 0, failures: &[(Phase::Response, ErrorKind::InvalidInput)],
        ..row("no filter runs behind an invalid header",
        &["GET /filter-invalid HTTP/1.1\nHost: a\n\n"], INVALID, 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a wrong length between two filters, writer", &["GET /between-writer HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a filter that fails after its last byte, writer", &["GET /late-writer HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a wrong length between two filters, reader", &["GET /between-reader HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a filter that fails after its last byte, reader", &["GET /late-reader HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a wrong length between two filters, stream", &["GET /between-stream HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a filter that fails after its last byte, stream", &["GET /late-stream HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a wrong length between two filters, text", &["GET /between-text HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 3\nDATE\n\nabc"),
        ..row("a filter that fails after its last byte, text", &["GET /late-text HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nABC\n0\n\n"),
        ..row("a filter of unknown length that fails at the end, writer", &["GET /last-writer HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nABC\n0\n\n"),
        ..row("a filter of unknown length that fails at the end, reader", &["GET /last-reader HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nABC\n0\n\n"),
        ..row("a filter of unknown length that fails at the end, stream", &["GET /last-stream HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::InvalidData)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nABC\n0\n\n"),
        ..row("a filter of unknown length that fails at the end, text", &["GET /last-text HTTP/1.1\nHost: a\n\n"], "", 1) },

    // What a handler leaves of its upload decides the rest of the connection,
    // however much of it had arrived.
    Row { needs: Needs::WebBody, ..row("every declared byte read is a finished upload",
        &["POST /exact HTTP/1.1\nHost: a\nContent-Length: 1\n\nxGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 1\nDATE\n\nxHTTP/1.1 200 OK\ncontent-length: 5\nDATE\n\nhello", 2) },
    Row { needs: Needs::WebBody, ..row("chunks are finished only at their end",
        &["POST /exact HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n1\nx\n0\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 1\nconnection: close\nDATE\n\nx", 1) },
    // Here the content is a request itself, and another follows it. Neither may be answered.
    Row { needs: Needs::HeadDecision, ..row("content that nobody has read is no request",
        &["POST /early HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 403 Forbidden\ncontent-length: 2\nconnection: close\nDATE\n\nno", 1) },
    Row { needs: Needs::HeadDecision, ..row("nor is that of a request without a route",
        &["POST /missing HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 404 Not Found\ncontent-length: 0\nconnection: close\nDATE\n\n", 0) },
    row("nor that of a request whose expectation is refused",
        &["POST /echo HTTP/1.1\nHost: a\nExpect: odd\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 417 Expectation Failed\ncontent-length: 0\nconnection: close\nDATE\n\n", 0),
    Row { needs: Needs::WebBody, ..row("nor what is over the limit of the route",
        &["POST /echo HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 413 Content Too Large\ncontent-length: 0\nconnection: close\nDATE\n\n", 0) },
    Row { needs: Needs::WebBody, ..row("nor the rest of what was read in part",
        &["POST /exact HTTP/1.1\nHost: a\nContent-Length: 32\n\nxGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 1\nconnection: close\nDATE\n\nx", 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Handler, ErrorKind::NotFound)], ..row("nor what a handler left that failed",
        &["POST /fail-early HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 500 Internal Server Error\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
    Row { needs: Needs::WebBody, panics: Some(Phase::Handler), ..row("nor what a handler left that panicked",
        &["POST /panic-early HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, ..row("nor what a layer has put another request in the place of",
        &["POST /swapped HTTP/1.1\nHost: a\nContent-Length: 31\n\nGET /text HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"],
        "HTTP/1.1 200 OK\ncontent-length: 1\nconnection: close\nDATE\n\nx", 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::Other)),
        want: Want::Cut("HTTP/1.1 200 OK\ntransfer-encoding: chunked\nDATE\n\n3\nabc\n0\n\n"),
        ..row("nothing is answered behind a reply that broke off",
        &["GET /cut HTTP/1.1\nHost: a\n\nGET /text HTTP/1.1\nHost: a\n\n"], "", 1) },
    Row { needs: Needs::WebBody, failures: &[(Phase::Response, ErrorKind::InvalidInput)], ..row("an unread upload is not handed over",
        &["POST /switch-early HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: demo\nTransfer-Encoding: chunked\n\n1\nx\n0\n\n"],
        INVALID, 1) },
    Row { needs: Needs::WebBody, ends: Some((Phase::Response, ErrorKind::UnexpectedEof)),
        want: Want::Cut("HTTP/1.1 200 OK\ncontent-length: 1\nconnection: close\nDATE\n\nb"),
        ..row("a body does not outlive its handler", &["POST /relay HTTP/1.1\nHost: a\nContent-Length: 2\n\nab"], "", 1) },
    Row { needs: Needs::WebBody, upload: Some(JUMPED), failures: &[(Phase::Body, ErrorKind::TimedOut)],
        ..row("the total budget covers what had arrived in time",
        &["POST /late HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n1\nx\n0\n\n"],
        "HTTP/1.1 408 Request Timeout\ncontent-length: 0\nconnection: close\nDATE\n\n", 1) },
];

fn crlf(text: &str) -> Vec<u8> {
    text.replace("DATE", "date: Thu, 01 Jan 1970 00:00:00 GMT")
        .replace('\n', "\r\n")
        .into_bytes()
}

impl Row {
    fn runs_on(&self, driver: Driver, delivery: Delivery) -> bool {
        let web = !matches!(driver, Callback | CallbackServer | Stub);
        let able = match self.needs {
            Needs::Nothing => true,
            Needs::HeadDecision => driver != Stub,
            Needs::Streaming => web || driver == Stub,
            Needs::Collector => !web,
            Needs::WebBody => web,
            Needs::Taker => matches!(driver, Web | Tokio) && delivery == Whole,
            Needs::Listener => matches!(driver, CallbackServer | WebServer | TokioServer),
            Needs::NoTaker => web && !matches!(driver, Web | Tokio),
            Needs::Together => delivery == Whole,
            Needs::Runtime => matches!(driver, Tokio | TokioServer | Memory),
            Needs::Worker => web && driver != WebServer,
            Needs::Admission => {
                matches!(driver, CallbackServer | Stub | WebServer | TokioServer)
            }
        };
        let interactive = self.end != End::Eof || self.send.len() > 1;
        // A stall can cost its budget in real time. Fragments are not its subject.
        let slow = matches!(self.end, End::Stall(_)) && delivery == Drip;
        able && !slow && !(driver == Memory && interactive)
    }
    fn segments(&self) -> Vec<Vec<u8>> {
        self.send.iter().map(|s| crlf(s)).collect()
    }
    fn exchange(&self) -> ExchangeConfig {
        let wait = |phase| {
            if self.end == End::Stall(phase) {
                SHORT
            } else {
                UNUSED_BUDGET
            }
        };
        let mut cfg = ExchangeConfig {
            head_errors: self.head_errors,
            unknown_expectations: if self.route_expect {
                straumr_server::UnknownExpectations::Route
            } else {
                straumr_server::UnknownExpectations::Refuse
            },
            head_timeouts: HeadTimeouts {
                head: straumr_base::time::Timeout::After(wait(Phase::Head)),
                idle: Some(straumr_base::time::Timeout::After(wait(Phase::Setup))),
            },
            ..ExchangeConfig::streaming()
        };
        cfg.limits = cfg.limits.with_max_body(BodyLimit(self.max_body));
        if let Some(all) = self.budgets {
            cfg.head_timeouts = HeadTimeouts {
                head: all,
                idle: Some(all),
            };
        }
        cfg
    }
    fn admission(&self, usual: Admission) -> Admission {
        if let Some(all) = self.budgets {
            return Admission {
                admission_timeout: all,
                handshake_timeout: all,
                accept_retry: straumr_server::NonZeroDuration::new(Duration::MAX).unwrap(),
                drain_timeout: all,
                ..usual
            };
        }
        if !self.queued {
            return usual;
        }
        Admission {
            max_connections: 1,
            max_pending: 1,
            admission_timeout: straumr_base::time::Timeout::After(Duration::from_secs(3600)),
            // Nothing here shakes hands.
            handshake_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
            ..usual
        }
    }
    fn callback(&self, transport: TransportConfig) -> blocking::Config {
        let usual = blocking::Config::default();
        blocking::Config {
            admission: self.admission(usual.admission),
            transport,
            exchange: self.exchange(),
            collection_limit: BodyLimit(LIMIT),
            body_timeout: self
                .budgets
                .or(self.upload.map(Into::into))
                .unwrap_or(UNUSED_BUDGET.into()),
            ..usual
        }
    }
    fn web(&self, transport: TransportConfig) -> web::Config {
        web::Config {
            transport,
            exchange: self.exchange(),
            upload_timeout: self
                .budgets
                .or(self.upload.map(Into::into))
                .unwrap_or(UNUSED_BUDGET.into()),
            upload_total: self
                .budgets
                .or(self.upload.map(Into::into))
                .unwrap_or(straumr_base::time::Timeout::Off),
            // Nothing is kept, so rows that wait also cover starting over.
            idle_buffer_bytes: 0,
            silence: self.budgets.unwrap_or(UNUSED_BUDGET.into()),
            ..web::Config::default()
        }
    }
    fn check(&self, at: &str, driver: Driver, out: &[u8]) {
        let text = String::from_utf8_lossy(out);
        match self.want {
            Want::Cut(full) => {
                let full = crlf(full);
                assert!(
                    full.starts_with(out) && out.len() < full.len(),
                    "{at}\n{text}"
                );
                // The in-memory driver returns the error in place of its bytes.
                assert!(
                    driver == Memory || text.contains("\r\n\r\n"),
                    "{at}\n{text}"
                );
            }
            // The wording is the engine's, and this is not its test.
            Want::Wire(want) if want.contains("\nDETAIL") => {
                let (status, rest) = want.split_once('\n').unwrap();
                let (head, body) = text.split_once("\r\n\r\n").expect(at);
                assert!(head.starts_with(&format!("{status}\r\n")), "{at}\n{text}");
                assert!(head.contains("\r\nconnection: close"), "{at}\n{text}");
                assert_eq!(body.is_empty(), rest.ends_with("HEAD"), "{at}\n{text}");
            }
            Want::Wire("TWICE GZIP") => {
                assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 3, "{at}\n{text}");
                assert_eq!(
                    text.matches("\r\n0\r\n\r\nHTTP/1.1 ").count(),
                    2,
                    "{at}\n{text}"
                );
            }
            Want::Wire(want) => {
                assert_eq!(text, String::from_utf8(crlf(want)).unwrap(), "{at}");
            }
        }
    }
}

fn transport(row: &Row) -> TransportConfig {
    TransportConfig {
        clocks: Clocks {
            wall: straumr_base::Shared::new(HandClock::dated(
                straumr_base::time::UnixSecond::EPOCH,
            )),
            monotonic: Some(straumr_base::Shared::new(SkewedClock::new(|| {
                Duration::from_secs(SKEW.load(Ordering::SeqCst))
            }))),
        },
        write_timeout: row.budgets.unwrap_or(row.write_timeout),
        connection_timeout: row.budgets.unwrap_or(straumr_base::time::Timeout::Off),
        tcp: straumr_server::TcpOptions {
            // The kernel takes neither as it is.
            user_timeout_floor: row.budgets.map_or_else(
                || straumr_server::TcpOptions::default().user_timeout_floor,
                |_| Duration::from_nanos(1),
            ),
            keepalive: row.budgets.unwrap_or(straumr_base::time::Timeout::Off),
        },
        ..TransportConfig::default()
    }
}

type Calls = Arc<AtomicUsize>;

// The matrix runs one case at a time, joining the driver before observing
// counts. Suppressing a body releases its producer without invoking it.
static STARTED: AtomicUsize = AtomicUsize::new(0);
static RELEASED: AtomicUsize = AtomicUsize::new(0);
struct Producer;
impl Producer {
    fn start(&self) {
        STARTED.fetch_add(1, Ordering::SeqCst);
    }
}
impl Drop for Producer {
    fn drop(&mut self) {
        RELEASED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Gives capitals, and `last` at the end.
struct Upper(io::Result<&'static [u8]>, fn(u64) -> Option<u64>);
impl web::BodyFilter for Upper {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.extend(data.iter().map(u8::to_ascii_uppercase));
        Ok(())
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        out.extend_from_slice(std::mem::replace(&mut self.0, Ok(b""))?);
        Ok(())
    }
    fn length(&self, source: Option<u64>) -> Option<u64> {
        source.and_then(self.1)
    }
}
/// Gives `abc` for whatever comes first and nothing else.
struct Abc(bool);
impl web::BodyFilter for Abc {
    fn push(&mut self, _: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if !std::mem::replace(&mut self.0, true) {
            out.extend_from_slice(b"abc");
        }
        Ok(())
    }
    fn length(&self, _: Option<u64>) -> Option<u64> {
        Some(3)
    }
}
/// Nothing comes out of it, or nobody may ask it.
struct Never(bool);
impl web::BodyFilter for Never {
    fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
        assert!(self.0, "nobody gets this");
        Ok(())
    }
    fn finish(&mut self, _: &mut Vec<u8>) -> io::Result<()> {
        assert!(self.0, "nobody gets this");
        Ok(())
    }
    fn length(&self, _: Option<u64>) -> Option<u64> {
        Some(0)
    }
}
/// `abc` from each kind of source.
fn abc(kind: &str) -> Reply {
    let ok = straumr_server::Head::new(FinalStatus::OK);
    match kind {
        "writer" => Reply::writer(ok, Some(3), |out| {
            out.write_all(b"abc")?;
            out.flush()
        }),
        "reader" => Reply::reader(ok, Some(3), &b"abc"[..]),
        "stream" => Reply::stream(ok, Some(3), &b"abc"[..]),
        _ => ok.body(&b"abc"[..]).into(),
    }
}
const TEXT: &[u8] = b"hello";

/// The replies that need no more than the head, for every kind of driver.
fn plain(head: &straumr_http_core::RequestMessage<'_>) -> Option<Response> {
    let ok = Response::new(FinalStatus::OK);
    Some(match (head.method_str(), head.target()) {
        ("CONNECT", "ok.test:443") => ok,
        ("CONNECT", "nc.test:443") => Response::new(FinalStatus::NO_CONTENT),
        ("CONNECT", "no.test:443") => Response::new(FinalStatus::FORBIDDEN),
        (_, "/text") => ok.body(TEXT),
        (_, "/bare") => ok,
        (_, "/empty") => ok.body(&b""[..]),
        (_, "/outdated") => Response::upgrade_required("demo"),
        (_, "/switch") => ok.header("upgrade", "demo"),
        (_, "/invalid") => ok.header("bad name", "x"),
        (_, "/full204") => Response::new(FinalStatus::NO_CONTENT).body(&b"x"[..]),
        (_, "/early") => Response::new(FinalStatus::FORBIDDEN).body(&b"no"[..]),
        _ => return None,
    })
}

type Complete = fn(Result<Vec<u8>, ReceiveError>) -> Response;
fn callback(calls: Calls) -> impl Fn(&RequestHead<'_>) -> Decision<Complete> + Send + Sync {
    let mut routes = Router::default();
    for path in [
        "/text",
        "/bare",
        "/empty",
        "/invalid",
        "/full204",
        "/switch",
        "/outdated",
    ] {
        routes.insert(Method::GET, path, ());
    }
    for path in ["/echo", "/early"] {
        routes.insert(Method::POST, path, ());
    }
    move |head| {
        if head.method() != Method::CONNECT
            && let Err(refusal) = routes.resolve(head)
        {
            return Decision::Respond(refusal);
        }
        calls.fetch_add(1, Ordering::SeqCst);
        match plain(head) {
            Some(response) => Decision::Respond(response),
            None => Decision::ReadBody(|body| match body {
                Ok(bytes) => Response::new(FinalStatus::OK).body(bytes),
                Err(error) => Response::new(error.status()),
            }),
        }
    }
}

fn scripted(call: &stub::Call) -> stub::Reply {
    let head = call.head.view();
    let ok = || Response::new(FinalStatus::OK);
    let parts = || [b"abc".to_vec(), b"def".to_vec()];
    match head.path() {
        "/stream" => stub::Reply::stream(FinalStatus::OK, None, parts()),
        "/stream6" => stub::Reply::stream(FinalStatus::OK, Some(6), parts()),
        _ => stub::Reply::new(plain(&head).unwrap_or_else(|| ok().body(call.body.clone()))),
    }
}

fn app(row: &Row, calls: &Calls) -> App {
    let mut app = App::default();
    app.max_workers(row.max_workers);
    let tunnels = Arc::clone(calls);
    app.routes.layer(move |req, next| {
        let tunnel = (req.head().method() == Method::CONNECT).then(|| {
            tunnels.fetch_add(1, Ordering::SeqCst);
            plain(&req.head()).unwrap()
        });
        async move {
            match tunnel {
                Some(response) => response.into(),
                None => next.run(req).await,
            }
        }
    });
    let mut get = |path: &'static str, reply: fn(&web::Request) -> Reply| {
        let calls = Arc::clone(calls);
        app.routes.add(
            Method::GET,
            path,
            BodyLimit(0),
            straumr_server::web::Handler::future(move |req| {
                calls.fetch_add(1, Ordering::SeqCst);
                let reply = reply(&req);
                async move { reply }
            }),
        );
    };
    for path in [
        "/text",
        "/bare",
        "/empty",
        "/invalid",
        "/full204",
        "/outdated",
    ] {
        get(path, |req| plain(&req.head()).unwrap().into());
    }
    get("/switch", |_| {
        Reply::upgrade(Response::switching_protocols("demo"), ())
    });
    fn parts(out: &mut dyn Write) -> io::Result<()> {
        out.write_all(b"abc")?;
        out.flush()?;
        out.write_all(b"def")
    }
    get("/stream", |_| Reply::writer(FinalStatus::OK, None, parts));
    get("/stream6", |_| {
        Reply::writer(FinalStatus::OK, Some(6), parts)
    });
    get("/cut", |_| {
        Reply::writer(FinalStatus::OK, None, |out| {
            out.write_all(b"abc")?;
            out.flush()?;
            Err(ErrorKind::Other.into())
        })
    });
    fn panics(out: &mut dyn Write) -> io::Result<()> {
        out.write_all(b"abc")?;
        out.flush()?;
        panic!("{}", PANIC)
    }
    get("/cut-panic", |_| {
        Reply::writer(FinalStatus::OK, None, panics)
    });
    get("/full-panic", |_| {
        Reply::writer(FinalStatus::OK, Some(3), panics)
    });
    get("/full", |_| {
        Reply::writer(FinalStatus::OK, Some(3), |out| {
            out.write_all(b"abc")?;
            out.flush()?;
            Err(ErrorKind::Other.into())
        })
    });
    get("/zero", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |_| Ok(()))
    });
    get("/zero-writer", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |out| {
            out.write_all(b"x")?;
            Err(ErrorKind::PermissionDenied.into())
        })
    });
    get("/zero-reader", |_| {
        struct Once(bool, Producer);
        impl Read for Once {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                assert!(!std::mem::replace(&mut self.0, true), "asked again");
                self.1.start();
                buf[0] = b'x';
                Ok(1)
            }
        }
        Reply::reader(FinalStatus::OK, Some(0), Once(false, Producer))
    });
    get("/reset", |_| {
        let producer = Producer;
        Reply::writer(FinalStatus::RESET_CONTENT, Some(0), move |_| {
            producer.start();
            Ok(())
        })
    });
    get("/reset-lie", |_| {
        let producer = Producer;
        Reply::writer(FinalStatus::RESET_CONTENT, Some(0), move |out| {
            producer.start();
            out.write_all(b"x")
        })
    });
    get("/reset-stream", |_| {
        let producer = Producer;
        Reply::writer(FinalStatus::RESET_CONTENT, None, move |_| {
            producer.start();
            panic!("nobody gets this")
        })
    });
    get("/zero-panic", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |_| panic!("{}", PANIC))
    });
    get("/fail", |_| io::Error::from(ErrorKind::NotFound).into());
    get("/short", |_| {
        Reply::writer(FinalStatus::OK, Some(6), |out| out.write_all(b"abc"))
    });
    get("/packed", |req| {
        Reply::writer(FinalStatus::OK, None, |_| {
            panic!("there is no worker to run this")
        })
        .compress(&req.head())
    });
    get("/piped", |req| {
        Reply::writer(FinalStatus::OK, None, parts).compress(&req.head())
    });

    get("/packed-invalid", |req| {
        let head = straumr_server::Head::new(FinalStatus::OK).header("bad name", "x");
        Reply::writer(head, None, |_| panic!("nobody gets this")).compress(&req.head())
    });
    get("/zero-invalid", |_| {
        let head = straumr_server::Head::new(FinalStatus::OK).header("bad name", "x");
        Reply::writer(head, Some(0), |_| panic!("nobody gets this"))
    });
    get("/filter", |_| {
        Reply::writer(FinalStatus::OK, None, parts)
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
    });
    get("/filter6", |_| {
        Reply::writer(FinalStatus::OK, Some(6), parts)
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
    });
    get("/filter-text", |_| {
        Reply::from(Response::new(FinalStatus::OK).body(TEXT))
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
    });
    get("/filter-bare", |_| {
        Reply::from(Response::new(FinalStatus::OK))
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
            .filter_body(Upper(Ok(b"?"), |n| n.checked_add(1)))
    });
    get("/filter-empty", |_| {
        Reply::from(Response::new(FinalStatus::OK).body(&b""[..]))
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
    });
    get("/filter204", |_| {
        Reply::from(Response::new(FinalStatus::NO_CONTENT)).filter_body(Never(false))
    });
    get("/fill", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |_| Ok(()))
            .filter_body(Upper(Ok(b"!"), |n| n.checked_add(1)))
    });
    get("/take", |_| abc("writer").filter_body(Never(true)));
    get("/fill-lie", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |out| {
            assert!(out.write_all(b"x").is_err());
            Ok(())
        })
        .filter_body(Upper(Ok(b"!"), |_| None))
    });
    get("/empty-lie", |_| {
        Reply::writer(FinalStatus::OK, Some(0), |_| Ok(())).filter_body(Upper(Ok(b"!"), Some))
    });
    for path in ["/last-writer", "/last-reader", "/last-stream", "/last-text"] {
        get(path, |req| {
            let kind = req.head().path().rsplit('-').next().unwrap().to_owned();
            abc(&kind).filter_body(Upper(Err(ErrorKind::InvalidData.into()), |_| None))
        });
    }
    get("/filter-invalid", |_| {
        let head = straumr_server::Head::new(FinalStatus::OK).header("bad name", "x");
        Reply::writer(head, Some(0), |_| panic!("nobody gets this")).filter_body(Never(false))
    });
    for path in [
        "/between-writer",
        "/between-reader",
        "/between-stream",
        "/between-text",
    ] {
        // The first promises a byte more than there is. The other has given
        // all of its own by then.
        get(path, |req| {
            let kind = req.head().path().rsplit('-').next().unwrap().to_owned();
            abc(&kind)
                .filter_body(Upper(Ok(b""), |n| n.checked_add(1)))
                .filter_body(Abc(false))
        });
    }
    for path in ["/late-writer", "/late-reader", "/late-stream", "/late-text"] {
        get(path, |req| {
            let kind = req.head().path().rsplit('-').next().unwrap().to_owned();
            abc(&kind)
                .filter_body(Abc(false))
                .filter_body(Upper(Err(ErrorKind::InvalidData.into()), Some))
        });
    }
    get("/timer-writer", |_| {
        Reply::writer(FinalStatus::OK, Some(5), |out| {
            // real-time: a timer is what needs the runtime.
            let pause = async { tokio::time::sleep(Duration::from_millis(1)).await };
            tokio::runtime::Handle::current().block_on(pause);
            out.write_all(TEXT)
        })
    });
    if row.needs == Needs::Runtime {
        app.routes.sync_layer(|req, next| next.run(req));
    }
    let timed = Arc::clone(calls);
    app.routes.add(
        Method::GET,
        "/timer",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            timed.fetch_add(1, Ordering::SeqCst);
            async {
                // real-time: a timer is what needs the runtime.
                tokio::time::sleep(Duration::from_millis(1)).await;
                Response::new(FinalStatus::OK).body(TEXT)
            }
        }),
    );

    let panicked = Arc::clone(calls);
    app.routes.add(
        Method::GET,
        "/panic",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| -> Response {
            panicked.fetch_add(1, Ordering::SeqCst);
            panic!("{}", PANIC)
        }),
    );
    // There is room for a request in the content of these.
    for path in [
        "/early",
        "/exact",
        "/fail-early",
        "/panic-early",
        "/swapped",
    ] {
        let calls = Arc::clone(calls);
        let route = app.routes.add(
            Method::POST,
            path,
            BodyLimit(64),
            straumr_server::web::Handler::blocking(move |req| {
                calls.fetch_add(1, Ordering::SeqCst);
                match path {
                    "/early" => plain(&req.head()).unwrap().into(),
                    "/fail-early" => io::Error::from(ErrorKind::NotFound).into(),
                    "/panic-early" => panic!("{}", PANIC),
                    _ => {
                        let mut byte = [0];
                        req.body().blocking().read_exact(&mut byte).unwrap();
                        Reply::from(Response::new(FinalStatus::OK).body(byte.to_vec()))
                    }
                }
            }),
        );
        if path == "/swapped" {
            route.layer(|_, next| {
                let other = web::Request::build(Method::POST, "/").header("host", "a");
                next.run(other.body("x").unwrap())
            });
        }
    }
    let mut post = |path: &'static str, reply: fn(web::Request) -> Reply| {
        let calls = Arc::clone(calls);
        app.routes.add(
            Method::POST,
            path,
            BodyLimit(LIMIT),
            straumr_server::web::Handler::blocking(move |req| {
                calls.fetch_add(1, Ordering::SeqCst);
                reply(req)
            }),
        );
    };
    post("/pass", |req| {
        let body = req.body().blocking().collect(BodyLimit(u64::MAX));
        body.map(|bytes| Response::new(FinalStatus::OK).body(bytes))
            .into()
    });
    post("/switch-read", |req| {
        let body = req.body().blocking().collect(BodyLimit(u64::MAX));
        assert_eq!(body.unwrap(), b"x");
        Reply::upgrade(Response::switching_protocols("demo"), ())
    });
    // The driver answers for a failed upload, whatever the handler says.
    post("/echo", |req| {
        let body = req.body().blocking().collect(BodyLimit(u64::MAX));
        Response::new(FinalStatus::OK)
            .body(body.unwrap_or_default())
            .into()
    });
    post("/switch-early", |req| {
        req.body().blocking().read_exact(&mut [0]).unwrap();
        Reply::upgrade(Response::switching_protocols("demo"), ())
    });
    post("/late", |req| {
        let mut body = req.body().blocking();
        body.read_exact(&mut [0]).unwrap();
        SKEW.fetch_add(JUMPED.as_secs() + 1, Ordering::SeqCst);
        assert!(body.read(&mut [0]).is_err());
        Response::new(FinalStatus::OK).into()
    });
    let relayed = Arc::clone(calls);
    app.routes.add(
        Method::POST,
        "/relay",
        BodyLimit(LIMIT),
        straumr_server::web::Handler::future(move |mut req| {
            relayed.fetch_add(1, Ordering::SeqCst);
            async move {
                req.reader().read_exact(&mut [0]).await.unwrap();
                Reply::stream(FinalStatus::OK, Some(1), req.body().take(1))
            }
        }),
    );
    app
}

/// A peer without a socket, under the control of the row.
struct Script {
    segments: std::collections::VecDeque<Vec<u8>>,
    drip: bool,
    end: End,
    finished: bool,
    out: Arc<Mutex<Vec<u8>>>,
}
impl Script {
    fn output(&self) -> std::sync::MutexGuard<'_, Vec<u8>> {
        self.out.lock().unwrap()
    }
}
impl crate::script::Script for Script {
    fn receive(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        if self.segments.front().is_some_and(Vec::is_empty) {
            self.segments.pop_front();
            if !self.segments.is_empty() && !self.finished {
                assert!(self.output().ends_with(CONTINUE));
            }
        }
        let Some(next) = self.segments.front_mut() else {
            // A stalled peer leaves once it has its answer.
            if self.end == End::Eof || self.finished {
                return Ok(0);
            }
            // real-time: model a socket that waits for the read slice before returning.
            thread::sleep(wait);
            return Err(ErrorKind::WouldBlock.into());
        };
        let n = next
            .len()
            .min(if self.drip { 1 } else { usize::MAX })
            .min(buf.len());
        buf[..n].copy_from_slice(&next[..n]);
        next.drain(..n);
        Ok(n)
    }
    fn send(&mut self, data: &[u8], _: straumr_base::time::Remaining) -> io::Result<usize> {
        self.output().extend_from_slice(data);
        Ok(data.len())
    }
    fn finish(&mut self) {
        self.finished = true;
    }
}

/// Hands its driver one byte per read, however much has arrived. A pipe that
/// holds a single byte would do that too, and lock up as soon as both sides
/// have something to say.
struct ByByte(tokio::io::DuplexStream);
impl tokio::io::AsyncRead for ByByte {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut byte = [0];
        let mut one = tokio::io::ReadBuf::new(&mut byte);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut one))?;
        buf.put_slice(one.filled());
        Poll::Ready(Ok(()))
    }
}
impl tokio::io::AsyncWrite for ByByte {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The same peer on a socket. A driver that gave up may reset it.
fn talk(addr: SocketAddr, segments: &[Vec<u8>], end: End, queued: bool) -> Vec<u8> {
    let connect = || {
        Peer::new(
            TcpStream::connect_timeout(&addr, straumr_test_wait::patience()).unwrap(),
            UNUSED_BUDGET,
        )
    };
    let ahead = queued.then(|| {
        let mut ahead = connect();
        ahead.write_all(b"POST /echo HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n")
            .unwrap();
        // Its own head is done with once this arrives.
        ahead.read_exact(&mut [0; CONTINUE.len()]).unwrap();
        ahead
    });
    let mut peer = if matches!(end, End::Reset) {
        Peer::connect_to_reset(addr, UNUSED_BUDGET)
    } else {
        connect()
    };
    let mut out = Vec::new();
    for (i, segment) in segments.iter().enumerate() {
        while i > 0 && !out.ends_with(CONTINUE) {
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            out.push(byte[0]);
        }
        peer.write_all(segment).unwrap();
    }
    if let Some(mut ahead) = ahead {
        // There is room for one to wait, so a third is turned away as soon
        // as this one does.
        let _third = TcpStream::connect_timeout(&addr, straumr_test_wait::patience()).unwrap();
        eventually("somebody to be turned away", || {
            REJECTED.swap(0, Ordering::SeqCst) != 0
        });
        SKEW.fetch_add(UNUSED_BUDGET.as_secs() + 1, Ordering::SeqCst);
        ahead.write_all(b"x").unwrap();
        let mut reply = Vec::new();
        ahead.read_to_end(&mut reply).unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200 ") && reply.ends_with(b"x"));
    }
    match end {
        End::Eof => peer.shutdown(Shutdown::Write).unwrap(),
        End::Stall(_) => {}
        End::Reset => return out,
    }
    receive(peer, out)
}

fn receive(mut peer: Peer, mut out: Vec<u8>) -> Vec<u8> {
    if let Err(error) = peer.read_to_end(&mut out) {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    }
    out
}

static SEEN: Mutex<Vec<Failure>> = Mutex::new(Vec::new());
static REJECTED: AtomicUsize = AtomicUsize::new(0);
static REFUSED: Mutex<Vec<ServerRefusal>> = Mutex::new(Vec::new());
static PANICS: Mutex<Vec<Phase>> = Mutex::new(Vec::new());

struct Outcome {
    out: Vec<u8>,
    /// From the standalone drivers.
    result: Result<(), ConnectionError>,
    /// From all that have a channel for it.
    events: Option<Vec<(Failure, FailureCause)>>,
    /// Those from the same channel.
    panics: Vec<Phase>,
    refused: usize,
    leftover: Option<Vec<u8>>,
    /// Whether the stub's expectations were met.
    verified: Option<bool>,
}
impl Outcome {
    /// Wherever the driver has no channel, or nobody else may keep it open.
    fn new(out: Vec<u8>, events: Option<mpsc::Receiver<ListenerEvent>>) -> Self {
        let mut panics = Vec::new();
        let mut refused = 0;
        let events = events.map(|events| {
            events
                .iter()
                .filter_map(|event| match event {
                    ListenerEvent::Panicked { phase, .. } => {
                        panics.push(phase);
                        None
                    }
                    ListenerEvent::Failure {
                        phase,
                        error,
                        cause,
                        ..
                    } => Some(((phase, error.kind()), cause)),
                    ListenerEvent::Refused { total, .. } => {
                        refused += 1;
                        assert_eq!(total, refused as u64);
                        None
                    }
                    _ => None,
                })
                .collect()
        });
        Self {
            out,
            result: Ok(()),
            events,
            panics,
            refused,
            leftover: None,
            verified: None,
        }
    }
}

fn split<T>(
    result: Result<Option<T>, ConnectionError>,
) -> (Result<(), ConnectionError>, Option<T>) {
    match result {
        Ok(up) => (Ok(()), up),
        Err(error) => (Err(error), None),
    }
}

fn run(row: &Row, driver: Driver, delivery: Delivery, calls: &Calls) -> Outcome {
    let segments = row.segments();
    let out = Arc::new(Mutex::new(Vec::new()));
    // A partial head must arrive before expiry or the server sees an idle connection.
    let partial =
        row.end == End::Stall(Phase::Head) && row.send.iter().any(|part| !part.trim().is_empty());
    let mut transport = transport(row);
    if partial && !matches!(driver, Tokio | TokioServer) {
        let tick = Duration::from_millis(1);
        transport.clocks.monotonic = Some(HandClock::ticking(tick).handle());
        transport.read_slice = straumr_server::NonZeroDuration::new(tick).unwrap();
    }
    // A blocking driver has the bytes before its first budget begins. It
    // checks the time again between read slices, including on a silent peer.
    let listener = || {
        let segments = &segments;
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let sent = partial.then(|| {
            assert_eq!(segments.len(), 1);
            let mut peer = Peer::loopback(addr);
            peer.write_all(&segments[0]).unwrap();
            peer
        });
        (listener, move || match sent {
            Some(peer) => receive(peer, Vec::new()),
            None => talk(addr, segments, row.end, row.queued),
        })
    };
    let script = || Script {
        segments: segments.clone().into(),
        drip: delivery == Drip,
        end: row.end,
        finished: false,
        out: Arc::clone(&out),
    };
    let (tx, events) = mpsc::sync_channel(16);
    let sink = || EventSink::new(tx.clone());
    let rt = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    match driver {
        Callback => {
            let handler = callback(Arc::clone(calls));
            let result = blocking::serve_connection(
                script::Wire(script()),
                row.callback(transport),
                straumr_server::ConnectionInfo::default(),
                sink(),
                handler,
            );
            drop(tx);
            Outcome {
                result,
                ..Outcome::new(out.lock().unwrap().clone(), Some(events))
            }
        }
        Web => {
            let app = app(row, calls);
            let result = web::serve_connection(
                script::Wire(script()),
                &app,
                row.web(transport),
                ContextInfo::default(),
                sink().into(),
            );
            let (result, up) = split(result);
            drop(tx);
            Outcome {
                result,
                leftover: up.map(|(up, _)| up.leftover),
                ..Outcome::new(out.lock().unwrap().clone(), Some(events))
            }
        }
        Memory => {
            let (app, input) = (app(row, calls), segments.concat());
            // It needs a runtime only as far as the application does.
            let result = if row.needs == Needs::Runtime {
                rt().block_on(app.exchange(&input, row.web(transport)))
            } else {
                block_on(app.exchange(&input, row.web(transport)))
            };
            // The bytes before the error are not returned.
            let (result, out) = match result {
                Ok(out) => (Ok(()), out),
                Err(error) => (Err(error), Vec::new()),
            };
            Outcome {
                result,
                ..Outcome::new(out, None)
            }
        }
        CallbackServer => {
            let (listener, client) = listener();
            let server = blocking::Server::from_listener(listener, row.callback(transport))
                .unwrap()
                .with_events(tx);
            let stop = server.shutdown_handle();
            let handler = callback(Arc::clone(calls));
            let task = thread::spawn(move || server.serve(handler));
            let out = client();
            stop.shutdown();
            assert_eq!(
                straumr_test_wait::joined("task", patience(), task)
                    .unwrap()
                    .survivors(),
                0
            );
            Outcome::new(out, Some(events))
        }
        WebServer => {
            let (listener, client) = listener();
            let mut server = web::blocking::Server::new(app(row, calls))
                .tcp(listener)
                .with_events(tx);
            server.config = row.web(transport);
            server.admission = row.admission(server.admission);
            if let Some(all) = row.budgets {
                server.worker_idle_timeout = all;
                server.poll_retry = straumr_server::NonZeroDuration::new(Duration::MAX).unwrap();
            }
            let stop = server.shutdown_handle();
            let task = thread::spawn(move || server.serve());
            let out = client();
            stop.shutdown();
            assert_eq!(
                straumr_test_wait::joined("task", patience(), task)
                    .unwrap()
                    .survivors(),
                0
            );
            Outcome::new(out, Some(events))
        }
        Stub => {
            // A failed upload never becomes a call the rules could match.
            let incomplete = row.failures.iter().any(|f| f.0 == Phase::Body);
            let times = row.calls - usize::from(incomplete);
            let counter = Arc::clone(calls);
            let (listener, client) = listener();
            let stub = Stub::from_listener(
                listener,
                vec![Rule::scripted(
                    times,
                    |_| true,
                    move |call| {
                        counter.fetch_add(1, Ordering::SeqCst);
                        scripted(call)
                    },
                )],
                row.callback(transport),
                stub::DEFAULT_RETAINED_CALLS,
            )
            .unwrap();
            let out = client();
            let verified = stub.verified();
            assert_eq!(verified, !incomplete, "{}", row.name);
            // An unfinished call stays an error of the test that caused it.
            let dropped = catch_unwind(AssertUnwindSafe(|| drop(stub)));
            assert_eq!(dropped.is_ok(), verified);
            Outcome {
                verified: Some(verified),
                ..Outcome::new(out, None)
            }
        }
        Tokio => {
            let app = app(row, calls);
            let mut config = row.web(transport);
            if partial {
                config.transport.clocks.monotonic = None;
            }
            let end = row.end;
            let (result, leftover, out) = rt().block_on(async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                if partial {
                    tokio::time::pause();
                }
                let (stream, mut peer) = tokio::io::duplex(1 << 16);
                let client = async {
                    let mut out = Vec::new();
                    for (i, segment) in segments.iter().enumerate() {
                        while i > 0 && !out.ends_with(CONTINUE) {
                            out.push(peer.read_u8().await.unwrap());
                        }
                        // A refusal may come before the last byte is taken.
                        drop(peer.write_all(segment).await);
                    }
                    if end == End::Eof {
                        peer.shutdown().await.unwrap();
                    }
                    peer.read_to_end(&mut out).await.unwrap();
                    drop(peer);
                    out
                };
                let info = ContextInfo::default();
                // The stream goes with the result, or the peer waits for more.
                let server = async {
                    if delivery == Drip {
                        let served = runtime::serve_connection(
                            runtime::Opening::new(config).cleartext(ByByte(stream)),
                            &app,
                            info,
                            sink().into(),
                        );
                        served.await.map(|up| up.map(|(up, _)| up.leftover))
                    } else {
                        let served = runtime::serve_connection(
                            runtime::Opening::new(config).cleartext(stream),
                            &app,
                            info,
                            sink().into(),
                        );
                        served.await.map(|up| up.map(|(up, _)| up.leftover))
                    }
                };
                let (out, result) = woken_within(patience(), async { join_woken!(client, server) })
                    .await
                    .unwrap();
                let (result, leftover) = split(result);
                (result, leftover, out)
            });
            drop(tx);
            Outcome {
                result,
                leftover,
                ..Outcome::new(out, Some(events))
            }
        }
        TokioServer => {
            let mut server = runtime::Server::new(app(row, calls)).with_events(tx);
            server.config = row.web(transport);
            server.admission = row.admission(server.admission);
            if let Some(all) = row.budgets {
                server.worker_idle_timeout = all;
            }
            let (end, queued) = (row.end, row.queued);
            let out = rt().block_on(async move {
                let listener = tokio::net::TcpListener::loopback();
                let addr = listener.local_addr().unwrap();
                let client =
                    tokio::task::spawn_blocking(move || talk(addr, &segments, end, queued));
                let (tx, rx) = tokio::sync::oneshot::channel();
                let stop = async { tx.send(client.await.unwrap()).unwrap() };
                if partial {
                    // Wait for real readability before the driver's first poll.
                    // Only a read that still needs more may spend the budget.
                    let clock = HandClock::new();
                    server.config.transport.clocks.monotonic = Some(clock.handle());
                    let _timer = clock.run_out(straumr_test_support::Wait::One(SHORT), || true);
                    server
                        .tcp_with(listener, stop, move |socket, opening| async move {
                            socket.readable().await?;
                            Ok(opening.cleartext(socket))
                        })
                        .await
                        .unwrap();
                } else {
                    server.tcp(listener, stop).await.unwrap();
                }
                rx.await.unwrap()
            });
            Outcome::new(out, Some(events))
        }
    }
}

/// Whether `cause` says whose failure this was. A handler may pass on what was
/// wrong with its request.
fn blamed((phase, kind): Failure, cause: FailureCause, row: &Row) -> bool {
    match (phase, kind) {
        (Phase::Response, _) => cause == FailureCause::Application,
        (Phase::Handler, ErrorKind::InvalidData) => {
            matches!(cause, FailureCause::Peer(peer) if !matches!(peer, straumr_server::HttpRule::OverLimit(_)))
        }
        (Phase::Handler, _) => cause == FailureCause::Application,
        (_, ErrorKind::TimedOut) => cause == FailureCause::Timeout,
        (Phase::Body, ErrorKind::ConnectionReset) => cause == FailureCause::Transport,
        (_, ErrorKind::InvalidData) if row.over => cause == FailureCause::Limit,
        (_, ErrorKind::InvalidData) if row.max_body < u64::MAX => matches!(
            cause,
            FailureCause::Peer(straumr_server::HttpRule::OverLimit(over))
                if (over.limit(), over.max()) == (straumr_server::LimitKind::Body, row.max_body)
        ),
        (_, ErrorKind::InvalidData) => {
            matches!(cause, FailureCause::Peer(peer) if !matches!(peer, straumr_server::HttpRule::OverLimit(_)))
        }
        _ => false,
    }
}

straumr_test_wait::isolated_test!(
    every_driver_serves_the_same_exchange,
    run_every_driver_serves_the_same_exchange,
    // All rows on all drivers take most of one patience even when nothing is stuck.
    5 * straumr_test_wait::patience()
);

fn run_every_driver_serves_the_same_exchange() {
    straumr_diagnostics::set_observer(|event| {
        let Some(event) = event.get::<Event>() else {
            return;
        };
        let failure = match event {
            Event::ServerFailed { phase, kind, .. } => (phase, kind.kind),
            // The stub's own name for a reply it cannot send.
            Event::ServerStubFailed {
                connection,
                kind,
                phase,
                ..
            } => {
                assert!(connection.server.is_some() && connection.id.is_some());
                (phase, kind.kind)
            }
            Event::ServerPanicked { phase, .. } => {
                PANICS.lock().unwrap().push(phase);
                return;
            }
            Event::ServerRefused { cause, .. } => {
                REFUSED.lock().unwrap().push(cause);
                return;
            }
            Event::ServerRejected { .. } => {
                REJECTED.fetch_add(1, Ordering::SeqCst);
                return;
            }
            _ => return,
        };
        SEEN.lock().unwrap().push(failure);
    })
    .expect("the only observer in this binary");

    for row in ROWS {
        let mut ran = 0;
        let mut causes: Option<Vec<FailureCause>> = None;
        for (driver, delivery) in HTTP1 {
            if !row.runs_on(driver, delivery) {
                continue;
            }
            ran += 1;
            let at = format!("{}: {driver:?}, {delivery:?}", row.name);
            SEEN.lock().unwrap().clear();
            let calls = Calls::default();
            let listens = matches!(driver, CallbackServer | WebServer | TokioServer | Stub);
            let ran = catch_unwind(AssertUnwindSafe(|| run(row, driver, delivery, &calls)));
            assert_eq!(
                (
                    STARTED.swap(0, Ordering::SeqCst),
                    RELEASED.swap(0, Ordering::SeqCst)
                ),
                row.producers,
                "{at}"
            );
            let panics = std::mem::take(&mut *PANICS.lock().unwrap());
            if row.panics.is_some() && !listens {
                // A caller of its own driver gets the panic.
                let payload = ran.err().expect(&at);
                let text = payload.downcast_ref::<String>().map(String::as_str);
                assert_eq!(text, Some(PANIC), "{at}");
                assert_eq!(calls.load(Ordering::SeqCst), row.calls, "{at}");
                continue;
            }
            let got = ran.unwrap_or_else(|_| panic!("{at}"));
            let expected: Vec<_> = row.panics.into_iter().collect();
            assert_eq!(panics, expected, "{at}");
            row.check(&at, driver, &got.out);

            let seen = std::mem::take(&mut *SEEN.lock().unwrap());
            let mut failures = row.failures.to_vec();
            let ended = got.result.err();
            if listens {
                failures.extend(row.ends);
            } else {
                // Returned, and told to nobody else.
                let ends = ended.as_ref().map(|e| (e.phase, e.error.kind()));
                assert_eq!(ends, row.ends, "{at}");
            }
            assert_eq!(seen, failures, "{at}");
            let refused = std::mem::take(&mut *REFUSED.lock().unwrap());
            assert_eq!(refused, row.refused, "{at}");
            if let Some(ended) = &ended {
                let failure = row.ends.unwrap();
                assert!(blamed(failure, ended.cause, row), "{at}: {ended:?}");
            }
            if let Some(events) = got.events {
                let (events, mut why): (Vec<_>, Vec<_>) = events.into_iter().unzip();
                assert_eq!(events, failures, "{at}: events");
                assert_eq!(got.panics, expected, "{at}: panics");
                assert_eq!(got.refused, refused.len(), "{at}: refused");
                // All drivers blame the same side, and the right one.
                why.extend(ended.map(|e| e.cause));
                let all = row.failures.iter().chain(&row.ends);
                for (failure, cause) in all.zip(&why) {
                    assert!(
                        blamed(*failure, *cause, row),
                        "{at}: {failure:?}, {cause:?}"
                    );
                }
                assert_eq!(*causes.get_or_insert(why.clone()), why, "{at}: causes");
            }
            let leftover = row.leftover.map(|bytes| bytes.as_bytes().to_vec());
            assert_eq!(got.leftover, leftover, "{at}");
            let missed = usize::from(got.verified == Some(false));
            assert_eq!(calls.load(Ordering::SeqCst), row.calls - missed, "{at}");
        }
        // One driver alone shows nothing about the others.
        assert!(ran > 1, "{}: nobody to compare", row.name);
    }
    the_stub_hands_off_only_on_purpose();
}

/// A marked handoff goes out as scripted and the tunnel dies with it. A mark
/// on a reply that opens none is a mistake in the fixture.
fn the_stub_hands_off_only_on_purpose() {
    let rule = Rule::scripted(2, |_| true, |_| stub::Reply::hand_off(Response::tunnel()));
    let stub = Stub::start(vec![rule]).unwrap();
    for (request, status) in [
        ("CONNECT a:1 HTTP/1.1\nHost: a:1\n\n", "HTTP/1.1 200 OK\r\n"),
        ("GET / HTTP/1.1\nHost: a\n\n", "HTTP/1.1 500 "),
    ] {
        let out = talk(stub.addr, &[crlf(request)], End::Eof, false);
        assert!(out.starts_with(status.as_bytes()));
    }
    assert!(stub.verified());
}
