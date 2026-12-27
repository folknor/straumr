//! Fetching named and discovered scripts on platforms without native PAC.
use super::super::ENTRY_POINT;
use super::{Cause, Judged, Loaded, Runtime, ScriptFailure, limits, load_text, own_error, ran_out};
use crate::{
    Error, FileFailure, PacFetchFailure, PacUnreachable, TlsPolicy, WpadCandidate,
    aside::{aside, bounded::read_within},
    pac::wpad::{self, Candidate},
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::SeqCst},
    },
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use straumr_http::Cutoff;

// File reads retain their permit even if the lookup gives up.
static FILE_READS: async_lock::Semaphore = async_lock::Semaphore::new(limits::fetch::READERS);

/// Somebody said that the script is there: the settings, the application or
/// the lease of this network.
pub(super) fn load_named(url: &str, budget: &Cutoff, runtime: &Runtime, tls: &TlsPolicy) -> Loaded {
    match fetch(url, budget, tls) {
        Ok(document) => load_text(&decode(document.bytes), budget, runtime),
        Err(failure) => failure.into(),
    }
}
/// The first candidate that is not known to be absent decides, as script or as
/// error. A nearer one that could not be judged may have the script that this
/// machine is meant to use, and one behind it may say `DIRECT` instead.
///
/// So a guessed host that swallows what it is sent fails the lookup. It looks
/// the same whether it is the script's server behind a broken path or an
/// address of the office asked for from home.
pub(super) fn search(
    candidates: impl IntoIterator<Item = wpad::Found>,
    budget: &Cutoff,
    runtime: &Runtime,
    tls: &TlsPolicy,
) -> Judged {
    for found in candidates {
        let (candidate, loaded) = match found {
            Err(why) => (None, Loaded::failed(Cause::Discovery(why))),
            Ok(Candidate { at, url }) => {
                let loaded = match at {
                    WpadCandidate::Lease { .. } if !wpad::fetchable(&url) => {
                        Loaded::failed(Cause::Fetch(PacFetchFailure::Location))
                    }
                    WpadCandidate::Lease { .. } => load_named(&url, budget, runtime, tls),
                    WpadCandidate::Guess { .. } => load_guessed(&url, budget, runtime, tls),
                };
                (Some(at), loaded)
            }
        };
        match loaded {
            Loaded::Absent | Loaded::Unreachable(_) => continue,
            Loaded::Script(_) => {}
            Loaded::Failed(_) | Loaded::Hurried(_) => {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyWpadCandidateFailed);
            }
        }
        return Judged { candidate, loaded };
    }
    // Every candidate is judged, so the time does not matter any more.
    Judged {
        candidate: None,
        loaded: Loaded::Absent,
    }
}
/// Nobody said that there is a script at this address, so its host can have
/// nothing to do with one. `Absent` if it says so, or gives something
/// else, also at the end of a redirect: a host that takes every name sends
/// everybody to its front page.
fn load_guessed(url: &str, budget: &Cutoff, runtime: &Runtime, tls: &TlsPolicy) -> Loaded {
    use straumr_http::StatusCode;
    let document = match fetch(url, budget, tls) {
        Ok(document) => document,
        // Every other status says no, not now or not to you, and not that
        // there is nothing.
        Err(FetchFailure::Failed(PacFetchFailure::Status(status)))
            if [
                StatusCode::NOT_FOUND,
                StatusCode::GONE,
                StatusCode::MISDIRECTED_REQUEST,
            ]
            .contains(&status) =>
        {
            return Loaded::Absent;
        }
        Err(failure) => return failure.into(),
    };
    let text = decode(document.bytes);
    match load_text(&text, budget, runtime) {
        // `OK` runs and throws, and a typo makes a script no JavaScript, so
        // neither says which one is a script. The name of its function does.
        // What is missed is a broken script that nowhere spells that name.
        Loaded::Failed(why)
            if matches!(*why, Cause::Evaluate(ScriptFailure::DoesNotLoad { .. }))
                && !document.declared
                && !text.contains(ENTRY_POINT) =>
        {
            Loaded::Absent
        }
        loaded => loaded,
    }
}
/// UTF-8, or else Latin-1.
fn decode(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text.trim_start_matches('\u{feff}').into(),
        Err(e) => e.into_bytes().into_iter().map(char::from).collect(),
    }
}
struct Document {
    bytes: Vec<u8>,
    /// Whether the server says that it is a PAC script.
    declared: bool,
}
enum FetchFailure {
    /// There was no way to a server, or it hung up without a word.
    Unreachable(straumr_http::Error),
    Failed(PacFetchFailure),
}
impl From<FetchFailure> for Loaded {
    fn from(failure: FetchFailure) -> Self {
        match failure {
            FetchFailure::Unreachable(error) => {
                Self::Unreachable(Arc::new(Cause::Unreachable(PacUnreachable::Http(error))))
            }
            FetchFailure::Failed(why) => Self::failed(Cause::Fetch(why)),
        }
    }
}

/// What became of the connections of a fetch. The errors of HTTP do not say it:
/// half a head and none at all are one kind, and a request that was not handed
/// over yet does not learn why its connection ended.
#[derive(Clone, Default)]
struct Line(Arc<AtomicU8>);
impl Line {
    const HUNG_UP: u8 = 1;
    /// The peer sent something, or the connection failed in a way that is not
    /// the peer's hanging up. It stays that way.
    const OTHER: u8 = 2;

    fn note<T>(&self, result: &std::io::Result<T>) {
        use std::io::ErrorKind::*;
        // An error with a cause of its own is that of TLS, where somebody spoke.
        let hung_up = result.as_ref().err().is_some_and(|e| {
            e.get_ref().is_none()
                && matches!(
                    e.kind(),
                    ConnectionReset
                        | ConnectionAborted
                        | BrokenPipe
                        | UnexpectedEof
                        | NotConnected
                        | WriteZero
                )
        });
        match result {
            Ok(_) => {}
            Err(e) if e.kind() == Interrupted => {}
            Err(_) if hung_up => self.mark(Self::HUNG_UP),
            Err(_) => self.mark(Self::OTHER),
        }
    }
    fn mark(&self, what: u8) {
        self.0.fetch_max(what, SeqCst);
    }
    /// Without a word, and seen to be so.
    fn hung_up(&self) -> bool {
        self.0.load(SeqCst) == Self::HUNG_UP
    }
}
struct Listening {
    connector: crate::http::HttpConnector,
    line: Line,
}
struct Heard {
    io: Box<dyn straumr_http::Duplex>,
    line: Line,
}
/// It has no `check`. A policy that cannot be used would keep a script from being fetched over
/// plain HTTP, which needs none. Over TLS it fails before the dial.
impl straumr_http::Connector for Listening {
    fn connect(&self, target: straumr_http::Target) -> straumr_http::Connect<'_> {
        let (connect, line) = (self.connector.connect(target), self.line.clone());
        Box::pin(async move {
            let transport = connect.await?;
            let io = transport.io;
            Ok(straumr_http::Transport {
                io: Box::new(Heard { io, line }),
                ..transport
            })
        })
    }
}
impl AsyncRead for Heard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.io).poll_read(cx, buf));
        match result {
            Ok(0) if buf.is_empty() => {}
            Ok(0) => self.line.mark(Line::HUNG_UP),
            Ok(_) => self.line.mark(Line::OTHER),
            Err(_) => self.line.note(&result),
        }
        Poll::Ready(result)
    }
}
impl AsyncWrite for Heard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.io).poll_write(cx, buf));
        self.line.note(&result);
        Poll::Ready(result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let result = ready!(Pin::new(&mut self.io).poll_flush(cx));
        self.line.note(&result);
        Poll::Ready(result)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let result = ready!(Pin::new(&mut self.io).poll_close(cx));
        self.line.note(&result);
        Poll::Ready(result)
    }
}

/// Only what is known to be no way to a script is `Unreachable`, since that
/// lets everyone who shares the cached result go past the script. The time is
/// not looked at again: a late wakeup could turn a server that refused into one
/// that was slow.
///
/// The error goes to the application, which is not told of any host.
fn judge(error: straumr_http::Error, hung_up: bool) -> FetchFailure {
    use straumr_http::ErrorKind;
    let ended = matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::Transport | ErrorKind::ConnectionClosed
    );
    // A server that answered said where to go on.
    let unreachable = !ran_out(&error)
        && !error.redirected()
        && (ended && hung_up || own_error(&error).is_some_and(Error::unreachable));
    let error = error.without_origin();
    if unreachable {
        FetchFailure::Unreachable(error)
    } else {
        FetchFailure::Failed(PacFetchFailure::Http(error))
    }
}

/// Nothing interrupts the read of a file whose server is gone, or of a pipe that
/// nobody writes to, so it runs on a thread that may be left behind.
fn read_file(path: std::path::PathBuf, budget: &Cutoff) -> Result<Vec<u8>, FileFailure> {
    let end = budget.clone();
    let mut bytes = aside(budget, &FILE_READS, move |_slot| {
        let file = std::fs::File::open(path).map_err(FileFailure::Open)?;
        Ok::<_, FileFailure>(read_within(file, limits::SCRIPT_BYTES, &end)?)
    })??;
    Ok(std::mem::take(&mut *bytes))
}

/// Fetch directly, without proxy credentials. `tls` is for every server on the way.
///
/// The application cannot fetch in place of this. Whether a script is out of reach, absent or
/// broken decides if traffic may go past it, and that is judged here from what the connections
/// did. A script that it has got itself it can give as text.
fn fetch(location: &str, budget: &Cutoff, tls: &TlsPolicy) -> Result<Document, FetchFailure> {
    use FetchFailure::Failed;
    use straumr_http::{
        BlockingClient, Config, ErrorKind, LimitKind, ProtocolPolicy, Redirect, Replay, Request,
        SchemePolicy, http::header,
    };
    if budget.expired() {
        return Err(Failed(PacFetchFailure::Deadline));
    }
    let url = url::Url::parse(location).map_err(|_| Failed(PacFetchFailure::Location))?;
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| Failed(PacFetchFailure::Location))?;
        let bytes = read_file(path, budget).map_err(|why| Failed(PacFetchFailure::File(why)))?;
        return Ok(Document {
            bytes,
            declared: false,
        });
    }
    let connector = crate::ProxyConnector::new(crate::Resolver::direct())
        .with_timeout(Duration::MAX)
        .with_origin_tls(tls.clone());
    let line = Line::default();
    let usual = Config::default();
    // Give send_within the original cutoff and the client the same clock Arc.
    // Restarting the time left would add any delay before the request starts.
    //
    // Every field is named, so that a new one, such as another time limit, does not
    // compile until somebody has decided about it here.
    let client = BlockingClient::new(Config {
        connector: Arc::new(Listening {
            connector: crate::http::HttpConnector::new(connector),
            line: line.clone(),
        }),
        clock: Some(Arc::clone(budget.clock())),
        // The budget is the only limit, also when it is long or off.
        connect_timeout: Duration::MAX,
        head_timeout: Duration::MAX,
        idle_timeout: Duration::MAX,
        total_timeout: Duration::MAX,
        ping_interval: None,
        ping_timeout: Duration::MAX,
        // These two end no request that could go on: one lets a body begin, and the other
        // finds out that the host of the server is gone.
        continue_timeout: usual.continue_timeout,
        tcp_keepalive: usual.tcp_keepalive,
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(limits::fetch::REDIRECTS).unwrap()),
        body_limit: limits::SCRIPT_BYTES as u64,
        idle_pool: None,
        protocol: ProtocolPolicy::Http1,
        replay: Replay::Never,
        scheme_policy: SchemePolicy::Any,
        decode: true,
        // HTTP asks for none, and whoever answers a search learns nothing from it.
        user_agent: None,
        // The names go to the system's resolver.
        resolver: None,
        addresses: usual.addresses,
        limits: usual.limits,
        max_connections_per_host: usual.max_connections_per_host,
        wire_limit: usual.wire_limit,
    });
    let request = Request::get(location).map_err(|_| Failed(PacFetchFailure::Location))?;
    let response = client
        .send_within(request, budget)
        .map_err(|error| judge(error, line.hung_up()))?;
    // It says where to go on, and the client does not go there.
    let status = response.status;
    if let Some(refusal) = response.redirect_refused {
        return Err(Failed(PacFetchFailure::Redirect { status, refusal }));
    }
    if status != straumr_http::StatusCode::OK {
        return Err(Failed(PacFetchFailure::Status(status)));
    }
    // What the client decoded it does not list any more.
    let coded = response
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"));
    if coded {
        return Err(Failed(PacFetchFailure::ContentCoding));
    }
    let declared = response
        .headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .filter_map(|value| value.as_bytes().split(|b| *b == b';').next())
        .any(|kind| {
            kind.trim_ascii()
                .eq_ignore_ascii_case(b"application/x-ns-proxy-autoconfig")
        });
    // Whatever happens now, there is a server and it has answered.
    let bytes = response.bytes().map_err(|error| {
        Failed(match error.kind() {
            ErrorKind::Limit(LimitKind::DecodedBody) => PacFetchFailure::TooLong,
            _ => PacFetchFailure::Http(error.without_origin()),
        })
    })?;
    Ok(Document { bytes, declared })
}

#[cfg(test)]
mod tests {
    use super::super::{Says, tests::verdict};
    use super::*;
    use futures_lite::future::block_on;

    /// A connection that ends without an answer is no way to a server only if
    /// that is all there was to it.
    #[test]
    fn only_a_bare_failure_without_an_answer_is_unreachable() {
        use std::{
            collections::VecDeque,
            io::{Error as Io, ErrorKind::*, Result},
        };
        use straumr_http::{Error as Http, ErrorKind, socket::DialError};
        struct Peer(VecDeque<Result<usize>>);
        impl AsyncRead for Peer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &mut [u8],
            ) -> Poll<Result<usize>> {
                Poll::Ready(self.0.pop_front().unwrap())
            }
        }
        impl AsyncWrite for Peer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<Result<usize>> {
                Poll::Ready(self.0.pop_front().unwrap())
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        use futures_lite::{AsyncReadExt, AsyncWriteExt};
        let tls = || Io::new(UnexpectedEof, straumr_tls::tls::Error::Truncated);
        const FAILED: &str = "failed";
        let verdict = |failure: FetchFailure| match &failure.into() {
            Loaded::Unreachable(why) => {
                assert!(why.http().is_some());
                "unreachable".into()
            }
            Loaded::Failed(why) if why.says() == Says::Time => "late".into(),
            Loaded::Failed(why) => {
                assert!(why.http().is_some());
                FAILED.into()
            }
            loaded => verdict(loaded),
        };
        // What the connection does, and what a request makes of its end that
        // was already on its way or still waiting.
        for (events, expected) in [
            (vec![], FAILED),
            (vec![Ok(0)], "unreachable"),
            (vec![Err(ConnectionReset.into())], "unreachable"),
            (vec![Err(Interrupted.into()), Ok(0)], "unreachable"),
            (vec![Ok(1), Ok(0)], FAILED),
            (vec![Ok(1), Err(ConnectionReset.into())], FAILED),
            (vec![Err(tls())], FAILED),
            (vec![Err(tls()), Ok(0)], FAILED),
            (vec![Err(OutOfMemory.into())], FAILED),
        ] {
            let line = Line::default();
            let steps = events.len();
            let io = Box::new(Peer(events.into()));
            let mut heard = Heard {
                io,
                line: line.clone(),
            };
            for _ in 0..steps {
                drop(block_on(heard.read(&mut [0])));
            }
            for kind in [
                ErrorKind::ConnectionClosed,
                ErrorKind::Truncated,
                ErrorKind::Transport,
            ] {
                let failure = judge(Http::new(kind), line.hung_up());
                assert_eq!(verdict(failure), expected, "{kind:?}");
            }
            assert_eq!(verdict(judge(Http::new(ErrorKind::Protocol), true)), FAILED);
        }
        // The reset can also be met by the request.
        let line = Line::default();
        let mut heard = Heard {
            io: Box::new(Peer([Err(BrokenPipe.into()), Ok(1)].into())),
            line: line.clone(),
        };
        assert!(block_on(heard.write(b"x")).is_err());
        assert!(line.hung_up());
        // But an answer that is there counts.
        assert_eq!(block_on(heard.read(&mut [0])).unwrap(), 1);
        assert!(!line.hung_up());

        let dial = |source| {
            let error = Error::Dial {
                target: crate::DialTarget::Origin,
                step: crate::DialStep::Connect,
                source,
            };
            // What an earlier route met does not count.
            let earlier = vec![crate::FailedRoute {
                route: crate::RouteTaken::Direct,
                error: Error::Closed,
            }];
            let error = crate::ConnectError::new(error, None, Arc::new(earlier));
            Http::with_source(ErrorKind::Connect, error)
        };
        for (error, expected) in [
            (
                dial(DialError::Unreachable(ConnectionRefused.into())),
                "unreachable",
            ),
            (
                dial(DialError::NoRoute(AddrNotAvailable.into())),
                "unreachable",
            ),
            // By the system, in a lookup with more time than that has patience.
            (dial(DialError::Silent(TimedOut.into())), "late"),
            // Also a local port that was taken, which says nothing about the
            // server.
            (dial(DialError::Local(AddrInUse.into())), FAILED),
            (Http::new(ErrorKind::TotalTimeout), "late"),
        ] {
            let shown = format!("{error:?}");
            assert_eq!(verdict(judge(error, false)), expected, "{shown}");
        }
    }
}
