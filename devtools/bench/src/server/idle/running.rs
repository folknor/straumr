//! The idle server has a callback driver and releases live waiting handlers
//! during shutdown. Load servers use a pinned runtime and a separate generator,
//! so their startup and shutdown contracts differ.
use super::{
    DAY, DONE, Kind, ORDINARY, Outcome, PROTOCOL, Plan, STALLED, Shared, State, Version,
    WORKER_IDLE, lock, pattern,
};
use futures_lite::AsyncRead;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use straumr_server::blocking::{self as callback, Decision, Wait};
use straumr_server::web::blocking::{Event, Next};
use straumr_server::web::{App, Config, Http2, Reply, blocking, runtime};
use straumr_server::{BodyLimit, ExchangeConfig, FinalStatus, HeadTimeouts, Method, Response};

/// Counts a wait from here until this is dropped, however that comes about.
struct Inside {
    shared: Arc<Shared>,
    good: bool,
}
impl Inside {
    fn enter(shared: &Arc<Shared>) -> Self {
        let _before = shared.entered.fetch_add(1, SeqCst);
        Self {
            shared: Arc::clone(shared),
            good: false,
        }
    }
    /// It ends as it should. A closure that calls this has all of it, where one that
    /// set the field would take a copy of that alone.
    fn well(&mut self) {
        self.good = true;
    }
}
impl Drop for Inside {
    fn drop(&mut self) {
        if self.good {
            let _before = self.shared.good.fetch_add(1, SeqCst);
        }
        let _before = self.shared.left.fetch_add(1, SeqCst);
    }
}

/// A body that is there at once, and knows how much of it was taken.
struct Source {
    given: Arc<AtomicUsize>,
    len: usize,
    /// None for an ordinary reply, and until the first read.
    inside: Option<Inside>,
    shared: Option<Arc<Shared>>,
}
impl Source {
    fn ordinary() -> Self {
        Self {
            given: Arc::default(),
            len: ORDINARY,
            inside: None,
            shared: None,
        }
    }
    fn counted(shared: &Arc<Shared>) -> Self {
        let given = Arc::default();
        lock(&shared.given).push(Arc::clone(&given));
        Self {
            given,
            len: STALLED,
            inside: None,
            shared: Some(Arc::clone(shared)),
        }
    }
    fn reply(self) -> Reply {
        let len = self.len as u64;
        Reply::stream(FinalStatus::OK, Some(len), self)
    }
}
impl AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(shared) = self.shared.take() {
            self.inside = Some(Inside::enter(&shared));
        }
        let at = self.given.load(SeqCst);
        let n = buf.len().min(self.len - at);
        for (offset, byte) in buf.iter_mut().take(n).enumerate() {
            *byte = pattern(at + offset);
        }
        self.given.store(at + n, SeqCst);
        if at + n == self.len
            && let Some(inside) = &mut self.inside
        {
            inside.well();
        }
        Poll::Ready(Ok(n))
    }
}

fn done() -> Response {
    Response::new(FinalStatus::OK).body(DONE)
}

fn app(plan: Plan, shared: &Arc<Shared>) -> App {
    let mut app = App::default();
    app.max_workers(plan.places());
    let all = Arc::clone(shared);
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |req| {
            all.request(req.info().connection.id);
            async { Source::ordinary().reply() }
        }),
    );
    let all = Arc::clone(shared);
    match plan.state {
        State::Async => {
            app.routes.add(
                Method::GET,
                "/wait",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |req| {
                    all.request(req.info().connection.id);
                    let all = Arc::clone(&all);
                    async move {
                        // Before it counts as waiting, so that no release is missed.
                        let mut release = all.release.subscribe();
                        let mut inside = Inside::enter(&all);
                        inside.good = release.wait_for(|released| *released).await.is_ok();
                        done()
                    }
                }),
            );
        }
        State::Sync => {
            app.routes.add(
                Method::GET,
                "/wait",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(move |req| {
                    all.request(req.info().connection.id);
                    let mut inside = Inside::enter(&all);
                    inside.good = req.info().wait_stop(DAY);
                    done()
                }),
            );
        }
        State::Stalled => {
            app.routes.add(
                Method::GET,
                "/wait",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |req| {
                    all.request(req.info().connection.id);
                    let reply = Source::counted(&all).reply();
                    async { reply }
                }),
            );
        }
        State::Session => {
            app.routes.add(
                Method::GET,
                "/session",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(move |req| {
                    all.request(req.info().connection.id);
                    session(&all)
                }),
            );
        }
        State::Idle | State::Watched => {}
    }
    app
}

/// Echoes what comes, as a WebSocket without its frames would.
fn session(shared: &Arc<Shared>) -> Reply {
    let shared = Arc::clone(shared);
    Reply::session(Response::switching_protocols(PROTOCOL), move |up, _| {
        let mut stream = up.stream;
        stream.write_all(&up.leftover)?;
        let mut inside = Inside::enter(&shared);
        Ok(move |event: Event| {
            if event == Event::Stopping {
                return Ok(Next::Close);
            }
            let mut buf = [0; 256];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        inside.well();
                        return Ok(Next::Close);
                    }
                    Ok(n) => stream.write_all(buf.get(..n).unwrap_or_default())?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Next::Wait),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        })
    })
}

fn web_config(plan: Plan) -> Config {
    let mut config = Config::default();
    config.exchange.head_timeouts = patient();
    config.transport.write_timeout = straumr_base::time::Timeout::After(DAY);
    config.http2 = Some(Http2::default().with_prior_knowledge(plan.version == Version::H2));
    config
}
fn patient() -> HeadTimeouts {
    HeadTimeouts {
        head: straumr_base::time::Timeout::After(DAY),
        idle: Some(straumr_base::time::Timeout::After(DAY)),
    }
}

/// The server, on a thread of its own.
pub(super) struct Running {
    /// How a client finds it: an address, or `@` and an abstract name.
    pub(super) address: String,
    stop: Option<Box<dyn FnOnce()>>,
    pub(super) thread: JoinHandle<io::Result<()>>,
}

enum Door {
    Tcp(TcpListener),
    Unix(UnixListener),
}
impl Door {
    fn open(plan: Plan) -> io::Result<(Self, String)> {
        if plan.state == State::Stalled {
            // No file is left behind, and no path is too long.
            let name = format!("straumr-bench-idle-{}", std::process::id());
            let listener = UnixListener::bind_addr(&UnixAddr::from_abstract_name(&name)?)?;
            return Ok((Self::Unix(listener), format!("@{name}")));
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        Ok((Self::Tcp(listener), address))
    }
}

impl Running {
    pub(super) fn start(plan: Plan, shared: &Arc<Shared>) -> io::Result<Self> {
        let (door, address) = Door::open(plan)?;
        let (stop, thread) = match plan.server {
            Kind::Blocking => Self::blocking(plan, shared, door)?,
            Kind::Tokio => Self::tokio(plan, shared, door)?,
            Kind::Callback => Self::callback(plan, shared, door)?,
        };
        Ok(Self {
            address,
            stop: Some(stop),
            thread,
        })
    }

    fn blocking(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let mut server = blocking::Server::new(app(plan, shared));
        server.config = web_config(plan);
        server.admission = plan.admission();
        server.worker_idle_timeout = straumr_base::time::Timeout::After(WORKER_IDLE);
        let server = match door {
            Door::Tcp(listener) => server.tcp(listener),
            Door::Unix(listener) => server.unix(listener),
        };
        let handle = server.shutdown_handle();
        let thread = thread().spawn(move || server.serve().map(drop))?;
        Ok((Box::new(move || handle.shutdown()), thread))
    }

    fn tokio(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let mut server = runtime::Server::new(app(plan, shared));
        server.config = web_config(plan);
        server.admission = plan.admission();
        server.worker_idle_timeout = straumr_base::time::Timeout::After(WORKER_IDLE);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let runtime = crate::runtime::current().enable_all().build()?;
        let serve = async move {
            let stopped = async { drop(rx.await) };
            match door {
                Door::Tcp(listener) => {
                    listener.set_nonblocking(true)?;
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    server.tcp(listener, stopped).await
                }
                Door::Unix(listener) => {
                    listener.set_nonblocking(true)?;
                    let listener = tokio::net::UnixListener::from_std(listener)?;
                    server.unix(listener, stopped).await
                }
            }
        };
        let thread = thread().spawn(move || runtime.block_on(serve).map(drop))?;
        Ok((Box::new(|| drop(tx)), thread))
    }

    fn callback(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let Door::Tcp(listener) = door else {
            return Err(io::Error::other("the callback server has TCP alone"));
        };
        let watched = plan.state == State::Watched;
        let mut config = callback::Config {
            // Whoever watches for clients that leave has one exchange with each.
            exchange: if watched {
                ExchangeConfig::default()
            } else {
                ExchangeConfig::streaming()
            },
            admission: plan.admission(),
            ..callback::Config::default()
        };
        config.exchange.head_timeouts = patient();
        config.transport.write_timeout = straumr_base::time::Timeout::After(DAY);
        let server = callback::Server::from_listener(listener, config)?;
        let handle = server.shutdown_handle();
        let shared = Arc::clone(shared);
        let ordinary: Arc<[u8]> = (0..ORDINARY).map(pattern).collect();
        let serve = move || {
            server.serve_with_context(
                if watched {
                    straumr_server::blocking::Monitoring::Disconnect(Default::default())
                } else {
                    straumr_server::blocking::Monitoring::Off
                },
                move |head, ctx| {
                    shared.request(ctx.id());
                    let waits = head.path() == "/wait";
                    let (shared, ordinary) = (Arc::clone(&shared), Arc::clone(&ordinary));
                    Decision::ReadBody(move |_: Result<_, _>, ctx: &callback::Context<'_>| {
                        if !waits {
                            return Ok(Response::new(FinalStatus::OK).body(ordinary.to_vec()));
                        }
                        let (reply, replied) = callback::reply_channel();
                        lock(&shared.replies).push(reply);
                        let mut inside = Inside::enter(&shared);
                        let waited = ctx.wait(&replied, ctx.now() + DAY)?;
                        inside.good = matches!(waited, Wait::Ready(()));
                        Ok(done())
                    })
                },
            )
        };
        let thread = thread().spawn(move || serve().map(drop))?;
        Ok((Box::new(move || handle.shutdown()), thread))
    }

    /// Have it stop, once.
    pub(super) fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }

    pub(super) fn finish(mut self) -> Outcome {
        self.stop();
        self.thread
            .join()
            .map_err(|_| "the server panicked".to_owned())?
            .map_err(|e| format!("the server: {e}").into())
    }
}
type Started = (Box<dyn FnOnce()>, JoinHandle<io::Result<()>>);
fn thread() -> std::thread::Builder {
    std::thread::Builder::new().name("idle-server".into())
}
