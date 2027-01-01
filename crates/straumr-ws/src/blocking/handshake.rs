use super::*;
use crate::driver::opening::{self, OpeningPhase, Progress};
use crate::opening::Destination;
use crate::opening::server::{Negotiated, ServerOpening};
use port::Blocking;
use straumr_base::time::Cutoff;
use straumr_host::stream::{TransportTimeout, WritePolicy};

fn run<S: BoundedIo, P: OpeningPhase>(
    phase: P,
    deadline: &Cutoff,
    transport: TransportTimeout,
    mut port: Blocking<'_, S, impl FnMut(&mut S, Goodbye) -> io::Result<()>>,
) -> P::Done {
    let clock = deadline.clock();
    let now = || straumr_base::time::now(clock.as_ref());
    let mut session = Session::opening(phase, deadline.end());
    loop {
        let bounded = port.stream.bounded();
        let at = now();
        let request = match session.next(bounded, at, |end| {
            end.passed(at).expect("one driver clock").then_some(at)
        }) {
            Ok(request) => request,
            Err(result) => return result,
        };
        let limit = Some(Bound {
            cutoff: Cutoff::from_engine(clock.clone(), request.deadline()),
            write: WritePolicy::HardStop,
            transport: if bounded {
                transport
            } else {
                TransportTimeout::Keep
            },
        });
        if let Progress::Done(done) = session.attempt(&mut port, request, limit, now) {
            return done;
        }
    }
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// All of it has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), and [`accept_until`] is for any
/// other time. A timeout of the stream that is shorter still ends it. If the time is over
/// nothing more is sent, but a `101` can have gone out, so the stream is of no use then.
///
/// After a refusal this ends the output and throws away what still comes, until the client
/// closes too. Otherwise the system could reset the connection, and the client might lose
/// the refusal. That takes a second and a mebibyte at most, both within the time for the
/// opening. A client that goes on sending past that can still see a reset.
///
/// Even TLS identifies only this hop. A proxy can change the scheme, and
/// the stream cannot tell us which public hosts this service serves. Use
/// [`accept_with`] with a known endpoint and a host list for browser clients.
/// Any host can expose a private service to DNS rebinding.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over;
/// [`Error::Request`] after attempting to write the refusal, also if the time ran out over
/// that.
///
/// # Examples
///
/// See the [module](crate::blocking).
pub fn accept<S: Punctual>(stream: S) -> Result<WebSocket<S>, Error> {
    accept_with(stream, &AcceptPolicy::new()).map(|(ws, _)| ws)
}

/// As [`accept`] with a policy; also returns the request, for routing on
/// its target.
///
/// # Errors
///
/// As [`accept`].
///
/// # Examples
///
/// ```
/// use std::net::TcpListener;
/// use straumr_ws::{AcceptPolicy, OriginPolicy, blocking::{self, TimedSocket}};
/// # use straumr_ws::ClientHandshake;
///
/// let policy = AcceptPolicy::new().with_origins(OriginPolicy::allow(&["https://app.example"])?);
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?;
/// # let client = std::thread::spawn(move || {
/// #     let hs = ClientHandshake::template().with_origin("https://app.example").unwrap();
/// #     let stream = TimedSocket::new(std::net::TcpStream::connect(addr).unwrap()).unwrap();
/// #     blocking::connect_with(stream, straumr_ws::Destination::new(&addr.to_string(), "/chat").unwrap(), &hs).unwrap();
/// # });
/// let (stream, _) = listener.accept()?;
/// let (ws, request) = blocking::accept_with(TimedSocket::new(stream)?, &policy)?;
/// assert_eq!(request.target(), "/chat");
/// # drop(ws);
/// # client.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_with<S: Punctual>(
    stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    accept_by(
        stream,
        ServerOpening::new(),
        policy,
        &by_default(),
        TransportTimeout::Keep,
    )
}

fn blocking_clock(deadline: &Cutoff) -> io::Result<straumr_host::BlockingClock> {
    straumr_host::BlockingClock::new(deadline.clock().clone())
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

fn by_default() -> Cutoff {
    Cutoff::after(
        SystemClock::shared().clone(),
        crate::driver::opening::OPENING_TIMEOUT,
    )
}

/// As [`accept_with`], overriding the stream timeouts for the opening.
/// The connection inherits the cutoff clock. Use an independent clock
/// that advances with the transport. The same clock preserves the exact deadline.
///
/// `opening` reads the request. So it has the number of the connection, and the most bytes that the
/// request may have: [`ServerOpening::new`] has those of [`accept`]. It can have read the
/// beginning already.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from
/// [`accept_with`].
///
/// A cutoff that needs an executor returns [`Error::Io`] with
/// [`InvalidInput`](io::ErrorKind::InvalidInput) before any I/O.
///
/// # Examples
///
/// ```
/// use std::{net::{TcpListener, TcpStream}, time::Duration};
/// use straumr_ws::{AcceptPolicy, Cutoff, ServerOpening, blocking::{self, TimedSocket}};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let _silent = TcpStream::connect(listener.local_addr()?)?;
/// let socket = TimedSocket::new(listener.accept()?.0)?;
/// let deadline = Cutoff::after(straumr_host::SystemClock::shared().clone(), Duration::from_millis(10));
/// let accepted = blocking::accept_until(socket, ServerOpening::new(), &AcceptPolicy::new(), &deadline);
/// assert!(accepted.unwrap_err().is_timeout());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn accept_until<S: Punctual>(
    stream: S,
    opening: ServerOpening,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    accept_by(stream, opening, policy, deadline, TransportTimeout::Ignore)
}

fn accept_by<S: Punctual>(
    mut stream: S,
    opening: ServerOpening,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
    transport: TransportTimeout,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    let clock = blocking_clock(deadline)?;
    let phase = opening::Server::new(opening, policy);
    let phase_id = phase.id;
    let (driver, request) = run(
        phase,
        deadline,
        transport,
        Blocking {
            stream: &mut stream,
            calls: &mut Operations::default(),
            discard: S::discard,
            end: |stream: &mut S, goodbye: Goodbye| {
                let result = stream.say_goodbye(goodbye.confirmation());
                if let Err(e) = result {
                    match after_write(&e) {
                        AfterWrite::Interrupted => return Err(e),
                        // The refusal is out, and nobody comes back to end this.
                        AfterWrite::NoRoom | AfterWrite::Deferred | AfterWrite::Final => {}
                    }
                    crate::reports::Report::Cleanup(crate::model::WsCleanup::Goodbye(
                        straumr_host::failure::io_code(&e),
                    ))
                    .send(phase_id);
                }
                stream
                    .shut_output()
                    .and_then(straumr_host::stream::WriteEnd::reported)
            },
        },
    )?;
    Ok((WebSocket::opened(stream, driver, clock), request))
}

/// Opens a WebSocket over `stream` as a client: writes the request for what
/// [`WsUrl::over`](crate::WsUrl::over) makes of a URL with a fresh nonce, verifies the `101`, and returns
/// the connection. It has the time that [`accept`] has, on the same terms, and
/// [`connect_until`] is for any other.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over,
/// [`Error::Refused`], [`Error::Response`], [`Error::Config`], [`Error::Allocation`] or
/// [`Error::Setup`] if the random source fails. After a transport write failure a bounded stream
/// can wait up to a second for a refusal. An untimed stream returns the failure at once. A deferral or an
/// impossible byte count ends the opening immediately.
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{Destination, Error, Message, blocking::{self, TimedSocket}};
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let mut ws = blocking::accept(TimedSocket::new(listener.accept().unwrap().0).unwrap()).unwrap();
/// #     while let Ok(message) = ws.read() {
/// #         if message.is_data() {
/// #             ws.send(&message).unwrap();
/// #         }
/// #     }
/// # });
/// let stream = TimedSocket::new(TcpStream::connect(&addr)?)?;
/// let mut ws = blocking::connect(stream, Destination::new(&addr, "/")?)?;
/// ws.send_text("hello")?;
/// assert_eq!(ws.read()?, Message::Text("hello".into()));
/// ws.close(straumr_ws::CloseCode::NORMAL)?;
/// # assert!(matches!(ws.read()?, Message::Close(_)));
/// # assert!(matches!(ws.read(), Err(Error::Closed)));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect<S: BoundedIo>(stream: S, to: Destination<'_>) -> Result<WebSocket<S>, Error> {
    let handshake = ClientHandshake::template();
    connect_with(stream, to, &handshake).map(|(ws, _)| ws)
}

/// As [`connect`] with reusable [`crate::ClientOptions`] (subprotocols,
/// `Origin`, extra headers, limits, keepalive); also returns the selected
/// subprotocol. Each connection draws a fresh nonce from the configured source.
///
/// # Errors
///
/// As [`connect`].
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{ClientHandshake, Destination, blocking::{self, TimedSocket}};
/// # use straumr_ws::AcceptPolicy;
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let policy = AcceptPolicy::new().with_protocols(&["rpc.v2"]).unwrap();
/// #     blocking::accept_with(TimedSocket::new(listener.accept().unwrap().0).unwrap(), &policy).unwrap();
/// # });
/// let hs = ClientHandshake::template().with_protocols(&["rpc.v2"])?.with_header("authorization", b"Bearer t")?;
/// let stream = TimedSocket::new(TcpStream::connect(&addr)?)?;
/// let (ws, protocol) = blocking::connect_with(stream, Destination::new(&addr, "/rpc")?, &hs)?;
/// assert_eq!(protocol.as_deref(), Some("rpc.v2"));
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect_with<S: BoundedIo>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
) -> Result<(WebSocket<S>, Option<crate::opening::Subprotocol>), Error> {
    connect_by(stream, to, handshake, &by_default(), TransportTimeout::Keep)
}

/// As [`connect_with`], with one absolute deadline for all of it, on the terms of
/// [`accept_until`].
///
/// # Errors
///
/// Returns an I/O timeout on expiry, or an error from [`connect_with`].
///
/// A cutoff that needs an executor returns [`Error::Io`] with
/// [`InvalidInput`](io::ErrorKind::InvalidInput) before any I/O.
///
/// # Examples
///
/// See [`accept_until`].
pub fn connect_until<S: BoundedIo>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Option<crate::opening::Subprotocol>), Error> {
    connect_by(stream, to, handshake, deadline, TransportTimeout::Ignore)
}

fn connect_by<S: BoundedIo>(
    mut stream: S,
    destination: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
    deadline: &Cutoff,
    transport: TransportTimeout,
) -> Result<(WebSocket<S>, Option<crate::opening::Subprotocol>), Error> {
    let clock = blocking_clock(deadline)?;
    let client = opening::client(destination, handshake)?;
    let (driver, protocol) = run(
        opening::Client::new(client),
        deadline,
        transport,
        Blocking {
            stream: &mut stream,
            calls: &mut Operations::default(),
            end: pump::no_end::<S>,
            discard: S::read,
        },
    )?;
    Ok((WebSocket::opened(stream, driver, clock), protocol))
}

#[cfg(test)]
mod tests;
