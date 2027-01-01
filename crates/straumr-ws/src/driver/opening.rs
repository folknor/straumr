//! The HTTP states of a session. All progress, including a partial write,
//! a failed request and the refusal drain, lives here between attempts.
use super::{Goodbye, HandBack, IoOperation, OutputOp, Request, Session, port::Input};
use crate::driver::Resume;
use crate::driver::{Error, InterruptionCause};
use crate::model::WsCleanup;
use crate::opening::client::{ClientOpening, ClientOptions};
use crate::opening::client::{NotOpened, Refusal, ResponseRejected, SelectedProtocol};
use crate::opening::server::ServerOpening;
use crate::opening::server::{AcceptPolicy, Accepted, RequestRefusal};
use crate::opening::{Destination, Fed};
use crate::reports::Report;
use std::{convert::Infallible, io, time::Duration};
use straumr_base::ids::ConnectionId;
use straumr_base::time::{Deadline, Reading};
use straumr_host::{socket::DrainBudget, stream::LAST_ANSWER_TIME};

mod execute;
#[cfg(any(feature = "dial", feature = "tokio"))]
pub(crate) use execute::drive_polled;
#[cfg(all(test, any(feature = "dial", feature = "tokio")))]
mod tests;

/// Default time for the entire opening handshake in both drivers.
pub const OPENING_TIMEOUT: Duration = crate::tuning::OPENING_TIMEOUT;

type Need = Request<(Input, usize), Deadline, Infallible, Infallible>;
impl Need {
    pub(crate) fn deadline(self) -> Deadline {
        match self {
            Request::Read(_, end) | Request::Output(_, end) | Request::Shutdown(_, end) => end,
        }
    }
}
const ROOM: usize = crate::tuning::STACK_READ;
fn send(bytes: &[u8], end: Deadline) -> Need {
    Request::Output(
        if bytes.is_empty() {
            OutputOp::Flush
        } else {
            OutputOp::Write
        },
        end,
    )
}

pub(crate) trait Phase {
    type Done;
    fn request(&self, whole: Deadline) -> Need;
    fn bytes(&self) -> &[u8];
    fn complete(
        &mut self,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<Self::Done>;
}

pub(crate) enum Completion<'a> {
    Sent(usize),
    Lost(io::Error),
    Flushed,
    Ended,
    Read(&'a [u8], Option<io::Error>),
    Failed(IoOperation, io::Error),
    Stopped(IoOperation, HandBack),
    Expired,
}

pub(crate) enum Progress<T> {
    More,
    Wait,
    Done(T),
}

pub(crate) struct Opening<P> {
    head: P,
    whole: Deadline,
    // Drop may close a dialled stream only before the first attempt or
    // after a successful flush, and never after transport failure.
    pub(crate) clean: bool,
}
impl<P: Phase> Session<Opening<P>> {
    pub(crate) fn opening(head: P, whole: Deadline) -> Self {
        Self {
            phase: Opening {
                head,
                whole,
                clean: true,
            },
        }
    }
    pub(crate) fn next(
        &mut self,
        bounded: bool,
        now: Reading,
        expired: impl FnOnce(Deadline) -> Option<Reading>,
    ) -> Result<Need, P::Done> {
        let mut request = self.phase.head.request(self.phase.whole);
        if let Some(now) = expired(request.deadline()) {
            return Err(self.stop(now));
        }
        if !bounded && let Request::Read((input, _), _) = &mut request {
            match input {
                Input::Watch => *input = Input::Plain,
                Input::Past => return Err(self.stop(now)),
                Input::Plain | Input::Discard => {}
            }
        }
        Ok(request)
    }

    fn stop(&mut self, now: Reading) -> P::Done {
        self.phase
            .head
            .complete(now, self.phase.whole, Completion::Expired)
            .expect("expiry ends the opening")
    }

    fn complete(&mut self, now: Reading, done: Completion<'_>) -> Progress<P::Done> {
        self.phase
            .head
            .complete(now, self.phase.whole, done)
            .map_or(Progress::More, Progress::Done)
    }
}

pub(crate) struct Client(ClientState);

/// Each state before the end owns the opening, and what it goes on with.
enum ClientState {
    Sending {
        opening: ClientOpening,
        sent: usize,
    },
    Reading(ClientOpening),
    /// The request could not be written whole. What the server has to say of that may still come.
    Last {
        opening: ClientOpening,
        loss: Loss,
    },
    Over,
}
struct Loss {
    end: Deadline,
    op: IoOperation,
    error: io::Error,
}
impl Loss {
    fn new(now: Reading, whole: Deadline, op: IoOperation, error: io::Error) -> Self {
        Self {
            end: whole
                .earlier(Deadline::after(now, LAST_ANSWER_TIME))
                .unwrap_or(Deadline::At(now)),
            op,
            error: straumr_host::stream::conclude(error),
        }
    }
    /// The failure that began the search, unless the time for the whole opening is over.
    fn told(self, now: Reading, whole: Deadline) -> AnswerError {
        if whole.passed(now).unwrap_or(true) {
            straumr_base::panics::discard(self.error);
            AnswerError::Expired
        } else {
            AnswerError::Io(self.op, self.error)
        }
    }
}

/// Why an opening of a client has ended without a connection.
pub(crate) enum AnswerError {
    Refused(Refusal),
    Response(ResponseRejected),
    Io(IoOperation, io::Error),
    Stopped(IoOperation, HandBack),
    Expired,
}
impl From<NotOpened> for AnswerError {
    fn from(error: NotOpened) -> Self {
        match error {
            NotOpened::Refused(refusal) => Self::Refused(refusal),
            NotOpened::Response(e) => Self::Response(e),
        }
    }
}
impl From<AnswerError> for Error {
    fn from(error: AnswerError) -> Self {
        match error {
            AnswerError::Io(op, e) => Self::transport(op, e),
            AnswerError::Stopped(op, e) => Self::interrupted(op, e, Resume::RestartOpening),
            AnswerError::Refused(refusal) => Self::Refused(refusal),
            AnswerError::Response(e) => Self::Response(e),
            AnswerError::Expired => Self::interrupted(
                IoOperation::Opening,
                HandBack::timeout(io::ErrorKind::TimedOut.into()),
                Resume::RestartOpening,
            ),
        }
    }
}

/// Prepares the opening of a driver, which has the system's entropy if the options name none.
pub(crate) fn client(
    destination: Destination<'_>,
    options: &ClientOptions,
) -> Result<ClientOpening, Error> {
    let source = std::sync::Arc::new(straumr_base::entropy::OsRng);
    Ok(ClientOpening::with_entropy(options, destination, source)?)
}
impl Client {
    pub(crate) fn new(opening: ClientOpening) -> Self {
        Self(ClientState::Sending { opening, sent: 0 })
    }
}

impl ClientState {
    fn goes_on(&mut self, next: Self) -> Option<<Client as Phase>::Done> {
        *self = next;
        None
    }

    /// Takes in what an attempt has come to.
    fn after(
        &mut self,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<<Client as Phase>::Done> {
        use Completion::{Ended, Expired, Failed, Flushed, Lost, Read, Sent, Stopped};
        let late = |end: Deadline| end.passed(now).unwrap_or(true);
        let state = std::mem::replace(self, Self::Over);
        // It is said once, and says more to the caller than how an opening ended that is
        // over in any case.
        if let Stopped(op, e @ HandBack(_, InterruptionCause::Recalled)) = done {
            return Some(Err(AnswerError::Stopped(op, e)));
        }
        let (opening, loss) = match (state, &done) {
            (Self::Sending { opening, sent }, Sent(n)) => {
                let sent = sent + n;
                return self.goes_on(Self::Sending { opening, sent });
            }
            (Self::Sending { opening, .. } | Self::Reading(opening), _) => (opening, None),
            (Self::Last { opening, loss }, _) => (opening, Some(loss)),
            (Self::Over, _) => unreachable!("opening consumed"),
        };
        if let Some(loss) = loss {
            if late(loss.end) {
                straumr_base::panics::discard(done);
                return Some(Err(loss.told(now, whole)));
            }
            return self.searched(opening, loss, now, whole, done);
        }
        match done {
            Expired => Some(Err(AnswerError::Expired)),
            Flushed => self.goes_on(Self::Reading(opening)),
            Lost(e) => self.goes_on(Self::Last {
                opening,
                loss: Loss::new(now, whole, IoOperation::Write, e),
            }),
            Failed(op, e)
                if op != IoOperation::Read
                    && !e.get_ref().is_some_and(
                        <dyn std::error::Error + Send + Sync>::is::<straumr_base::BadCount>,
                    ) =>
            {
                self.goes_on(Self::Last {
                    opening,
                    loss: Loss::new(now, whole, op, e),
                })
            }
            Failed(op, e) => Some(Err(AnswerError::Io(op, e))),
            Stopped(op, _) if late(whole) => Some(Err(AnswerError::Stopped(
                op,
                HandBack::timeout(io::ErrorKind::TimedOut.into()),
            ))),
            Stopped(op, e) => Some(Err(AnswerError::Stopped(op, e))),
            // What came with the loss can be the answer already, whole or its beginning.
            Read(chunk, Some(e)) => {
                let loss = Loss::new(now, whole, IoOperation::Write, e);
                self.searched(opening, loss, now, whole, Read(chunk, None))
            }
            Read([], None) => Some(Err(AnswerError::Io(
                IoOperation::Read,
                io::ErrorKind::UnexpectedEof.into(),
            ))),
            Read(chunk, None) => match opening.feed(chunk) {
                Ok(Fed::More(opening)) => self.goes_on(Self::Reading(opening)),
                Ok(Fed::Done(_)) if late(whole) => Some(Err(AnswerError::Expired)),
                Ok(Fed::Done(opened)) => Some(Ok((
                    Session::new(opened.connection, opened.leftover),
                    opened.protocol,
                ))),
                Err(error) => Some(Err(error.into())),
            },
            Sent(_) => unreachable!("only the request is written"),
            Ended => unreachable!("client never ends a refusal"),
        }
    }

    /// The same while only a refusal can still say more than the failure. Neither its time nor
    /// the heads so far begin anew with what comes.
    fn searched(
        &mut self,
        opening: ClientOpening,
        loss: Loss,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<<Client as Phase>::Done> {
        use Completion::{Failed, Lost, Read};
        match done {
            Lost(later) => {
                straumr_base::panics::discard(later);
                return self.goes_on(Self::Last { opening, loss });
            }
            Failed(op, e) if crate::driver::error::peer_explained(&e) => {
                straumr_base::panics::discard(loss.error);
                return Some(Err(AnswerError::Io(op, e)));
            }
            Read(chunk, None) if !chunk.is_empty() => match opening.feed(chunk) {
                Ok(Fed::More(opening)) => return self.goes_on(Self::Last { opening, loss }),
                Err(NotOpened::Refused(refusal)) => {
                    straumr_base::panics::discard(loss.error);
                    return Some(Err(AnswerError::Refused(refusal)));
                }
                Ok(Fed::Done(_)) | Err(NotOpened::Response(_)) => {}
            },
            other => straumr_base::panics::discard(other),
        }
        Some(Err(loss.told(now, whole)))
    }
}

impl Phase for Client {
    type Done = Result<(Session, Option<SelectedProtocol>), AnswerError>;
    fn request(&self, whole: Deadline) -> Need {
        match &self.0 {
            ClientState::Sending { .. } => send(self.bytes(), whole),
            ClientState::Reading(_) => Request::Read((Input::Watch, ROOM), whole),
            ClientState::Last { loss, .. } => Request::Read((Input::Past, ROOM), loss.end),
            ClientState::Over => unreachable!("opening consumed"),
        }
    }
    fn bytes(&self) -> &[u8] {
        match &self.0 {
            ClientState::Sending { opening, sent } => &opening.request()[*sent..],
            _ => &[],
        }
    }
    fn complete(
        &mut self,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<Self::Done> {
        self.0.after(now, whole, done)
    }
}

// Allocation failure must still have a response without growing a buffer.
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
pub(crate) struct Server {
    pub(crate) id: ConnectionId,
    state: ServerState,
    sent: usize,
    drain: DrainBudget,
}
enum ServerState {
    Reading(ServerOpening, AcceptPolicy),
    Switching(Accepted<'static>),
    Refusing(RequestRefusal, Vec<u8>),
    Ending(RequestRefusal, Deadline),
    Draining(RequestRefusal, Deadline),
    Over,
}
impl Server {
    pub(crate) fn new(opening: ServerOpening, policy: &AcceptPolicy) -> Self {
        Self {
            id: opening.connection(),
            state: ServerState::Reading(opening, policy.clone()),
            sent: 0,
            drain: DrainBudget::DEFAULT,
        }
    }
    fn refuse(&mut self, reason: RequestRefusal) {
        let mut bytes = Vec::new();
        if reason != RequestRefusal::AllocationFailed {
            reason.write_response(&mut bytes);
        }
        self.state = ServerState::Refusing(reason, bytes);
    }
}
impl Phase for Server {
    type Done = Result<(Session, crate::opening::server::Negotiated), Error>;
    fn request(&self, whole: Deadline) -> Need {
        match self.state {
            ServerState::Reading(..) => Request::Read((Input::Plain, ROOM), whole),
            ServerState::Switching(_) | ServerState::Refusing(..) => send(self.bytes(), whole),
            ServerState::Ending(_, end) => Request::Shutdown(Goodbye::Required, end),
            ServerState::Draining(_, end) => {
                Request::Read((Input::Discard, ROOM.min(self.drain.bytes)), end)
            }
            ServerState::Over => unreachable!("opening consumed"),
        }
    }
    fn bytes(&self) -> &[u8] {
        let response = match &self.state {
            ServerState::Switching(accepted) => accepted.response.as_slice(),
            ServerState::Refusing(RequestRefusal::AllocationFailed, _) => UNAVAILABLE,
            ServerState::Refusing(_, bytes) => bytes,
            _ => return &[],
        };
        &response[self.sent..]
    }
    fn complete(
        &mut self,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<Self::Done> {
        use Completion::*;
        use ServerState::*;
        let report = |event| Report::Cleanup(event).send(self.id);
        let failure = match &done {
            Failed(_, e) | Stopped(_, HandBack(e, _)) => Some(e.kind()),
            _ => None,
        };
        match self.state {
            Refusing(reason, _) => {
                if whole.passed(now).unwrap_or(true) || failure.is_some() || matches!(done, Expired)
                {
                    Report::RefusalWriteFailed(failure.unwrap_or(io::ErrorKind::TimedOut))
                        .send(self.id);
                    return Some(Err(Error::Request(reason)));
                }
                match done {
                    Sent(n) => self.sent += n,
                    Flushed => {
                        self.state = Ending(
                            reason,
                            whole
                                .earlier(Deadline::after(now, self.drain.timeout))
                                .unwrap_or(Deadline::At(now)),
                        );
                    }
                    _ => unreachable!("writing refusal"),
                }
            }
            Ending(reason, end) | Draining(reason, end)
                if end.passed(now).unwrap_or(true) || matches!(done, Expired) =>
            {
                report(WsCleanup::Expired);
                return Some(Err(Error::Request(reason)));
            }
            Ending(reason, end) => {
                if let Some(kind) = failure {
                    report(WsCleanup::Shutdown(kind));
                }
                self.state = Draining(reason, end);
            }
            Draining(reason, _) => {
                match done {
                    Read(bytes, _) if !bytes.is_empty() => {
                        self.drain.bytes -= bytes.len();
                        if self.drain.bytes > 0 {
                            return None;
                        }
                        report(WsCleanup::DrainLimit);
                    }
                    _ => {
                        if let Some(kind) = failure {
                            report(WsCleanup::Discard(kind));
                        }
                    }
                }
                return Some(Err(Error::Request(reason)));
            }
            _ => match done {
                Expired => return Some(Err(AnswerError::Expired.into())),
                Stopped(op, e @ HandBack(_, InterruptionCause::Recalled)) => {
                    return Some(Err(AnswerError::Stopped(op, e).into()));
                }
                Stopped(op, _) if whole.passed(now).unwrap_or(true) => {
                    return Some(Err(AnswerError::Stopped(
                        op,
                        HandBack::timeout(io::ErrorKind::TimedOut.into()),
                    )
                    .into()));
                }
                Failed(op, e) => return Some(Err(Error::transport(op, e))),
                Stopped(op, e) => return Some(Err(AnswerError::Stopped(op, e).into())),
                Read([], _) => {
                    return Some(Err(Error::transport(
                        IoOperation::Read,
                        io::ErrorKind::UnexpectedEof.into(),
                    )));
                }
                Read(bytes, _) => {
                    if let Reading(opening, policy) = std::mem::replace(&mut self.state, Over) {
                        let accepted = match opening.feed(bytes) {
                            Ok(Fed::More(opening)) => {
                                self.state = Reading(opening, policy);
                                return None;
                            }
                            Ok(Fed::Done(requested)) => requested.accept(&policy),
                            Err(reason) => Err(reason),
                        };
                        // The bytes behind the head are in a buffer that ends with this call.
                        match accepted.map(Accepted::buffered) {
                            Ok(accepted) => self.state = Switching(accepted),
                            Err(reason) => self.refuse(reason),
                        }
                    }
                }
                Sent(n) => self.sent += n,
                Flushed => {
                    if whole.passed(now).unwrap_or(true) {
                        return Some(Err(AnswerError::Expired.into()));
                    }
                    if let Switching(accepted) = std::mem::replace(&mut self.state, Over) {
                        return Some(Ok((
                            Session::new(accepted.connection, &[]),
                            accepted.handshake,
                        )));
                    }
                }
                _ => unreachable!("receiving or accepting a request"),
            },
        }
        None
    }
}

#[cfg(test)]
pub(crate) fn check_cap() {
    let clock = straumr_test_support::HandClock::new();
    let whole = Deadline::after(clock.time(), Duration::from_secs(5));
    clock.advance(Duration::from_secs(2));
    for limit in [1, 8] {
        let mut server = Server::new(ServerOpening::new(), &AcceptPolicy::new());
        server.drain.timeout = Duration::from_secs(limit);
        server.refuse(RequestRefusal::AllocationFailed);
        assert!(
            server
                .complete(clock.time(), whole, Completion::Flushed)
                .is_none()
        );
        let Request::Shutdown(_, end) = server.request(whole) else {
            panic!()
        };
        assert_eq!(
            end.left(clock.time()).expect("one driver clock"),
            straumr_base::time::Remaining::For(Duration::from_secs(limit.min(3)))
        );
    }
}

#[cfg(test)]
mod refusals {
    use super::*;

    #[test]
    fn allocation_failure_has_the_same_response_without_allocating() {
        let mut response = Vec::new();
        RequestRefusal::AllocationFailed.write_response(&mut response);
        assert_eq!(UNAVAILABLE, response.as_slice());
    }

    #[test]
    fn settings_refusal_stops_at_the_injected_allowance() {
        let clock = straumr_test_support::HandClock::new();
        let now = clock.time();
        for eof in [false, true] {
            let mut server = Server::new(ServerOpening::new(), &AcceptPolicy::new());
            server.drain = DrainBudget {
                timeout: Duration::from_millis(31),
                bytes: 7,
            };
            let id = server.id;
            let refused = RequestRefusal::AllocationFailed;
            server.refuse(refused);
            let whole = Deadline::Never;
            let (result, events) = straumr_test_support::observed(|| {
                assert!(matches!(
                    server.request(whole),
                    Request::Output(OutputOp::Write, Deadline::Never)
                ));
                assert_eq!(server.bytes(), UNAVAILABLE);
                assert!(
                    server
                        .complete(now, whole, Completion::Sent(UNAVAILABLE.len()))
                        .is_none()
                );
                assert!(matches!(
                    server.request(whole),
                    Request::Output(OutputOp::Flush, Deadline::Never)
                ));
                assert!(server.complete(now, whole, Completion::Flushed).is_none());
                let end = Deadline::after(now, server.drain.timeout);
                assert!(matches!(server.request(whole),Request::Shutdown(_,at) if at==end));
                assert!(server.complete(now, whole, Completion::Ended).is_none());
                let mut read = 0;
                loop {
                    let Request::Read((Input::Discard, room), at) = server.request(whole) else {
                        panic!()
                    };
                    assert_eq!(at, end);
                    assert_eq!(room, 7 - read);
                    let n = if eof { 0 } else { room.min(3) };
                    read += n;
                    if let Some(done) =
                        server.complete(now, whole, Completion::Read(&[0; 3][..n], None))
                    {
                        assert_eq!(read, if eof { 0 } else { 7 });
                        break done;
                    }
                }
            });
            assert!(matches!(result,Err(Error::Request(error)) if error==refused));
            if eof {
                assert!(events.is_empty());
            } else {
                assert_eq!(
                    events,
                    [crate::telemetry::Event::WsCleanupIncomplete {
                        connection: id,
                        outcome: WsCleanup::DrainLimit
                    }]
                );
            }
        }
    }
}

/// What an opening comes to whose request did not get out, wherever its answer is cut.
#[cfg(test)]
mod losses {
    use super::*;
    use crate::opening::client::ClientHandshake;
    use straumr_test_support::HandClock;

    const INTERIM: &[u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\0";
    const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 17\r\n\r\n";
    const WRONG: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";

    type Done = <Client as Phase>::Done;

    /// How the loss is found out.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Found {
        Write,
        Flush,
        /// By the first read, which has bytes too.
        Read,
    }

    struct Case {
        clock: std::sync::Arc<HandClock>,
        whole: Deadline,
        client: Client,
        /// To be said with the next read.
        loss: Option<io::Error>,
    }
    impl Case {
        fn new(found: Found) -> Self {
            let opening = ClientOpening::new(
                ClientHandshake::with_nonce(*b"the sample nonce"),
                Destination::new("a", "/").unwrap(),
            )
            .unwrap();
            let clock = HandClock::new();
            let whole = Deadline::after(clock.time(), 10 * LAST_ANSWER_TIME);
            let mut case = Self {
                client: Client::new(opening),
                whole,
                clock,
                loss: None,
            };
            let loss = io::Error::from(io::ErrorKind::BrokenPipe);
            if found == Found::Write {
                // A part is out.
                assert!(case.comes(Completion::Sent(10)).is_none());
                assert!(
                    case.comes(Completion::Failed(IoOperation::Write, loss))
                        .is_none()
                );
                return case;
            }
            let all = case.client.bytes().len();
            assert!(case.comes(Completion::Sent(all)).is_none());
            if found == Found::Flush {
                assert!(
                    case.comes(Completion::Failed(IoOperation::Flush, loss))
                        .is_none()
                );
            } else {
                assert!(case.comes(Completion::Flushed).is_none());
                case.loss = Some(loss);
            }
            case
        }

        fn comes(&mut self, done: Completion<'_>) -> Option<Done> {
            self.client.complete(self.clock.time(), self.whole, done)
        }

        fn reads(&mut self, bytes: &[u8]) -> Option<Done> {
            let loss = self.loss.take();
            self.comes(Completion::Read(bytes, loss))
        }

        /// Both pieces, if they are any.
        fn pieces(&mut self, [first, second]: [&[u8]; 2]) -> Option<Done> {
            for piece in [first, second] {
                if !piece.is_empty()
                    && let Some(done) = self.reads(piece)
                {
                    return Some(done);
                }
            }
            None
        }
    }

    #[track_caller]
    fn broken(done: Option<Done>, found: Found) {
        let Some(Err(AnswerError::Io(op, error))) = done else {
            panic!("the failure of the write is to be told")
        };
        let flushed = found == Found::Flush;
        assert_eq!(op == IoOperation::Flush, flushed);
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    fn each_cut(answer: &[u8], mut check: impl FnMut(Found, [&[u8]; 2])) {
        for wire in [answer.to_vec(), [INTERIM, answer].concat()] {
            for found in [Found::Write, Found::Flush, Found::Read] {
                for cut in 0..=wire.len() {
                    let (first, second) = wire.split_at(cut);
                    check(found, [first, second]);
                }
            }
        }
    }

    #[test]
    fn a_refusal_explains_the_loss_however_it_is_cut() {
        each_cut(REFUSAL, |found, pieces| {
            let Some(Err(AnswerError::Refused(refusal))) = Case::new(found).pieces(pieces) else {
                panic!("{found:?} {}", pieces[0].len())
            };
            assert_eq!(refusal.status(), 503);
            assert_eq!(refusal.header("retry-after"), Some(&b"17"[..]));
            assert_eq!(refusal.header("link"), None);
        });
    }

    #[test]
    fn nothing_else_that_is_read_does() {
        for answer in [SWITCH, WRONG, b"HTTP/1.1 999\r\n\r\n"] {
            each_cut(answer, |found, pieces| {
                broken(Case::new(found).pieces(pieces), found);
            });
        }
        // The input ends wherever the refusal is not whole yet.
        each_cut(REFUSAL, |found, [first, second]| {
            if !second.is_empty() {
                let mut case = Case::new(found);
                assert!(case.pieces([first, b""]).is_none());
                broken(case.reads(b""), found);
            }
        });
    }

    #[test]
    fn what_the_peer_says_in_place_of_bytes_does_too() {
        #[derive(Debug)]
        struct Alert(&'static straumr_base::SaidByPeer);
        impl std::fmt::Display for Alert {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an alert")
            }
        }
        impl std::error::Error for Alert {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0)
            }
        }
        for cut in [0, 1, INTERIM.len()] {
            for explained in [true, false] {
                let mut case = Case::new(Found::Write);
                assert!(case.pieces([&INTERIM[..cut], b""]).is_none());
                let said = Alert(straumr_base::SaidByPeer::by::<Alert>());
                let error = if explained {
                    io::Error::new(io::ErrorKind::InvalidData, said)
                } else {
                    io::ErrorKind::ConnectionReset.into()
                };
                let done = case.comes(Completion::Failed(IoOperation::Read, error));
                if explained {
                    let Some(Err(AnswerError::Io(IoOperation::Read, error))) = done else {
                        panic!("the alert is to be told")
                    };
                    assert_eq!(error.to_string(), "an alert");
                } else {
                    broken(done, Found::Write);
                }
            }
        }
    }

    /// The time for an answer runs from the loss. What comes does not start it over, and a later loss
    /// does not either. Behind the time for the whole opening that is what is told.
    #[test]
    fn an_answer_has_its_time_once() {
        for found in [Found::Write, Found::Flush, Found::Read] {
            let mut case = Case::new(found);
            assert!(case.reads(&INTERIM[..9]).is_none());
            let end = Deadline::after(case.clock.time(), LAST_ANSWER_TIME);
            case.clock.advance(LAST_ANSWER_TIME / 2);
            assert!(case.reads(&INTERIM[9..]).is_none());
            let again = io::ErrorKind::ConnectionReset.into();
            assert!(case.comes(Completion::Lost(again)).is_none());
            let Request::Read((Input::Past, _), until) = case.client.request(case.whole) else {
                panic!("it is to look for an answer")
            };
            assert_eq!(until, end);
            case.clock.advance(LAST_ANSWER_TIME / 2);
            // Too late by now, though it is there.
            broken(case.reads(REFUSAL), found);

            let mut case = Case::new(found);
            assert!(case.reads(&INTERIM[..9]).is_none());
            case.clock.advance(10 * LAST_ANSWER_TIME);
            let done = case.comes(Completion::Expired);
            assert!(matches!(done, Some(Err(AnswerError::Expired))));
        }
    }
}
