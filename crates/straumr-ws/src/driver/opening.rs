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
mod contracts;
