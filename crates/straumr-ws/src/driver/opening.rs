//! The HTTP states of a session. All progress, including a partial write,
//! a failed request and the refusal drain, lives here between attempts.
use super::{Goodbye, HandBack, IoOperation, OutputOp, Request, Session, port::Input};
use crate::model::WsCleanup;
use crate::{
    AcceptPolicy, Accepted, ClientOpening, ClientOptions, Error, InterruptionCause, RequestRefusal,
    client::AnswerError, reports::Report,
};
use std::{convert::Infallible, io, time::Duration};
use straumr_base::time::{Deadline, Reading};
use straumr_host::stream::LAST_ANSWER_TIME;
use straumr_http_core::RefusalDrain;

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

pub(crate) struct Client {
    opening: ClientOpening,
    sent: usize,
    state: ClientState,
}
enum ClientState {
    Sending,
    Reading,
    Last {
        end: Deadline,
        op: IoOperation,
        error: io::Error,
    },
}
pub(crate) fn client(
    destination: crate::Destination<'_>,
    options: &ClientOptions,
) -> Result<ClientOpening, Error> {
    Ok(ClientOpening::numbered(
        options,
        destination,
        // budget: fixed: one source per connection
        std::sync::Arc::new(straumr_base::entropy::OsRng),
        crate::conn::fresh_id(),
    )?)
}
impl Client {
    pub(crate) fn new(opening: ClientOpening) -> Self {
        Self {
            opening,
            sent: 0,
            state: ClientState::Sending,
        }
    }
    fn lost(&mut self, now: Reading, whole: Deadline, op: IoOperation, error: io::Error) {
        if matches!(self.state, ClientState::Last { .. }) {
            straumr_base::panics::discard(error);
            return;
        }
        self.state = ClientState::Last {
            end: whole
                .earlier(Deadline::after(now, LAST_ANSWER_TIME))
                .unwrap_or(Deadline::At(now)),
            op,
            error: straumr_host::stream::conclude(error),
        };
    }
    fn failure(&mut self, now: Reading, whole: Deadline) -> AnswerError {
        match std::mem::replace(&mut self.state, ClientState::Reading) {
            ClientState::Last { op, error, .. } if !whole.passed(now).unwrap_or(true) => {
                AnswerError::Io(op, error)
            }
            _ => AnswerError::Expired,
        }
    }
}
impl Phase for Client {
    type Done = Result<(Session, Option<crate::SelectedProtocol>), AnswerError>;
    fn request(&self, whole: Deadline) -> Need {
        match self.state {
            ClientState::Sending => send(self.bytes(), whole),
            ClientState::Reading => Request::Read((Input::Watch, ROOM), whole),
            ClientState::Last { end, .. } => Request::Read((Input::Past, ROOM), end),
        }
    }
    fn bytes(&self) -> &[u8] {
        &self.opening.request()[self.sent..]
    }
    fn complete(
        &mut self,
        now: Reading,
        whole: Deadline,
        done: Completion<'_>,
    ) -> Option<Self::Done> {
        use Completion::*;
        // It is said once, and says more to the caller than how an opening ended that is
        // over in any case.
        if let Stopped(op, e @ HandBack(_, InterruptionCause::Recalled)) = done {
            return Some(Err(AnswerError::Stopped(op, e)));
        }
        let searching = matches!(self.state, ClientState::Last { .. });
        if matches!(self.state,ClientState::Last{end,..} if end.passed(now).unwrap_or(true)) {
            return Some(Err(self.failure(now, whole)));
        }
        match done {
            Expired => return Some(Err(self.failure(now, whole))),
            Sent(n) => self.sent += n,
            Flushed => self.state = ClientState::Reading,
            Lost(e) => self.lost(now, whole, IoOperation::Write, e),
            Failed(op, e)
                if op != IoOperation::Read
                    && !e.get_ref().is_some_and(
                        <dyn std::error::Error + Send + Sync>::is::<straumr_base::BadCount>,
                    ) =>
            {
                self.lost(now, whole, op, e);
            }
            Failed(_, ref e) if searching && !crate::error::peer_explained(e) => {
                straumr_base::panics::discard(done);
                return Some(Err(self.failure(now, whole)));
            }
            Stopped(..) if searching => return Some(Err(self.failure(now, whole))),
            Stopped(op, _) if whole.passed(now).unwrap_or(true) => {
                return Some(Err(AnswerError::Stopped(
                    op,
                    HandBack::timeout(io::ErrorKind::TimedOut.into()),
                )));
            }
            Failed(op, e) => return Some(Err(AnswerError::Io(op, e))),
            Stopped(op, e) => return Some(Err(AnswerError::Stopped(op, e))),
            Read(chunk, loss) => {
                if let Some(e) = loss {
                    self.lost(now, whole, IoOperation::Write, e);
                }
                let reply = if chunk.is_empty() {
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                } else {
                    self.opening.answer(chunk).transpose()?.map(|opened| {
                        (
                            Session::new(opened.connection, opened.leftover),
                            opened.protocol,
                        )
                    })
                };
                if matches!(self.state, ClientState::Last { .. })
                    && !matches!(reply, Err(AnswerError::Refused(_)))
                {
                    return Some(Err(self.failure(now, whole)));
                }
                if reply.is_ok() && whole.passed(now).unwrap_or(true) {
                    return Some(Err(AnswerError::Expired));
                }
                return Some(reply);
            }
            Ended => unreachable!("client never ends a refusal"),
        }
        None
    }
}

// Allocation failure must still have a response without growing a buffer.
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
pub(crate) struct Server {
    pub(crate) id: crate::conn::Id,
    state: ServerState,
    sent: usize,
    drain: RefusalDrain,
}
enum ServerState {
    Reading(crate::ServerOpening),
    Switching(Accepted<'static>),
    Refusing(RequestRefusal, Vec<u8>),
    Ending(RequestRefusal, Deadline),
    Draining(RequestRefusal, Deadline),
    Over,
}
impl Server {
    pub(crate) fn new(policy: &AcceptPolicy) -> Self {
        let id = crate::conn::fresh_id();
        Self {
            id,
            state: ServerState::Reading(crate::ServerOpening::numbered(policy.clone(), id)),
            sent: 0,
            drain: RefusalDrain::DEFAULT,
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
    type Done = Result<(Session, crate::Negotiated), Error>;
    fn request(&self, whole: Deadline) -> Need {
        match self.state {
            ServerState::Reading(_) => Request::Read((Input::Plain, ROOM), whole),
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
                    if let Reading(head) = &mut self.state {
                        match head.reply(bytes)? {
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
        let mut server = Server::new(&AcceptPolicy::new());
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
        let mut server = Server::new(&AcceptPolicy::new());
        server.drain = RefusalDrain {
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
