//! One caller-driven SFTP channel. Only the wait differs between drivers.
use crate::client::{Error, Expired};
use crate::failure::{Failure, Subsystem, Wait};
use crate::session::{Arrival, Link, OutputLog, OutputPosition};
use crate::settings::SessionTimeout;
use crate::text::ForeignText;
use crate::transport::{StepError, Transport, TransportEnd};
use std::task::{Context, Poll, Waker, ready};
use straumr_base::{
    entropy::OsRng,
    ids::SessionId,
    time::{self, Alarm, Deadline, Reading},
};
use straumr_host::stream::{BoundedIo, Budget};
use straumr_ssh::{
    blocking::{Error as Fault, Progress},
    channel::Channel,
    exchange,
    packet::Accepted,
};

type Result<T> = std::result::Result<T, Fault>;

pub(super) fn opening(error: Fault, id: SessionId, timeout: SessionTimeout) -> Error {
    let error = std::sync::Arc::new(error);
    let mut failure = Failure::of(id);
    failure.subsystem = Some(Box::new(Subsystem {
        error: Some(std::sync::Arc::clone(&error)),
        ..Default::default()
    }));
    match &*error {
        Fault::ConnectionTimeout => Expired::Connect(timeout).error(failure),
        Fault::Protocol(
            exchange::Error::Trust(_)
            | exchange::Error::Signature
            | exchange::Error::ChangedHost
            | exchange::Error::NoHostScheme,
        ) => Error::HostKey(failure),
        Fault::Protocol(exchange::Error::Login(_)) => Error::Authentication(failure),
        _ => Error::Connect(failure),
    }
}

#[derive(Clone, Copy)]
pub(super) enum Turn {
    Input,
    Pump,
    Wait,
}

pub(super) trait Port: Send + 'static {
    const ASYNC: bool;
    fn channel(&self) -> Option<&Channel<Arrival>>;
    fn send(&mut self, bytes: &[u8]) -> Result<Accepted>;
    fn consume(&mut self, count: usize) -> Result<()>;
    fn eof(&mut self) -> Result<()>;
    fn finished(&self) -> bool;
    fn log(&mut self) -> &mut OutputLog;
    fn drive(
        &mut self,
        cx: &mut Context<'_>,
        timer: &mut Alarm,
        end: Deadline,
        mode: Turn,
    ) -> Poll<Result<Progress>>;
}

macro_rules! common {
    () => {
        fn channel(&self) -> Option<&Channel<Arrival>> {
            self.channel()
        }
        fn send(&mut self, bytes: &[u8]) -> Result<Accepted> {
            self.send(bytes)
        }
        fn consume(&mut self, count: usize) -> Result<()> {
            self.consume_data(count)
        }
        fn eof(&mut self) -> Result<()> {
            self.send_eof()
        }
        fn finished(&self) -> bool {
            self.finished()
        }
        fn log(&mut self) -> &mut OutputLog {
            self.ledger()
        }
    };
}

impl<S: BoundedIo + Send + 'static> Port for straumr_ssh::blocking::Client<S, OsRng, OutputLog> {
    const ASYNC: bool = false;
    common!();
    fn drive(
        &mut self,
        _: &mut Context<'_>,
        _: &mut Alarm,
        end: Deadline,
        mode: Turn,
    ) -> Poll<Result<Progress>> {
        match mode {
            Turn::Wait => Poll::Ready(self.maintain(end)),
            Turn::Pump => self.probe(end)?.map(Ok),
            Turn::Input => self.probe_input(end)?.map(Ok),
        }
    }
}

#[cfg(feature = "tokio")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> Port
    for straumr_ssh::tokio::Client<S, OsRng, OutputLog>
{
    const ASYNC: bool = true;
    common!();
    fn drive(
        &mut self,
        cx: &mut Context<'_>,
        timer: &mut Alarm,
        end: Deadline,
        mode: Turn,
    ) -> Poll<Result<Progress>> {
        match mode {
            Turn::Input => self.poll_input(cx, timer, end),
            _ => self.poll_maintain(cx, timer, end),
        }
    }
}

pub(super) struct Stream<P> {
    port: Option<P>,
    timer: Alarm,
    report: Subsystem,
    id: SessionId,
    written: OutputPosition,
    closing: bool,
    patience: std::time::Duration,
    words: Deadline,
    budget: Budget,
}

impl<P: Port> Stream<P> {
    pub(super) fn new(port: P, timer: Alarm, id: SessionId, patience: std::time::Duration) -> Self {
        Self {
            port: Some(port),
            timer,
            report: Subsystem::default(),
            id,
            written: Default::default(),
            closing: false,
            patience,
            words: Deadline::Never,
            budget: Budget::default(),
        }
    }

    fn record(&mut self, error: Fault) -> TransportEnd {
        self.report.error.get_or_insert_with(|| error.into());
        TransportEnd::Ended
    }

    fn channel(&self) -> Option<&Channel<Arrival>> {
        self.port.as_ref()?.channel()
    }

    fn deliver(&mut self, session: &mut Link<'_>) -> ResultWithEnd<bool> {
        let Some(data) = self.channel().and_then(Channel::data) else {
            return Ok(false);
        };
        let mut bytes = data.bytes();
        session.receive(&mut bytes, data.mark())?;
        let used = data.bytes().len() - bytes.len();
        self.port
            .as_mut()
            .expect("active SSH transport")
            .consume(used)
            .map_err(|e| self.record(e))?;
        Ok(true)
    }

    fn turn(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        end: Deadline,
        mode: Turn,
    ) -> Poll<ResultWithEnd<Progress>> {
        if self.deliver(session)? {
            return Poll::Ready(Ok(Progress::Moved));
        }
        if !self.closing && self.is_broken() {
            return Poll::Ready(Err(TransportEnd::Ended));
        }
        if end.passed(self.now()).expect("session clock") {
            return Poll::Ready(Ok(Progress::Deadline));
        }
        if !matches!(mode, Turn::Input) && !session.output().is_empty() {
            let accepted = self
                .port
                .as_mut()
                .expect("active SSH transport")
                .send(session.output())
                .map_err(|e| self.record(e))?;
            if let Accepted::Queued(n) = accepted {
                session.consume(n.get());
            }
        }
        if P::ASYNC && !self.budget.spend() {
            self.budget = Budget::default();
            time::repoll(cx.waker());
            return Poll::Pending;
        }
        let port = self.port.as_mut().expect("active SSH transport");
        let result = port.drive(cx, &mut self.timer, end, mode);
        self.written = port.log().confirmed();
        if let Some(channel) = port.channel() {
            let report = &mut self.report;
            report.finished = port.finished();
            if report.exit.is_none() {
                report.exit = channel.exit().cloned();
            }
            // direct output: reads the remote channel tail, never the local terminal.
            let (a, b) = channel.stderr();
            let old = report.stderr.as_bytes();
            if old.get(..a.len()) != Some(a) || old.get(a.len()..) != Some(b) {
                report.stderr = ForeignText::new([a, b].concat());
            }
        }
        let progress = ready!(result).map_err(|e| self.record(e))?;
        self.deliver(session)?;
        Poll::Ready(Ok(progress))
    }
}

type ResultWithEnd<T> = std::result::Result<T, TransportEnd>;

impl<P: Port> Transport for Stream<P> {
    fn messages(&self) -> ForeignText {
        self.report.stderr.clone()
    }
    fn now(&self) -> Reading {
        self.timer.reading()
    }
    fn disarm(&mut self) {
        self.timer.disarm();
    }
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>> {
        Poll::Ready(match ready!(self.turn(cx, session, deadline, Turn::Wait)) {
            Ok(Progress::Deadline) => Err(StepError::Deadline),
            Ok(_) => Ok(()),
            Err(end) => Err(StepError::End(end)),
        })
    }
    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> ResultWithEnd<()> {
        if self
            .turn(cx, session, Deadline::Never, Turn::Pump)?
            .is_ready()
            && P::ASYNC
        {
            time::repoll(cx.waker());
        }
        Ok(())
    }
    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        self.timer.poll_until(cx, deadline)
    }
    fn stop_output(&mut self, session: &mut Link<'_>) {
        if let Some(port) = &mut self.port {
            session.end_output(port.log());
        }
    }
    fn is_broken(&self) -> bool {
        self.channel()
            .is_none_or(|c| c.peer_eof() || c.peer_closed())
            || self.report.error.is_some()
    }
    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        if let Err(end) = self.deliver(session) {
            return Some(end);
        }
        self.is_broken().then_some(TransportEnd::Ended)
    }
    fn look_ahead(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut budget = Budget::default();
        while budget.spend() {
            match self.turn(&mut cx, session, Deadline::Never, Turn::Input) {
                Poll::Ready(Err(e)) => return Some(e),
                Poll::Ready(Ok(Progress::Moved)) => {}
                _ => break,
            }
        }
        self.disarm();
        self.take_end(session)
    }
    fn bytes_written(&self) -> OutputPosition {
        self.written
    }
    fn known_failure(&mut self) -> Failure {
        self.abort();
        let mut failure = Failure::of(self.id);
        failure.subsystem = Some(Box::new(self.report.clone()));
        failure
    }
    fn poll_told(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
    fn poll_failure(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<Failure> {
        Poll::Ready(self.known_failure())
    }
    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<ResultWithEnd<Wait>> {
        loop {
            if self.port.as_ref().is_some_and(P::finished) {
                return Poll::Ready(Ok(Wait::Done));
            }
            if !self.closing && session.output().is_empty() {
                if !self.channel().is_some_and(Channel::peer_closed) {
                    self.port
                        .as_mut()
                        .expect("active SSH transport")
                        .eof()
                        .map_err(|e| self.record(e))?;
                }
                self.closing = true;
            }
            if self.words == Deadline::Never && self.channel().is_some_and(Channel::peer_eof) {
                self.words = Deadline::after(self.now(), self.patience);
            }
            let until = deadline.earlier(self.words).expect("session clock");
            if ready!(self.turn(cx, session, until, Turn::Wait))? == Progress::Deadline {
                return Poll::Ready(Ok(Wait::Expired));
            }
        }
    }
    fn abort(&mut self) {
        self.port = None;
        self.disarm();
    }
}

#[cfg(test)]
mod tests;
