//! What the threads of a blocking session and its caller tell each other, without the threads.
//!
//! The caller wants more and more to stop, and the writer comes closer and closer to its end.
//! Each is a value of its own that one side alone moves, and only forward. Everything else
//! follows from the two, from the bytes on their way and from the account of the output. All of
//! it is under one lock: that a request is told to be unsent and that its bytes are not offered
//! any more has to be one step.

use crate::limits::{IO_BUFFER, RECEIVE_BUFFER, SEND_BUFFER};
use crate::model::OutputBytes;
use crate::process::PipeFailure;
use crate::session::{Arrival, Link, OutputLog, OutputPosition};
use crate::transport::TransportEnd;

/// What the caller wants of the threads.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Wanted {
    /// Go on.
    #[default]
    Everything,
    /// The output is complete. Write it, and close the pipe.
    LastOutput,
    /// Begin no other write. What comes in still counts.
    Input,
    /// Drop everything.
    Nothing,
}

/// How far the writer is from its end.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Writer {
    #[default]
    Running,
    /// It has failed, which everybody has to know at once. Its pipe can still be open: dropping
    /// it can take a while.
    Failed,
    /// Its pipe is closed.
    Gone {
        failed: bool,
        /// It waits for the end of the process, and takes this back when it does not any more,
        /// for whatever reason. Meanwhile nobody else need ask.
        watching: bool,
    },
}

/// What the writer does next.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Order {
    Write,
    /// Nothing is there yet.
    Wait,
    /// Close the pipe.
    Finish,
}

/// How the writer stands for a caller that wants to close.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Flushed {
    Failed,
    Done,
    Pending,
}

pub(super) struct State {
    /// Everything that was read and that the caller has not taken, in runs of one arrival each.
    received: Batch,
    /// Nothing more will be read. Bytes already received still count. Only the reader says so,
    /// or its loss.
    read_ended: bool,
    failure: Option<PipeFailure>,
    /// On its way to the writer.
    outgoing: Vec<u8>,
    log: OutputLog,
    wanted: Wanted,
    writer: Writer,
    /// Something changed for the caller since it last looked. Only the caller clears this.
    news: bool,
}

/// Received bytes, with the end of each run and what the writer had done when it came.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    runs: Vec<(usize, Arrival)>,
}

impl State {
    pub(super) fn new(log: OutputLog) -> Self {
        Self {
            received: Batch::default(),
            read_ended: false,
            failure: None,
            outgoing: Vec::new(),
            log,
            wanted: Wanted::default(),
            writer: Writer::default(),
            news: false,
        }
    }

    // What the caller does.

    fn want(&mut self, wanted: Wanted) {
        self.wanted = self.wanted.max(wanted);
    }

    /// End everything. Calls that go on are interrupted by other means.
    pub(super) fn stop(&mut self) {
        self.want(Wanted::Nothing);
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.wanted == Wanted::Nothing
    }

    /// No other write begins, so what the session says of its requests from here on is final.
    pub(super) fn end_output(&mut self, session: &mut Link<'_>) {
        self.want(Wanted::Input);
        session.end_output(&mut self.log);
    }

    /// Whether nothing more can come of the connection, once all that was received is used.
    pub(super) fn has_ended(&mut self, session: &mut Link<'_>) -> bool {
        if self.writer_failed() {
            session.end_output(&mut self.log);
        }
        self.read_ended || self.writer_failed() && !session.awaits_reply()
    }

    pub(super) fn is_broken(&self) -> bool {
        self.writer_failed() || self.read_ended
    }

    /// Queue as much of the output as there is room for. Nothing is queued that a server which
    /// has ended cannot answer. Whether the writer has more to do now.
    pub(super) fn hand_over(&mut self, session: &mut Link<'_>) -> bool {
        let room = SEND_BUFFER.saturating_sub(self.outgoing.len());
        let count = room.min(session.output().len());
        if count == 0 || self.is_broken() {
            return false;
        }
        // Copied, so the session's output keeps its allocation.
        self.outgoing.extend_from_slice(&session.output()[..count]);
        session.consume(count);
        true
    }

    /// The caller closes the session: hand over the rest, and say when that was all.
    pub(super) fn close(&mut self, session: &mut Link<'_>) {
        self.hand_over(session);
        if session.output().is_empty() {
            self.want(Wanted::LastOutput);
        }
    }

    /// How a close stands, before it goes on.
    pub(super) fn flushed(&self, session: &Link<'_>) -> Flushed {
        if self.writer_failed() || self.read_ended && !session.output().is_empty() {
            Flushed::Failed
        } else if self.writer_is_gone() {
            Flushed::Done
        } else {
            Flushed::Pending
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.received.bytes.is_empty()
    }

    /// Look, and begin to wait for what comes after this look.
    pub(super) fn take_news(&mut self) -> bool {
        std::mem::take(&mut self.news)
    }

    pub(super) fn has_news(&self) -> bool {
        self.news
    }

    pub(super) fn add_news(&mut self) {
        self.news = true;
    }

    pub(super) fn written(&self) -> OutputPosition {
        self.log.confirmed()
    }

    pub(super) fn failure(&self) -> Option<&PipeFailure> {
        self.failure.as_ref()
    }

    /// Keep the first failure, and give back the other one for the caller to drop without the
    /// lock.
    pub(super) fn record(&mut self, failure: Option<PipeFailure>) -> Option<PipeFailure> {
        PipeFailure::record(&mut self.failure, failure)
    }

    // What the reader does.

    /// What has just been read came after all that the writer had done by now.
    pub(super) fn arrival(&mut self) -> Arrival {
        self.log.arrival()
    }

    /// Whether the reader has to wait before it adds anything.
    pub(super) fn is_full(&self) -> bool {
        self.received.bytes.len() >= RECEIVE_BUFFER && !self.is_stopped()
    }

    pub(super) fn append(&mut self, bytes: &[u8], arrival: Arrival) {
        if bytes.is_empty() {
            return;
        }
        let Batch {
            bytes: received,
            runs,
        } = &mut self.received;
        received.extend_from_slice(bytes);
        let end = received.len();
        match runs.last_mut() {
            Some((last, previous)) if previous.is_same(&arrival) => *last = end,
            _ => runs.push((end, arrival)),
        }
    }

    pub(super) fn end_input(&mut self) {
        self.read_ended = true;
    }

    // What the writer does.

    fn writer_failed(&self) -> bool {
        matches!(
            self.writer,
            Writer::Failed | Writer::Gone { failed: true, .. }
        )
    }

    fn writer_is_gone(&self) -> bool {
        matches!(self.writer, Writer::Gone { .. })
    }

    /// Whether the writer may not begin anything.
    pub(super) fn is_silent(&self) -> bool {
        self.wanted >= Wanted::Input
    }

    /// Trade `buffer`, which the writer has used, for the next one.
    pub(super) fn next_output(&mut self, buffer: &mut Vec<u8>) -> Order {
        if self.is_silent() {
            return Order::Finish;
        }
        if !self.outgoing.is_empty() {
            buffer.clear();
            std::mem::swap(&mut self.outgoing, buffer);
            return Order::Write;
        }
        if self.wanted == Wanted::LastOutput {
            return Order::Finish;
        }
        Order::Wait
    }

    /// Claim one write, of at most as much of `rest` as this says. `None` if it may not begin.
    /// Nothing beyond it can be sent if the session ends meanwhile.
    pub(super) fn offer(&mut self, rest: usize) -> Option<usize> {
        if self.is_silent() {
            return None;
        }
        let count = rest.min(IO_BUFFER);
        self.log
            .offer(OutputBytes::new(count))
            .expect("one writer, which settles each write before the next");
        Some(count)
    }

    /// The claimed write took so much, which is no more than it was offered.
    pub(super) fn settle(&mut self, count: usize) {
        self.log
            .settle(OutputBytes::new(count))
            .expect("the write that was claimed");
    }

    /// Nobody will know what the claimed write took.
    pub(super) fn lose_write(&mut self) {
        self.log.lose();
    }

    pub(super) fn writer_has_failed(&mut self) {
        if self.writer == Writer::Running {
            self.writer = Writer::Failed;
        }
    }

    pub(super) fn writer_has_gone(&mut self, watching: bool) {
        self.writer = Writer::Gone {
            failed: self.writer_failed(),
            watching,
        };
    }

    /// Whether somebody will tell of the end of the process.
    pub(super) fn end_is_told(&self) -> bool {
        matches!(self.writer, Writer::Gone { watching: true, .. })
    }
}

/// What the caller has taken and the session has yet to use. A batch that is held up by a write
/// keeps its place ahead of everything the reader adds meanwhile.
#[derive(Default)]
pub(super) struct Inbox {
    batch: Batch,
    offset: usize,
    index: usize,
}

impl Inbox {
    pub(super) fn is_empty(&self) -> bool {
        self.batch.bytes.is_empty()
    }

    /// Take what there is, unless something is left of the last time.
    pub(super) fn fill(&mut self, state: &mut State) {
        if self.is_empty() {
            std::mem::swap(&mut self.batch, &mut state.received);
        }
    }

    /// Not to be called under the lock: the session tells of what it finds.
    pub(super) fn deliver(&mut self, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        while let Some((end, arrival)) = self.batch.runs.get(self.index) {
            let mut part = &self.batch.bytes[self.offset..*end];
            session.receive(&mut part, arrival)?;
            self.offset = *end - part.len();
            if session.is_deferred() {
                return Ok(());
            }
            self.index += 1;
        }
        self.batch.bytes.clear();
        self.batch.runs.clear();
        self.index = 0;
        self.offset = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
