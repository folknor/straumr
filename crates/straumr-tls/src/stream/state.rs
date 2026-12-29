//! Direction transitions and the lifetime of the TLS session.
mod handoff;
use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use straumr_base::panics::contain;
/// The first failure of one direction. Nothing replaces or clears it.
#[derive(Default)]
pub(super) struct Latch(Option<Failure>);

impl Latch {
    /// Gives the first one.
    fn set(&mut self, failure: Failure) -> &Failure {
        self.0.get_or_insert(failure)
    }
    pub(super) fn is_set(&self) -> bool {
        self.0.is_some()
    }
    pub(super) fn check(&self) -> io::Result<()> {
        match &self.0 {
            Some(failure) => Err(failure.error()),
            None => Ok(()),
        }
    }
    pub(super) fn failure(&self) -> Option<&Failure> {
        self.0.as_ref()
    }
    pub(super) fn into_failure(self) -> Option<Failure> {
        self.0
    }
}

impl<S> TlsStream<S> {
    /// Status of inbound application data, independent of any failed write.
    pub fn read_status(&self) -> StreamDirection {
        if self.input.is_set() {
            StreamDirection::Failed
        } else if self.read_phase != super::ReadPhase::Delivering {
            StreamDirection::Closed
        } else {
            StreamDirection::Open
        }
    }

    /// Whether new application writes are allowed. A close may still need flushing.
    pub fn write_status(&self) -> StreamDirection {
        if self.output.is_set() {
            StreamDirection::Failed
        } else if !self.writes_open() {
            StreamDirection::Closed
        } else {
            StreamDirection::Open
        }
    }

    /// TLS itself failed: a step that stopped half way leaves nothing sound to
    /// resume, in either direction.
    pub(super) fn fail(&mut self, error: Error) -> io::Error {
        let failure = Failure::Own(error);
        self.output.set(failure.clone());
        self.end_input(failure)
    }
    /// No more input is taken in. The first failure stays, and is what this gives and every
    /// later operation repeats.
    pub(super) fn end_input(&mut self, failure: Failure) -> io::Error {
        let error = self.input.set(failure).error();
        self.forget_if_over();
        error
    }
    /// The caller can send no more. The first failure stays, and is what this gives and every
    /// later operation repeats.
    pub(super) fn end_output(&mut self, failure: Failure) -> io::Error {
        // Only a transport failure can leave the engine reading. In particular,
        // failing to seal a close_notify ends the session, even though failing
        // to deliver it leaves the read keys in place.
        if !failure.of_transport() && !self.conn.received_close_notify() {
            self.input.set(failure.clone());
        }
        let error = self.output.set(failure).error();
        self.forget_if_over();
        error
    }
    /// After a panic the transport is not used again in either direction. An end that
    /// the peer had already said needs no more input, and is still reached behind the data
    /// before it.
    pub(super) fn end_after_panic(&mut self) {
        self.end_output(Failure::Panicked);
    }
    /// Runs one call of an open blocking stream. If it panics, the stream has failed before
    /// the panic goes on: a write may have passed on a part of a record, and a read may have
    /// taken input that is lost with it.
    ///
    /// It goes around the whole call. The end drops things of the caller's, whose own
    /// panics can only be contained once the first one has been caught.
    ///
    /// Comparing reads and writes of one byte with and without this catch gave no reason to
    /// have a way around it for a read that finds its data decrypted.
    pub(super) fn unless_it_panics<T>(&mut self, call: impl FnOnce(&mut Self) -> T) -> T {
        // panic: goes on, once the stream has ended.
        match catch_unwind(AssertUnwindSafe(|| call(self))) {
            Ok(result) => result,
            Err(panic) => {
                self.end_after_panic();
                // panic: goes on.
                resume_unwind(panic)
            }
        }
    }
    /// Has the session forget its secrets once no record will be opened or sealed any more and
    /// something failed (RFC 8446 §6). To be called after everything that ends a direction: a
    /// failure, the peer's close_notify, ours.
    ///
    /// One direction alone is not enough: writes go on after a failed read, and input is
    /// taken after a failed write. After two goodbyes and no failure the session stays as
    /// it is, for an exporter.
    ///
    /// What the caller could read before can still be read, and records that were sealed can still be
    /// sent, such as our goodbye. An engine drops things of the caller's, and if one panics that is no reason to
    /// take the transport for lost.
    pub(super) fn forget_if_over(&mut self) {
        if self.status().forget() {
            contain(|| self.conn.forget());
        }
    }
    pub(super) fn status(&self) -> Status {
        Status {
            read: self.read_status(),
            write: self.write_status(),
            received: self.conn.received_close_notify(),
            sent: self.goodbye == Goodbye::Said,
        }
    }
    /// Whether neither side's close_notify stands in the way of a write.
    pub(super) fn writes_open(&self) -> bool {
        self.goodbye == Goodbye::Unsaid && !self.conn.reply_required()
    }
    pub(super) fn writable(&self) -> io::Result<()> {
        self.output.check()?;
        if !self.writes_open() {
            return Err(failure::closed());
        }
        Ok(())
    }
    /// Why the peer may wait for what it will never get, so that nobody may wait
    /// for the peer. A goodbye that cannot be delivered takes nothing from it.
    pub(super) fn lost_output(&self) -> Option<&Failure> {
        if self.goodbye == Goodbye::Said {
            None
        } else {
            self.output.failure()
        }
    }
    pub(super) fn ask_goodbye(&mut self) {
        if self.goodbye == Goodbye::Unsaid {
            self.goodbye = Goodbye::Asked;
        }
    }
    /// Called with all output sent and flushed. Queues the close_notify if one
    /// was asked for, which is then to be sent too.
    pub(super) fn say_goodbye(&mut self) -> io::Result<bool> {
        if self.goodbye != Goodbye::Asked {
            if self.goodbye == Goodbye::Said && self.read_phase == ReadPhase::Answering {
                self.read_phase = ReadPhase::Ended;
            }
            return Ok(false);
        }
        if let Err(error) = self.conn.close() {
            return Err(self.end_output(Failure::Own(error)));
        }
        self.goodbye = Goodbye::Said;
        self.forget_if_over();
        Ok(true)
    }
    /// Called once no decrypted data is left. Whether the stream has ended:
    /// the peer's close_notify has arrived, and both drivers then report the
    /// end of the stream, never an error. Where the version requires it, our
    /// own close_notify is asked for here; the driver sends it, and a peer
    /// that already went away does not turn the end into a failure.
    pub(super) fn reached_end(&mut self) -> bool {
        if self.read_phase == ReadPhase::Delivering && self.conn.received_close_notify() {
            self.read_phase = ReadPhase::Ended;
            if self.conn.reply_required() {
                self.ask_goodbye();
                if self.output_owed() {
                    self.read_phase = ReadPhase::Answering;
                }
            }
        }
        self.read_phase != ReadPhase::Delivering
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Status {
    read: StreamDirection,
    write: StreamDirection,
    received: bool,
    sent: bool,
}
impl Status {
    fn forget(&self) -> bool {
        let read_failed = self.read == StreamDirection::Failed;
        let write_failed = self.write == StreamDirection::Failed;
        (read_failed || write_failed)
            && (read_failed || self.received)
            && (write_failed || self.sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use core::error::Error as _;
    #[test]
    fn a_failure_is_the_same_every_time_and_keeps_its_cause() {
        let mut latch = Latch::default();
        latch.set(Failure::terminal(io::Error::new(
            ErrorKind::TimedOut,
            "secret",
        )));
        latch.set(Failure::System(1));
        for _ in 0..2 {
            let error = latch.check().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
            assert!(!std::format!("{error:?} {error}").contains("secret"));
            let said = transport_error(&error).unwrap();
            assert_eq!(said.kind(), ErrorKind::TimedOut);
            assert_eq!(said.to_string(), "secret");
            let source = error.source().unwrap().downcast_ref::<io::Error>();
            assert!(core::ptr::eq(source.unwrap(), said));
        }
        let failure = latch.into_failure().unwrap();
        assert_eq!(failure.into_original().kind(), ErrorKind::TimedOut);
    }
}
