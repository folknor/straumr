//! A transport may change drivers only between complete, flushed records.
use super::*;
use alloc::boxed::Box;

impl<S> TlsStream<S> {
    /// The one answer to whether somebody else may go on with the transport.
    pub(in crate::stream) fn check_handoff(&self) -> io::Result<()> {
        self.input.check()?;
        self.output.check()?;
        if self.output_owed() {
            return Err(Error::OutputQueued.into_io());
        }
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        if self.ending != asynchronous::Ending::Open {
            return Err(failure::closed());
        }
        Ok(())
    }

    /// Convert the transport with the option of returning it on failure. The
    /// caller gets the original stream back if handoff was refused or the
    /// converter returned the transport. Only a successful change of driver
    /// discards its task registrations.
    pub fn try_convert_transport<T>(
        self,
        convert: impl FnOnce(S) -> Result<T, (io::Error, Option<S>)>,
    ) -> Result<TlsStream<T>, (io::Error, Option<Box<Self>>)> {
        if let Err(error) = self.check_handoff() {
            return Err((error, Some(Box::new(self))));
        }
        let io = match convert(self.io) {
            Ok(io) => io,
            Err((error, Some(io))) => return Err((error, Some(Box::new(Self { io, ..self })))),
            Err((error, None)) => return Err((error, None)),
        };
        // An exhaustive literal forces a decision for every new field. Starting a
        // fresh driver here would silently reset any accounting omitted below.
        Ok(TlsStream {
            io,
            conn: self.conn,
            plain: self.plain,
            offset: self.offset,
            goodbye: self.goodbye,
            read_phase: self.read_phase,
            input: self.input,
            output: self.output,
            quiet: self.quiet,
            wire: self.wire,
            flush_owed: self.flush_owed,
            search: self.search,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            answer: self.answer,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            ending: self.ending,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            waiters: asynchronous::Waiters::default(),
        })
    }

    /// Leave the driver without polling the transport or waking its waiters.
    /// Returns only a fresh close_notify and its transport. A failed stream,
    /// unfinished output, transport shutdown or an earlier goodbye leaves
    /// nothing safe to send.
    pub fn into_goodbye(mut self) -> Option<(S, Vec<u8>)> {
        self.check_handoff().ok()?;
        self.conn.close().ok()?;
        let alert = self.conn.pop();
        (!alert.is_empty()).then_some((self.io, alert))
    }
}
