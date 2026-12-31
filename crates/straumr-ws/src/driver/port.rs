//! Each call crosses the transport boundary once. The session sees the
//! same outcomes during HTTP, framed traffic and transport teardown.
use super::{Goodbye, HandBack, Output, OutputOp, ReadFeedback};
use std::io;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Input {
    Plain,
    Watch,
    Past,
    Discard,
}

pub(crate) struct Heard {
    pub read: Result<ReadFeedback, HandBack>,
    pub loss: Option<io::Error>,
}

pub(crate) trait Port {
    type Limit;
    fn read(&mut self, limit: Self::Limit, input: Input, bytes: &mut [u8]) -> Heard;
    fn output(
        &mut self,
        limit: Self::Limit,
        op: OutputOp,
        bytes: &[u8],
    ) -> Result<Output<usize>, HandBack>;
    fn end(&mut self, limit: Self::Limit, goodbye: Goodbye) -> Result<Output<()>, HandBack>;
}

#[cfg(any(feature = "tokio", feature = "dial"))]
pub(crate) use polled::*;
#[cfg(any(feature = "tokio", feature = "dial"))]
mod polled {
    use super::*;
    use std::task::{Context, Poll};
    use straumr_host::{Asked, ask, ask_past_loss};

    pub(crate) trait Stream {
        fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
        fn write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;
        fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
        fn end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    }

    /// A buffered stream can repeat an earlier write error on flush after
    /// shutdown reports NotConnected. Never restart shutdown between attempts.
    #[derive(Clone, Copy, Default)]
    pub(crate) struct OutputEnd(straumr_host::OutputEnd);

    impl OutputEnd {
        /// None requests the fallback flush immediately. Once both Closes
        /// are through, check for a ready error but do not wait for a peer
        /// that has already left. Report the result through [`crate::driver::Attempts::ended`].
        pub(crate) fn poll(
            &mut self,
            cx: &mut std::task::Context<'_>,
            confirmation: straumr_host::Confirmation,
            stream: &mut impl Stream,
        ) -> Option<Poll<io::Result<()>>> {
            // A dialled stream maps Interrupted to a yield. It has yet to
            // check for a stored error, even after both Closes.
            use straumr_host::{Confirmation, OutputEnd as End};
            if let End::Complete(delivery) = self.0 {
                return Some(Poll::Ready(delivery.reported()));
            }
            match ask(cx, |cx| {
                if self.0 == End::Flush {
                    stream.flush(cx)
                } else {
                    stream.end(cx)
                }
            }) {
                Asked::Ready(result) => match self.0.advance(result) {
                    Ok(()) => match self.0 {
                        End::Complete(delivery) => Some(Poll::Ready(delivery.reported())),
                        End::Flush | End::Shutdown => None,
                    },
                    Err(error) => Some(Poll::Ready(Err(error))),
                },
                Asked::Nothing if self.0 == End::Flush && confirmation == Confirmation::Probe => {
                    Some(Poll::Ready(Err(io::ErrorKind::NotConnected.into())))
                }
                Asked::Nothing => Some(Poll::Pending),
                Asked::PutOff => Some(Poll::Ready(Err(io::ErrorKind::Interrupted.into()))),
            }
        }
    }

    pub(crate) struct Polled<'a, 'b, S> {
        pub stream: &'a mut S,
        pub cx: &'a mut Context<'b>,
    }

    impl<S: Stream> Port for Polled<'_, '_, S> {
        type Limit = ();
        fn read(&mut self, (): (), input: Input, buf: &mut [u8]) -> Heard {
            let call = |cx: &mut Context<'_>| self.stream.read(cx, buf);
            let (result, loss) = match input {
                Input::Watch | Input::Past => ask_past_loss(self.cx, call),
                Input::Plain | Input::Discard => (ask(self.cx, call), None),
            };
            let read = match result {
                Asked::Ready(r) => {
                    ReadFeedback::classify(straumr_base::Transfer::Read.count(buf.len(), r), None)
                }
                Asked::Nothing => Ok(ReadFeedback::Pending),
                Asked::PutOff => Ok(ReadFeedback::Yielded),
            };
            Heard { read, loss }
        }
        fn output(
            &mut self,
            (): (),
            op: OutputOp,
            bytes: &[u8],
        ) -> Result<Output<usize>, HandBack> {
            let result = match op {
                OutputOp::Write => self.stream.write(self.cx, bytes),
                OutputOp::Flush => self.stream.flush(self.cx).map_ok(|()| 0),
            };
            match result {
                Poll::Ready(r) => Output::classify(op.checked(bytes.len(), r), None),
                Poll::Pending => Ok(Output::Pending),
            }
        }
        fn end(&mut self, (): (), _: Goodbye) -> Result<Output<()>, HandBack> {
            match self.stream.end(self.cx) {
                Poll::Ready(r) => Output::classify(r, None),
                Poll::Pending => Ok(Output::Pending),
            }
        }
    }
}
