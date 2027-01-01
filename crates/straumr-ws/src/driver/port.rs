//! Each call crosses the transport boundary once. The session sees the
//! same outcomes during HTTP, framed traffic and transport teardown.
use super::{Goodbye, HandBack, Output, OutputOp, ReadFeedback};
#[cfg(any(feature = "tokio", feature = "dial"))]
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
    pub loss: Option<straumr_base::IoCause>,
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
    use straumr_host::stream::{Asked, ask, ask_past_loss};

    pub(crate) trait Stream {
        fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
        fn write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;
        fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
        fn end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    }

    pub(crate) struct PolledPort<'a, 'b, S> {
        pub stream: &'a mut S,
        pub cx: &'a mut Context<'b>,
    }

    impl<S: Stream> Port for PolledPort<'_, '_, S> {
        type Limit = ();
        fn read(&mut self, (): (), input: Input, buf: &mut [u8]) -> Heard {
            let call = |cx: &mut Context<'_>| self.stream.read(cx, buf);
            let (result, loss) = match input {
                Input::Watch | Input::Past => ask_past_loss(self.cx, call),
                Input::Plain | Input::Discard => (ask(self.cx, call), None),
            };
            let read = match result {
                Asked::Ready(r) => Ok(ReadFeedback::polled(
                    straumr_base::Transfer::Read.count(buf.len(), r),
                )),
                Asked::Nothing => Ok(ReadFeedback::Pending),
                Asked::PutOff => Ok(ReadFeedback::Yielded),
            };
            Heard {
                read,
                loss: loss.map(Into::into),
            }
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
                Poll::Ready(r) => Ok(Output::polled(op.checked(bytes.len(), r))),
                Poll::Pending => Ok(Output::Pending),
            }
        }
        fn end(&mut self, (): (), _: Goodbye) -> Result<Output<()>, HandBack> {
            match self.stream.end(self.cx) {
                Poll::Ready(r) => Ok(Output::polled(r)),
                Poll::Pending => Ok(Output::Pending),
            }
        }
    }
}
