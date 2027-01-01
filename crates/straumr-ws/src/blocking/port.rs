use super::*;
use crate::driver::port::{Heard, Input, Port};
use crate::driver::{Goodbye, HandBack, Output};

/// The stream supplies its own waits. Session deadlines are still checked
/// between calls. No optional read is made after losing output.
#[derive(Debug)]
pub struct Untimed<S>(pub S);
impl<S: Read> Read for Untimed<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl<S: Write> Write for Untimed<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<S: Read + Write> BoundedIo for Untimed<S> {
    fn bounded(&self) -> bool {
        false
    }
}
impl<S> std::ops::Deref for Untimed<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.0
    }
}
impl<S> std::ops::DerefMut for Untimed<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.0
    }
}

pub(super) struct Blocking<'a, S, F> {
    pub stream: &'a mut S,
    pub calls: &'a mut Operations,
    pub end: F,
    pub discard: fn(&mut S, &mut [u8]) -> io::Result<usize>,
}

impl<S: BoundedIo, F: FnMut(&mut S, Goodbye) -> io::Result<()>> Port for Blocking<'_, S, F> {
    type Limit = Option<Bound>;
    fn read(&mut self, limit: Self::Limit, input: Input, buf: &mut [u8]) -> Heard {
        let mut call = || {
            let r = if matches!(input, Input::Discard) {
                (self.discard)(self.stream, buf)
            } else {
                self.stream.read(buf)
            };
            straumr_base::Transfer::Read.count(buf.len(), r)
        };
        let (result, loss) = self
            .calls
            .read
            .within(limit, || match input {
                Input::Plain | Input::Discard => (call(), None),
                Input::Watch => read_until_loss(call),
                Input::Past => read_past_loss(call),
            })
            .unwrap_or_else(|error| (Err(error.into()), None));
        let read = ReadFeedback::blocked(
            self.calls.interruptions.observe(result),
            &mut self.calls.read,
        );
        let loss = if matches!(read, Ok(ReadFeedback::Failed(_))) {
            straumr_base::panics::discard(loss);
            None
        } else {
            loss
        };
        Heard {
            read,
            loss: loss.map(Into::into),
        }
    }
    fn output(
        &mut self,
        limit: Self::Limit,
        op: OutputOp,
        bytes: &[u8],
    ) -> Result<Output<usize>, HandBack> {
        let result = self
            .calls
            .write
            .within(limit, || match op {
                OutputOp::Write => self.stream.write(bytes),
                OutputOp::Flush => self.stream.flush().map(|()| 0),
            })
            .unwrap_or_else(|error| Err(error.into()));
        Output::blocked(
            self.calls
                .interruptions
                .observe(op.checked(bytes.len(), result)),
            &mut self.calls.write,
        )
    }
    fn end(&mut self, limit: Self::Limit, goodbye: Goodbye) -> Result<Output<()>, HandBack> {
        let result = self
            .calls
            .write
            .within(limit, || (self.end)(self.stream, goodbye))
            .unwrap_or_else(|error| Err(error.into()));
        Output::blocked(
            self.calls.interruptions.observe(result),
            &mut self.calls.write,
        )
    }
}
