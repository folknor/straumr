//! Execute one opening request through the same ports as framed traffic.
//! Scratch space lives for one attempt, including when a poll yields.
use super::*;
#[cfg(any(feature = "dial", feature = "tokio"))]
use crate::driver::port;
use crate::driver::port::{Heard, Port};
use crate::driver::{Output, ReadFeedback};

impl<P: OpeningPhase> Session<Opening<P>> {
    pub(crate) fn attempt<T: Port>(
        &mut self,
        port: &mut T,
        request: Need,
        limit: T::Limit,
        now: impl Fn() -> Reading,
    ) -> Progress<P::Done> {
        let mut chunk = [0; ROOM];
        let (op, outcome) = match request {
            Request::Read((input, max), _) => {
                let Heard { read, mut loss } = port.read(limit, input, &mut chunk[..max]);
                if loss.is_some() || matches!(read, Ok(ReadFeedback::Failed(_)) | Err(_)) {
                    self.phase.clean = false;
                }
                if matches!(input, Input::Past) {
                    straumr_base::panics::discard(loss.take());
                }
                let done = match read {
                    Ok(ReadFeedback::Timeout(e)) => {
                        Completion::Stopped(IoOperation::Read, HandBack::timeout(e))
                    }
                    Err(e) => Completion::Stopped(IoOperation::Read, e),
                    Ok(ReadFeedback::Failed(e)) => Completion::Failed(IoOperation::Read, e),
                    Ok(ReadFeedback::Bytes(n)) => Completion::Read(&chunk[..n], loss),
                    Ok(ReadFeedback::Eof) => Completion::Read(&[], loss),
                    Ok(_) if loss.is_some() => {
                        return self
                            .complete(now(), Completion::Lost(loss.expect("reported loss")));
                    }
                    Ok(ReadFeedback::Pending) => return Progress::Wait,
                    Ok(ReadFeedback::Yielded) => {
                        straumr_host::stream::put_off();
                        return Progress::Wait;
                    }
                    Ok(_) => return Progress::More,
                };
                return self.complete(now(), done);
            }
            Request::Output(op, _) => {
                self.phase.clean = false;
                (
                    op.operation(),
                    port.output(limit, op, self.phase.head.bytes()),
                )
            }
            Request::Shutdown(goodbye, _) => {
                return match port.end(limit, goodbye) {
                    Ok(Output::Done(())) => self.complete(now(), Completion::Ended),
                    Ok(Output::Pending) => Progress::Wait,
                    Ok(Output::Due(_) | Output::Interrupted) => Progress::More,
                    Ok(Output::Blocked(e) | Output::Failed(e)) | Err(HandBack(e, _)) => {
                        self.complete(now(), Completion::Failed(IoOperation::Shutdown, e))
                    }
                };
            }
        };
        let done = match outcome {
            Ok(Output::Pending) => return Progress::Wait,
            Ok(Output::Due(_) | Output::Interrupted) => return Progress::More,
            Ok(Output::Done(_)) if op == IoOperation::Flush => {
                self.phase.clean = true;
                Completion::Flushed
            }
            Ok(Output::Done(n)) => Completion::Sent(n),
            Ok(Output::Failed(e)) => Completion::Failed(op, e),
            Ok(Output::Blocked(e)) => Completion::Stopped(op, HandBack::timeout(e)),
            Err(e) => Completion::Stopped(op, e),
        };
        self.complete(now(), done)
    }
}

#[cfg(any(feature = "dial", feature = "tokio"))]
pub(crate) async fn drive_polled<P: OpeningPhase, S: port::Stream>(
    session: &mut Session<Opening<P>>,
    deadline: &straumr_base::time::Cutoff,
    mut stream: S,
) -> P::Done {
    let mut alarm = deadline.alarm();
    std::future::poll_fn(|cx| {
        let mut budget = straumr_host::stream::Budget::default();
        // Register this task once per deadline in a poll. Immediate progress
        // only needs a clock check. Polling a sleep again signals a wait to
        // clocks that advance when every task is idle.
        let mut armed = None;
        loop {
            let request = match session.next(true, alarm.reading(), |end| {
                let expired = if armed == Some(end) {
                    // The alarm can still be set for an earlier end, to be moved when it wakes.
                    end.passed(alarm.reading()).expect("one opening clock")
                } else {
                    armed = Some(end);
                    alarm.poll_until(cx, end).is_ready()
                };
                expired.then(|| alarm.reading())
            }) {
                Ok(r) => r,
                Err(done) => return std::task::Poll::Ready(done),
            };
            if !budget.spend() {
                return straumr_host::stream::come_again(cx);
            }
            let mut port = port::PolledPort {
                stream: &mut stream,
                cx,
            };
            match session.attempt(&mut port, request, (), || alarm.reading()) {
                Progress::More => {}
                Progress::Wait => {
                    return std::task::Poll::Pending;
                }
                Progress::Done(done) => return std::task::Poll::Ready(done),
            }
        }
    })
    .await
}
