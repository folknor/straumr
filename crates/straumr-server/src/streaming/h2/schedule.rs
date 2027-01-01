use super::*;
/// A nonempty queue linked through each stream's next pointer.
#[derive(Clone, Copy)]
struct Queue {
    first: StreamId,
    last: StreamId,
}
impl Conn<'_> {
    /// Put into the output what fits, one block of each stream at a time. The
    /// more urgent come first, and those of one urgency take turns.
    /// The incremental preference does not change this rotation.
    ///
    /// All of them are looked at once. Until this returns, only sending something of a stream
    /// can give it more to send: nothing is read meanwhile, and windows only shrink.
    pub(super) fn fill(&mut self) -> bool {
        if self.engine.output_full() {
            return false;
        }
        // For each urgency those above the last one that was served, and then the others.
        let mut queues = [[None::<Queue>; 2]; Urgency::COUNT];
        for (&number, stream) in self.streams.iter_mut().rev() {
            if stream.is_ready(&self.engine) {
                let urgency = stream.urgency.index();
                let served = usize::from(Some(number) <= self.turns[urgency]);
                let queue = &mut queues[urgency][served];
                stream.next = queue.map(|q| q.first);
                *queue = Some(Queue {
                    first: number,
                    last: queue.map_or(number, |q| q.last),
                });
            }
        }
        let mut any = false;
        for (urgency, [above, others]) in queues.into_iter().enumerate() {
            let mut queue = self.join(above, others);
            while !self.engine.output_full()
                && let Some(Queue {
                    first: number,
                    last,
                }) = queue
                && let Some(stream) = self.streams.get(&number)
            {
                queue = stream.next.map(|first| Queue { first, last });
                // The others may have used up the window that they share.
                if !stream.is_ready(&self.engine) {
                    continue;
                }
                self.turns[urgency] = Some(number);
                self.send(number);
                any = true;
                if let Some(stream) = self.streams.get_mut(&number)
                    && stream.is_ready(&self.engine)
                {
                    stream.next = None;
                    let alone = Queue {
                        first: number,
                        last: number,
                    };
                    queue = self.join(queue, Some(alone));
                }
            }
        }
        any
    }
    fn join(&mut self, front: Option<Queue>, back: Option<Queue>) -> Option<Queue> {
        let (Some(front), Some(back)) = (front, back) else {
            return front.or(back);
        };
        let last = self.streams.get_mut(&front.last)?;
        last.next = Some(back.first);
        Some(Queue {
            first: front.first,
            last: back.last,
        })
    }
    pub(super) fn send(&mut self, number: StreamId) {
        let Entry::Occupied(mut entry) = self.streams.entry(number) else {
            return;
        };
        let stream = entry.get_mut();
        self.engine
            .set_reply_timeout(number, stream.stall.timeout());
        let before = stream.at;
        let sent = stream.send(&mut self.engine);
        self.starved.moved(stream.at - before);
        let sent = sent.and_then(|sent| {
            if sent == Sent::Ended {
                // Nobody reads what is left of the request behind its reply.
                self.engine.end_exchange(number)?;
            }
            Ok(sent)
        });
        let failure = match sent {
            Ok(Sent::More) => return stream.refill(),
            Ok(Sent::Ended) => None,
            Err(failure) => Some(failure),
        };
        let mut retained = entry.remove().into_retained();
        if let Some(failure) = failure {
            if let SendFailure::Engine(error) = failure {
                let failed = match error {
                    SendError::SectionTooLarge { .. } => {
                        Failed::application(io::Error::other(error))
                    }
                    SendError::OutputFull
                    | SendError::UnknownStream
                    | SendError::ResponseDue
                    | SendError::AlreadyAnswered
                    | SendError::TunnelTrailers
                    | SendError::Ended
                    | SendError::Upgrade
                    | SendError::InterimEnd
                    | SendError::WrongRequest
                    | SendError::RefusalRequired
                    | SendError::Field(..)
                    | SendError::Control(_)
                    | SendError::BodyForbidden
                    | SendError::UnknownMethodBody
                    | SendError::ContinueNeedsBody
                    | SendError::LengthExceeded
                    | SendError::PrematureEnd
                    | SendError::Unfinished
                    | SendError::Closed
                    | SendError::Busy
                    | SendError::GoingAway => Failed::internal(io::Error::other(error)),
                };
                let failed = retained.request.whose.break_off(failed);
                retained.request.whose.upload_over();
                self.whose
                    .on_stream(number)
                    .failure(Phase::Response, failed);
                retained.halt();
            }
            self.engine.reset(number, ErrorCode::INTERNAL_ERROR);
        }
        retained.request.shut();
        self.outlived.take(number, retained);
    }
}
