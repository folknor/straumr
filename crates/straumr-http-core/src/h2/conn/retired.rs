//! Stream identity, late traffic and its finite allowances.
use super::*;
pub(super) enum OnStream {
    Data { flow: u32, end: bool },
    Fields(bool),
    Cancel,
    Update,
    Priority,
    Fault(FrameType, FrameError),
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Identity {
    Excluded,
    Idle,
    Reset,
    Forgotten,
    Closed,
}

impl<R: Role> Connection<R> {
    /// Of a stream that is not open. RFC 9113 section 6.8. Still account for DATA and decode HPACK on
    /// streams beyond the server's final GOAWAY, including their trailers.
    fn identity(&self, stream: StreamId) -> Identity {
        let id = stream;
        if self.side.excluded(self.state, stream) {
            Identity::Excluded
        } else if !stream.is_client_initiated() || self.side.idle(stream) {
            Identity::Idle
        } else if self.recently_reset(id) {
            Identity::Reset
        } else if self.side.forgotten(id) {
            Identity::Forgotten
        } else {
            Identity::Closed
        }
    }

    /// Remembers a stream this side gave up, for what the peer can still send
    /// before it learns of that.
    /// `ended` is whether the peer has just ended it, with a frame that `s` does not
    /// have.
    pub(super) fn remember(&mut self, stream: StreamId, s: &Stream<R>, ended: bool) {
        let answered = s.answered();
        self.remember_late(Late {
            id: ClientId::checked(stream),
            window: s.recv_window,
            sections: R::sections_due(&s.role, answered, &self.config.options),
            ended: ended || s.receiving() == Some(Body::Ended),
        });
    }

    pub(super) fn remember_late(&mut self, late: Late) {
        // A client has as many streams as the server allows, which can be more
        // than its own cap, and can give them all up at once.
        let open = self.streams.len().saturating_add(1);
        // Keep the high-water limit even across idle shrink. Quiet output
        // says nothing about frames in flight. Earlier eviction would charge
        // their control budget or make a server reject them. The limit itself
        // reserves no space and peer resets free records in both indexes.
        self.late_cap = self
            .late_cap
            .max(open.saturating_mul(tuning::LATE_PER_STREAM));
        if self.recent_resets.len() >= self.late_cap
            && let Some(id) = self.recent_resets.pop_through(ResetOrder(u64::MAX))
        {
            self.side.forget(id);
        }
        self.reset_order.0 += 1;
        self.recent_resets.insert(late.id, self.reset_order, late);
    }

    pub(super) fn recently_reset(&self, id: StreamId) -> bool {
        self.recent_resets.contains(id)
    }

    /// What becomes of a frame for a stream that is not open. None continues with a
    /// new request, or a priority for a future one. HPACK and connection flow checks
    /// precede this. An open stream is never idle, nor past the last one of a
    /// `GOAWAY`, so the caller can look for it first.
    pub(super) fn absent(
        &mut self,
        stream: StreamId,
        frame: OnStream,
    ) -> Result<Option<Paid>, Fail> {
        use Identity::{Closed, Excluded, Forgotten, Idle, Reset};
        use OnStream::{Cancel, Data, Fault, Fields, Priority, Update};
        let identity = self.identity(stream);
        let idle = |kind| Fail::Protocol(Violation::IdleStream { kind, stream });
        let paid = match (identity, frame) {
            // PRIORITY_UPDATE must name an odd stream even beyond GOAWAY.
            (_, Priority) if !stream.is_client_initiated() => {
                return Err(Fail::Protocol(Violation::BadStreamId { stream }));
            }
            (Idle, Priority) => return Ok(None),
            (Idle, Fields(_)) if R::LOCAL == Direction::Response => {
                if !stream.is_client_initiated() {
                    return Err(Fail::Protocol(Violation::BadStreamId { stream }));
                }
                return Ok(None);
            }
            (Idle, Fields(_)) => return Err(idle(FrameType::HEADERS)),
            (Idle, Data { .. }) => return Err(idle(FrameType::DATA)),
            (Idle, Cancel) => return Err(idle(FrameType::RST_STREAM)),
            (Idle, Update) => return Err(idle(FrameType::WINDOW_UPDATE)),
            (Idle, Fault(kind, error)) => {
                return Err(if kind == FrameType::WINDOW_UPDATE {
                    idle(kind)
                } else {
                    Fail::Frame(error)
                });
            }
            (Closed, Data { .. } | Fields(_)) => return Err(Fail::StreamClosed { stream }),
            (Excluded, Data { flow, .. }) if flow != 0 && self.side.excluded_data(flow) => {
                Paid::by(Bound::Window)
            }
            (Reset, Data { flow, end }) => {
                let late = self
                    .recent_resets
                    .get_mut(stream)
                    .expect("classified reset");
                if late.ended || (flow == 0 && !end) || late.window.receive(flow).is_err() {
                    self.ledger.control()?
                } else {
                    late.ended = end;
                    Paid::by(if flow > 0 {
                        Bound::Window
                    } else {
                        Bound::Stream
                    })
                }
            }
            (Reset, Fields(end)) => self.late_section(stream, end)?,
            (Reset | Forgotten | Closed, Cancel) => self.late_reset(stream)?,
            (Reset | Forgotten | Closed, Update) => self.ledger.update()?,
            (Excluded, _)
            | (Forgotten, Data { .. } | Fields(_))
            | (Closed | Reset | Forgotten, Priority | Fault(..)) => self.ledger.control()?,
        };
        Ok(Some(paid))
    }

    /// A field section on a stream that this side gave up.
    fn late_section(&mut self, stream: StreamId, end: bool) -> Result<Paid, Fail> {
        let id = stream;
        if let Some(late) = self.recent_resets.get_mut(id)
            && !late.ended
            && late.sections > 0
        {
            late.sections -= 1;
            late.ended = end;
            return Ok(Paid::by(Bound::Stream));
        }
        self.ledger.control()
    }

    /// `RST_STREAM` on a stream that is not open. The peer sends one at most.
    fn late_reset(&mut self, stream: StreamId) -> Result<Paid, Fail> {
        let id = stream;
        let late = self.recent_resets.remove(id);
        if let Some(at) = self.side.release_slot(id) {
            // The peer gave the stream up without reading its end, which frees
            // the slot. The response still waits in the output, so from here on
            // it counts as an answer, or this would be the way to pile them up.
            self.count_answer(at)?;
        } else if late.is_none() {
            return self.ledger.control();
        }
        Ok(Paid::by(Bound::Stream))
    }
}
