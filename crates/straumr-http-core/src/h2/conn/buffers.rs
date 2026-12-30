//! Positions, atomic write units, deferred DATA release and field assembly.
use super::*;

#[derive(Default)]
pub(super) struct OutputQueue {
    bytes: Vec<u8>,
    head: usize,
    pub(super) consumed: OutputEnd,
    required: OutputEnd,
    units: VecDeque<OutputEnd>,
    pub(super) unread_answers: BTreeSet<OutputEnd>,
}
impl OutputQueue {
    pub(super) fn pending(&self) -> &[u8] {
        &self.bytes[self.head..]
    }
    pub(super) fn len(&self) -> usize {
        self.bytes.len() - self.head
    }
    pub(super) fn end(&self) -> OutputEnd {
        OutputEnd(self.consumed.0 + self.len() as u64)
    }
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    // A header block, including every continuation, is one write unit.
    fn append<R: Role>(&mut self, complete: bool, encode: impl FnOnce(&mut Vec<u8>)) {
        encode(&mut self.bytes);
        if R::CLIENT && complete {
            self.units.push_back(self.end());
        }
    }

    // Even a client closing before its first write owes the entire preface,
    // including the connection window update. The SETTINGS ack covers only
    // the bytes through SETTINGS.
    pub(super) fn preface<R: Role>(
        &mut self,
        params: &[Parameter],
        window: WindowSize,
    ) -> OutputEnd {
        if R::CLIENT {
            self.bytes.extend_from_slice(crate::H2_PREFACE);
        }
        self.settings::<R>(params);
        let settings_end = self.end();
        if window.value() > frame::INITIAL_WINDOW_SIZE {
            self.write_frame::<R>(
                &Frame::WindowUpdate {
                    stream: FlowTarget::Connection,
                    increment: Increment::new(window.value() - frame::INITIAL_WINDOW_SIZE)
                        .expect("window growth"),
                },
                FrameSize::INITIAL,
            );
        }
        self.units.clear();
        self.required = self.end();
        settings_end
    }

    pub(super) fn settings<R: Role>(&mut self, params: &[Parameter]) {
        self.append::<R>(true, |bytes| {
            frame::settings_frame(params, frame::DEFAULT_MAX_FRAME_SIZE, bytes)
                .expect("internally constructed HTTP/2 frame must fit");
        });
    }

    pub(super) fn write_frame<R: Role>(&mut self, f: &Frame<'_>, max_frame_size: FrameSize) {
        // Every frame written here is well formed and under the peer's
        // maximum (16,384 at least). Dropping a frame would desynchronize state.
        let complete = !matches!(
            f,
            Frame::Headers {
                end_headers: false,
                ..
            } | Frame::Continuation {
                end_headers: false,
                ..
            }
        );
        self.append::<R>(complete, |bytes| {
            frame::encode(f, max_frame_size.value(), bytes)
                .expect("internally constructed HTTP/2 frame must fit");
        });
    }

    pub(super) fn consume(&mut self, n: usize, client: bool) -> OutputEnd {
        let n = n.min(self.len());
        self.head += n;
        self.consumed.0 += n as u64;
        if client {
            while self.required < self.consumed {
                self.required = self
                    .units
                    .pop_front()
                    .expect("each client write has a boundary");
            }
        }
        while self
            .unread_answers
            .first()
            .is_some_and(|&end| end <= self.consumed)
        {
            let _ = self.unread_answers.pop_first();
        }
        if self.head >= self.len() {
            let _ = self.bytes.drain(..self.head);
            self.head = 0;
        }
        self.consumed
    }
    pub(super) fn discard_unstarted(&mut self) {
        self.units.clear();
        // The required prefix is part of the pending buffer.
        let keep = usize::try_from(self.required.0 - self.consumed.0).expect("buffered prefix");
        self.bytes.truncate(self.head + keep);
    }
    pub(super) fn shrink(&mut self, limit: usize) {
        if self.bytes.is_empty() && self.bytes.capacity() > limit {
            self.bytes.shrink_to_fit();
        }
        if self.units.is_empty() && self.units.capacity() * size_of::<OutputEnd>() > limit {
            self.units = VecDeque::new();
        }
        if self.unread_answers.is_empty() && ordered::release_roots(limit) {
            self.unread_answers = BTreeSet::new();
        }
    }
}

#[derive(Default)]
pub(super) struct Input {
    pub(super) bytes: Vec<u8>,
    pub(super) start: usize,
    pub(super) deferred: usize,
}
impl Input {
    pub(super) fn release(&mut self) {
        self.start += std::mem::take(&mut self.deferred);
    }
    pub(super) fn feed(&mut self, bytes: &[u8], cap: usize) -> usize {
        self.release();
        if self.start > 0 {
            let _ = self.bytes.drain(..self.start);
            self.start = 0;
        }
        let n = cap.saturating_sub(self.bytes.len()).min(bytes.len());
        self.bytes.extend_from_slice(&bytes[..n]);
        n
    }
    pub(super) fn receiving(&self, block: BlockId) -> Option<Receiving> {
        let input = self.bytes.get(self.start + self.deferred..)?;
        let stream = FrameHeader::parse(input).and_then(|header| header.stream.stream());
        let kind = *input.get(FrameHeader::TYPE_OFFSET)?;
        if kind == FrameType::HEADERS.value() {
            Some(Receiving::Fields { block, stream })
        } else if kind == FrameType::DATA.value() {
            stream.map(|stream| Receiving::Data { stream })
        } else {
            None
        }
    }
}

pub(super) struct Assembler {
    pub(super) bytes: Vec<u8>,
    pub(super) active: Option<Block>,
    pub(super) sequence: BlockId,
}
impl Assembler {
    pub(super) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            active: None,
            sequence: BlockId(0),
        }
    }
    pub(super) fn begin(&mut self, stream: StreamId, end_stream: bool) {
        self.bytes.clear();
        self.active = Some(Block {
            stream,
            end_stream,
            continuations: 0,
        });
    }
    pub(super) fn continuation(&mut self, limit: u32) -> Result<(), Fail> {
        let b = self
            .active
            .as_mut()
            .ok_or(ConnErrorKind::Protocol(Violation::UnexpectedContinuation))?;
        if b.continuations >= limit {
            return Err(ConnErrorKind::Budget(ConnectionBudget::Continuations {
                limit,
                stream: b.stream,
            }));
        }
        b.continuations += 1;
        Ok(())
    }
    pub(super) fn append(
        &mut self,
        fragment: &[u8],
        limit: u32,
        done: bool,
    ) -> Result<Option<Block>, Fail> {
        if self.bytes.len() + fragment.len() > limit as usize {
            return Err(ConnErrorKind::Budget(ConnectionBudget::BlockBytes {
                limit,
                stream: self.active.as_ref().expect("block begun").stream,
            }));
        }
        self.bytes.extend_from_slice(fragment);
        if !done {
            return Ok(None);
        }
        self.sequence.0 = self.sequence.0.wrapping_add(1);
        Ok(self.active.take())
    }
}
