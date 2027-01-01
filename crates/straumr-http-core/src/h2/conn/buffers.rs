//! Positions, atomic write units and field assembly.
use super::output::Writes;
use super::*;

/// Everything that goes out. How full it is and the HPACK state of what was
/// written change together, so whoever sends needs no more of the connection.
pub(super) struct OutputQueue<W> {
    bytes: Vec<u8>,
    head: usize,
    /// See [`Config::try_max_output`].
    limit: usize,
    pub(super) encoder: Encoder,
    // An outbound head can interleave with an inbound CONTINUATION chain.
    block: Vec<u8>,
    pub(super) consumed: OutputEnd,
    pub(super) writes: W,
    pub(super) unread_answers: BTreeSet<OutputEnd>,
}
impl<W: Writes> OutputQueue<W> {
    pub(super) fn new(limit: u32, table: TableSize) -> Self {
        Self {
            bytes: Vec::new(),
            head: 0,
            limit: limit as usize,
            encoder: Encoder::new(table),
            block: Vec::new(),
            consumed: OutputEnd::default(),
            writes: W::default(),
            unread_answers: BTreeSet::new(),
        }
    }
    /// Without any, no new field section can start. One may cross the limit.
    pub(super) fn room(&self) -> usize {
        self.limit.saturating_sub(self.len())
    }
    /// Room for DATA in frames of up to `max_frame_size`.
    pub(super) fn data_room(&self, max_frame_size: FrameSize) -> usize {
        let max_frame = max_frame_size.value() as usize;
        // Each complete frame and the last partial one need their own header.
        let room = self.room();
        let full = max_frame + frame::HEADER_LEN;
        (room / full) * max_frame + (room % full).saturating_sub(frame::HEADER_LEN)
    }

    /// Encodes and writes a field section, the one way any goes out.
    /// Returns whether it ended the stream. If the output is full, the caller
    /// has to note who waits for it: a stream, or a request without one so far.
    pub(super) fn section(
        &mut self,
        stream: StreamId,
        mut section: Section<'_>,
        max_frame_size: FrameSize,
    ) -> Result<bool, SendError> {
        // One bounded section may cross the high water mark. Control frames
        // use their own budget and never have to wait behind this check.
        let limit = tuning::OUTGOING_SECTION;
        if section.size() > limit {
            return Err(SendError::SectionTooLarge { limit });
        }
        if self.room() == 0 {
            return Err(SendError::OutputFull);
        }
        let end_stream = section.end_stream();
        let mut block = std::mem::take(&mut self.block);
        block.clear();
        section.encode(&mut self.encoder, &mut block);
        self.write_block(stream, &block, end_stream, max_frame_size);
        self.block = block;
        Ok(end_stream)
    }

    /// Writes a field block as `HEADERS` and as many `CONTINUATION` frames
    /// as the peer's maximum frame size needs.
    fn write_block(
        &mut self,
        stream: StreamId,
        block: &[u8],
        end_stream: bool,
        max_frame_size: FrameSize,
    ) {
        let mut chunks = block.chunks(max_frame_size.value() as usize);
        let first = chunks.next().unwrap_or_default();
        let mut rest = chunks.peekable();
        self.write_frame(
            &Frame::Headers {
                stream,
                end_stream,
                end_headers: rest.peek().is_none(),
                priority: None,
                fragment: first,
                padding: None,
            },
            max_frame_size,
        );
        while let Some(chunk) = rest.next() {
            self.write_frame(
                &Frame::Continuation {
                    stream,
                    end_headers: rest.peek().is_none(),
                    fragment: chunk,
                },
                max_frame_size,
            );
        }
    }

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
    fn append(&mut self, complete: bool, encode: impl FnOnce(&mut Vec<u8>)) {
        encode(&mut self.bytes);
        if complete {
            self.writes.unit(self.end());
        }
    }

    // Even a client closing before its first write owes the entire preface,
    // including the connection window update. The SETTINGS ack covers only
    // the bytes through SETTINGS.
    pub(super) fn preface<R: Role<Writes = W>>(
        &mut self,
        params: &[Parameter],
        window: WindowSize,
    ) -> OutputEnd {
        self.bytes.extend_from_slice(R::MAGIC);
        self.settings(params);
        let settings_end = self.end();
        if window.value() > frame::INITIAL_WINDOW_SIZE {
            self.write_frame(
                &Frame::WindowUpdate {
                    stream: FlowTarget::Connection,
                    increment: Increment::new(window.value() - frame::INITIAL_WINDOW_SIZE)
                        .expect("window growth"),
                },
                FrameSize::INITIAL,
            );
        }
        self.writes.preface(self.end());
        settings_end
    }

    pub(super) fn settings(&mut self, params: &[Parameter]) {
        self.append(true, |bytes| {
            frame::settings_frame(params, frame::DEFAULT_MAX_FRAME_SIZE, bytes)
                .expect("internally constructed HTTP/2 frame must fit");
        });
    }

    pub(super) fn write_frame(&mut self, f: &Frame<'_>, max_frame_size: FrameSize) {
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
        self.append(complete, |bytes| {
            frame::encode(f, max_frame_size.value(), bytes)
                .expect("internally constructed HTTP/2 frame must fit");
        });
    }

    /// Nothing has changed if `n` is more than there is.
    pub(super) fn consume(&mut self, n: usize) -> Result<OutputEnd, straumr_base::BadCount> {
        straumr_base::Transfer::Write.check(self.len(), n)?;
        self.head += n;
        self.consumed.0 += n as u64;
        self.writes.consume(self.consumed);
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
        Ok(self.consumed)
    }
    pub(super) fn discard_unstarted(&mut self) {
        let Some(required) = self.writes.withdraw() else {
            return;
        };
        // The required prefix is part of the pending buffer.
        let keep = usize::try_from(required.0 - self.consumed.0).expect("buffered prefix");
        self.bytes.truncate(self.head + keep);
    }
    pub(super) fn shrink(&mut self, limit: usize) {
        if self.bytes.is_empty() && self.bytes.capacity() > limit {
            self.bytes.shrink_to_fit();
        }
        self.block.clear();
        if self.block.capacity() > limit {
            self.block.shrink_to_fit();
        }
        self.writes.shrink(limit);
        if self.unread_answers.is_empty() && ordered::release_roots(limit) {
            self.unread_answers = BTreeSet::new();
        }
    }
}

#[derive(Default)]
pub(super) struct Input {
    bytes: Vec<u8>,
    start: usize,
}
impl Input {
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
    /// What has not been read.
    pub(super) fn pending(&self) -> &[u8] {
        &self.bytes[self.start..]
    }
    /// Where that begins, for [`lend`](Self::lend).
    pub(super) fn at(&self) -> usize {
        self.start
    }
    /// The first `len` bytes of it have been read. They stay where they are until the next
    /// [`feed`](Self::feed) or [`shrink`](Self::shrink).
    pub(super) fn advance(&mut self, len: usize) {
        assert!(len <= self.pending().len(), "more than the pending input");
        self.start += len;
    }
    /// Bytes of a frame that has just been read. An event with them borrows the connection,
    /// so that nothing can move them while it is there.
    pub(super) fn lend(&self, at: usize, len: usize) -> &[u8] {
        &self.bytes[..self.start][at..at + len]
    }
    /// Lets go of what has been read if nothing is behind it, and then of the storage if that is
    /// more than `limit`.
    pub(super) fn shrink(&mut self, limit: usize) {
        if self.pending().is_empty() {
            self.bytes.clear();
            self.start = 0;
            if self.bytes.capacity() > limit {
                self.bytes.shrink_to_fit();
            }
        }
    }
    pub(super) fn feed(&mut self, bytes: &[u8], cap: usize) -> usize {
        if self.start > 0 {
            let _ = self.bytes.drain(..self.start);
            self.start = 0;
        }
        let n = cap.saturating_sub(self.bytes.len()).min(bytes.len());
        self.bytes.extend_from_slice(&bytes[..n]);
        n
    }
    pub(super) fn receiving(&self, block: BlockId) -> Option<Receiving> {
        let input = self.pending();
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
