//! Request upload, response deadlines and evidence of writes.
use super::*;
/// The HTTP/1 driver owns a single, withdrawable request. Multiplexed
/// writes, including those for retired streams, belong to the H2 engine.
pub(super) enum Transmission {
    Serial {
        head: usize,
        tail: usize,
        started: bool,
        last: bool,
    },
    #[cfg(feature = "h2")]
    Multiplexed(straumr_http_core::h2::conn::RequestOutput),
}
pub(super) struct WriteSpan {
    wire: Transmission,
    progress: Option<Arc<Progress>>,
    body: bool,
}
impl WriteSpan {
    pub(super) fn new(wire: Transmission, body: bool, progress: Arc<Progress>) -> Self {
        Self {
            wire,
            body,
            progress: Some(progress),
        }
    }
    pub(super) fn unsent(&self, offered: bool) {
        if !self.started()
            && !offered
            && let Some(progress) = &self.progress
        {
            progress.finish(Dispatch::NotSent);
        }
    }
    #[cfg(feature = "h2")]
    pub(super) fn consumed(&mut self, n: usize) {
        if matches!(self.wire, Transmission::Multiplexed(_)) {
            self.advance(n);
        }
    }

    pub(super) fn started(&self) -> bool {
        match &self.wire {
            Transmission::Serial { started, .. } => *started,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.started(),
        }
    }
    pub(super) fn head(&self, uncertain: bool) -> Dispatch {
        if matches!(self.wire, Transmission::Serial { head: 0, .. }) {
            Dispatch::Sent
        } else if self.started() || uncertain {
            Dispatch::MaybeSent
        } else {
            Dispatch::NotSent
        }
    }
    /// How long the head is if all of it is still in the queue of so many bytes, with nothing
    /// before it and only its own body behind it.
    pub(super) fn unsent_head(&self, queued: usize) -> Option<usize> {
        match self.wire {
            Transmission::Serial {
                head,
                tail,
                started: false,
                ..
            } if head > 0 && head <= tail && tail == queued => Some(head),
            _ => None,
        }
    }
    /// The head in the queue is another one now. The body behind it is the same.
    pub(super) fn replace_head(&mut self, new: usize, queued: usize) {
        match &mut self.wire {
            Transmission::Serial { head, tail, .. } => (*head, *tail) = (new, queued),
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(_) => {}
        }
    }
    pub(super) fn pending(&self) -> bool {
        match &self.wire {
            Transmission::Serial { tail, .. } => *tail > 0,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.pending(),
        }
    }
    pub(super) fn unsettled(&self) -> bool {
        match &self.wire {
            Transmission::Serial {
                started,
                last,
                tail,
                ..
            } => !started || *last && *tail > 0,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.unsettled(),
        }
    }
    pub(super) fn advance(&mut self, n: usize) {
        let complete = match &mut self.wire {
            Transmission::Serial {
                started,
                head,
                tail,
                last,
            } => {
                *started |= n != 0;
                *head = head.saturating_sub(n);
                *tail = tail.saturating_sub(n);
                *last && *tail == 0
            }
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.complete(),
        };
        if complete && let Some(progress) = self.progress.take() {
            progress.complete();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadStop {
    Active,
    WriterFailed,
    Declined,
    EarlyResponse,
    EarlyAfterFailure,
}
impl UploadStop {
    fn stopped(self) -> bool {
        matches!(
            self,
            Self::Declined | Self::EarlyResponse | Self::EarlyAfterFailure
        )
    }
    fn cut(self) -> bool {
        matches!(self, Self::WriterFailed | Self::EarlyAfterFailure)
    }
}

pub(super) struct Exchange<Upload> {
    pub(super) span: WriteSpan,
    pub(super) job: Job,
    pub(super) upload: Option<(Upload, crate::body::Producer)>,
    final_status: Option<straumr_http_core::StatusClass>,
    chunk: Vec<u8>,
    pos: usize,
    /// The reader has given its end, and is not asked again.
    final_block: bool,
    expect: ContinueState,
    wait_until: Option<Deadline>,
    pub(super) head_end: Deadline,
    pub(super) idle_end: Deadline,
    /// Once the connection takes no more bytes: how long the answer is still waited for.
    /// See [`Session::die`].
    pub(super) last_wait: Deadline,
    stop: UploadStop,
}
impl<Upload: Copy> Exchange<Upload> {
    pub(super) fn stopped(&self) -> bool {
        self.stop.stopped()
    }
    pub(super) fn cut(&self) -> bool {
        self.stop.cut()
    }
    pub(super) fn writer_failed(&mut self, now: Reading) {
        if self.uploading() && !self.stopped() {
            self.stop = UploadStop::WriterFailed;
        }
        self.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
    }
    pub(super) fn continued(&mut self) {
        self.expect.continued();
        self.wait_until = None;
    }
    pub(super) fn continue_deadline(&mut self, now: Reading) -> Option<Deadline> {
        if self
            .wait_until
            .is_some_and(|wait| wait.passed(now).expect("one request clock"))
        {
            self.wait_until = None;
        }
        self.wait_until
    }
    // Serial accounting has to precede the engine consuming its output.
    // Multiplexed receipts are updated by that consumption itself.
    pub(super) fn written(&mut self, n: usize, idle_end: Deadline) {
        if self.span.body && self.span.pending() {
            self.idle_end = idle_end;
        }
        if matches!(self.span.wire, Transmission::Serial { .. }) {
            self.span.advance(n);
        }
    }

    pub(super) fn new(
        mut job: Job,
        upload: Option<Upload>,
        now: Reading,
        cfg: &SessionConfig,
        wire: Transmission,
    ) -> Self {
        let span = WriteSpan::new(wire, upload.is_some(), Arc::clone(&job.pipe().progress));
        // With no upload the body is already complete, even while the head
        // waits to be written. Otherwise only the write that reaches the
        // end of this request can mark it complete alongside Dispatch::Sent.
        // The shared queue can empty between chunks or after a refusal.
        if upload.is_none() {
            job.pipe().progress.no_body();
        }
        let plan = job.req.head.upload;
        let upload = upload.zip(job.req.body.take());
        let expect = plan.map_or(ContinueState::Open, |plan| plan.expect);
        let wait_until =
            (expect == ContinueState::Waiting).then(|| Deadline::after(now, cfg.continue_timeout));
        let head_end = Deadline::after(now, job.req.head.head_timeout.unwrap_or(cfg.head_timeout));
        Self {
            job,
            span,
            final_status: None,
            upload,
            chunk: Vec::new(),
            pos: 0,
            final_block: false,
            expect,
            wait_until,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            last_wait: Deadline::Never,
            stop: UploadStop::Active,
        }
    }

    pub(super) fn success(&self) -> bool {
        self.final_status == Some(straumr_http_core::StatusClass::Success)
    }

    /// Some of the upload has not gone out: it is not all read, or its last
    /// bytes still wait in the output queue.
    pub(super) fn uploading(&self) -> bool {
        self.upload.is_some() || self.span.body && self.span.pending()
    }

    // A blocked window is Pending, and so is a request that is about to fail:
    // it does not get any further then, or even complete. Past the head
    // timeout its answer can still lie ready, and past that of a ping the sign
    // of life. The reader is the caller's and can take a while, so what it
    // gives is held to the same.
    pub(super) fn poll_upload<E: Engine<Upload = Upload>>(
        &mut self,
        cx: &mut Context<'_>,
        wire: &mut E,
        time: &dyn Fn() -> Reading,
    ) -> Poll<Result<usize>> {
        let Some((upload, reader)) = &mut self.upload else {
            return Poll::Pending;
        };
        if self.wait_until.is_some() || wire.output_full() {
            return Poll::Pending;
        }
        let end = if self.final_status.is_some() {
            self.job.end
        } else {
            self.job
                .end
                .earlier(self.head_end)
                .expect("one session clock")
        };
        let too_late = |wire: &E| {
            let now = time();
            end.passed(now).expect("one request clock") || wire.overdue(now)
        };
        if too_late(wire) {
            return Poll::Pending;
        }
        if self.pos == self.chunk.len() && !self.final_block {
            self.chunk.resize(UPLOAD_BLOCK, 0);
            self.pos = 0;
            // The reader is one caller's, and all others would go down with this task. After an
            // error it is not asked again.
            let chunk = &mut self.chunk;
            let poll = AssertUnwindSafe(|| reader.poll_block(cx, chunk));
            // panic: is dropped here, and its request fails.
            let read = catch_unwind(poll).unwrap_or_else(|panic| {
                discard(panic);
                Poll::Ready(Err(Error::request_body(
                    crate::RequestBodyFailure::Panicked,
                )))
            });
            match read {
                Poll::Ready(Ok(block)) => {
                    self.chunk.truncate(block.size);
                    self.final_block = block.last;
                }
                Poll::Pending => {
                    self.chunk.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
            // The caller can give up while its reader runs. Once HTTP/2
            // queues DATA, even a reset cannot take those bytes back.
            if too_late(wire) || self.job.pipe().cancel.load(SeqCst) {
                return Poll::Pending;
            }
        }
        // The end goes with the last byte of a known length: a reader gives
        // that byte only once it has seen its own end. A response to a request
        // that is complete on the wire must not find its upload still open,
        // which would cost the connection.
        let rest = &self.chunk[self.pos..];
        let len = rest.len();
        let last = self.final_block;
        let n = wire.send(*upload, rest, last)?;
        if n == 0 && len != 0 {
            return Poll::Pending;
        }
        self.expect.started();
        self.pos += n;
        match &mut self.span.wire {
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(_) => {}
            Transmission::Serial {
                tail, last: queued, ..
            } => {
                *tail = wire.output().len();
                *queued = last && n == len;
            }
        }
        if last && n == len {
            self.upload = None;
        }
        Poll::Ready(Ok(n))
    }

    pub(super) fn head(
        &mut self,
        protocol: HttpProtocol,
        status: straumr_http_core::Status,
        headers: HeaderMap,
        head_waits: bool,
    ) -> Result<Head> {
        // At most one head per exchange.
        if status.is_informational() || self.final_status.is_some() {
            return Err(Error::invariant());
        }
        self.final_status = Some(status.class());
        // The peer has decided without the body, and is not sent one that it did
        // not ask for, however late the reader is with it.
        let unasked = self.expect.final_response();
        // A request that is answered before its head is out stays unsent, body
        // and all.
        if head_waits || self.uploading() && (unasked || !self.success()) {
            self.upload = None;
            self.stop = if unasked {
                UploadStop::Declined
            } else if self.stop.cut() {
                UploadStop::EarlyAfterFailure
            } else {
                UploadStop::EarlyResponse
            };
            self.wait_until = None;
        }
        Ok(Head {
            drain: None,
            status,
            headers,
            protocol,
            // The session knows it.
            handshake: None,
        })
    }
    /// Something of its answer came. With `searching` the connection takes no more bytes. The
    /// time to find the final head is fixed then, or a peer could put off the word of the
    /// failure with interim responses or a few bytes. An answer that has begun has as long again
    /// each time that it goes on.
    pub(super) fn heard(
        &mut self,
        now: Reading,
        idle: straumr_base::time::Timeout,
        searching: bool,
    ) {
        self.idle_end = Deadline::after(now, idle);
        if searching && self.final_status.is_some() {
            self.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
        }
    }
    /// How long the exchange may go on without progress.
    pub(super) fn patience(&self) -> Timed {
        let head = Timed {
            end: if self.final_status.is_some() {
                Deadline::Never
            } else {
                self.head_end
            },
            kind: Reason::HeadTimeout,
        };
        // Credit since the last tick starts the idle time again there.
        if (self.final_status.is_some() || self.uploading()) && self.job.pipe().idle_eligible() {
            head.earlier(Timed {
                end: self.idle_end,
                kind: Reason::IdleTimeout,
            })
        } else {
            head
        }
    }
}
