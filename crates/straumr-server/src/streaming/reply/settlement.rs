use super::*;
/// What went wrong with a request, beside the reply that came of it.
#[derive(Default)]
pub(in crate::streaming) struct Trouble {
    pub(in crate::streaming) decision: Decision,
    /// What failed ahead of the head and was not the handler: the first filter, while the
    /// answer to a failed upload was completed, or the encoder of a small reply.
    pub(crate) spoiled: Option<io::Error>,
    pub(in crate::streaming) later: Option<Refusal>,
    /// How the upload failed of the request that this answers, as seen by
    /// whoever has the reply now.
    upload: Option<BodyError>,
    /// The upload that this is the ordinary answer to, in place of the
    /// application's: it has failed, or was refused for its size. It may be
    /// that of a request a layer made, and gone.
    pub(in crate::streaming) replaced: Option<Weak<UploadState>>,
}

#[derive(Default)]
pub(in crate::streaming) enum Decision {
    #[default]
    Answered,
    Failed(io::Error),
    Refused(Refusal),
    #[cfg(feature = "tokio")]
    TimedOut,
}

/// What produced a reply, before filters and upload settlement.
#[derive(Clone, Copy)]
pub enum ReplyDecision<'a> {
    Answered,
    Failed(&'a io::Error),
    Refused(&'a Refusal),
    TimedOut,
}
impl<'a> ReplyDecision<'a> {
    pub fn failure(self) -> Option<&'a io::Error> {
        if let Self::Failed(error) = self {
            Some(error)
        } else {
            None
        }
    }
}
/// What a layer knows when the reply comes back. The response on the wire
/// may still change. A failed upload allows only a buffered error response
/// and prevents HTTP/1 reuse. Content errors alone do neither.
#[derive(Clone, Copy)]
pub struct ReplyOutcome<'a> {
    pub decision: ReplyDecision<'a>,
    /// First filter or encoder failure, reported in the response phase.
    pub spoiled: Option<&'a io::Error>,
    /// Most recent refusal that replaced the answer after dispatch.
    pub later_refusal: Option<&'a Refusal>,
    /// Failure of the upload passed on by this layer, if known by now.
    pub upload: Option<&'a BodyError>,
}
impl<'a> ReplyOutcome<'a> {
    /// The most recent reason. The listener reports the first refusal.
    pub fn refusal(self) -> Option<&'a Refusal> {
        self.later_refusal.or(match self.decision {
            ReplyDecision::Refused(r) => Some(r),
            _ => None,
        })
    }
    /// The original error takes precedence over a later response failure.
    pub fn failure(self) -> Option<&'a io::Error> {
        self.decision.failure().or(self.spoiled)
    }
    pub fn timed_out(self) -> bool {
        matches!(self.decision, ReplyDecision::TimedOut)
    }
}
impl Reply {
    /// The decision and any independent failures known at this point.
    pub fn outcome(&self) -> ReplyOutcome<'_> {
        let trouble = self.beside.as_ref().map(|b| &b.trouble);
        ReplyOutcome {
            decision: match trouble.map(|t| &t.decision) {
                None | Some(Decision::Answered) => ReplyDecision::Answered,
                Some(Decision::Failed(e)) => ReplyDecision::Failed(e),
                Some(Decision::Refused(r)) => ReplyDecision::Refused(r),
                #[cfg(feature = "tokio")]
                Some(Decision::TimedOut) => ReplyDecision::TimedOut,
            },
            later_refusal: trouble.and_then(|t| t.later.as_ref()),
            spoiled: trouble.and_then(|t| t.spoiled.as_ref()),
            upload: trouble.and_then(|t| t.upload.as_ref()),
        }
    }
    pub(in crate::streaming) fn report(
        &mut self,
        whose: &crate::streaming::Whose,
        learned: impl FnOnce(&io::Error) -> bool,
    ) {
        let trouble = self.some_trouble().map(std::mem::take).unwrap_or_default();
        if let Decision::Failed(error) = trouble.decision
            && !learned(&error)
        {
            whose.failure(crate::Phase::Handler, Failed::handler(error));
        }
        whose.upload_over();
        if let Some(error) = trouble.spoiled {
            whose.failure(crate::Phase::Response, Failed::application(error));
        }
    }
    /// See to it that the reply is the one a failed upload gets. Every layer
    /// has this done for the request it passed on, and so has the app for the
    /// one it was given. Few have to wait for that, and the task of a request
    /// is not to carry around what those need.
    fn settled(
        mut self,
        upload: Arc<UploadState>,
        failure: Option<BodyError>,
    ) -> Result<Self, crate::streaming::Task<Self>> {
        let Some(failure) = failure else {
            if let Some(trouble) = self.some_trouble() {
                trouble.upload = None;
            }
            return Ok(self);
        };
        Err(Box::pin(self.answer_upload(upload, failure)))
    }
    async fn answer_upload(mut self, upload: Arc<UploadState>, failure: BodyError) -> Self {
        let trouble = self.trouble();
        let deliberate = match &trouble.replaced {
            // By an inner layer. Those since may have added to it.
            Some(by) => std::ptr::eq(by.as_ptr(), Arc::as_ptr(&upload)),
            None => !matches!(trouble.decision, Decision::Failed(_)) && trouble.spoiled.is_none(),
        };
        // Without a connection there is nobody to run any filters for.
        let mut kept = deliberate
            && !upload.lost()
            && self.buffered()
            && self.response.status().as_u16() >= 400;
        // Such an answer must not fail any more once its head is out.
        if kept && let Err(error) = self.settle().await {
            self.trouble().spoiled.get_or_insert(error);
            kept = false;
        }
        if !kept {
            if let Some(reason) = Refusal::upload(&failure) {
                self.replace_refused(reason.into());
            } else {
                self.replace(failure.response());
            }
            self.trouble().replaced = Some(Arc::downgrade(&upload));
        }
        self.beside().trailers = None;
        self.trouble().upload = Some(failure);
        // It rules out reuse, streaming and handoff.
        self.response.set_close();
        self
    }
    /// Run the filters of a buffered reply now. It is a buffered one again
    /// then, and nothing can fail any more.
    pub(crate) async fn settle(&mut self) -> io::Result<()> {
        use futures_lite::{AsyncReadExt, future::yield_now};
        let ReplyBody::Stream(body) = &mut self.body else {
            return Ok(());
        };
        let held = match std::mem::take(&mut body.source) {
            Source::Held(bytes) => bytes,
            // Nobody has buffered it, and nothing of it may start here.
            source => {
                body.source = source;
                return Ok(());
            }
        };
        let mut reader = Reader::held(held, body.chain.take());
        let mut bytes = Vec::new();
        let mut block = vec![0; crate::streaming::drive::BLOCK];
        loop {
            let n = reader.read(&mut block).await?;
            if n == 0 {
                break;
            }
            if n > crate::tuning::streaming::SETTLED_ERROR_BYTES - bytes.len() {
                return Err(io::Error::other(SettledErrorTooLarge));
            }
            bytes.extend_from_slice(&block[..n]);
            // It is always ready, and may be long.
            yield_now().await;
        }
        self.body = ReplyBody::Whole(bytes.into(), body.origin);
        Ok(())
    }
}
/// The upload whose answer this application or layer will return.
pub(crate) struct Answer(Arc<UploadState>);
pub(crate) struct Rejected(pub(in crate::streaming) Weak<UploadState>);
impl crate::streaming::Body {
    pub(crate) fn answer(&self) -> Answer {
        Answer(Arc::clone(&self.state))
    }

    /// Only a failed admission can supply the identity that lets an outer
    /// layer recognize a replacement for this particular body.
    pub(crate) fn admit(&mut self, limit: crate::BodyLimit) -> Result<(), Rejected> {
        self.enter(limit).map_err(|_| {
            self.refuse();
            Rejected(Arc::downgrade(&self.state))
        })
    }
}
impl Answer {
    /// A layer can still hand the body on.
    pub(crate) fn layer(self, reply: Reply) -> Result<Reply, crate::streaming::Task<Reply>> {
        let failure = self.0.failure().cloned();
        reply.settled(self.0, failure)
    }
    /// Freeze the answer before compression or any other decoration.
    pub(crate) fn finish(self, reply: Reply) -> Result<Reply, crate::streaming::Task<Reply>> {
        let failure = self.0.answer();
        reply.settled(self.0, failure)
    }
}

#[test]
fn layers_observe_an_upload_and_only_the_final_answer_ends_sequential_input() {
    use crate::{BodyFraming, Deadline, FinalStatus};
    let clock = crate::clock::system();
    for duplex in [false, true] {
        let state = Arc::new(if duplex {
            UploadState::duplex(BodyFraming::Chunked, Deadline::Never, &clock)
        } else {
            UploadState::wire(BodyFraming::Chunked, Deadline::Never, &clock)
        });
        let body = crate::streaming::Body::empty(Arc::clone(&state));
        let answer = body.answer();
        let Ok(reply) = body.answer().layer(FinalStatus::OK.into()) else {
            panic!("healthy upload required a replacement")
        };
        assert!(state.open(true).unwrap());
        let Ok(reply) = answer.finish(reply) else {
            panic!("healthy upload failed at final dispatch")
        };
        assert_eq!(state.closed(), !duplex);
        let late = state.fail(BodyError::Receive(crate::ReceiveError::TooLarge));
        if duplex {
            assert!(matches!(
                late,
                BodyError::Receive(crate::ReceiveError::TooLarge)
            ));
        } else {
            assert!(matches!(late, BodyError::Unavailable));
        }
        assert!(reply.outcome().upload.is_none());
        assert!(!state.finished());
    }
}

#[test]
fn a_later_refusal_preserves_both_failures() {
    let mut reply = Reply::application(io::ErrorKind::InvalidData.into());
    reply.trouble().spoiled = Some(io::ErrorKind::BrokenPipe.into());
    reply.replace_refused(Refusal::Streams.into());
    let outcome = reply.outcome();
    assert_eq!(
        outcome.failure().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(outcome.spoiled.unwrap().kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(outcome.refusal(), Some(Refusal::Streams)));
}
