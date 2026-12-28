//! The work on one request, from its head to the last of its reply. It does no
//! I/O of its own: what it has goes into the [`Mail`], and so do its timers.
use super::mail::{End, Mail, Over, Part};
use crate::{
    BodyError, Cancelled, HandoffRefused, Method, Phase,
    exchange::{BLOCK, UploadFailure, UploadState},
    failure::Failed,
    web::{
        App, Config, Reader, Reply, ReplyBody, Request, Trailers, Whose,
        blocks::{Block, Blocks},
        drive::{self, Runs, Unsent, disagree},
        quiet::{self, Patience, Wait},
        stage::{Stage, Started, furnish},
        sync,
    },
};
use futures_lite::FutureExt as _;
use std::{
    convert::Infallible,
    future::poll_fn,
    io,
    ops::Deref,
    panic::AssertUnwindSafe,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::panics::discard;
use straumr_http_core::{UsageError, h2::conn::ResponseHead};
use straumr_time::Clock;

/// `A` is however the app is held where this runs.
pub(super) struct Job<A> {
    pub app: A,
    /// Until it runs.
    pub req: Option<Request>,
    pub mail: Arc<Mail>,
    pub cfg: Config,
    pub whose: Whose,
}
impl<A: Deref<Target = App>> Job<A> {
    /// A panic belongs to the one request. The others on the connection go on.
    ///
    /// Once. All of it is borrowed, so that the task of a request has room for it once.
    pub async fn run(&mut self) {
        // panic: reported, and dropped here.
        let done = AssertUnwindSafe(self.work()).catch_unwind().await;
        let Self { mail, whose, .. } = self;
        let failed = match done {
            Ok(done) => done,
            Err(payload) => {
                whose.upload_over();
                whose.panicked(mail.phase());
                discard(payload);
                Err(None)
            }
        };
        if let Err(failed) = failed {
            if let Some(failed) = failed {
                whose.failure(mail.phase(), failed);
            }
            let end = Some(End::Broken);
            let _gone = mail
                .publish(Part {
                    end,
                    ..Part::default()
                })
                .await;
        }
        mail.done();
    }
    /// An error is still to be reported, if there is anything to say.
    async fn work(&mut self) -> Result<(), Option<Failed>> {
        let Self {
            app,
            req,
            mail,
            cfg,
            whose,
        } = self;
        let app: &App = app;
        let Some(req) = req.take() else {
            return Ok(());
        };
        let method = req.head.view().method();
        let mut reply = app.serve(req, sync::Leave::default()).await;
        // The loss of the client is told by the connection.
        let state = Arc::clone(&mail.state);
        if let Some(trouble) = reply.some_trouble()
            && learned(trouble.error.as_ref(), &state, mail)
        {
            trouble.error = None;
        }
        drive::tell(whose, &mut reply);
        reply.answers(&method);
        let mut stage = Stage::default();
        let sent = if mail.is_over() {
            Ok(())
        } else {
            mail.set_phase(Phase::Response);
            let mut page = Page { mail, cfg };
            match answer(&mut page, app, whose, &method, &mut reply, &mut stage).await {
                // Nobody wants it, and why that is has been said, also to a worker
                // that writes it. This is asked once: what is told to a worker is
                // reported, whatever becomes of the stream since.
                Err(_) if mail.is_over() => Ok(()),
                sent => sent.map_err(|failed| whose.break_off(failed)),
            }
        };
        drop(stage);
        drop(reply);
        // The body goes on beside the reply, and can fail as long. The stream
        // looks once more when it ends.
        whose.upload_over();
        sent.map_err(Some)
    }
}

/// Whether a handler has only passed on what a read of the body has told it of
/// the end of its stream.
fn learned(error: Option<&io::Error>, state: &UploadState, mail: &Mail) -> bool {
    match (error.and_then(BodyError::of), state.first_failure()) {
        (Some(BodyError::Unavailable), _) => mail.is_over(),
        (Some(BodyError::Io(error)), Some(UploadFailure::Connection(BodyError::Io(loss)))) => {
            Arc::ptr_eq(error, loss)
        }
        _ => false,
    }
}

/// Where the reply to one request is made.
struct Page<'a> {
    mail: &'a Mail,
    cfg: &'a Config,
}
impl Page<'_> {
    fn publish(&self, part: Part) -> impl Future<Output = Result<(), Failed>> {
        let sent = self.mail.publish(part);
        async { sent.await.map_err(|Over| gone().into()) }
    }
}
/// Never told to anybody: only the connection knows why the stream is over.
fn gone() -> Cancelled {
    Cancelled::PeerDisconnected(io::ErrorKind::ConnectionReset)
}
impl Runs for Page<'_> {
    /// Whoever polls this has other requests to see to.
    type Inline = Infallible;
    async fn source(&mut self, source: &mut Reader, out: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.clock();
        let mut quiet = Patience::of(self.cfg).read(source, clock);
        poll_fn(|cx: &mut Context<'_>| {
            if let Poll::Ready(read) = quiet.poll(cx, out) {
                return Poll::Ready(quiet::told(read));
            }
            match quiet.wait() {
                Wait::Again => cx.waker().wake_by_ref(),
                Wait::Until(end) => self.mail.wake_at(cx, end),
            }
            Poll::Pending
        })
        .await
    }
    fn patience(&self) -> Option<(Patience, Arc<dyn Clock>)> {
        let clock = self.cfg.transport.clocks.clock();
        Some((Patience::of(self.cfg), Arc::clone(clock)))
    }
    fn alive(&self) -> Result<(), Cancelled> {
        if self.mail.is_over() {
            return Err(gone());
        }
        Ok(())
    }
}

/// The reader of the body stays on the `stage`, so that the caller can say why this
/// has failed before it goes. `drive::answer` says what it shares with
/// this.
async fn answer(
    page: &mut Page<'_>,
    app: &App,
    whose: &Whose,
    method: &Method,
    reply: &mut Reply,
    stage: &mut Stage<Infallible>,
) -> Result<(), Failed> {
    let clocks = &page.cfg.transport.clocks;
    let date = || clocks.date();
    let head = |reply: &Reply| ResponseHead::new(method, &reply.response, date().as_ref());
    let usage = |error: UsageError| io::Error::new(io::ErrorKind::InvalidInput, error);
    // A stream is not a connection that anybody could take over.
    let switches = reply.response.status().as_status().hands_off(method);
    let ready = if switches || matches!(reply.body, ReplyBody::Upgrade(_)) {
        Err(Unsent::Refused(Failed::application(HandoffRefused.into())))
    } else {
        match head(reply) {
            Err(error) => Err(Unsent::Refused(Failed::application(usage(error)))),
            Ok(head) => match &mut reply.body {
                ReplyBody::Stream(body) if head.takes_body() => {
                    let furnished = furnish(page, whose, body, &reply.response, stage).await;
                    furnished.map(|()| head)
                }
                _ => Ok(head),
            },
        }
    };
    let head = match ready {
        Ok(head) => head,
        Err(unsent) => {
            let instead = unsent.stand_in(app, whose)?;
            *stage = Stage::default();
            *reply = instead.into();
            head(reply).map_err(|error| Failed::internal(usage(error)))?
        }
    };
    let trailers = reply.take_trailers();
    if !head.has_body() {
        return page
            .publish(Part {
                head: Some(head),
                end: Some(End::Whole(None)),
                ..Part::default()
            })
            .await;
    }
    if !matches!(reply.body, ReplyBody::Stream(_)) {
        let bytes = reply.response.take_body().unwrap_or_default();
        return buffered(page, head, &bytes, trailers).await;
    }
    // On its worker before the head is out.
    let source = match stage.start() {
        Some(Started::Read(source)) => source,
        None => return Err(disagree("a body that nobody has furnished")),
    };
    page.publish(Part {
        head: Some(head),
        ..Part::default()
    })
    .await?;
    let mut blocks = Blocks::new(source, &reply.response, trailers.is_some());
    loop {
        let mut block = page.mail.buffer();
        block.resize(BLOCK, 0);
        match blocks.next(page, &mut block).await? {
            Block::More(n) => {
                block.truncate(n.get());
                page.publish(Part {
                    block,
                    ..Part::default()
                })
                .await?;
                page.mail.flushed().await.map_err(|Over| gone())?;
            }
            // The trailers may still fail, so these bytes wait for them too.
            Block::End(n) => {
                block.truncate(n);
                let trailers = trailing(page, trailers).await?;
                return page
                    .publish(Part {
                        block,
                        end: Some(End::Whole(trailers)),
                        ..Part::default()
                    })
                    .await;
            }
        }
    }
}

/// Those that can be sent.
async fn trailing(
    page: &mut Page<'_>,
    trailers: Option<super::super::reply::Pending>,
) -> Result<Option<Trailers>, Failed> {
    let Some(trailers) = trailers else {
        return Ok(None);
    };
    let trailers = drive::ended(page, trailers).await?;
    let none = trailers.checked().map_err(Failed::application)?.is_empty();
    Ok((!none).then_some(trailers))
}

async fn buffered(
    page: &mut Page<'_>,
    head: ResponseHead,
    bytes: &[u8],
    trailers: Option<super::super::reply::Pending>,
) -> Result<(), Failed> {
    let mut head = Some(head);
    let mut trailers = Some(trailers);
    let mut blocks = bytes.chunks(BLOCK).peekable();
    while let Some(bytes) = blocks.next() {
        let mut block = page.mail.buffer();
        block.extend_from_slice(bytes);
        let end = match blocks.peek() {
            Some(_) => None,
            None => {
                let trailers = trailers.take().flatten();
                if trailers.is_some() {
                    // Their time begins once the client has let the rest through.
                    page.mail.flushed().await.map_err(|Over| gone())?;
                }
                Some(End::Whole(trailing(page, trailers).await?))
            }
        };
        let head = head.take();
        page.publish(Part { head, block, end }).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BodyFraming, FinalStatus, Response, time::Deadline};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Waker,
    };

    #[test]
    fn a_reset_only_accounts_for_its_own_upload_error() {
        for failed_first in [false, true] {
            let state = UploadState::duplex(
                BodyFraming::Chunked,
                Deadline::NEVER,
                &crate::clock::system(),
            );
            if failed_first {
                let _first = state.fail(BodyError::TooLarge);
            }
            state.lose(BodyError::Io(Arc::new(
                io::ErrorKind::ConnectionReset.into(),
            )));
            assert!(state.lost());
            if failed_first {
                assert!(matches!(state.untold(), Some(BodyError::TooLarge)));
            }
            assert!(state.untold().is_none());
        }
    }

    /// What the connection gets of a reply that never has to wait for anything else.
    fn sent(mut reply: Reply) -> (Result<(), Failed>, Vec<Part>) {
        let clock = crate::clock::system();
        let state = UploadState::duplex(BodyFraming::None, Deadline::NEVER, &clock);
        let pace = std::time::Duration::MAX;
        let mail = Mail::new(1, Arc::default(), Arc::new(state), clock, pace);
        let mut page = Page {
            mail: &mail,
            cfg: &Config::default(),
        };
        let (app, whose) = (App::default(), Whose::default());
        let mut stage = Stage::default();
        let send = answer(
            &mut page,
            &app,
            &whose,
            &Method::GET,
            &mut reply,
            &mut stage,
        );
        let mut send = std::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        let mut parts = Vec::new();
        loop {
            let done = send.as_mut().poll(&mut cx);
            parts.extend(mail.collect());
            if let Poll::Ready(done) = done {
                return (done, parts);
            }
        }
    }

    /// Its heartbeat is always due, on a clock that stands still. The turn goes back to the
    /// connection, which comes again without a call from the source.
    #[test]
    fn a_source_in_the_middle_of_an_event_is_polled_again_and_keeps_nobody() {
        use crate::{clock::hand, web::sse};
        let calls = Arc::new(sse::Calls::default());
        let waker = Waker::from(Arc::clone(&calls));
        let mut cx = Context::from_waker(&waker);
        let clock = hand::clock();
        let state = UploadState::duplex(BodyFraming::None, Deadline::NEVER, &clock);
        let pace = std::time::Duration::MAX;
        let mail = Mail::new(1, Arc::default(), Arc::new(state), clock, pace);
        let mut cfg = Config {
            silence: std::time::Duration::from_nanos(1),
            ..Config::default()
        };
        cfg.transport.clocks = hand::clocks();
        let mut page = Page {
            mail: &mail,
            cfg: &cfg,
        };
        let ReplyBody::Stream(body) = Reply::sse(sse::Unfinished::default()).body else {
            unreachable!("just made")
        };
        let crate::web::reply::Source::Async(mut source) = body.source else {
            unreachable!("it is asynchronous")
        };
        let mut out = [0; 64];
        let first = std::pin::pin!(page.source(&mut source, &mut out)).poll(&mut cx);
        assert!(matches!(first, Poll::Ready(Ok(n)) if n > 0));
        let mut next = std::pin::pin!(page.source(&mut source, &mut out));
        for polls in 1..4 {
            assert!(next.as_mut().poll(&mut cx).is_pending());
            assert_eq!(calls.count(), polls);
        }
    }

    /// The client could not be told of what comes later.
    #[test]
    fn the_last_block_waits_for_the_source_and_the_trailers() {
        let late = || io::Error::from(io::ErrorKind::InvalidData);
        for (after, trailers, whole) in [
            (None, Ok("0"), true),
            (Some(Err(late())), Ok("0"), false),
            (Some(Ok(&b"d"[..])), Ok("0"), false),
            (None, Err(late()), false),
        ] {
            let pieces = [Ok(&b"ab"[..]), Ok(b"c")].into_iter().chain(after);
            let pieces = futures_lite::stream::iter(pieces);
            let reply = Reply::chunks(Response::new(FinalStatus::OK), Some(3), pieces)
                .trailers(async { Ok(Trailers::new().field("grpc-status", trailers?)) });
            let (done, mut parts) = sent(reply);
            assert_eq!(done.is_ok(), whole);
            if whole {
                let last = parts.pop().unwrap();
                assert_eq!(last.block, b"c");
                assert!(matches!(last.end, Some(End::Whole(Some(_)))));
            }
            let [head, first] = &parts[..] else {
                panic!("{} parts", parts.len());
            };
            assert!(head.head.is_some() && head.block.is_empty() && head.end.is_none());
            assert!(first.block == b"ab" && first.end.is_none());
        }
    }

    #[test]
    fn chunks_wait_for_the_previous_block_to_pass_flow_control() {
        let polls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&polls);
        let pieces = futures_lite::stream::poll_fn(move |_| {
            let n = count.fetch_add(1, Ordering::Relaxed);
            Poll::Ready((n == 0).then(|| Ok(vec![1; BLOCK])))
        });
        let mut reply = Reply::chunks(Response::new(FinalStatus::OK), None, pieces)
            .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) });
        let clock = crate::clock::system();
        let state = UploadState::duplex(BodyFraming::None, Deadline::NEVER, &clock);
        let mail = Mail::new(
            1,
            Arc::default(),
            Arc::new(state),
            clock,
            std::time::Duration::MAX,
        );
        let mut page = Page {
            mail: &mail,
            cfg: &Config::default(),
        };
        let app = App::default();
        let whose = Whose::default();
        let method = Method::GET;
        let mut stage = Stage::default();
        let send = answer(&mut page, &app, &whose, &method, &mut reply, &mut stage);
        let mut send = std::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert!(mail.collect().unwrap().head.is_some());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(mail.collect().unwrap().block, [1; BLOCK]);
        // The connection has the block but the stream window is shut.
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        // Only after sending all of it does the connection ask for more.
        assert!(mail.collect().is_none());
        assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert!(matches!(
            mail.collect().unwrap().end,
            Some(End::Whole(Some(_)))
        ));
    }

    /// Whatever was found behind pieces that were joined waits until they are out.
    #[test]
    fn what_ends_a_joined_block_waits_for_flow_control() {
        for fails in [false, true] {
            let asked = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&asked);
            let end = fails.then(|| Err(io::ErrorKind::InvalidData.into()));
            let pieces = [Ok(&b"ab"[..]), Ok(b"cd")].into_iter().chain(end);
            let pieces = futures_lite::stream::iter(pieces);
            let mut reply =
                Reply::chunks(Response::new(FinalStatus::OK), None, pieces).trailers(async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    Ok(Trailers::new().field("grpc-status", "0"))
                });
            let clock = crate::clock::system();
            let state = UploadState::duplex(BodyFraming::None, Deadline::NEVER, &clock);
            let pace = std::time::Duration::MAX;
            let mail = Mail::new(1, Arc::default(), Arc::new(state), clock, pace);
            let mut page = Page {
                mail: &mail,
                cfg: &Config::default(),
            };
            let (app, whose) = (App::default(), Whose::default());
            let mut stage = Stage::default();
            let method = Method::GET;
            let send = answer(&mut page, &app, &whose, &method, &mut reply, &mut stage);
            let mut send = std::pin::pin!(send);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert!(mail.collect().unwrap().head.is_some());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert_eq!(mail.collect().unwrap().block, b"abcd");
            // The connection has the block but the stream window is shut.
            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert_eq!(asked.load(Ordering::Relaxed), 0);
            assert!(mail.collect().is_none());
            let Poll::Ready(done) = send.as_mut().poll(&mut cx) else {
                panic!("nothing else is waited for");
            };
            assert_eq!(done.is_err(), fails);
            assert_eq!(asked.load(Ordering::Relaxed), usize::from(!fails));
        }
    }

    #[test]
    fn trailers_of_a_buffered_reply_wait_for_flow_control() {
        let polls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&polls);
        let response = Response::new(FinalStatus::OK).body(vec![1_u8; BLOCK + 1]);
        let mut reply = Reply::from(response).trailers(async move {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(Trailers::new().field("grpc-status", "0"))
        });
        let clock = crate::clock::system();
        let state = UploadState::duplex(BodyFraming::None, Deadline::NEVER, &clock);
        let mail = Mail::new(
            1,
            Arc::default(),
            Arc::new(state),
            clock,
            std::time::Duration::MAX,
        );
        let mut page = Page {
            mail: &mail,
            cfg: &Config::default(),
        };
        let app = App::default();
        let whose = Whose::default();
        let method = Method::GET;
        let mut stage = Stage::default();
        let send = answer(&mut page, &app, &whose, &method, &mut reply, &mut stage);
        let mut send = std::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        let first = mail.collect().unwrap();
        assert!(first.head.is_some() && first.end.is_none());
        assert_eq!(first.block.len(), BLOCK);
        // The connection has the block but the stream window is shut.
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        assert!(mail.collect().is_none());
        assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        let last = mail.collect().unwrap();
        assert_eq!(last.block, [1]);
        assert!(matches!(last.end, Some(End::Whole(Some(_)))));
    }
}
