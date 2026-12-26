//! The work on one request, from its head to the last of its reply. It does no
//! I/O of its own: what it has goes into the [`Mail`], and so do its timers.
use super::mail::{End, Mail, Over, Part};
use crate::{
    BodyError, Cancelled, HandoffRefused, Method, Phase,
    exchange::{BLOCK, UploadFailure, UploadState},
    failure::{Failed, silent},
    time::Deadline,
    web::{
        App, Config, Reply, ReplyBody, Request, Source, Trailers, Whose,
        blocks::{Block, Blocks},
        drive::{self, Runs, Unsent},
        sync,
    },
};
use futures_lite::{AsyncRead, FutureExt as _};
use std::{
    future::poll_fn,
    io,
    ops::Deref,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::panics::discard;
use straumr_http_core::{UsageError, h2::conn::ResponseHead};

/// `A` is however the app is held where this runs.
pub(super) struct Job<A> {
    pub app: A,
    pub req: Request,
    pub mail: Arc<Mail>,
    pub cfg: Config,
    pub whose: Whose,
}
impl<A: Deref<Target = App>> Job<A> {
    /// A panic belongs to the one request. The others on the connection go on.
    pub async fn run(self) {
        let (mail, whose) = (Arc::clone(&self.mail), self.whose.clone());
        // panic: reported, and dropped here.
        let done = AssertUnwindSafe(self.work()).catch_unwind().await;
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
    async fn work(self) -> Result<(), Option<Failed>> {
        let Self {
            app,
            req,
            mail,
            cfg,
            whose,
        } = self;
        let method = req.head.view().method();
        let mut reply = app.serve(req, sync::Leave::default()).await;
        // The loss of the client is told by the connection.
        let state = Arc::clone(&mail.state);
        if let Some(trouble) = reply.some_trouble()
            && learned(trouble.error.as_ref(), &state, &mail)
        {
            trouble.error = None;
        }
        drive::tell(&whose, &mut reply);
        reply.answers(&method);
        let sent = if mail.is_over() {
            Ok(())
        } else {
            mail.set_phase(Phase::Response);
            let mut page = Page {
                mail: &mail,
                cfg: &cfg,
            };
            match answer(&mut page, &app, &whose, &method, &mut reply).await {
                // Nobody wants it, and why that is has been said, also to a worker
                // that writes it. This is asked once: what is told to a worker is
                // reported, whatever becomes of the stream since.
                Err(_) if mail.is_over() => Ok(()),
                sent => sent.map_err(|failed| whose.break_off(failed)),
            }
        };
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
    async fn publish(&self, part: Part) -> Result<(), Failed> {
        let sent = self.mail.publish(part).await;
        sent.map_err(|Over| gone().into())
    }
}
/// Never told to anybody: only the connection knows why the stream is over.
fn gone() -> Cancelled {
    Cancelled::PeerDisconnected(io::ErrorKind::ConnectionReset)
}
impl Runs for Page<'_> {
    async fn source(&mut self, source: &mut Source, out: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.clock();
        let end = Deadline::after(clock.now(), self.cfg.silence);
        let reader = source.reader();
        let beat = self.cfg.beat().filter(|_| reader.beats());
        let next = || beat.map_or(Deadline::NEVER, |every| Deadline::after(clock.now(), every));
        let mut tick = next();
        poll_fn(|cx: &mut Context<'_>| {
            loop {
                if end.passed(clock.now()) {
                    return Poll::Ready(Err(silent()));
                }
                if let Poll::Ready(read) = Pin::new(&mut *reader).poll_read(cx, out) {
                    let read = read.map_err(Failed::application);
                    if read.is_ok() && end.passed(clock.now()) {
                        return Poll::Ready(Err(silent()));
                    }
                    return Poll::Ready(read);
                }
                if !tick.passed(clock.now()) {
                    self.mail.wake_at(cx, end.min(tick));
                    return Poll::Pending;
                }
                reader.beat();
                tick = next();
            }
        })
        .await
    }
    fn alive(&self) -> Result<(), Cancelled> {
        if self.mail.is_over() {
            return Err(gone());
        }
        Ok(())
    }
}

/// The source of the body stays in the reply, so that the caller can say why this
/// has failed before its reader goes. `drive::answer` says what it shares with
/// this.
async fn answer(
    page: &mut Page<'_>,
    app: &App,
    whose: &Whose,
    method: &Method,
    reply: &mut Reply,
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
            Ok(head) if head.takes_body() => {
                let furnished = drive::furnish(page, whose, reply).await;
                furnished.map(|admitted| (head, admitted))
            }
            Ok(head) => Ok((head, None)),
        }
    };
    let (head, admitted) = match ready {
        Ok(ready) => ready,
        Err(unsent) => {
            *reply = unsent.stand_in(app, whose)?.into();
            let head = head(reply).map_err(|error| Failed::internal(usage(error)))?;
            (head, None)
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
    let ReplyBody::Stream(body) = &mut reply.body else {
        let bytes = reply.response.take_body().unwrap_or_default();
        return buffered(page, head, &bytes, trailers).await;
    };
    if let Some(admitted) = admitted {
        body.launch(admitted, &reply.response);
    }
    page.publish(Part {
        head: Some(head),
        ..Part::default()
    })
    .await?;
    let mut blocks = Blocks::new(body, &reply.response);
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
    use crate::{BodyFraming, FinalStatus, Response};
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
        let mut send = std::pin::pin!(answer(&mut page, &app, &whose, &Method::GET, &mut reply));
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
    fn chunks_wait_for_the_previous_piece_to_pass_flow_control() {
        let polls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&polls);
        let pieces = futures_lite::stream::poll_fn(move |_| {
            let n = count.fetch_add(1, Ordering::Relaxed);
            Poll::Ready((n == 0).then_some(Ok(b"first")))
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
        let mut send = std::pin::pin!(answer(&mut page, &app, &whose, &method, &mut reply));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert!(mail.collect().unwrap().head.is_some());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(mail.collect().unwrap().block, b"first");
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
        let mut send = std::pin::pin!(answer(&mut page, &app, &whose, &method, &mut reply));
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
