//! The work on one request, from its head to the last of its reply. It does no
//! I/O of its own: what it has goes into the [`Mail`], and so do its timers.
use super::mail::{End, Mail, Over, Part};
use crate::{
    BodyError, HandoffRefused,
    exchange::BLOCK,
    failure::Failed,
    reports::UploadFailure,
    streaming::upload::UploadState,
    streaming::{
        Config, Reader, Reply, Service, Whose,
        blocks::{Block, Blocks, LastBlock},
        drive::{self, Gone, Runs, Sources, Unsent, disagree},
        quiet::{self, Patience, Wait},
        reply::CheckedTrailers,
        request::Delivery,
        stage::{Stage, Started, furnish},
        sync,
    },
};
use futures_lite::{AsyncReadExt as _, FutureExt as _};
use std::{
    convert::Infallible,
    future::poll_fn,
    io,
    ops::Deref,
    panic::AssertUnwindSafe,
    pin::pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::panics::discard;
use straumr_base::time::Clock;
use straumr_http_core::{UsageError, h2::conn::ReplyHead};

/// `A` is however the app is held where this runs.
pub(super) struct Job<A> {
    pub reply_to: super::ReplyTo,
    pub app: A,
    pub terms: quiet::Terms,
    /// Until it runs.
    pub req: Option<Delivery>,
    pub mail: Arc<Mail>,
    pub cfg: Arc<Config>,
    pub whose: Whose,
}
impl<A: Deref<Target = dyn Service>> Job<A> {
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
            reply_to,
            terms,
            app,
            req,
            mail,
            cfg,
            whose,
        } = self;
        let app: &dyn Service = &**app;
        let Some(req) = req.take() else {
            return Ok(());
        };
        let mut reply = app.dispatch(req, sync::Leave::default()).await;
        // The loss of the client is told by the connection.
        let state = Arc::clone(&mail.state);
        reply.report(whose, |error| learned(Some(error), &state, mail));
        let mut stage = Stage::default();
        let sent = if mail.begin_reply() {
            let mut page = Page {
                mail,
                cfg,
                terms: terms.clone(),
            };
            match answer(&mut page, app, whose, *reply_to, &mut reply, &mut stage).await {
                // Nobody wants it, and why that is has been said, also to a worker
                // that writes it. This is asked once: what is told to a worker is
                // reported, whatever becomes of the stream since.
                Err(_) if mail.is_over() => Ok(()),
                sent => sent.map_err(|failed| whose.break_off(failed)),
            }
        } else {
            Ok(())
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
    match (
        error
            .map(crate::issues::HandlerError::of)
            .and_then(crate::issues::HandlerError::body),
        state.first_failure(),
    ) {
        (Some(BodyError::Unavailable), _) => mail.is_over(),
        (
            Some(BodyError::Receive(crate::ReceiveError::Io(error))),
            Some(UploadFailure::Connection(BodyError::Receive(crate::ReceiveError::Io(loss)))),
        ) => straumr_base::Shared::ptr_eq(error, loss),
        _ => false,
    }
}

/// Where the reply to one request is made.
struct Page<'a> {
    terms: quiet::Terms,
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
fn gone() -> Gone {
    Gone::Unwanted
}
impl Sources for Page<'_> {
    /// Whoever polls this has other requests to see to.
    type Inline = Infallible;
    async fn source(&mut self, source: &mut Reader, out: &mut [u8]) -> Result<usize, Failed> {
        let Some((patience, clock)) = &self.terms else {
            return source.read(out).await.map_err(Failed::application);
        };
        let mut quiet = patience.read(source, clock);
        poll_fn(|cx: &mut Context<'_>| {
            if let Poll::Ready(read) = quiet.checked(cx, out, || self.alive()) {
                return Poll::Ready(read);
            }
            match quiet.wait() {
                Wait::Again => straumr_base::time::repoll(cx.waker()),
                Wait::Until(end) => self.mail.wake_at(cx, end),
            }
            Poll::Pending
        })
        .await
    }
    fn patience(&self) -> Option<(Patience, straumr_base::Shared<dyn Clock>)> {
        self.terms.clone()
    }
}
impl Runs for Page<'_> {
    fn alive(&self) -> Result<(), Gone> {
        if self.mail.is_over() {
            return Err(gone());
        }
        Ok(())
    }
}

/// The reader of the body stays on the `stage`, so that the caller can say why this
/// has failed before it goes. `drive::h1::answer` says what it shares with
/// this.
async fn answer(
    page: &mut Page<'_>,
    app: &dyn Service,
    whose: &Whose,
    reply_to: super::ReplyTo,
    reply: &mut Reply,
    stage: &mut Stage<Infallible>,
) -> Result<(), Failed> {
    let mail = page.mail;
    let clocks = &page.cfg.transport.clocks;
    let date = || clocks.date();
    let head = |reply: &Reply| reply.http2(reply_to, date().as_ref());
    let usage = |error: UsageError| io::Error::new(io::ErrorKind::InvalidInput, error);
    let ready = match head(reply) {
        Err(UsageError::InvalidState(straumr_http_core::InvalidState::Http2HandOff)) => Err(
            Unsent::Refused(Failed::application(HandoffRefused::Http2.into())),
        ),
        Err(error) => Err(Unsent::Refused(Failed::application(usage(error)))),
        Ok(head) => match reply.stream_mut() {
            Some(body) if head.takes_body() => {
                let prepare = furnish(page, whose, body, stage);
                let furnished = mail.source(pin!(prepare)).await;
                furnished.map(|()| head)
            }
            _ => Ok(head),
        },
    };
    let head = match ready {
        Ok(head) => head,
        Err(unsent) => {
            let instead = unsent.stand_in(app, whose)?;
            *stage = Stage::default();
            *reply = instead;
            head(reply).map_err(|error| Failed::internal(usage(error)))?
        }
    };
    let timeout = reply.write_limit(page.cfg);
    let trailers = reply.take_trailers(head.has_body());
    if !head.has_body() {
        return page
            .publish(Part {
                head: Some((head, timeout)),
                end: Some(End::Whole(None)),
                ..Part::default()
            })
            .await;
    }
    if let Some(bytes) = reply.body_bytes() {
        return buffered(page, (head, timeout), bytes, trailers).await;
    }
    // On its worker before the head is out.
    let (source, announced) = match stage.start() {
        Some((Started::Read(source), announced)) => (source, announced),
        None => return Err(disagree(crate::DriverFault::NotPrepared)),
    };
    page.publish(Part {
        head: Some((head, timeout)),
        ..Part::default()
    })
    .await?;
    let last = if trailers.is_some() {
        LastBlock::AfterTrailers
    } else {
        LastBlock::AfterSource
    };
    let mut blocks = Blocks::new(source, announced, last);
    loop {
        let mut block = page.mail.buffer();
        block.resize(BLOCK, 0);
        let next = {
            let next = pin!(blocks.next(page, &mut block));
            mail.source(next).await?
        };
        match next {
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
) -> Result<Option<CheckedTrailers>, Failed> {
    let Some(trailers) = trailers else {
        return Ok(None);
    };
    let mail = page.mail;
    let trailers = pin!(drive::ended(page, trailers));
    let trailers = mail.source(trailers).await?;
    Ok(trailers.nonempty())
}

async fn buffered(
    page: &mut Page<'_>,
    head: (ReplyHead, straumr_base::time::Timeout),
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
mod tests;
