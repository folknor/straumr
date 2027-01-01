use super::{
    ahead::Ahead,
    blocks::{Block, Blocks, LastBlock, Owed},
    established::Begin,
    producer::Outcome,
    stage::{Stage, Started, furnish},
    *,
};
use crate::life::{Life, Limits};
use crate::time::{Budget, Transfer, Wait};
use crate::tuning::streaming as tuning;
use crate::{
    BodyPlan, BodyToken, Cancelled, Phase, Progress, ServerConn,
    exchange::{
        Exchange, Input, ReadFailure, ReadOrigin, Takeover, UploadNeed, UploadPump, UploadStep,
        prepare,
    },
    failure::Failed,
    goodbye::Goodbye,
    streaming::upload::{UploadState, Waiting},
    time::Deadline,
};
use futures_lite::future::{block_on, or, poll_fn};
use futures_lite::{AsyncReadExt, FutureExt as _};
#[cfg(test)]
use std::num::NonZeroUsize;
use std::{
    any::Any,
    cell::Cell,
    future::Future,
    io,
    panic::{AssertUnwindSafe, resume_unwind},
    pin::Pin,
    task::{self, Poll},
    thread,
};
use straumr_base::time::Timeout;

/// A connection that speaks another protocol from here on.
pub struct Upgraded<S> {
    pub stream: S,
    /// What the peer has sent of the new protocol already. It comes before all that the
    /// stream gives.
    pub leftover: Vec<u8>,
    pub info: ContextInfo,
}
/// A connection with the state of the [`Reply::upgrade`] that has ended HTTP on it.
/// Each route can supply a different type. The caller downcasts after
/// dispatch, when it knows which protocol took over.
pub type Handoff<S> = (Upgraded<S>, Box<dyn Any + Send>);
/// Where the application's part of a reply runs.
pub(crate) trait Sources {
    /// The permission to run synchronous code in place. A driver that may not block has
    /// [`Infallible`] here, and no arm for a body that is run so.
    type Inline;
    /// Read the source of a reply. What goes wrong with it is the
    /// application's, its silence included, and not the connection's.
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        r.read(b).await.map_err(Failed::application)
    }
    /// The terms of [`source`](Self::source), and the clock they go by. None if it has none.
    fn patience(&self) -> super::quiet::Terms;
    /// Whether the driver may block, so that producers can write through it.
    fn inline(&self) -> Option<Self::Inline> {
        None
    }
}

pub(crate) enum Gone {
    Cancelled(Cancelled),
    #[cfg(feature = "h2")]
    Unwanted,
}
impl From<Gone> for Failed {
    fn from(reason: Gone) -> Self {
        match reason {
            Gone::Cancelled(reason) => reason.into(),
            // The mailbox never reopens. This stops preparation as a lost
            // transport and Job::work discards it before reporting anything.
            #[cfg(feature = "h2")]
            Gone::Unwanted => Self::from(crate::time::Halt::Lost(io::Error::from(
                io::ErrorKind::BrokenPipe,
            ))),
        }
    }
}
pub(crate) trait Runs: Sources {
    /// Fails once a stop or a deadline has ended the connection. It does not
    /// look at the peer: that takes a write, or [`OnDisconnect`].
    fn alive(&self) -> Result<(), Gone>;
}
impl<W: Wire> Runs for W {
    fn alive(&self) -> Result<(), Gone> {
        self.life().alive().map_err(Gone::Cancelled)
    }
}

/// A connection, as [`drive`] has it. It goes by value, since a driver can lend its socket to a
/// request body or let go of it: whoever has a wire has the socket. A driver that keeps its
/// own hands in a `&mut` of it.
pub(crate) trait Wire: Sources + Sized {
    /// A request on this driver cannot rely on interruptible polls.
    const BLOCKING: bool = false;
    /// What becomes of a connection that this driver can hand over.
    type Handoff;
    /// What it needs to go on with HTTP/2, or [`Infallible`] if it does not speak that.
    type Http2: Copy;
    fn life(&self) -> &Life;
    /// Zero is the end of the peer's input and nothing else. A driver that ends
    /// the wait for a head itself, to stop or to make room, says
    /// `Halt::CalledBack`.
    async fn read(&mut self, b: &mut [u8], deadline: Wait) -> Transfer<usize>;
    /// Read the first bytes of a head, between requests or before the first.
    /// The wait may be long, so a driver can let go of its thread meanwhile.
    /// A driver calls `shrink` once it knows that it has to wait, or before it
    /// reads if it cannot tell.
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Wait,
        shrink: &mut (dyn FnMut() + Send),
    ) -> Transfer<usize> {
        shrink();
        self.read(b, deadline).await
    }
    /// Read what is there already. `None` if there is nothing, or if this driver cannot tell
    /// without waiting for it.
    async fn read_arrived(&mut self, _b: &mut [u8]) -> Option<Transfer<usize>> {
        None
    }
    /// Only a server that accepted the socket owns its TCP policy.
    fn write_policy(&self, _: straumr_base::time::Timeout) -> io::Result<()> {
        Ok(())
    }
    async fn write(&mut self, b: &[u8], deadline: &mut crate::blocking::WriteLimit)
    -> Transfer<()>;
    /// See [`goodbye::close`](crate::goodbye::close).
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed>;
    /// Wait for the application's part of a request. A driver may end that with
    /// the peer's departure, and asks before each look how much of the request
    /// body the peer still `owes`, see [`Ahead::wants`].
    async fn handle<T>(
        &mut self,
        _owes: impl FnMut(&task::Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        Ok(work.await)
    }
    /// What the driver has read ahead, if it does that. Its own reads begin
    /// with it.
    fn ahead(&mut self) -> Option<&mut Ahead> {
        None
    }
    /// Run the handler of a request that has a body, feeding it that body. An error ends the
    /// connection and says in which phase, so the wire does not come back with it.
    fn exchange(
        self,
        c: &mut ServerConn,
        app: &dyn Service,
        cfg: &Config,
        req: request::Pending,
        state: Arc<UploadState>,
    ) -> impl Future<Output = Result<(Self, Reply), Failed>> {
        h1::exchange(self, c, app, cfg, req, state)
    }
    /// Whether the application's synchronous code may block as well, see
    /// [`inline`](Sources::inline). Ask for every request:
    /// a connection that has waited may be on another thread.
    fn leave(&self) -> sync::Leave {
        if self.inline().is_some() {
            sync::Leave::here()
        } else {
            sync::Leave::default()
        }
    }
    /// Go on with HTTP/2 to the end of the connection.
    async fn multiplex(
        self,
        http2: Self::Http2,
        #[cfg(feature = "h2")] start: h2::Start<'_>,
    ) -> Result<(), Failed>;
    /// Take this kind of handoff, or give it back. Asked before
    /// committing a switching response.
    /// The HTTP engine separately checks the request and response headers.
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade>;
}
#[cfg(test)]
#[cfg(feature = "h2")]
pub(super) use super::memory::memory_link;
pub(super) use crate::exchange::BLOCK;
impl Config {
    pub(super) fn budget(&self, duration: impl Into<Timeout>) -> Deadline {
        Deadline::after(self.transport.clocks.now(), duration)
    }
}
/// Wait for the trailers of a body that has ended, under the terms of its source.
pub(super) async fn ended(
    w: &mut impl Runs,
    trailers: reply::Pending,
) -> Result<reply::CheckedTrailers, Failed> {
    let (mut reader, done) = reply::Closing::watch(trailers);
    w.source(&mut reader, &mut [0]).await?;
    let done = done.lock().take();
    done.ok_or_else(|| disagree(crate::DriverFault::MissingTrailers))?
        .checked()
        .map_err(Failed::application)
}

/// Why a reply's head did not go out.
pub(super) enum Unsent {
    /// There is no worker for its body.
    Busy(NoWorker),
    /// It cannot be sent as it is. The client gets a 500 instead.
    Refused(Failed),
    /// There is nobody left to answer.
    Gone(Failed),
}
impl Unsent {
    /// What the client gets in the place of the reply, if there is one.
    pub(super) fn stand_in(self, app: &dyn Service, whose: &Whose) -> Result<Reply, Failed> {
        let response = match self {
            Self::Gone(failed) => return Err(failed),
            Self::Refused(failed) => {
                whose.failure(Phase::Response, whose.break_off(failed));
                Reply::from(crate::exchange::invalid_response())
            }
            Self::Busy(none) => {
                let reply = Reply::from(none);
                reply.report_refusal(whose);
                reply
            }
        };
        // What the discarded reply had of these headers does not count: an
        // invalid one has lost every header that came after its error.
        Ok(app.decorate(response))
    }
}

/// The engine and the reply have each their own idea of what is sent, by a fault of this
/// server's own.
pub(super) fn disagree(what: crate::DriverFault) -> Failed {
    Failed::internal(io::Error::other(what))
}

mod h1;
pub(super) use h1::drive;
