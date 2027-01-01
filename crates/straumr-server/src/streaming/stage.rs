//! A streamed body on its way from the reply that declares it to the driver that
//! sends it. [`furnish`] settles before the head who runs it, and has all it takes for
//! that. The driver [starts](Stage::start) it behind the head, or just before.
//!
//! A body that runs in place carries the driver's permission to block
//! ([`super::drive::Sources::Inline`]), which a driver that may not block cannot have. A worker that is
//! reserved comes with the work it was reserved for.
use super::{
    Whose,
    blocks::{Owed, expect_eof},
    drive::{Runs, Unsent, disagree},
    filter::{Chain, Work},
    reply::{self, Home, Reader, Source, Streamed, SyncReader},
    sync,
};
use crate::{Bytes, FailureCause, failure::Failed};
use std::io;

/// A body that is read, until its end.
pub(super) enum Running<I> {
    /// It was there in memory. That is never silent, but its filters may take longer than
    /// the connection has.
    Held(Reader),
    /// An asynchronous source of the application's, with its filters.
    Reader(Reader),
    /// What a worker of this reply makes. It joins small pieces on its own side, and every read
    /// asks it for more. One that comes from another reply, by
    /// [`into_reader`](super::Reply::into_reader), is a source of the application's like any other.
    Worker(Reader),
    /// Read on the thread of the connection.
    InPlace(I, SyncReader),
}
enum Prepared<I> {
    Read(Running<I>),
    Reserved {
        /// First, so that it is free again before anything of the application's is
        /// dropped: that may ask for a worker itself.
        admitted: sync::Admitted,
        work: Work,
        chain: Option<Box<Chain>>,
        length: Option<u64>,
    },
    Push(I, Work, Option<Box<Chain>>),
}
/// What a driver sends the body from.
pub(super) enum Started<'a, I> {
    Read(&'a mut Running<I>),
    /// To be run on the thread of the connection, whoever it writes to.
    Push(I, Work, Option<Box<Chain>>),
}
/// Kept beside the reply by whoever has that sent. If sending fails, or is dropped in the
/// middle, the reader of the body goes only once it has been said why, and with it what a
/// filter reads from. Not so a synchronous source that runs on a worker or through filters:
/// it goes where it has run, before its outcome is told.
pub(super) struct Stage<I> {
    furnished: bool,
    prepared: Option<(Prepared<I>, Option<u64>)>,
    running: Option<Running<I>>,
}
impl<I> Default for Stage<I> {
    fn default() -> Self {
        Self {
            furnished: false,
            prepared: None,
            running: None,
        }
    }
}
impl<I> Stage<I> {
    /// Start what was furnished. None if there is nothing, or it was started before.
    pub fn start(&mut self) -> Option<(Started<'_, I>, Option<u64>)> {
        let (prepared, announced) = self.prepared.take()?;
        let running = match prepared {
            Prepared::Read(running) => running,
            Prepared::Reserved {
                admitted,
                work,
                chain,
                length,
            } => Running::Worker(sync::pipe(work, chain, length, admitted)),
            Prepared::Push(may, work, chain) => {
                return Some((Started::Push(may, work, chain), announced));
            }
        };
        Some((Started::Read(self.running.insert(running)), announced))
    }
}

/// A source without its filters, once it is settled who runs it.
enum Ready<I> {
    Held(Bytes),
    Async(Reader),
    Inline(I, Work),
    Reserved(sync::Admitted, Work),
}

/// What the body of a reply needs before its head goes out, which only one that
/// is sent does: a worker, if it runs on one, and a look at it if it was
/// declared empty. The worker is a place under its limit and a thread
/// that waits for the body.
pub(super) async fn furnish<W: Runs>(
    w: &mut W,
    whose: &Whose,
    body: &mut Streamed,
    stage: &mut Stage<W::Inline>,
) -> Result<(), Unsent> {
    if std::mem::replace(&mut stage.furnished, true) {
        // A body that was taken before looks like one of nothing.
        return Err(Unsent::Refused(disagree(
            crate::DriverFault::RepeatedPreparation,
        )));
    }
    // Taking the filter chain also takes its length calculation. Keep
    // the wire promise with the source that now has to fulfill it.
    let announced = body.announced();
    let (declared, length) = (body.declared(), body.length());
    let mut ready = match std::mem::take(&mut body.source) {
        Source::Held(bytes) => Ready::Held(bytes),
        Source::Async(reader) => Ready::Async(reader),
        Source::Work(work, home) => match w.inline() {
            Some(may) => Ready::Inline(may, work),
            None => match admit(home, whose) {
                Ok(admitted) => Ready::Reserved(admitted, work),
                Err(unsent) => {
                    // It goes with the reply, once that was told.
                    body.source = Source::Work(work, Home::default());
                    return Err(unsent);
                }
            },
        },
    };
    if declared == Some(0) {
        // For length zero the head itself completes the download.
        let whole = length == Some(0);
        let checked = check_empty(w, ready, &mut body.chain, whole, stage).await;
        checked.map_err(|failed| match failed.cause {
            FailureCause::Application | FailureCause::Internal | FailureCause::Invariant => {
                Unsent::Refused(failed)
            }
            _ => Unsent::Gone(failed),
        })?;
        if let Some(checked) = stage.running.take() {
            // All of it has been read. It stays until the head is out.
            stage.prepared = Some((Prepared::Read(checked), announced));
            return Ok(());
        }
        ready = Ready::Held(Bytes::new());
    }
    let chain = body.chain.take();
    stage.prepared = Some((
        match ready {
            Ready::Held(bytes) => Prepared::Read(Running::Held(Reader::held(bytes, chain))),
            Ready::Async(reader) => Prepared::Read(Running::Reader(reader.through(chain))),
            Ready::Inline(may, Work::Read(reader)) if chain.is_none() => {
                Prepared::Read(Running::InPlace(may, reader))
            }
            Ready::Inline(may, work) => Prepared::Push(may, work, chain),
            Ready::Reserved(admitted, work) => Prepared::Reserved {
                admitted,
                work,
                chain,
                length,
            },
        },
        announced,
    ));
    Ok(())
}

fn admit(home: Home, whose: &Whose) -> Result<sync::Admitted, Unsent> {
    let Home::App(offload) = home else {
        // `Next::run` claims every reply. Without that no limit would hold.
        let unclaimed = io::Error::other(crate::DriverFault::MissingHome);
        return Err(Unsent::Refused(Failed::internal(unclaimed)));
    };
    // The reply may come from another app, which was called with a request of its own.
    let offload = sync::Offload {
        whose: whose.clone(),
        ..offload
    };
    offload.admit().map_err(Unsent::Busy)
}

/// Check before the head that a source declared empty is, and with it all of
/// a body that is announced as empty, which is left on the stage then.
async fn check_empty<W: Runs>(
    w: &mut W,
    source: Ready<W::Inline>,
    chain: &mut Option<Box<Chain>>,
    whole: bool,
    stage: &mut Stage<W::Inline>,
) -> Result<(), Failed> {
    let running = match source {
        Ready::Held(_) => None,
        Ready::Async(reader) => Some(Running::Reader(reader)),
        Ready::Reserved(admitted, work) => Some(Running::Worker(check(admitted, work))),
        Ready::Inline(may, Work::Read(reader)) => Some(Running::InPlace(may, reader)),
        Ready::Inline(_, Work::Write(producer)) => {
            reply::run_empty(producer, &|| Ok(w.alive()?))?;
            None
        }
    };
    if let Some(running) = running {
        expect_eof(w, stage.running.insert(running)).await?;
        stage.running = None;
    }
    if whole {
        // The filters may have something to add.
        let reader = Reader::held(Bytes::new(), chain.take());
        expect_eof(w, stage.running.insert(Running::Held(reader))).await?;
    }
    Ok(())
}

/// Have the worker check that a source declared empty is, which is done
/// before the head and leaves the filters alone. The first byte settles
/// it, so nothing may wait for a second. No head is out yet, so a panic
/// ends the HTTP/1 connection or the individual HTTP/2 stream.
fn check(admitted: sync::Admitted, work: Work) -> Reader {
    match work {
        Work::Read(mut reader) => sync::check(admitted, move |alive| {
            loop {
                alive()?;
                match reader.read(&mut [0]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    read => return Owed::NOTHING.check(read?),
                }
            }
        }),
        Work::Write(producer) => sync::check(admitted, move |alive| {
            let alive = || alive().map_err(Failed::application);
            reply::run_empty(producer, &alive).map_err(Failed::into_error)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FinalStatus,
        streaming::{Reply, Threads, Workers},
    };
    use futures_lite::future::block_on;
    use std::convert::Infallible;

    struct Never;
    impl Runs for Never {
        fn alive(&self) -> Result<(), crate::streaming::drive::Gone> {
            Ok(())
        }
    }
    impl crate::streaming::drive::Sources for Never {
        fn patience(&self) -> crate::streaming::quiet::Terms {
            None
        }
        type Inline = Infallible;
    }

    /// Whoever drops it asks for the only worker.
    struct Asks(Workers, std::sync::mpsc::Sender<bool>);
    impl Drop for Asks {
        fn drop(&mut self) {
            let _heard = self.1.send(self.0.permits.permit().is_some());
        }
    }

    fn stream(reply: &mut Reply) -> &mut Streamed {
        let Some(body) = reply.stream_mut() else {
            panic!("it is a stream");
        };
        body
    }

    /// No worker of its own choice, which no limit of the app's would hold.
    #[test]
    fn a_body_that_no_app_has_claimed_is_refused_and_stays_in_its_reply() {
        let workers = Workers::new(1, Threads::default());
        let (tx, dropped) = std::sync::mpsc::channel();
        let asks = Asks(workers.clone(), tx);
        let mut reply = Reply::writer(FinalStatus::OK, None, move |_| {
            drop(asks);
            Ok(())
        })
        .with_workers(&workers);
        let mut stage = Stage::default();
        let body = stream(&mut reply);
        let whose = Whose::default();
        let refused = block_on(furnish(&mut Never, &whose, body, &mut stage));
        let Err(Unsent::Refused(failed)) = refused else {
            panic!("it was taken");
        };
        assert_eq!(failed.cause, FailureCause::Internal);
        assert!(stage.start().is_none());
        assert!(dropped.try_recv().is_err(), "it is told of first");
        drop(reply);
        assert_eq!(dropped.try_iter().count(), 1);
    }

    /// One whose head never went out. What the application drops then may want a worker.
    #[test]
    fn a_reserved_worker_is_free_before_its_work_is_dropped() {
        let workers = Workers::new(1, Threads::default());
        let (tx, dropped) = std::sync::mpsc::channel();
        let asks = Asks(workers.clone(), tx);
        let mut reply = Reply::writer(FinalStatus::OK, None, move |_| {
            drop(asks);
            Ok(())
        });
        reply.attach(sync::Offload {
            workers: workers.clone(),
            whose: Whose::default(),
            ambient: sync::Ambient::default(),
        });
        let mut stage = Stage::default();
        let body = stream(&mut reply);
        let whose = Whose::default();
        let furnished = block_on(furnish(&mut Never, &whose, body, &mut stage));
        assert!(furnished.is_ok());
        assert!(workers.permits.permit().is_none());
        drop(stage);
        assert_eq!(dropped.try_iter().collect::<Vec<_>>(), [true]);
    }

    /// What a filter lets go of may be meant to outlast the head.
    #[test]
    fn the_filter_of_an_empty_body_stays_until_the_stage_goes() {
        struct Same(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl crate::streaming::BodyFilter for Same {
            fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
                Err(io::Error::other("there is nothing"))
            }
            fn finish(&mut self, _: &mut Vec<u8>) -> io::Result<()> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            fn length(&self, source: Option<u64>) -> Option<u64> {
                source
            }
        }
        let finished = std::sync::Arc::default();
        let ok = FinalStatus::OK;
        let mut reply = Reply::stream(ok, Some(0), &b""[..])
            .filter_body(Same(std::sync::Arc::clone(&finished)));
        let mut stage = Stage::default();
        let body = stream(&mut reply);
        let whose = Whose::default();
        let furnished = block_on(furnish(&mut Never, &whose, body, &mut stage));
        assert!(furnished.is_ok());
        assert_eq!(finished.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(std::sync::Arc::strong_count(&finished), 2);
        assert!(stage.start().is_some());
        assert_eq!(std::sync::Arc::strong_count(&finished), 2);
        drop(stage);
        assert_eq!(std::sync::Arc::strong_count(&finished), 1);
    }

    #[test]
    fn a_body_is_furnished_once() {
        let mut reply = Reply::stream(FinalStatus::OK, None, &b"a"[..]);
        let mut stage = Stage::default();
        let body = stream(&mut reply);
        let whose = Whose::default();
        let mut furnish = || block_on(super::furnish(&mut Never, &whose, body, &mut stage));
        assert!(furnish().is_ok());
        assert!(matches!(furnish(), Err(Unsent::Refused(_))));
        assert!(stage.start().is_some(), "the first one stays");
    }

    #[test]
    fn a_body_starts_once() {
        let mut reply = Reply::stream(FinalStatus::OK, None, &b"a"[..]);
        let mut stage = Stage::default();
        let body = stream(&mut reply);
        let whose = Whose::default();
        let furnished = block_on(furnish(&mut Never, &whose, body, &mut stage));
        assert!(furnished.is_ok());
        assert!(stage.start().is_some());
        assert!(stage.start().is_none());
        assert!(stage.running.is_some());
    }
}
