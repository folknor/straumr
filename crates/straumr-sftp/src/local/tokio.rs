use std::fs::File;
use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use ::tokio::sync::Semaphore;
use ::tokio::task::{JoinError, spawn_blocking};

// Bound jobs even when a runtime never gets around to polling its queue.
// A permit travels with the job after its caller has gone away.
static JOBS: Semaphore = Semaphore::const_new(crate::limits::LOCAL_JOBS);

async fn submit<T: Send + 'static>(
    jobs: &'static Semaphore,
    job: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let permit = jobs.acquire().await.map_err(io::Error::other)?;
    spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(lost)
}

use super::{LocalPath, LocalResult, at};
use super::{Place, open_source, open_target};
use super::{Sink, retry};
use crate::local::LocalOp;

/// The file and what is to be done with it. It goes to a blocking thread and
/// comes back.
struct Work {
    place: Place,
    offset: crate::model::Offset,
    file: Option<File>,
    /// To write. Without anything the file is only opened.
    data: Vec<u8>,
}

impl Work {
    fn step(&mut self) -> LocalResult<usize> {
        if self.file.is_none() {
            self.file = Some(open_target(self.place.path.as_ref(), self.offset)?);
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| at(LocalOp::OpenTarget)(io::ErrorKind::NotFound.into()))?;
        if self.data.is_empty() {
            return Ok(0);
        }
        retry(|| file.write(&self.data)).map_err(at(LocalOp::WriteSink))
    }

    /// What was done, or `None` if somebody else has the gate.
    fn try_step(&mut self, call: &Weak<()>) -> Option<LocalResult<usize>> {
        let gate = Arc::clone(&self.place.gate);
        let _held = gate.try_hold()?;
        // Nobody sees what a dropped call is told.
        Some(if call.strong_count() == 0 {
            Err(at(LocalOp::WriteSink)(io::Error::other(
                "the download was dropped",
            )))
        } else {
            self.step()
        })
    }

    async fn run(mut self, call: Weak<()>) -> io::Result<(Self, LocalResult<usize>)> {
        loop {
            // Waiting is done here and not on the blocking thread, or a file
            // that hangs would take one more with every attempt.
            self.place.gate.pass().await;
            let call = Weak::clone(&call);
            let done = submit(&JOBS, move || {
                let done = self.try_step(&call);
                (self, done)
            });
            match done.await? {
                (work, Some(result)) => return Ok((work, result)),
                (work, None) => self = work,
            }
        }
    }
}

fn lost(error: JoinError) -> io::Error {
    io::Error::other(error)
}

type Running = Pin<Box<dyn Future<Output = io::Result<(Work, LocalResult<usize>)>> + Send>>;

/// A local file that is opened by the first write or flush.
pub(crate) struct TokioFile {
    /// Its steps do nothing once this is gone.
    call: Arc<()>,
    state: State,
}

enum State {
    Idle(Work),
    Running(Running),
    Failed,
}

impl TokioFile {
    pub(crate) fn new(path: &LocalPath, offset: crate::model::Offset) -> Self {
        let work = Work {
            place: Place::new(path),
            offset,
            file: None,
            data: Vec::new(),
        };
        Self {
            call: Arc::new(()),
            state: State::Idle(work),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<LocalResult<usize>> {
        loop {
            match std::mem::replace(&mut self.state, State::Failed) {
                State::Idle(mut work) => {
                    work.data.clear();
                    work.data.extend_from_slice(data);
                    self.state = State::Running(Box::pin(work.run(Arc::downgrade(&self.call))));
                }
                State::Running(mut running) => {
                    let Poll::Ready(ended) = running.as_mut().poll(cx) else {
                        self.state = State::Running(running);
                        return Poll::Pending;
                    };
                    let (work, result) = ended.map_err(at(if data.is_empty() {
                        LocalOp::FlushSink
                    } else {
                        LocalOp::WriteSink
                    }))?;
                    self.state = State::Idle(work);
                    return Poll::Ready(result);
                }
                State::Failed => {
                    return Poll::Ready(Err(at(LocalOp::WriteSink)(
                        io::ErrorKind::BrokenPipe.into(),
                    )));
                }
            }
        }
    }
}

/// Asked again with the same data until it is ready.
impl Sink for TokioFile {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<LocalResult<usize>> {
        self.poll(cx, data)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<LocalResult<()>> {
        // Nothing is held back in here, so an open file needs no thread for it.
        if let State::Idle(Work {
            file: Some(file), ..
        }) = &mut self.state
        {
            return Poll::Ready(retry(|| file.flush()).map_err(at(LocalOp::FlushSink)));
        }
        self.poll(cx, &[]).map_ok(drop)
    }
}

pub(crate) async fn open_upload(
    path: LocalPath,
    offset: crate::model::Offset,
) -> LocalResult<::tokio::fs::File> {
    let place = Place::new(&path);
    place.gate.pass().await;
    let call = Arc::new(());
    let live = Arc::downgrade(&call);
    let file = submit(&JOBS, move || {
        if live.strong_count() == 0 {
            return Err(at(LocalOp::OpenSource)(io::ErrorKind::Interrupted.into()));
        }
        open_source(place.path.as_ref(), offset)
    })
    .await
    .map_err(at(LocalOp::OpenSource))??;
    Ok(::tokio::fs::File::from_std(file))
}

pub(crate) async fn at_rest(path: &LocalPath) {
    Place::new(path).gate.pass().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_jobs_hold_their_permit_until_dispatch() {
        use std::task::Waker;
        static ONE: Semaphore = Semaphore::const_new(1);
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release, wait) = std::sync::mpsc::channel();
        let occupied = runtime.spawn_blocking(move || wait.recv().unwrap());
        runtime.block_on(async {
            let mut cx = Context::from_waker(Waker::noop());
            let mut first = Box::pin(submit(&ONE, || ()));
            assert!(first.as_mut().poll(&mut cx).is_pending());
            drop(first);
            assert_eq!(ONE.available_permits(), 0);
            for _ in 0..100 {
                let mut next = std::pin::pin!(submit(&ONE, || -> () {
                    panic!("cancelled before admission")
                }));
                assert!(next.as_mut().poll(&mut cx).is_pending());
            }
            release.send(()).unwrap();
            occupied.await.unwrap();
            submit(&ONE, || ()).await.unwrap();
            assert_eq!(ONE.available_permits(), 1);
        });
    }
}
