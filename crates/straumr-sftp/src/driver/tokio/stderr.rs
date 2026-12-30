//! Collecting the standard error of a process.

use crate::locks::KnownLock;
use std::io;
use std::sync::Arc;

use ::tokio::io::{AsyncRead, AsyncReadExt};

use crate::process::ProcessFailure;

/// Record what the process says until that ends.
///
/// A process can write without end, and nothing here waits for the session. So every
/// read is followed by a turn for the others, for the limits of the session and for an
/// abort of this task. Tokio's own budget would let many reads pass before that, and
/// what is read can hold thousands of lines to look at.
pub(super) async fn collect(
    mut stderr: impl AsyncRead + Unpin,
    tail: Arc<KnownLock<ProcessFailure>>,
) {
    let mut buf = [0; crate::limits::STDERR_BUFFER];
    loop {
        let read = stderr.read(&mut buf).await;
        let interrupted = matches!(&read, Err(error) if error.kind() == io::ErrorKind::Interrupted);
        if !interrupted
            && crate::process::record(&tail, &buf, read.map_err(Into::into))
                == crate::process::CollectionStep::Stop
        {
            return;
        }
        ::tokio::task::yield_now().await;
    }
}

#[cfg(any(windows, test))]
pub(super) use polled::Polled;

#[cfg(any(windows, test))]
mod polled {
    use std::io::{self, Read};
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};

    use ::tokio::io::{AsyncRead, ReadBuf};
    use ::tokio::time::Sleep;

    use crate::process::StderrPoll;

    /// A reader that says `WouldBlock` and cannot say when to ask again. So it is
    /// asked after a while.
    ///
    /// Reads that find something are not charged to Tokio's budget: whoever reads
    /// in a loop has to yield.
    pub(in crate::driver::tokio) struct Polled<R> {
        reader: R,
        backoff: StderrPoll,
        pause: Option<Pin<Box<Sleep>>>,
    }

    impl<R> Polled<R> {
        pub(in crate::driver::tokio) fn new(reader: R) -> Self {
            Self {
                reader,
                backoff: StderrPoll::default(),
                pause: None,
            }
        }
    }

    impl<R: Read + Unpin> AsyncRead for Polled<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            loop {
                if let Some(pause) = &mut this.pause {
                    ready!(pause.as_mut().poll(cx));
                    this.pause = None;
                }
                let result = this.reader.read(buf.initialize_unfilled());
                if let Some(delay) = this
                    .backoff
                    .delay(result.as_ref().err().map(io::Error::kind))
                {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "Windows pipe readiness follows runtime time independently of session limits."
                    )]
                    // real-time: how often to ask goes by the runtime, and no clock of a session tells of input.
                    let pause = ::tokio::time::sleep(delay);
                    this.pause = Some(Box::pin(pause));
                    continue;
                }
                return Poll::Ready(result.map(|count| buf.advance(count)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::pin::{Pin, pin};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use ::tokio::io::ReadBuf;
    use ::tokio::time::Instant;

    use super::*;

    /// Never has to be waited for. Without anything to give it is interrupted.
    struct Endless {
        reads: Arc<AtomicUsize>,
        gives: Option<&'static [u8]>,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = self.reads.fetch_add(1, Ordering::Relaxed);
            assert!(before < 1000, "the others never get a turn");
            Poll::Ready(match self.gives {
                Some(bytes) => {
                    buf.put_slice(bytes);
                    Ok(())
                }
                None => Err(io::ErrorKind::Interrupted.into()),
            })
        }
    }

    const LINES: &[u8] = b"\n\n\n\nmore\n\n\n\n";

    fn state() -> Arc<KnownLock<ProcessFailure>> {
        let login = Some(
            crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
                .bind(crate::process::ProcessId(7)),
        );
        Arc::new(KnownLock::new(ProcessFailure::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(login),
        )))
    }

    #[test]
    fn each_read_ends_the_turn() {
        for (gives, message) in [(Some(LINES), "more"), (None, "")] {
            let reads = Arc::new(AtomicUsize::new(0));
            let tail = state();
            let stderr = Endless {
                reads: Arc::clone(&reads),
                gives,
            };
            let mut collecting = pin!(collect(stderr, Arc::clone(&tail)));
            for turn in 1..=3 {
                let polled = collecting
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()));
                assert!(polled.is_pending());
                assert_eq!(reads.load(Ordering::Relaxed), turn);
                let failure = tail.lock().failure();
                assert!(failure.io().is_none());
                if turn == 1 {
                    assert_eq!(failure.message(), message);
                }
            }
        }
    }

    #[test]
    fn a_process_that_never_stops_writing_can_be_left() {
        for gives in [Some(LINES), None] {
            let runtime = ::tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async {
                let reads = Arc::new(AtomicUsize::new(0));
                let stderr = Endless {
                    reads: Arc::clone(&reads),
                    gives,
                };
                let task = ::tokio::spawn(collect(stderr, state()));
                while reads.load(Ordering::Relaxed) == 0 {
                    ::tokio::task::yield_now().await;
                }
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                assert_eq!(Arc::strong_count(&reads), 1, "the pipe is still open");
            });
        }
    }

    struct Script(VecDeque<Result<&'static [u8], io::ErrorKind>>);

    impl io::Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let bytes = self.0.pop_front().unwrap()?;
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    #[test]
    fn an_empty_pipe_is_asked_again_and_less_often() {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let empty = Err(io::ErrorKind::WouldBlock);
            let mut pipe = Polled::new(Script(VecDeque::from([
                empty,
                empty,
                empty,
                empty,
                Ok(&b"some"[..]),
                empty,
                Err(io::ErrorKind::Interrupted),
                Ok(&b""[..]),
            ])));
            let mut buf = [0; 8];

            // 1, 2, 4 and 8 ms. Tokio may round each up.
            let started = Instant::now();
            assert_eq!(pipe.read(&mut buf).await.unwrap(), 4);
            assert_eq!(&buf[..4], b"some");
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(15), "{waited:?}");
            assert!(waited < Duration::from_millis(25), "{waited:?}");

            // From the start again.
            let started = Instant::now();
            let error = pipe.read(&mut buf).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(1), "{waited:?}");
            assert!(waited < Duration::from_millis(8), "{waited:?}");

            assert_eq!(pipe.read(&mut buf).await.unwrap(), 0);
        });
    }
}
