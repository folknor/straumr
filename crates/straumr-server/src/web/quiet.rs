//! How long the source of a reply may say nothing.
use super::{Config, Reader};
use crate::{failure::Failed, time::Deadline};
use futures_lite::AsyncRead as _;
#[cfg(test)]
use std::time::Duration;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_time::Clock;

use crate::tuning::web::{JOINED_READS, JOINING};

/// What an application has set for its sources. Nobody else reads those settings.
#[derive(Clone, Copy)]
pub(crate) struct Patience {
    silence: straumr_time::Timeout,
    heartbeat: straumr_time::Timeout,
}

impl Patience {
    /// The silence goes on until there is a heartbeat, so that has to come well before.
    pub fn of(cfg: &Config) -> Self {
        let (silence, every) = (cfg.silence, cfg.heartbeat.get());
        Self {
            silence,
            heartbeat: match every {
                straumr_time::Timeout::Off => every,
                _ => every.min(silence.share(const { std::num::NonZeroU32::new(2).unwrap() })),
            },
        }
    }
    /// How long a source may be quiet before it is asked for a heartbeat.
    pub fn interval(self) -> straumr_time::Timeout {
        self.heartbeat
    }
    /// For one read of `reader`, whose time begins now.
    pub fn read<'a>(self, reader: &'a mut Reader, clock: &'a Arc<dyn Clock>) -> Quiet<'a> {
        let now = straumr_time::now(clock.as_ref());
        let every = if reader.beats() {
            self.heartbeat
        } else {
            straumr_time::Timeout::Off
        };
        Quiet {
            reader,
            clock,
            end: Deadline::after(now, self.silence),
            every,
            tick: tick(every, now),
        }
    }
}

/// Reads for one block that has something in it already, none of which waits. There are only
/// so many, and only for so long. Each is held to the silence as any other read is: a source
/// that takes that long is late whatever it says, but for its own error.
pub(crate) struct Joining {
    /// None for a driver that knows no time.
    clock: Option<(Patience, Arc<dyn Clock>)>,
    /// When the first read began, and when the next one does.
    times: Option<(straumr_time::Reading, straumr_time::Reading)>,
    left: usize,
}
impl Joining {
    pub fn new(clock: Option<(Patience, Arc<dyn Clock>)>) -> Self {
        let now = clock
            .as_ref()
            .map(|(_, clock)| straumr_time::now(clock.as_ref()));
        Self {
            clock,
            times: now.map(|now| (now, now)),
            left: JOINED_READS,
        }
    }
    /// None if the source has nothing now, or is not asked any more.
    pub fn poll(
        &mut self,
        reader: &mut Reader,
        alive: impl Fn() -> Result<(), crate::Cancelled>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Option<Result<usize, Failed>> {
        let spent = self.times.is_some_and(|(first, next)| {
            next.saturating_duration_since(first)
                .is_none_or(|elapsed| elapsed >= JOINING)
        });
        if spent || self.left == 0 {
            return None;
        }
        if let Err(reason) = alive() {
            return Some(Err(reason.into()));
        }
        self.left -= 1;
        let read = Pin::new(reader).poll_read(cx, out);
        let mut late = false;
        if let (Some((patience, clock)), Some((_, next))) = (&self.clock, &mut self.times) {
            let now = straumr_time::now(clock.as_ref());
            late = Deadline::after(*next, patience.silence)
                .passed(now)
                .unwrap_or(true);
            *next = now;
        }
        if !matches!(read, Poll::Ready(Err(_)))
            && let Err(reason) = alive()
        {
            return Some(Err(reason.into()));
        }
        match read {
            Poll::Ready(Err(own)) => Some(Err(Failed::application(own))),
            _ if late => Some(Err(Silent.into())),
            Poll::Ready(Ok(n)) => Some(Ok(n)),
            Poll::Pending => None,
        }
    }
}

fn tick(every: straumr_time::Timeout, now: straumr_time::Reading) -> Deadline {
    every.starting(now)
}

pub(crate) use crate::Silent;

/// What a driver does after a poll that found nothing.
pub(crate) enum Wait {
    /// Poll again at once, but let others go first where that is possible: a source can have
    /// nothing however often it is asked.
    Again,
    /// Poll again by then, whether or not the source has called.
    Until(Deadline),
}

/// One read of an asynchronous source, with the heartbeats of a quiet event stream. A driver
/// [polls](Self::poll) it, looks at its client if there was nothing, and then asks how to
/// [wait](Self::wait).
pub(crate) struct Quiet<'a> {
    reader: &'a mut Reader,
    clock: &'a Arc<dyn Clock>,
    end: Deadline,
    every: straumr_time::Timeout,
    tick: Deadline,
}

impl Quiet<'_> {
    /// When the source has been silent for too long.
    pub fn end(&self) -> Deadline {
        self.end
    }
    fn in_time(&self) -> Result<(), Silent> {
        if self
            .end
            .passed(straumr_time::now(self.clock.as_ref()))
            .unwrap_or(true)
        {
            return Err(Silent);
        }
        Ok(())
    }
    /// What the source says is inside. Its own error counts however late it is, and nothing else
    /// that is late does.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<Result<io::Result<usize>, Silent>> {
        self.in_time()?;
        let read = std::task::ready!(Pin::new(&mut *self.reader).poll_read(cx, out));
        if read.is_ok() {
            self.in_time()?;
        }
        Poll::Ready(Ok(read))
    }
    /// If a heartbeat is due, the next poll may give it, see [`Reader::beat`]. That alone does
    /// not begin the silence anew.
    pub fn wait(&mut self) -> Wait {
        let now = straumr_time::now(self.clock.as_ref());
        if self.tick.passed(now).unwrap_or(true) {
            self.reader.beat();
            self.tick = tick(self.every, now);
            return Wait::Again;
        }
        Wait::Until(self.end.earlier(self.tick).unwrap_or(Deadline::At(now)))
    }
}

/// For a driver whose connection cannot have ended meanwhile, or that finds out elsewhere.
pub(crate) fn told(read: Result<io::Result<usize>, Silent>) -> Result<usize, Failed> {
    read?.map_err(Failed::application)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NonZeroDuration,
        clock::hand,
        web::{
            Reply,
            reply::{ReplyBody, Source},
            sse,
        },
    };
    use std::task::Waker;

    const SECOND: Duration = Duration::from_secs(1);

    /// Takes so many seconds for each poll, and then says that.
    struct Slow(std::vec::IntoIter<(u32, Poll<io::Result<usize>>)>);
    impl futures_lite::AsyncRead for Slow {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let (takes, says) = self.0.next().expect("polled no more");
            hand::pass(SECOND * takes);
            says
        }
    }

    fn patience(
        silence: straumr_time::Timeout,
        heartbeat: impl Into<straumr_time::Timeout>,
    ) -> Patience {
        Patience::of(&Config {
            silence,
            heartbeat: match heartbeat.into() {
                straumr_time::Timeout::After(t) => NonZeroDuration::new(t).unwrap().into(),
                straumr_time::Timeout::Off => straumr_time::Timeout::Off,
            },
            ..Config::default()
        })
    }

    fn events(polls: Vec<(u32, Poll<io::Result<usize>>)>) -> Reader {
        let ReplyBody::Stream(body) = Reply::sse(Slow(polls.into_iter())).into_body() else {
            unreachable!("just made")
        };
        let Source::Async(reader) = body.source else {
            unreachable!("it is asynchronous")
        };
        reader
    }

    #[test]
    fn only_the_sources_own_error_may_be_late() {
        // Of the same kind as that of a silence.
        let own = || io::Error::new(io::ErrorKind::TimedOut, "its own");
        for (takes, says, expected) in [
            (4, Poll::Ready(Ok(0)), "0"),
            (5, Poll::Ready(Ok(0)), "silent"),
            (5, Poll::Ready(Err(own())), "its own"),
        ] {
            let mut source = Reader::plain(Slow(vec![(takes, says)].into_iter()));
            let clock = hand::clock();
            let mut quiet =
                patience((SECOND * 5).into(), straumr_time::Timeout::Off).read(&mut source, &clock);
            let read = quiet.poll(&mut Context::from_waker(Waker::noop()), &mut [0]);
            let Poll::Ready(read) = read else {
                panic!("it was ready")
            };
            let said = match read {
                Ok(Ok(n)) => n.to_string(),
                Ok(Err(error)) => error.to_string(),
                Err(Silent) => "silent".to_owned(),
            };
            assert_eq!(said, expected, "{takes}");
        }
    }

    #[test]
    fn a_heartbeat_comes_with_the_next_poll_and_ends_the_silence_only_in_time() {
        let mut cx = Context::from_waker(Waker::noop());
        // Neither the first poll nor the second has anything.
        for (first, second, beats) in [(1, 0, true), (1, 4, false), (5, 0, false)] {
            let mut source = events(vec![(first, Poll::Pending), (second, Poll::Pending)]);
            let clock = hand::clock();
            let mut quiet = patience(straumr_time::Timeout::After(SECOND * 5), SECOND)
                .read(&mut source, &clock);
            let mut out = [0; 64];
            assert!(quiet.poll(&mut cx, &mut out).is_pending());
            assert!(matches!(quiet.wait(), Wait::Again));
            match quiet.poll(&mut cx, &mut out) {
                Poll::Ready(Ok(Ok(n))) => assert!(beats && out[..n] == *sse::HEARTBEAT),
                Poll::Ready(Err(Silent)) => assert!(!beats),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Half of the shortest silence is no time at all, and the clock may stand still.
    #[test]
    fn a_heartbeat_can_always_be_due_but_for_event_streams_only() {
        let mut source = Reader::plain(Slow(Vec::new().into_iter()));
        let clock = hand::clock();
        let shortest = patience(
            straumr_time::Timeout::After(Duration::from_nanos(1)),
            SECOND,
        );
        assert_eq!(
            shortest.interval(),
            straumr_time::Timeout::After(Duration::ZERO)
        );
        // Nothing but an event stream has any.
        let mut quiet = shortest.read(&mut source, &clock);
        assert!(matches!(quiet.wait(), Wait::Until(end) if end == quiet.end()));
        let mut source = events(Vec::new());
        let mut quiet = shortest.read(&mut source, &clock);
        for _ in 0..3 {
            assert!(matches!(quiet.wait(), Wait::Again));
        }
    }

    #[test]
    fn a_wait_is_until_the_first_of_both_times() {
        let mut source = events(Vec::new());
        let clock = hand::clock();
        let start = clock.now();
        let mut quiet = patience(straumr_time::Timeout::After(SECOND * 5), SECOND * 2)
            .read(&mut source, &clock);
        for (after, until) in [
            (0, Some(2)),
            (2, None),
            (0, Some(4)),
            (2, None),
            (0, Some(5)),
        ] {
            hand::pass(SECOND * after);
            match (quiet.wait(), until) {
                (Wait::Again, None) => {}
                (Wait::Until(end), Some(until)) => {
                    assert_eq!(
                        end,
                        Deadline::At(clock.base().reading(start) + SECOND * until)
                    );
                }
                _ => panic!("{until:?}"),
            }
        }
    }
}
