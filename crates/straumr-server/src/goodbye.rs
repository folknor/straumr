//! How a connection is closed, on every driver.
use crate::time::{Halt, Transfer};
use crate::{Phase, TransportConfig, failure::Failed, life::Life, time::Deadline};
#[cfg(any(test, feature = "tls", feature = "web"))]
use std::io;
use std::time::Duration;

pub(crate) use straumr_host::stream::WriteEnd;

/// A driver above Punctual can recognize a socket abort only by its system
/// code. TLS wraps the socket error, and a timeout or cancellation can have
/// the same outer kind. Expose only a genuine socket abort at this boundary.
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) fn socket_abort(error: io::Error) -> io::Error {
    let cause = crate::time::said(&error);
    if error.kind() == io::ErrorKind::ConnectionAborted
        && cause.kind() == error.kind()
        && let Some(code) = cause.raw_os_error()
    {
        return io::Error::from_raw_os_error(code);
    }
    error
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Purpose {
    #[default]
    Cleanup,
    /// A prior report or a stop has settled the result.
    ExcusedCleanup,
    /// The end of output delimits a reply of unknown length.
    CompleteReply,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Goodbye {
    pub unread: bool,
    pub purpose: Purpose,
}
impl Goodbye {
    pub fn unread(unread: bool) -> Self {
        Self {
            unread,
            ..Self::default()
        }
    }
    /// How long the output has to end. With zero linger we still owe the peer
    /// a FIN or a TLS close_notify, and what a reply needs has the time of any other
    /// write of it.
    fn time(self, cfg: &TransportConfig) -> straumr_base::time::Timeout {
        let linger = cfg.linger_timeout;
        let write = if linger.is_zero() || self.purpose == Purpose::CompleteReply {
            cfg.write_timeout
        } else {
            cfg.write_timeout.min(linger)
        };
        // Never quite over at once: the FIN itself takes no time.
        write.max(straumr_base::time::Timeout::After(Duration::from_nanos(1)))
    }
}

/// Whose the place of a connection is as it begins to close. From there on nobody but a stop
/// makes it do so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Its own. It has the time for a goodbye.
    Kept,
    /// Another peer waits for it. A goodbye that has to wait for this one would hold it.
    Wanted,
    /// The server has shut the socket already.
    Shut,
}

/// What a driver does to close a connection. In which order, and what becomes of an error, is
/// for [`close`] to say.
pub(crate) trait Closes {
    /// Whether there may be more to discard, if `unread` is what the exchange knows of that.
    fn has_input(&self, unread: bool) -> bool;
    /// Half-close the socket behind all output, in that `time` and that of the connection. Gives
    /// the start of it.
    async fn finish(
        &mut self,
        time: straumr_base::time::Timeout,
    ) -> Transfer<straumr_base::time::Reading>;
    /// The same as far as there is room for it now.
    async fn finish_now(&mut self, time: straumr_base::time::Timeout);
    /// Read input that nobody wants.
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> Transfer<usize>;
}

/// Close a connection that is done. What goes wrong with that during a
/// stop is no failure of the connection's, and neither is
/// it that a stop has left no time for it: the server ends it itself. Nor is it one that the
/// client has left, see [`goodbye`](crate::failure::goodbye). An end that a
/// reply still needs is as much a part of it as its last byte, and fails like that.
///
/// The output is ended even if nothing is to be discarded. A peer that uploads past either cap
/// may still see a reset. A successful flush never proves delivery.
pub(crate) async fn close(
    life: &Life,
    wire: &mut impl Closes,
    goodbye: Goodbye,
    cfg: &TransportConfig,
) -> Result<(), Failed> {
    complete(life, || life.leave(), wire, goodbye, cfg).await
}

async fn complete(
    life: &Life,
    leave: impl FnOnce() -> Disposition,
    wire: &mut impl Closes,
    goodbye: Goodbye,
    cfg: &TransportConfig,
) -> Result<(), Failed> {
    life.phase(if goodbye.purpose == Purpose::CompleteReply {
        Phase::Response
    } else {
        Phase::Linger
    });
    let place = leave();
    let time = goodbye.time(cfg);
    let start = if goodbye.purpose == Purpose::CompleteReply {
        // No other peer gets the place of a connection with a reply under way. If the server
        // has shut the socket, the reply is not whole.
        let ended = wire.finish(time).await;
        ended.map_err(|error| Failed::from(error).during(Phase::Response))?;
        life.time()
    } else {
        match place {
            Disposition::Shut => return Ok(()),
            Disposition::Wanted => {
                wire.finish_now(time).await;
                return Ok(());
            }
            Disposition::Kept => {}
        }
        // The time for what is unread starts together with that of the output.
        match wire.finish(time).await {
            Ok(start) => start,
            Err(_) if goodbye.purpose == Purpose::ExcusedCleanup || life.stopping() => {
                return Ok(());
            }
            Err(error) => return crate::failure::goodbye(Err(error)),
        }
    };
    life.phase(Phase::Linger);
    if cfg.linger_timeout.is_zero() || !wire.has_input(goodbye.unread) {
        return Ok(());
    }
    let end = Deadline::after(start, cfg.linger_timeout);
    let mut left = cfg.linger_bytes;
    let mut buf = [0; crate::tuning::DISCARD_BLOCK];
    while left > 0 {
        let n = left.min(buf.len());
        match wire.skip(&mut buf[..n], end).await {
            Ok(0) => return Ok(()),
            Ok(n) => left -= n,
            Err(error) => {
                // Nothing the client sent here is used, so nothing is lost if it
                // leaves, as a TLS peer often does without close_notify. That stays so if the
                // time of the connection is up a moment later.
                let Err(failed) = crate::failure::goodbye(Err(error)) else {
                    return Ok(());
                };
                let observed = life.alive().err();
                let over = match failed.error {
                    Halt::Over(reason) => Some(reason),
                    _ => observed,
                };
                // Last, since a clock that is asked for that can itself stop the server.
                if goodbye.purpose == Purpose::ExcusedCleanup || life.stopping() {
                    return Ok(());
                }
                if let Some(over) = over {
                    return Err(Failed::from(over));
                }
                // Anything else is told, and has not failed the connection.
                life.whose().failure(Phase::Linger, failed);
                return Ok(());
            }
        }
    }
    life.whose().linger_limit();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Cancelled, FailureCause, ListenerEvent,
        events::{EventSink, Whose},
    };
    use std::{
        pin::pin,
        sync::Arc,
        sync::mpsc,
        task::{Context, Poll, Waker},
    };

    const SECOND: Duration = Duration::from_secs(1);

    /// A connection of which each call says what it is told to, and that keeps what it was at.
    struct Script {
        place: Disposition,
        /// What an end of the output says, and what a read of the rest does.
        finish: fn() -> Transfer<()>,
        skip: fn() -> Transfer<usize>,
        /// When the server stops: never, or before this many calls are done.
        stop: Option<usize>,
        clock: Arc<straumr_test_support::HandClock>,
        source: crate::StopSource,
        life: Option<Life>,
        calls: Vec<&'static str>,
        ends: Vec<Deadline>,
        time: straumr_base::time::Timeout,
    }
    impl Script {
        fn call(&mut self, name: &'static str) {
            let phase = self.life.as_ref().unwrap().current();
            if name == "skip" {
                assert_eq!(phase, Phase::Linger);
            }
            if self.calls.is_empty() || name == "skip" {
                self.calls.push(match phase {
                    Phase::Response => "response",
                    Phase::Linger => "linger",
                    other => panic!("{other:?}"),
                });
            }
            self.calls.push(name);
            self.clock.advance(SECOND);
            if self.stop.is_some_and(|n| self.ends.len() + 1 >= n) {
                self.source.stop();
            }
        }
    }
    impl Closes for Script {
        fn has_input(&self, unread: bool) -> bool {
            unread
        }
        async fn finish(
            &mut self,
            time: straumr_base::time::Timeout,
        ) -> Transfer<straumr_base::time::Reading> {
            let start = self.clock.time();
            self.time = time;
            self.call("finish");
            (self.finish)().map(|()| start)
        }
        async fn finish_now(&mut self, _: straumr_base::time::Timeout) {
            self.call("finish now");
        }
        async fn skip(&mut self, _: &mut [u8], end: Deadline) -> Transfer<usize> {
            self.ends.push(end);
            self.call("skip");
            (self.skip)()
        }
    }
    fn script(place: Disposition) -> Script {
        Script {
            place,
            finish: || Ok(()),
            skip: || Ok(0),
            stop: None,
            clock: straumr_test_support::HandClock::new(),
            source: crate::StopSource::new(),
            life: None,
            calls: Vec::new(),
            ends: Vec::new(),
            time: Duration::ZERO.into(),
        }
    }
    /// How it ended, and the failures that were told apart from that.
    fn run(wire: &mut Script, goodbye: Goodbye) -> (Result<(), Failed>, Vec<ListenerEvent>) {
        let (tx, events) = mpsc::sync_channel(4);
        let sink = EventSink::new(tx);
        let whose = Whose {
            events: sink.weak(),
            ..Whose::default()
        };
        if wire.stop == Some(3) {
            let source = wire.source.clone();
            wire.clock = straumr_test_support::HandClock::asked(move |_| source.stop());
        }
        if wire.stop == Some(0) {
            wire.source.stop();
        }
        let mut cfg = TransportConfig {
            linger_timeout: straumr_base::time::Timeout::After(SECOND * 5),
            write_timeout: straumr_base::time::Timeout::After(SECOND * 9),
            linger_bytes: 2,
            ..TransportConfig::default()
        };
        cfg.clocks.monotonic = Some(wire.clock.handle());
        let life = Life::own(&cfg, wire.clock.time(), whose, wire.source.token());
        wire.life = Some(life.clone());
        let ended = {
            let place = wire.place;
            let closing = pin!(complete(&life, || place, wire, goodbye, &cfg));
            let Poll::Ready(ended) = closing.poll(&mut Context::from_waker(Waker::noop())) else {
                panic!("nothing waits here")
            };
            ended
        };
        if wire.place == Disposition::Shut && goodbye.purpose != Purpose::CompleteReply {
            assert_eq!(life.current(), Phase::Linger);
        }
        (ended, events.try_iter().collect())
    }
    const UNREAD: Goodbye = Goodbye {
        unread: true,
        purpose: Purpose::Cleanup,
    };
    const LAST: Goodbye = Goodbye {
        purpose: Purpose::CompleteReply,
        ..UNREAD
    };

    #[test]
    fn disconnected_only_suffices_for_cleanup() {
        for purpose in [
            Purpose::Cleanup,
            Purpose::ExcusedCleanup,
            Purpose::CompleteReply,
        ] {
            let mut wire = script(Disposition::Kept);
            wire.finish = || {
                let mut calls =
                    [io::ErrorKind::Interrupted, io::ErrorKind::NotConnected].into_iter();
                WriteEnd::send(|| Err(calls.next().unwrap().into())).map_err(Halt::from)
            };
            let (result, told) = run(
                &mut wire,
                Goodbye {
                    purpose,
                    unread: false,
                },
            );
            assert!(told.is_empty());
            assert_eq!(result.is_err(), purpose == Purpose::CompleteReply);
        }
    }

    #[test]
    fn nobody_waits_for_a_client_whose_place_is_gone() {
        for (place, expected) in [
            (Disposition::Shut, &[][..]),
            (Disposition::Wanted, &["linger", "finish now"]),
            (Disposition::Kept, &["linger", "finish", "linger", "skip"]),
        ] {
            let mut wire = script(place);
            let (ended, told) = run(&mut wire, UNREAD);
            assert!(ended.is_ok() && told.is_empty());
            assert_eq!(wire.calls, expected);
        }
        // A reply that is not over yet is another matter.
        let mut wire = script(Disposition::Shut);
        wire.finish = || Err(Cancelled::Forced.into());
        wire.stop = Some(0);
        let failed = run(&mut wire, LAST).0.unwrap_err();
        let forced = FailureCause::Cancelled(Cancelled::Forced);
        assert_eq!(
            (failed.cause, failed.phase),
            (forced, Some(Phase::Response))
        );
        assert_eq!(wire.calls, ["response", "finish"]);
    }

    /// Both have the linger time together, but what a reply needs is not taken from it.
    #[test]
    fn the_rest_has_its_own_time_only_behind_a_reply() {
        for (goodbye, time, start) in [(UNREAD, 5, 0), (LAST, 9, 1)] {
            let mut wire = script(Disposition::Kept);
            let begun = wire.clock.time();
            assert!(run(&mut wire, goodbye).0.is_ok());
            assert_eq!(wire.time, straumr_base::time::Timeout::After(SECOND * time));
            assert_eq!(wire.ends, [Deadline::At(begun + SECOND * (start + 5))]);
        }
    }

    /// An error of the output is returned and one of the rest is told, unless nobody is to
    /// hear of it. If the connection itself is over, that is returned.
    #[test]
    fn what_goes_wrong_is_said_once_or_excused() {
        const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;
        let excused = Goodbye {
            purpose: Purpose::ExcusedCleanup,
            ..UNREAD
        };
        // Whether it is heard of the output, and of the rest. A stop can come between them,
        // while the rest is awaited, or as the connection is asked if it is over.
        for (goodbye, stop, output, rest) in [
            (UNREAD, None, true, true),
            (UNREAD, Some(3), true, false),
            (UNREAD, Some(2), true, false),
            (UNREAD, Some(1), false, false),
            (excused, None, false, false),
        ] {
            let run = |finish, skip| {
                let mut wire = Script {
                    stop,
                    finish,
                    skip,
                    ..script(Disposition::Kept)
                };
                let (ended, told) = run(&mut wire, goodbye);
                (ended.map_err(|failed| failed.cause), told)
            };
            let (ended, told) = run(|| Err(DENIED.into()), || Ok(0));
            assert_eq!(ended.err(), output.then_some(FailureCause::Transport));
            assert!(told.is_empty());

            let (ended, told) = run(|| Ok(()), || Err(DENIED.into()));
            assert_eq!(ended, Ok(()));
            assert_eq!(told.len(), usize::from(rest), "{told:?}");
            for event in told {
                let ListenerEvent::Failure { phase, cause, .. } = event else {
                    panic!("{event:?}")
                };
                assert_eq!((phase, cause), (Phase::Linger, FailureCause::Transport));
            }

            let (ended, told) = run(|| Ok(()), || Err(Cancelled::ConnectionDeadline.into()));
            let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
            assert_eq!(ended.err(), rest.then_some(over));
            assert!(told.is_empty());

            // That the client has gone never is heard.
            let (ended, told) = run(|| Ok(()), || Err(io::ErrorKind::ConnectionReset.into()));
            assert!(ended.is_ok() && told.is_empty());

            // Too much of it is no failure.
            let (ended, told) = run(|| Ok(()), || Ok(1));
            assert!(ended.is_ok());
            assert!(matches!(told[..], [ListenerEvent::LingerLimit { .. }]));
        }
    }
}
