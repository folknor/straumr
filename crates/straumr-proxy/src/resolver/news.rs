//! Tells of the settings that a resolver reads again and again, in the order of the reads.
use super::{
    changes::{Changes, TooMany},
    snapshot::Snapshot,
};
use crate::error::LookupError as Error;
use crate::network_change::NetworkCount;
use crate::tuning::news::QUEUED;
use async_lock::Mutex as Gate;
use straumr_diagnostics::{Event as Report, queue::Queue};

#[derive(Default)]
pub(super) struct News {
    known: crate::locks::NewsLock<Known>,
    /// Held by whoever reports. The others leave theirs in the queue for them, so that all
    /// goes out in the order of the reads. It is held while an observer runs, which can come
    /// back here. So it is only ever tried, and nobody waits for it in any way.
    reporting: Gate<()>,
}

#[derive(Default)]
struct Known {
    /// Under the same lock as the numbers and the queue, or two reads could be told in another
    /// order than they were compared in.
    changes: Changes,
    reads: u64,
    /// Up to this read a logger that hears of it can ask for the settings without waiting for
    /// that one: its result is there, or a change of the network has put another read in its place.
    published: u64,
    /// The last one that settings were read on.
    network: NetworkCount,
    /// Each with its read.
    queue: Inbox,
}

struct Inbox(Queue<(u64, Report)>);
impl Default for Inbox {
    fn default() -> Self {
        Self(Queue::new("resolver", QUEUED))
    }
}

impl News {
    /// By whoever has the turn to read, before anybody else can read again on this network.
    /// Nothing is
    /// reported here: that can take long or ask for these settings, as when a logger uses
    /// this resolver. The number is for [`Self::deliver`], once the result is there.
    ///
    /// A read that a change of the network has overtaken can end after those that came later. It
    /// has no number then: what it found is no news, and that it is over says nothing of theirs.
    /// What happened during it is told all the same.
    pub(super) fn read(
        &self,
        network: NetworkCount,
        events: &straumr_diagnostics::PendingEvents,
        result: Result<Option<&Snapshot>, &Error>,
    ) -> Option<u64> {
        let mut known = self.known.lock();
        let known = &mut *known;
        let overtaken = network < known.network;
        if !overtaken {
            known.network = network;
            known.reads += 1;
        }
        let read = known.reads;
        // A helper can fail on every read even when the settings never change.
        for event in events.iter() {
            known.queue.0.push((read, event.clone()));
        }
        if overtaken {
            return None;
        }

        match known.changes.read(result) {
            Ok(events) => {
                for event in events {
                    known.queue.0.push((read, Report::new(event)));
                }
            }
            Err(TooMany) => known.queue.0.omit(straumr_diagnostics::Level::Warn),
        }
        Some(read)
    }

    /// The result of this read is there. Report what there is up to it, or leave that to
    /// whoever is at it. Nobody reports what comes of a read that a logger could come to wait for
    /// when it asks for the settings: one that is not over, unless a change of the network has put
    /// another in its place.
    pub(super) fn deliver(&self, read: Option<u64>) {
        if let Some(read) = read {
            let mut known = self.known.lock();
            known.published = known.published.max(read);
        }
        // Again, since something can have come between the last look and the end of the turn.
        while self.known.lock().has_ready() {
            let Some(_turn) = self.reporting.try_lock() else {
                return;
            };
            while let Some(told) = self.next() {
                straumr_diagnostics::dispatch(&told);
            }
        }
    }
    /// The lock is not held for what is done with it.
    fn next(&self) -> Option<Report> {
        let mut known = self.known.lock();
        if !known.has_ready() {
            return None;
        }
        if let Some((_, event)) = known.queue.0.pop() {
            return Some(event);
        }
        known.queue.0.take_loss().map(Report::new)
    }
}
impl Known {
    fn has_ready(&self) -> bool {
        // A summary must wait for publication of the last read it can count.
        match self.queue.0.entries().front() {
            Some((read, _)) => *read <= self.published,
            None => self.queue.0.omitted() != 0 && self.reads <= self.published,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, model::ProxySettingsFailure as Failure, telemetry::Event};

    #[test]
    fn a_stalled_reporter_keeps_bounded_news() {
        let news = News::default();
        let turn = news.reporting.try_lock().unwrap();
        let mut last = None;
        for _ in 0..1000 {
            let failure = news.read(
                Default::default(),
                &Default::default(),
                Err(&Error::MissingEngine),
            );
            news.deliver(failure);
            last = news.read(Default::default(), &Default::default(), Ok(None));
            news.deliver(last);
        }
        {
            let known = news.known.lock();
            assert_eq!(known.queue.0.entries().len(), QUEUED);
            assert_eq!(known.queue.0.omitted(), 2000 - QUEUED);
            assert_eq!(Some(known.reads), last);
        }
        drop(turn);
        news.deliver(last);
        assert!(news.known.lock().queue.0.entries().is_empty());
    }

    /// Whoever reports has nothing to do with a read whose result is not there yet.
    #[test]
    fn a_read_that_is_not_over_is_not_told_of() {
        let news = News::default();
        let waiting = || news.known.lock().queue.0.entries().len();
        let first = news.read(Default::default(), &Default::default(), Ok(None));
        assert_eq!(waiting(), 1);
        let second = news.read(
            Default::default(),
            &Default::default(),
            Err(&Error::MissingEngine),
        );
        news.deliver(first);
        assert_eq!(waiting(), 1);
        // The one after it is over sooner, and takes it along.
        let third = news.read(Default::default(), &Default::default(), Ok(None));
        news.deliver(third);
        assert_eq!(waiting(), 0);
        news.deliver(second);
        // Somebody else is at it.
        let reporting = news.reporting.try_lock();
        let fourth = news.read(
            Default::default(),
            &Default::default(),
            Err(&Error::MissingEngine),
        );
        news.deliver(fourth);
        assert_eq!(waiting(), 1);
        drop(reporting);
        news.deliver(fourth);
        assert_eq!(waiting(), 0);
    }

    /// It ends last and says what was so on the network before.
    #[test]
    fn a_read_that_was_overtaken_is_no_news() {
        let news = News::default();
        let changes = crate::network_change::NetworkChanges::default();
        let before = changes.count();
        changes.advance();
        let ((), of_reader) = straumr_diagnostics::gather(|| {
            straumr_diagnostics::report!(Event::ProxySettingsReadFailed {
                origin: Origin::Application.into(),
                cause: Failure::ReaderCapacity,
            });
        });
        let latest = news.read(changes.count(), &Default::default(), Ok(None));
        for result in [Err(&Error::MissingEngine), Ok(None)] {
            let late = news.read(before, &of_reader, result);
            assert_eq!(late, None);
            // The later one has no result yet, and nobody is told of it.
            news.deliver(late);
        }
        {
            let known = news.known.lock();
            assert_eq!((known.published, known.queue.0.entries().len()), (0, 3));
            drop(known);
            // Of a failure that was told nobody would hear again.
            let mut known = news.known.lock();
            assert!(known.changes.read(Ok(None)).unwrap().is_empty());
        }
        news.deliver(latest);
        let is_empty = || news.known.lock().queue.0.entries().is_empty();
        assert!(is_empty());
        // Nobody may come after it to tell what happened during it.
        let late = news.read(before, &of_reader, Ok(None));
        assert!(!is_empty());
        news.deliver(late);
        assert!(is_empty());
    }
}
