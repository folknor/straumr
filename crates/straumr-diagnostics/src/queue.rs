//! The one rule for reports that have to wait in a bounded place. They stay in order, and nobody
//! waits for room. Once it is full, a new one takes the place of one that is less severe, or of an
//! earlier warning or error that is as severe. So the first of a kind stay, and the last warning or
//! error is there whatever came before and after it, unless more severe ones took all the room. A
//! debug report that finds no room is dropped. What is dropped is counted by its severity.
use crate::{Event, Level, Metadata, Report};
use std::collections::VecDeque;

/// The reports that a bounded queue has dropped since it last said so. When it is full, a report
/// makes room for one that is more severe, and warnings and errors for later ones like them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportsOmitted {
    /// Which queue.
    pub source: &'static str,
    /// How many of each [`Level`]. The counts stop at `usize::MAX`.
    pub debug: usize,
    pub warnings: usize,
    pub errors: usize,
}
impl Report for ReportsOmitted {
    /// A warning, unless all of them were [`Level::Debug`]. A peer can bring about any number of
    /// those.
    fn metadata(&self) -> Metadata {
        let level = if self.warnings == 0 && self.errors == 0 {
            Level::Debug
        } else {
            Level::Warn
        };
        Metadata::new(level, None)
    }
    fn fields(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReportsOmitted source={} debug={} warnings={} errors={}",
            self.source, self.debug, self.warnings, self.errors
        )
    }
}
impl ReportsOmitted {
    const fn empty(source: &'static str) -> Self {
        Self {
            source,
            debug: 0,
            warnings: 0,
            errors: 0,
        }
    }

    /// All of them together.
    pub fn count(&self) -> usize {
        self.debug
            .saturating_add(self.warnings)
            .saturating_add(self.errors)
    }

    fn add(&mut self, level: Level) {
        let count = match level {
            Level::Debug => &mut self.debug,
            Level::Warn => &mut self.warnings,
            Level::Error => &mut self.errors,
        };
        *count = count.saturating_add(1);
    }

    fn merge(&mut self, other: &Self) {
        self.debug = self.debug.saturating_add(other.debug);
        self.warnings = self.warnings.saturating_add(other.warnings);
        self.errors = self.errors.saturating_add(other.errors);
    }

    fn drop_one(&mut self, item: &impl Queued) {
        match item.omitted() {
            Some(others) => self.merge(&others),
            None => self.add(item.level()),
        }
    }

    fn take(&mut self) -> Option<Self> {
        let loss = std::mem::replace(self, Self::empty(self.source));
        (loss.count() != 0).then_some(loss)
    }
}

/// What can wait in a queue.
pub trait Queued {
    fn level(&self) -> Level;
    /// If this is itself about reports that were dropped elsewhere. They stay counted if it is
    /// dropped too.
    fn omitted(&self) -> Option<ReportsOmitted> {
        None
    }
}
impl<T: Report> Queued for T {
    fn level(&self) -> Level {
        self.metadata().level
    }
}
impl Queued for Event {
    fn level(&self) -> Level {
        self.level()
    }
    fn omitted(&self) -> Option<ReportsOmitted> {
        self.get()
    }
}
/// With whatever its owner has to know of it.
impl<K: Copy> Queued for (K, Event) {
    fn level(&self) -> Level {
        self.1.level()
    }
    fn omitted(&self) -> Option<ReportsOmitted> {
        self.1.get()
    }
}

/// Which of those in a full queue makes room for one of this level, if any does. It is the latest of
/// the least severe. If that is a warning and gives way to an error, the one before it goes,
/// so that the last warning stays as long as there is another.
fn gives_way(
    kept: impl DoubleEndedIterator<Item = Level> + ExactSizeIterator + Clone,
    level: Level,
) -> Option<usize> {
    if level == Level::Debug {
        return None;
    }
    let least = kept.clone().min().filter(|least| *least <= level)?;
    let mut like_it = kept
        .enumerate()
        .rev()
        .filter_map(|(at, one)| (one == least).then_some(at));
    let last = like_it.next();
    if least == Level::Debug || least == level {
        return last;
    }
    like_it.next().or(last)
}

/// A FIFO that counts what it drops. Take the counts when the
/// consumer can report again, even if producers are still arriving.
#[derive(Debug)]
pub struct Queue<T> {
    kept: VecDeque<T>,
    limit: usize,
    loss: ReportsOmitted,
}
impl<T> Queue<T> {
    pub const fn new(source: &'static str, limit: usize) -> Self {
        Self {
            kept: VecDeque::new(),
            limit,
            loss: ReportsOmitted::empty(source),
        }
    }
    pub fn omitted(&self) -> usize {
        self.loss.count()
    }
    /// A report that nobody made for want of room.
    pub fn omit(&mut self, level: Level) {
        self.loss.add(level);
    }
    pub fn take_loss(&mut self) -> Option<ReportsOmitted> {
        self.loss.take()
    }
    pub fn pop(&mut self) -> Option<T> {
        self.kept.pop_front()
    }
    pub fn entries(&self) -> &VecDeque<T> {
        &self.kept
    }
    pub fn finish(mut self) -> (VecDeque<T>, Option<ReportsOmitted>) {
        let loss = self.take_loss();
        (self.kept, loss)
    }
}
impl<T: Queued> Queue<T> {
    pub fn push(&mut self, item: T) {
        if self.kept.len() >= self.limit {
            let levels = self.kept.iter().map(Queued::level);
            let gone = gives_way(levels, item.level()).and_then(|at| self.kept.remove(at));
            let Some(gone) = gone else {
                self.loss.drop_one(&item);
                return;
            };
            self.loss.drop_one(&gone);
        }
        self.kept.push_back(item);
    }
}
impl Queue<Event> {
    /// One that comes from another queue of the same name. What that one had to drop is counted
    /// here at once and takes no room.
    #[cfg(feature = "observer")]
    pub(crate) fn push_on(&mut self, event: Event) {
        match event.get::<ReportsOmitted>() {
            Some(loss) if loss.source == self.loss.source => self.loss.merge(&loss),
            _ => self.push(event),
        }
    }
}

/// A batch for callers that must still report when allocation fails.
pub struct Inline<T, const N: usize> {
    /// The first `len` are there.
    kept: [Option<T>; N],
    len: usize,
    loss: ReportsOmitted,
}

impl<T: Queued, const N: usize> Inline<T, N> {
    pub const fn new(source: &'static str) -> Self {
        Self {
            kept: [const { None }; N],
            len: 0,
            loss: ReportsOmitted::empty(source),
        }
    }

    pub fn push(&mut self, item: T) {
        if self.len == N {
            let levels = self.kept.iter();
            // An empty place would be the first to be used.
            let levels = levels.map(|one| one.as_ref().map_or(Level::Debug, Queued::level));
            let Some(at) = gives_way(levels, item.level()) else {
                self.loss.drop_one(&item);
                return;
            };
            self.kept[at..].rotate_left(1);
            self.len -= 1;
            if let Some(gone) = self.kept[self.len].take() {
                self.loss.drop_one(&gone);
            }
        }
        self.kept[self.len] = Some(item);
        self.len += 1;
    }

    pub fn entries(&self) -> impl Iterator<Item = &T> {
        self.kept.iter().flatten()
    }

    pub fn finish(mut self) -> (impl Iterator<Item = T>, Option<ReportsOmitted>) {
        (self.kept.into_iter().flatten(), self.loss.take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Level::{Debug, Error, Warn};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct One(Level, usize);
    impl Report for One {
        fn metadata(&self) -> Metadata {
            Metadata::new(self.0, None)
        }
        fn fields(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            Ok(())
        }
    }

    /// The numbers of those that a place for three keeps of these, and what it says of the others.
    /// Both queues have to agree.
    fn keeps(levels: &[Level]) -> (Vec<usize>, [usize; 3]) {
        let mut queue = Queue::new("test", 3);
        let mut batch = Inline::<_, 3>::new("test");
        for (number, level) in levels.iter().enumerate() {
            queue.push(One(*level, number));
            batch.push(One(*level, number));
        }
        let (kept, loss) = batch.finish();
        let kept: Vec<_> = kept.collect();
        assert_eq!(queue.finish(), (kept.clone().into(), loss));
        let loss = loss.unwrap_or(ReportsOmitted::empty("test"));
        assert_eq!(loss.count() + kept.len(), levels.len());
        (
            kept.iter().map(|one| one.1).collect(),
            [loss.debug, loss.warnings, loss.errors],
        )
    }

    #[test]
    fn what_is_less_severe_makes_room_and_the_last_failure_stays() {
        for (levels, kept, lost) in [
            (&[Debug, Warn, Error][..], [0, 1, 2], [0, 0, 0]),
            (&[Debug, Debug, Debug, Debug], [0, 1, 2], [1, 0, 0]),
            (&[Debug, Debug, Debug, Error, Debug], [0, 1, 3], [2, 0, 0]),
            (&[Debug, Warn, Debug, Error, Warn], [1, 3, 4], [2, 0, 0]),
            // The first and the last.
            (&[Warn, Warn, Warn, Warn, Warn], [0, 1, 4], [0, 2, 0]),
            (&[Error, Error, Error, Error, Debug], [0, 1, 3], [1, 0, 1]),
            // The last warning goes only if there is no other.
            (&[Warn, Warn, Warn, Error], [0, 2, 3], [0, 1, 0]),
            (&[Warn, Error, Error, Error], [1, 2, 3], [0, 1, 0]),
            // Nothing makes room for one that is less severe.
            (&[Error, Error, Error, Warn], [0, 1, 2], [0, 1, 0]),
        ] {
            assert_eq!(keeps(levels), (kept.to_vec(), lost), "{levels:?}");
        }
    }

    /// Whatever comes, in every order.
    #[test]
    fn the_most_severe_are_kept_and_all_others_counted() {
        const LEN: u32 = 7;
        for mut code in 0..3_usize.pow(LEN) {
            let levels: Vec<_> = (0..LEN)
                .map(|_| {
                    let level = Level::ALL[code % 3];
                    code /= 3;
                    level
                })
                .collect();
            let (kept, lost) = keeps(&levels);
            assert!(kept.is_sorted(), "{levels:?}");
            let mut best = levels.clone();
            best.sort_unstable_by(|a, b| b.cmp(a));
            let mut have: Vec<_> = kept.iter().map(|at| levels[*at]).collect();
            have.sort_unstable_by(|a, b| b.cmp(a));
            assert_eq!(have, best[..3], "{levels:?}");
            for (level, lost) in Level::ALL.iter().zip(lost) {
                let of = |all: &[Level]| all.iter().filter(|one| *one == level).count();
                assert_eq!(of(&levels), of(&have) + lost, "{levels:?}");
                if *level != Debug && have.contains(level) {
                    let last = levels.iter().rposition(|one| one == level).unwrap();
                    assert!(kept.contains(&last), "{levels:?}");
                }
            }
        }
    }

    #[test]
    fn a_loss_of_debug_reports_alone_is_no_warning() {
        for (lost, level) in [
            ([Debug, Debug], Debug),
            ([Warn, Debug], Warn),
            ([Debug, Error], Warn),
        ] {
            let mut batch = Inline::<_, 0>::new("test");
            for one in lost {
                batch.push(One(one, 0));
            }
            let loss = batch.finish().1.unwrap();
            assert_eq!((loss.count(), loss.metadata().level), (2, level));
        }
    }

    /// Each notification begins anew, and a place that is free again is used.
    #[test]
    fn even_zero_capacity_has_a_saturating_delta() {
        let mut queue = Queue::new("test", 0);
        queue.loss.debug = usize::MAX;
        for level in [Debug, Warn] {
            queue.push(One(level, 0));
        }
        assert_eq!(queue.omitted(), usize::MAX);
        assert_eq!(queue.take_loss().unwrap().warnings, 1);
        queue.omit(Error);
        let loss = queue.take_loss().unwrap();
        assert_eq!((loss.count(), loss.errors), (1, 1));
        assert_eq!(queue.finish(), (VecDeque::new(), None));
        let mut queue = Queue::new("test", 1);
        for number in 0..2 {
            queue.push(One(Debug, number));
            assert_eq!(queue.pop(), Some(One(Debug, number)));
        }
        assert_eq!(queue.finish().1, None);
    }

    /// Reports of another queue that are lost here count for as many as they stand for.
    #[test]
    fn a_dropped_count_is_added_and_not_counted_as_one() {
        let other = ReportsOmitted {
            source: "other",
            debug: 5,
            warnings: 2,
            errors: 0,
        };
        let mut queue = Queue::new("test", 1);
        queue.push((1, Event::new(other)));
        queue.push((2, Event::new(One(Error, 0))));
        let (kept, loss) = queue.finish();
        assert_eq!(kept, [(2, Event::new(One(Error, 0)))]);
        assert_eq!(
            loss,
            Some(ReportsOmitted {
                source: "test",
                ..other
            })
        );
    }
}
