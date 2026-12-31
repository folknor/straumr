//! Bounded reporting preserves the accepted prefix. A producer never waits
//! for space or displaces an accepted report. Loss counts are deltas.
use crate::{EventSubject, Level, Metadata, Report};
use std::collections::VecDeque;

/// One or more reports refused since the preceding notification.
/// A full external channel can report a single refusal immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportsOmitted {
    pub source: &'static str,
    pub subject: Option<EventSubject>,
    pub count: usize,
}
impl Report for ReportsOmitted {
    fn metadata(&self) -> Metadata {
        Metadata::new(Level::Warn, self.subject)
    }
    fn fields(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReportsOmitted source={} count={}",
            self.source, self.count
        )
    }
}

/// A FIFO with a saturating loss counter. Take the counter when the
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
    pub fn push(&mut self, item: T) {
        if self.loss.admit(self.kept.len(), self.limit) {
            self.kept.push_back(item);
        }
    }
    pub fn omitted(&self) -> usize {
        self.loss.count
    }
    pub fn omit(&mut self, count: usize) {
        self.loss.count = self.loss.count.saturating_add(count);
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

/// A batch for callers that must still report when allocation fails.
pub struct Inline<T, const N: usize> {
    kept: [Option<T>; N],
    len: usize,
    loss: ReportsOmitted,
}

impl<T, const N: usize> Inline<T, N> {
    pub const fn new(source: &'static str) -> Self {
        Self {
            kept: [const { None }; N],
            len: 0,
            loss: ReportsOmitted::empty(source),
        }
    }

    pub fn push(&mut self, item: T) {
        if self.loss.admit(self.len, N) {
            self.kept[self.len] = Some(item);
            self.len += 1;
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &T> {
        self.kept.iter().flatten()
    }

    pub fn finish(mut self) -> (impl Iterator<Item = T>, Option<ReportsOmitted>) {
        (self.kept.into_iter().flatten(), self.loss.take())
    }
}

impl ReportsOmitted {
    const fn empty(source: &'static str) -> Self {
        Self {
            source,
            subject: None,
            count: 0,
        }
    }

    fn admit(&mut self, len: usize, limit: usize) -> bool {
        if len < limit {
            return true;
        }
        self.count = self.count.saturating_add(1);
        false
    }

    fn take(&mut self) -> Option<Self> {
        let count = std::mem::take(&mut self.count);
        (count != 0).then_some(Self { count, ..*self })
    }
}

/// External channels have no consumer-side hook for flushing loss counts.
pub enum Refusal {
    Full(ReportsOmitted),
    Closed,
}

/// Offer one report to an application channel. The caller delivers any
/// overflow notification after releasing its locks.
pub fn try_send<T>(
    channel: &std::sync::mpsc::SyncSender<T>,
    item: T,
    source: &'static str,
    subject: Option<EventSubject>,
) -> Result<(), Refusal> {
    use std::sync::mpsc::TrySendError;
    channel.try_send(item).map_err(|error| match error {
        TrySendError::Full(_) => Refusal::Full(ReportsOmitted {
            source,
            subject,
            count: 1,
        }),
        TrySendError::Disconnected(_) => Refusal::Closed,
    })
}

#[test]
fn a_slot_can_be_reused_without_losing_the_accepted_prefix() {
    let mut queue = Queue::new("test", 2);
    let mut batch = Inline::<_, 2>::new("test");
    for item in 0..4 {
        queue.push(item);
        batch.push(item);
    }
    let (entries, loss) = batch.finish();
    assert!(entries.eq([0, 1]));
    assert_eq!(loss.unwrap().count, 2);
    assert_eq!(queue.take_loss(), loss);
    assert_eq!(queue.pop(), Some(0));
    queue.push(4);
    assert_eq!(queue.finish(), (VecDeque::from([1, 4]), None));
}

#[test]
fn even_zero_capacity_has_a_saturating_delta() {
    let mut queue = Queue::new("test", 0);
    queue.omit(usize::MAX);
    queue.push(());
    assert_eq!(queue.take_loss().unwrap().count, usize::MAX);
    queue.push(());
    assert_eq!(queue.take_loss().unwrap().count, 1);
    assert_eq!(queue.finish(), (VecDeque::new(), None));
}
