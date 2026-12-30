use super::{ConnErrorKind, Increment, WindowSize, frame};

/// Reducing INITIAL_WINDOW_SIZE can leave a stream in debt.
#[derive(Debug)]
pub(super) struct SendWindow(i64);
impl SendWindow {
    pub(super) fn new(size: WindowSize) -> Self {
        Self(i64::from(size.value()))
    }
    pub(super) fn available(&self) -> usize {
        usize::try_from(self.0).unwrap_or(0)
    }
    pub(super) fn debit(&mut self, n: usize) {
        debug_assert!(n <= self.available());
        self.0 -= i64::try_from(n).expect("bounded by window");
    }
    fn checked(&self, delta: i64) -> Result<i64, ConnErrorKind> {
        let value = self.0 + delta;
        if value > i64::from(frame::MAX_WINDOW) {
            Err(ConnErrorKind::FlowControl)
        } else {
            Ok(value)
        }
    }
    pub(super) fn credit(&self, inc: Increment) -> Result<Self, ConnErrorKind> {
        self.checked(i64::from(inc.value())).map(Self)
    }
    pub(super) fn shift(
        &mut self,
        initial: WindowSize,
        peak: WindowSize,
        end: WindowSize,
    ) -> Result<(), ConnErrorKind> {
        let delta = |size: WindowSize| i64::from(size.value()) - i64::from(initial.value());
        self.checked(delta(peak))?;
        self.0 += delta(end);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ReceiveWindow {
    left: u32,
    pending: u32,
}
impl ReceiveWindow {
    #[cfg(test)]
    pub(super) fn left(self) -> u32 {
        self.left
    }
    #[cfg(test)]
    pub(super) fn pending(self) -> u32 {
        self.pending
    }
    pub(super) fn new(size: WindowSize) -> Self {
        Self {
            left: size.value(),
            pending: 0,
        }
    }
    pub(super) fn receive(&mut self, n: u32) -> Result<(), ConnErrorKind> {
        self.left = self.left.checked_sub(n).ok_or(ConnErrorKind::FlowControl)?;
        Ok(())
    }
    pub(super) fn grow(&mut self, inc: Increment) {
        self.left += inc.value();
    }
    pub(super) fn release(&mut self, n: u32, size: WindowSize) -> Option<Increment> {
        self.pending += n;
        if !credit_is_due(self.pending, size.value(), self.left) {
            return None;
        }
        let inc = Increment::new(std::mem::take(&mut self.pending))
            .expect("credit within receive window");
        self.grow(inc);
        Some(inc)
    }
}

/// Whether a `WINDOW_UPDATE` for `unreleased` bytes goes out: once they are a third
/// of the window, or as much as the peer has `left`. What waits here is missing from
/// what the peer can send in a round trip, so a larger part would make a window
/// that much slower than its size, and leave a sample for the adaptive one (`Bdp`) too
/// little of it to see that it is full. The application can hold on to
/// more than the other two thirds, and the peer, once it has nothing left, sends
/// nothing that would lead to an update later. Even one byte may be the
/// only release before the reader waits for more data. A minimum increment
/// would strand it. Exempting an empty window still gives one update per
/// small read when the peer spends each grant before the next read.
fn credit_is_due(unreleased: u32, window: u32, left: u32) -> bool {
    unreleased > 0 && (unreleased >= window / 3 || unreleased >= left)
}

#[cfg(test)]
#[test]
fn credit_goes_back_at_a_third_of_the_window() {
    assert!(!credit_is_due(33_332, 100_000, 66_668));
    assert!(credit_is_due(33_333, 100_000, 66_667));
    // The peer has no more left than this gives back.
    assert!(!credit_is_due(10, 100_000, 11));
    assert!(credit_is_due(10, 100_000, 10));
    assert!(credit_is_due(1, 100_000, 0));
    assert!(!credit_is_due(0, 100_000, 0));
}

#[test]
fn a_reduced_stream_must_repay_its_debt_before_sending() {
    let old = WindowSize::new(10).unwrap();
    let new = WindowSize::new(2).unwrap();
    let mut window = SendWindow::new(old);
    window.debit(7);
    window.shift(old, old, new).unwrap();
    assert_eq!(window.available(), 0);
    let paid = window.credit(Increment::new(5).unwrap()).unwrap();
    assert_eq!(paid.available(), 0);
    assert_eq!(
        paid.credit(Increment::new(1).unwrap()).unwrap().available(),
        1
    );
}

#[test]
fn exhausted_windows_refuse_overrun_without_wrapping() {
    let max = WindowSize::new(frame::MAX_WINDOW).unwrap();
    let full = SendWindow::new(max);
    assert_eq!(
        full.credit(Increment::new(1).unwrap()).unwrap_err(),
        ConnErrorKind::FlowControl
    );
    let mut empty = ReceiveWindow::new(max);
    empty.receive(max.value()).unwrap();
    assert_eq!(empty.receive(1), Err(ConnErrorKind::FlowControl));
    assert_eq!(empty.left(), 0);
    assert_eq!(empty.release(0, max), None);
    assert_eq!(
        empty.release(max.value(), max),
        Some(Increment::new(frame::MAX_WINDOW).unwrap())
    );
    assert_eq!(empty.left(), max.value());
}
