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
mod tests;
