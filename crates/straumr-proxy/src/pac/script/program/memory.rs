//! The script heap. A ticket lives at least as long as the allocation it covers.
//! Growing a table has to fit both stores, even when realloc could grow in place.
//! References in script objects are indices, so cycles cost space here and never
//! create Rust ownership cycles or recursive drops.
use super::{Fault, Run};
use std::{cell::Cell, ops::Deref, rc::Rc};

#[derive(Clone)]
pub(super) struct Heap(Rc<Balance>);
struct Balance {
    left: Cell<usize>,
    refused: Cell<bool>,
}
impl Heap {
    pub(super) fn new(bytes: usize) -> Self {
        Self(Rc::new(Balance {
            left: Cell::new(bytes),
            refused: Cell::new(false),
        }))
    }
    pub(super) fn refused(&self) -> bool {
        self.0.refused.replace(false)
    }
    pub(super) fn remaining(&self) -> usize {
        self.0.left.get()
    }
    pub(super) fn reserve(&self, bytes: usize) -> Run<Ticket> {
        let Some(left) = self.remaining().checked_sub(bytes) else {
            self.0.refused.set(true);
            return Err(Fault::Limit);
        };
        self.0.left.set(left);
        Ok(Ticket(self.clone(), bytes))
    }
    pub(super) fn text(&self, s: &str) -> Run<Text> {
        self.build(s.len(), |out| out.push_str(s))
    }
    pub(super) fn build(&self, bytes: usize, fill: impl FnOnce(&mut Writer)) -> Run<Text> {
        let ticket =
            self.reserve(bytes.saturating_add(size_of::<Stored>() + 2 * size_of::<usize>()))?;
        let mut s = String::new();
        s.try_reserve_exact(bytes).map_err(|_| Fault::Limit)?;
        let mut writer = Writer {
            text: s,
            left: bytes,
            short: false,
        };
        fill(&mut writer);
        if writer.short {
            return Err(Fault::Limit);
        }
        let s = writer.text;
        Ok(Text::Shared(Rc::new(Stored { s, _ticket: ticket })))
    }
}
pub(super) struct Ticket(Heap, usize);
impl Drop for Ticket {
    fn drop(&mut self) {
        let balance = &self.0.0.left;
        balance.set(balance.get() + self.1);
    }
}
pub(super) struct Stored {
    s: String,
    _ticket: Ticket,
}
#[derive(Clone)]
pub(super) enum Text {
    Static(&'static str),
    Shared(Rc<Stored>),
}
impl Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Shared(s) => &s.s,
        }
    }
}
pub(super) struct List<T> {
    items: Vec<T>,
    store: Option<Ticket>,
}
impl<T> Default for List<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            store: None,
        }
    }
}
impl<T> Deref for List<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.items
    }
}
impl<T> std::ops::DerefMut for List<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}
impl<T> List<T> {
    pub(super) fn push(&mut self, heap: &Heap, item: T) -> Run<usize> {
        let i = self.len();
        if i == self.items.capacity() {
            let n = i.saturating_mul(2).max(4);
            let ticket = heap.reserve(n.saturating_mul(size_of::<T>()))?;
            self.items
                .try_reserve_exact(n - i)
                .map_err(|_| Fault::Limit)?;
            self.store = Some(ticket);
        }
        self.items.push(item);
        Ok(i)
    }
}

/// Only this writer sees the String. Even a wrong length estimate must
/// never fall back to the growable String allocator.
pub(super) struct Writer {
    text: String,
    left: usize,
    short: bool,
}
impl Writer {
    pub fn push_str(&mut self, s: &str) {
        if s.len() > self.left {
            self.short = true;
            return;
        }
        self.left -= s.len();
        self.text.push_str(s);
    }
    pub fn push(&mut self, c: char) {
        self.push_str(c.encode_utf8(&mut [0; 4]));
    }
    pub fn repeat(&mut self, s: &str, n: usize) {
        if n == 0 || s.is_empty() {
            return;
        }
        if s.len().saturating_mul(n) > self.left {
            self.short = true;
            return;
        }
        let start = self.text.len();
        self.push_str(s);
        let mut remaining = s.len() * (n - 1);
        while remaining > 0 {
            let count = remaining.min(self.text.len() - start);
            self.text.extend_from_within(start..start + count);
            remaining -= count;
            self.left -= count;
        }
    }
}
impl std::fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s);
        Ok(())
    }
}
impl Extend<char> for Writer {
    fn extend<I: IntoIterator<Item = char>>(&mut self, iter: I) {
        for c in iter {
            self.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, Heap, List};
    #[test]
    fn table_growth_needs_both_stores_and_releases_the_old_one() {
        let heap = Heap::new(12);
        let mut items = List::default();
        for i in 0u8..4 {
            assert!(items.push(&heap, i).is_ok());
        }
        let held = heap.reserve(1).unwrap_or_else(|_| panic!("one byte fits"));
        assert!(matches!(items.push(&heap, 4), Err(Fault::Limit)));
        assert_eq!(&*items, &[0, 1, 2, 3]);
        drop(held);
        assert!(items.push(&heap, 4).is_ok());
        assert!(heap.reserve(4).is_ok());
        assert!(heap.reserve(5).is_err());
        drop(items);
        assert!(heap.reserve(12).is_ok());
    }

    #[test]
    fn a_wrong_size_estimate_fails_without_extending_the_allocation() {
        let heap = Heap::new(1024);
        assert!(matches!(
            heap.build(3, |s| s.push('\u{1f600}')),
            Err(Fault::Limit)
        ));
        assert!(heap.reserve(1024).is_ok());
        let a = heap
            .text("retained")
            .unwrap_or_else(|_| panic!("text fits"));
        let b = a.clone();
        drop(a);
        assert!(heap.reserve(1024).is_err());
        drop(b);
        assert!(heap.reserve(1024).is_ok());
    }
}
