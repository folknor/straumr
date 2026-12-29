//! The HPACK dynamic table (RFC 7541 section 2.3.2 and 4).
//!
//! The text of the entries lives in one byte buffer, which only grows at its
//! end. An entry whose name was taken from another entry points at that name
//! and does not copy it: two bytes on the wire can add an entry whose name
//! fills most of the table, over and over, and that must not cost a copy each
//! time. Evicting an entry leaves its text where it is, since a newer one may
//! still point at it.
//!
//! When an insert would run past twice the table's maximum size, or a
//! reduction of the maximum leaves more text than that, the text of
//! the live entries is written out again, each with a name of its own, and
//! what was before it goes. Each entry counts its whole name towards the
//! table's size, so this copies at most the maximum size. On a reduction,
//! more text is discarded than copied. During compaction the buffer holds
//! up to twice the previous maximum plus the current maximum.

use std::collections::VecDeque;
use std::ops::Range;

use super::tables::{STATIC, static_names};

use super::field_size;

use std::num::NonZeroUsize;

pub(super) enum Lookup<'a> {
    Static(&'static [u8], &'static [u8]),
    Dynamic(&'a [u8], &'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hit {
    Exact(NonZeroUsize),
    Name(NonZeroUsize),
}
impl Hit {
    pub(super) fn index(self) -> usize {
        match self {
            Self::Exact(i) | Self::Name(i) => i.get(),
        }
    }
}

/// The number of static table entries.
pub(crate) const STATIC_LEN: usize = STATIC.len();

/// A stretch of [`Table::bytes`].
#[derive(Clone, Copy, Debug, Default)]
struct Text {
    at: usize,
    len: usize,
}

impl Text {
    const fn range(self) -> Range<usize> {
        self.at..self.at + self.len
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    /// Other entries can have the same bytes for their name.
    name: Text,
    value: Text,
}

impl Entry {
    const fn size(&self) -> usize {
        field_size(self.name.len, self.value.len)
    }
}

#[derive(Clone, Default)]
pub(crate) struct Table {
    bytes: Vec<u8>,
    /// Entries, newest first.
    entries: VecDeque<Entry>,
    size: usize,
    max: usize,
}

/// Shows counts. `bytes` also holds what was evicted and not yet dropped.
impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Table")
            .field("entries", &self.entries.len())
            .field("size", &self.size)
            .field("max", &self.max)
            .finish()
    }
}

impl Table {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max,
            ..Self::default()
        }
    }

    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    pub(crate) const fn max(&self) -> usize {
        self.max
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The dynamic entry at HPACK index `index`.
    fn entry(&self, index: usize) -> Option<Entry> {
        let at = index.checked_sub(1 + STATIC_LEN)?;
        self.entries.get(at).copied()
    }

    /// The entry at HPACK index `index` (1-based, static entries first).
    pub(crate) fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        match self.lookup(index)? {
            Lookup::Static(n, v) => Some((n, v)),
            Lookup::Dynamic(n, v) => Some((n, v)),
        }
    }

    pub(super) fn lookup(&self, index: usize) -> Option<Lookup<'_>> {
        if index == 0 {
            return None;
        }
        if let Some(&(n, v)) = STATIC.get(index - 1) {
            return Some(Lookup::Static(n, v));
        }
        let e = self.entry(index)?;
        let name = self.bytes.get(e.name.range())?;
        let value = self.bytes.get(e.value.range())?;
        Some(Lookup::Dynamic(name, value))
    }

    /// Changes the maximum size, evicting until the table fits.
    pub(crate) fn set_max(&mut self, max: usize) {
        self.max = max;
        self.evict_to(max);
        self.clear_if_empty();
        // A surviving entry can still share a name with an evicted one.
        // Rebase those references before returning to the smaller bound.
        if self.crowded(0) {
            let _ = self.compact(Text::default());
        }
    }

    /// Evicts the oldest entries. Their text stays in the buffer.
    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.entries.pop_back() {
                Some(e) => self.size -= e.size(),
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    fn clear_if_empty(&mut self) {
        if self.entries.is_empty() {
            self.bytes.clear();
        }
    }

    /// Adds an entry, evicting the oldest ones to make room. An entry larger
    /// than the maximum empties the table and is not added (section 4.4).
    pub(crate) fn insert(&mut self, name: &[u8], value: &[u8]) {
        let len = name.len() + value.len();
        if !self.evict_for(field_size(name.len(), value.len())) {
            return;
        }
        self.clear_if_empty();
        if self.crowded(len) {
            let _ = self.compact(Text::default());
        }
        let name = self.append(name);
        self.push(name, value);
    }

    /// As [`insert`](Self::insert), with the name of the dynamic entry at
    /// HPACK index `index`, which the insert itself may evict (section 4.4).
    /// Costs the length of the value, not that of the name.
    pub(crate) fn insert_with_name_of(&mut self, index: usize, value: &[u8]) {
        let Some(Entry { mut name, .. }) = self.entry(index) else {
            return;
        };
        if !self.evict_for(field_size(name.len, value.len())) {
            return;
        }
        if self.crowded(value.len()) {
            name = self.compact(name);
        }
        self.push(name, value);
    }

    /// An indexed literal larger than the maximum evicts every entry.
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.bytes.clear();
        self.size = 0;
    }

    /// Makes room in the table for an entry of `size`; false when none can.
    fn evict_for(&mut self, size: usize) -> bool {
        if let Some(rest) = self.max.checked_sub(size) {
            self.evict_to(rest);
            true
        } else {
            self.clear();
            false
        }
    }

    /// Whether `len` more bytes would take the buffer over its bound.
    fn crowded(&self, len: usize) -> bool {
        self.bytes.len() + len > self.max.saturating_mul(2)
    }

    fn append(&mut self, text: &[u8]) -> Text {
        let at = self.bytes.len();
        self.bytes.extend_from_slice(text);
        Text {
            at,
            len: text.len(),
        }
    }

    /// Adds an entry that there is room for, and whose name is in the buffer.
    fn push(&mut self, name: Text, value: &[u8]) {
        let value = self.append(value);
        let entry = Entry { name, value };
        self.size += entry.size();
        self.entries.push_front(entry);
    }

    /// Drops all text that neither a live entry nor `name` needs. Returns
    /// where the text of `name` is then.
    fn compact(&mut self, name: Text) -> Text {
        /// Writes `text` out again, and returns where it is once the first
        /// `old` bytes are gone.
        fn again(bytes: &mut Vec<u8>, old: usize, text: Text) -> Text {
            let at = bytes.len() - old;
            bytes.extend_from_within(text.range());
            Text { at, len: text.len }
        }
        let old = self.bytes.len();
        for entry in &mut self.entries {
            entry.name = again(&mut self.bytes, old, entry.name);
            entry.value = again(&mut self.bytes, old, entry.value);
        }
        let name = again(&mut self.bytes, old, name);
        let _ = self.bytes.drain(..old);
        name
    }

    /// Prefer exact matches, then the first static or dynamic name.
    pub(super) fn find(&self, name: &[u8], value: &[u8]) -> Option<Hit> {
        let mut by_name = None;
        if let Some((first, count)) = static_names(name) {
            for index in first..first + count {
                if STATIC.get(index - 1).is_some_and(|&(_, v)| v == value) {
                    return Some(Hit::Exact(
                        NonZeroUsize::new(index).expect("one-based index"),
                    ));
                }
            }
            by_name = Some(first);
        }
        for i in 0..self.len() {
            let index = STATIC_LEN + 1 + i;
            if let Some((n, v)) = self.get(index)
                && n == name
            {
                if v == value {
                    return Some(Hit::Exact(
                        NonZeroUsize::new(index).expect("one-based index"),
                    ));
                }
                by_name = by_name.or(Some(index));
            }
        }
        by_name.and_then(NonZeroUsize::new).map(Hit::Name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_static_table_spot_checks() {
        let t = Table::new(4096);
        assert_eq!(t.get(1), Some((&b":authority"[..], &b""[..])));
        assert_eq!(t.get(2), Some((&b":method"[..], &b"GET"[..])));
        assert_eq!(t.get(61), Some((&b"www-authenticate"[..], &b""[..])));
        assert_eq!(t.get(0), None);
        assert_eq!(t.get(62), None);
    }

    #[test]
    fn test_insert_evicts_oldest_first() {
        let mut t = Table::new(100);
        t.insert(b"aaaa", b"1111"); // 40
        t.insert(b"bbbb", b"2222"); // 80
        assert_eq!(t.get(62), Some((&b"bbbb"[..], &b"2222"[..])));
        assert_eq!(t.get(63), Some((&b"aaaa"[..], &b"1111"[..])));
        t.insert(b"cccc", b"3333"); // evicts aaaa
        assert_eq!(t.size(), 80);
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(63), Some((&b"bbbb"[..], &b"2222"[..])));
        assert_eq!(t.get(64), None);
    }

    #[test]
    fn test_an_entry_larger_than_the_table_empties_it() {
        let mut t = Table::new(64);
        t.insert(b"a", b"b");
        t.insert(&[b'x'; 40], b"");
        assert_eq!(t.len(), 0);
        assert_eq!(t.size(), 0);
        // Exactly the maximum fits.
        t.insert(&[b'x'; 32], b"");
        assert_eq!(t.size(), 64);
        // The name of an entry with a value that is too long for both.
        t.insert_with_name_of(62, b"y");
        assert_eq!((t.len(), t.size()), (0, 0));
        assert!(t.bytes.is_empty());
    }

    #[test]
    fn test_buffer_stays_bounded_over_many_inserts() {
        let mut t = Table::new(256);
        for i in 0..10_000u32 {
            let v = i.to_be_bytes();
            t.insert(b"name", &v[..(i % 4) as usize + 1]);
            assert!(t.bytes.len() <= 512, "{}", t.bytes.len());
            assert!(t.size() <= 256);
            let (n, value) = t.get(62).unwrap();
            assert_eq!(n, b"name");
            assert_eq!(value, &v[..(i % 4) as usize + 1]);
        }
    }

    /// A name from the table is not copied, however often it is used, and the
    /// entry it came from can go.
    #[test]
    fn a_name_from_the_table_costs_nothing_to_use_again() {
        let mut t = Table::new(4096);
        let name = [b'n'; 4000];
        t.insert(&name, b"");
        for _ in 0..10_000 {
            t.insert_with_name_of(62, b"");
            assert_eq!((t.len(), t.bytes.len()), (1, name.len()));
        }
        assert_eq!(t.get(62), Some((&name[..], &b""[..])));
    }

    /// Against a plain list of entries, with names taken from every place in
    /// the table, those the insert evicts included, over many compactions.
    #[test]
    fn shared_names_survive_eviction_and_compaction() {
        let max = 300;
        let mut t = Table::new(max);
        let mut model: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for i in 0..5_000usize {
            let value = vec![b'a' + u8::try_from(i % 26).unwrap(); i % 23];
            let name = if model.is_empty() || i % 7 == 0 {
                let name = vec![b'A' + u8::try_from(i % 26).unwrap(); 1 + i % 60];
                t.insert(&name, &value);
                name
            } else {
                let from = i % model.len();
                let name = model[from].0.clone();
                t.insert_with_name_of(62 + from, &value);
                name
            };
            model.insert(0, (name, value));
            let mut size = 0;
            model.retain(|(name, value)| {
                size += name.len() + value.len() + super::super::FIELD_OVERHEAD;
                size <= max
            });
            assert_eq!(t.len(), model.len(), "{i}");
            assert!(t.bytes.len() <= 2 * max, "{i}: {}", t.bytes.len());
            for (at, (name, value)) in model.iter().enumerate() {
                assert_eq!(t.get(62 + at), Some((&name[..], &value[..])), "{i}");
            }
        }
    }

    #[test]
    fn shrinking_keeps_shared_names_without_the_evicted_text() {
        let mut t = Table::new(4096);
        t.insert(b"name", &[b'x'; 3000]);
        t.insert_with_name_of(62, b"a");
        t.insert_with_name_of(62, b"b");
        t.set_max(74);
        assert_eq!(t.size(), 74);
        assert!(t.bytes.len() <= 2 * t.max());
        assert_eq!(t.get(62), Some((&b"name"[..], &b"b"[..])));
        assert_eq!(t.get(63), Some((&b"name"[..], &b"a"[..])));
        t.insert_with_name_of(63, b"c");
        assert_eq!(t.get(62), Some((&b"name"[..], &b"c"[..])));
        assert_eq!(t.get(63), Some((&b"name"[..], &b"b"[..])));
    }

    #[test]
    fn test_set_max_evicts() {
        let mut t = Table::new(4096);
        for _ in 0..10 {
            t.insert(b"k", b"v");
        }
        t.set_max(70);
        assert_eq!(t.len(), 2);
        t.set_max(0);
        assert_eq!(t.len(), 0);
        assert!(t.bytes.is_empty());
    }

    #[test]
    fn test_static_names_match_the_table() {
        for (i, &(name, _)) in STATIC.iter().enumerate() {
            let (first, count) = static_names(name).unwrap();
            assert!(first <= i + 1 && i + 1 < first + count, "{i}");
            assert_eq!(STATIC[first - 1].0, name);
            assert!(first == 1 || STATIC[first - 2].0 != name);
        }
        assert_eq!(static_names(b"x-custom"), None);
        assert_eq!(static_names(b"Content-Type"), None);
    }

    #[test]
    fn test_find_prefers_exact_matches() {
        let mut t = Table::new(4096);
        assert_eq!(
            t.find(b":method", b"GET"),
            Some(Hit::Exact(NonZeroUsize::new(2).unwrap()))
        );
        assert_eq!(
            t.find(b":method", b"PUT"),
            Some(Hit::Name(NonZeroUsize::new(2).unwrap()))
        );
        assert_eq!(t.find(b"x-new", b"1"), None);
        t.insert(b":method", b"PUT");
        assert_eq!(
            t.find(b":method", b"PUT"),
            Some(Hit::Exact(NonZeroUsize::new(62).unwrap()))
        );
        t.insert(b"x-new", b"1");
        assert_eq!(
            t.find(b"x-new", b"2"),
            Some(Hit::Name(NonZeroUsize::new(62).unwrap()))
        );
    }
}
