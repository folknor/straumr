//! The HPACK decoder (RFC 7541 sections 3, 4, and 6).

use std::ops::Range;

use super::table::Table;
use super::tables::STATIC;
use super::{FIELD_OVERHEAD, HeaderField, HeaderList, HpackError, huffman, int};

/// Where a decoded string's bytes are.
#[derive(Clone)]
enum Src {
    /// In the block (a literal sent without Huffman coding).
    Block(Range<usize>),
    /// In the decoder's scratch buffer (a Huffman string).
    Scratch(Range<usize>),
    /// A static table name.
    Static(&'static [u8]),
    /// The name of the dynamic table entry at this index. It is read before
    /// the table changes, and never copied out: two bytes on the wire can ask
    /// for one that fills most of the table.
    Table(usize),
}

/// An HPACK decoder: one per connection, fed every field block the peer
/// sends, in order.
///
/// `max_size` is the largest dynamic table the peer's encoder may ask for,
/// and the size the table starts at. Both ends have to start at the same one,
/// or their tables differ: in HTTP/2 that is 4096, whatever this side
/// advertises. Another `SETTINGS_HEADER_TABLE_SIZE` goes to
/// [`set_max_size`](Self::set_max_size) once the peer has acknowledged it
/// (RFC 9113 section 4.3.1).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::hpack::{Decoder, HeaderList};
///
/// let mut decoder = Decoder::new(256);
/// let mut list = HeaderList::new(4096);
/// // RFC 7541 C.2.1: a literal field with incremental indexing.
/// decoder.decode(b"\x40\x0acustom-key\x0dcustom-header", &mut list)?;
/// assert_eq!(list.get("custom-key"), Some(&b"custom-header"[..]));
/// assert_eq!(decoder.table_size(), 55);
/// // Index 62 is now that entry.
/// decoder.decode(b"\xbe", &mut list)?;
/// assert_eq!(list.get("custom-key"), Some(&b"custom-header"[..]));
/// # Ok::<(), straumr_http_core::h2::HpackError>(())
/// ```
#[derive(Clone)]
pub struct Decoder {
    table: Table,
    max_size: usize,
    /// After the maximum was lowered: the next block must start with a size
    /// update at or under this.
    must_shrink_to: Option<usize>,
    scratch: Vec<u8>,
}

/// Shows sizes, and nothing the table holds.
impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("table", &self.table)
            .field("max_size", &self.max_size)
            .field("must_shrink_to", &self.must_shrink_to)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// A decoder whose peer starts with a dynamic table of `max_size` bytes,
    /// and may use no larger one.
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            table: Table::new(max_size),
            max_size,
            must_shrink_to: None,
            scratch: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn table(&self) -> &Table {
        &self.table
    }

    /// The largest table the peer may use.
    #[must_use]
    pub const fn max_size(&self) -> usize {
        self.max_size
    }

    /// The dynamic table's current size, as RFC 7541 counts it.
    #[must_use]
    pub const fn table_size(&self) -> usize {
        self.table.size()
    }

    /// The dynamic table's current maximum, the last size the peer chose.
    #[must_use]
    pub const fn table_max(&self) -> usize {
        self.table.max()
    }

    /// Changes the largest table the peer may use, once the peer has
    /// acknowledged the `SETTINGS` that carried the new value. When the
    /// value is lower than the table's current maximum, the next block must
    /// start with a size update at or under it (RFC 9113 section 4.3.1).
    pub fn set_max_size(&mut self, max_size: usize) {
        if max_size < self.table.max() {
            self.must_shrink_to = Some(self.must_shrink_to.map_or(max_size, |m| m.min(max_size)));
        }
        self.max_size = max_size;
    }

    /// Decodes one whole field block (every `HEADERS` or `PUSH_PROMISE`
    /// fragment and its `CONTINUATION` fragments, joined) into `list`,
    /// which is cleared first.
    ///
    /// # Errors
    ///
    /// An [`HpackError`], always a connection error: the table may have
    /// changed part way. A list over its budget is not an error; see
    /// [`HeaderList::is_oversized`].
    pub fn decode(&mut self, block: &[u8], list: &mut HeaderList) -> Result<(), HpackError> {
        list.clear();
        // Even empty trailers are a field block (RFC 9113 section 4.3.1).
        if self.must_shrink_to.is_some() && !block.first().is_some_and(|b| b & 0xe0 == 0x20) {
            return Err(HpackError::SizeUpdateMissing);
        }
        let mut pos = 0;
        let mut at_start = true;
        while let Some(&first) = block.get(pos) {
            if first & 0xe0 == 0x20 {
                // Dynamic table size update (section 6.3).
                if !at_start {
                    return Err(HpackError::SizeUpdateMisplaced);
                }
                let size = int::decode(block, &mut pos, 5)?;
                if size > self.max_size {
                    return Err(HpackError::SizeUpdateTooLarge {
                        size,
                        max: self.max_size,
                    });
                }
                // When the limit rose again before this block, the first
                // instruction must still communicate the lowest limit.
                if self.must_shrink_to.is_some_and(|limit| size > limit) {
                    return Err(HpackError::SizeUpdateMissing);
                }
                self.must_shrink_to = None;
                self.table.set_max(size);
                continue;
            }
            at_start = false;
            self.scratch.clear();
            if first & 0x80 != 0 {
                // Indexed field (section 6.1).
                let index = int::decode(block, &mut pos, 7)?;
                let (name, value) = self
                    .table
                    .get(index)
                    .ok_or(HpackError::BadIndex { index })?;
                let _ = list.push(HeaderField::new(name, value));
                continue;
            }
            // A literal (section 6.2): with incremental indexing (01), never
            // indexed (0001), or without indexing (0000).
            let (prefix, index_it, sensitive) = match first & 0xf0 {
                0x40..=0x70 => (6, true, false),
                0x10 => (4, false, true),
                _ => (4, false, false),
            };
            let name_index = int::decode(block, &mut pos, prefix)?;
            // Only the list and an incremental insert can need literal bytes.
            // Both charge the same overhead and count the full decoded name.
            let remaining = list.budget().saturating_sub(list.size());
            let table_limit = if index_it { self.table.max() } else { 0 };
            let limit = remaining.max(table_limit).saturating_sub(FIELD_OVERHEAD);
            let (name, name_len) = if name_index == 0 {
                self.string(block, &mut pos, limit)?
            } else if let Some(&(n, _)) = STATIC.get(name_index - 1) {
                (Src::Static(n), n.len())
            } else {
                let (n, _) = self
                    .table
                    .get(name_index)
                    .ok_or(HpackError::BadIndex { index: name_index })?;
                (Src::Table(name_index), n.len())
            };
            let (value, value_len) =
                self.string(block, &mut pos, limit.saturating_sub(name_len))?;
            let len = name_len + value_len;
            if len > limit {
                // Neither destination can use this field. Huffman strings
                // may only have a prefix in scratch, so never resolve them.
                list.account(len + FIELD_OVERHEAD);
                // All of the name is there if there was room for that.
                let name = (name_len <= limit)
                    .then(|| resolve(block, &self.scratch, Some(&self.table), &name));
                list.lose(name, value_len);
                if index_it {
                    self.table.clear();
                }
                continue;
            }
            let Self { table, scratch, .. } = self;
            let _ = list.push(HeaderField {
                name: resolve(block, scratch, Some(table), &name),
                value: resolve(block, scratch, Some(table), &value),
                sensitive,
            });
            if index_it {
                // A value is never in the table, so neither slice borrows it
                // while it changes.
                let value = resolve(block, scratch, None, &value);
                match name {
                    Src::Table(index) => table.insert_with_name_of(index, value),
                    _ => table.insert(resolve(block, scratch, None, &name), value),
                }
            }
        }
        self.scratch.clear();
        Ok(())
    }

    /// Lets go of the scratch space, which only a block in progress uses, if
    /// it has room for more than `retained_bytes`. The table stays.
    pub(crate) fn shrink_idle_above(&mut self, retained_bytes: usize) {
        self.scratch.clear();
        if self.scratch.capacity() > retained_bytes {
            self.scratch.shrink_to_fit();
        }
    }

    /// Reads a string literal (section 5.2), returning its full decoded length.
    fn string(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        limit: usize,
    ) -> Result<(Src, usize), HpackError> {
        let huffman = block.get(*pos).ok_or(HpackError::Truncated)? & 0x80 != 0;
        let len = int::decode(block, pos, 7)?;
        let end = pos.checked_add(len).ok_or(HpackError::Truncated)?;
        let raw = block.get(*pos..end).ok_or(HpackError::Truncated)?;
        let src = if huffman {
            let start = self.scratch.len();
            let decoded = huffman::decode_bounded(raw, &mut self.scratch, limit)?;
            (Src::Scratch(start..self.scratch.len()), decoded)
        } else {
            (Src::Block(*pos..end), len)
        };
        *pos = end;
        Ok(src)
    }
}

/// The bytes of a decoded string. `table` is `None` while the table is
/// about to change, for a string that is not in it.
fn resolve<'a>(
    block: &'a [u8],
    scratch: &'a [u8],
    table: Option<&'a Table>,
    src: &Src,
) -> &'a [u8] {
    match src {
        Src::Block(r) => block.get(r.clone()).unwrap_or_default(),
        Src::Scratch(r) => scratch.get(r.clone()).unwrap_or_default(),
        Src::Static(s) => s,
        Src::Table(i) => table.and_then(|t| t.get(*i)).map_or(&[][..], |(n, _)| n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_huffman_literals_bound_scratch_and_keep_table_in_step() {
        let mut decoder = Decoder::new(128);
        let mut list = HeaderList::new(0);
        decoder.decode(b"\x40\x01x\x01y", &mut list).unwrap();
        let mut block = vec![0x7e]; // reuse x, evict it with a too-large value
        let text = vec![b'a'; 8192];
        int::encode(huffman::encoded_len(&text), 7, 0x80, &mut block);
        huffman::encode(&text, &mut block);
        block.extend_from_slice(b"\x40\x81\x1f\x81\x1f"); // a: a
        decoder.decode(&block, &mut list).unwrap();
        assert!(list.is_oversized());
        assert_eq!(list.size(), 33 + text.len() + 34);
        assert_eq!(decoder.table_size(), 34);
        assert!(decoder.scratch.capacity() <= 128);
        list.set_budget(34);
        decoder.decode(b"\xbe", &mut list).unwrap();
        assert_eq!(list.get("a"), Some(&b"a"[..]));
    }

    #[test]
    fn a_quiet_decoder_lets_go_of_its_scratch_and_keeps_the_table() {
        let mut decoder = Decoder::new(4096);
        let mut list = HeaderList::new(4096);
        // a: a, both Huffman-coded and indexed.
        decoder.decode(b"\x40\x81\x1f\x81\x1f", &mut list).unwrap();
        assert!(decoder.scratch.capacity() > 0);
        decoder.shrink_idle_above(usize::MAX);
        assert!(decoder.scratch.capacity() > 0);
        decoder.shrink_idle_above(0);
        assert_eq!(decoder.scratch.capacity(), 0);
        decoder.decode(b"\xbe", &mut list).unwrap();
        assert_eq!(list.get("a"), Some(&b"a"[..]));
    }

    #[test]
    fn discarded_huffman_name_still_counts_and_validates_the_value() {
        let mut decoder = Decoder::new(4096);
        let mut list = HeaderList::new(32);
        // Never indexed. Each zero byte sequence of 40 bits decodes to eight '0's.
        let mut block = vec![0x10, 0x85, 0, 0, 0, 0, 0, 0x81, 0x1f];
        decoder.decode(&block, &mut list).unwrap();
        assert_eq!(list.size(), 41);
        assert!(list.is_oversized());
        assert_eq!(decoder.scratch.capacity(), 0);
        *block.last_mut().unwrap() = 0xff;
        assert_eq!(decoder.decode(&block, &mut list), Err(HpackError::Huffman));
    }
}
