//! The HPACK decoder (RFC 7541 sections 3, 4, and 6).

use std::ops::Range;

use super::int::Representation;
use super::table::Lookup;
use super::table::Table;
use super::{FIELD_OVERHEAD, HeaderField, HeaderList, HpackError, Overflow, huffman, int};

/// Where a decoded string's bytes are.
enum Src<'b, 't> {
    /// In the block (a literal sent without Huffman coding), or a name of the
    /// static table.
    Given(&'b [u8]),
    /// In the decoder's scratch buffer (a Huffman string).
    Scratch(Range<usize>),
    /// The name of a dynamic table entry. It is looked up once, and never copied
    /// out: two bytes on the wire can ask for one that fills most of the table.
    /// It is borrowed until the table changes.
    Table(&'t [u8]),
}

impl Src<'_, '_> {
    fn bytes<'a>(&'a self, scratch: &'a [u8]) -> &'a [u8] {
        match self {
            Src::Given(bytes) | Src::Table(bytes) => bytes,
            Src::Scratch(at) => scratch.get(at.clone()).unwrap_or_default(),
        }
    }
}

struct DecodedString<'b, 't> {
    source: Src<'b, 't>,
    len: usize,
}

impl DecodedString<'_, '_> {
    fn complete(&self, scratch: &[u8]) -> bool {
        self.source.bytes(scratch).len() == self.len
    }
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
/// let mut decoder = Decoder::new(straumr_http_core::h2::hpack::TableSize::new(256).expect("valid HPACK table size"));
/// let mut list = HeaderList::new(4096);
/// // RFC 7541 C.2.1: a literal field with incremental indexing.
/// decoder.decode(b"\x40\x0acustom-key\x0dcustom-header", &mut list)?;
/// assert_eq!(list.complete().unwrap().get("custom-key"), Some(&b"custom-header"[..]));
/// assert_eq!(decoder.table_size(), 55);
/// // Index 62 is now that entry.
/// decoder.decode(b"\xbe", &mut list)?;
/// assert_eq!(list.complete().unwrap().get("custom-key"), Some(&b"custom-header"[..]));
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
    pub fn new(super::TableSize(max_size): super::TableSize) -> Self {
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
    pub fn set_max_size(&mut self, super::TableSize(max_size): super::TableSize) {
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
        self.decode_collect(block, list, ())
    }

    pub(in crate::h2) fn decode_collect<S: Overflow>(
        &mut self,
        block: &[u8],
        list: &mut HeaderList,
        mut summary: S,
    ) -> Result<S, HpackError> {
        list.clear();

        // Even empty trailers are a field block (RFC 9113 section 4.3.1).
        if self.must_shrink_to.is_some()
            && !block
                .first()
                .is_some_and(|b| Representation::of(*b) == Representation::Update)
        {
            return Err(HpackError::SizeUpdateMissing);
        }
        let mut pos = 0;
        let mut at_start = true;
        while let Some(&first) = block.get(pos) {
            let kind = Representation::of(first);
            if kind == Representation::Update {
                // Dynamic table size update (section 6.3).
                if !at_start {
                    return Err(HpackError::SizeUpdateMisplaced);
                }
                let size = kind.read(block, &mut pos)?;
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
            let Self { table, scratch, .. } = self;
            scratch.clear();
            if kind == Representation::Indexed {
                // Indexed field (section 6.1).
                let index = kind.read(block, &mut pos)?;
                let (name, value) = table.get(index).ok_or(HpackError::BadIndex { index })?;
                if !list.push(HeaderField::new(name, value)) {
                    summary.lose(Some(name), value, value.len());
                }
                continue;
            }
            // A literal (section 6.2): with incremental indexing (01), never
            // indexed (0001), or without indexing (0000).
            let index_it = kind == Representation::Incremental;
            let sensitive = kind == Representation::Never;
            let name_index = kind.read(block, &mut pos)?;
            // Only the list and an incremental insert can need literal bytes.
            // Both charge the same overhead and count the full decoded name.
            let remaining = list.budget().saturating_sub(list.size());
            let table_limit = if index_it { table.max() } else { 0 };
            let limit = remaining.max(table_limit).saturating_sub(FIELD_OVERHEAD);
            // Enough to recognise a lost field that the list remembers something of,
            // whatever is left.
            let name_room = limit.max(summary.name_room());
            let decoded = if name_index == 0 {
                string(block, &mut pos, scratch, name_room)?
            } else {
                let source = match table
                    .lookup(name_index)
                    .ok_or(HpackError::BadIndex { index: name_index })?
                {
                    Lookup::Static(n, _) => Src::Given(n),
                    Lookup::Dynamic(n, _) => Src::Table(n),
                };
                DecodedString {
                    len: source.bytes(scratch).len(),
                    source,
                }
            };
            let name_len = decoded.len;
            let named = decoded.complete(scratch);
            let name = decoded.source;
            let mut value_room = limit.saturating_sub(name_len);
            if named {
                value_room = value_room.max(summary.value_room(name.bytes(scratch)));
            }
            let DecodedString {
                source: value,
                len: value_len,
            } = string(block, &mut pos, scratch, value_room)?;
            let len = name_len + value_len;
            if len > limit {
                // Neither destination can use this field. Of a Huffman string
                // there may only be a prefix in scratch.
                list.account(super::field_size(name_len, value_len));
                let name = named.then(|| name.bytes(scratch));
                summary.lose(name, value.bytes(scratch), value_len);
                if index_it {
                    table.clear();
                }
                continue;
            }
            let value = value.bytes(scratch);
            if !list.push(HeaderField {
                name: name.bytes(scratch),
                value,
                sensitive,
            }) {
                summary.lose(Some(name.bytes(scratch)), value, value.len());
            }
            if index_it {
                match name {
                    Src::Table(_) => table.insert_with_name_of(name_index, value),
                    Src::Given(name) => table.insert(name, value),
                    Src::Scratch(at) => {
                        table.insert(scratch.get(at).unwrap_or_default(), value);
                    }
                }
            }
        }
        self.scratch.clear();
        Ok(summary)
    }

    /// Lets go of the scratch space, which only a block in progress uses, if
    /// it has room for more than `retained_bytes`. The table stays.
    pub(crate) fn shrink_idle_above(&mut self, retained_bytes: usize) {
        self.scratch.clear();
        if self.scratch.capacity() > retained_bytes {
            self.scratch.shrink_to_fit();
        }
    }
}

/// Reads a string literal (section 5.2), returning its full decoded length. Of
/// a Huffman string no more than `limit` bytes go to `scratch`, behind what it
/// holds.
fn string<'b, 't>(
    block: &'b [u8],
    pos: &mut usize,
    scratch: &mut Vec<u8>,
    limit: usize,
) -> Result<DecodedString<'b, 't>, HpackError> {
    let huffman = block.get(*pos).ok_or(HpackError::Truncated)? & 0x80 != 0;
    let len = int::decode(block, pos, 7)?;
    let end = pos.checked_add(len).ok_or(HpackError::Truncated)?;
    let raw = block.get(*pos..end).ok_or(HpackError::Truncated)?;
    *pos = end;
    if huffman {
        let start = scratch.len();
        let decoded = huffman::decode_bounded(raw, scratch, limit)?;
        Ok(DecodedString {
            source: Src::Scratch(start..scratch.len()),
            len: decoded,
        })
    } else {
        Ok(DecodedString {
            source: Src::Given(raw),
            len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        h2::request_meta::{Measured, NAME_ROOM, Summary},
        tuning::METHOD_ROOM,
    };

    #[test]
    fn oversized_huffman_literals_bound_scratch_and_keep_table_in_step() {
        let mut decoder =
            Decoder::new(crate::h2::hpack::TableSize::new(128).expect("valid HPACK table size"));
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
        assert_eq!(list.complete().unwrap().get("a"), Some(&b"a"[..]));
    }

    #[test]
    fn a_quiet_decoder_lets_go_of_its_scratch_and_keeps_the_table() {
        let mut decoder = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
        let mut list = HeaderList::new(4096);
        // a: a, both Huffman-coded and indexed.
        decoder.decode(b"\x40\x81\x1f\x81\x1f", &mut list).unwrap();
        assert!(decoder.scratch.capacity() > 0);
        decoder.shrink_idle_above(usize::MAX);
        assert!(decoder.scratch.capacity() > 0);
        decoder.shrink_idle_above(0);
        assert_eq!(decoder.scratch.capacity(), 0);
        decoder.decode(b"\xbe", &mut list).unwrap();
        assert_eq!(list.complete().unwrap().get("a"), Some(&b"a"[..]));
    }

    #[test]
    fn discarded_huffman_name_still_counts_and_validates_the_value() {
        let mut decoder = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
        let mut list = HeaderList::new(32);
        // Never indexed. Each zero byte sequence of 40 bits decodes to eight '0's.
        let mut block = [&[0x10, 0x8f][..], &[0; 15], &[0x81, 0x1f]].concat();
        decoder.decode(&block, &mut list).unwrap();
        assert_eq!(list.size(), 57);
        assert!(list.is_oversized());
        // No more than it takes to recognise a name.
        assert!(decoder.scratch.capacity() < 2 * NAME_ROOM);
        *block.last_mut().unwrap() = 0xff;
        assert_eq!(decoder.decode(&block, &mut list), Err(HpackError::Huffman));
    }

    /// A literal for the table, its name by an index or spelled out.
    fn literal(index: Option<u8>, name: &[u8], value: &[u8], coded: bool) -> Vec<u8> {
        let string = |text: &[u8], out: &mut Vec<u8>| {
            if coded {
                int::encode(huffman::encoded_len(text), 7, 0x80, out);
                huffman::encode(text, out);
            } else {
                int::encode(text.len(), 7, 0, out);
                out.extend_from_slice(text);
            }
        };
        let mut out = vec![0x40 | index.unwrap_or(0)];
        if index.is_none() {
            string(name, &mut out);
        }
        string(value, &mut out);
        out
    }

    /// The lengths of the path, the authority and the protocol.
    fn lengths(list: &HeaderList, summary: &Summary) -> [Option<usize>; 3] {
        [Measured::Path, Measured::Authority, Measured::Protocol]
            .map(|which| summary.len_of(list, which))
    }

    /// What there was no room for is recognised in whatever form it comes, and
    /// takes no more room in the table than that has.
    #[test]
    fn the_first_of_each_is_known_without_room_for_it() {
        let long = [b'M'; METHOD_ROOM + 1];
        for index in [true, false] {
            for coded in [true, false] {
                // The list takes nothing, and the table nothing or everything.
                for table in [0, 4096] {
                    let method = |value| literal(index.then_some(2), b":method", value, coded);
                    let path = |n| literal(index.then_some(4), b":path", &vec![b'/'; n], coded);
                    let host =
                        |n| literal(index.then_some(1), b":authority", &vec![b'h'; n], coded);
                    // Not in the static table.
                    let protocol = |n| literal(None, b":protocol", &vec![b'p'; n], coded);
                    for (first, bytes) in [
                        (&b"HEAD"[..], Some(&b"HEAD"[..])),
                        (&b"G T"[..], Some(&b"G T"[..])),
                        (&long[1..], Some(&long[1..])),
                        // It is known to be there, so the next one is not the first.
                        (&long[..], None),
                    ] {
                        let block = [
                            method(first),
                            path(500),
                            host(300),
                            // An empty one is one too.
                            protocol(0),
                            method(b"GET"),
                            path(1),
                            host(1),
                            protocol(1),
                        ]
                        .concat();
                        let mut decoder = Decoder::new(
                            crate::h2::hpack::TableSize::new(table)
                                .expect("valid HPACK table size"),
                        );
                        let mut list = HeaderList::new(0);
                        let summary = decoder
                            .decode_collect(&block, &mut list, Summary::request())
                            .unwrap();
                        assert!(list.is_oversized() && list.is_empty());
                        let found = summary.method(&list).unwrap();
                        assert_eq!((found.len, found.bytes), (first.len(), bytes));
                        assert_eq!(lengths(&list, &summary), [Some(500), Some(300), Some(0)]);
                        let held = if table == 0 {
                            0
                        } else {
                            let first = [first.len() + 7, 500 + 5, 300 + 10, 9];
                            let second = [3 + 7, 1 + 5, 1 + 10, 1 + 9];
                            let fields = [first, second].concat();
                            fields.iter().map(|n| n + FIELD_OVERHEAD).sum()
                        };
                        assert_eq!(decoder.table_size(), held);
                        // The next section knows nothing of it.
                        let summary = decoder
                            .decode_collect(b"", &mut list, Summary::request())
                            .unwrap();
                        assert!(summary.method(&list).is_none());
                        assert_eq!(lengths(&list, &summary), [None; 3]);
                    }
                }
            }
        }
    }

    /// One that was stored came first, however long one after it is.
    #[test]
    fn a_stored_field_is_before_a_lost_one_of_its_name() {
        let mut list = HeaderList::new(10 + 5 + FIELD_OVERHEAD);
        let host = |n| literal(None, b":authority", &vec![b'h'; n], false);
        let block = [host(5), host(54)].concat();
        let summary = Decoder::new(crate::h2::hpack::TableSize::ZERO)
            .decode_collect(&block, &mut list, Summary::request())
            .unwrap();
        assert_eq!((list.len(), list.is_oversized()), (1, true));
        assert_eq!(lengths(&list, &summary), [None, Some(5), None]);
    }

    /// A name that starts like one that is known is another one, also if the rest of
    /// it was not kept.
    #[test]
    fn a_longer_name_is_not_taken_for_a_known_one() {
        for name in [&b":authorityx"[..], b":protocolx", b":pathx", b":methodx"] {
            for coded in [true, false] {
                let mut list = HeaderList::new(0);
                let block = literal(None, name, &[b'a'; 54], coded);
                let summary = Decoder::new(crate::h2::hpack::TableSize::ZERO)
                    .decode_collect(&block, &mut list, Summary::request())
                    .unwrap();
                assert_eq!(list.size(), name.len() + 54 + FIELD_OVERHEAD);
                assert!(summary.method(&list).is_none());
                assert_eq!(lengths(&list, &summary), [None; 3]);
            }
        }
    }

    /// A field from the dynamic table is known as well, or its name is, also when the
    /// new entry pushes that one out or finds no room itself.
    #[test]
    fn a_lost_field_is_known_by_an_index_into_the_table() {
        for (block, len, held) in [
            (vec![0xbe], 1, 42),
            (literal(Some(62), b"", b"websocket", true), 9, 50),
            (literal(Some(62), b"", &[b'p'; 24], true), 24, 0),
        ] {
            let mut decoder =
                Decoder::new(crate::h2::hpack::TableSize::new(64).expect("valid HPACK table size"));
            let mut list = HeaderList::new(0);
            let seed = literal(None, b":protocol", b"x", false);
            let _seed = decoder
                .decode_collect(&seed, &mut list, Summary::request())
                .unwrap();
            assert_eq!(decoder.table_size(), 42);
            let summary = decoder
                .decode_collect(&block, &mut list, Summary::request())
                .unwrap();
            assert!(list.is_empty());
            assert_eq!(lengths(&list, &summary), [None, None, Some(len)]);
            assert_eq!(decoder.table_size(), held);
        }
    }
}
