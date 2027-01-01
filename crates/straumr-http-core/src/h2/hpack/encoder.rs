//! The HPACK encoder (RFC 7541 sections 4, 6, and 7).

use super::int::Representation;
use super::table::{Hit, Table};

#[derive(Clone, Debug)]
struct Updates {
    low: usize,
    current: usize,
}

impl Updates {
    fn new(size: usize) -> Self {
        Self {
            low: size,
            current: size,
        }
    }
    fn observe(&mut self, size: usize) {
        self.low = self.low.min(size);
        self.current = size;
    }
}
use super::{HeaderField, huffman, int};

use crate::fields::credential_bytes;

/// Names whose values rarely repeat; indexing them only evicts entries that
/// would have been reused.
const NOT_WORTH_INDEXING: [&[u8]; 11] = [
    b":path",
    b"content-length",
    b"content-range",
    b"date",
    b"etag",
    b"last-modified",
    b"age",
    b"expires",
    b"location",
    b"if-modified-since",
    b"if-none-match",
];

/// An HPACK encoder: one per connection, used for every field block this
/// side sends, in order.
///
/// `limit` is the largest dynamic table this side is willing to keep; the
/// table used is the smaller of that and the peer's
/// `SETTINGS_HEADER_TABLE_SIZE` (4096 until the peer says otherwise). A
/// limit of 0 sends every field without the dynamic table. The largest accepted limit is
/// 268,435,486 bytes, the largest size update that fits this
/// codec's four continuation bytes.
///
/// A field that is marked sensitive, or whose name says it carries a
/// credential, is always sent as a never-indexed literal, even when a table
/// holds it. Any other field is sent as an index when the static or dynamic
/// table holds it, otherwise as a literal with incremental indexing unless it
/// is larger than half the table or of a kind that rarely repeats. Strings are Huffman coded when that is shorter.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{HeaderField,h2::hpack::{Encoder}};
///
/// let mut encoder = Encoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL);
/// let mut block = Vec::new();
/// encoder.encode(&[HeaderField::new(b":method", b"GET")], &mut block).unwrap();
/// assert_eq!(block, [0x82]); // static index 2
/// ```
#[derive(Clone, Debug)]
pub struct Encoder {
    table: Table,
    limit: usize,
    /// Size updates to send at the start of the next block: the smallest
    /// size the table had since the last block, and the size it has now.
    pending: Option<Updates>,
}

impl Encoder {
    /// An encoder that keeps a dynamic table of at most `limit` bytes.
    #[must_use]
    pub fn new(super::TableSize(limit): super::TableSize) -> Self {
        let peer_max = crate::h2::frame::INITIAL_HEADER_TABLE_SIZE as usize;
        let size = limit.min(peer_max);
        Self {
            table: Table::new(size),
            limit,
            // The peer's decoder starts at 4096; tell it about a smaller
            // table before the first field.
            pending: (size != peer_max).then(|| Updates::new(size)),
        }
    }

    /// The dynamic table's current size, as RFC 7541 counts it.
    #[must_use]
    pub const fn table_size(&self) -> usize {
        self.table.size()
    }

    /// The dynamic table's maximum: the smaller of the limit and the peer's
    /// setting.
    #[must_use]
    pub const fn table_max(&self) -> usize {
        self.table.max()
    }

    /// Applies the peer's `SETTINGS_HEADER_TABLE_SIZE`. The change is
    /// signalled at the start of the next block.
    pub fn set_peer_max_size(&mut self, peer_max: usize) {
        let size = self.limit.min(peer_max);
        if size == self.table.max() {
            return;
        }
        self.table.set_max(size);
        self.pending
            .get_or_insert_with(|| Updates::new(size))
            .observe(size);
    }

    /// Appends the field block for `fields` to `out`.
    ///
    /// # Errors
    ///
    /// A raw name or value beyond the seven-bit prefix integer domain
    /// returns [`super::HpackError::IntegerOverflow`] before any update.
    pub fn encode(
        &mut self,
        fields: &[HeaderField<'_>],
        out: &mut Vec<u8>,
    ) -> Result<(), super::HpackError> {
        // Nothing of a block can be taken back, so all of it is looked at first.
        let longest = |field: &HeaderField<'_>| field.name.len().max(field.value.len());
        if fields
            .iter()
            .any(|field| longest(field) > crate::h2::tuning::MAX_STRING)
        {
            return Err(super::HpackError::IntegerOverflow);
        }
        let mut block = self.begin(out);
        for &field in fields {
            block.field(field);
        }
        Ok(())
    }

    /// Starts a field block at the end of `out`: writes the size updates
    /// that wait for one. The fields go through the writer, so none can be
    /// encoded ahead of them.
    pub(crate) fn begin<'b>(&'b mut self, out: &'b mut Vec<u8>) -> BlockWriter<'b> {
        if let Some(Updates { low, current: now }) = self.pending.take() {
            Representation::Update.write(low, out);
            if now != low {
                Representation::Update.write(now, out);
            }
        }
        BlockWriter { encoder: self, out }
    }

    fn field(&mut self, field: HeaderField<'_>, out: &mut Vec<u8>) {
        // Credential heuristics apply to regular fields. In particular,
        // :authority is routing information and is eligible for indexing.
        // The name is scanned even when the table holds the field. A dynamic
        // entry does prove that its name passed before, but the scan is
        // cheap (skipping it on a hit took 1 to 2% off a loopback request
        // with 32 fields, about the spread between runs), and this way the
        // answer depends on the field alone. A static entry proves nothing:
        // `authorization` with an empty value is one.
        let never =
            field.sensitive || (!field.name.starts_with(b":") && credential_bytes(field.name));
        let found = self.table.find(field.name, field.value);
        if let Some(Hit::Exact(index)) = found
            && !never
        {
            Representation::Indexed.write(index.get(), out);
            return;
        }
        let name_index = found.map_or(0, Hit::index);
        // A field that takes more than half the table would push out most of what is in it,
        // so it is not put there.
        let index_it = !never
            && self.table.max() > 0
            && field.size() <= self.table.max() / 2
            && !NOT_WORTH_INDEXING.contains(&field.name);
        let representation = if index_it {
            Representation::Incremental
        } else if never {
            Representation::Never
        } else {
            Representation::Without
        };
        representation.write(name_index, out);
        if name_index == 0 {
            string(field.name, out);
        }
        string(field.value, out);
        if index_it {
            self.table.insert(field.name, field.value);
        }
    }
}

/// A field block being written: see [`Encoder::begin`].
pub(crate) struct BlockWriter<'b> {
    encoder: &'b mut Encoder,
    out: &'b mut Vec<u8>,
}

impl BlockWriter<'_> {
    pub(crate) fn field(&mut self, field: HeaderField<'_>) {
        self.encoder.field(field, self.out);
    }
}

/// Appends a string literal, Huffman coded when that is shorter.
fn string(s: &[u8], out: &mut Vec<u8>) {
    let coded = huffman::encoded_len(s);
    if coded < s.len() {
        int::encode(coded, 7, 0x80, out);
        huffman::encode(s, out);
    } else {
        int::encode(s.len(), 7, 0x00, out);
        out.extend_from_slice(s);
    }
}
