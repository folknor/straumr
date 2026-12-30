//! HPACK field section compression (RFC 7541).
//!
//! [`Decoder`] turns a field block into a [`HeaderList`]; [`Encoder`] does
//! the reverse. Each keeps its own dynamic table, bounded by a maximum size
//! that only `SETTINGS` can change.
//!
//! ## Budgets
//!
//! A field block is small on the wire but can decode to much more: an
//! indexed field is one byte that names a table entry of up to the table's
//! size, and a block can name it thousands of times (an "HPACK bomb"). The
//! [`HeaderList`] has a budget in RFC 9113's terms (each field's name and
//! value plus 32 bytes, as `SETTINGS_MAX_HEADER_LIST_SIZE` counts), and
//! each field is checked against it before its bytes are copied. A block
//! over the budget is still decoded to the end, so the dynamic table stays
//! in step with the peer. The list retains a complete prefix and counts
//! the full size. A caller may observe discarded fields with bounded scratch.
//! Allocations are reused across blocks.
//!
//! # Examples
//!
//! ```
//! use straumr_http_core::{HeaderField,h2::hpack::{Decoder, Encoder, HeaderList}};
//!
//! let mut encoder = Encoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL);
//! let mut block = Vec::new();
//! encoder.encode(
//!     [
//!         HeaderField::new(b":status", b"200"),
//!         HeaderField::new(b"content-type", b"text/html"),
//!         HeaderField::sensitive(b"x-token", b"s3cret"),
//!     ],
//!     &mut block,
//! ).unwrap();
//!
//! let mut decoder = Decoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL);
//! let mut list = HeaderList::new(8 * 1024);
//! decoder.decode(&block, &mut list)?;
//! assert_eq!(list.complete().unwrap().get(":status"), Some(&b"200"[..]));
//! assert_eq!(list.complete().unwrap().get("x-token"), Some(&b"s3cret"[..]));
//! assert!(list.complete().unwrap().iter().any(|f| f.name == b"x-token" && f.sensitive));
//! # Ok::<(), straumr_http_core::h2::HpackError>(())
//! ```

mod decoder;
mod encoder;
pub mod huffman;
mod int;
#[cfg(test)]
mod rfc_vectors;
mod table;
mod tables;

use std::fmt;

pub use decoder::Decoder;
pub use encoder::Encoder;
pub(crate) use int::MAX_TABLE_SIZE;

/// Local table capacity representable in an HPACK size update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableSize(usize);
impl TableSize {
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Every TableSize is bounded by MAX_TABLE_SIZE, a u32"
    )]
    pub const fn value(self) -> u32 {
        self.0 as u32
    }
    pub const INITIAL: Self = Self(crate::h2::frame::INITIAL_HEADER_TABLE_SIZE as usize);
    pub const ZERO: Self = Self(0);
    #[must_use]
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes <= MAX_TABLE_SIZE as usize {
            Some(Self(bytes))
        } else {
            None
        }
    }
}

/// A bounded observer for values that exceed a list's storage budget.
/// A truncated name is reported as absent. The value can be a prefix.
pub(crate) trait Overflow {
    fn name_room(&self) -> usize {
        0
    }
    fn value_room(&self, _name: &[u8]) -> usize {
        0
    }
    fn lose(&mut self, _name: Option<&[u8]>, _value: &[u8], _len: usize) {}
}
impl Overflow for () {}
use crate::HeaderField;
use crate::h2::error::ErrorCode;

/// The size RFC 7541 and RFC 9113 count for each field on top of its name
/// and value.
pub const FIELD_OVERHEAD: usize = 32;

pub(crate) const fn field_size(name: usize, value: usize) -> usize {
    name.saturating_add(value).saturating_add(FIELD_OVERHEAD)
}

/// A field block the decoder refused. Every one is a connection error of
/// type `COMPRESSION_ERROR` (RFC 9113 section 4.3): the decoder's dynamic
/// table can no longer be trusted to match the peer's.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpackError {
    /// The block ends inside a field representation.
    Truncated,
    /// An integer with more than four continuation bytes.
    IntegerOverflow,
    /// A Huffman string with EOS in it, or with bad padding.
    Huffman,
    /// An index of 0, or past the end of the dynamic table.
    BadIndex {
        /// The index.
        index: usize,
    },
    /// A dynamic table size update over the maximum the decoder allowed.
    SizeUpdateTooLarge {
        /// The size asked for.
        size: usize,
        /// The maximum.
        max: usize,
    },
    /// A dynamic table size update after the first field of a block.
    SizeUpdateMisplaced,
    /// The first block after the decoder's maximum was lowered did not
    /// start with a size update at or under the new maximum.
    SizeUpdateMissing,
}

impl HpackError {
    /// The error code for this refusal: always `COMPRESSION_ERROR`.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        ErrorCode::COMPRESSION_ERROR
    }
}

impl fmt::Display for HpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("field block ends inside a field"),
            Self::IntegerOverflow => f.write_str("integer too large"),
            Self::Huffman => f.write_str("invalid Huffman string"),
            Self::BadIndex { index } => write!(f, "no table entry at index {index}"),
            Self::SizeUpdateTooLarge { size, max } => {
                write!(
                    f,
                    "table size update to {size} is over the maximum of {max}"
                )
            }
            Self::SizeUpdateMisplaced => f.write_str("table size update after a field"),
            Self::SizeUpdateMissing => {
                f.write_str("no table size update after the maximum was lowered")
            }
        }
    }
}

impl std::error::Error for HpackError where Self: Send + Sync + 'static {}

impl HeaderField<'_> {
    /// The size RFC 9113 counts for this field: name, value, and 32.
    #[must_use]
    pub const fn size(&self) -> usize {
        field_size(self.name.len(), self.value.len())
    }
}

/// A decoded field section, with a budget on its size.
///
/// The size is RFC 9113's: each field's name and value plus 32 bytes. A
/// field that would take the list over its budget is not stored, and the
/// list is marked [`oversized`](Self::is_oversized); fields after it are
/// counted but not stored either. `Debug` prints names and value lengths,
/// never values.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::hpack::{Decoder, HeaderList};
///
/// // ":method: GET" twice is 2 * (7 + 3 + 32) = 84 bytes.
/// let mut list = HeaderList::new(83);
/// Decoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL).decode(b"\x82\x82", &mut list)?;
/// assert!(list.is_oversized());
/// assert_eq!(list.size(), 84);
/// assert!(list.complete().is_none());
/// assert_eq!(list.stored_prefix().len(), 1);
/// # Ok::<(), straumr_http_core::h2::HpackError>(())
/// ```
#[derive(Clone)]
pub struct HeaderList {
    bytes: std::sync::Arc<Vec<u8>>,
    fields: Vec<crate::FieldSpan>,
    marks: Vec<bool>,
    budget: usize,
    size: usize,
    oversized: bool,
}

/// A section for which no fields were discarded due to the decode budget.
#[derive(Clone, Copy, Debug)]
pub struct CompleteSection<'a>(&'a HeaderList);
impl<'a> CompleteSection<'a> {
    pub(crate) fn indexed(self) -> (&'a [u8], &'a [crate::FieldSpan]) {
        (&self.0.bytes, &self.0.fields)
    }
    pub(crate) fn storage(self) -> std::sync::Arc<Vec<u8>> {
        std::sync::Arc::clone(&self.0.bytes)
    }

    /// Fields remaining after protocol filtering, in wire order.
    pub fn iter(self) -> impl ExactSizeIterator<Item = HeaderField<'a>> {
        self.0.stored_prefix()
    }
    #[must_use]
    pub fn len(self) -> usize {
        self.0.len()
    }
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
    /// Regular fields in wire order, preserving never-indexed marks.
    pub fn regular(self) -> impl Iterator<Item = HeaderField<'a>> {
        self.iter().filter(|f| !f.name.starts_with(b":"))
    }
    #[must_use]
    pub fn get(self, name: &str) -> Option<&'a [u8]> {
        self.iter()
            .find(|f| f.name == name.as_bytes())
            .map(|f| f.value)
    }
    /// Size of the fields visible to the application, including per-field overhead.
    #[must_use]
    pub fn visible_size(self) -> usize {
        self.iter().map(|field| field.size()).sum()
    }
}

impl HeaderList {
    /// Returns no section if the decode budget discarded even one field.
    #[must_use]
    pub fn complete(&self) -> Option<CompleteSection<'_>> {
        (!self.oversized).then_some(CompleteSection(self))
    }

    /// An empty list that stores at most `budget` bytes of fields.
    #[must_use]
    pub fn new(budget: usize) -> Self {
        Self {
            bytes: Default::default(),
            fields: Vec::new(),
            marks: Vec::new(),
            budget,
            size: 0,
            oversized: false,
        }
    }

    /// The budget.
    #[must_use]
    pub const fn budget(&self) -> usize {
        self.budget
    }

    /// Changes the budget for the next field section.
    pub const fn set_budget(&mut self, budget: usize) {
        self.budget = budget;
    }

    /// Empties the list, keeping its allocations.
    pub fn clear(&mut self) {
        if let Some(bytes) = std::sync::Arc::get_mut(&mut self.bytes) {
            bytes.clear();
        } else {
            self.bytes = Default::default();
        }
        self.fields.clear();
        self.marks.clear();
        self.size = 0;
        self.oversized = false;
    }

    /// Empties the list, and lets go of each allocation with room for more than
    /// `retained_bytes`.
    pub(crate) fn shrink_above(&mut self, retained_bytes: usize) {
        self.clear();
        if self.bytes.capacity() > retained_bytes {
            self.bytes = Default::default();
        }
        if self.fields.capacity() * size_of::<crate::FieldSpan>() > retained_bytes {
            self.fields = Vec::new();
        }
        if self.marks.capacity() > retained_bytes {
            self.marks = Vec::new();
        }
    }

    #[cfg(test)]
    pub(crate) fn allocations(&self) -> [usize; 2] {
        [self.bytes.capacity(), self.fields.capacity()]
    }

    /// The number of fields stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether no field is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// The size of every field decoded, stored or not, saturating at `usize::MAX`.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Whether a field went over the budget. The section must then be
    /// refused (414 or 431 for a request); the connection can go on.
    #[must_use]
    pub const fn is_oversized(&self) -> bool {
        self.oversized
    }

    /// Retained prefix for accounting. Never forward this as a complete section.
    pub fn stored_prefix(&self) -> impl ExactSizeIterator<Item = HeaderField<'_>> + '_ {
        self.fields
            .iter()
            .zip(&self.marks)
            .map(|(f, &sensitive)| HeaderField {
                name: f.name.get(&self.bytes),
                value: f.value.get(&self.bytes),
                sensitive,
            })
    }

    /// Removes the fields whose name `keep` refuses. The size stays that of
    /// what was decoded.
    pub(crate) fn retain(&mut self, keep: impl Fn(&[u8]) -> bool) {
        let bytes = &self.bytes;
        let mut n = 0;
        for i in 0..self.fields.len() {
            if keep(self.fields[i].name.get(bytes)) {
                self.fields[n] = self.fields[i];
                self.marks[n] = self.marks[i];
                n += 1;
            }
        }
        self.fields.truncate(n);
        self.marks.truncate(n);
    }

    /// Count the full decoded size even when the bytes need not be retained.
    fn account(&mut self, size: usize) -> bool {
        let (total, overflow) = self.size.overflowing_add(size);
        self.size = if overflow { usize::MAX } else { total };
        self.oversized |= overflow || self.size > self.budget;
        !self.oversized
    }

    /// Adds a field if it fits the budget; returns whether it was stored.
    pub(crate) fn push(&mut self, field: HeaderField<'_>) -> bool {
        if !self.account(field.size()) {
            return false;
        }
        let at = self.bytes.len();
        if self.size > u32::MAX as usize {
            self.oversized = true;
            return false;
        }
        let bytes = std::sync::Arc::make_mut(&mut self.bytes);
        bytes.extend_from_slice(field.name);
        let split = bytes.len();
        bytes.extend_from_slice(field.value);
        self.fields.push(crate::FieldSpan {
            name: crate::Span::new(at, split),
            value: crate::Span::new(split, bytes.len()),
        });
        self.marks.push(field.sensitive);
        true
    }
}

impl fmt::Debug for HeaderList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderList")
            .field("fields", &DebugFields(self))
            .field("size", &self.size)
            .field("budget", &self.budget)
            .field("oversized", &self.oversized)
            .finish()
    }
}

struct DebugFields<'a>(&'a HeaderList);

impl fmt::Debug for DebugFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::redact::preview(
            f,
            self.0
                .complete()
                .into_iter()
                .flat_map(CompleteSection::iter),
        )
    }
}

#[cfg(test)]
mod tests;
