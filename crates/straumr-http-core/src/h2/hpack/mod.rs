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
//! in step with the peer's, but no field past the budget is in the list, and
//! of what is lost it only remembers the start of the first `:method` and the
//! length of that and of the first `:path`, `:authority` and `:protocol`, which the
//! refusal depends on. The list
//! reports [`is_oversized`](HeaderList::is_oversized) and the request can be
//! refused with 414 or 431 without ending the connection. The work a block costs
//! is linear in its length. Alongside the list and dynamic table, Huffman
//! scratch holds at most the larger of their two budgets for one field, or a few
//! bytes to recognise one of those four that there was no room for.
//! Allocations are reused across blocks.
//!
//! # Examples
//!
//! ```
//! use straumr_http_core::h2::hpack::{Decoder, Encoder, HeaderField, HeaderList};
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
//! assert_eq!(list.get(":status"), Some(&b"200"[..]));
//! assert_eq!(list.get("x-token"), Some(&b"s3cret"[..]));
//! assert!(list.iter().any(|f| f.name == b"x-token" && f.sensitive));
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

use super::request_meta::Summary;
use crate::h2::error::ErrorCode;
use crate::redact::{Hidden, Name};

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

/// One field: a name, a value, and whether it must never be put in a
/// dynamic table (the never-indexed representation, RFC 7541 section
/// 6.2.3, which a proxy must keep when it forwards the field).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeaderField<'a> {
    /// The name, as sent (HTTP/2 requires lowercase; the connection checks).
    pub name: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// Never indexed.
    pub sensitive: bool,
}

impl<'a> HeaderField<'a> {
    /// A field that may be indexed.
    #[must_use]
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: false,
        }
    }

    /// A field that must never be indexed.
    #[must_use]
    pub const fn sensitive(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: true,
        }
    }

    /// The size RFC 9113 counts for this field: name, value, and 32.
    #[must_use]
    pub const fn size(&self) -> usize {
        field_size(self.name.len(), self.value.len())
    }
}

impl fmt::Debug for HeaderField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Name(self.name).text().filter(|_| !self.sensitive) {
            Some(name) => f.write_str(name)?,
            None => Hidden(self.name).fmt(f)?,
        }
        write!(f, ": {:?}", Hidden(self.value))?;
        if self.sensitive {
            f.write_str(" (never indexed)")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct Stored {
    at: usize,
    name: usize,
    value: usize,
    sensitive: bool,
}

impl Stored {
    fn field<'a>(&self, bytes: &'a [u8]) -> HeaderField<'a> {
        let value = self.at + self.name;
        HeaderField {
            name: bytes.get(self.at..value).unwrap_or_default(),
            value: bytes.get(value..value + self.value).unwrap_or_default(),
            sensitive: self.sensitive,
        }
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
/// assert_eq!(list.len(), 1);
/// # Ok::<(), straumr_http_core::h2::HpackError>(())
/// ```
#[derive(Clone)]
pub struct HeaderList {
    bytes: Vec<u8>,
    fields: Vec<Stored>,
    budget: usize,
    size: usize,
    oversized: bool,
    /// Once a field is not stored, no later one is. So a field that was stored came
    /// before any of its name in here.
    pub(super) summary: Summary,
}

/// A section for which no fields were discarded due to the decode budget.
#[derive(Clone, Copy, Debug)]
pub struct CompleteSection<'a>(&'a HeaderList);
impl<'a> CompleteSection<'a> {
    /// Fields remaining after protocol filtering, in wire order.
    pub fn iter(self) -> impl ExactSizeIterator<Item = HeaderField<'a>> {
        self.0.stored_prefix()
    }
    /// Size of the fields visible to the application, including per-field overhead.
    #[must_use]
    pub fn visible_size(self) -> usize {
        self.iter().map(|field| field.size()).sum()
    }
    pub(crate) fn list(self) -> &'a HeaderList {
        self.0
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
    pub const fn new(budget: usize) -> Self {
        Self {
            bytes: Vec::new(),
            fields: Vec::new(),
            budget,
            size: 0,
            oversized: false,
            summary: Summary::empty(),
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
        self.bytes.clear();
        self.fields.clear();
        self.size = 0;
        self.oversized = false;
        self.summary = Summary::empty();
    }

    /// Empties the list, and lets go of each allocation with room for more than
    /// `retained_bytes`.
    pub(crate) fn shrink_above(&mut self, retained_bytes: usize) {
        self.clear();
        if self.bytes.capacity() > retained_bytes {
            self.bytes = Vec::new();
        }
        if self.fields.capacity() * size_of::<Stored>() > retained_bytes {
            self.fields = Vec::new();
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

    /// The complete fields in order, or no fields if oversized. Forwarders must keep
    /// [`HeaderField::sensitive`] per occurrence. Even two fields with the
    /// same name and value can have different never-indexed marks.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = HeaderField<'_>> + '_ {
        let fields = if self.oversized {
            &[][..]
        } else {
            &self.fields[..]
        };
        fields.iter().map(|s| s.field(&self.bytes))
    }

    /// Retained prefix for accounting. Never forward this as a complete section.
    pub fn stored_prefix(&self) -> impl ExactSizeIterator<Item = HeaderField<'_>> + '_ {
        self.fields.iter().map(|s| s.field(&self.bytes))
    }

    /// Removes the fields whose name `keep` refuses. The size stays that of
    /// what was decoded.
    pub(crate) fn retain(&mut self, keep: impl Fn(&[u8]) -> bool) {
        let bytes = &self.bytes;
        self.fields.retain(|s| keep(s.field(bytes).name));
    }

    /// The value of the first field named `name` (compared exactly; HTTP/2
    /// names are lowercase).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.iter()
            .find(|f| f.name == name.as_bytes())
            .map(|f| f.value)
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
            self.summary
                .lose(Some(field.name), field.value, field.value.len());
            return false;
        }
        let at = self.bytes.len();
        self.bytes.extend_from_slice(field.name);
        self.bytes.extend_from_slice(field.value);
        self.fields.push(Stored {
            at,
            name: field.name.len(),
            value: field.value.len(),
            sensitive: field.sensitive,
        });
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
        crate::redact::preview(f, self.0.iter())
    }
}

#[cfg(test)]
mod tests;
