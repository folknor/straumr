//! The head of a request whose parts have all been checked, so that nothing can refuse it
//! while it is written. [`ClientConn`](super::ClientConn) and
//! [`UpgradeRequest`](super::UpgradeRequest) write theirs through it.

use super::{
    encoder::StreamFraming,
    lines::{CLOSE, push_framing, write_request_line, write_upgrade},
};
use crate::{HeaderField, Output, field_line::write_field, grammar::WebAuthority};

/// The parts, in the order in which they are written.
pub(super) struct Draft<'a, O> {
    pub(super) method: &'a str,
    pub(super) target: &'a str,
    /// A `Host` that is none of the fields.
    pub(super) host: Option<WebAuthority<&'a str>>,
    /// Field lines as a builder stores them.
    pub(super) lines: &'a [u8],
    /// The protocols that are offered, each with the place among `lines` that it has.
    pub(super) offers: O,
    pub(super) fields: &'a [HeaderField<'a>],
    pub(super) framing: Option<StreamFraming>,
    pub(super) close: bool,
    pub(super) generated: &'a [HeaderField<'a>],
}

/// Counts what is written. `None` once that is more than can be counted: fields are
/// borrowed, and many of them can share their bytes.
pub(super) struct Count(Option<usize>);

impl Output for Count {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.and_then(|n| n.checked_add(bytes.len()));
    }
}

/// How much `write` writes, if that can be counted.
pub(super) fn measured(write: impl FnOnce(&mut Count)) -> Option<usize> {
    let mut count = Count(Some(0));
    write(&mut count);
    count.0
}

impl<'a, O: Iterator<Item = (usize, &'a str)> + Clone> Draft<'a, O> {
    /// How long the head is, by the code that writes it. An output that makes room for this
    /// takes the head without growing, which would leave a copy of a credential behind.
    pub(super) fn measure(&self) -> Option<usize> {
        measured(|count| self.write(count))
    }

    pub(super) fn write(&self, out: &mut (impl Output + ?Sized)) {
        write_request_line(out, self.method.as_bytes(), self.target.as_bytes());
        if let Some(host) = self.host {
            write_field(out, "host", host.as_str().as_bytes());
        }
        let mut start = 0;
        for (at, offer) in self.offers.clone() {
            out.put(&self.lines[start..at]);
            write_upgrade(out, offer.as_bytes());
            start = at;
        }
        out.put(&self.lines[start..]);
        for field in self.fields {
            write_field(out, field.name, field.value);
        }
        push_framing(out, self.framing);
        if self.close {
            out.put(CLOSE);
        }
        for field in self.generated {
            write_field(out, field.name, field.value);
        }
        out.put(b"\r\n");
    }
}
