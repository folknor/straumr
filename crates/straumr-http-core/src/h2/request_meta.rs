//! Bounded collection for a request that may exceed the local field budget.
use super::hpack::HeaderList;
use crate::tuning::METHOD_ROOM;
/// The longest name that is recognised of a field there was no room for.
pub(super) const NAME_ROOM: usize = b":authority".len();

#[derive(Clone, Copy)]
struct LostMethod {
    len: usize,
    bytes: [u8; METHOD_ROOM],
}

/// The first `:method` of a section: its length, and its bytes unless there was
/// no room for them.
#[derive(Clone, Copy)]
pub(crate) struct FirstMethod<'a> {
    pub(crate) len: usize,
    pub(crate) bytes: Option<&'a [u8]>,
}

/// A pseudo-field whose length is known also if there was no room for it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Measured {
    Path,
    Authority,
    Protocol,
}

/// What is remembered of the fields that were not stored: the first `:method`, and
/// the length of the first of each that is [`Measured`].
#[derive(Clone, Copy)]
struct Lost {
    method: Option<LostMethod>,
    path: Option<usize>,
    authority: Option<usize>,
    protocol: Option<usize>,
}

impl Lost {
    const NOTHING: Self = Self {
        method: None,
        path: None,
        authority: None,
        protocol: None,
    };
}

#[derive(Clone, Default)]
pub(super) struct Summary(Option<Lost>);

impl Summary {
    pub(super) const fn empty() -> Self {
        Self(None)
    }
    pub(super) fn request() -> Self {
        Self(Some(Lost::NOTHING))
    }
    pub(super) fn name_room(&self) -> usize {
        if self.0.is_some() { NAME_ROOM } else { 0 }
    }
    pub(super) fn value_room(&self, name: &[u8]) -> usize {
        if self.0.is_some() && name == b":method" {
            METHOD_ROOM
        } else {
            0
        }
    }
    /// Looks at a field that is not to be stored. The name is `None` if it is
    /// longer than any this side knows. Of a `value` of `len` bytes the end can be
    /// missing, but not of a `:method` that is no longer than [`METHOD_ROOM`].
    pub(super) fn lose(&mut self, name: Option<&[u8]>, value: &[u8], len: usize) {
        let Some(lost) = &mut self.0 else { return };
        let first = match name {
            Some(b":path") => &mut lost.path,
            Some(b":authority") => &mut lost.authority,
            Some(b":protocol") => &mut lost.protocol,
            Some(b":method") if lost.method.is_none() => {
                let mut bytes = [0; METHOD_ROOM];
                for (to, from) in bytes.iter_mut().zip(value) {
                    *to = *from;
                }
                lost.method = Some(LostMethod { len, bytes });
                return;
            }
            _ => return,
        };
        let _ = first.get_or_insert(len);
    }
}
impl HeaderList {
    fn first_stored(&self, name: &str) -> Option<&[u8]> {
        self.stored_prefix()
            .find(|f| f.name == name.as_bytes())
            .map(|f| f.value)
    }
    /// The length of the first value of `which`, also if there was no room for it.
    /// That tells a target that is too long from headers that are.
    pub(crate) fn len_of(&self, which: Measured) -> Option<usize> {
        let summary = self.summary.0.unwrap_or(Lost::NOTHING);
        let (name, lost) = match which {
            Measured::Path => (":path", summary.path),
            Measured::Authority => (":authority", summary.authority),
            Measured::Protocol => (":protocol", summary.protocol),
        };
        self.first_stored(name).map(<[u8]>::len).or(lost)
    }

    /// The first `:method`, also if there was no room for it: what may be answered
    /// depends on it.
    pub(crate) fn method(&self) -> Option<FirstMethod<'_>> {
        let stored = self.first_stored(":method").map(|bytes| FirstMethod {
            len: bytes.len(),
            bytes: Some(bytes),
        });
        stored.or_else(|| {
            self.summary
                .0
                .as_ref()?
                .method
                .as_ref()
                .map(|lost| FirstMethod {
                    len: lost.len,
                    bytes: lost.bytes.get(..lost.len),
                })
        })
    }
}
