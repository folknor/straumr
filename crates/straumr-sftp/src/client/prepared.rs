//! The request borrows what the caller holds. Only the receipt outlives admission.
use super::*;

pub(crate) struct Prepared<'a> {
    call: Call<'a, Answer, crate::session::Changes>,
    receipt: Mutation,
}

use crate::session::BoundHandle;

// A change row must supply its receipt. Generate the call and the receipt from
// the same arguments. A write additionally needs the whole logical range.
macro_rules! prepare {
    ($(
        #[$doc:meta]
        fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
        -> Call<$lt:lifetime, $result:ty, $effect:ident>;
        $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
        $(receipt $receipt:ident $context:tt $init:tt;)?
    )*) => {$(
        prepare!(@row $effect $name ($($arg:$ty),*) $($receipt $context $init)?);
    )*};
    (@row Reads $name:ident $args:tt) => {};
    (@row Writes write $args:tt Write () {}) => {};
    (@row Changes $name:ident ($($arg:ident:$ty:ty),*) $receipt:ident ($($extra:ident:$ety:ty),*) $init:tt) => {
        pub(crate) fn $name($($extra:$ety,)* $($arg:$ty),*) -> Self {
            Self {
                call: calls::$name($($arg),*).erase(),
                receipt: Mutation::$receipt $init,
            }
        }
    };
}

impl<'a> Prepared<'a> {
    pub(crate) fn call(&self) -> Call<'a, Answer, crate::session::Changes> {
        self.call
    }
    pub(crate) fn receipt(self) -> Mutation {
        self.receipt
    }

    crate::proto::operations!(prepare);

    pub(crate) fn write(
        file: &'a RemoteFile,
        offset: crate::model::Offset,
        length: crate::model::ByteCount,
        chunk: &'a [u8],
    ) -> Self {
        let placement = if file.options.appends() {
            crate::client::Placement::Append
        } else {
            crate::client::Placement::At(offset)
        };
        Self {
            call: calls::write(&file.handle, offset, chunk).ledger().erase(),
            receipt: Mutation::Write {
                path: file.path.clone(),
                placement,
                progress: crate::client::WriteProgress::first(
                    length,
                    crate::model::Submitted::new(chunk.len() as u64),
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copying_metadata_requires_an_explicit_resize() {
        let path = RemotePath::new("x").unwrap();
        let attrs = AttrPatch::from(Attrs {
            file_type: Some(crate::model::FileType::Directory),
            size: Some(crate::model::ByteCount::new(7)),
            ..Attrs::default()
        });
        assert_eq!(attrs, AttrPatch::default());
        let attrs = AttrPatch::with_size(crate::model::ByteCount::new(7));
        for prepared in [
            Prepared::open(&path, OpenOptions::write().truncate(), &attrs),
            Prepared::set_stat(&path, &attrs),
        ] {
            match prepared.receipt() {
                Mutation::Open { attrs, .. } | Mutation::SetAttrs { attrs, .. } => {
                    assert_eq!(
                        *attrs,
                        AttrPatch::with_size(crate::model::ByteCount::new(7))
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
