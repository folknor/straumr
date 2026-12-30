//! The request borrows what the caller holds. Only the receipt outlives admission.
use super::*;

pub(super) struct Prepared<'a> {
    call: Call<'a, Answer>,
    receipt: Mutation,
}

impl<'a> Prepared<'a> {
    fn new<R>(call: Call<'a, R>, receipt: Mutation) -> Self {
        Self {
            call: call.erase(),
            receipt,
        }
    }

    pub(super) fn call(&self) -> Call<'a, Answer> {
        self.call
    }
    pub(super) fn receipt(self) -> Mutation {
        self.receipt
    }

    pub(super) fn open(path: &'a RemotePath, options: OpenOptions, attrs: &'a AttrPatch) -> Self {
        Self::new(
            calls::open(path, options, attrs),
            Mutation::Open {
                path: path.clone(),
                options,
                attrs: Box::new(attrs.clone()),
            },
        )
    }

    pub(super) fn set_stat(path: &'a RemotePath, attrs: &'a AttrPatch) -> Self {
        Self::new(
            calls::set_stat(path, attrs),
            Mutation::SetAttrs {
                path: path.clone(),
                attrs: Box::new(attrs.clone()),
            },
        )
    }

    pub(super) fn fset_stat(path: &RemotePath, handle: &'a Handle, attrs: &'a AttrPatch) -> Self {
        Self::new(
            calls::fset_stat(handle, attrs),
            Mutation::SetFileAttrs {
                path: path.clone(),
                attrs: Box::new(attrs.clone()),
            },
        )
    }

    pub(super) fn fsync(path: &RemotePath, handle: &'a Handle) -> Self {
        Self::new(
            calls::fsync(handle),
            Mutation::SyncFile { path: path.clone() },
        )
    }

    pub(super) fn close(path: &RemotePath, handle: &'a Handle) -> Self {
        Self::new(
            calls::close(handle),
            Mutation::CloseFile { path: path.clone() },
        )
    }

    pub(super) fn remove(path: &'a RemotePath) -> Self {
        Self::new(
            calls::remove(path),
            Mutation::RemoveFile { path: path.clone() },
        )
    }

    pub(super) fn rmdir(path: &'a RemotePath) -> Self {
        Self::new(
            calls::rmdir(path),
            Mutation::RemoveDir { path: path.clone() },
        )
    }

    pub(super) fn mkdir(path: &'a RemotePath, attrs: &'a AttrPatch) -> Self {
        Self::new(
            calls::mkdir(path, attrs),
            Mutation::CreateDir {
                path: path.clone(),
                mode: attrs.permissions,
            },
        )
    }

    pub(super) fn rename(paths: PathPair<'a>) -> Self {
        Self::new(
            calls::rename(paths),
            Mutation::Rename {
                from: paths.from.clone(),
                to: paths.to.clone(),
            },
        )
    }

    pub(super) fn posix_rename(paths: PathPair<'a>) -> Self {
        Self::new(
            calls::posix_rename(paths),
            Mutation::PosixRename {
                from: paths.from.clone(),
                to: paths.to.clone(),
            },
        )
    }

    pub(super) fn hard_link(paths: PathPair<'a>) -> Self {
        Self::new(
            calls::hard_link(paths),
            Mutation::HardLink {
                from: paths.from.clone(),
                to: paths.to.clone(),
            },
        )
    }

    pub(super) fn symlink(target: &'a SymlinkTarget, link: &'a RemotePath) -> Self {
        Self::new(
            calls::symlink(target, link),
            Mutation::Symlink {
                target: target.clone(),
                link: link.clone(),
            },
        )
    }

    pub(super) fn write(
        file: &'a RemoteFile,
        offset: crate::Offset,
        length: crate::ByteCount,
        chunk: &'a [u8],
    ) -> Self {
        let placement = if file.options.appends() {
            crate::Placement::Append
        } else {
            crate::Placement::At(offset)
        };
        Self::new(
            calls::write(&file.handle, offset, chunk),
            Mutation::Write {
                path: file.path.clone(),
                placement,
                progress: crate::WriteProgress::first(
                    length,
                    crate::Submitted::new(chunk.len() as u64),
                ),
            },
        )
    }
}

#[test]
fn copying_metadata_requires_an_explicit_resize() {
    let path = RemotePath::new("x").unwrap();
    let attrs = AttrPatch::from(Attrs {
        file_type: Some(crate::FileType::Directory),
        size: Some(crate::ByteCount::new(7)),
        ..Attrs::default()
    });
    assert_eq!(attrs, AttrPatch::default());
    let attrs = AttrPatch::with_size(crate::ByteCount::new(7));
    for prepared in [
        Prepared::open(&path, OpenOptions::write().truncate(), &attrs),
        Prepared::set_stat(&path, &attrs),
    ] {
        match prepared.receipt() {
            Mutation::Open { attrs, .. } | Mutation::SetAttrs { attrs, .. } => {
                assert_eq!(*attrs, AttrPatch::with_size(crate::ByteCount::new(7)));
            }
            other => panic!("{other:?}"),
        }
    }
}
