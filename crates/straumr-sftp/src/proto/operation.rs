//! The operation table supplies the session constructors, checked result
//! projection, effect, receipt, header and display name of each request.
//! A receipt row lists any extra context before the fields. The write
//! window supplies its own context for the logical range of a split write.
use super::{Extension, Request, kinds};

macro_rules! operations {
    ($emit:ident) => { $emit! {
        /// Build the open operation.
        fn open<'a>(path: &'a RemotePath, options: OpenOptions, attrs: &'a AttrPatch) -> Call<'a, FileHandle, Changes>;
            Open { path, options, attrs } => File, "open", Standard(OPEN);
            receipt Open () { path: path.clone(), options, attrs: Box::new(attrs.clone()) };

        /// Build the close operation.
        fn close<'a>(handle: &'a BoundHandle) -> Call<'a, (), Changes>;
            Close { handle } => Status, "close", Standard(CLOSE);
            receipt CloseFile (path: &RemotePath) { path: path.clone() };

        /// Read a nonempty chunk. EOF yields `None`.
        fn read<'a>(handle: &'a FileHandle, offset: crate::Offset, len: crate::ReadLength) -> Call<'a, Option<Vec<u8>>, Reads>;
            Read { handle, offset, len } => Data, "read", Standard(READ);

        /// Build the write operation.
        fn write<'a>(handle: &'a FileHandle, offset: crate::Offset, data: &'a [u8]) -> Call<'a, (), Writes>;
            Write { handle, offset, data } => Status, "write", Standard(WRITE);
            receipt Write () {};

        /// Build the lstat operation.
        fn lstat<'a>(path: &'a RemotePath) -> Call<'a, Attrs, Reads>;
            Lstat { path } => Attrs, "lstat", Standard(LSTAT);

        /// Build the fstat operation.
        fn fstat<'a>(handle: &'a BoundHandle) -> Call<'a, Attrs, Reads>;
            Fstat { handle } => Attrs, "fstat", Standard(FSTAT);

        /// Build the set stat operation.
        fn set_stat<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, (), Changes>;
            SetStat { path, attrs } => Status, "setstat", Standard(SETSTAT);
            receipt SetAttrs () { path: path.clone(), attrs: Box::new(attrs.clone()) };

        /// Build the fset stat operation.
        fn fset_stat<'a>(handle: &'a BoundHandle, attrs: &'a AttrPatch) -> Call<'a, (), Changes>;
            FsetStat { handle, attrs } => Status, "fsetstat", Standard(FSETSTAT);
            receipt SetFileAttrs (path: &RemotePath) { path: path.clone(), attrs: Box::new(attrs.clone()) };

        /// Build the open dir operation.
        fn open_dir<'a>(path: &'a RemotePath) -> Call<'a, DirHandle, Reads>;
            OpenDir { path } => Directory, "opendir", Standard(OPENDIR);

        /// Read a batch. EOF and an empty batch both yield `None`.
        fn read_dir<'a>(handle: &'a DirHandle) -> Call<'a, Option<Vec<Name>>, Reads>;
            ReadDir { handle } => Name, "readdir", Standard(READDIR);

        /// Build the remove operation.
        fn remove<'a>(path: &'a RemotePath) -> Call<'a, (), Changes>;
            Remove { path } => Status, "remove", Standard(REMOVE);
            receipt RemoveFile () { path: path.clone() };

        /// Build the mkdir operation.
        fn mkdir<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, (), Changes>;
            Mkdir { path, attrs } => Status, "mkdir", Standard(MKDIR);
            receipt CreateDir () { path: path.clone(), mode: attrs.permissions };

        /// Build the rmdir operation.
        fn rmdir<'a>(path: &'a RemotePath) -> Call<'a, (), Changes>;
            Rmdir { path } => Status, "rmdir", Standard(RMDIR);
            receipt RemoveDir () { path: path.clone() };

        /// Build the real path operation.
        fn real_path<'a>(path: &'a RemotePath) -> Call<'a, RemotePath, Reads>;
            RealPath { path } => RealPath, "realpath", Standard(REALPATH);

        /// Build the stat operation.
        fn stat<'a>(path: &'a RemotePath) -> Call<'a, Attrs, Reads>;
            Stat { path } => Attrs, "stat", Standard(STAT);

        /// Build the rename operation.
        fn rename<'a>(paths: PathPair<'a>) -> Call<'a, (), Changes>;
            Rename(paths) => Status, "rename", Standard(RENAME);
            receipt Rename () { from: paths.from.clone(), to: paths.to.clone() };

        /// Build the read link operation.
        fn read_link<'a>(path: &'a RemotePath) -> Call<'a, SymlinkTarget, Reads>;
            ReadLink { path } => ReadLink, "readlink", Standard(READLINK);

        /// Build the symlink operation.
        fn symlink<'a>(target: &'a SymlinkTarget, link: &'a RemotePath) -> Call<'a, (), Changes>;
            Symlink { target, link } => Status, "symlink", Standard(SYMLINK);
            receipt Symlink () { target: target.clone(), link: link.clone() };

        /// Build the posix rename operation.
        fn posix_rename<'a>(paths: PathPair<'a>) -> Call<'a, (), Changes>;
            PosixRename(paths) => Status, "posix-rename", Extension(POSIX_RENAME);
            receipt PosixRename () { from: paths.from.clone(), to: paths.to.clone() };

        /// Build the fsync operation.
        fn fsync<'a>(handle: &'a FileHandle) -> Call<'a, (), Changes>;
            Fsync { handle } => Status, "fsync", Extension(FSYNC);
            receipt SyncFile (path: &RemotePath) { path: path.clone() };

        /// Build the stat vfs operation.
        fn stat_vfs<'a>(path: &'a RemotePath) -> Call<'a, StatVfs, Reads>;
            StatVfs { path } => StatVfs, "statvfs", Extension(STATVFS);

        /// Build the hard link operation.
        fn hard_link<'a>(paths: PathPair<'a>) -> Call<'a, (), Changes>;
            HardLink(paths) => Status, "hardlink", Extension(HARDLINK);
            receipt HardLink () { from: paths.from.clone(), to: paths.to.clone() };

        /// Build the limits operation.
        fn limits() -> Call<'static, Limits, Reads>;
            Limits {} => Limits, "limits", Extension(LIMITS);
    }};
}
pub(crate) use operations;

pub(super) enum Header {
    Standard(u8),
    Extension(Extension),
}

macro_rules! describe {
    ($(
        #[$doc:meta]
        fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
        -> Call<$lt:lifetime, $result:ty, $effect:ident>;
            $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
            $(receipt $receipt:ident $context:tt $init:tt;)?
    )*) => {
        /// A request to the server.
        #[derive(Debug,Clone,Copy,PartialEq,Eq,Hash)]
        #[non_exhaustive]
        pub enum Op { $(#[$doc] $variant,)* }
        impl std::fmt::Display for Op {
            fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
                f.write_str(match self { $(Self::$variant=>$label,)* })
            }
        }
        impl Request<'_> {
            /// The operation reported when the server refuses this request.
            pub fn operation(&self)->Op {
                match self { $(Self::$variant{..}=>Op::$variant,)* }
            }
        }
        impl crate::Mutation {
            /// Operation that issued this receipt.
            pub fn operation(&self) -> Op {
                match self { $( $(Self::$receipt { .. } => Op::$variant,)? )* }
            }
        }
        impl Op {
            /// Every supported request, including the OpenSSH extensions.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];
            /// Whether this operation may require a mutation receipt.
            pub fn may_change(self) -> bool {
                match self { $(Self::$variant => describe!(@effect $effect),)* }
            }
            pub(super) fn header(self)->Header {
                match self { $(Self::$variant=>describe!(@header $header($tag)),)* }
            }
        }
    };
    (@effect Reads) => {false};
    (@effect Changes) => {true};
    (@effect Writes) => {true};
    (@header Standard($tag:ident))=>{Header::Standard(kinds::$tag)};
    (@header Extension($tag:ident))=>{Header::Extension(Extension::$tag)};
}
operations!(describe);
