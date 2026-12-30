//! The operation table supplies the session constructors, checked result
//! projection and the header and display name of each protocol request.
use super::{Extension, Request, kinds};

macro_rules! operations {
    ($emit:ident) => { $emit! {
        /// Build the open operation.
        fn open<'a>(path: &'a RemotePath, options: OpenOptions, attrs: &'a AttrPatch) -> Call<'a, Handle>;
            Open { path, options, attrs } => Handle, "open", Standard(OPEN);

        /// Build the close operation.
        fn close<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Close { handle } => Status, "close", Standard(CLOSE);

        /// Read a nonempty chunk. EOF yields `None`.
        fn read<'a>(handle: &'a Handle, offset: crate::Offset, len: crate::ReadLength) -> Call<'a, Option<Vec<u8>>>;
            Read { handle, offset, len } => Data, "read", Standard(READ);

        /// Build the write operation.
        fn write<'a>(handle: &'a Handle, offset: crate::Offset, data: &'a [u8]) -> Call<'a, ()>;
            Write { handle, offset, data } => Status, "write", Standard(WRITE);

        /// Build the lstat operation.
        fn lstat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Lstat { path } => Attrs, "lstat", Standard(LSTAT);

        /// Build the fstat operation.
        fn fstat<'a>(handle: &'a Handle) -> Call<'a, Attrs>;
            Fstat { handle } => Attrs, "fstat", Standard(FSTAT);

        /// Build the set stat operation.
        fn set_stat<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, ()>;
            SetStat { path, attrs } => Status, "setstat", Standard(SETSTAT);

        /// Build the fset stat operation.
        fn fset_stat<'a>(handle: &'a Handle, attrs: &'a AttrPatch) -> Call<'a, ()>;
            FsetStat { handle, attrs } => Status, "fsetstat", Standard(FSETSTAT);

        /// Build the open dir operation.
        fn open_dir<'a>(path: &'a RemotePath) -> Call<'a, Handle>;
            OpenDir { path } => Handle, "opendir", Standard(OPENDIR);

        /// Read a batch. EOF and an empty batch both yield `None`.
        fn read_dir<'a>(handle: &'a Handle) -> Call<'a, Option<Vec<Name>>>;
            ReadDir { handle } => Name, "readdir", Standard(READDIR);

        /// Build the remove operation.
        fn remove<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Remove { path } => Status, "remove", Standard(REMOVE);

        /// Build the mkdir operation.
        fn mkdir<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, ()>;
            Mkdir { path, attrs } => Status, "mkdir", Standard(MKDIR);

        /// Build the rmdir operation.
        fn rmdir<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Rmdir { path } => Status, "rmdir", Standard(RMDIR);

        /// Build the real path operation.
        fn real_path<'a>(path: &'a RemotePath) -> Call<'a, RemotePath>;
            RealPath { path } => RealPath, "realpath", Standard(REALPATH);

        /// Build the stat operation.
        fn stat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Stat { path } => Attrs, "stat", Standard(STAT);

        /// Build the rename operation.
        fn rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            Rename(paths) => Status, "rename", Standard(RENAME);

        /// Build the read link operation.
        fn read_link<'a>(path: &'a RemotePath) -> Call<'a, SymlinkTarget>;
            ReadLink { path } => ReadLink, "readlink", Standard(READLINK);

        /// Build the symlink operation.
        fn symlink<'a>(target: &'a SymlinkTarget, link: &'a RemotePath) -> Call<'a, ()>;
            Symlink { target, link } => Status, "symlink", Standard(SYMLINK);

        /// Build the posix rename operation.
        fn posix_rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            PosixRename(paths) => Status, "posix-rename", Extension(POSIX_RENAME);

        /// Build the fsync operation.
        fn fsync<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Fsync { handle } => Status, "fsync", Extension(FSYNC);

        /// Build the stat vfs operation.
        fn stat_vfs<'a>(path: &'a RemotePath) -> Call<'a, StatVfs>;
            StatVfs { path } => StatVfs, "statvfs", Extension(STATVFS);

        /// Build the hard link operation.
        fn hard_link<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            HardLink(paths) => Status, "hardlink", Extension(HARDLINK);

        /// Build the limits operation.
        fn limits() -> Call<'static, Limits>;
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
        -> $call:ty; $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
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
        impl Op {
            /// Every supported request, including the OpenSSH extensions.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];
            pub(super) fn header(self)->Header {
                match self { $(Self::$variant=>describe!(@header $header($tag)),)* }
            }
        }
    };
    (@header Standard($tag:ident))=>{Header::Standard(kinds::$tag)};
    (@header Extension($tag:ident))=>{Header::Extension(Extension::$tag)};
}
operations!(describe);
