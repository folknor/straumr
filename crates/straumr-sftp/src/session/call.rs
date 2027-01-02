//! Typed requests. A reply fits one of them or ends the session.

use super::{Answer, BoundHandle, DirHandle, FileHandle};
use crate::model::{AttrPatch, Attrs, Limits, ReadLength, RequestId, StatVfs};
use crate::proto::{Extension, Name, Request, RequestTooLong};

/// A request with no mutation receipt.
#[derive(Debug)]
pub enum Reads {}
/// A request accounted for by the change ledger.
#[derive(Debug)]
pub enum Changes {}
/// A write accounted for by the ledger or an upload checkpoint.
#[derive(Debug)]
pub enum Writes {}

/// A request paired with its successful reply and accounting requirement.
/// Erasing the reply type preserves the effect.
///
/// ```compile_fail,E0308
/// use straumr_sftp::{RemotePath,session::{Call,calls}};
/// fn read_only(_:Call<'_,()>){}
/// read_only(calls::remove(&RemotePath::new("p").unwrap()));
/// ```
/// ```compile_fail,E0308
/// use straumr_sftp::{Offset, ReadLength, session::{DirHandle, calls}};
/// fn read(dir:&DirHandle){calls::read(dir,Offset::new(0),ReadLength::new(1));}
/// ```
/// ```compile_fail,E0308
/// use straumr_sftp::session::{FileHandle, calls};
/// fn list(file:&FileHandle){calls::read_dir(file);}
/// ```
/// ```compile_fail,E0308
/// use straumr_sftp::{proto::RawHandle,session::calls};
/// fn close(raw:&RawHandle){calls::close(raw);}
/// ```
#[derive(Debug)]
pub struct Call<'a, R, E = Reads> {
    effect: std::marker::PhantomData<E>,
    pub(super) owner: Option<&'a BoundHandle>,
    pub(super) request: Request<'a>,
    pub(super) expect: Expect,
    pub(super) project: fn(Answer) -> Option<R>,
}

impl<R, E> Copy for Call<'_, R, E> {}
impl<R, E> Clone for Call<'_, R, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, R, E> Call<'a, R, E> {
    /// Whether the request fits a packet of at most `limit` bytes.
    pub(crate) fn check_size(&self, limit: usize) -> Result<(), RequestTooLong> {
        self.request
            .encode_bounded(RequestId::default(), &mut Vec::new(), limit)
    }

    /// Erase the result type for collections of different operations.
    pub fn erase(self) -> Call<'a, Answer, E> {
        Call {
            effect: std::marker::PhantomData,
            owner: self.owner,
            request: self.request,
            expect: self.expect,
            project: Some,
        }
    }

    /// The advertised extension needed by this call, if any.
    pub fn extension(&self) -> Option<Extension> {
        self.request.extension()
    }
}

impl<'a> Call<'a, (), Writes> {
    pub(crate) fn ledger(self) -> Call<'a, (), Changes> {
        Call {
            effect: std::marker::PhantomData,
            request: self.request,
            owner: self.owner,
            expect: self.expect,
            project: self.project,
        }
    }
}
pub mod calls {
    //! Constructors for typed session requests.
    use super::*;
    use crate::model::{OpenOptions, PathPair, RemotePath, SymlinkTarget};
    // The same kind selects both the wire check and the successful projection.
    // Only Read carries a bound, taken from the argument encoded in that request.
    macro_rules! typed {
        (Read { $handle:ident, $offset:ident, $len:ident }) => {
            typed!(@make Request::Read { $handle, $offset, $len }, Data($len))
        };
        ($request:expr, Status) => {
            Call {
                effect: std::marker::PhantomData,
                owner: None,
                request: $request,
                expect: Expect::Status,
                project: |answer| match answer {
                    Answer::Done => Some(()),
                    _ => None,
                },
            }
        };
        ($request:expr, $kind:ident) => { typed!(@make $request, $kind) };
        (@make $request:expr, $kind:ident $(($bound:ident))?) => {
            Call {
                effect: std::marker::PhantomData,
                owner: None,
                request: $request,
                expect: Expect::$kind $(($bound))?,
                project: |answer| match answer {
                    Answer::$kind(value) => Some(value),
                    _ => None,
                },
            }
        };
    }

    macro_rules! define_calls {
        ($(
            #[$doc:meta]
            fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
            -> Call<$lt:lifetime, $result:ty, $effect:ident>;
            $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
            $(receipt $receipt:ident $context:tt $init:tt;)?
        )*) => {$(
            #[$doc]
            pub fn $name $(<$lifetime>)? ($($arg: $ty),*) -> Call<$lt,$result,$effect> {
                define_calls!(@bind $variant $fields => $kind)
            }
        )*};
        // A bound argument cannot be passed straight to the wire codec.
        // Borrow the bytes and the authority together, before erasing the kind.
        (@bind $variant:ident { $h:ident $(,$rest:ident)* } => $kind:ident) => {
            define_calls!(@first $h, $h, $variant, {$($rest),*}, $kind)
        };
        (@first handle, $h:ident, $variant:ident, {$($rest:ident),*}, $kind:ident) => {{
            let bound: &BoundHandle = $h;
            let $h = &bound.0;
            let mut call = define_calls!(@call $variant {$h $(,$rest)*} => $kind);
            call.owner = Some(bound);
            call
        }};
        (@first $first:ident, $h:ident, $variant:ident, {$($rest:ident),*}, $kind:ident) => {
            define_calls!(@call $variant {$h $(,$rest)*} => $kind)
        };
        (@bind $variant:ident $fields:tt => $kind:ident) => {
            define_calls!(@call $variant $fields => $kind)
        };
        (@call Read $fields:tt => Data) => { typed!(Read $fields) };
        (@call Read $fields:tt => $kind:ident) => { compile_error!("Read requires bounded data") };
        (@call $variant:ident $fields:tt => $kind:ident) => {
            typed!(Request::$variant $fields, $kind)
        };
    }

    crate::proto::operations!(define_calls);
    /// Open for reading without creation or truncation.
    pub fn open_read<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, FileHandle> {
        typed!(
            Request::Open {
                path,
                options: OpenOptions::read(),
                attrs
            },
            File
        )
    }
}
/// The reply a request may get, besides a status that reports a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expect {
    Status,
    File,
    Directory,
    Data(ReadLength),
    Name,
    RealPath,
    ReadLink,
    Attrs,
    StatVfs,
    Limits,
}
