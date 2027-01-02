//! What was asked of the server that changes something, and what became of it.
//!
//! Every such request has one entry in [`Changes`] from the moment it is queued.
//! The entry stays until the call that asked has returned, so a call that is
//! dropped at any await leaves it behind. Two kinds of change have no entry of
//! interest here: the data of an upload, whose checkpoint is the account of it,
//! and the steps of an atomic upload, which keeps its own.
//!
//! The close of a file that was dropped has an entry too, though no call asked
//! for it. That goes as soon as there is nothing to tell: dropping files is
//! ordinary, and those closed well must not crowd out what somebody waits for.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, OnceLock};

mod atomic;
use super::Managed;
use crate::client::InterruptedUpload;
use crate::client::Prepared;
use crate::client::Result;
use crate::limits::MOST_KEPT;
use crate::model::StatusCode;
use crate::model::{AttrPatch, Mode, OpenOptions};
use crate::model::{RemotePath, SymlinkTarget};
use crate::proto::{Op, Status};
use crate::session::Delivery;
use crate::session::FileHandle;
use crate::session::{Answer, Ticket};
use crate::text::ForeignText;
use atomic::Upload;

/// Only this ledger may admit changes on a managed session.
pub(crate) struct Ledger(());

/// Where a positional write places its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The server chooses the end of the file.
    Append,
    /// The first byte offset.
    At(crate::model::Offset),
}

/// Ordered byte counts for a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteProgress {
    length: crate::model::ByteCount,
    submitted: crate::model::Submitted,
    confirmed: crate::model::Confirmed,
}

impl WriteProgress {
    pub(crate) fn first(
        length: crate::model::ByteCount,
        submitted: crate::model::Submitted,
    ) -> Self {
        assert!(submitted.get() <= length.get());
        Self {
            length,
            submitted,
            confirmed: crate::model::Confirmed::new(0),
        }
    }

    /// Total bytes requested by the caller.
    pub fn length(self) -> crate::model::ByteCount {
        self.length
    }
    /// Bytes that may have reached the server.
    pub fn submitted(self) -> crate::model::Submitted {
        self.submitted
    }
    /// Contiguous bytes acknowledged by the server.
    pub fn confirmed(self) -> crate::model::Confirmed {
        self.confirmed
    }
}

/// A change that the server was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mutation {
    /// Open a file and create or empty it.
    Open {
        /// The file.
        path: RemotePath,
        /// Among others, whether it had to be new.
        options: OpenOptions,
        /// The attributes for a file this creates.
        attrs: Box<AttrPatch>,
    },
    /// Write to an open file with `write_at`.
    Write {
        /// The path the file was opened by.
        path: RemotePath,
        /// Where the write starts.
        placement: Placement,
        /// The requested, submitted and acknowledged lengths.
        progress: WriteProgress,
    },
    /// Set attributes by path.
    SetAttrs {
        /// The file.
        path: RemotePath,
        /// The attributes to set.
        attrs: Box<AttrPatch>,
    },
    /// Set attributes of an open file.
    SetFileAttrs {
        /// The path the file was opened by.
        path: RemotePath,
        /// The attributes to set.
        attrs: Box<AttrPatch>,
    },
    /// Flush an open file to storage.
    SyncFile {
        /// The path the file was opened by.
        path: RemotePath,
    },
    /// Close a file that was opened for writing. Some servers store the last
    /// of the data only then.
    CloseFile {
        /// The path the file was opened by.
        path: RemotePath,
    },
    /// Remove a file.
    RemoveFile {
        /// The file.
        path: RemotePath,
    },
    /// Remove an empty directory.
    RemoveDir {
        /// The directory.
        path: RemotePath,
    },
    /// Create a directory.
    CreateDir {
        /// The directory.
        path: RemotePath,
        /// The permission bits asked for.
        mode: Option<Mode>,
    },
    /// The protocol's ordinary rename.
    Rename {
        /// The old name.
        from: RemotePath,
        /// The new name.
        to: RemotePath,
    },
    /// Rename with replacement.
    PosixRename {
        /// The old name.
        from: RemotePath,
        /// The new name.
        to: RemotePath,
    },
    /// Create a hard link.
    HardLink {
        /// The name there is.
        from: RemotePath,
        /// The name to make.
        to: RemotePath,
    },
    /// Create a symbolic link.
    Symlink {
        /// What it holds.
        target: SymlinkTarget,
        /// The link to make.
        link: RemotePath,
    },
}

enum Operand<'a> {
    Path(&'a RemotePath),
    Target(&'a SymlinkTarget),
}
impl fmt::Display for Operand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => path.fmt(f),
            Self::Target(target) => target.fmt(f),
        }
    }
}
impl Mutation {
    fn second(&self) -> Option<Operand<'_>> {
        match self {
            Self::Rename { to, .. } | Self::PosixRename { to, .. } | Self::HardLink { to, .. } => {
                Some(Operand::Path(to))
            }
            Self::Symlink { target, .. } => Some(Operand::Target(target)),
            Self::Open { .. }
            | Self::Write { .. }
            | Self::SetAttrs { .. }
            | Self::SetFileAttrs { .. }
            | Self::SyncFile { .. }
            | Self::CloseFile { .. }
            | Self::RemoveFile { .. }
            | Self::RemoveDir { .. }
            | Self::CreateDir { .. } => None,
        }
    }

    /// The source of a rename or hard link, the link name for a symbolic link,
    /// and the affected path otherwise. For a refused atomic publication,
    /// [`Error::Status`](crate::Error::Status) names the destination instead.
    pub fn path(&self) -> &RemotePath {
        match self {
            Self::Open { path, .. }
            | Self::Write { path, .. }
            | Self::SetAttrs { path, .. }
            | Self::SetFileAttrs { path, .. }
            | Self::SyncFile { path }
            | Self::CloseFile { path }
            | Self::RemoveFile { path }
            | Self::RemoveDir { path }
            | Self::CreateDir { path, .. }
            | Self::Rename { from: path, .. }
            | Self::PosixRename { from: path, .. }
            | Self::HardLink { from: path, .. }
            | Self::Symlink { link: path, .. } => path,
        }
    }
}

macro_rules! operation_of_receipts {
    ($(
        #[$doc:meta]
        fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
        -> Call<$lt:lifetime, $result:ty, $effect:ident>;
            $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
            $(receipt $receipt:ident $context:tt $init:tt;)?
    )*) => {
        impl Mutation {
            /// Operation that issued this receipt.
            pub fn operation(&self) -> Op {
                match self { $( $(Self::$receipt { .. } => Op::$variant,)? )* }
            }
        }
    };
}
crate::proto::operations!(operation_of_receipts);

impl fmt::Display for Mutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.operation(), self.path())?;
        if let Some(second) = self.second() {
            return write!(f, " to {second}");
        }
        match self {
            Self::Write { progress, .. } => write!(
                f,
                " ({} of {} bytes confirmed)",
                progress.confirmed, progress.length
            ),
            _ => Ok(()),
        }
    }
}

/// What became of a change whose call was dropped, or of the close of a file that
/// was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The server says that it made the change.
    Done,
    /// The call was dropped in the middle of a write. What
    /// [`Mutation::Write`] calls confirmed is written. The rest was never sent
    /// in full.
    Stopped,
    /// The server refused. Of a write, what was confirmed before is written, and
    /// part of what was submitted after it can be.
    Refused {
        /// The server's outcome code.
        code: StatusCode,
        /// The server's text.
        message: ForeignText,
    },
    /// The session ended before the request was sent in full, so the server
    /// cannot have acted on it.
    NotSent,
    /// The server has not answered. If the session has ended it never will, and
    /// nobody here can tell whether the change was made.
    Unknown,
}

/// A change whose call was dropped after the server was asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedChange {
    /// Tells apart changes of one session that look the same. A later one has a
    /// higher number.
    pub id: crate::model::ChangeId,
    /// What was asked for. Dropping a file asks for [`Mutation::CloseFile`].
    change: Mutation,
    /// What became of it.
    outcome: Outcome,
}

impl DroppedChange {
    /// What was asked for, including the confirmed prefix of a write.
    pub fn change(&self) -> &Mutation {
        &self.change
    }

    /// What became of this change. Only an incomplete write can be stopped.
    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    /// Take the outcome without retaining the request.
    pub fn into_outcome(self) -> Outcome {
        self.outcome
    }

    pub(crate) fn is_done(&self) -> bool {
        self.outcome == Outcome::Done
    }
}

/// What dropped calls have left behind.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedChanges {
    /// Single changes, the oldest first.
    pub changes: Vec<DroppedChange>,
    /// Atomic uploads, the oldest first. Their opening change numbers tell them apart.
    pub uploads: Vec<InterruptedUpload>,
    /// Records omitted since the previous collection. Final changes and atomic
    /// uploads each have a budget of 1,024 records and 8 MiB of accounted
    /// storage. Failed and uncertain outcomes take priority over successes
    /// and fully cleaned up uploads.
    pub forgotten: crate::model::Forgotten,
}

#[derive(Clone, Copy)]
pub(crate) struct DroppedCounts {
    changes: usize,
    uploads: usize,
    forgotten: crate::model::Forgotten,
}
impl DroppedChanges {
    pub(crate) fn counts(&self) -> DroppedCounts {
        DroppedCounts {
            changes: self.changes.len(),
            uploads: self.uploads.len(),
            forgotten: self.forgotten,
        }
    }
}
impl fmt::Debug for DroppedChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.counts().fmt(f)
    }
}
impl fmt::Debug for DroppedCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DroppedChanges")
            .field("changes_omitted", &self.changes)
            .field("uploads_omitted", &self.uploads)
            .field("forgotten", &self.forgotten)
            .finish()
    }
}

impl DroppedChanges {
    /// Whether somebody has to know. An upload that was dropped and cleaned up
    /// has left everything as it was.
    pub(crate) fn matters(&self) -> bool {
        self.forgotten.get() != 0
            || self.changes.iter().any(|change| !change.is_done())
            || self.uploads.iter().any(|upload| !upload.is_settled())
    }
}

/// What a request of ours came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fate {
    Done,
    Refused(StatusCode, ForeignText),
    NotSent,
    Unknown,
}

impl Fate {
    pub(crate) fn into_outcome(self, progress: Option<WriteProgress>) -> Outcome {
        let partial =
            progress.is_some_and(|p| p.confirmed.get() != 0 && p.confirmed.get() != p.length.get());
        match self {
            Self::Done | Self::NotSent if partial => Outcome::Stopped,
            Self::Done => Outcome::Done,
            Self::NotSent => Outcome::NotSent,
            Self::Refused(code, message) => Outcome::Refused { code, message },
            Self::Unknown => Outcome::Unknown,
        }
    }
}

impl From<Status> for Fate {
    fn from(status: Status) -> Self {
        Self::Refused(status.code, ForeignText::new(status.message))
    }
}

/// Monotonic evidence shared by all exclusive attempts on one bound checkpoint.
/// A refusal or an unanswered open cannot disprove another attempt's success.
pub(crate) type CreationCell = Arc<OnceLock<()>>;

enum CloseOrigin {
    Explicit,
    Dropped,
}

/// A file whose close is now the ledger's responsibility.
#[derive(Debug)]
pub(crate) struct DroppedFile {
    handle: FileHandle,
    path: RemotePath,
    options: OpenOptions,
}
impl DroppedFile {
    pub(crate) fn from_file(file: &crate::client::RemoteFile) -> Self {
        Self {
            handle: file.handle.clone(),
            path: file.path.clone(),
            options: file.options,
        }
    }
}

/// Where the files of a session go when they are dropped, on any thread.
pub(crate) type DroppedFiles = crate::locks::DroppedLock<Vec<(DroppedFile, std::sync::Weak<()>)>>;

/// One purpose per outstanding request. Atomic steps are accounted for
/// by the upload record, never by a second public receipt.
#[derive(Debug)]
enum Purpose {
    Report,
    OpenedExisting,
    ReadOnlyClose,
    TemporaryFile,
    Atomic,
    Creation(CreationCell),
    /// The drop of a file. If it was open for writing its close is told of,
    /// until the server has accepted it.
    DroppedFile,
    Cleanup,
}

#[derive(Debug)]
enum State {
    /// A close that waits for its turn.
    Queued(FileHandle),
    Waiting(Ticket<Answer>),
    Final(Fate),
}

#[derive(Debug)]
struct Entry {
    id: crate::model::ChangeId,
    change: Mutation,
    purpose: Purpose,
    state: State,
}

impl Entry {
    /// Record the end of the request, and hand it on to the checkpoint. A
    /// write counts its bytes.
    fn conclude(&mut self, fate: Fate) {
        if let Mutation::Write {
            progress:
                WriteProgress {
                    submitted,
                    confirmed,
                    ..
                },
            ..
        } = &mut self.change
        {
            match fate {
                Fate::Done => *confirmed = crate::model::Confirmed::new(submitted.get()),
                Fate::NotSent => *submitted = crate::model::Submitted::new(confirmed.get()),
                // A server can refuse a write after making part of it.
                Fate::Refused(..) | Fate::Unknown => {}
            }
        }
        if let Purpose::Creation(cell) = &self.purpose
            && matches!(fate, Fate::Done)
        {
            // Cloned checkpoints share one monotonic fact. Reaffirming it is idempotent.
            cell.get_or_init(|| ());
        }
        self.state = State::Final(fate);
    }

    /// Whether `take_dropped_changes` tells of it, once its call is gone.
    fn is_listed(&self) -> bool {
        match self.purpose {
            Purpose::OpenedExisting
            | Purpose::ReadOnlyClose
            | Purpose::TemporaryFile
            | Purpose::Cleanup
            | Purpose::Atomic => false,
            Purpose::Report | Purpose::Creation(_) => true,
            Purpose::DroppedFile => !matches!(self.state, State::Final(Fate::Done)),
        }
    }

    fn is_of_dropped_file(&self) -> bool {
        matches!(self.purpose, Purpose::DroppedFile | Purpose::Cleanup)
    }

    fn history(&self) -> Option<Charge> {
        let State::Final(fate) = &self.state else {
            return None;
        };
        let extra = match &self.change {
            Mutation::Open { attrs, .. }
            | Mutation::SetAttrs { attrs, .. }
            | Mutation::SetFileAttrs { attrs, .. } => {
                size_of::<AttrPatch>() + attrs.extended_bytes()
            }
            _ => match self.change.second() {
                Some(Operand::Path(path)) => path.storage(),
                Some(Operand::Target(target)) => target.as_bytes().len(),
                None => 0,
            },
        };
        let text = if let Fate::Refused(_, message) = fate {
            message.as_bytes().len()
        } else {
            0
        };
        let harmless = matches!(fate, Fate::Done)
            && !matches!(self.change,Mutation::Write{progress,..} if progress.confirmed.get()!=progress.length.get());
        Some(Charge {
            class: if harmless {
                Class::Harmless
            } else {
                Class::Important
            },
            bytes: size_of::<Self>() + self.change.path().storage() + extra + text,
        })
    }

    fn into_report(self) -> DroppedChange {
        let progress = self.progress();
        let outcome = match self.state {
            State::Final(fate) => fate.into_outcome(progress),
            _ => Outcome::Unknown,
        };
        DroppedChange {
            id: self.id,
            change: self.change,
            outcome,
        }
    }

    /// What the caller of a dropped call is told.
    fn outcome(&self) -> Outcome {
        let State::Final(fate) = &self.state else {
            return Outcome::Unknown;
        };
        fate.clone().into_outcome(self.progress())
    }

    fn progress(&self) -> Option<WriteProgress> {
        match self.change {
            Mutation::Write { progress, .. } => Some(progress),
            _ => None,
        }
    }

    fn is_final(&self) -> bool {
        matches!(self.state, State::Final(_))
    }

    fn told(&self) -> DroppedChange {
        DroppedChange {
            id: self.id,
            change: self.change.clone(),
            outcome: self.outcome(),
        }
    }
}

use crate::model::ChangeId;

/// What the caller can learn from the ledger. Only a listed, fully sent
/// change adds context to a terminal error.
pub(crate) enum Decision {
    Waiting,
    Accepted,
    Ended(Option<Mutation>),
}

/// The changes of the running call and of dropped ones.
#[derive(Default)]
pub(crate) struct Changes {
    next: ChangeId,
    /// All entries before this one are final.
    settled: ChangeId,
    /// By number, in ascending order.
    entries: VecDeque<Entry>,
    uploads: VecDeque<Arc<InterruptedUpload>>,
    upload: Upload,
    transient: Vec<DroppedFile>,
    pub(crate) directories: Vec<crate::session::DirHandle>,
    dropped_files: Arc<DroppedFiles>,
    file_permits: Arc<()>,
    forgotten: u64,
}

// Keep the newest failures first, then successes. Active entries have
// no charge here because they cannot be evicted. Compact in original order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Important,
    Harmless,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Charge {
    class: Class,
    bytes: usize,
}

fn compact<T>(
    entries: &mut VecDeque<T>,
    mut bytes: usize,
    charge: impl Fn(&T) -> Option<Charge>,
) -> u64 {
    let mut slots = MOST_KEPT;
    let mut keep = vec![true; entries.len()];
    for priority in [Class::Important, Class::Harmless] {
        for (index, item) in entries.iter().enumerate().rev() {
            if let Some(Charge { class, bytes: cost }) = charge(item)
                && class == priority
            {
                if slots == 0 || cost > bytes {
                    keep[index] = false;
                } else {
                    slots -= 1;
                    bytes -= cost;
                }
            }
        }
    }
    let before = entries.len();
    let mut keep = keep.into_iter();
    entries.retain(|_| keep.next().expect("one decision per entry"));
    (before - entries.len()) as u64
}

/// Only the borrowing call can relinquish these receipts. Cancellation
/// drops this token and leaves them available for settlement.
pub(crate) struct Receipts(ChangeId);

/// Where to account for operations after the last upload write.
#[derive(Clone, Copy)]
pub(crate) enum UploadTarget<'a> {
    Direct(&'a RemotePath),
    Temporary(&'a RemotePath),
}

impl<'a> UploadTarget<'a> {
    pub(crate) fn path(self) -> &'a RemotePath {
        match self {
            Self::Direct(path) | Self::Temporary(path) => path,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum UploadStep<'a> {
    Attributes(&'a AttrPatch),
    Sync,
    Close,
}

/// A split write can only continue its own entry, on the original handle.
pub(crate) struct Writing<'a> {
    file: &'a crate::client::RemoteFile,
    offset: crate::model::Offset,
    length: crate::model::ByteCount,
    id: Option<ChangeId>,
}

impl<'a> Writing<'a> {
    pub(crate) fn new(
        file: &'a crate::client::RemoteFile,
        offset: crate::model::Offset,
        length: crate::model::ByteCount,
    ) -> Self {
        Self {
            file,
            offset,
            length,
            id: None,
        }
    }

    pub(crate) fn confirmed(&self, changes: &Changes) -> Result<crate::model::Confirmed> {
        let Some(id) = self.id else {
            return Ok(crate::model::Confirmed::new(0));
        };
        changes
            .get(id)
            .and_then(Entry::progress)
            .map(WriteProgress::confirmed)
            .ok_or(crate::client::Error::Internal(
                crate::client::InternalFault::MissingEntry,
            ))
    }

    pub(crate) fn submit(
        &mut self,
        changes: &mut Changes,
        session: &mut Managed,
        chunk: &[u8],
    ) -> Result<ChangeId> {
        let Some(id) = self.id else {
            let first = Prepared::write(self.file, self.offset, self.length, chunk);
            let id = changes.ask(session, first, None)?;
            self.id = Some(id);
            return Ok(id);
        };
        let at = changes.position(id).ok_or(crate::client::Error::Internal(
            crate::client::InternalFault::MissingEntry,
        ))?;
        let entry = &mut changes.entries[at];
        let Mutation::Write { progress, .. } = &mut entry.change else {
            return Err(crate::client::Error::Internal(
                crate::client::InternalFault::MissingEntry,
            ));
        };
        assert!(matches!(entry.state, State::Final(Fate::Done)));
        let confirmed = progress.confirmed().get();
        let upto = crate::model::Submitted::new(confirmed + chunk.len() as u64);
        assert!(confirmed <= upto.get() && upto.get() <= progress.length.get());
        let offset = self
            .offset
            .advance(crate::model::ByteCount::new(confirmed))
            .ok_or(crate::client::Error::LimitExceeded(
                crate::client::Limit::Offset,
            ))?;
        let request = crate::session::calls::write(&self.file.handle, offset, chunk);
        let ticket = session.record(Ledger(()), request.ledger().erase())?;
        progress.submitted = upto;
        entry.state = State::Waiting(ticket);
        changes.settled = changes.settled.min(id);
        Ok(id)
    }
}

impl Changes {
    /// A call begins, so all there is belongs to dropped ones.
    pub(crate) fn begin(&mut self) -> Receipts {
        self.sweep();
        Receipts(self.next)
    }

    /// The running call returns, and its caller learns the rest from that.
    pub(crate) fn delivered(&mut self, Receipts(mark): Receipts) {
        // A file can be dropped while a call runs that has nothing to do with it.
        self.entries
            .retain(|entry| entry.id < mark || entry.is_of_dropped_file());
        self.uploads.retain(|upload| upload.id < mark);
        // A successful publication stays visible if its caller went away
        // during cleanup. Delivery of that same call retires the snapshot.
        if let Upload::Interrupted(record) = &self.upload
            && record.id >= mark
            && record.publication() == crate::client::Publication::Published
        {
            self.upload = Upload::Idle;
        }
    }

    /// Bound what dropped calls have left. Not to be called while one runs,
    /// which still reads its own entries.
    fn sweep(&mut self) {
        self.entries
            .retain(|entry| entry.is_listed() || !entry.is_final());
        self.forgotten += compact(
            &mut self.entries,
            crate::limits::HISTORY_BYTES,
            Entry::history,
        );
        self.forgotten += compact(&mut self.uploads, crate::limits::HISTORY_BYTES, |record| {
            let text = record.cleanup_bytes();
            Some(Charge {
                class: if record.is_settled() {
                    Class::Harmless
                } else {
                    Class::Important
                },
                bytes: size_of_val(record.as_ref())
                    + record.path.storage()
                    + record.temporary.storage()
                    + text,
            })
        });
    }

    /// Take what is known. An entry without an answer stays as well.
    pub(crate) fn take(&mut self) -> DroppedChanges {
        self.sweep();
        let mut changes = Vec::new();
        for _ in 0..self.entries.len() {
            let entry = self.entries.pop_front().expect("original length");
            if entry.is_final() {
                changes.push(entry.into_report());
            } else {
                if entry.is_listed() {
                    changes.push(entry.told());
                }
                self.entries.push_back(entry);
            }
        }
        let mut uploads: Vec<_> = self.uploads.drain(..).map(Arc::unwrap_or_clone).collect();
        if let Upload::Active(active) = &self.upload {
            uploads.push(active.record());
        }
        DroppedChanges {
            changes,
            uploads,
            forgotten: crate::model::Forgotten::new(std::mem::take(&mut self.forgotten)),
        }
    }

    fn number(&mut self) -> ChangeId {
        let id = self.next;
        self.next = ChangeId::new(id.get().checked_add(1).expect("change numbers exhausted"));
        id
    }

    fn push(&mut self, change: Mutation, purpose: Purpose, state: State) -> ChangeId {
        let id = self.number();
        self.entries.push_back(Entry {
            id,
            change,
            purpose,
            state,
        });
        id
    }

    /// A writable file can report delayed failures at close. For a dropped
    /// file only failures are retained. An explicit call needs its answer
    /// even when there is nothing to report to a later caller.
    fn close_entry(
        &mut self,
        path: RemotePath,
        options: OpenOptions,
        origin: CloseOrigin,
        state: State,
    ) -> ChangeId {
        let purpose = match (origin, options.writes()) {
            (CloseOrigin::Explicit, true) => Purpose::Report,
            (CloseOrigin::Explicit, false) => Purpose::ReadOnlyClose,
            (CloseOrigin::Dropped, true) => Purpose::DroppedFile,
            (CloseOrigin::Dropped, false) => Purpose::Cleanup,
        };
        self.push(Mutation::CloseFile { path }, purpose, state)
    }

    fn upload_ended(&mut self, upload: InterruptedUpload) {
        let record = Arc::new(upload);
        self.uploads.push_back(Arc::clone(&record));
        self.upload = Upload::Interrupted(record);
    }

    fn position(&self, id: crate::model::ChangeId) -> Option<usize> {
        self.entries
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
    }

    fn get(&self, id: crate::model::ChangeId) -> Option<&Entry> {
        self.entries.get(self.position(id)?)
    }

    /// Take replies in any order. Freeze the handoff position before calling
    /// end, so each unanswered ticket has its own unambiguous boundary.
    pub(crate) fn apply(&mut self, session: &mut Managed) {
        while session.has_replies()
            && self.resolve(session.id(), |ticket| {
                session
                    .take_answer(ticket)
                    .map(|answer| answer.map_err(Fate::from))
            })
        {}
    }

    pub(crate) fn end(&mut self, session: &Managed) {
        while self.resolve(session.id(), |ticket| {
            Some(Err(match session.delivery(ticket) {
                Some(Delivery::NotSent) => Fate::NotSent,
                // `None` is what a session says that still sends. Nobody asks that one, and it
                // could not tell.
                Some(Delivery::MaybeSent) | None => Fate::Unknown,
            }))
        }) {}
        self.end_queued();
        if let Upload::Active(active) = &self.upload {
            self.conclude_upload(session.id(), active.record());
        }
    }

    fn resolve(
        &mut self,
        session: crate::session::SessionId,
        mut answer: impl FnMut(Ticket<Answer>) -> Option<std::result::Result<Answer, Fate>>,
    ) -> bool {
        for at in self.first_open()..self.entries.len() {
            let entry = &mut self.entries[at];
            if let State::Waiting(ticket) = entry.state
                && let Some(reply) = answer(ticket)
            {
                let fate = match reply {
                    Ok(Answer::File(handle)) => {
                        let Mutation::Open { path, options, .. } = &entry.change else {
                            unreachable!("only opens return handles")
                        };
                        self.transient.push(DroppedFile {
                            path: path.clone(),
                            options: *options,
                            handle,
                        });
                        Fate::Done
                    }
                    Ok(_) => Fate::Done,
                    Err(fate) => fate,
                };
                let atomic = matches!(entry.purpose, Purpose::Atomic);
                entry.conclude(fate.clone());
                if entry.is_of_dropped_file() && !entry.is_listed() {
                    self.entries.remove(at);
                }
                if atomic {
                    self.answered(session, &fate);
                }
                return true;
            }
        }
        false
    }

    pub(crate) fn decision(&self, id: ChangeId) -> Result<Decision> {
        let entry = self.get(id).ok_or(crate::client::Error::Internal(
            crate::client::InternalFault::MissingEntry,
        ))?;
        match &entry.state {
            State::Queued(_) | State::Waiting(_) => Ok(Decision::Waiting),
            State::Final(Fate::Done) => Ok(Decision::Accepted),
            State::Final(Fate::NotSent) => Ok(Decision::Ended(None)),
            State::Final(Fate::Unknown) => Ok(Decision::Ended(
                entry.is_listed().then(|| entry.change.clone()),
            )),
            State::Final(Fate::Refused(code, message)) => {
                let change = &entry.change;
                let path = match (&entry.purpose, change) {
                    (
                        Purpose::Atomic,
                        Mutation::Rename { to, .. } | Mutation::PosixRename { to, .. },
                    ) => to,
                    _ => change.path(),
                };
                Err(crate::client::Error::Status {
                    code: *code,
                    message: message.clone(),
                    operands: change.second().map(|_| Box::new(change.clone())),
                    operation: change.operation(),
                    path: path.clone(),
                })
            }
        }
    }

    pub(crate) fn queue_close(&mut self, file: &crate::client::RemoteFile, live: bool) -> ChangeId {
        self.queue_file(DroppedFile::from_file(file), CloseOrigin::Explicit, live)
    }
    fn queue_file(&mut self, file: DroppedFile, origin: CloseOrigin, live: bool) -> ChangeId {
        let state = if live {
            State::Queued(file.handle)
        } else {
            State::Final(Fate::NotSent)
        };
        self.close_entry(file.path, file.options, origin, state)
    }
    /// Admission and recording cannot be separated by an await or an error.
    pub(crate) fn ask(
        &mut self,
        session: &mut Managed,
        prepared: Prepared<'_>,
        cell: Option<CreationCell>,
    ) -> Result<ChangeId> {
        let ticket = session.record(Ledger(()), prepared.call())?;
        let change = prepared.receipt();
        let purpose = match cell {
            Some(cell) => Purpose::Creation(cell),
            // Track even a non-mutating writable open. If its caller goes
            // away the eventual handle still needs a reportable close.
            None if matches!(&change,Mutation::Open {options,..} if !options.changes()) => {
                Purpose::OpenedExisting
            }
            None => Purpose::Report,
        };
        Ok(self.push(change, purpose, State::Waiting(ticket)))
    }

    pub(crate) fn adopt(&mut self, live: bool) {
        let dropped = std::mem::take(&mut *self.dropped_files.lock());
        for (file, _permit) in dropped {
            self.queue_file(file, CloseOrigin::Dropped, live);
        }
    }

    pub(crate) fn check_capacity(&self) -> Result<()> {
        if Arc::weak_count(&self.file_permits) >= crate::session::MAX_OPEN_FILES {
            return Err(crate::client::Error::LimitExceeded(
                crate::client::Limit::OpenFiles(crate::limits::MAX_OPEN_FILES),
            ));
        }
        Ok(())
    }

    pub(crate) fn register(&self) -> (std::sync::Weak<DroppedFiles>, std::sync::Weak<()>) {
        (
            Arc::downgrade(&self.dropped_files),
            Arc::downgrade(&self.file_permits),
        )
    }

    pub(crate) fn remember_download(&mut self, handle: FileHandle, path: RemotePath) {
        self.transient.push(DroppedFile {
            handle,
            path,
            options: OpenOptions::read(),
        });
    }
    pub(crate) fn last_handle(&self) -> Result<FileHandle> {
        Ok(self
            .transient
            .last()
            .ok_or(crate::client::Error::Internal(
                crate::client::InternalFault::MissingHandle,
            ))?
            .handle
            .clone())
    }
    pub(crate) fn transfer(&mut self) -> Result<FileHandle> {
        Ok(self
            .transient
            .pop()
            .ok_or(crate::client::Error::Internal(
                crate::client::InternalFault::MissingHandle,
            ))?
            .handle)
    }
    pub(crate) fn upload_step(
        &mut self,
        session: &mut Managed,
        target: UploadTarget<'_>,
        handle: &FileHandle,
        step: UploadStep<'_>,
    ) -> Result<ChangeId> {
        let path = target.path();
        let prepared = match step {
            UploadStep::Attributes(attrs) => Prepared::fset_stat(path, handle, attrs),
            UploadStep::Sync => Prepared::fsync(path, handle),
            UploadStep::Close => Prepared::close(path, handle),
        };
        let purpose = match target {
            UploadTarget::Direct(_) => Purpose::Report,
            UploadTarget::Temporary(_) => Purpose::TemporaryFile,
        };
        let ticket = session.record(Ledger(()), prepared.call())?;
        let id = self.push(prepared.receipt(), purpose, State::Waiting(ticket));
        if matches!(step, UploadStep::Close) {
            self.transient.retain(|other| &other.handle != handle);
        }
        Ok(id)
    }

    /// Abandon all requests and close all transient handles.
    ///
    /// No result rests on how these closes turn out, and the server handles
    /// them after every earlier request on the handle. If it refuses one it may
    /// keep the handle until the connection ends; nothing more can be done.
    pub(crate) fn release(&mut self, session: &mut Managed) -> Result<()> {
        session.abandon_all(Ledger(()))?;
        for handle in self.directories.drain(..) {
            session.cleanup(Ledger(()), &handle)?;
        }
        while let Some(file) = self.transient.pop() {
            let ticket = session.record(
                Ledger(()),
                crate::session::calls::close(&file.handle).erase(),
            )?;
            self.close_entry(
                file.path,
                file.options,
                CloseOrigin::Dropped,
                State::Waiting(ticket),
            );
        }
        Ok(())
    }

    /// The close `id` was sent, if it was still waiting for its turn.
    pub(crate) fn send_one(
        &mut self,
        id: crate::model::ChangeId,
        session: &mut Managed,
    ) -> Result<()> {
        let at = self.position(id).ok_or(crate::client::Error::Internal(
            crate::client::InternalFault::MissingEntry,
        ))?;
        if let State::Queued(handle) = &self.entries[at].state {
            let ticket =
                session.record(Ledger(()), crate::session::calls::close(handle).erase())?;
            self.entries[at].state = State::Waiting(ticket);
        }
        Ok(())
    }

    /// Where the first entry is that is not final. What has ended stays until it
    /// is asked for, and is not looked through again each time.
    fn first_open(&mut self) -> usize {
        let settled = self.settled;
        let mut at = self.entries.partition_point(|entry| entry.id < settled);
        while self.entries.get(at).is_some_and(Entry::is_final) {
            at += 1;
        }
        self.settled = self.entries.get(at).map_or(self.next, |entry| entry.id);
        at
    }

    /// Dropped files can have a whole batch of closes in flight. Settlement
    /// before the next operation preserves ordering, but cannot prove that
    /// there is only one ticket here. Replies can also arrive out of order.
    pub(crate) fn waiting(&mut self) -> impl Iterator<Item = (ChangeId, Ticket<Answer>)> {
        let at = self.first_open();
        self.entries
            .range(at..)
            .filter_map(|entry| match entry.state {
                State::Waiting(ticket) => Some((entry.id, ticket)),
                _ => None,
            })
    }

    /// Send closes that wait for their turn, at most `most` and the oldest first:
    /// those of dropped files, and those that calls before `end` asked for.
    /// Returns how many.
    pub(crate) fn send_queued(
        &mut self,
        end: Option<crate::model::ChangeId>,
        most: usize,
        session: &mut Managed,
    ) -> Result<usize> {
        let at = self.first_open();
        let mut sent = 0;
        for entry in self.entries.range_mut(at..) {
            if sent == most {
                break;
            }
            if let State::Queued(handle) = &entry.state
                && (end.is_none_or(|end| entry.id < end) || entry.is_of_dropped_file())
            {
                entry.state = State::Waiting(
                    session.record(Ledger(()), crate::session::calls::close(handle).erase())?,
                );
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Nothing more will be sent.
    fn end_queued(&mut self) {
        for entry in &mut self.entries {
            if matches!(entry.state, State::Queued(_)) {
                entry.conclude(Fate::NotSent);
            }
        }
        // Of a file that was only read there is nothing to tell.
        self.entries
            .retain(|entry| entry.is_listed() || !entry.is_of_dropped_file());
    }
}

/// A session that is ready and sends whatever it is asked for, without a driver.
#[cfg(test)]
fn opened() -> Managed {
    let mut session = crate::session::Session::new();
    session.take_output();
    session.receive(crate::driver::VERSION).unwrap();
    Managed::of(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::transfer::AtomicResult;

    #[test]
    fn symlink_shows_both_operands() {
        let change = Mutation::Symlink {
            link: path("/link"),
            target: SymlinkTarget::new("../target").unwrap(),
        };
        assert_eq!(change.to_string(), "symlink /link to ../target");
    }

    fn path(name: &str) -> RemotePath {
        RemotePath::new(name).unwrap()
    }

    fn drop_one(changes: &mut Changes, name: &str, fate: Fate) {
        changes.begin();
        let change = Mutation::RemoveFile { path: path(name) };
        changes.push(change, Purpose::Report, State::Final(fate));
    }

    #[test]
    fn the_close_message_respects_atomic_cleanup() {
        let mut dropped = DroppedChanges::default();
        for (target, result) in [
            ("/clean", AtomicResult::OpenFailed),
            ("/retained", AtomicResult::Owned),
        ] {
            dropped.uploads.push(InterruptedUpload {
                id: ChangeId::new(dropped.uploads.len() as u64),
                path: path(target),
                temporary: path("/part"),
                result,
            });
        }
        assert!(dropped.matters());
        let error = crate::client::Error::Unsettled {
            dropped,
            source: None,
        };
        let message = error.to_string();
        let log = error.metadata().to_string();
        assert!(log.contains("uploads_omitted: 2") && !log.contains("/retained"));
        assert!(message.contains("/retained"));
        assert!(!message.contains("/clean"), "{message}");
    }

    #[test]
    fn what_was_made_is_forgotten_first_and_counted() {
        let mut changes = Changes::default();
        let refused = || Fate::Refused(StatusCode::Failure, ForeignText::default());
        drop_one(&mut changes, "/first", refused());
        for _ in 0..MOST_KEPT {
            drop_one(&mut changes, "/x", Fate::Done);
        }
        let dropped = changes.take();
        assert_eq!(
            (dropped.changes.len(), dropped.forgotten.get()),
            (MOST_KEPT, 1)
        );
        assert!(!format!("{dropped:#?}").contains("/first"));
        assert!(format!("{dropped:?}").len() < 160);
        assert_eq!(*dropped.changes[0].change.path(), path("/first"));
        assert_eq!(changes.take(), DroppedChanges::default());

        for _ in 0..MOST_KEPT + 2 {
            changes.begin();
            let id = changes.number();
            changes.upload_ended(InterruptedUpload {
                id,
                path: path("/a"),
                temporary: path("/b"),
                result: AtomicResult::Committing,
            });
        }
        let dropped = changes.take();
        assert_eq!(
            (dropped.uploads.len(), dropped.forgotten.get()),
            (MOST_KEPT, 2)
        );
    }

    #[test]
    fn history_preserves_active_and_prefers_failures_with_a_byte_limit() {
        let mut entries = VecDeque::from([
            None,
            Some(Charge {
                class: Class::Harmless,
                bytes: 2,
            }),
            Some(Charge {
                class: Class::Important,
                bytes: 4,
            }),
            Some(Charge {
                class: Class::Important,
                bytes: 2,
            }),
            Some(Charge {
                class: Class::Harmless,
                bytes: 1,
            }),
        ]);
        assert_eq!(compact(&mut entries, 4, |entry| *entry), 2);
        assert_eq!(
            entries,
            [
                None,
                Some(Charge {
                    class: Class::Important,
                    bytes: 2
                }),
                Some(Charge {
                    class: Class::Harmless,
                    bytes: 1
                })
            ]
        );
    }

    #[test]
    fn a_close_requires_a_receipt() {
        assert!(matches!(
            Changes::default().send_one(
                ChangeId::new(0),
                &mut Managed::of(crate::session::Session::new())
            ),
            Err(crate::client::Error::Internal(
                crate::client::InternalFault::MissingEntry
            ))
        ));
    }
    #[test]
    fn a_running_call_keeps_all_of_its_own() {
        let mut changes = Changes::default();
        let receipts = changes.begin();
        let push = |changes: &mut Changes| {
            let change = Mutation::RemoveDir { path: path("/d") };
            changes.push(change, Purpose::Report, State::Final(Fate::Done))
        };
        let first = push(&mut changes);
        for _ in 0..MOST_KEPT * 2 {
            push(&mut changes);
        }
        assert!(changes.get(first).is_some());
        changes.delivered(receipts);
        assert!(changes.get(first).is_none());
        assert_eq!(changes.take(), DroppedChanges::default());
    }

    #[test]
    fn a_write_is_told_as_far_as_it_came() {
        let refused = || Fate::Refused(StatusCode::Failure, ForeignText::default());
        for (before, fate, expected, bytes) in [
            (0, Fate::NotSent, Outcome::NotSent, (0, 0)),
            (3, Fate::NotSent, Outcome::Stopped, (3, 3)),
            (0, Fate::Unknown, Outcome::Unknown, (3, 0)),
            (3, Fate::Unknown, Outcome::Unknown, (6, 3)),
            (3, Fate::Done, Outcome::Stopped, (6, 6)),
            (6, Fate::Done, Outcome::Done, (9, 9)),
            (
                3,
                refused(),
                Outcome::Refused {
                    code: StatusCode::Failure,
                    message: ForeignText::default(),
                },
                (6, 3),
            ),
        ] {
            let change = Mutation::Write {
                path: path("/a"),
                placement: Placement::At(crate::model::Offset::default()),
                progress: WriteProgress {
                    length: crate::model::ByteCount::new(9),
                    submitted: crate::model::Submitted::new(before + 3),
                    confirmed: crate::model::Confirmed::new(before),
                },
            };
            let mut entry = Entry {
                id: ChangeId::new(0),
                change,
                purpose: Purpose::Report,
                state: State::Final(Fate::Unknown),
            };
            entry.conclude(fate);
            assert_eq!(entry.outcome(), expected);
            assert!(matches!(entry.change, Mutation::Write { progress, .. }
                if (progress.submitted().get(), progress.confirmed().get()) == bytes));
        }
    }

    #[test]
    fn a_frozen_batch_is_judged_at_each_packet_boundary() {
        for complete in 0..=3 {
            let mut ledger = Changes::default();
            let mut session = opened();
            let path = RemotePath::new("target").unwrap();
            for index in 0..3 {
                let remove = Prepared::remove(&path);
                ledger.ask(&mut session, remove, None).unwrap();
                if index < complete {
                    session.raw().take_output();
                } else if index == complete {
                    let raw = session.raw();
                    let most = raw.output().len() - 1;
                    raw.consume_output(crate::model::OutputBytes::new(most))
                        .unwrap();
                }
            }
            session.raw().end_output().unwrap();
            ledger.end(&session);
            let dropped = ledger.take();
            assert_eq!(dropped.changes.len(), 3);
            for (index, change) in dropped.changes.into_iter().enumerate() {
                assert_eq!(
                    change.into_outcome(),
                    if index < complete {
                        Outcome::Unknown
                    } else {
                        Outcome::NotSent
                    }
                );
            }
        }
    }

    #[test]
    fn unsettled_summarizes_a_thousand_changes() {
        let mut changes = Changes::default();
        for _ in 0..1000 {
            changes.push(
                Mutation::RemoveFile {
                    path: RemotePath::new("/file").unwrap(),
                },
                Purpose::Report,
                State::Final(Fate::Unknown),
            );
        }
        let dropped = changes.take();
        let error = crate::client::Error::Unsettled {
            dropped,
            source: None,
        };
        let line = error.to_string();
        assert_eq!(line.matches("/file").count(), 3);
        assert!(line.ends_with("997 more"));
    }
}
