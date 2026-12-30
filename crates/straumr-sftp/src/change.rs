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

use crate::InterruptedUpload;
use crate::error::{Op, Result};
use crate::limits::MOST_KEPT;
use crate::model::{AttrPatch, Handle, Mode, OpenOptions};
use crate::proto::{Status, StatusCode};
use crate::session::{Answer, Ticket};
use crate::text::ForeignText;
use crate::{RemotePath, SymlinkTarget};

/// Where a positional write places its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The server chooses the end of the file.
    Append,
    /// The first byte offset.
    At(crate::Offset),
}

/// Ordered byte counts for a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteProgress {
    length: crate::ByteCount,
    submitted: crate::Submitted,
    confirmed: crate::Confirmed,
}

impl WriteProgress {
    pub(crate) fn first(length: crate::ByteCount, submitted: crate::Submitted) -> Self {
        assert!(submitted.get() <= length.get());
        Self {
            length,
            submitted,
            confirmed: crate::Confirmed::new(0),
        }
    }

    /// Total bytes requested by the caller.
    pub fn length(self) -> crate::ByteCount {
        self.length
    }
    /// Bytes that may have reached the server.
    pub fn submitted(self) -> crate::Submitted {
        self.submitted
    }
    /// Contiguous bytes acknowledged by the server.
    pub fn confirmed(self) -> crate::Confirmed {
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

impl Mutation {
    /// The request it was made with.
    pub fn operation(&self) -> Op {
        match self {
            Self::Open { .. } => Op::Open,
            Self::Write { .. } => Op::Write,
            Self::SetAttrs { .. } => Op::SetStat,
            Self::SetFileAttrs { .. } => Op::FsetStat,
            Self::SyncFile { .. } => Op::Fsync,
            Self::CloseFile { .. } => Op::Close,
            Self::RemoveFile { .. } => Op::Remove,
            Self::RemoveDir { .. } => Op::Rmdir,
            Self::CreateDir { .. } => Op::Mkdir,
            Self::Rename { .. } => Op::Rename,
            Self::PosixRename { .. } => Op::PosixRename,
            Self::HardLink { .. } => Op::HardLink,
            Self::Symlink { .. } => Op::Symlink,
        }
    }

    /// The path that a refusal names: of two it is the old one, and of a
    /// symbolic link the link.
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

impl fmt::Display for Mutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.operation(), self.path())?;
        match self {
            Self::Rename { to, .. } | Self::PosixRename { to, .. } | Self::HardLink { to, .. } => {
                write!(f, " to {to}")
            }
            Self::Symlink { target, .. } => write!(f, " to {target}"),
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
    pub id: crate::ChangeId,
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
    /// How many more there were. The session keeps about a thousand of each, and
    /// first lets go of changes that were made, and of uploads that were
    /// published or cleaned up without a trace.
    pub forgotten: crate::Forgotten,
}

impl std::fmt::Debug for DroppedChanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DroppedChanges")
            .field("changes_omitted", &self.changes.len())
            .field("uploads_omitted", &self.uploads.len())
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

/// The steps of an atomic upload that move it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Open,
    Commit,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseDuty {
    Discard,
    Report,
}
impl CloseDuty {
    pub(crate) fn for_file(options: crate::OpenOptions) -> Self {
        if options.writes() {
            Self::Report
        } else {
            Self::Discard
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CloseQueue {
    Available,
    Ended,
}

/// A file that was dropped without `close_file`.
#[derive(Debug)]
pub(crate) struct DroppedFile {
    pub(crate) handle: Handle,
    pub(crate) path: RemotePath,
    /// Whether it was open for writing.
    pub(crate) duty: CloseDuty,
}

/// Where the files of a session go when they are dropped, on any thread.
pub(crate) type DroppedFiles = crate::locks::DroppedLock<Vec<(DroppedFile, std::sync::Weak<()>)>>;

/// One purpose per outstanding request. Atomic steps are accounted for
/// by the upload record, never by a second public receipt.
#[derive(Debug)]
pub(crate) enum Purpose {
    Report,
    Internal,
    Atomic(Step),
    Creation(CreationCell),
    /// The drop of a file. If it was open for writing its close is told of,
    /// until the server has accepted it.
    DroppedFile {
        duty: CloseDuty,
    },
}

#[derive(Debug)]
pub(crate) enum State {
    /// A close that waits for its turn.
    Queued(Handle),
    Waiting(Ticket<Answer>),
    Final(Fate),
}

#[derive(Debug)]
pub(crate) struct Entry {
    id: crate::ChangeId,
    pub(crate) change: Mutation,
    purpose: Purpose,
    pub(crate) state: State,
}

impl Entry {
    pub(crate) fn step(&self) -> Option<Step> {
        if let Purpose::Atomic(step) = self.purpose {
            Some(step)
        } else {
            None
        }
    }

    /// Record the end of the request, and hand it on to the checkpoint. A
    /// write counts its bytes.
    pub(crate) fn conclude(&mut self, fate: Fate) {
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
                Fate::Done => *confirmed = crate::Confirmed::new(submitted.get()),
                Fate::NotSent => *submitted = crate::Submitted::new(confirmed.get()),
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
    pub(crate) fn is_listed(&self) -> bool {
        match self.purpose {
            Purpose::Internal | Purpose::Atomic(_) => false,
            Purpose::Report | Purpose::Creation(_) => true,
            Purpose::DroppedFile { duty } => {
                duty == CloseDuty::Report && !matches!(self.state, State::Final(Fate::Done))
            }
        }
    }

    fn is_of_dropped_file(&self) -> bool {
        matches!(self.purpose, Purpose::DroppedFile { .. })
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
            Mutation::Rename { to, .. }
            | Mutation::PosixRename { to, .. }
            | Mutation::HardLink { to, .. } => to.storage(),
            Mutation::Symlink { target, .. } => target.as_bytes().len(),
            _ => 0,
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

    /// The next part of a write is asked for.
    fn write_on(&mut self, upto: crate::Submitted, ticket: Ticket<Answer>) {
        assert!(matches!(self.state, State::Final(Fate::Done)));
        if let Mutation::Write { progress, .. } = &mut self.change {
            assert!(progress.confirmed.get() <= upto.get() && upto.get() <= progress.length.get());
            progress.submitted = upto;
        } else {
            unreachable!("only a write can continue")
        }
        self.state = State::Waiting(ticket);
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

/// A change number within a session. An atomic upload uses its opening change.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChangeId(u64);
impl ChangeId {
    /// Number used by diagnostics for this session.
    pub fn get(self) -> u64 {
        self.0
    }
}
impl std::fmt::Display for ChangeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The changes of the running call and of dropped ones.
#[derive(Debug, Default)]
pub(crate) struct Changes {
    next: ChangeId,
    /// All entries before this one are final.
    settled: ChangeId,
    /// By number, in ascending order.
    entries: VecDeque<Entry>,
    uploads: VecDeque<InterruptedUpload>,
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
                bytes: size_of_val(record)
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
        DroppedChanges {
            changes,
            uploads: self.uploads.drain(..).collect(),
            forgotten: crate::Forgotten::new(std::mem::take(&mut self.forgotten)),
        }
    }

    pub(crate) fn number(&mut self) -> ChangeId {
        let id = self.next;
        self.next.0 += 1;
        id
    }

    pub(crate) fn push(&mut self, change: Mutation, purpose: Purpose, state: State) -> ChangeId {
        let id = self.number();
        self.entries.push_back(Entry {
            id,
            change,
            purpose,
            state,
        });
        id
    }

    /// The close of a dropped file waits for its turn, or never gets one if the
    /// session has ended.
    pub(crate) fn file_dropped(&mut self, file: DroppedFile, queue: CloseQueue) {
        let DroppedFile { handle, path, duty } = file;
        let state = if matches!(queue, CloseQueue::Available) {
            State::Queued(handle)
        } else if duty == CloseDuty::Report {
            State::Final(Fate::NotSent)
        } else {
            return;
        };
        let id = self.number();
        self.entries.push_back(Entry {
            id,
            change: Mutation::CloseFile { path },
            purpose: Purpose::DroppedFile { duty },
            state,
        });
    }

    pub(crate) fn upload_ended(&mut self, upload: InterruptedUpload) {
        self.uploads.push_back(upload);
    }

    fn position(&self, id: crate::ChangeId) -> Option<usize> {
        self.entries
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
    }

    pub(crate) fn get(&self, id: crate::ChangeId) -> Option<&Entry> {
        self.entries.get(self.position(id)?)
    }

    /// Select and conclude one waiting entry in the same borrow. Even an
    /// out-of-order reply cannot finalize a missing or already final entry.
    pub(crate) fn resolve(
        &mut self,
        mut answer: impl FnMut(Ticket<Answer>, &Mutation) -> Option<Fate>,
    ) -> Option<(Option<Step>, Fate)> {
        let first = self.first_open();
        for at in first..self.entries.len() {
            let entry = &mut self.entries[at];
            if let State::Waiting(ticket) = entry.state
                && let Some(fate) = answer(ticket, &entry.change)
            {
                let step = entry.step();
                entry.conclude(fate.clone());
                if entry.is_of_dropped_file() && !entry.is_listed() {
                    self.entries.remove(at);
                }
                return Some((step, fate));
            }
        }
        None
    }

    /// The next part of the write `id` is asked for.
    pub(crate) fn write_on(
        &mut self,
        id: crate::ChangeId,
        upto: crate::Submitted,
        ticket: Ticket<Answer>,
    ) -> Result<()> {
        let at = self
            .position(id)
            .ok_or(crate::Error::Internal(crate::InternalFault::MissingEntry))?;
        self.entries[at].write_on(upto, ticket);
        self.settled = self.settled.min(id);
        Ok(())
    }

    /// The close `id` was sent, if it was still waiting for its turn.
    pub(crate) fn send_one(
        &mut self,
        id: crate::ChangeId,
        send: impl FnOnce(&Handle) -> Result<Ticket<Answer>>,
    ) -> Result<()> {
        let at = self
            .position(id)
            .ok_or(crate::Error::Internal(crate::InternalFault::MissingEntry))?;
        if let State::Queued(handle) = &self.entries[at].state {
            let ticket = send(handle)?;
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
        end: Option<crate::ChangeId>,
        most: usize,
        mut send: impl FnMut(&Handle) -> Result<Ticket<Answer>>,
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
                entry.state = State::Waiting(send(handle)?);
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Nothing more will be sent.
    pub(crate) fn end_queued(&mut self) {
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
                id: ChangeId(dropped.uploads.len() as u64),
                path: path(target),
                temporary: path("/part"),
                result,
            });
        }
        assert!(dropped.matters());
        let error = crate::Error::Unsettled {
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
            Changes::default().send_one(ChangeId(0), |_| unreachable!()),
            Err(crate::Error::Internal(crate::InternalFault::MissingEntry))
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
                placement: Placement::At(crate::Offset::default()),
                progress: WriteProgress {
                    length: crate::ByteCount::new(9),
                    submitted: crate::Submitted::new(before + 3),
                    confirmed: crate::Confirmed::new(before),
                },
            };
            let mut entry = Entry {
                id: ChangeId(0),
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
}
