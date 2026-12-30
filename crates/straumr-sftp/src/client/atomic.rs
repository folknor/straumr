//! Publication and cleanup of exclusive temporary uploads.
//!
//! All that such an upload does before the rename happens to a file that is
//! nobody else's business. So its requests are no changes that a caller is told
//! about one by one: this is their account, whichever call moves it on.
use super::*;

use super::transfer::{AtomicResult, Rename};

impl crate::Overwrite {
    fn prepare(self, paths: PathPair<'_>) -> Prepared<'_> {
        match self {
            Self::Exclusive => Prepared::rename(paths),
            Self::Replace => Prepared::posix_rename(paths),
        }
    }
}

#[derive(Debug)]
pub(super) struct Atomic {
    /// Of the call that began it. A later one that cleans up is not told.
    id: crate::ChangeId,
    path: RemotePath,
    temporary: RemotePath,
    phase: Phase,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The exclusive open was queued.
    Opening,
    /// The temporary file is ours and the rename was not queued, or refused.
    Owned { rename: Rename },
    /// The rename was queued.
    Committing,
    /// The removal was queued.
    Removing { rename: Rename },
}

impl Atomic {
    /// What is known if nothing more is heard from the server.
    pub(super) fn record(&self) -> InterruptedUpload {
        self.outcome(match self.phase {
            Phase::Opening => AtomicResult::Opening,
            Phase::Owned { .. } => AtomicResult::Owned,
            Phase::Committing => AtomicResult::Committing,
            Phase::Removing { .. } => AtomicResult::Removing,
        })
    }

    fn outcome(&self, result: AtomicResult) -> InterruptedUpload {
        InterruptedUpload {
            id: self.id,
            path: self.path.clone(),
            temporary: self.temporary.clone(),
            result,
        }
    }
}

impl<T: Transport> Client<T> {
    /// Ask for one of the requests that move an atomic upload on.
    async fn ask_step(&mut self, step: AtomicStep, prepared: Prepared<'_>) -> Res<crate::ChangeId> {
        let ticket = self.admit(prepared.call()).await?;
        let change = prepared.receipt();
        let state = State::Waiting(ticket);
        Ok(self.changes.push(change, Purpose::Atomic(step), state))
    }

    /// The answer to a step, or the lack of one.
    pub(super) fn move_on(&mut self, step: AtomicStep, fate: &Fate) {
        let Some(atomic) = &mut self.atomic else {
            return;
        };
        let result = match (step, fate) {
            (AtomicStep::Open, Fate::Done) | (AtomicStep::Commit, Fate::NotSent) => {
                atomic.phase = Phase::Owned {
                    rename: Rename::Unsent,
                };
                return;
            }
            (AtomicStep::Commit, Fate::Refused(..)) => {
                atomic.phase = Phase::Owned {
                    rename: Rename::Refused,
                };
                return;
            }
            (AtomicStep::Open, Fate::Refused(..) | Fate::NotSent) => AtomicResult::OpenFailed,
            (AtomicStep::Commit, Fate::Done) => AtomicResult::Published,
            (AtomicStep::Remove, fate) => {
                let Phase::Removing { rename } = atomic.phase else {
                    unreachable!("removal was queued")
                };
                AtomicResult::Removal(rename, fate.clone())
            }
            (_, Fate::Unknown) => atomic.record().result,
        };
        self.conclude_upload(result);
    }

    fn conclude_upload(&mut self, result: AtomicResult) {
        let Some(atomic) = self.atomic.take() else {
            return;
        };
        let record = atomic.outcome(result);
        let leftover = record.leftover();
        if leftover != Leftover::None {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpUploadTemporaryRetained {
                upload: atomic.id.get(),
                session: self.connection.session.id(),
                confirmed: leftover == Leftover::Present
            });
        }
        self.interrupted = Some(record.clone());
        self.changes.upload_ended(record);
    }

    /// The session has ended, and with it the way to remove the file.
    pub(super) fn leave_temporary(&mut self) {
        if let Some(atomic) = &self.atomic {
            let record = atomic.record();
            self.conclude_upload(record.result);
        }
    }

    pub(super) async fn remove_temporary(&mut self) -> Res<()> {
        let Some(atomic) = &self.atomic else {
            return Ok(());
        };
        let Phase::Owned { rename } = atomic.phase else {
            return Err(NO_HANDLE.into());
        };
        let path = atomic.temporary.clone();
        // Queued after the close of the temporary file.
        self.ask_step(AtomicStep::Remove, Prepared::remove(&path))
            .await?;
        self.set_phase(Phase::Removing { rename });
        self.settle_changes().await
    }

    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Res<crate::ByteCount> {
        self.settle().await?;
        let publish = options.overwrite;
        // The selector depends only on the publication policy.
        if let Some(extension) = publish
            .prepare(PathPair {
                from: path,
                to: path,
            })
            .call()
            .extension()
        {
            self.connection.session.require_extension(extension)?;
        }
        self.check_sync(options)?;
        let temporary = path.temporary(|dest| {
            self.options
                .entropy
                .try_fill(dest)
                .inspect_err(|_| {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::SftpUploadEntropyUnavailable {
                            session: self.connection.session.id()
                        }
                    );
                })
                .map_err(Error::RandomUnavailable)
        })?;
        let commit = publish.prepare(PathPair {
            from: &temporary,
            to: path,
        });
        commit.call().check_size(&self.connection.session)?;
        let attrs = options.mode.creation_attrs();
        let access = OpenOptions::write().create_new();
        let open = Prepared::open(&temporary, access, &attrs);
        let id = self.ask_step(AtomicStep::Open, open).await?;
        self.interrupted = None;
        self.atomic = Some(Atomic {
            id,
            path: path.clone(),
            temporary: temporary.clone(),
            phase: Phase::Opening,
        });
        let result = self
            .upload_atomic_inner(id, &temporary, path, source, options, commit)
            .await;
        let result = self.finish(result).await;
        match result {
            Ok(sent) => {
                // Until now it said that this one was published.
                self.interrupted = None;
                Ok(sent)
            }
            Err(fault)
                if self.interrupted.as_ref().is_some_and(|record| {
                    record.id == id && record.publication() == Publication::Unknown
                }) =>
            {
                Err(fault.within(|source| Error::CommitUnknown {
                    target: path.clone(),
                    temporary,
                    source,
                }))
            }
            Err(fault) => Err(fault),
        }
    }

    async fn upload_atomic_inner<S: Source>(
        &mut self,
        id: crate::ChangeId,
        temporary: &RemotePath,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        commit: Prepared<'_>,
    ) -> Res<crate::ByteCount> {
        self.accepted(id).await?;
        let handle = self.transient.last().ok_or(NO_HANDLE)?.handle.clone();

        let mut sent = crate::Offset::default();
        self.send_file(temporary, &handle, source, options, &mut sent)
            .await?;

        // The protocol's own rename is to refuse an existing target, and needs no
        // extension. OpenSSH can miss one where it cannot make a hard link. The
        // hard link extension never would, but not every server has it, and there
        // it would fail for good.
        let id = self.ask_step(AtomicStep::Commit, commit).await?;
        self.set_phase(Phase::Committing);
        match self.answer(id).await? {
            Ok(()) => Ok(sent.prefix()),
            Err(fate) => Err(self.refusal(id, fate, Some(path))),
        }
    }

    fn set_phase(&mut self, phase: Phase) {
        if let Some(atomic) = &mut self.atomic {
            atomic.phase = phase;
        }
    }
}
