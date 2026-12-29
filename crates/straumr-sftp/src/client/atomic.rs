//! Publication and cleanup of exclusive temporary uploads.
//!
//! All that such an upload does before the rename happens to a file that is
//! nobody else's business. So its requests are no changes that a caller is told
//! about one by one: this is their account, whichever call moves it on.
use super::*;

#[derive(Clone, Copy)]
enum Publish {
    Exclusive,
    Replace,
}

impl Publish {
    fn call(self, paths: PathPair<'_>) -> Call<'_, ()> {
        match self {
            Self::Exclusive => calls::rename(paths),
            Self::Replace => calls::posix_rename(paths),
        }
    }
}

#[derive(Debug)]
pub(super) struct Atomic {
    /// Of the call that began it. A later one that cleans up is not told.
    id: u64,
    path: RemotePath,
    temporary: RemotePath,
    phase: Phase,
    /// The server said that it did not do the rename. It outlives the phase: the
    /// answer to the removal is judged by it, in whichever call that comes.
    rename_refused: bool,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The exclusive open was queued.
    Opening,
    /// The temporary file is ours and the rename was not queued, or refused.
    Owned,
    /// The rename was queued.
    Committing,
    /// The removal was queued.
    Removing,
}

impl Atomic {
    /// What is known if nothing more is heard from the server.
    pub(super) fn record(&self) -> InterruptedUpload {
        let (publication, leftover) = match self.phase {
            Phase::Opening | Phase::Removing => (Publication::NotPublished, Leftover::Unknown),
            Phase::Owned => (Publication::NotPublished, Leftover::Present),
            Phase::Committing => (Publication::Unknown, Leftover::Unknown),
        };
        self.outcome(publication, leftover)
    }

    fn outcome(&self, publication: Publication, leftover: Leftover) -> InterruptedUpload {
        InterruptedUpload {
            id: self.id,
            path: self.path.clone(),
            temporary: self.temporary.clone(),
            publication,
            leftover,
        }
    }
}

impl<T: Transport> Client<T> {
    /// Ask for one of the requests that move an atomic upload on.
    async fn ask_step<R>(
        &mut self,
        step: AtomicStep,
        change: Mutation,
        request: Call<'_, R>,
    ) -> Res<u64> {
        let ticket = self.admit(request.erase()).await?;
        let state = State::Waiting(ticket);
        Ok(self.changes.push(change, false, Some(step), None, state))
    }

    /// The answer to a step, or the lack of one.
    pub(super) fn move_on(&mut self, step: AtomicStep, fate: &Fate) {
        use {Leftover as L, Publication as P};
        let (publication, leftover) = match (step, fate) {
            (AtomicStep::Open, Fate::Done) => return self.set_phase(Phase::Owned),
            // An open that failed did not give us ownership.
            (AtomicStep::Open, Fate::Refused(..) | Fate::NotSent) => (P::NotPublished, L::None),
            (AtomicStep::Commit, Fate::Done) => (P::Published, L::None),
            (AtomicStep::Commit, Fate::Refused(..) | Fate::NotSent) => {
                if let Some(atomic) = &mut self.atomic {
                    atomic.phase = Phase::Owned;
                    atomic.rename_refused = matches!(fate, Fate::Refused(..));
                }
                return;
            }
            (AtomicStep::Commit, Fate::Unknown) => (P::Unknown, L::Unknown),
            (AtomicStep::Remove, Fate::Done) => (P::NotPublished, L::None),
            (AtomicStep::Remove, Fate::Refused(code, _)) if code.means_absent() => {
                // The server had confirmed that it made the file. If it is gone
                // after a refused rename, somebody else removed it or the rename
                // was done after all. Over NFS a rename whose first reply was lost
                // is sent again and finds its source gone, so a refusal with "no
                // such file" is no exception. Whose file is at the target cannot be
                // asked.
                let refused = self.atomic.as_ref().is_some_and(|a| a.rename_refused);
                let publication = if refused { P::Unknown } else { P::NotPublished };
                (publication, L::None)
            }
            (AtomicStep::Remove, Fate::Refused(..) | Fate::NotSent) => {
                (P::NotPublished, L::Present)
            }
            (AtomicStep::Open | AtomicStep::Remove, Fate::Unknown) => (P::NotPublished, L::Unknown),
        };
        self.conclude_upload(publication, leftover);
    }

    fn conclude_upload(&mut self, publication: Publication, leftover: Leftover) {
        let Some(atomic) = self.atomic.take() else {
            return;
        };
        if leftover != Leftover::None {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpUploadTemporaryRetained {
                session: self.session.id(),
                confirmed: leftover == Leftover::Present
            });
        }
        let record = atomic.outcome(publication, leftover);
        self.interrupted = Some(record.clone());
        self.changes.upload_ended(atomic.id, record);
    }

    /// The session has ended, and with it the way to remove the file.
    pub(super) fn leave_temporary(&mut self) {
        self.conclude_upload(Publication::NotPublished, Leftover::Present);
    }

    pub(super) async fn remove_temporary(&mut self) -> Res<()> {
        let Some(atomic) = &self.atomic else {
            return Ok(());
        };
        let path = atomic.temporary.clone();
        let change = Mutation::RemoveFile { path: path.clone() };
        // Queued after the close of the temporary file.
        self.ask_step(AtomicStep::Remove, change, calls::remove(&path))
            .await?;
        self.set_phase(Phase::Removing);
        self.settle_changes().await
    }

    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Res<u64> {
        self.settle().await?;
        let publish = if options.exclusive {
            Publish::Exclusive
        } else {
            Publish::Replace
        };
        // The selector depends only on the publication policy.
        if let Some(extension) = publish
            .call(PathPair {
                from: path,
                to: path,
            })
            .extension()
        {
            self.session.require_extension(extension)?;
        }
        self.check_sync(options)?;
        let temporary = path.temporary(|dest| {
            self.options
                .entropy
                .try_fill(dest)
                .inspect_err(|_| {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
                })
                .map_err(Error::RandomUnavailable)
        })?;
        let commit = publish.call(PathPair {
            from: &temporary,
            to: path,
        });
        commit.check_size()?;
        let attrs = options.mode.creation_attrs();
        let access = OpenOptions::write().create_new();
        let change = Mutation::Open {
            path: temporary.clone(),
            options: access,
            attrs: Box::new(attrs.clone()),
        };
        let open = calls::open(&temporary, access, &attrs);
        let id = self.ask_step(AtomicStep::Open, change, open).await?;
        self.interrupted = None;
        self.atomic = Some(Atomic {
            id,
            path: path.clone(),
            temporary: temporary.clone(),
            phase: Phase::Opening,
            rename_refused: false,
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
                    record.id == id && record.publication == Publication::Unknown
                }) =>
            {
                Err(fault.within(|source| Error::CommitUnknown { temporary, source }))
            }
            Err(fault) => Err(fault),
        }
    }

    async fn upload_atomic_inner<S: Source>(
        &mut self,
        id: u64,
        temporary: &RemotePath,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        commit: Call<'_, ()>,
    ) -> Res<u64> {
        self.accepted(id).await?;
        let handle = self.transient.last().cloned().ok_or(NO_HANDLE)?;

        let mut sent = 0;
        self.send_file(temporary, &handle, source, options, &mut sent)
            .await?;

        // The protocol's own rename is to refuse an existing target, and needs no
        // extension. OpenSSH can miss one where it cannot make a hard link. The
        // hard link extension never would, but not every server has it, and there
        // it would fail for good.
        let (from, to) = (temporary.clone(), path.clone());
        let change = if commit.extension().is_some() {
            Mutation::PosixRename { from, to }
        } else {
            Mutation::Rename { from, to }
        };
        let id = self.ask_step(AtomicStep::Commit, change, commit).await?;
        self.set_phase(Phase::Committing);
        match self.answer(id).await? {
            Ok(()) => Ok(sent),
            Err(fate) => Err(self.refusal(id, fate, Some(path))),
        }
    }

    fn set_phase(&mut self, phase: Phase) {
        if let Some(atomic) = &mut self.atomic {
            atomic.phase = phase;
        }
    }
}
