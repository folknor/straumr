//! Publication and cleanup of exclusive temporary uploads.
use super::*;
#[derive(Debug)]
pub(super) struct Atomic {
    path: RemotePath,
    temporary: RemotePath,
    phase: Phase,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The exclusive open was queued.
    Opening(Ticket<Handle>),
    /// The temporary file is ours and the rename was not queued, or refused.
    Owned,
    /// The rename was queued.
    Committing(Ticket<()>),
    /// The removal was queued.
    Removing(Ticket<()>),
}

impl Atomic {
    /// What is known if nothing more is heard from the server.
    pub(super) fn record(&self) -> InterruptedUpload {
        let (publication, leftover) = match self.phase {
            Phase::Opening(_) | Phase::Removing(_) => {
                (Publication::NotPublished, Leftover::Unknown)
            }
            Phase::Owned => (Publication::NotPublished, Leftover::Present),
            Phase::Committing(_) => (Publication::Unknown, Leftover::Unknown),
        };
        self.outcome(publication, leftover)
    }

    fn outcome(&self, publication: Publication, leftover: Leftover) -> InterruptedUpload {
        InterruptedUpload {
            path: self.path.clone(),
            temporary: self.temporary.clone(),
            publication,
            leftover,
        }
    }
}

impl<T: Transport> Client<T> {
    pub(super) async fn remove_temporary(&mut self) -> Result<()> {
        if let Some(atomic) = &mut self.atomic {
            // Queued after the close of the temporary file.
            let request = calls::remove(&atomic.temporary);
            match self.session.request(request) {
                Ok(id) => atomic.phase = Phase::Removing(id),
                Err(error) => return Err(self.give_up(error)),
            }
            self.settle_atomic().await?;
        }
        Ok(())
    }

    pub(super) async fn settle_atomic(&mut self) -> Result<()> {
        let Some(phase) = self.atomic.as_ref().map(|atomic| atomic.phase) else {
            return Ok(());
        };
        let outcome = match phase {
            Phase::Owned => return Ok(()),
            Phase::Opening(ticket) => match self.wait(ticket).await?.1 {
                Ok(handle) => {
                    self.opened(handle);
                    return Ok(());
                }
                // An open that failed did not give us ownership.
                Err(_) => (Publication::NotPublished, Leftover::None),
            },
            Phase::Committing(ticket) => match self.wait(ticket).await?.1 {
                Ok(()) => (Publication::Published, Leftover::None),
                Err(_) => {
                    self.set_phase(Phase::Owned);
                    return Ok(());
                }
            },
            Phase::Removing(ticket) => {
                let gone = match self.wait(ticket).await?.1 {
                    Ok(()) => true,
                    Err(status) => status.code.means_absent(),
                };
                let leftover = if gone {
                    Leftover::None
                } else {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::SftpUploadTemporaryRetained { confirmed: true }
                    );
                    Leftover::Present
                };
                (Publication::NotPublished, leftover)
            }
        };
        let atomic = self.atomic.take().expect("atomic upload is still active");
        self.interrupted = Some(atomic.outcome(outcome.0, outcome.1));
        Ok(())
    }

    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        if !options.exclusive {
            self.session.require_extension(Extension::POSIX_RENAME)?;
        }
        if options.fsync {
            self.session.require_extension(Extension::FSYNC)?;
        }
        let temporary = path.temporary(self.entropy.as_ref())?;
        self.settle().await?;
        self.interrupted = None;
        let result = self
            .upload_atomic_inner(path, temporary.clone(), source, options)
            .await;
        match self.finish(result).await {
            Err(source) if self.commit_unknown() => Err(Error::CommitUnknown {
                temporary,
                source: Box::new(source),
            }),
            result => result,
        }
    }

    fn commit_unknown(&self) -> bool {
        self.interrupted
            .as_ref()
            .is_some_and(|record| record.publication == Publication::Unknown)
    }

    async fn upload_atomic_inner<S: Source>(
        &mut self,
        path: &RemotePath,
        temporary: RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        // With a mode to set at the end, nobody else may read it until then.
        let attrs = match options.mode {
            Some(_) => Attrs::with_permissions(Mode::new(0o600)),
            None => Attrs::default(),
        };
        let id = self.session.request(calls::open(
            &temporary,
            OpenOptions::write().create_new(),
            &attrs,
        ))?;
        self.atomic = Some(Atomic {
            path: path.clone(),
            temporary: temporary.clone(),
            phase: Phase::Opening(id),
        });
        let handle = match self.wait(id).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => {
                self.atomic = None;
                return Err(refused(op, &status, &temporary));
            }
        };
        self.opened(handle.clone());

        let mut sent = 0;
        self.send_file(&temporary, &handle, source, options, &mut sent)
            .await?;

        // The protocol's own rename refuses to replace an existing target.
        let paths = PathPair {
            from: &temporary,
            to: path,
        };
        let id = self.session.request(if options.exclusive {
            calls::rename(paths)
        } else {
            calls::posix_rename(paths)
        })?;
        self.set_phase(Phase::Committing(id));
        let reply = self.wait(id).await?;
        match ok(reply, path) {
            Ok(()) => {
                self.atomic = None;
                Ok(sent)
            }
            Err(error) => {
                self.set_phase(Phase::Owned);
                Err(error)
            }
        }
    }

    fn opened(&mut self, handle: Handle) {
        self.transient.push(handle);
        self.set_phase(Phase::Owned);
    }

    fn set_phase(&mut self, phase: Phase) {
        if let Some(atomic) = &mut self.atomic {
            atomic.phase = phase;
        }
    }
}
