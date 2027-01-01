//! The upload alone knows which request its next answer belongs to.
use super::*;
use crate::client::Leftover;
use crate::client::transfer::{AtomicResult, Rename};

#[derive(Debug, Default)]
pub(super) enum Upload {
    #[default]
    Idle,
    Active(Atomic),
    Interrupted(Arc<InterruptedUpload>),
}

#[derive(Debug)]
pub(super) struct Atomic {
    /// Of the call that began it. A later one that cleans up is not told.
    id: crate::model::ChangeId,
    path: RemotePath,
    temporary: RemotePath,
    publish: crate::client::Overwrite,
    phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, PartialEq, Eq)]
enum Next {
    Owned(Rename),
    Concluded(AtomicResult),
}

impl Phase {
    fn answered(self, fate: &Fate) -> Next {
        match (self, fate) {
            (Self::Opening, Fate::Done) | (Self::Committing, Fate::NotSent) => {
                Next::Owned(Rename::Unsent)
            }
            (Self::Committing, Fate::Refused(..)) => Next::Owned(Rename::Refused),
            (Self::Opening, Fate::Refused(..) | Fate::NotSent) => {
                Next::Concluded(AtomicResult::OpenFailed)
            }
            (Self::Opening, Fate::Unknown) => Next::Concluded(AtomicResult::Opening),
            (Self::Committing, Fate::Done) => Next::Concluded(AtomicResult::Published),
            (Self::Committing, Fate::Unknown) => Next::Concluded(AtomicResult::Committing),
            (Self::Removing { rename }, fate) => {
                Next::Concluded(AtomicResult::Removal(rename, fate.clone()))
            }
            (Self::Owned { .. }, _) => unreachable!("no outstanding atomic request"),
        }
    }
}

impl Changes {
    pub(crate) fn interrupted(&self) -> Option<InterruptedUpload> {
        match &self.upload {
            Upload::Idle => None,
            Upload::Active(active) => Some(active.record()),
            Upload::Interrupted(record) => Some((**record).clone()),
        }
    }

    pub(crate) fn start_upload(
        &mut self,
        session: &mut Managed,
        path: &RemotePath,
        temporary: &RemotePath,
        options: &crate::client::UploadOptions,
    ) -> Result<ChangeId> {
        assert!(
            !matches!(self.upload, Upload::Active(_)),
            "previous upload settled"
        );
        options
            .overwrite
            .prepare(crate::model::PathPair {
                from: temporary,
                to: path,
            })
            .call()
            .check_size(session.packet_limit())
            .map_err(|long| crate::client::Error::of_session(long.into()))?;
        let attrs = options.mode.creation_attrs();
        let open = Prepared::open(temporary, OpenOptions::write().create_new(), &attrs);
        let ticket = session.record(Ledger(()), open.call())?;
        let id = self.push(open.receipt(), Purpose::Atomic, State::Waiting(ticket));
        self.upload = Upload::Active(Atomic {
            id,
            path: path.clone(),
            temporary: temporary.clone(),
            publish: options.overwrite,
            phase: Phase::Opening,
        });
        Ok(id)
    }

    pub(crate) fn commit(&mut self, session: &mut Managed) -> Result<ChangeId> {
        let Upload::Active(active) = &mut self.upload else {
            unreachable!("accepted open")
        };
        let Phase::Owned {
            rename: Rename::Unsent,
        } = active.phase
        else {
            unreachable!("first rename after open")
        };
        let commit = active.publish.prepare(crate::model::PathPair {
            from: &active.temporary,
            to: &active.path,
        });
        let ticket = session.record(Ledger(()), commit.call())?;
        active.phase = Phase::Committing;
        let receipt = commit.receipt();
        Ok(self.push(receipt, Purpose::Atomic, State::Waiting(ticket)))
    }

    /// Settlement has answered every request and queued the close.
    pub(crate) fn remove_temporary(&mut self, session: &mut Managed) -> Result<()> {
        let Upload::Active(active) = &mut self.upload else {
            return Ok(());
        };
        let Phase::Owned { rename } = active.phase else {
            unreachable!("outstanding request after settlement")
        };
        let remove = Prepared::remove(&active.temporary);
        let ticket = session.record(Ledger(()), remove.call())?;
        active.phase = Phase::Removing { rename };
        let change = remove.receipt();
        self.push(change, Purpose::Atomic, State::Waiting(ticket));
        Ok(())
    }

    pub(super) fn answered(&mut self, session: crate::session::SessionId, fate: &Fate) {
        let Upload::Active(active) = &mut self.upload else {
            unreachable!("atomic request without upload")
        };
        match active.phase.answered(fate) {
            Next::Owned(rename) => active.phase = Phase::Owned { rename },
            Next::Concluded(result) => {
                let record = active.outcome(result);
                self.conclude_upload(session, record);
            }
        }
    }

    pub(super) fn conclude_upload(
        &mut self,
        session: crate::session::SessionId,
        record: InterruptedUpload,
    ) {
        let leftover = record.leftover();
        let upload = record.id;
        self.upload_ended(record);
        if leftover != Leftover::None {
            straumr_diagnostics::report!(crate::telemetry::Event::SftpUploadTemporaryRetained {
                upload,
                session,
                confirmed: leftover == Leftover::Present
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_atomic_answer_including_loss_of_the_connection() {
        use Phase::*;
        use Rename::*;
        let refused = Fate::Refused(StatusCode::Failure, ForeignText::default());
        for (fate, open, commit) in [
            (
                Fate::Done,
                Next::Owned(Unsent),
                Next::Concluded(AtomicResult::Published),
            ),
            (
                Fate::NotSent,
                Next::Concluded(AtomicResult::OpenFailed),
                Next::Owned(Unsent),
            ),
            (
                Fate::Unknown,
                Next::Concluded(AtomicResult::Opening),
                Next::Concluded(AtomicResult::Committing),
            ),
            (
                refused,
                Next::Concluded(AtomicResult::OpenFailed),
                Next::Owned(Refused),
            ),
        ] {
            assert_eq!(Opening.answered(&fate), open);
            assert_eq!(Committing.answered(&fate), commit);
            for rename in [Unsent, Refused] {
                assert_eq!(
                    Removing { rename }.answered(&fate),
                    Next::Concluded(AtomicResult::Removal(rename, fate.clone()))
                );
            }
        }
    }

    /// Drive the real admission and receipt path with no peer or driver.
    fn committing() -> (Changes, Managed, Receipts) {
        let mut wire = opened();
        let mut ledger = Changes::default();
        let receipts = ledger.begin();
        let options = crate::client::UploadOptions {
            overwrite: crate::client::Overwrite::Exclusive,
            ..Default::default()
        };
        let id = ledger
            .start_upload(
                &mut wire,
                &RemotePath::new("target").unwrap(),
                &RemotePath::new("temp").unwrap(),
                &options,
            )
            .unwrap();
        wire.raw().take_output();
        let handle = FileHandle::fixture(wire.id());
        assert!(ledger.resolve(wire.id(), |_| Some(Ok(Answer::File(handle.clone())))));
        assert!(matches!(ledger.decision(id), Ok(Decision::Accepted)));
        let close = ledger
            .upload_step(
                &mut wire,
                UploadTarget::Temporary(&RemotePath::new("temp").unwrap()),
                &handle,
                UploadStep::Close,
            )
            .unwrap();
        wire.raw().take_output();
        assert!(ledger.resolve(wire.id(), |_| Some(Ok(Answer::Done))));
        assert!(matches!(ledger.decision(close), Ok(Decision::Accepted)));
        ledger.commit(&mut wire).unwrap();
        (ledger, wire, receipts)
    }

    #[test]
    fn only_delivery_of_the_publishing_call_retires_its_record() {
        for delivered in [false, true] {
            let (mut ledger, mut wire, receipts) = committing();
            wire.raw().take_output();
            assert!(ledger.resolve(wire.id(), |_| Some(Ok(Answer::Done))));
            if delivered {
                ledger.delivered(receipts);
            }
            let later = ledger.begin();
            ledger.delivered(later);
            assert_eq!(
                ledger.interrupted().map(|record| record.publication()),
                (!delivered).then_some(crate::client::Publication::Published)
            );
            assert_eq!(ledger.take().uploads.len(), usize::from(!delivered));
        }
    }

    #[test]
    fn interrupted_rename_depends_on_the_last_possible_byte() {
        for sent in [false, true] {
            let (mut ledger, mut wire, _) = committing();
            let count = wire.raw().output().len() - usize::from(!sent);
            wire.raw()
                .consume_output(crate::model::OutputBytes::new(count))
                .unwrap();
            wire.raw().end_output().unwrap();
            let (_, events) = straumr_diagnostics::gather(|| ledger.end(&wire));
            let record = ledger.interrupted().unwrap();
            assert_eq!(record.id, ChangeId::default());
            assert_eq!(
                &*events,
                &[crate::telemetry::Event::SftpUploadTemporaryRetained {
                    session: wire.id(),
                    upload: record.id,
                    confirmed: !sent
                }]
            );
            let expected = if sent {
                (crate::client::Publication::Unknown, Leftover::Unknown)
            } else {
                (crate::client::Publication::NotPublished, Leftover::Present)
            };
            assert_eq!((record.publication(), record.leftover()), expected);
        }
    }

    #[test]
    fn missing_temporary_after_refusal_is_not_proof_of_failure() {
        let (mut ledger, mut wire, _) = committing();
        let session = wire.id();
        wire.raw().take_output();
        assert!(ledger.resolve(session, |_| Some(Err(Fate::Refused(
            StatusCode::Failure,
            ForeignText::default()
        )))));
        ledger.remove_temporary(&mut wire).unwrap();
        assert!(ledger.resolve(session, |_| Some(Err(Fate::Refused(
            StatusCode::NoSuchFile,
            ForeignText::default()
        )))));
        let record = ledger.interrupted().unwrap();
        assert_eq!(record.publication(), crate::client::Publication::Unknown);
        assert_eq!(record.leftover(), Leftover::None);
        assert_eq!(
            ledger.take().uploads.as_slice(),
            std::slice::from_ref(&record)
        );
        assert!(ledger.take().uploads.is_empty());
        assert_eq!(ledger.interrupted(), Some(record));
    }
}
