//! Publication and cleanup of exclusive temporary uploads.
//!
//! All that such an upload does before the rename happens to a file that is
//! nobody else's business. So its requests are no changes that a caller is told
//! about one by one: this is their account, whichever call moves it on.
use super::*;
use straumr_base::entropy::EntropySource as _;

impl crate::client::Overwrite {
    pub(crate) fn prepare(self, paths: PathPair<'_>) -> Prepared<'_> {
        match self {
            Self::Exclusive => Prepared::rename(paths),
            Self::Replace => Prepared::posix_rename(paths),
        }
    }
}

impl<T: Transport> Client<T> {
    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Res<Transferred> {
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
        let temporary = temporary(path, |dest| {
            self.options
                .entropy
                .try_fill(dest)
                .inspect_err(|_| {
                    straumr_diagnostics::report!(
                        crate::telemetry::Event::SftpUploadEntropyUnavailable {
                            session: self.connection.session.id()
                        }
                    );
                })
                .map_err(Error::RandomUnavailable)
        })?;
        let id =
            self.changes
                .start_upload(&mut self.connection.session, path, &temporary, options)?;
        let result = self
            .upload_atomic_inner(id, &temporary, source, options)
            .await;
        let result = self.finish(result).await;
        match result {
            Ok(done) => Ok(done),
            Err(fault)
                if self.changes.interrupted().as_ref().is_some_and(|record| {
                    record.id == id && record.publication() == Publication::Unknown
                }) =>
            {
                Err(fault.within(Frame::CommitUnknown(path.clone(), temporary)))
            }
            Err(fault) => Err(fault),
        }
    }

    async fn upload_atomic_inner<S: Source>(
        &mut self,
        id: crate::model::ChangeId,
        temporary: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Res<Transferred> {
        self.accepted(id).await?;
        let handle = self.changes.last_handle()?;

        let mut sent = crate::model::Offset::default();
        let evidence = self
            .send_file(
                super::ledger::UploadTarget::Temporary(temporary),
                &handle,
                source,
                options,
                &mut sent,
            )
            .await?;

        // The protocol's own rename is to refuse an existing target, and needs no
        // extension. OpenSSH can miss one where it cannot make a hard link. The
        // hard link extension never would, but not every server has it, and there
        // it would fail for good.
        let id = self.changes.commit(self.connection.active().await?)?;
        self.accepted(id).await?;
        Ok(Transferred {
            end: sent,
            evidence,
        })
    }
}

/// A name next to `path` that nobody else uses.
fn temporary(
    path: &RemotePath,
    entropy: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<RemotePath> {
    let file = path.file_name().ok_or(PathFault::MissingFileName)?;
    let mut random = [0; 16];
    entropy(&mut random)?;
    let width = random.len() * 2;
    let tag = format!(".straumr-{:0width$x}.part", u128::from_be_bytes(random));
    // Entropy that a caller supplies can hit the name itself, and that file
    // is not to be touched before it is replaced.
    if tag.as_bytes() == file {
        return Err(Error::TemporaryNameCollision);
    }
    Ok(path
        .sibling(tag.as_bytes())
        .ok_or(PathFault::MissingFileName)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_wire_names_can_alias_in_a_case_folding_directory() {
        let target = RemotePath::new(format!("/.STRAUMR-{}.PART", "0".repeat(32))).unwrap();
        let made = temporary(&target, |bytes| {
            bytes.fill(0);
            Ok(())
        })
        .unwrap();
        assert_ne!(target, made);
        assert!(target.as_bytes().eq_ignore_ascii_case(made.as_bytes()));
    }
}
