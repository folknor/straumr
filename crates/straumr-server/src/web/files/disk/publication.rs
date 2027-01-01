use super::{Attempt, ContentCoding, FileOperation, Read, StrongTag, SystemTime, io};

#[derive(Clone, Copy)]
pub struct Revision(pub u64);
#[derive(Clone, Copy)]
pub(super) enum Publication {
    Local,
    Release(Revision),
}
impl Publication {
    pub(super) fn modified(
        self,
        read: impl FnOnce() -> io::Result<SystemTime>,
        attempt: Attempt,
    ) -> io::Result<Option<SystemTime>> {
        match self {
            Self::Local => read()
                .map(Some)
                .map_err(|e| attempt.error(FileOperation::Modified, e)),
            Self::Release(_) => Ok(None),
        }
    }
    pub(super) fn fresh(self, original: Option<SystemTime>, candidate: Option<SystemTime>) -> bool {
        match self {
            Self::Local => original.zip(candidate).is_some_and(|(a, b)| a < b),
            Self::Release(_) => true,
        }
    }
    /// A revision has 16 digits and a digest 64, so neither can be taken for the other when
    /// a directory goes from one kind of publication to the other.
    pub(super) fn tag(
        self,
        mut source: impl Read,
        coding: ContentCoding,
    ) -> io::Result<StrongTag<'static>> {
        use straumr_crypto::hash::{Digest, Sha256};
        match self {
            Self::Release(Revision(id)) => Ok(StrongTag::for_coding(coding, &id.to_be_bytes())),
            // Even dev + inode can recur within one timestamp tick. A cache
            // would have to pin open files across requests to prevent reuse,
            // consuming descriptors and retaining unlinked files. Immutable
            // publications have the revision path above for constant-time tags.
            Self::Local => {
                let mut digest = Sha256::new();
                let mut block = [0; crate::tuning::streaming::HASH_READ];
                loop {
                    match source.read(&mut block) {
                        Ok(0) => break,
                        Ok(n) => digest.update(&block[..n]),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(StrongTag::for_coding(coding, &digest.finalize()))
            }
        }
    }
}

#[cfg(test)]
mod tests;
