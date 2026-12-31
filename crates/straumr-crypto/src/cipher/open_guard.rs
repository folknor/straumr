//! What a stitched kernel leaves behind, and the guard that takes an open back
//! unless its tag is right.

use super::{AeadTag, TagMismatch};

/// Each kernel returns its untouched suffix and a continuation counter.
/// Opening also returns a guard over exactly the bytes just transformed.
pub(super) struct Progress<'a, P, C> {
    pub prefix: P,
    pub tail: &'a mut [u8],
    pub next: C,
}

pub(super) trait Operation {
    const OPEN: bool;
}
impl Operation for Seal {
    const OPEN: bool = false;
}
impl<F> Operation for Open<F> {
    const OPEN: bool = true;
}

pub(super) trait Direction<'a>: Operation {
    type Prefix;
    fn completed(self, region: &'a mut [u8]) -> Self::Prefix;
}

pub(super) struct Seal;
pub(super) struct Open<F>(pub F);

impl<'a> Direction<'a> for Seal {
    type Prefix = ();
    fn completed(self, _: &'a mut [u8]) {}
}

impl<'a, F: FnMut(&mut [u8])> Direction<'a> for Open<F> {
    type Prefix = Rollback<'a, F>;
    fn completed(self, region: &'a mut [u8]) -> Self::Prefix {
        Rollback::new(region, self.0)
    }
}

/// Undoes the in-place transform unless [`verify`](Self::verify) succeeds.
///
/// A stitched open decrypts while it authenticates, so before the verdict
/// the region holds unauthenticated plaintext. The open arms this guard on
/// exactly the bytes its kernel wrote, as soon as the kernel returns, and
/// commits only once the tag matched. A mismatch is just an early return,
/// and so is a panic unwinding through the open: either way `Drop`
/// re-applies the keystream and the caller sees the ciphertext again.
///
/// `restore` must not unwind. It runs on unwind paths, so a panic in it
/// would abort; the opens pass only in-crate keystream code (AES CTR,
/// ChaCha20) whose checks hold by construction for a length the open already
/// validated.
pub(super) struct Rollback<'a, F: FnMut(&mut [u8])> {
    region: &'a mut [u8],
    restore: F,
    armed: bool,
}

impl<'a, F: FnMut(&mut [u8])> Rollback<'a, F> {
    /// Arms the guard over `region`, which already holds the transformed
    /// (unauthenticated) bytes.
    fn new(region: &'a mut [u8], restore: F) -> Self {
        Rollback {
            region,
            restore,
            armed: true,
        }
    }

    /// Only a verified tag can disarm restoration.
    pub(super) fn verify(
        mut self,
        tag: &AeadTag,
        expected: &[u8; AeadTag::LEN],
    ) -> Result<(), TagMismatch> {
        tag.verify(expected)?;
        self.armed = false;
        Ok(())
    }
}

impl<F: FnMut(&mut [u8])> Drop for Rollback<'_, F> {
    fn drop(&mut self) {
        if self.armed {
            (self.restore)(self.region);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AeadTag, Rollback, TagMismatch};

    fn flip(b: &mut [u8]) {
        for x in b {
            *x ^= 0xa5;
        }
    }

    /// An uncommitted guard undoes the transform on drop, a committed one
    /// keeps it, and a panic unwinding past an armed guard still undoes it
    /// exactly once.
    #[test]
    fn restores_unless_committed_and_on_unwind() {
        let orig = [1u8, 2, 3, 4];
        let mut buf = orig;
        flip(&mut buf);
        drop(Rollback::new(&mut buf, flip));
        assert_eq!(buf, orig, "dropped guard restores");

        flip(&mut buf);
        let tag = AeadTag([1; 16]);
        assert_eq!(
            Rollback::new(&mut buf, flip).verify(&tag, &[2; 16]),
            Err(TagMismatch)
        );
        assert_eq!(buf, orig, "mismatch restores");
        flip(&mut buf);
        Rollback::new(&mut buf, flip)
            .verify(&tag, &[1; 16])
            .unwrap();
        assert_ne!(buf, orig, "committed guard keeps the transform");
        flip(&mut buf);

        let mut shared = orig;
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            flip(&mut shared);
            let _guard = Rollback::new(&mut shared, flip);
            panic!("unwind between the passes");
        }));
        assert!(caught.is_err());
        assert_eq!(shared, orig, "unwind restores");
    }
}
