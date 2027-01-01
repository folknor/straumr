//! Where the arithmetic at a width known only at run time keeps its limbs.

use super::Limb;
use alloc::boxed::Box;
use straumr_base::wipe::Zeroizing;

/// A buffer of limbs that is wiped on drop, on an unwind too. Its length is fixed: a
/// `Vec` that grows frees its old buffer unwiped. Every number of such a width and the
/// scratch space for it is in one, so that no function has to wipe those itself.
///
/// It compares and shows nothing, since the limbs may be a secret.
#[derive(Clone)]
pub(super) struct Limbs(Zeroizing<Box<[Limb]>>);

impl Limbs {
    pub(super) fn zeroed(len: usize) -> Self {
        Limbs(Zeroizing::new(alloc::vec![0; len].into_boxed_slice()))
    }

    pub(super) fn copied(limbs: &[Limb]) -> Self {
        let mut copy = Self::zeroed(limbs.len());
        copy.copy_from_slice(limbs);
        copy
    }
}

impl core::ops::Deref for Limbs {
    type Target = [Limb];
    #[inline]
    fn deref(&self) -> &[Limb] {
        &self.0
    }
}

impl core::ops::DerefMut for Limbs {
    #[inline]
    fn deref_mut(&mut self) -> &mut [Limb] {
        &mut self.0
    }
}

#[cfg(test)]
mod tests;
