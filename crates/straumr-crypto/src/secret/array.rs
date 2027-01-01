use alloc::boxed::Box;
use straumr_base::wipe::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fixed private material. Allocate before filling, including on clone.
/// Moves then copy only a pointer and a failed fill still runs the guard.
pub(crate) struct SecretArray<T: Zeroize, const N: usize>(Box<Zeroizing<[T; N]>>);

impl<T: Zeroize + Copy + Default, const N: usize> SecretArray<T, N> {
    pub(crate) fn new() -> Self {
        Self(Box::new(Zeroizing::new([T::default(); N])))
    }

    pub(crate) fn copy_from(source: &[T; N]) -> Self {
        let mut out = Self::new();
        out.copy_from_slice(source);
        out
    }
}

impl<T: Zeroize + Copy + Default, const N: usize> Clone for SecretArray<T, N> {
    fn clone(&self) -> Self {
        Self::copy_from(self)
    }
}

impl<T: Zeroize, const N: usize> core::ops::Deref for SecretArray<T, N> {
    type Target = [T; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize, const N: usize> core::ops::DerefMut for SecretArray<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Zeroize, const N: usize> ZeroizeOnDrop for SecretArray<T, N> {}
