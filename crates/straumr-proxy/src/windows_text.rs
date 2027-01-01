//! The strings of Windows, in units of 16 bits with a zero at the end. Each can have a login or a
//! token in it.
use crate::secret::SecretText;

/// A string with half of a surrogate pair.
#[derive(Debug)]
pub(crate) struct Unpaired;

/// Reject unpaired surrogates. A replacement character could change a
/// destination or a password. Wipe even the prefix on a decoding failure.
fn decoded(units: &[u16]) -> Result<SecretText, Unpaired> {
    let mut text = straumr_base::wipe::Zeroizing::new(String::with_capacity(units.len() * 3));
    for c in char::decode_utf16(units.iter().copied()) {
        text.push(c.map_err(|_| Unpaired)?);
    }
    Ok(std::mem::take(&mut *text).into())
}

#[cfg(windows)]
pub(crate) use native::{copy, take, wide};
#[cfg(windows)]
mod native {
    #![allow(unsafe_code)]
    use crate::secret::SecretText;
    use crate::windows_text::{Unpaired, decoded};
    use straumr_base::wipe::Zeroize;
    use windows_sys::Win32::Foundation::GlobalFree;

    /// How many units a string has before its NUL.
    ///
    /// # Safety
    /// `p` points at a NUL-terminated string.
    unsafe fn units(p: *const u16) -> usize {
        let mut n = 0;
        // SAFETY: the string is readable up to its NUL.
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        n
    }
    /// Copy a string that stays with its owner. It can have a login in it.
    ///
    /// # Safety
    /// `p` is null or points at a NUL-terminated string.
    pub(crate) unsafe fn copy(p: *const u16) -> Result<Option<SecretText>, Unpaired> {
        if p.is_null() {
            return Ok(None);
        }
        // SAFETY: the string is readable up to its NUL.
        let units = unsafe { std::slice::from_raw_parts(p, units(p)) };
        decoded(units).map(Some)
    }
    /// Copy, wipe and free a string that WinHTTP allocated.
    ///
    /// # Safety
    /// As for `copy`, and a non-null `p` is a `GlobalAlloc` block the caller owns.
    pub(crate) unsafe fn take(p: *mut u16) -> Result<Option<SecretText>, Unpaired> {
        // SAFETY: as the caller promises.
        let text = unsafe { copy(p) };
        if !p.is_null() {
            // SAFETY: the caller owns the block and gives it up here. Its string is
            // writable up to its NUL, and nothing else refers to it.
            unsafe {
                std::slice::from_raw_parts_mut(p, units(p)).zeroize();
                GlobalFree(p.cast());
            }
        }
        text
    }

    pub(crate) fn wide(text: &str) -> Vec<u16> {
        // A script URL may contain a token. Never release a partial buffer.
        let mut wide = Vec::with_capacity(text.len() + 1);
        wide.extend(text.encode_utf16());
        wide.push(0);
        wide
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_strings_require_complete_surrogate_pairs() {
        assert!(decoded(&[65, 0xd800]).is_err());
        assert!(decoded(&[0xdc00]).is_err());
        assert_eq!(&*decoded(&[0xd83d, 0xde00]).unwrap(), "\u{1f600}");
    }
}
