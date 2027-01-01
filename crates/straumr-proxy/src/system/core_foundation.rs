//! What the settings and the scripts of macOS both need of Core Foundation.
#![allow(unsafe_code)]
use crate::secret::SecretText;
use std::{ffi::c_void, ptr};
use straumr_base::{cf::*, wipe::Zeroizing};

pub(crate) const SINT32: isize = 3;
pub(super) const SINT64: isize = 4;

#[repr(C)]
struct Range {
    location: isize,
    length: isize,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringGetBytes(
        string: *const CFString,
        range: Range,
        encoding: u32,
        loss: u8,
        external: u8,
        buf: *mut u8,
        size: isize,
        used: *mut isize,
    ) -> isize;
    fn CFStringGetLength(string: *const CFString) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFURLGetTypeID() -> usize;
    fn CFURLGetString(url: *const CFURL) -> *const CFString;
    fn CFURLCreateWithString(
        allocator: *const CFAllocator,
        string: *const CFString,
        base: *const CFURL,
    ) -> *const CFURL;
    pub(crate) fn CFNumberGetValue(number: *const CFNumber, kind: isize, out: *mut c_void) -> u8;
}

straumr_base::cf_objects! {
    CFURL;
}
// SAFETY: this is the function for the type.
unsafe impl Kind for CFURL {
    fn id() -> usize {
        // SAFETY: it takes nothing and gives a constant of the process.
        unsafe { CFURLGetTypeID() }
    }
}

/// A text was not copied to Core Foundation or from it, which is no fault of the text. Most
/// likely this host is out of memory.
#[derive(Debug)]
pub(crate) struct NoCopy;

pub(crate) fn string(text: &str) -> std::result::Result<Retained<CFString>, NoCopy> {
    // No slice is longer than that.
    let len = text.len().cast_signed();
    // SAFETY: the bytes outlive the call, which copies them. The result is owned.
    unsafe {
        let string = CFStringCreateWithBytes(ptr::null(), text.as_ptr(), len, UTF8, 0);
        Retained::adopt(string)
    }
    .ok_or(NoCopy)
}
/// None if Core Foundation made no URL of it. It does not say why.
pub(crate) fn url(text: &str) -> std::result::Result<Option<Retained<CFURL>>, NoCopy> {
    let string = string(text)?;
    // SAFETY: the string is live and a null base is allowed. The result is owned.
    Ok(unsafe {
        let url = CFURLCreateWithString(ptr::null(), string.get(), ptr::null());
        Retained::adopt(url)
    })
}
/// The text of a string or a URL. None for anything else. It can be a setting with a
/// login, so what is read is wiped, also where it cannot be used.
///
/// # Safety
/// `value` is null or a live Core Foundation object.
pub(crate) unsafe fn text(value: Ref) -> std::result::Result<Option<SecretText>, NoCopy> {
    // SAFETY: as the caller says. The string of a URL lives as long as it.
    let string =
        unsafe { typed::<CFString>(value).or_else(|| typed(value).map(|url| CFURLGetString(url))) };
    let Some(string) = string.filter(|string| !string.is_null()) else {
        return Ok(None);
    };
    // SAFETY: the string is live. Core Foundation reports an upper bound
    // in bytes.
    let (length, size) = unsafe {
        let length = CFStringGetLength(string);
        (length, CFStringGetMaximumSizeForEncoding(length, UTF8))
    };
    let mut buf = Zeroizing::new(Vec::new());
    let Ok(capacity) = usize::try_from(size) else {
        return Ok(None);
    };
    buf.try_reserve_exact(capacity).map_err(|_| NoCopy)?;
    buf.resize(capacity, 0u8);
    let all = Range {
        location: 0,
        length,
    };
    let mut used = 0isize;
    // SAFETY: the range is that of the live string, and the buffer has `size`
    // bytes.
    let converted =
        unsafe { CFStringGetBytes(string, all, UTF8, 0, 0, buf.as_mut_ptr(), size, &mut used) };
    let Ok(used) = usize::try_from(used) else {
        return Ok(None);
    };
    buf.truncate(used);
    // A location or an error domain is all of its text or none: a part of it
    // could be another one.
    if converted != length || buf.contains(&0) || std::str::from_utf8(&buf).is_err() {
        return Ok(None);
    }
    // Checked right before, while the buffer was still wiped on the way out.
    let text = String::from_utf8(std::mem::take(&mut *buf)).ok();
    Ok(text.map(Into::into))
}

/// What the tests of both make settings of.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFCopyDescription(value: Ref) -> *const CFString;
    }

    /// A dictionary with these entries, or why there is none.
    pub(crate) fn property_list(
        entries: &str,
    ) -> std::result::Result<Retained<CFDictionary>, String> {
        let list = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <plist version=\"1.0\"><dict>{entries}</dict></plist>"
        );
        let len = isize::try_from(list.len()).map_err(|e| e.to_string())?;
        // SAFETY: the bytes outlive the call, which copies them. The result is owned.
        let data = unsafe { Retained::adopt(CFDataCreate(ptr::null(), list.as_ptr(), len)) }
            .ok_or("no data for the settings")?;
        let mut error = ptr::null();
        // SAFETY: the data is live, the format may be null, and the error is
        // written to a local. An error is ours to release as the list is.
        let (list, error) = unsafe {
            let (none, format) = (ptr::null(), ptr::null_mut());
            let list = CFPropertyListCreateWithData(none, data.get(), 0, format, &mut error);
            (Retained::adopt(list), Retained::adopt(error))
        };
        list.and_then(Retained::typed).ok_or_else(|| {
            let why = error.map(|error| description(&error));
            format!("the settings were not read: {why:?}")
        })
    }

    /// What Core Foundation prints for a value, on one line.
    pub(crate) fn description<T>(value: &Retained<T>) -> String {
        // SAFETY: the value is live, and the description is owned.
        let said = unsafe { Retained::adopt(CFCopyDescription(value.untyped())) };
        // SAFETY: the description is live.
        let said = said.and_then(|said| unsafe { text(said.untyped()) }.unwrap());
        said.map_or_else(
            || "<no description>".into(),
            |said| said.split_whitespace().collect::<Vec<_>>().join(" "),
        )
    }
}
