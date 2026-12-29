//! Shared Core Foundation ABI and ownership for the platform adapters.
#![allow(unsafe_code)]
use core::{ffi::c_void, marker::PhantomData, ptr::NonNull};

pub type Ref = *const c_void;
pub const UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub fn CFArrayGetCount(array: Ref) -> isize;
    pub fn CFArrayGetTypeID() -> usize;
    pub fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    pub fn CFDataCreate(allocator: Ref, bytes: *const u8, len: isize) -> Ref;
    pub fn CFDictionaryGetCount(dictionary: Ref) -> isize;
    pub fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    pub fn CFEqual(a: Ref, b: Ref) -> u8;
    pub fn CFErrorGetCode(error: Ref) -> isize;
    pub fn CFErrorGetDomain(error: Ref) -> Ref;
    pub fn CFGetTypeID(value: Ref) -> usize;
    pub fn CFNumberGetTypeID() -> usize;
    pub fn CFPropertyListCreateWithData(
        allocator: Ref,
        data: Ref,
        options: usize,
        format: *mut isize,
        error: *mut Ref,
    ) -> Ref;
    fn CFRelease(value: Ref);
    pub fn CFStringCreateWithBytes(
        allocator: Ref,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        external: u8,
    ) -> Ref;
}

/// A non-null owned reference.
pub struct Retained<T>(NonNull<c_void>, PhantomData<T>);
impl<T> Retained<T> {
    /// # Safety
    /// Pass null or one owned Create/Copy reference of type T.
    pub unsafe fn adopt(value: Ref) -> Option<Self> {
        Some(Self(NonNull::new(value.cast_mut())?, PhantomData))
    }
    pub fn get(&self) -> Ref {
        self.0.as_ptr()
    }
}
impl<T> Drop for Retained<T> {
    fn drop(&mut self) {
        // SAFETY: adoption transferred one owned reference.
        unsafe { CFRelease(self.get()) }
    }
}

/// A Get reference kept alive by its owner.
pub struct Borrowed<'a, T>(NonNull<c_void>, PhantomData<&'a T>);
impl<'a, T> Borrowed<'a, T> {
    /// # Safety
    /// The result is null or an object of type T valid while owner is borrowed.
    pub unsafe fn from_owner<U>(_owner: &'a Retained<U>, value: Ref) -> Option<Self> {
        Some(Self(NonNull::new(value.cast_mut())?, PhantomData))
    }
    pub fn get(&self) -> Ref {
        self.0.as_ptr()
    }
}
