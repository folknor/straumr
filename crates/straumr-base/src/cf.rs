//! Core Foundation for the adapters of macOS: what more than one crate has of its interface, and who
//! owns an object. This is here and in no crate of its own since it is no more than they share. What
//! Security, CFNetwork and SystemConfiguration have beside it is declared by the one crate that
//! calls each of them.
//!
//! Every object has a type of its own, so a date cannot be given for a dictionary. Nothing can be
//! done with any of them but to hand a pointer back. Whatever comes out of a list or a dictionary
//! has no type before [`typed`] has asked it.
#![allow(unsafe_code)]
use core::{marker::PhantomData, ptr::NonNull};

/// Declares objects that only Core Foundation sees the inside of.
#[doc(hidden)]
#[macro_export]
macro_rules! cf_objects {
    ($($(#[$about:meta])* $name:ident $(<$of:ident>)?;)*) => {$(
        $(#[$about])*
        #[repr(C)]
        pub struct $name $(<$of>)? {
            _data: (),
            _marker: ::core::marker::PhantomData<(*mut u8, ::core::marker::PhantomPinned $(, $of)?)>,
        }
    )*};
}
cf_objects! {
    /// An object of any type.
    CFType;
    CFAllocator;
    /// Of objects of type `T`, as whoever made it says: an array that was only looked at is one of
    /// [`CFType`].
    CFArray<T>;
    CFBoolean;
    CFData;
    CFDictionary;
    CFError;
    CFNumber;
    CFString;
}

pub type Ref = *const CFType;
pub const UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayGetCount(array: *const CFArray<CFType>) -> isize;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetValueAtIndex(array: *const CFArray<CFType>, index: isize) -> Ref;
    fn CFBooleanGetTypeID() -> usize;
    pub fn CFDataCreate(
        allocator: *const CFAllocator,
        bytes: *const u8,
        len: isize,
    ) -> *const CFData;
    fn CFDataGetTypeID() -> usize;
    pub fn CFDictionaryGetCount(dictionary: *const CFDictionary) -> isize;
    fn CFDictionaryGetTypeID() -> usize;
    pub fn CFDictionaryGetValue(dictionary: *const CFDictionary, key: Ref) -> Ref;
    pub fn CFEqual(a: Ref, b: Ref) -> u8;
    pub fn CFErrorGetCode(error: *const CFError) -> isize;
    pub fn CFErrorGetDomain(error: *const CFError) -> *const CFString;
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFNumberGetTypeID() -> usize;
    pub fn CFPropertyListCreateWithData(
        allocator: *const CFAllocator,
        data: *const CFData,
        options: usize,
        format: *mut isize,
        error: *mut *const CFError,
    ) -> Ref;
    fn CFRelease(value: Ref);
    pub fn CFStringCreateWithBytes(
        allocator: *const CFAllocator,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        external: u8,
    ) -> *const CFString;
    fn CFStringGetTypeID() -> usize;
}

/// A type that an object can be asked for.
///
/// # Safety
/// `id` is what `CFGetTypeID` says of every object of this type and of no other. So an array has it
/// only as one of [`CFType`]: the number says nothing of what is in it.
pub unsafe trait Kind {
    fn id() -> usize;
}
macro_rules! kinds {
    ($($name:ty: $id:ident),* $(,)?) => {$(
        // SAFETY: this is the function for the type.
        unsafe impl Kind for $name {
            fn id() -> usize {
                // SAFETY: it takes nothing and gives a constant of the process.
                unsafe { $id() }
            }
        }
    )*};
}
kinds! {
    CFArray<CFType>: CFArrayGetTypeID,
    CFBoolean: CFBooleanGetTypeID,
    CFData: CFDataGetTypeID,
    CFDictionary: CFDictionaryGetTypeID,
    CFNumber: CFNumberGetTypeID,
    CFString: CFStringGetTypeID,
}

/// `value` by its type. `None` for null and for an object of another one.
///
/// # Safety
/// It is null or a live object. What comes of it is the same object, and lives no longer.
#[must_use]
pub unsafe fn typed<T: Kind>(value: Ref) -> Option<*const T> {
    // SAFETY: it is not null, so it is live.
    (!value.is_null() && unsafe { CFGetTypeID(value) } == T::id()).then(|| value.cast())
}

/// How many items `array` has.
///
/// # Safety
/// It is live.
#[must_use]
pub unsafe fn count<T>(array: *const CFArray<T>) -> isize {
    // SAFETY: as the caller says. The call is the same whatever is in it.
    unsafe { CFArrayGetCount(array.cast()) }
}

/// One item, which lives as long as `array` does.
///
/// # Safety
/// The array is live, and `index` is below its [`count`].
#[must_use]
pub unsafe fn item<T>(array: *const CFArray<T>, index: isize) -> *const T {
    // SAFETY: as the caller says.
    unsafe { CFArrayGetValueAtIndex(array.cast(), index) }.cast()
}

/// A reference that is owned and never null: `CFRelease` ends the process for one that is.
pub struct Retained<T>(NonNull<T>);
impl<T> Retained<T> {
    /// # Safety
    /// `value` is null, or comes from a Create or Copy function and nobody else releases it.
    #[must_use]
    pub unsafe fn adopt(value: *const T) -> Option<Self> {
        NonNull::new(value.cast_mut()).map(Self)
    }
    #[must_use]
    pub fn get(&self) -> *const T {
        self.0.as_ptr()
    }
    /// The same object, for what takes one of any type.
    #[must_use]
    pub fn untyped(&self) -> Ref {
        self.get().cast()
    }
}
impl Retained<CFType> {
    /// By its type, as [`typed`]. One of another type is released.
    #[must_use]
    pub fn typed<T: Kind>(self) -> Option<Retained<T>> {
        // SAFETY: it is live, and goes on to live in what comes of it.
        let value = unsafe { typed::<T>(self.get()) }?;
        let _gone = core::mem::ManuallyDrop::new(self);
        // SAFETY: that was the owned reference, and nobody else releases it any more.
        unsafe { Retained::adopt(value) }
    }
}
impl<T> Drop for Retained<T> {
    fn drop(&mut self) {
        // SAFETY: adoption transferred one owned reference.
        unsafe { CFRelease(self.untyped()) }
    }
}

/// A Get reference kept alive by its owner.
pub struct Borrowed<'a, T>(NonNull<T>, PhantomData<&'a T>);
impl<'a, T> Borrowed<'a, T> {
    /// # Safety
    /// The result is null or an object valid while owner is borrowed.
    #[must_use]
    pub unsafe fn from_owner<U>(_owner: &'a Retained<U>, value: *const T) -> Option<Self> {
        Some(Self(NonNull::new(value.cast_mut())?, PhantomData))
    }
    #[must_use]
    pub fn get(&self) -> *const T {
        self.0.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn an_object_is_only_what_its_type_says() {
        let bytes = b"text";
        let len = bytes.len().cast_signed();
        // SAFETY: both copy the bytes, and give an owned object.
        let (text, data) = unsafe {
            (
                CFStringCreateWithBytes(ptr::null(), bytes.as_ptr(), len, UTF8, 0),
                CFDataCreate(ptr::null(), bytes.as_ptr(), len),
            )
        };
        // SAFETY: as above.
        let [text, data] =
            [text.cast(), data.cast()].map(|value: Ref| unsafe { Retained::adopt(value) }.unwrap());
        // SAFETY: both are live, and null is allowed.
        unsafe {
            assert!(typed::<CFString>(text.get()).is_some());
            assert!(typed::<CFString>(data.get()).is_none());
            assert!(typed::<CFArray<CFType>>(text.get()).is_none());
            assert!(typed::<CFData>(ptr::null()).is_none());
            assert!(Retained::<CFType>::adopt(ptr::null()).is_none());
        }
        assert!(text.typed::<CFDictionary>().is_none());
        assert!(data.typed::<CFData>().is_some());
    }
}
