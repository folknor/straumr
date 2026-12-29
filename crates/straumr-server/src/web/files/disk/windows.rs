//! Open each component relative to the directory handle, without traversing
//! reparse points (including junctions and symlinks).
#![allow(unsafe_code)]
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, RawHandle},
    },
    path::Path,
    ptr,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: RawHandle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenFile(
        handle: *mut RawHandle,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut IoStatusBlock,
        share: u32,
        options: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

pub(super) fn open_root(root: &Path) -> io::Result<File> {
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)
}

pub(super) fn open_child(
    parent: &File,
    name: &super::Component,
    role: super::Role,
) -> io::Result<File> {
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const SHARE_ALL: u32 = 7;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const FILE_DIRECTORY_FILE: u32 = 1;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32.cast_signed();

    let wide: Vec<u16> = name.name().encode_utf16().collect();
    let length =
        u16::try_from(wide.len().saturating_mul(2)).map_err(|_| io::ErrorKind::NotFound)?;
    let name = UnicodeString {
        length,
        maximum_length: length,
        buffer: wide.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: u32::try_from(size_of::<ObjectAttributes>())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        root_directory: parent.as_raw_handle(),
        object_name: &raw const name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null(),
        security_quality_of_service: ptr::null(),
    };
    let kind = if matches!(role, super::Role::Directory) {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let mut handle = ptr::null_mut();
    let mut result = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    // SAFETY: pointers refer to live, correctly laid out objects. The parent
    // remains open and the validated name consists of exactly one component.
    let status = unsafe {
        NtOpenFile(
            &raw mut handle,
            FILE_GENERIC_READ,
            &raw const attributes,
            &raw mut result,
            SHARE_ALL,
            kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        )
    };
    // Translated, it is the same "access denied" as that of a file which this
    // server may not read.
    if status == STATUS_FILE_IS_A_DIRECTORY {
        return Err(io::ErrorKind::NotFound.into());
    }
    if status < 0 {
        // SAFETY: the conversion takes an NTSTATUS by value.
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    // SAFETY: successful NtOpenFile returns one owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(file)
}
