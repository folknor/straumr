//! The file of a key log on Windows, where who may read a file is in its security descriptor.
//!
//! A new file gets a descriptor with its first moment that names the user as its owner and
//! lets nobody else in. One that was there has to have such a descriptor already: nothing is
//! tightened here, so no file goes from open to private while somebody has a handle on it.
#![allow(unsafe_code)]

use super::{KeyLogMode, KeyLogRefusal};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::{
    mem::{offset_of, size_of},
    ptr,
};
use std::{
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, Prefix},
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAce,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
            GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
            SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
            SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
            TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_APPEND_DATA,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
            FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, GetVolumeInformationByHandleW,
            OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
        },
        System::SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
            SECURITY_DESCRIPTOR_REVISION,
        },
    },
    core::BOOL,
};

/// Creates the file, or opens it to append if it is there, and checks the open handle in
/// either case.
pub(super) fn open_private(path: &Path, mode: KeyLogMode) -> io::Result<File> {
    let path = verbatim(path)?;
    let user = User::effective()?;
    let file = open_or_create(&path, &user, mode)?;
    check(&file, &user)?;
    Ok(file)
}

fn refuse<T>(why: KeyLogRefusal) -> io::Result<T> {
    Err(io::Error::other(why))
}

/// The result of a call that leaves its reason in `GetLastError`.
fn done(result: BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn size<T>() -> io::Result<u32> {
    u32::try_from(size_of::<T>()).map_err(io::Error::other)
}

struct VerbatimPath(Vec<u16>);

/// `path` as `CreateFileW` takes one of any length, ending in a NUL. The standard library does
/// this only inside its own functions.
fn verbatim(path: &Path) -> io::Result<VerbatimPath> {
    const COLON: u16 = b':' as u16;
    let path = std::path::absolute(path)?;
    // A colon there names another stream of a file, whose permissions are those of the file.
    if path
        .file_name()
        .is_none_or(|name| name.encode_wide().any(|unit| unit == COLON))
    {
        return refuse(KeyLogRefusal::Stream);
    }
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    if units.contains(&0) {
        return refuse(KeyLogRefusal::Nul);
    }
    let prefix = match path.components().next() {
        Some(Component::Prefix(prefix)) => Some(prefix.kind()),
        _ => None,
    };
    let (start, rest) = match prefix {
        Some(Prefix::VerbatimUNC(..) | Prefix::VerbatimDisk(_)) => ("", &units[..]),
        Some(Prefix::Disk(_)) => (r"\\?\", &units[..]),
        // Behind the two separators that it begins with.
        Some(Prefix::UNC(..)) => (r"\\?\UNC\", &units[2..]),
        // Whatever else is verbatim can lead to any object of the system.
        Some(Prefix::DeviceNS(_) | Prefix::Verbatim(_)) | None => {
            return refuse(KeyLogRefusal::Device);
        }
    };
    let mut whole: Vec<u16> = start.encode_utf16().collect();
    whole.extend_from_slice(rest);
    whole.push(0);
    Ok(VerbatimPath(whole))
}

const USER_SIZE: usize = size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize;

/// The user whom files are opened as: a `TOKEN_USER`, and behind it the SID that it points
/// to. In words, for the alignment of a pointer.
struct User(Box<[usize; USER_SIZE.div_ceil(size_of::<usize>())]>);

// GetCurrentThreadEffectiveToken is inline in processthreadsapi.h and
// has no imported symbol in windows-sys. Never close the pseudo-handle.
const CURRENT_THREAD_EFFECTIVE_TOKEN: isize = -6;
fn effective_token() -> HANDLE {
    ptr::without_provenance_mut(CURRENT_THREAD_EFFECTIVE_TOKEN.cast_unsigned())
}

impl User {
    /// The one that this thread impersonates, or else the one of the process.
    fn effective() -> io::Result<Self> {
        let token = effective_token();
        let mut user = Self(Box::new([0; _]));
        let mut used = 0;
        let size = u32::try_from(size_of_val(&*user.0)).map_err(io::Error::other)?;
        // SAFETY: the buffer is writable for `size` bytes and aligned for a `TOKEN_USER`.
        done(unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                user.0.as_mut_ptr().cast(),
                size,
                &raw mut used,
            )
        })?;
        Ok(user)
    }

    /// Valid as long as `self`.
    fn sid(&self) -> PSID {
        // SAFETY: `effective` had the buffer filled with a `TOKEN_USER`, and it is aligned for
        // one. The SID is in the same buffer, which never moves.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn is(&self, sid: PSID) -> bool {
        // SAFETY: callers pass a SID of a descriptor that they hold.
        !sid.is_null() && unsafe { EqualSid(self.sid(), sid) } != 0
    }
}

const ACL_SIZE: usize =
    size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize;

/// The descriptor is only for a file that is created. One that is there keeps its own.
fn open_or_create(path: &VerbatimPath, user: &User, mode: KeyLogMode) -> io::Result<File> {
    let mut acl = [0_u32; ACL_SIZE.div_ceil(size_of::<u32>())];
    let acl_size = u32::try_from(size_of_val(&acl)).map_err(io::Error::other)?;
    let acl = acl.as_mut_ptr().cast::<ACL>();
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let descriptor: PSECURITY_DESCRIPTOR = (&raw mut descriptor).cast();
    // SAFETY: `acl` is writable for `acl_size` bytes and aligned to a DWORD, `descriptor` is a
    // whole descriptor, and the SID is valid. The descriptor points to the list and to the SID,
    // which both live until the end of this function.
    unsafe {
        done(InitializeAcl(acl, acl_size, ACL_REVISION))?;
        done(AddAccessAllowedAce(
            acl,
            ACL_REVISION,
            FILE_ALL_ACCESS,
            user.sid(),
        ))?;
        done(InitializeSecurityDescriptor(
            descriptor,
            SECURITY_DESCRIPTOR_REVISION,
        ))?;
        done(SetSecurityDescriptorOwner(descriptor, user.sid(), 0))?;
        done(SetSecurityDescriptorDacl(descriptor, 1, acl, 0))?;
        // Nothing of the directory is added.
        done(SetSecurityDescriptorControl(
            descriptor,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        ))?;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size::<SECURITY_ATTRIBUTES>()?,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: the path ends in a NUL, and the attributes and all that they point to are valid
    // for the call.
    let handle = unsafe {
        CreateFileW(
            path.0.as_ptr(),
            // Without FILE_WRITE_DATA every write goes to the end.
            FILE_APPEND_DATA | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            // Allow live readers but exclude other writers and replacement.
            FILE_SHARE_READ,
            &raw const attributes,
            match mode {
                KeyLogMode::Append => OPEN_EXISTING,
                KeyLogMode::CreateNew => CREATE_NEW,
            },
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded and gave a handle that nobody else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Whether secrets may be written to `file`. All of it is asked of the open handle, so the
/// file examined is the file written to.
fn check(file: &File, user: &User) -> io::Result<()> {
    let handle = file.as_raw_handle();
    // SAFETY: the handle is open.
    let kind = unsafe { GetFileType(handle) };
    if kind == windows_sys::Win32::Storage::FileSystem::FILE_TYPE_UNKNOWN {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(0) {
            return Err(error);
        }
    }
    if kind != FILE_TYPE_DISK {
        return refuse(KeyLogRefusal::FileKind);
    }
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `about` is writable.
    done(unsafe { GetFileInformationByHandle(handle, &raw mut about) })?;
    if about.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return refuse(KeyLogRefusal::FileKind);
    }
    if about.nNumberOfLinks != 1 {
        return refuse(KeyLogRefusal::LinkCount);
    }
    // A file system can show a descriptor that it does not go by.
    let mut volume = 0;
    // SAFETY: the handle is open, `volume` is writable, and whatever else the call could give
    // is declined with a null pointer.
    done(unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut volume,
            ptr::null_mut(),
            0,
        )
    })?;
    if volume & FILE_PERSISTENT_ACLS == 0 {
        return refuse(KeyLogRefusal::PermissionsUnsupported);
    }
    let descriptor = Descriptor::of(file)?;
    if !user.is(descriptor.owner) {
        return refuse(KeyLogRefusal::Owner);
    }
    if !descriptor.grants_only(user)? {
        return refuse(KeyLogRefusal::AccessList);
    }
    Ok(())
}

/// The owner and the permissions of an open file.
struct Descriptor {
    /// What the other two point into.
    memory: PSECURITY_DESCRIPTOR,
    owner: PSID,
    /// Null if there is no list, which lets everybody do everything.
    list: *mut ACL,
}

impl Descriptor {
    fn of(file: &File) -> io::Result<Self> {
        let (mut memory, mut owner, mut list) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        // SAFETY: the handle is open, with READ_CONTROL, and the pointers asked for are
        // writable.
        let code = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut list,
                ptr::null_mut(),
                &raw mut memory,
            )
        };
        if code == ERROR_SUCCESS {
            // Only now is there something to free.
            Ok(Self {
                memory,
                owner,
                list,
            })
        } else {
            Err(io::Error::from_raw_os_error(code.cast_signed()))
        }
    }

    /// Whether the list gives nobody but `user` anything, and takes nothing over from the
    /// directory, now or later. An entry of a kind that is not known here gives something.
    fn grants_only(&self, user: &User) -> io::Result<bool> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid until it is dropped, and both numbers are writable.
        done(unsafe {
            GetSecurityDescriptorControl(self.memory, &raw mut control, &raw mut revision)
        })?;
        if self.list.is_null() || control & SE_DACL_PROTECTED == 0 {
            return Ok(false);
        }
        // SAFETY: the list is not null, and valid as long as the descriptor.
        let entries = unsafe { (*self.list).AceCount };
        for index in 0..entries {
            let mut entry = ptr::null_mut();
            // SAFETY: as above, and `entry` is writable.
            done(unsafe { GetAce(self.list, index.into(), &raw mut entry) })?;
            // SAFETY: the entry is in the list and begins with a header, whatever its kind.
            let kind = unsafe { (*entry.cast::<ACE_HEADER>()).AceType };
            let harmless = match u32::from(kind) {
                ACCESS_DENIED_ACE_TYPE => true,
                ACCESS_ALLOWED_ACE_TYPE => {
                    // SAFETY: in an entry of this kind the SID begins there.
                    let sid = unsafe { entry.byte_add(offset_of!(ACCESS_ALLOWED_ACE, SidStart)) };
                    user.is(sid)
                }
                _ => false,
            };
            if !harmless {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: `GetSecurityInfo` succeeded and allocated it for its caller to free.
        unsafe { LocalFree(self.memory) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{KeyLog, file_keylog};
    use alloc::format;
    use std::fs;
    use straumr_test_base::{Scratch, skipped};

    #[test]
    fn effective_token_matches_windows_sdk() {
        use std::os::windows::io::OwnedHandle;
        use windows_sys::Win32::{
            Security::{TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };

        // Check the SDK inline's result against a separately opened process token.
        // The next test checks the case where the thread identity takes precedence.
        fn id(token: HANDLE) -> (i32, u32) {
            let mut info = TOKEN_STATISTICS::default();
            let mut used = 0;
            // SAFETY: the handle has query access and the buffer holds one statistics record.
            done(unsafe {
                GetTokenInformation(
                    token,
                    TokenStatistics,
                    (&raw mut info).cast(),
                    size::<TOKEN_STATISTICS>().unwrap(),
                    &raw mut used,
                )
            })
            .unwrap();
            (info.TokenId.HighPart, info.TokenId.LowPart)
        }
        let mut token = ptr::null_mut();
        // SAFETY: the current process is live and token is writable.
        done(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })
            .unwrap();
        // SAFETY: the successful call returned a new owned handle.
        let process = unsafe { OwnedHandle::from_raw_handle(token) };
        assert_eq!(id(effective_token()), id(process.as_raw_handle()));
    }

    #[test]
    fn effective_token_follows_impersonation() {
        use windows_sys::Win32::Security::{
            ImpersonateSelf, RevertToSelf, SecurityImpersonation, TOKEN_TYPE, TokenImpersonation,
            TokenPrimary, TokenType,
        };
        fn kind() -> io::Result<TOKEN_TYPE> {
            let mut value: TOKEN_TYPE = 0;
            let mut used = 0;
            let size = size::<TOKEN_TYPE>()?;
            // SAFETY: TokenType writes a TOKEN_TYPE to this aligned buffer.
            done(unsafe {
                GetTokenInformation(
                    effective_token(),
                    TokenType,
                    (&raw mut value).cast(),
                    size,
                    &raw mut used,
                )
            })?;
            Ok(value)
        }
        assert_eq!(kind().unwrap(), TokenPrimary);
        // SAFETY: only the test thread impersonates its own process identity.
        // Obtain the result before any assertions and revert on the same thread.
        done(unsafe { ImpersonateSelf(SecurityImpersonation) }).unwrap();
        let during = kind();
        // SAFETY: pairs the successful ImpersonateSelf above.
        done(unsafe { RevertToSelf() }).unwrap();
        assert_eq!(during.unwrap(), TokenImpersonation);
        assert_eq!(kind().unwrap(), TokenPrimary);
    }

    // Install a protected list so the file case fails specifically on the
    // extra grant, even though its owner and inheritance settings are right.
    fn grant_everyone(path: &Path, directory: bool) {
        use windows_sys::Win32::{
            Security::{
                AddAccessAllowedAceEx, Authorization::SetNamedSecurityInfoW, CONTAINER_INHERIT_ACE,
                CreateWellKnownSid, OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
                WinWorldSid,
            },
            Storage::FileSystem::FILE_GENERIC_READ,
        };
        let path = verbatim(path).unwrap();
        let user = User::effective().unwrap();
        let mut world = [0_u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
        let mut len = SECURITY_MAX_SID_SIZE;
        let sid = world.as_mut_ptr().cast();
        let mut storage = [0_u32; (2 * ACL_SIZE).div_ceil(4)];
        let bytes = u32::try_from(size_of_val(&storage)).unwrap();
        let acl = storage.as_mut_ptr().cast();
        let (flags, access) = if directory {
            (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, FILE_ALL_ACCESS)
        } else {
            (0, FILE_GENERIC_READ)
        };
        // SAFETY: the two DWORD-aligned buffers hold a maximum SID and a list
        // with two such grants. Both SIDs, the list and the terminated name
        // stay live until Windows has copied the list.
        unsafe {
            done(CreateWellKnownSid(
                WinWorldSid,
                ptr::null_mut(),
                sid,
                &raw mut len,
            ))
            .unwrap();
            done(InitializeAcl(acl, bytes, ACL_REVISION)).unwrap();
            done(AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                user.sid(),
            ))
            .unwrap();
            done(AddAccessAllowedAceEx(acl, ACL_REVISION, flags, access, sid)).unwrap();
            assert_eq!(
                SetNamedSecurityInfoW(
                    path.0.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    acl,
                    ptr::null()
                ),
                ERROR_SUCCESS
            );
        }
    }

    /// A directory whose new files anybody may read and change.
    fn open_directory() -> Scratch {
        let scratch = Scratch::new("keylog");
        grant_everyone(scratch.path(), true);
        scratch
    }

    fn private(path: &Path) -> bool {
        let user = User::effective().unwrap();
        let descriptor = Descriptor::of(&File::open(path).unwrap()).unwrap();
        user.is(descriptor.owner) && descriptor.grants_only(&user).unwrap()
    }

    fn log(path: &Path) {
        let sink = file_keylog(
            path,
            if path.exists() {
                KeyLogMode::Append
            } else {
                KeyLogMode::CreateNew
            },
            4096,
        )
        .unwrap();
        sink.log(crate::tls::KeyLogRecord {
            random: &[1; 32],
            value: crate::tls::keylog::Logged::Master(&[2; 48]),
        });
    }

    /// In a directory that everybody may read, a log is for its user alone, and is taken again
    /// by the next run, which appends.
    #[test]
    fn file_keylog_is_private_in_an_open_directory() {
        let scratch = open_directory();
        let ordinary = scratch.path().join("ordinary.txt");
        fs::write(&ordinary, b"x").unwrap();
        assert!(!private(&ordinary), "the directory gives nothing on");

        let path = scratch.path().join("keys.log");
        log(&path);
        assert!(private(&path));
        // Not by the same code that decides.
        let descriptor = Descriptor::of(&File::open(&path).unwrap()).unwrap();
        // SAFETY: the list is that of a valid descriptor, and its first entry gives something,
        // so it has a mask.
        let (entries, kind, mask) = unsafe {
            let mut entry = ptr::null_mut();
            done(GetAce(descriptor.list, 0, &raw mut entry)).unwrap();
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            (
                (*descriptor.list).AceCount,
                (*entry).Header.AceType,
                (*entry).Mask,
            )
        };
        assert_eq!((entries, mask), (1, FILE_ALL_ACCESS));
        assert_eq!(u32::from(kind), ACCESS_ALLOWED_ACE_TYPE);
        let once = fs::read(&path).unwrap();
        assert!(!once.is_empty());
        log(&path);
        assert!(private(&path));
        assert_eq!(fs::read(&path).unwrap(), [&once[..], &once].concat());

        // Longer than a path may be without the prefix.
        let mut deep = scratch.path().to_path_buf();
        for _ in 0..6 {
            deep.push("d".repeat(60));
        }
        fs::create_dir_all(&deep).unwrap();
        let path = deep.join("keys.log");
        log(&path);
        assert!(private(&path));
    }

    /// What others may read, or what is no file of its own, gets nothing and stays as it is.
    #[test]
    fn file_keylog_refuses_what_others_may_read() {
        let scratch = open_directory();
        let dir = scratch.path();

        let ordinary = dir.join("ordinary.txt");
        fs::write(&ordinary, b"before").unwrap();
        assert!(file_keylog(&ordinary, KeyLogMode::Append, 4096).is_err());
        assert_eq!(fs::read(&ordinary).unwrap(), b"before");
        assert!(!private(&ordinary));

        // Our own, until somebody else is let in.
        let path = dir.join("keys.log");
        log(&path);
        let before = fs::read(&path).unwrap();
        grant_everyone(&path, false);
        assert!(!private(&path));
        assert!(file_keylog(&path, KeyLogMode::Append, 4096).is_err());

        assert_eq!(fs::read(&path).unwrap(), before);
        let linked = dir.join("linked.log");
        log(&linked);
        fs::hard_link(&linked, dir.join("second-name.log")).unwrap();
        assert!(file_keylog(&linked, KeyLogMode::Append, 4096).is_err());

        assert!(file_keylog(dir, KeyLogMode::Append, 4096).is_err());
        assert!(file_keylog(Path::new(r"\\.\NUL"), KeyLogMode::Append, 4096).is_err());
        let stream = format!("{}:stream", dir.join("keys2.log").display());
        assert!(file_keylog(Path::new(&stream), KeyLogMode::CreateNew, 4096).is_err());
        assert!(!dir.join("keys2.log").exists());
    }

    #[test]
    fn file_keylog_does_not_follow_a_link() {
        /// ERROR_PRIVILEGE_NOT_HELD: who may make links is a setting of the system.
        const NOT_ALLOWED: i32 =
            windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD.cast_signed();
        let scratch = open_directory();
        let target = scratch.path().join("keys.log");
        log(&target);
        let before = fs::read(&target).unwrap();
        let link = scratch.path().join("link.log");
        match std::os::windows::fs::symlink_file(&target, &link) {
            Err(error) if error.raw_os_error() == Some(NOT_ALLOWED) => {
                skipped("this user may not make symbolic links");
                return;
            }
            made => made.unwrap(),
        }
        assert!(file_keylog(&link, KeyLogMode::Append, 4096).is_err());
        // Without the look at the path that comes first.
        assert!(open_private(&link, KeyLogMode::Append).is_err());
        assert_eq!(fs::read(&target).unwrap(), before);
    }

    #[test]
    fn a_path_is_made_verbatim() {
        let made = |path: &str| {
            let path = verbatim(Path::new(path)).ok()?;
            let (nul, path) = path.0.split_last().unwrap();
            assert_eq!(*nul, 0);
            Some(alloc::string::String::from_utf16(path).unwrap())
        };
        for (path, expected) in [
            (r"C:\logs\keys", Some(r"\\?\C:\logs\keys")),
            (r"C:/logs/../keys", Some(r"\\?\C:\keys")),
            (r"\\server\share\keys", Some(r"\\?\UNC\server\share\keys")),
            (r"\\?\C:\logs\keys", Some(r"\\?\C:\logs\keys")),
            (r"\\.\pipe\keys", None),
            (r"\\?\GLOBALROOT\Device\keys", None),
            (r"C:\logs\keys:stream", None),
            (r"\\?\C:\logs\ke\0ys", Some(r"\\?\C:\logs\ke\0ys")),
            ("\\\\?\\C:\\logs\\ke\0ys", None),
            (r"C:\", None),
        ] {
            assert_eq!(made(path).as_deref(), expected, "{path:?}");
        }
    }
}
