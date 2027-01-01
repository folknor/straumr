use super::WriterKeyLog;
use alloc::sync::Arc;
/// How the destination is opened. Both modes check the open handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLogMode {
    /// Fail if the destination already exists.
    CreateNew,
    /// Require an existing file.
    Append,
}

/// Path-free policy failure carried by [`std::io::Error::get_ref`].
/// Failures of system calls retain their native error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLogRefusal {
    SymbolicLink,
    FileKind,
    ChangedEntry,
    Owner,
    LinkCount,
    Mode,
    UnsupportedPlatform,
    PermissionsUnsupported,
    AccessList,
    Stream,
    Device,
    Nul,
}

impl core::fmt::Display for KeyLogRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::SymbolicLink => "key log path is a symbolic link",
            Self::FileKind => "key log requires a regular file",
            Self::ChangedEntry => "key log path no longer names the opened file directly",
            Self::Owner => "key log belongs to another user",
            Self::LinkCount => "key log requires exactly one hard link",
            Self::Mode => "key log did not take owner-only read and write permissions",
            Self::UnsupportedPlatform => "this system cannot enforce a private key log file",
            Self::PermissionsUnsupported => "key log volume lacks persistent permissions",
            Self::AccessList => "key log access is not limited to its owner",
            Self::Stream => "key log path does not name a plain file",
            Self::Device => "key log path names a device",
            Self::Nul => "key log path contains a NUL",
        })
    }
}
impl std::error::Error for KeyLogRefusal
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for KeyLogRefusal {}

/// Creates the file `path`, or appends to it, as a [`WriterKeyLog`] ready to register as the
/// `key_log` of a configuration. Whoever reads the file can read the traffic, so its
/// permissions have to be for the effective user alone, and it is refused where that cannot be had.
///
/// `path` itself may not be a symbolic link, and has to be a regular file. A new file has its
/// permissions from its first moment. A file that is there already must
/// belong to the user too, since its owner can always let others in, and have no other hard
/// link. Then the systems differ:
///
/// - On Unix a new file has the mode `0o600`, and one that was there gets it. The owner is
///   compared with the effective user ID, so one that was there is refused if the file system
///   reports another owner for the files of this user. One that refuses the mode makes this fail.
///   A mode does not take back what others have open already, nor does it overrule an access control
///   list of macOS, which a new file can take over from its directory. Neither is looked for.
/// - On Windows a new file has a list of permissions that gives something to the user alone and
///   takes nothing over from the directory. One that was there has to have such a list, as a file
///   has that this function made. Any other is refused and left as it was: delete it, or name a
///   new one. The user is the one that the thread impersonates, if it does. Volumes without permissions, such as FAT, are refused. So is a path to a stream of
///   a file or to a device. Administrators can take ownership of any file.
/// - On other systems it fails with [`ErrorKind::Unsupported`](std::io::ErrorKind::Unsupported).
///
/// Use a private directory controlled by the application. A failed check after opening
/// can leave an empty new file or changed Unix permissions. No file is removed on failure.
/// Share one returned Arc per destination. Concurrent opens for writing
/// through this function fail. Unix locks are advisory, so other programs
/// must cooperate or use separate files. Append requires read access and
/// charges a separating newline if the previous line was incomplete.
///
/// For a file of your own making, on any system, there is [`WriterKeyLog::new`], which checks
/// nothing. The allowance bounds new bytes reserved by this sink, including failed attempts.
/// Existing bytes are excluded. Rotation and retention belong to the caller.
pub fn file_keylog(
    path: &std::path::Path,
    mode: KeyLogMode,
    allowance: u64,
) -> std::io::Result<Arc<WriterKeyLog<std::fs::File>>> {
    // Give a clearer error before the system refuses the link that was opened.
    #[cfg(any(unix, windows))]
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(KeyLogRefusal::SymbolicLink));
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut file = open_private(path, mode)?;
    // Windows denies write sharing at open. Unix locks are advisory.
    #[cfg(unix)]
    file.try_lock()?;
    let partial = if file.metadata()?.len() == 0 {
        false
    } else {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        last != *b"\n"
    };
    let log = WriterKeyLog::for_file(file, allowance, partial);
    Ok(Arc::new(log))
}

#[cfg(windows)]
use super::windows::open_private;

#[cfg(not(any(unix, windows)))]
pub(super) fn open_private(_: &std::path::Path, _: KeyLogMode) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        KeyLogRefusal::UnsupportedPlatform,
    ))
}

#[cfg(unix)]
use super::unix::open_private;
