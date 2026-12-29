//! Private key log file checks on Unix.
use super::{KeyLogMode, KeyLogRefusal};
const PRIVATE_MODE: u32 = 0o600;

pub(super) fn open_private(
    path: &std::path::Path,
    mode: KeyLogMode,
) -> std::io::Result<std::fs::File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    // Check new and existing files alike on the open handle.
    let uid = rustix::process::geteuid().as_raw();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(mode == KeyLogMode::CreateNew)
        .mode(PRIVATE_MODE)
        // A FIFO with no reader would block before the handle check.
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::other(KeyLogRefusal::FileKind));
    }
    same_entry(path, &meta)?;
    // Refuse a foreign or multiply linked file before changing its mode.
    check_owner(meta.uid(), uid, meta.nlink())?;
    f.set_permissions(std::fs::Permissions::from_mode(PRIVATE_MODE))?;
    check_private(&f, uid)?;
    Ok(f)
}

/// Check what the filesystem actually applied, including on a fresh file.
/// Some filesystems present fixed permissions even after a successful chmod.
pub(super) fn check_private(file: &std::fs::File, uid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    check_owner(meta.uid(), uid, meta.nlink())?;
    if meta.mode() & 0o7777 != PRIVATE_MODE {
        return Err(std::io::Error::other(KeyLogRefusal::Mode));
    }
    Ok(())
}

/// Refuses the opened handle unless `path` names that same file directly:
/// an entry that is no link, on the handle's device and inode. Checked after
/// the open to catch changes between opening and checking the path.
pub(super) fn same_entry(
    path: &std::path::Path,
    opened: &std::fs::Metadata,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let named = std::fs::symlink_metadata(path)?;
    if named.file_type().is_symlink() || named.dev() != opened.dev() || named.ino() != opened.ino()
    {
        return Err(std::io::Error::other(KeyLogRefusal::ChangedEntry));
    }
    Ok(())
}

/// Whether a keylog file may receive secrets: it must be owned
/// by `process_uid` (the effective user id of this process) and be the
/// only link to its inode. A file owned by anyone else stays readable - and
/// re-`chmod`-able - by that owner whatever mode we set; a second hard link
/// is a second name for the secrets that this call knows nothing about.
pub(super) fn check_owner(file_uid: u32, process_uid: u32, nlink: u64) -> std::io::Result<()> {
    if file_uid != process_uid {
        return Err(std::io::Error::other(KeyLogRefusal::Owner));
    }
    if nlink != 1 {
        return Err(std::io::Error::other(KeyLogRefusal::LinkCount));
    }
    Ok(())
}
