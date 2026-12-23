//! Unix socket path handling. The identity check is adapted from net-io
//! local.rs and the stale-socket probe from rama-unix, both under MIT. See NOTICE.
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

pub(super) struct SocketFile {
    path: PathBuf,
    id: (u64, u64),
}
impl SocketFile {
    /// `path` is absolute and just bound.
    fn new(path: PathBuf) -> io::Result<Self> {
        // If metadata lookup fails, ownership of the pathname cannot be
        // established. Unlinking here could remove a replacement.
        let id = identity(&path)?;
        Ok(Self { path, id })
    }
}
/// Serialize the check and unlink with other binders and retiring
/// listeners, including those in another process. The socket itself is
/// replaced, so use the containing directory as the stable lock object.
fn lock_parent(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    let directory = std::fs::metadata(parent)?;
    let owner = directory.uid();
    if !directory.is_dir()
        || directory.mode() & 0o022 != 0
        || (owner != 0 && owner != rustix::process::geteuid().as_raw())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix socket parent must be owned by the server user or root and have no group or world write access",
        ));
    }
    let file = File::open(parent)?;
    file.lock()?;
    let locked = file.metadata()?;
    if (locked.dev(), locked.ino()) != (directory.dev(), directory.ino()) {
        return Err(io::Error::other("Unix socket parent changed while binding"));
    }
    Ok(file)
}

pub(super) fn bind(path: PathBuf) -> io::Result<(std::os::unix::net::UnixListener, SocketFile)> {
    let path = std::path::absolute(path)?;
    let _guard = lock_parent(&path)?;
    prepare(&path)?;
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    let file = SocketFile::new(path)?;
    Ok((listener, file))
}

fn identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bound path is not a Unix socket",
        ));
    }
    Ok((meta.dev(), meta.ino()))
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        // The listener is closed first. A later bind can even reuse
        // its inode, so check for a live socket under the lock too.
        if let Ok(_guard) = lock_parent(&self.path)
            && identity(&self.path).ok() == Some(self.id)
        {
            drop(prepare(&self.path));
        }
    }
}

/// Clear `path` for a bind: remove a socket file that no listener serves, as
/// a SIGKILL, OOM kill or abort leaves behind. A missing path is fine. Anything
/// that is not a socket, a symlink included, is `AlreadyExists` and is never
/// removed; a live listener is `AddrInUse`.
fn prepare(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the Unix socket path exists and is not a socket",
        ));
    }
    // On the BSDs a stream connect is also refused by a live listener whose
    // backlog is full; a datagram connect is refused only when nothing is
    // bound to the path, so a working server's socket is never deleted.
    let probe = std::os::unix::net::UnixDatagram::unbound()?;
    probe.set_nonblocking(true)?;
    match probe.connect(path) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "unix socket path is served by a live listener",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{bind, identity, prepare};
    use std::{io, os::unix::net::UnixListener};

    #[test]
    fn web_contract_socket_errors_preserve_the_cause_and_omit_the_path() {
        let scratch = straumr_test_support::Scratch::new("socket-errors");
        let file = scratch.path().join("private.sock");
        std::fs::write(&file, "data").unwrap();
        for error in [identity(&file).unwrap_err(), prepare(&file).unwrap_err()] {
            assert!(!format!("{error:?}").contains("private.sock"));
        }
        // Fits in a filesystem component, but not in sockaddr_un.
        let long = scratch.path().join("x".repeat(200));
        let direct = UnixListener::bind(&long).unwrap_err();
        let error = bind(long).err().unwrap();
        assert_eq!(error.kind(), direct.kind());
        assert_eq!(error.raw_os_error(), direct.raw_os_error());
        assert_eq!(error.to_string(), direct.to_string());
    }

    #[test]
    fn bind_checks_parent_permissions_before_touching_the_path() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = straumr_test_support::Scratch::new("socket-permissions");
        let directory = scratch.path().join("group-writable");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o770)).unwrap();
        let path = directory.join("server.sock");
        assert!(
            matches!(bind(path.clone()), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_stale_socket_is_removed() {
        let scratch = straumr_test_support::Scratch::new("stale");
        let dir = scratch.path();
        let path = dir.join("s.sock");
        // std listeners leave their socket file behind.
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        prepare(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_missing_path_is_fine() {
        let scratch = straumr_test_support::Scratch::new("missing");
        let dir = scratch.path();
        prepare(&dir.join("none.sock")).unwrap();
    }

    #[test]
    fn a_live_listener_keeps_its_path() {
        let scratch = straumr_test_support::Scratch::new("live");
        let dir = scratch.path();
        let path = dir.join("live.sock");
        let live = UnixListener::bind(&path).unwrap();
        let dgram = dir.join("dgram.sock");
        let _d = std::os::unix::net::UnixDatagram::bind(&dgram).unwrap();
        for p in [&path, &dgram] {
            assert_eq!(prepare(p).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        }
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        live.accept().unwrap();
    }

    #[test]
    fn other_files_are_left_alone() {
        let scratch = straumr_test_support::Scratch::new("other");
        let dir = scratch.path();
        let file = dir.join("file.sock");
        std::fs::write(&file, "data").unwrap();
        let stale = dir.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&stale, &link).unwrap();
        for p in [file.as_path(), link.as_path(), dir] {
            assert_eq!(prepare(p).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "data");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(stale.exists());
    }

    #[test]
    fn web_driver_a_restart_serializes_stale_removal_and_cleanup() {
        use std::{sync::mpsc, thread, time::Duration};

        let scratch = straumr_test_support::Scratch::new("restart");
        let path = scratch.path().join("s.sock");
        let (listener, file) = bind(path.clone()).unwrap();
        drop(listener);
        // Suspend a restart between finding the stale socket and unlinking it.
        // The old owner's cleanup must wait for the restart to finish.
        let directory = std::fs::File::open(scratch.path()).unwrap();
        directory.lock().unwrap();
        let (tx, rx) = mpsc::channel();
        let cleanup = thread::spawn(move || {
            tx.send(()).unwrap();
            drop(file);
            tx.send(()).unwrap();
        });
        rx.recv().unwrap();
        let waited = rx.recv_timeout(Duration::from_millis(100));
        assert_eq!(waited, Err(mpsc::RecvTimeoutError::Timeout));
        prepare(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(directory);
        cleanup.join().unwrap();
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        replacement.accept().unwrap();
    }
}
