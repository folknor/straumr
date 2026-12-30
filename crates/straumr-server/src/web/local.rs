//! Unix socket path handling. The identity check is adapted from net-io
//! local.rs and the stale-socket probe from rama-unix, both under MIT. See NOTICE.
use crate::tuning::web::{PATH_LOCK_PATIENCE, PATH_LOCK_PAUSE};
use std::{
    ffi::OsString,
    fs::{File, TryLockError},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(super) fn lock_name(socket: &Path) -> io::Result<PathBuf> {
    let mut name = OsString::from(".");
    name.push(socket.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    name.push(".straumr-lock");
    Ok(socket.with_file_name(name))
}

#[cfg(test)]
thread_local! {
    static CONTENDED: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> = const {std::cell::Cell::new(None)};
}

/// Serializes the check of a socket path and its removal with other binders
/// and retiring listeners, also in other processes.
///
/// The socket is replaced, so it cannot be the lock. Its directory is no good
/// either: whoever can read that can lock it and keep every server waiting,
/// and it need not be readable for us. So this is a file of its own, which
/// cooperating binders leave in place. Unlinking a locked file could let
/// the next binder lock another inode under the same name.
struct PathLock {
    _file: File,
}
impl PathLock {
    fn take_or_report(
        socket: &Path,
        binding: std::num::NonZeroU64,
        operation: straumr_diagnostics::PathOperation,
    ) -> Option<Self> {
        Self::take(socket, PATH_LOCK_PATIENCE)
            .inspect_err(|error| {
                // diagnostics only: this is for a path, before and after any server.
                straumr_diagnostics::report!(
                    straumr_diagnostics::Event::ServerPathLockUnavailable {
                        binding,
                        operation,
                        kind: error.kind()
                    }
                );
            })
            .ok()
    }

    /// Fails if the file cannot be made or the file system has no locks, and
    /// with `WouldBlock` if somebody keeps it for longer than `patience`.
    fn take(socket: &Path, patience: Duration) -> io::Result<Self> {
        // real-time: it waits for other processes.
        let start = Instant::now();
        Self::take_with(
            socket,
            patience,
            // real-time: The filesystem lock is shared with other processes.
            || start.elapsed(),
            || {
                #[cfg(test)]
                if let Some(tx) = CONTENDED.take() {
                    tx.send(()).unwrap();
                }
                // real-time: retry a lock held by a different process.
                thread::sleep(PATH_LOCK_PAUSE);
            },
        )
    }

    fn take_with(
        socket: &Path,
        patience: Duration,
        elapsed: impl Fn() -> Duration,
        pause: impl Fn(),
    ) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let name = lock_name(socket)?;
        // A FIFO must not wait for a reader before the first try, nor may
        // creating the lock create the target of a dangling link.
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        loop {
            let file = File::from(open(&name, flags, Mode::RUSR | Mode::WUSR)?);
            // Even a lock left by a crash is an empty regular file.
            let meta = file.metadata()?;
            if !meta.is_file() || meta.len() != 0 || meta.nlink() > 1 {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            match file.try_lock() {
                Ok(()) => {
                    let named = std::fs::symlink_metadata(&name)?;
                    if named.len() != 0
                        || named.nlink() != 1
                        || FileId::of(&meta) != FileId::of(&named)
                    {
                        return Err(io::ErrorKind::AlreadyExists.into());
                    }
                    return Ok(Self { _file: file });
                }
                Err(TryLockError::WouldBlock) => pause(),
                Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(TryLockError::Error(error)) => return Err(error),
            }
            if elapsed() >= patience {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
    }
}
#[derive(Debug, Eq, PartialEq)]
struct FileId(u64, u64);
impl FileId {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self(meta.dev(), meta.ino())
    }
}

pub(super) struct SocketFile {
    pub(super) binding: std::num::NonZeroU64,
    path: PathBuf,
    id: FileId,
}
impl SocketFile {
    /// `path` is absolute and just bound.
    fn new(path: PathBuf, binding: std::num::NonZeroU64) -> io::Result<Self> {
        // If metadata lookup fails, ownership of the pathname cannot be
        // established. Unlinking here could remove a replacement.
        let id = identity(&path)?;
        Ok(Self { path, id, binding })
    }
}
/// Nobody else may be able to put a file in the place of the socket.
fn check_parent(path: &Path) -> io::Result<()> {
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
    Ok(())
}

pub(super) fn bind(path: PathBuf) -> io::Result<(std::os::unix::net::UnixListener, SocketFile)> {
    let path = std::path::absolute(path)?;
    check_parent(&path)?;
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let binding = straumr_diagnostics::allocate(&LAST);
    let lock = PathLock::take_or_report(&path, binding, straumr_diagnostics::PathOperation::Bind);
    if let Some(guard) = &lock {
        prepare(&path, guard)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    let file = SocketFile::new(path, binding)?;
    Ok((listener, file))
}

fn identity(path: &Path) -> io::Result<FileId> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bound path is not a Unix socket",
        ));
    }
    Ok(FileId::of(&meta))
}
impl SocketFile {
    fn ours(&self) -> io::Result<bool> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => Ok(meta.file_type().is_socket() && FileId::of(&meta) == self.id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn cleanup(&self) -> io::Result<()> {
        if self.ours()?
            && let Some(lock) = PathLock::take_or_report(
                &self.path,
                self.binding,
                straumr_diagnostics::PathOperation::Cleanup,
            )
            && self.ours()?
        {
            // Even the same inode can now belong to a live listener.
            match prepare(&self.path, &lock) {
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                result => return result,
            }
        }
        Ok(())
    }
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            cleanup_failed(self.binding, &error);
        }
    }
}

pub(super) fn cleanup_failed(binding: std::num::NonZeroU64, error: &io::Error) {
    // diagnostics only: this is for a path, whether or not a server has served it.
    straumr_diagnostics::report!(straumr_diagnostics::Event::ServerSocketCleanupFailed {
        binding,
        kind: error.kind()
    });
}

/// Clear `path` for a bind: remove a socket file that no listener serves, as
/// a SIGKILL, OOM kill or abort leaves behind. A missing path is fine. Anything
/// that is not a socket, a symlink included, is `AlreadyExists` and is never
/// removed; a live listener is `AddrInUse`. A socket we may not connect to is
/// left alone with the system's `PermissionDenied`.
fn prepare(path: &Path, _guard: &PathLock) -> io::Result<()> {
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
    stale(probe.connect(path))?;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn stale(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Ok(()),
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::PROTOTYPE.raw_os_error()) => {}
        Err(e) => return Err(e),
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "Unix socket path is in use",
    ))
}

#[cfg(test)]
mod tests {
    use super::{PATH_LOCK_PATIENCE, PathLock, bind, identity};
    use std::{
        fs, io,
        os::unix::{
            fs::PermissionsExt as _,
            net::{UnixListener, UnixStream},
        },
        path::Path,
        sync::{Barrier, mpsc},
        thread,
        time::Duration,
    };
    use straumr_test_support::Scratch;

    fn prepare(path: &Path) -> io::Result<()> {
        let lock = PathLock::take(path, PATH_LOCK_PATIENCE)?;
        super::prepare(path, &lock)
    }

    fn only_lock(directory: &Path) -> bool {
        let entries: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries == [".s.sock.straumr-lock"]
    }

    #[test]
    fn an_inconclusive_probe_preserves_the_system_error() {
        let code = rustix::io::Errno::IO.raw_os_error();
        assert_eq!(
            super::stale(Err(io::Error::from_raw_os_error(code)))
                .unwrap_err()
                .raw_os_error(),
            Some(code)
        );
    }

    #[test]
    fn cleanup_distinguishes_a_failed_lookup_from_a_replacement() {
        let scratch = Scratch::new("lookup");
        let parent = scratch.path().join("parent");
        fs::create_dir(&parent).unwrap();
        // Whatever the umask is.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let path = parent.join("s.sock");
        let (listener, file) = bind(path.clone()).unwrap();
        drop(listener);
        fs::rename(&parent, scratch.path().join("old")).unwrap();
        assert!(!file.ours().unwrap());
        fs::write(&parent, "").unwrap();
        assert_eq!(
            file.cleanup().unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
    }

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
    fn a_socket_that_may_not_be_asked_is_not_called_live() {
        let scratch = Scratch::new("unasked");
        let path = scratch.path().join("s.sock");
        drop(UnixListener::bind(&path).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = io::ErrorKind::PermissionDenied;
        // Root may ask, and so may anybody on some systems.
        if UnixStream::connect(&path).unwrap_err().kind() == denied {
            assert_eq!(prepare(&path).unwrap_err().kind(), denied);
            assert!(path.exists());
        }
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
        fs::create_dir(dir.join("folder")).unwrap();
        for p in [file.as_path(), link.as_path(), &dir.join("folder")] {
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
        let scratch = Scratch::new("restart");
        let path = scratch.path().join("s.sock");
        let (listener, file) = bind(path.clone()).unwrap();
        drop(listener);
        // Suspend a restart between finding the stale socket and unlinking it.
        // The old owner's cleanup must wait for the restart to finish.
        let restart = PathLock::take(&path, PATH_LOCK_PATIENCE).unwrap();
        let (tx, rx) = mpsc::channel();
        let cleanup = thread::spawn(move || {
            super::CONTENDED.set(Some(tx));
            drop(file);
        });
        rx.recv_timeout(straumr_test_support::patience()).unwrap();
        assert!(!cleanup.is_finished());
        super::prepare(&path, &restart).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(restart);
        cleanup.join().unwrap();
        UnixStream::connect(&path).unwrap();
        replacement.accept().unwrap();
    }

    /// Whoever comes second finds a live listener and not a stale file, or it
    /// would take the path from a server that has just started.
    #[test]
    fn one_of_many_restarts_gets_the_path() {
        const SERVERS: usize = 8;
        let scratch = Scratch::new("restarts");
        let path = scratch.path().join("s.sock");
        for _ in 0..16 {
            drop(UnixListener::bind(&path).unwrap());
            let start = Barrier::new(SERVERS);
            let bound: Vec<_> = thread::scope(|scope| {
                let servers: Vec<_> = (0..SERVERS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            bind(path.clone())
                        })
                    })
                    .collect();
                let results = servers.into_iter().map(|server| server.join().unwrap());
                results.filter_map(Result::ok).collect()
            });
            let [(listener, _)] = &bound[..] else {
                panic!("{} servers have the path", bound.len());
            };
            listener.set_nonblocking(true).unwrap();
            UnixStream::connect(&path).unwrap();
            listener.accept().unwrap();
            drop(bound);
            assert!(only_lock(scratch.path()));
        }
    }

    /// Anybody who can read the directory can lock it for any length of time.
    #[test]
    fn a_lock_on_the_directory_holds_nobody_up() {
        let scratch = Scratch::new("directory-lock");
        let directory = fs::File::open(scratch.path()).unwrap();
        directory.lock().unwrap();
        let path = scratch.path().join("s.sock");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(bind(path).map(drop)).unwrap());
        rx.recv_timeout(straumr_test_support::patience())
            .unwrap()
            .unwrap();
        assert!(only_lock(scratch.path()));
    }

    #[test]
    fn the_directory_need_not_be_readable() {
        let scratch = Scratch::new("unreadable");
        let path = scratch.path().join("s.sock");
        let mode = |mode| fs::set_permissions(scratch.path(), fs::Permissions::from_mode(mode));
        mode(0o300).unwrap();
        let bound = bind(path.clone());
        let connected = UnixStream::connect(&path);
        let bound = bound.map(drop);
        mode(0o700).unwrap();
        bound.unwrap();
        connected.unwrap();
        assert!(only_lock(scratch.path()));
    }

    #[test]
    fn a_lock_neither_follows_links_nor_removes_a_replacement() {
        let scratch = Scratch::new("lock-name");
        let path = scratch.path().join("s.sock");
        let name = super::lock_name(&path).unwrap();
        let target = scratch.path().join("missing");
        std::os::unix::fs::symlink(&target, &name).unwrap();
        assert!(PathLock::take(&path, Duration::ZERO).is_err());
        assert!(!target.exists());
        fs::remove_file(&name).unwrap();

        fs::write(&target, "").unwrap();
        fs::hard_link(&target, &name).unwrap();
        assert!(PathLock::take(&path, Duration::ZERO).is_err());
        fs::remove_file(&name).unwrap();

        let held = PathLock::take(&path, PATH_LOCK_PATIENCE).unwrap();
        fs::remove_file(&name).unwrap();
        fs::write(&name, "other").unwrap();
        drop(held);
        assert_eq!(fs::read_to_string(&name).unwrap(), "other");
        drop(bind(path).unwrap());
        assert_eq!(fs::read_to_string(&name).unwrap(), "other");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_fifo_is_never_a_path_lock() {
        use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
        let scratch = Scratch::new("lock-fifo");
        let path = scratch.path().join("s.sock");
        let name = super::lock_name(&path).unwrap();
        mkfifoat(CWD, &name, Mode::RUSR | Mode::WUSR).unwrap();
        // Even a blocking open would return, so a regression cannot hang this test.
        let _reader = open(&name, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty()).unwrap();
        assert!(PathLock::take(&path, Duration::ZERO).is_err());
        assert!(name.exists());
    }

    /// Only a free name can be bound without the lock.
    #[test]
    fn a_path_without_a_lock_is_never_removed() {
        let scratch = Scratch::new("no-lock");
        let path = scratch.path().join("s.sock");
        let name = super::lock_name(&path).unwrap();
        // It cannot be opened as a file.
        fs::create_dir(&name).unwrap();
        assert!(PathLock::take(&path, PATH_LOCK_PATIENCE).is_err());
        drop(UnixListener::bind(&path).unwrap());
        assert_eq!(
            bind(path.clone()).err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        drop(bind(path.clone()).unwrap());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&name).unwrap();

        // Nor is it waited for without end.
        let held = PathLock::take(&path, PATH_LOCK_PATIENCE).unwrap();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let step = super::PATH_LOCK_PAUSE;
        let late = PathLock::take_with(
            &path,
            step * 2,
            || elapsed.get(),
            || elapsed.set(elapsed.get() + step),
        )
        .err();
        assert_eq!(elapsed.get(), step * 2);
        assert_eq!(late.unwrap().kind(), io::ErrorKind::WouldBlock);
        assert!(name.exists());
        drop(held);
        assert!(only_lock(scratch.path()));

        // Preserve even an empty file supplied by the operator.
        fs::write(&name, "").unwrap();
        drop(PathLock::take(&path, PATH_LOCK_PATIENCE).unwrap());
        assert!(only_lock(scratch.path()));
    }
}
