//! Unix socket path handling. The identity check is adapted from net-io
//! local.rs and the stale-socket probe from rama-unix, both under MIT. See NOTICE.
use crate::tuning::streaming::{PATH_LOCK_PATIENCE, PATH_LOCK_PAUSE};
use std::{
    ffi::OsString,
    fs::{File, TryLockError},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// A local decision while binding a Unix listener. System errors pass through unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnixBindError {
    MissingParent,
    UnsafeParent,
    Replaced,
    Occupied,
    Live,
    InvalidLock,
    LockBusy,
    MissingName,
}
impl UnixBindError {
    pub fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref().copied()
    }
}
impl std::fmt::Display for UnixBindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {Self::MissingParent => "socket path has no parent",
Self::UnsafeParent => "Unix socket parent must be owned by the server user or root and have no group or world write access",
Self::Replaced => "the bound path is not a Unix socket",
Self::Occupied => "the Unix socket path exists and is not a socket",
Self::Live => "Unix socket path is in use",
Self::InvalidLock => "the Unix socket lock is not a stable regular file",
Self::LockBusy => "the Unix socket lock is busy",
Self::MissingName => "socket path has no file name",
})
    }
}
impl std::error::Error for UnixBindError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UnixBindError {}
pub(super) fn lock_name(socket: &Path) -> io::Result<PathBuf> {
    let mut name = OsString::from(".");
    name.push(
        socket.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, UnixBindError::MissingName)
        })?,
    );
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
        binding: straumr_base::ids::BindingId,
        operation: crate::model::PathOperation,
    ) -> Option<Self> {
        Self::take(socket, PATH_LOCK_PATIENCE)
            .inspect_err(|error| {
                // diagnostics only: this is for a path, before and after any server.
                straumr_diagnostics::report!(crate::telemetry::Event::ServerPathLockUnavailable {
                    binding,
                    operation,
                    kind: crate::events::io_code(error)
                });
            })
            .ok()
    }

    /// Fails if the file cannot be made or the file system has no locks, and
    /// with `WouldBlock` if somebody keeps it for longer than `patience`.
    /// Production waits on other processes in system time. Tests can drive
    /// both elapsed time and each pause through `take_with`.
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
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    UnixBindError::InvalidLock,
                ));
            }
            match file.try_lock() {
                Ok(()) => {
                    let named = std::fs::symlink_metadata(&name)?;
                    if named.len() != 0
                        || named.nlink() != 1
                        || FileId::of(&meta) != FileId::of(&named)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            UnixBindError::InvalidLock,
                        ));
                    }
                    return Ok(Self { _file: file });
                }
                Err(TryLockError::WouldBlock) => pause(),
                Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(TryLockError::Error(error)) => return Err(error),
            }
            if elapsed() >= patience {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    UnixBindError::LockBusy,
                ));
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
    pub(super) binding: straumr_base::ids::BindingId,
    path: PathBuf,
    id: FileId,
    /// As long as this is open the system gives the number of the file to no other, so whatever
    /// has it is the socket that was bound here.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    _held: File,
}
impl SocketFile {
    /// `path` is absolute and just bound.
    fn new(path: PathBuf, binding: straumr_base::ids::BindingId) -> io::Result<Self> {
        // If metadata lookup fails, ownership of the pathname cannot be
        // established. Unlinking here could remove a replacement.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use rustix::fs::{Mode, OFlags, open};
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let held = File::from(open(&path, flags, Mode::empty())?);
            Ok(Self {
                id: identity(&held.metadata()?)?,
                path,
                binding,
                _held: held,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Ok(Self {
            id: identity(&std::fs::symlink_metadata(&path)?)?,
            path,
            binding,
        })
    }
}
/// Nobody else may be able to put a file in the place of the socket.
fn check_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, UnixBindError::MissingParent))?;
    let directory = std::fs::metadata(parent)?;
    let owner = directory.uid();
    if !directory.is_dir()
        || directory.mode() & 0o022 != 0
        || (owner != 0 && owner != rustix::process::geteuid().as_raw())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            UnixBindError::UnsafeParent,
        ));
    }
    Ok(())
}

pub(super) fn bind(path: PathBuf) -> io::Result<(std::os::unix::net::UnixListener, SocketFile)> {
    let path = std::path::absolute(path)?;
    check_parent(&path)?;
    let binding = straumr_base::ids::BindingId::next();
    // Without serialization the kernel can still claim a free name. Only
    // a locked binder may probe and remove a stale one, including on restart.
    let lock = PathLock::take_or_report(&path, binding, crate::model::PathOperation::Bind);
    if let Some(guard) = &lock {
        prepare(&path, guard)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    let file = SocketFile::new(path, binding)?;
    Ok((listener, file))
}

fn identity(meta: &std::fs::Metadata) -> io::Result<FileId> {
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            UnixBindError::Replaced,
        ));
    }
    Ok(FileId::of(meta))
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
                crate::model::PathOperation::Cleanup,
            )
            && self.ours()?
        {
            return self.remove(&lock);
        }
        Ok(())
    }

    /// It is not asked whether somebody listens there. The child of a fork has a copy of the
    /// listener until its exec, so for a moment that could be any program that is being started.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn remove(&self, _guard: &PathLock) -> io::Result<()> {
        unlink(&self.path)
    }

    /// The same inode can now belong to a listener of somebody else. Or a child of this process
    /// still has a copy of ours, between its fork and its exec, which is soon over.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn remove(&self, guard: &PathLock) -> io::Result<()> {
        // real-time: it waits for other processes.
        let start = Instant::now();
        loop {
            match prepare(&self.path, guard) {
                Err(error) if UnixBindError::of(&error) == Some(UnixBindError::Live) => {}
                result => return result,
            }
            // real-time: a child of this process is on its way to its exec.
            if start.elapsed() >= PATH_LOCK_PATIENCE {
                return Ok(());
            }
            // real-time: as above.
            thread::sleep(PATH_LOCK_PAUSE);
        }
    }
}

fn unlink(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            cleanup_failed(self.binding, &error);
        }
    }
}

pub(super) fn cleanup_failed(binding: straumr_base::ids::BindingId, error: &io::Error) {
    // diagnostics only: this is for a path, whether or not a server has served it.
    straumr_diagnostics::report!(crate::telemetry::Event::ServerSocketCleanupFailed {
        binding,
        kind: crate::events::io_code(error)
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
            UnixBindError::Occupied,
        ));
    }
    // On the BSDs a stream connect is also refused by a live listener whose
    // backlog is full; a datagram connect is refused only when nothing is
    // bound to the path, so a working server's socket is never deleted.
    let probe = std::os::unix::net::UnixDatagram::unbound()?;
    probe.set_nonblocking(true)?;
    stale(probe.connect(path))?;
    unlink(path)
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
        UnixBindError::Live,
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
    use straumr_test_base::Scratch;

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
        let scratch = straumr_test_base::Scratch::new("socket-errors");
        let file = scratch.path().join("private.sock");
        std::fs::write(&file, "data").unwrap();
        let meta = fs::symlink_metadata(&file).unwrap();
        for error in [identity(&meta).unwrap_err(), prepare(&file).unwrap_err()] {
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
        let scratch = straumr_test_base::Scratch::new("socket-permissions");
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
        let scratch = straumr_test_base::Scratch::new("stale");
        let dir = scratch.path();
        let path = dir.join("s.sock");
        // std listeners leave their socket file behind.
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        prepare(&path).unwrap();
        assert!(!path.exists());
    }

    /// The child of a fork has every descriptor until its exec, also those that close with that.
    #[test]
    fn a_copy_of_the_listener_in_a_child_does_not_keep_the_path() {
        let scratch = Scratch::new("copied");
        let path = scratch.path().join("s.sock");
        let (listener, file) = bind(path.clone()).unwrap();
        let copy = listener.try_clone().unwrap();
        drop(listener);
        if cfg!(any(target_os = "linux", target_os = "android")) {
            drop(file);
            assert!(!path.exists());
            drop(copy);
        } else {
            // Here it is waited for.
            let cleanup = thread::spawn(move || drop(file));
            drop(copy);
            cleanup.join().unwrap();
            assert!(!path.exists());
        }
    }

    /// The path of a server that took it over stays, whichever number its file has.
    #[test]
    fn cleanup_leaves_the_socket_of_a_successor() {
        let scratch = Scratch::new("successor");
        let path = scratch.path().join("s.sock");
        for _ in 0..16 {
            let (listener, file) = bind(path.clone()).unwrap();
            fs::remove_file(&path).unwrap();
            let (next, own) = bind(path.clone()).unwrap();
            drop((listener, file));
            UnixStream::connect(&path).unwrap();
            next.accept().unwrap();
            drop((next, own));
            assert!(!path.exists());
        }
    }

    #[test]
    fn a_missing_path_is_fine() {
        let scratch = straumr_test_base::Scratch::new("missing");
        let dir = scratch.path();
        prepare(&dir.join("none.sock")).unwrap();
    }

    #[test]
    fn a_live_listener_keeps_its_path() {
        let scratch = straumr_test_base::Scratch::new("live");
        let dir = scratch.path();
        let path = dir.join("live.sock");
        let live = UnixListener::bind(&path).unwrap();
        let dgram = dir.join("dgram.sock");
        let _d = std::os::unix::net::UnixDatagram::bind(&dgram).unwrap();
        for p in [&path, &dgram] {
            let error = prepare(p).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert_eq!(
                super::UnixBindError::of(&error),
                Some(super::UnixBindError::Live)
            );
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
        let scratch = straumr_test_base::Scratch::new("other");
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
        rx.recv_timeout(straumr_test_wait::patience()).unwrap();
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
        rx.recv_timeout(straumr_test_wait::patience())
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
        use crate::{model::PathOperation, telemetry::Event};
        let (binding, reports) = straumr_diagnostics::gather(|| {
            let (listener, file) = bind(path.clone()).unwrap();
            let binding = file.binding;
            drop(listener);
            drop(file);
            binding
        });
        assert!(path.exists());
        assert_eq!(reports.len(), 2);
        for (report, expected) in reports
            .iter()
            .zip([PathOperation::Bind, PathOperation::Cleanup])
        {
            assert!(matches!(report.get::<Event>(),
                Some(Event::ServerPathLockUnavailable { binding: id, operation, .. })
                if id == binding && operation == expected));
        }
        assert_eq!(
            bind(path.clone()).err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        assert!(path.exists());
        fs::remove_dir(&name).unwrap();
        // Once the lock is available a restart can reclaim the stale socket.
        drop(bind(path.clone()).unwrap());
        assert!(only_lock(scratch.path()));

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
