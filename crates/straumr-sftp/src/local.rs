//! Named local files. How one is opened is written once for both drivers.
//!
//! What a dropped Tokio call has on its way to a file is the business of `gate`.

use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(feature = "tokio")]
use std::sync::Arc;

/// Opens a local file, and gives its length too. `None` at once for whatever is not a
/// regular one: opening a named pipe would wait for its other end, where no timeout of a
/// session reaches.
#[expect(
    clippy::disallowed_methods,
    reason = "regular file checks surround this open"
)]
pub(crate) fn open_regular(
    path: &Path,
    options: &mut OpenOptions,
) -> io::Result<Option<(File, crate::ByteCount)>> {
    // The look at the open file does not make up for this one: opening a device or a pipe
    // can already do something to it or to its other end.
    match path.metadata() {
        Ok(meta) if !meta.is_file() => return Ok(None),
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    // A FIFO can replace the file between metadata and open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    Ok(meta
        .is_file()
        .then_some((file, crate::ByteCount::new(meta.len()))))
}

/// Operation and cause travel together through the local adapters.
#[derive(Debug)]
pub(crate) struct Step {
    pub(crate) operation: crate::LocalOp,
    pub(crate) source: crate::LocalFault,
}
pub(crate) type LocalResult<T> = Result<T, Step>;
impl Step {
    pub(crate) fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }
    pub(crate) fn error(self) -> crate::Error {
        crate::Error::Local {
            operation: self.operation,
            source: self.source,
        }
    }
}
pub(crate) fn at(operation: crate::LocalOp) -> impl FnOnce(io::Error) -> Step {
    move |error| Step {
        operation,
        source: error.into(),
    }
}

/// A regular file that goes on at `offset`, and its length.
fn open_at(
    path: &Path,
    options: &mut OpenOptions,
    offset: crate::Offset,
    operation: crate::LocalOp,
) -> LocalResult<(File, crate::ByteCount)> {
    let (mut file, length) = open_regular(path, options)
        .map_err(at(operation))?
        .ok_or(Step {
            operation,
            source: crate::LocalFault::NotRegular,
        })?;
    if length < offset.prefix() {
        return Err(Step {
            operation,
            source: crate::LocalFault::ShortPrefix {
                required: offset,
                actual: length,
            },
        });
    }
    if offset.get() != 0 {
        file.seek(SeekFrom::Start(offset.get()))
            .map_err(at(crate::LocalOp::Seek))?;
    }
    Ok((file, length))
}

fn open_source(path: &Path, offset: crate::Offset) -> LocalResult<File> {
    open_at(
        path,
        OpenOptions::new().read(true),
        offset,
        crate::LocalOp::OpenSource,
    )
    .map(|(file, _)| file)
}

fn open_target(path: &Path, offset: crate::Offset) -> LocalResult<File> {
    open_target_with(path, offset, File::set_len)
}

fn open_target_with(
    path: &Path,
    offset: crate::Offset,
    resize: impl FnOnce(&File, u64) -> io::Result<()>,
) -> LocalResult<File> {
    let options = &mut OpenOptions::new();
    let (file, length) = open_at(
        path,
        options.write(true).create(offset.get() == 0),
        offset,
        crate::LocalOp::OpenTarget,
    )?;
    // Only where there is something to cut off. ext4 as it is usually mounted writes a file out
    // as it is closed if it was cut to nothing, also one that had just been made.
    if length > offset.prefix() {
        resize(&file, offset.get()).map_err(at(crate::LocalOp::Resize))?;
    }
    Ok(file)
}

/// A local transfer name resolved once. Pass the same value to both drivers,
/// retries and `tokio::local_file_at_rest` to keep using the same path after
/// a working directory change. The gate orders individual outstanding writes.
/// Links, alternate spellings and case variants can have independent gates.
/// A blocking call waits for a previous step without a session timer.
///
/// Resolution does not check confinement or ownership. Use a trusted directory.
/// Named transfers follow links and may truncate existing regular files.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalPath(PathBuf);

impl AsRef<Path> for LocalPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl LocalPath {
    /// Create an exclusive destination under trusted parents. Pass the returned
    /// file to the streaming download method. Existing names, including dangling
    /// links, fail. Unix requests mode 0600. Other hosts inherit access controls.
    #[expect(
        clippy::disallowed_methods,
        reason = "exclusive creation cannot open an existing device or pipe"
    )]
    pub fn create_new(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.write(true).create_new(true).open(&self.0)
    }

    /// Create one new file relative to an already opened directory, without
    /// following links or resolving any intermediate name. The file stays bound
    /// to the opened object even if someone subsequently replaces its name.
    /// Unix requests mode 0600. Other hosts return Unsupported.
    pub fn create_new_in(directory: &File, name: &Path) -> io::Result<File> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, openat};
            if name.file_name() != Some(name.as_os_str()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(openat(
                directory,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?
            .into())
        }
        #[cfg(not(unix))]
        {
            let _ = (directory, name);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Resolve a name relative to an absolute base without consulting the current directory.
    /// An absolute name overrides the base. Drive-relative names are refused.
    pub fn under(base: &Path, name: &Path) -> io::Result<Self> {
        if !base.is_absolute() || name.as_os_str().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = base.join(name);
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self(path))
    }

    /// Resolve the name now, preserving a trailing slash or dot on Unix.
    pub fn resolve(path: &Path) -> io::Result<Self> {
        Place::new(path).map(|place| Self(place.path))
    }
}

/// The path of a local file, bound to the working directory of now.
pub(crate) struct Place {
    path: PathBuf,
    #[cfg(feature = "tokio")]
    gate: Arc<gate::Gate>,
}

impl Place {
    // Local transfers resolve names when the transfer starts. A reusable SSH
    // template can have been prepared in an entirely different directory.
    #[cfg_attr(
        unix,
        expect(
            clippy::disallowed_methods,
            reason = "resolve a local transfer path at the call boundary"
        )
    )]
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        // Joined to a directory it would be that directory.
        if path.as_os_str().is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        // On Unix `absolute` makes `file` of `file/.`, which must not be opened as
        // that.
        #[cfg(unix)]
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        #[cfg(not(unix))]
        let path = std::path::absolute(path)?;
        Ok(Self {
            #[cfg(feature = "tokio")]
            gate: gate::Gate::of(&path)?,
            path,
        })
    }

    /// Wait until no dropped call of the Tokio driver changes the file any more.
    /// Without that driver there is none.
    fn let_pass_blocking(&self) {
        #[cfg(feature = "tokio")]
        self.gate.pass_blocking();
    }
}

mod blocking {
    use std::fs::File;
    use std::io::{self, Write};
    use std::path::Path;

    use super::{LocalResult, Place, at};
    use crate::LocalOp;

    pub(crate) fn open_upload(path: &Path, offset: crate::Offset) -> LocalResult<File> {
        let place = Place::new(path).map_err(at(LocalOp::OpenSource))?;
        place.let_pass_blocking();
        super::open_source(&place.path, offset)
    }

    /// A local file that is opened by the first write or flush.
    pub(crate) enum BlockingFile {
        Closed(Place, crate::Offset),
        Open(File),
    }

    impl BlockingFile {
        pub(crate) fn new(path: &Path, offset: crate::Offset) -> io::Result<Self> {
            Ok(Self::Closed(Place::new(path)?, offset))
        }

        pub(super) fn file(&mut self) -> LocalResult<&mut File> {
            if let Self::Closed(place, offset) = self {
                place.let_pass_blocking();
                *self = Self::Open(super::open_target(&place.path, *offset)?);
            }
            match self {
                Self::Open(file) => Ok(file),
                Self::Closed(..) => Err(at(LocalOp::OpenTarget)(io::ErrorKind::NotFound.into())),
            }
        }
    }

    impl crate::transport::Sink for BlockingFile {
        fn poll_write(
            &mut self,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<LocalResult<usize>> {
            std::task::Poll::Ready(self.file()?.write(buf).map_err(at(LocalOp::WriteSink)))
        }
        fn poll_flush(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<LocalResult<()>> {
            std::task::Poll::Ready(self.file()?.flush().map_err(at(LocalOp::FlushSink)))
        }
    }
}

/// One step at a time for each path, in the whole process.
///
/// A step of a download, which opens the file or writes to it, runs on a blocking
/// thread and cannot be stopped there. The call that wanted it can be dropped or
/// run out of time meanwhile, and be made again, on another session, with another
/// checkpoint or by the blocking driver. So the step is tied to the path and to
/// nothing of the call:
///
/// - A step holds the gate from before it opens the file until it has changed it.
/// - In there it looks first whether its call still exists, and does nothing if
///   not.
/// - Whoever opens the file passes through the gate before.
///
/// A step that comes to the gate after that finds its call gone, since the drop
/// came before the passage. Only what holds the gate is waited for, never a step
/// that still has no thread: whoever waits may be on the thread it needs.
#[cfg(feature = "tokio")]
mod gate;

#[cfg(feature = "tokio")]
mod tokio;

pub(crate) use blocking::{BlockingFile, open_upload as open_blocking_upload};
#[cfg(feature = "tokio")]
pub(crate) use tokio::{TokioFile, at_rest, open_upload as open_tokio_upload};

#[cfg(test)]
mod open_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn exclusive_targets_never_reopen_existing_names() {
        let dir = straumr_test_support::Scratch::new("sftp-exclusive");
        let target = LocalPath::under(dir.path(), Path::new("target")).unwrap();
        target.create_new().unwrap().write_all(b"old").unwrap();
        assert_eq!(
            target.create_new().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let directory = File::from(
                rustix::fs::open(
                    dir.path(),
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .unwrap(),
            );
            symlink("target", dir.path().join("link")).unwrap();
            for bad in [
                "target",
                "link",
                "../escape",
                "./new",
                "foo/bar",
                "new/",
                "..",
                "",
            ] {
                assert!(LocalPath::create_new_in(&directory, Path::new(bad)).is_err());
            }
            let mut file = LocalPath::create_new_in(&directory, Path::new("new")).unwrap();
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
            let new = dir.path().join("new");
            std::fs::remove_file(&new).unwrap();
            symlink("target", &new).unwrap();
            file.write_all(b"another").unwrap();
        }
        #[cfg(not(unix))]
        assert_eq!(
            LocalPath::create_new_in(
                &open_source(target.as_ref(), crate::Offset::default()).unwrap(),
                Path::new("new")
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(std::fs::read(target).unwrap(), b"old");
    }

    #[test]
    fn local_names_keep_their_base_and_last_component() {
        let dir = straumr_test_support::Scratch::new("sftp-names");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let name = Path::new("file/.");
        let first = LocalPath::under(&a, name).unwrap();
        let second = LocalPath::under(&b, name).unwrap();
        assert_ne!(first.as_ref(), second.as_ref());
        #[cfg(unix)]
        assert_eq!(
            LocalPath::resolve(first.as_ref())
                .unwrap()
                .as_ref()
                .as_os_str(),
            a.join(name).as_os_str()
        );
        assert!(LocalPath::under(Path::new("relative"), name).is_err());
        assert!(LocalPath::under(&a, Path::new("")).is_err());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn hard_links_have_independent_path_gates() {
        let dir = straumr_test_support::Scratch::new("sftp-alias");
        let path = dir.path().join("file");
        let alias = dir.path().join("alias");
        std::fs::write(&path, b"x").unwrap();
        if std::fs::hard_link(&path, &alias).is_err() {
            return;
        }
        let original = Place::new(&path).unwrap();
        let _held = original.gate.try_hold().unwrap();
        assert!(Place::new(&path).unwrap().gate.try_hold().is_none());
        assert!(Place::new(&alias).unwrap().gate.try_hold().is_some());
    }

    #[test]
    fn a_file_is_cut_only_if_it_is_too_long() {
        let dir = straumr_test_support::Scratch::new("sftp-local");
        let path = dir.path().join("file");
        for (before, offset, cut, after) in [
            ("", 0, false, "new"),
            ("old", 3, false, "oldnew"),
            ("older", 3, true, "oldnew"),
            ("older", 0, true, "new"),
        ] {
            let mut file = File::create(&path).unwrap();
            file.write_all(before.as_bytes()).unwrap();
            drop(file);
            let mut requested = None;
            drop(
                open_target_with(&path, crate::Offset::new(offset), |file, size| {
                    requested = Some(size);
                    file.set_len(size)
                })
                .unwrap(),
            );
            assert_eq!(requested, cut.then_some(offset));
            let meta = path.metadata().unwrap();
            assert_eq!(meta.len(), offset);

            std::fs::write(&path, before).unwrap();
            open_target(&path, crate::Offset::new(offset))
                .unwrap()
                .write_all(b"new")
                .unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), after);
        }
        let refused = |offset| {
            open_target(&path, crate::Offset::new(offset))
                .unwrap_err()
                .kind()
        };
        assert_eq!(refused(7), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(refused(1), io::ErrorKind::NotFound);
        open_target(&path, crate::Offset::default()).unwrap();
        assert!(path.exists());
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::transport::Sink;
    use std::future::poll_fn;
    use std::io::Write;
    use std::task::Poll;

    fn runtime() -> ::tokio::runtime::Runtime {
        ::tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    #[test]
    fn who_opens_a_file_waits_for_the_step_that_changes_it() {
        let dir = straumr_test_support::Scratch::new("sftp-local");
        let path = dir.path().join("file");
        std::fs::write(&path, "older").unwrap();
        let gate = Place::new(&path).unwrap().gate;

        for upload in [false, true] {
            let held = gate.try_hold().unwrap();
            let (sender, waiting) = std::sync::mpsc::channel();
            let to = path.clone();
            let other = std::thread::spawn(move || {
                gate::WAITING.set(Some(sender));
                if upload {
                    open_blocking_upload(&to, crate::Offset::default())
                        .map(drop)
                        .unwrap();
                } else {
                    let mut file = BlockingFile::new(&to, crate::Offset::default()).unwrap();
                    file.file().unwrap().write_all(b"new").unwrap();
                }
            });
            waiting
                .recv_timeout(straumr_test_support::patience())
                .unwrap();
            assert!(!other.is_finished());
            if !upload {
                assert_eq!(std::fs::read(&path).unwrap(), b"older");
            }
            drop(held);
            other.join().unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
        }

        runtime().block_on(async {
            let held = gate.try_hold().unwrap();
            let mut sink = TokioFile::new(&path, crate::Offset::default()).unwrap();
            let mut rest = Box::pin(at_rest(&path));
            let mut upload = Box::pin(open_tokio_upload(path.clone(), crate::Offset::default()));
            // Whatever one of them had handed to a thread is done the second time.
            for _ in 0..2 {
                poll_fn(|cx| {
                    assert!(sink.poll_write(cx, b"newer").is_pending());
                    assert!(rest.as_mut().poll(cx).is_pending());
                    assert!(upload.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                ::tokio::task::spawn_blocking(|| {}).await.unwrap();
            }
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            drop(held);
            rest.await.unwrap();
            let wrote = poll_fn(|cx| sink.poll_write(cx, b"newer")).await;
            assert_eq!(wrote.unwrap(), 5);
            upload.await.unwrap();
        });
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
    }

    #[test]
    fn a_step_that_finds_the_gate_taken_gives_its_thread_back() {
        let dir = straumr_test_support::Scratch::new("sftp-local");
        let path = dir.path().join("file");
        let gate = Place::new(&path).unwrap().gate;
        let runtime = runtime();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        drop(runtime.spawn_blocking(move || wait.recv().is_err()));
        let mut sink = TokioFile::new(&path, crate::Offset::default()).unwrap();
        runtime.block_on(async {
            // Past the gate, and behind the other job for the only thread.
            let polled = poll_fn(|cx| Poll::Ready(sink.poll_write(cx, b"new"))).await;
            assert!(polled.is_pending());
            let held = gate.try_hold().unwrap();
            drop(go);
            ::tokio::task::spawn_blocking(|| {}).await.unwrap();
            assert!(!path.exists());
            let polled = poll_fn(|cx| Poll::Ready(sink.poll_write(cx, b"new"))).await;
            assert!(polled.is_pending());
            drop(held);
            let wrote = poll_fn(|cx| sink.poll_write(cx, b"new")).await;
            assert_eq!(wrote.unwrap(), 3);
        });
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }
}
