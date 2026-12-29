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
) -> io::Result<Option<(File, u64)>> {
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
    Ok(meta.is_file().then_some((file, meta.len())))
}

/// Preserve the opening step across the stream adapter, which only carries I/O errors.
#[derive(Debug)]
pub(crate) struct Step {
    pub(crate) operation: crate::LocalOp,
    pub(crate) source: crate::IoCause,
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.operation.fmt(f)
    }
}

impl std::error::Error for Step {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source)
    }
}

fn at(operation: crate::LocalOp) -> impl FnOnce(io::Error) -> io::Error {
    move |error| {
        if error.get_ref().is_some_and(|cause| cause.is::<Step>()) {
            return error;
        }
        io::Error::new(
            error.kind(),
            Step {
                operation,
                source: error.into(),
            },
        )
    }
}

/// A regular file that goes on at `offset`, and its length.
fn open_at(path: &Path, options: &mut OpenOptions, offset: u64) -> io::Result<(File, u64)> {
    let (mut file, length) = open_regular(path, options)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "expected a regular local file")
    })?;
    if length < offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the local file is shorter than the checkpoint",
        ));
    }
    if offset != 0 {
        file.seek(SeekFrom::Start(offset))
            .map_err(at(crate::LocalOp::Seek))?;
    }
    Ok((file, length))
}

fn open_source(path: &Path, offset: u64) -> io::Result<File> {
    open_at(path, OpenOptions::new().read(true), offset).map(|(file, _)| file)
}

fn open_target(path: &Path, offset: u64) -> io::Result<File> {
    let options = &mut OpenOptions::new();
    let (file, length) = open_at(path, options.write(true).create(offset == 0), offset)
        .map_err(at(crate::LocalOp::OpenTarget))?;
    // Only where there is something to cut off. ext4 as it is usually mounted writes a file out
    // as it is closed if it was cut to nothing, also one that had just been made.
    if length > offset {
        file.set_len(offset).map_err(at(crate::LocalOp::Resize))?;
    }
    Ok(file)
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

    use super::Place;

    pub(crate) fn open_upload(path: &Path, offset: u64) -> io::Result<File> {
        let place = Place::new(path)?;
        place.let_pass_blocking();
        super::open_source(&place.path, offset)
    }

    /// A local file that is opened by the first write or flush.
    pub(crate) enum BlockingFile {
        Closed(Place, u64),
        Open(File),
    }

    impl BlockingFile {
        pub(crate) fn new(path: &Path, offset: u64) -> io::Result<Self> {
            Ok(Self::Closed(Place::new(path)?, offset))
        }

        fn file(&mut self) -> io::Result<&mut File> {
            if let Self::Closed(place, offset) = self {
                place.let_pass_blocking();
                *self = Self::Open(super::open_target(&place.path, *offset)?);
            }
            match self {
                Self::Open(file) => Ok(file),
                Self::Closed(..) => Err(io::ErrorKind::NotFound.into()),
            }
        }
    }

    impl Write for BlockingFile {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.file()?.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file()?.flush()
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
mod gate {
    use crate::locks::GatesLock;
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, LazyLock, Weak};
    use std::task::{Context, Wake, Waker};
    use std::thread::Thread;

    use ::tokio::sync::Notify;

    pub(super) struct Gate {
        name: PathBuf,
        held: AtomicBool,
        released: Notify,
    }

    pub(super) struct Held<'a>(&'a Gate);

    impl Drop for Held<'_> {
        fn drop(&mut self) {
            self.0.held.store(false, Ordering::Release);
            self.0.released.notify_waiters();
        }
    }

    impl Gate {
        /// The gate of an absolute path. More than one spelling may share it.
        pub(super) fn of(path: &Path) -> io::Result<Arc<Self>> {
            let name = std::path::absolute(path)?;
            let mut gates = GATES.lock();
            let known = gates.get(&name).and_then(Weak::upgrade);
            Ok(known.unwrap_or_else(|| {
                let gate = Arc::new(Self {
                    name: name.clone(),
                    held: AtomicBool::new(false),
                    released: Notify::new(),
                });
                gates.insert(name, Arc::downgrade(&gate));
                gate
            }))
        }

        pub(super) fn try_hold(&self) -> Option<Held<'_>> {
            self.held
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
                // Made only then: dropping one opens the gate.
                .then(|| Held(self))
        }

        /// Take the gate and let go of it, which orders all that was done before
        /// this ahead of whoever takes it next. Looking whether it is free would
        /// not. The gate is never handed to somebody who waits: a future that
        /// nobody polls would keep it.
        pub(super) async fn pass(&self) {
            loop {
                // It counts from here on, not from its first poll.
                let released = self.released.notified();
                if self.try_hold().is_some() {
                    return;
                }
                released.await;
            }
        }

        /// The step that is waited for is on a thread of its own already, so this
        /// may even block the thread of a runtime.
        pub(super) fn pass_blocking(&self) {
            struct Unpark(Thread);
            impl Wake for Unpark {
                fn wake(self: Arc<Self>) {
                    self.0.unpark();
                }
            }
            let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
            // The budget of a task that this may be in is not renewed in here.
            let mut passed = pin!(::tokio::task::unconstrained(self.pass()));
            while passed
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
            {
                std::thread::park();
            }
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            // Another lookup can replace a dead weak pointer before Drop gets the lock.
            let mut gates = GATES.lock();
            if gates
                .get(&self.name)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                gates.remove(&self.name);
            }
        }
    }

    #[test]
    fn releasing_an_old_gate_preserves_its_replacement() {
        let name = std::path::absolute("gate-replacement").unwrap();
        let old = Gate::of(&name).unwrap();
        GATES.lock().remove(&name);
        let new = Gate::of(&name).unwrap();
        drop(old);
        assert!(Arc::ptr_eq(&new, &Gate::of(&name).unwrap()));
        drop(new);
        assert!(!GATES.lock().contains_key(&name));
    }

    /// Gates that somebody has. Two of them for one path cannot be: they are only
    /// looked up and made under this lock.
    static GATES: LazyLock<GatesLock<BTreeMap<PathBuf, Weak<Gate>>>> =
        LazyLock::new(GatesLock::default);
}

#[cfg(feature = "tokio")]
mod tokio {
    use std::fs::File;
    use std::future::Future;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::{Arc, Weak};
    use std::task::{Context, Poll, ready};

    use ::tokio::task::{JoinError, spawn_blocking};

    use super::{Place, open_source, open_target};
    use crate::transport::{Sink, retry};

    /// The file and what is to be done with it. It goes to a blocking thread and
    /// comes back.
    struct Work {
        place: Place,
        offset: u64,
        file: Option<File>,
        /// To write. Without anything the file is only opened.
        data: Vec<u8>,
    }

    impl Work {
        fn step(&mut self) -> io::Result<usize> {
            if self.file.is_none() {
                self.file = Some(retry(|| open_target(&self.place.path, self.offset))?);
            }
            let file = self.file.as_mut().ok_or(io::ErrorKind::NotFound)?;
            if self.data.is_empty() {
                return Ok(0);
            }
            retry(|| file.write(&self.data))
        }

        /// What was done, or `None` if somebody else has the gate.
        fn try_step(&mut self, call: &Weak<()>) -> Option<io::Result<usize>> {
            let gate = Arc::clone(&self.place.gate);
            let _held = gate.try_hold()?;
            // Nobody sees what a dropped call is told.
            Some(if call.strong_count() == 0 {
                Err(io::Error::other("the download was dropped"))
            } else {
                self.step()
            })
        }

        async fn run(mut self, call: Weak<()>) -> io::Result<(Self, io::Result<usize>)> {
            loop {
                // Waiting is done here and not on the blocking thread, or a file
                // that hangs would take one more with every attempt.
                self.place.gate.pass().await;
                let call = Weak::clone(&call);
                let done = spawn_blocking(move || {
                    let done = self.try_step(&call);
                    (self, done)
                });
                match done.await.map_err(lost)? {
                    (work, Some(result)) => return Ok((work, result)),
                    (work, None) => self = work,
                }
            }
        }
    }

    fn lost(error: JoinError) -> io::Error {
        io::Error::other(error)
    }

    type Running = Pin<Box<dyn Future<Output = io::Result<(Work, io::Result<usize>)>> + Send>>;

    /// A local file that is opened by the first write or flush.
    pub(crate) struct TokioFile {
        /// Its steps do nothing once this is gone.
        call: Arc<()>,
        idle: Option<Work>,
        running: Option<Running>,
    }

    impl TokioFile {
        pub(crate) fn new(path: &Path, offset: u64) -> io::Result<Self> {
            let work = Work {
                place: Place::new(path)?,
                offset,
                file: None,
                data: Vec::new(),
            };
            Ok(Self {
                call: Arc::new(()),
                idle: Some(work),
                running: None,
            })
        }

        fn poll(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
            if let Some(mut work) = self.idle.take() {
                work.data.clear();
                work.data.extend_from_slice(data);
                self.running = Some(Box::pin(work.run(Arc::downgrade(&self.call))));
            }
            let Some(running) = &mut self.running else {
                return Poll::Ready(Err(io::Error::other("the local file failed before")));
            };
            let ended = ready!(running.as_mut().poll(cx));
            self.running = None;
            let (work, result) = ended?;
            self.idle = Some(work);
            Poll::Ready(result)
        }
    }

    /// Asked again with the same data until it is ready.
    impl Sink for TokioFile {
        fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
            self.poll(cx, data)
        }

        fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            // Nothing is held back in here, so an open file needs no thread for it.
            if let Some(Ok(Work {
                file: Some(file), ..
            })) = &mut self.idle
            {
                return Poll::Ready(retry(|| file.flush()));
            }
            self.poll(cx, &[]).map_ok(drop)
        }
    }

    pub(crate) async fn open_upload(path: PathBuf, offset: u64) -> io::Result<::tokio::fs::File> {
        let place = Place::new(&path)?;
        place.gate.pass().await;
        let file = spawn_blocking(move || open_source(&place.path, offset));
        Ok(::tokio::fs::File::from_std(file.await.map_err(lost)??))
    }

    pub(crate) async fn at_rest(path: &Path) -> io::Result<()> {
        Place::new(path)?.gate.pass().await;
        Ok(())
    }
}

pub(crate) use blocking::{BlockingFile, open_upload as open_blocking_upload};
#[cfg(feature = "tokio")]
pub(crate) use tokio::{TokioFile, at_rest, open_upload as open_tokio_upload};

#[cfg(test)]
mod open_tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, SystemTime};

    /// Cutting a file changes its time, on Linux also to the length that it has.
    #[test]
    fn a_file_is_cut_only_if_it_is_too_long() {
        let dir = straumr_test_support::Scratch::new("sftp-local");
        let path = dir.path().join("file");
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        for (before, offset, cut, after) in [
            ("", 0, false, "new"),
            ("old", 3, false, "oldnew"),
            ("older", 3, true, "oldnew"),
            ("older", 0, true, "new"),
        ] {
            let mut file = File::create(&path).unwrap();
            file.write_all(before.as_bytes()).unwrap();
            file.set_modified(old).unwrap();
            drop(file);
            // Closed again, since Windows need not say before that when it was changed.
            drop(open_target(&path, offset).unwrap());
            let meta = path.metadata().unwrap();
            assert_eq!(meta.modified().unwrap() != old, cut, "{before:?} {offset}");
            assert_eq!(meta.len(), offset);

            std::fs::write(&path, before).unwrap();
            open_target(&path, offset)
                .unwrap()
                .write_all(b"new")
                .unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), after);
        }
        let refused = |offset| open_target(&path, offset).unwrap_err().kind();
        assert_eq!(refused(7), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(refused(1), io::ErrorKind::NotFound);
        open_target(&path, 0).unwrap();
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
    use std::time::Duration;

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
            let known = Arc::strong_count(&gate);
            let to = path.clone();
            let other = std::thread::spawn(move || {
                if upload {
                    open_blocking_upload(&to, 0).map(drop).unwrap();
                } else {
                    let mut file = BlockingFile::new(&to, 0).unwrap();
                    file.write_all(b"new").unwrap();
                }
            });
            // It has found the gate.
            straumr_test_support::eventually("the gate", || Arc::strong_count(&gate) != known);
            #[expect(
                clippy::disallowed_methods,
                reason = "nothing tells that the other thread waits at the gate"
            )]
            std::thread::sleep(Duration::from_millis(30));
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
            let mut sink = TokioFile::new(&path, 0).unwrap();
            let mut rest = Box::pin(at_rest(&path));
            let mut upload = Box::pin(open_tokio_upload(path.clone(), 0));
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
        let mut sink = TokioFile::new(&path, 0).unwrap();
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
