//! Interruptible child pipes and the exit wait on the writer thread.
#[cfg(unix)]
use super::*;
/// A pipe to the child whose calls end with the session.
///
/// Killing the child closes its ends, but not those of a descendant, such as the
/// `ssh` that a shell script runs. A blocked call would last as long as that one
/// does. So the pipe is non-blocking, and waiting is done in poll(2) on the pipe
/// and on `wake`, whose only writer `Pipes::stop` drops.
#[cfg(unix)]
pub(super) struct ChildPipe<T> {
    pipe: T,
    pub(super) wake: Arc<io::PipeReader>,
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> ChildPipe<T> {
    pub(super) fn new(pipe: T, wake: &Arc<io::PipeReader>) -> io::Result<Self> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        let flags = fcntl_getfl(&pipe)?;
        fcntl_setfl(&pipe, flags | OFlags::NONBLOCK)?;
        Ok(Self {
            pipe,
            wake: Arc::clone(wake),
        })
    }

    /// Repeat a call that would block, each time the pipe is ready for `wanted`.
    /// `None` if the session stopped meanwhile.
    fn call<R>(
        &mut self,
        wanted: rustix::event::PollFlags,
        mut call: impl FnMut(&mut T) -> io::Result<R>,
    ) -> PipeResult<Option<R>> {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut broken = false;
        loop {
            match call(&mut self.pipe) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result.map(Some).map_err(Into::into),
            }
            // It would wake poll again at once: end instead of spinning.
            if broken {
                return Err(crate::LocalFault::TerminalReadiness);
            }
            let mut fds = [
                PollFd::new(&self.pipe, wanted),
                PollFd::new(&*self.wake, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(io::Error::from(error).into()),
            }
            if !fds[1].revents().is_empty() {
                return Ok(None);
            }
            // An empty pipe whose other end closed may report only that. The
            // call says which it is.
            broken = fds[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL);
        }
    }
}

#[cfg(unix)]
impl<T: Read + std::os::fd::AsFd> PipeRead for ChildPipe<T> {
    /// Nothing, as at the end of the pipe, once the session has stopped.
    fn read_pipe(&mut self, buf: &mut [u8]) -> PipeResult<usize> {
        let count = self.call(rustix::event::PollFlags::IN, |pipe| pipe.read(buf))?;
        Ok(count.unwrap_or(0))
    }
}

#[cfg(unix)]
impl<T: Write + std::os::fd::AsFd> PipeWrite for ChildPipe<T> {
    /// Interrupted once the session has stopped. The writer looks at that before
    /// it tries again.
    fn write_pipe(&mut self, buf: &[u8]) -> PipeResult<usize> {
        let count = self.call(rustix::event::PollFlags::OUT, |pipe| pipe.write(buf))?;
        count.ok_or_else(|| io::ErrorKind::Interrupted.into())
    }

    fn flush_pipe(&mut self) -> PipeResult<()> {
        self.pipe.flush().map_err(crate::LocalFault::transport)
    }
}

/// Waits for the end of the process on the thread of the writer.
#[cfg(target_os = "linux")]
pub(super) struct ProcessEnd<P = crate::process::ProcessId> {
    /// Its number, and then a descriptor that is open only while a session ends.
    pub(super) process: P,
    /// As in [`ChildPipe`].
    pub(super) wake: Arc<io::PipeReader>,
}

#[cfg(target_os = "linux")]
impl ProcessEnd {
    pub(super) fn open(self) -> Option<ProcessEnd<std::os::fd::OwnedFd>> {
        Some(ProcessEnd {
            process: crate::process::end_of(self.process)
                .inspect_err(|why| why.record())
                .ok()?,
            wake: self.wake,
        })
    }
}

#[cfg(target_os = "linux")]
impl ProcessEnd<std::os::fd::OwnedFd> {
    /// Until the process has ended or the session has stopped, or this cannot be waited for.
    pub(super) fn wait(self) {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut fds = [
            PollFd::new(&self.process, PollFlags::IN),
            PollFd::new(&*self.wake, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Ok(_)
                    if !fds[0]
                        .revents()
                        .intersects(PollFlags::ERR | PollFlags::NVAL) => {}
                _ => crate::WatchFallback::Readiness.record(),
            }
            return;
        }
    }
}

/// Nothing tells of the end of a process here that a stop could end the wait for.
#[cfg(not(target_os = "linux"))]
pub(super) enum ProcessEnd {}

#[cfg(not(target_os = "linux"))]
impl ProcessEnd {
    pub(super) fn open(self) -> Option<Self> {
        match self {}
    }

    pub(super) fn wait(self) {
        match self {}
    }
}
