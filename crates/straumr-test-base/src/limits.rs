//! Process-wide probes for isolated Linux tests.
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use std::{fs::File, io, thread};

#[must_use]
pub struct Limit(Resource, Rlimit);

impl Limit {
    fn lower(resource: Resource, current: u64) -> Self {
        let before = getrlimit(resource);
        let limit = Rlimit {
            current: Some(current),
            maximum: before.maximum,
        };
        setrlimit(resource, limit).unwrap();
        Self(resource, before)
    }

    /// Privileged users can be exempt. Join the probe if it succeeded.
    pub fn no_threads() -> Option<Self> {
        let guard = Self::lower(Resource::Nproc, 0);
        match thread::Builder::new().spawn(|| ()) {
            Ok(task) => {
                task.join().unwrap();
                None
            }
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
                Some(guard)
            }
        }
    }
}

impl Drop for Limit {
    #[expect(
        clippy::print_stderr,
        reason = "report a failed test limit restoration during drop"
    )]
    fn drop(&mut self) {
        if let Err(error) = setrlimit(self.0, self.1) {
            if thread::panicking() {
                std::eprintln!("restoring process limit: {error}");
            } else {
                panic!("restoring process limit: {error}");
            }
        }
    }
}

/// Keep room for poll on up to three sockets. If a standard descriptor
/// was closed, occupy that slot for the duration of the experiment.
pub fn without_descriptors<T>(work: impl FnOnce() -> T) -> T {
    let _limit = Limit::lower(Resource::Nofile, 3);
    let mut held = Vec::new();
    loop {
        match File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(e) if e.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error()) => break,
            Err(e) => panic!("cannot establish descriptor exhaustion: {e}"),
        }
    }
    work()
}
