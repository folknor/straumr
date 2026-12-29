//! Names are the spelling pinned by NamedThread's own tests. Each use
//! must also observe a live thread of the role it is counting.
#[derive(Clone, Copy)]
pub enum ThreadRole {
    Worker,
    Poll,
    TlsJob,
}

impl ThreadRole {
    fn name(self) -> &'static str {
        match self {
            Self::Worker => "straumr-worker",
            Self::Poll => "straumr-poll",
            Self::TlsJob => "straumr-tls-job",
        }
    }

    pub fn current(self) -> bool {
        std::thread::current().name() == Some(self.name())
    }

    pub fn count(self) -> Option<usize> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        match self.scan() {
            Ok(count) => Some(count),
            Err(error) => {
                crate::skipped(format!("thread observation unavailable: {error}"));
                None
            }
        }
    }

    fn scan(self) -> std::io::Result<usize> {
        let mut count = 0;
        for task in std::fs::read_dir("/proc/self/task")? {
            let path = task?.path();
            match std::fs::read(path.join("comm")) {
                Ok(name) => {
                    count += usize::from(name.strip_suffix(b"\n") == Some(self.name().as_bytes()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.try_exists()? => (),
                Err(e) => return Err(e),
            }
        }
        Ok(count)
    }
}
