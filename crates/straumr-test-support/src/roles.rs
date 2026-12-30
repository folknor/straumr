use crate::ThreadRole;

pub fn current_thread_is(role: ThreadRole) -> bool {
    std::thread::current().name() == Some(role.thread_name().as_ref())
}

/// A role that has been seen in this process.
pub struct LiveThreads {
    role: ThreadRole,
    initial: std::num::NonZeroUsize,
}

fn count_role(role: ThreadRole) -> usize {
    count_threads(|name| name == role.thread_name().as_bytes())
        .expect("cannot count threads in /proc/self/task")
}

impl LiveThreads {
    pub fn initial(&self) -> std::num::NonZeroUsize {
        self.initial
    }

    /// A subsequent count of the same role may be zero.
    pub fn current(&self) -> usize {
        count_role(self.role)
    }
}

/// Observe a live thread before waiting for its role to disappear.
/// Only Linux provides this count.
pub fn live_threads(role: ThreadRole) -> Option<LiveThreads> {
    cfg!(target_os = "linux").then(|| LiveThreads {
        role,
        initial: std::num::NonZeroUsize::new(count_role(role))
            .expect("expected a live thread of this role"),
    })
}

/// Count Linux task names as bytes, including names truncated within a UTF-8 character.
pub fn count_threads(matches: impl Fn(&[u8]) -> bool) -> std::io::Result<usize> {
    let mut count = 0;
    for task in std::fs::read_dir("/proc/self/task")? {
        let path = task?.path();
        match std::fs::read(path.join("comm")) {
            Ok(name) => {
                count += usize::from(matches(name.strip_suffix(b"\n").unwrap_or(&name)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.try_exists()? => (),
            Err(e) => return Err(e),
        }
    }
    Ok(count)
}
