use crate::ThreadRole;

pub fn current_thread_is(role: ThreadRole) -> bool {
    std::thread::current().name() == Some(role.thread_name().as_ref())
}

/// Observe a live thread before waiting for its role to disappear.
/// Only Linux provides this count.
pub fn live_threads(role: ThreadRole) -> Option<usize> {
    cfg!(target_os = "linux").then(|| {
        count_threads(|name| name == role.thread_name().as_bytes())
            .expect("cannot count threads in /proc/self/task")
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
