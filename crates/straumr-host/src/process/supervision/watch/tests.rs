use super::*;

#[cfg(target_os = "linux")]
#[test]
fn descriptor_failures_select_a_reason_without_a_host_prerequisite() {
    use rustix::io::Errno;
    for (error, reason) in [
        (Errno::NOSYS, WatchFallback::Unsupported),
        (Errno::PERM, WatchFallback::Denied),
        (Errno::MFILE, WatchFallback::Exhausted),
    ] {
        assert_eq!(descriptor::<()>(|| Err(error)), Err(reason));
    }
}

#[test]
fn fallback_reaches_its_ceiling() {
    let mut backoff = live_pauses();
    let pauses = std::array::from_fn(|_| backoff.pause().as_millis());
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 50, 50, 50]);
}
