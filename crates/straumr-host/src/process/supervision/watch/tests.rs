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

#[cfg(all(feature = "tokio-process", target_os = "linux"))]
#[test]
fn registration_failure_preserves_the_reason() {
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    assert_eq!(
        registration::<()>(|| Err(io::ErrorKind::PermissionDenied.into())),
        Err(WatchFallback::Registration)
    );
}

#[test]
fn notifications_do_not_advance_the_fallback() {
    let mut pauses = Vec::new();
    blocking(
        &mut pauses,
        |seen| match seen.len() {
            0 | 3 => Next::Notified,
            11 => Next::Done(()),
            _ => Next::Poll,
        },
        |seen, delay| {
            seen.push(delay.unwrap_or_default().as_millis());
            std::ops::ControlFlow::Continue(())
        },
    );
    assert_eq!(pauses, [0, 1, 2, 0, 4, 8, 16, 32, 50, 50, 50]);
}
