use super::*;

#[test]
fn web_driver_interrupted_wakeup_is_retried_until_sent_or_full() {
    for (last, breaks) in [
        (Ok(1), false),
        (Err(io::ErrorKind::WouldBlock.into()), false),
        (Err(io::ErrorKind::OutOfMemory.into()), true),
    ] {
        let mut attempts = [Err(io::ErrorKind::Interrupted.into()), last].into_iter();
        let mut broken = false;
        send_wakeup(|| attempts.next().expect("one retry"), || broken = true);
        assert_eq!((attempts.len(), broken), (0, breaks));
    }
}

/// Behind a drain it is silent, however often it was rung, and its waker does not keep it.
#[test]
fn a_bell_is_rung_until_it_is_drained() {
    let bell = Arc::new(Bell::new().unwrap());
    let rung = |limit| {
        let mut fds = [bell.poll_fd()];
        rustix::event::poll(&mut fds, Some(&timespec(limit))).unwrap() == 1
    };
    let waker = bell.waker();
    for _ in 0..2 {
        assert!(!rung(Duration::ZERO));
        waker.wake_by_ref();
        // Over TCP the second can come behind the drain.
        if !cfg!(windows) {
            bell.ring();
        }
        assert!(rung(straumr_test_wait::patience()));
        assert!(bell.drain() && bell.drain());
    }
    assert!(!rung(Duration::ZERO));
    let gone = Arc::downgrade(&bell);
    drop(bell);
    assert!(gone.upgrade().is_none());
    waker.wake();
}

#[test]
fn wake_socket_error_names_the_operation_and_keeps_the_system_error() {
    let error = wake_listener::<()>(|addr| {
        Err(io::Error::from_raw_os_error(if addr.is_ipv4() {
            10048
        } else {
            10049
        }))
    })
    .unwrap_err();
    let payload = error
        .get_ref()
        .unwrap()
        .downcast_ref::<WakeError>()
        .unwrap();
    assert_eq!(payload.ipv4_error().unwrap().raw_os_error(), Some(10048));
    assert!(error.to_string().contains("IPv4 and IPv6"));
    assert_eq!(error.kind(), io::Error::from_raw_os_error(10049).kind());
    let source = error.get_ref().unwrap().source().unwrap();
    assert_eq!(
        source.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(10049)
    );
}

#[test]
fn waiting_for_accept_uses_only_the_remainder() {
    let now = std::cell::Cell::new(straumr_base::time::Reading::system());
    let budget = crate::tuning::WAKE_SETUP;
    wake_setup(
        || now.get(),
        |left| {
            assert_eq!(left, budget);
            now.set(now.get() + budget / 2);
            Ok(())
        },
        |left| {
            assert_eq!(left, budget / 2);
            Ok(true)
        },
    )
    .unwrap();
    let result = wake_setup(
        || now.get(),
        |left| {
            now.set(now.get() + left);
            Ok(())
        },
        |_| panic!("budget already spent"),
    );
    assert!(matches!(
        result,
        Err(crate::time::Halt::Budget(crate::time::Budget::WakeSetup))
    ));
}
