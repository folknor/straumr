use super::*;

#[test]
fn probe_failure_survives_callback_cancellation() {
    let driver = Driver::standalone(
        straumr_host::BlockingClock::system(),
        Config::default(),
        straumr_base::time::Reading::system(),
        crate::events::Whose::default(),
    );
    for ignored in [true, false] {
        let ctx = Context::new(&driver, None, true);
        let reason = ctx.probe_error(io::Error::other("probe"));
        assert_eq!(reason, Cancelled::ProbeFailed(io::ErrorKind::Other));
        assert_eq!(ctx.check(), Err(reason));
        let failed = ctx
            .finish(if ignored { Ok(()) } else { Err(reason) })
            .unwrap_err();
        assert_eq!(failed.cause, crate::FailureCause::Transport);
        assert_eq!(failed.into_error().to_string(), "probe");
    }
    let ctx = Context::new(&driver, None, true);
    assert_eq!(
        ctx.probe_error(io::ErrorKind::UnexpectedEof.into()),
        Cancelled::PeerDisconnected(io::ErrorKind::ConnectionAborted)
    );
}

#[test]
fn a_foreign_deadline_leaves_the_reply_for_a_valid_wait() {
    let driver = Driver::standalone(
        straumr_host::BlockingClock::system(),
        Config::default(),
        straumr_base::time::Reading::system(),
        crate::events::Whose::default(),
    );
    let ctx = Context::new(&driver, None, true);
    let (tx, rx) = reply_channel();
    let other = straumr_test_support::HandClock::new();
    let end = Deadline::At(other.time());
    assert_eq!(ctx.wait(&rx, end), Ok(Wait::WrongClock));
    tx.send(7).unwrap();
    assert_eq!(ctx.wait(&rx, end), Ok(Wait::WrongClock));
    assert_eq!(ctx.wait(&rx, Deadline::Never), Ok(Wait::Ready(7)));
}
