use super::*;

#[test]
fn interrupted_operations_ask_for_time_without_socket_readiness() {
    use super::super::h2::{Link as _, Stay as _};
    let pair = straumr_test_base::Connection::tcp();
    let cell = ParkCell::default();
    let link = super::super::tests::link(pair.near, &super::super::Config::default());
    let mut line = Line::new(Direct { link, cell: &cell });
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..crate::tuning::PROBE_READS {
        line.begin();
        let cut = || crate::time::Halt::from(straumr_host::stream::deferred());
        assert!(line.tried::<ReadNow>(Err(cut())).is_pending());
        assert!(line.output::<usize>(Err(cut())).is_pending());
        assert!(line.output::<()>(Err(cut())).is_pending());
        assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
        assert!(matches!(
            cell.take(),
            Some(Ask::Duplex {
                retry: true,
                interest: super::super::Interest::Duplex {
                    input: false,
                    room: false
                },
                moved: false,
                ..
            })
        ));
    }
    line.begin();
    assert!(
        line.tried::<ReadNow>(Err(std::io::ErrorKind::Interrupted.into()))
            .is_pending()
    );
    assert!(matches!(
        line.output(Ok(Some(3))),
        Poll::Ready(Ok(Step::Done(3)))
    ));
    assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
    assert!(matches!(
        cell.take(),
        Some(Ask::Duplex {
            retry: true,
            moved: true,
            ..
        })
    ));
    line.begin();
    assert!(line.output::<usize>(Ok(None)).is_pending());
    assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
    assert!(matches!(
        cell.take(),
        Some(Ask::Duplex {
            retry: false,
            interest: super::super::Interest::Duplex { room: true, .. },
            ..
        })
    ));
}
