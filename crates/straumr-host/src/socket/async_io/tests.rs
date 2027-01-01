use super::*;

#[test]
fn settings_unix_retries() {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut calls = 0;
    assert!(
        read_ready(
            &mut cx,
            || {
                calls += 1;
                Err(ErrorKind::Interrupted.into())
            },
            |_| unreachable!()
        )
        .is_pending()
    );
    assert_eq!(calls, crate::tuning::READS + 1);
    let (near, _peer) = Async::<net::UnixStream>::pair().unwrap();
    while write_ready(&near, &mut cx, &[1; 1 << 16], |_| Poll::Pending).is_ready() {}
    let mut looks = 0;
    let result = write_ready(&near, &mut cx, b"x", |_| {
        looks += 1;
        if looks == 1 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    assert!(result.is_pending());
    assert_eq!(looks, 2);
}
