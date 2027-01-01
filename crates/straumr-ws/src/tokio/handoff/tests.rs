use super::*;
use futures_util::SinkExt;
use std::sync::atomic::{AtomicBool, Ordering};

#[tokio::test]
async fn parked_send_does_not_retain_spare_capacity() {
    let (stream, _peer) = ::tokio::io::duplex(64);
    let conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(16))
        .server();
    let (recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).unwrap().split();
    let mut cx = Context::from_waker(Waker::noop());
    let mut bytes = Vec::with_capacity(1 << 20);
    bytes.push(7);
    assert!(
        recv.access()
            .receive(&mut cx, |_, _| {
                send.start_send_unpin(Message::Binary(bytes)).unwrap();
                let parked = recv.0.parked.lock();
                let Admission::Deferred(item) = &parked.admission else {
                    panic!("no reservation")
                };
                let Deferred::Waiting(Message::Binary(bytes)) = &**item else {
                    panic!("wrong item")
                };
                assert_eq!(bytes.capacity(), 1);
                Poll::Ready(())
            })
            .is_ready()
    );
}

#[tokio::test]
async fn deferred_refusal_survives_a_new_checkout_and_resplit() {
    for resplit in [false, true] {
        let (stream, _peer) = ::tokio::io::duplex(64);
        let (recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
            .unwrap()
            .split();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            send.poll_ready_unpin(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(
            recv.access()
                .receive(&mut cx, |_, _| {
                    send.start_send_unpin(Message::Close(Some(
                        crate::engine::OwnedCloseFrame::new(CloseCode::MANDATORY_EXTENSION, "")
                            .unwrap(),
                    )))
                    .unwrap();
                    Poll::Ready(())
                })
                .is_ready()
        );
        let (recv, mut send) = if resplit {
            recv.reunite(send).unwrap().split()
        } else {
            (recv, send)
        };
        assert!(
            recv.access()
                .receive(&mut cx, |_, _| {
                    assert!(matches!(
                        send.start_send_unpin(Message::text("refused")),
                        Err(Error::Send(
                            crate::engine::SendRefusal::ServerCannotInitiateMandatoryExtension
                        ))
                    ));
                    Poll::Ready(())
                })
                .is_ready()
        );
        send.send("next").await.unwrap();
        assert_eq!(recv.stats().messages_out, 1);
    }
}

/// A Close of the peer in the same turn ends the connection first, and that is told and not
/// the role.
#[tokio::test]
async fn a_peer_close_goes_before_a_deferred_role_refusal() {
    let (stream, _peer) = ::tokio::io::duplex(64);
    let wire = [0x88, 0x80, 0, 0, 0, 0];
    let (recv, mut send) = WebSocket::from_upgraded(stream, &wire, Connection::server())
        .unwrap()
        .split();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        send.poll_ready_unpin(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(
        recv.access()
            .receive(&mut cx, |core, _| {
                let frame = crate::engine::OwnedCloseFrame::new(CloseCode::MANDATORY_EXTENSION, "");
                send.start_send_unpin(Message::Close(Some(frame.unwrap())))
                    .unwrap();
                let conn = &mut core.driver.phase.conn;
                assert!(matches!(conn.poll(), Ok(crate::engine::Event::Close(None))));
                Poll::Ready(())
            })
            .is_ready()
    );
    assert!(matches!(send.send("next").await, Err(Error::Closed)));
}

#[test]
fn closing_is_send_for_every_form_of_a_frame() {
    fn is_send<T: Send>(_: T) {}
    fn check<'a>(
        socket: &mut WebSocket<::tokio::io::DuplexStream>,
        half: &mut SendHalf<::tokio::io::DuplexStream>,
        reason: &'a str,
        owned: &'a crate::engine::OwnedCloseFrame,
    ) {
        let frame = crate::engine::CloseFrame::new(CloseCode::NORMAL, reason).unwrap();
        is_send(socket.close(CloseCode::NORMAL));
        is_send(socket.close(frame));
        is_send(socket.close(owned));
        is_send(half.close(CloseCode::NORMAL));
        is_send(half.close(frame));
        is_send(half.close(owned));
    }
    let _ = check;
}

/// Each half makes every other call, so it is always the receiver whose flush is done. That is
/// the sender's too, or it would begin another one for ever.
#[tokio::test]
async fn a_flush_that_the_other_half_finishes_is_done() {
    /// Puts off each new flush once.
    struct Lazy {
        put_off: bool,
        flushes: usize,
    }
    impl AsyncRead for Lazy {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Lazy {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.put_off = !self.put_off;
            if self.put_off {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    for sink in [false, true] {
        let stream = Lazy {
            put_off: false,
            flushes: 0,
        };
        let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
            .unwrap()
            .split();
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut sending = pin!(async {
                if sink {
                    SinkExt::send(&mut send, Message::text("x")).await
                } else {
                    send.send("x").await
                }
            });
            let mut receiving = pin!(recv.recv());
            assert!(sending.as_mut().poll(&mut cx).is_pending());
            assert!(receiving.as_mut().poll(&mut cx).is_pending());
            let sent = sending.as_mut().poll(&mut cx);
            assert!(matches!(sent, Poll::Ready(Ok(()))), "{sent:?}");
        }
        // The next one is a new one, with nothing queued, and so is one behind another that
        // was given up.
        let mut whole = recv.reunite(send).unwrap();
        assert_eq!(whole.get_ref().flushes, 1);
        assert!(pin!(whole.flush()).poll(&mut cx).is_pending());
        whole.flush().await.unwrap();
        assert_eq!(whole.get_ref().flushes, 2);
        whole.flush().await.unwrap();
        assert_eq!(whole.get_ref().flushes, 3);
    }
}

/// The first is replaced, and the second woken in its own poll. Neither has a part in what
/// comes of that poll, nor keeps the sender asleep.
#[tokio::test]
async fn a_waker_that_panics_leaves_its_poll_and_the_other_half_alone() {
    use std::sync::atomic::AtomicUsize;

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (stream, _peer) = ::tokio::io::duplex(64);
    let (recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
        .unwrap()
        .split();
    let (waker, first) = straumr_test_wait::hostile::waker();
    let polled = recv
        .access()
        .receive(&mut Context::from_waker(&waker), |_, _| Poll::<()>::Pending);
    assert!(polled.is_pending());
    drop(waker);
    assert_eq!(first.counts(), (0, 0));

    let sender = Arc::new(Count(AtomicUsize::new(0)));
    let (waker, second) = straumr_test_wait::hostile::waker();
    let polled = recv
        .access()
        .receive(&mut Context::from_waker(&waker), |_, _| {
            // What the sender leaves here is seen to at the end, for which the receiver
            // comes again.
            send.start_send_unpin(Message::text("x")).unwrap();
            let waits = Waker::from(Arc::clone(&sender));
            let flushed = send.poll_flush_unpin(&mut Context::from_waker(&waits));
            assert!(flushed.is_pending());
            Poll::<()>::Pending
        });
    assert!(polled.is_pending());
    assert_eq!(first.counts(), (0, 1));
    assert_eq!(second.counts(), (1, 0));
    assert_eq!(sender.0.load(Ordering::Relaxed), 1);
    discard(waker);
    assert_eq!(second.counts(), (1, 1));
}

struct Brittle(AtomicBool, straumr_host::TokioClock);
// own clock: the time is Tokio's, and nobody may sleep on it.
impl Clock for Brittle {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.1.base()
    }
    fn now(&self) -> Instant {
        assert!(!self.0.load(Ordering::Relaxed), "clock retired");
        self.1.now()
    }
    fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
        unreachable!()
    }
}

#[tokio::test]
async fn a_setter_panic_interrupts_a_checked_out_receiver() {
    struct Woken(AtomicBool);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let clock = Arc::new(Brittle(
        AtomicBool::new(false),
        straumr_host::TokioClock::try_current().unwrap(),
    ));
    let (stream, _peer) = ::tokio::io::duplex(64);
    let (mut recv, mut send) = WebSocket::from_upgraded_with_clock(
        stream,
        &[],
        Connection::server(),
        straumr_base::Shared::new(Arc::<Brittle>::clone(&clock)),
    )
    .split();
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    let result = recv.access().receive(&mut cx, |core, turn| {
        clock.0.store(true, Ordering::Relaxed);
        let panic =
            catch_unwind(AssertUnwindSafe(|| send.set_keepalive(Keepalive::new()))).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"clock retired"));
        core.poll_recv(turn)
    });
    assert!(result.is_pending());
    assert!(woken.0.load(Ordering::Relaxed));
    assert_eq!(recv.state(), State::Closed);
    assert!(matches!(recv.recv().await, Some(Err(Error::Io(_)))));
    assert!(matches!(send.flush().await, Err(Error::Io(_))));
}

#[tokio::test]
async fn a_panic_during_deferred_admission_releases_the_slot_and_retires_the_clock() {
    let clock = Arc::new(Brittle(
        AtomicBool::new(false),
        straumr_host::TokioClock::try_current().unwrap(),
    ));
    let (stream, _peer) = ::tokio::io::duplex(64);
    let (recv, mut send) = WebSocket::from_upgraded_with_clock(
        stream,
        &[],
        Connection::server(),
        straumr_base::Shared::new(Arc::<Brittle>::clone(&clock)),
    )
    .split();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        send.poll_ready_unpin(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let panic = catch_unwind(AssertUnwindSafe(|| {
        recv.access().receive(&mut cx, |_, _| {
            send.start_send_unpin(Message::text("lost")).unwrap();
            clock.0.store(true, Ordering::Relaxed);
            Poll::Ready(())
        })
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"clock retired"));
    assert_eq!(recv.state(), State::Closed);
    assert!(
        recv.access()
            .receive(&mut cx, |_, _| {
                send.set_keepalive(Keepalive::new());
                Poll::Ready(())
            })
            .is_ready()
    );
    assert!(matches!(send.flush().await, Err(Error::Io(_))));
}
