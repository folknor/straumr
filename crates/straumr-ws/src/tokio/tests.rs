use super::*;

#[test]
fn observer_can_access_the_other_half_after_a_turn() {
    use ::tokio::io::{DuplexStream, Join, duplex, join};
    use std::cell::{Cell, RefCell};

    struct Nested(bool);

    impl AsyncRead for Nested {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.0 {
                self.0 = true;
                let (writer, peer) = duplex(64);
                drop(peer);
                let stream = join(&b"BAD / HTTP/1.1\r\nHost: test\r\n\r\n"[..], writer);
                assert!(matches!(
                    pin!(accept(stream)).poll(cx),
                    Poll::Ready(Err(Error::Request(_)))
                ));
                SEEN.with_borrow(|seen| assert!(seen.is_empty()));
            }
            Poll::Pending
        }
    }
    type Other = SendHalf<Join<Nested, DuplexStream>>;
    struct Inspect(TokioClock);
    // own clock: it looks from inside each reading, sleep and drop.
    impl Clock for Inspect {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            inspect();
            self.0.now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            inspect();
            struct Alarm;
            impl Drop for Alarm {
                fn drop(&mut self) {
                    inspect();
                    DROPPED.set(true);
                }
            }
            let alarm = Alarm;
            Box::pin(poll_fn(move |_| {
                let _ = &alarm;
                inspect();
                Poll::Pending
            }))
        }
    }
    fn inspect() {
        OTHER.with_borrow(|slot| {
            if let Some(half) = slot {
                assert!(half.0.unlocked());
                assert_eq!(half.state(), State::Open);
                READS.set(READS.get() + 1);
            }
        });
    }

    thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
        static DROPPED: Cell<bool> = const { Cell::new(false) };
        static OTHER: RefCell<Option<Other>> =
            const { RefCell::new(None) };
        static SEEN: RefCell<Vec<crate::telemetry::Event>> = const { RefCell::new(Vec::new()) };
    }
    fn observe(event: crate::telemetry::Event) {
        OTHER.with_borrow(|slot| {
            if let Some(half) = slot {
                assert!(half.0.unlocked());
                assert_eq!(half.stats(), Stats::default());
                SEEN.with_borrow_mut(|seen| seen.push(event));
            }
        });
    }

    straumr_test_events::observe(
        |e| observe(e.get().unwrap()),
        || {
            let runtime = ::tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let _entered = runtime.enter();
            let (stream, _peer) = ::tokio::io::duplex(64);
            let conn = crate::engine::ConnectionOptions::new()
                .with_keepalive(
                    Keepalive::new().with_idle_timeout(std::time::Duration::from_secs(60)),
                )
                .server();
            let (mut recv, send) = WebSocket::from_upgraded_with_clock(
                join(Nested(false), stream),
                &[],
                conn,
                straumr_base::Shared::new(Arc::new(Inspect(TokioClock::try_current().unwrap()))),
            )
            .split();
            OTHER.with(|slot| *slot.borrow_mut() = Some(send));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
            assert!(READS.get() >= 3);
            assert!(matches!(
                SEEN.take().as_slice(),
                [crate::telemetry::Event::WsRefusalWriteFailed {
                    connection: _,
                    kind: straumr_base::IoCode {
                        kind: io::ErrorKind::BrokenPipe,
                        raw: None
                    },
                }]
            ));
            assert!(!DROPPED.get());
            let number = straumr_base::ids::ConnectionId::next();
            let ready = recv.access().receive(&mut cx, |_, _| {
                for &report in Reports::ALL {
                    report.send(number);
                    let inner = Reports::begin();
                    report.send(number);
                    inner.finish();
                }
                SEEN.with_borrow(|seen| assert!(seen.is_empty()));
                OTHER.with(|slot| assert!(slot.borrow().is_some()));
                Poll::Ready(())
            });
            assert!(ready.is_ready());
            assert!(DROPPED.get());
            OTHER.take();
            let seen = SEEN.take();
            assert_eq!(seen.len(), Reports::ALL.len() * 2);
            for &report in Reports::ALL {
                let known = seen.iter().filter(|&&e| e == report.event(number));
                assert_eq!(known.count(), 2);
            }
        },
    );
}
