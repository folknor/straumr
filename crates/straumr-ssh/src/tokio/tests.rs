use super::*;
use crate::{
    exchange,
    identification::GREETING,
    limits,
    settings::Scheme,
    trust::{HostStore, PublicKey, Scope},
    wire::Writer,
};
use std::{
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
    time::Duration,
};
use straumr_test_crypto::p384_key;
use straumr_test_support::HandClock;

fn trust() -> HostTrust {
    let mut w = Writer::new(150).unwrap();
    w.name(Scheme::P384.name()).unwrap();
    w.name("nistp384").unwrap();
    w.string(&p384_key(b"driver").public_key().to_sec1())
        .unwrap();
    let mut store = HostStore::new();
    store
        .pin(Scope::any(), PublicKey::parse(&w.finish()).unwrap())
        .unwrap();
    store.freeze().unwrap()
}

fn server() -> Server {
    Server {
        host: "fixture".into(),
        port: 22.try_into().unwrap(),
    }
}

#[derive(Default)]
struct Bell(AtomicBool);
impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}
impl Bell {
    fn rang(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}

#[derive(Clone, Copy)]
enum Fault {
    Interrupted,
    Zero,
    Excess,
    Panic,
}

#[derive(Default)]
struct Script {
    sent: Vec<u8>,
    room: usize,
    fault: Option<Fault>,
    fragment: bool,
    flush: bool,
    input: Option<&'static [u8]>,
    delay_read: Option<Arc<HandClock>>,
    reader: Option<Waker>,
    writer: Option<Waker>,
    calls: usize,
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.calls += 1;
        if let Some(clock) = self.delay_read.take() {
            clock.advance(Duration::from_secs(1));
        }
        if let Some(bytes) = self.input.take() {
            buf.put_slice(bytes);
            Poll::Ready(Ok(()))
        } else {
            self.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.calls += 1;
        if let Some(fault) = self.fault.take() {
            return match fault {
                Fault::Interrupted => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
                Fault::Zero => Poll::Ready(Ok(0)),
                Fault::Excess => Poll::Ready(Ok(bytes.len() + 1)),
                Fault::Panic => panic!("write"),
            };
        }
        if self.room == 0 {
            self.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = self.room.min(if self.fragment { 1 } else { bytes.len() });
        self.room -= n;
        self.sent.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.calls += 1;
        if self.flush {
            Poll::Ready(Ok(()))
        } else {
            self.writer = Some(cx.waker().clone());
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("no shutdown during handshake")
    }
}

#[test]
fn cancel_after_short_write_and_during_flush_keeps_input_and_exact_suffix() {
    let trust = trust();
    let clock = HandClock::new();
    let mut client = Client::start(
        Script {
            room: 3,
            ..Default::default()
        },
        clock.handle(),
        &trust,
        &server(),
        Deadline::Never,
    )
    .unwrap();
    for _ in 0..2 {
        let bell = Arc::new(Bell::default());
        let waker = Waker::from(Arc::clone(&bell));
        assert!(
            pin!(client.handshake())
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(clock.pending().is_empty());
        assert_eq!(client.stream.sent, GREETING[..3]);
        assert!(client.stream.reader.as_ref().unwrap().will_wake(&waker));
        assert!(client.stream.writer.as_ref().unwrap().will_wake(&waker));
        assert!(!bell.rang());
    }
    let mut cx = Context::from_waker(Waker::noop());
    client.stream.room = GREETING.len();
    client.stream.input = Some(b"SSH-2.0-peer\r\n");
    assert!(pin!(client.handshake()).as_mut().poll(&mut cx).is_pending());
    assert_eq!(client.stream.sent, GREETING);
    assert!(client.stream.input.is_none());
    client.stream.flush = true;
    let calls = client.stream.calls;
    for _ in 0..2 {
        assert!(matches!(
            pin!(client.maintain(Deadline::Never))
                .as_mut()
                .poll(&mut cx),
            Poll::Ready(Ok(Progress::Moved))
        ));
    }
    // Flush followed by consumption of the already buffered identification.
    assert_eq!(client.stream.calls, calls + 1);
    client.stream.room = usize::MAX;
    client.stream.input = Some(&[]);
    assert!(matches!(
        pin!(client.handshake()).as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Protocol(exchange::Error::Truncated)))
    ));
    assert!(matches!(client.next_deadline(), Err(Error::Closed)));
}

#[test]
fn earliest_timer_wakes_the_latest_task_and_parking_never_extends_a_budget() {
    let trust = trust();
    for outer in [false, true] {
        let clock = HandClock::new();
        let now = clock.time();
        let second = Duration::from_secs(1);
        let limit = if outer { second * 2 } else { limits::HANDSHAKE };
        let end = Deadline::after(now, limit);
        let connection = if outer { end } else { Deadline::Never };
        let mut client = Client::start(
            Script::default(),
            clock.handle(),
            &trust,
            &server(),
            connection,
        )
        .unwrap();
        let first = Arc::new(Bell::default());
        let last = Arc::new(Bell::default());
        let waker = Waker::from(Arc::clone(&last));
        let mut cx = Context::from_waker(&waker);
        {
            let mut f = pin!(client.maintain(Deadline::after(now, second)));
            assert!(
                f.as_mut()
                    .poll(&mut Context::from_waker(&Waker::from(Arc::clone(&first))))
                    .is_pending()
            );
            assert!(f.as_mut().poll(&mut cx).is_pending());
            clock.advance(second);
            assert!(last.rang());
            assert!(!first.rang());
            assert!(matches!(
                f.as_mut().poll(&mut cx),
                Poll::Ready(Ok(Progress::Deadline))
            ));
        }
        assert_eq!(client.next_deadline().unwrap(), end);
        let mut f = pin!(client.handshake());
        assert!(f.as_mut().poll(&mut cx).is_pending());
        clock.advance(limit - second);
        assert!(last.rang());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(Err(Error::ConnectionTimeout)) if outer => {}
            Poll::Ready(Err(Error::Protocol(exchange::Error::Timeout))) if !outer => {}
            _ => panic!("wrong budget"),
        }
    }
}

#[test]
fn wrong_clock_is_rejected_before_io_and_caller_can_correct_it() {
    let trust = trust();
    let clock = HandClock::new();
    let foreign = Deadline::At(HandClock::new().time());
    let start = |end| Client::start(Script::default(), clock.handle(), &trust, &server(), end);
    assert!(matches!(
        start(foreign),
        Err(Error::Wait(WaitError::ForeignClock))
    ));
    assert!(matches!(
        start(Deadline::At(clock.time())),
        Err(Error::ConnectionTimeout)
    ));
    let mut client = start(Deadline::Never).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(client.maintain(foreign)).as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Wait(WaitError::ForeignClock)))
    ));
    assert!(matches!(
        pin!(client.maintain(Deadline::At(clock.time())))
            .as_mut()
            .poll(&mut cx),
        Poll::Ready(Ok(Progress::Deadline))
    ));
    assert_eq!(client.stream.calls, 0);
}

#[test]
fn interrupted_output_and_continuous_short_writes_both_reschedule() {
    let clock = HandClock::new();
    let trust = trust();
    let mut client = Client::start(
        Script {
            fragment: true,
            fault: Some(Fault::Interrupted),
            room: GREETING.len(),
            flush: true,
            ..Default::default()
        },
        clock.handle(),
        &trust,
        &server(),
        Deadline::Never,
    )
    .unwrap();
    let bell = Arc::new(Bell::default());
    let waker = Waker::from(Arc::clone(&bell));
    let mut cx = Context::from_waker(&waker);
    assert!(pin!(client.handshake()).as_mut().poll(&mut cx).is_pending());
    assert!(bell.rang());
    assert!(client.stream.sent.is_empty());
    client.stream.input = Some(b"SSH-2.0-peer\r\n");
    client.stream.room = usize::MAX;
    assert!(pin!(client.handshake()).as_mut().poll(&mut cx).is_pending());
    assert!(bell.rang());
    assert!(client.stream.sent.starts_with(GREETING));
    assert!(client.stream.sent.len() <= Budget::LIMIT);
    client.stream.fragment = false;
    assert!(pin!(client.handshake()).as_mut().poll(&mut cx).is_pending());
    assert!(!bell.rang());
}

#[test]
fn unknown_delivery_or_invalid_count_closes_the_client() {
    let trust = trust();
    for (fault, kind) in [
        (Fault::Zero, Some(io::ErrorKind::WriteZero)),
        (Fault::Excess, Some(io::ErrorKind::InvalidInput)),
        (Fault::Panic, None),
    ] {
        let mut client = Client::start(
            Script {
                fault: Some(fault),
                ..Default::default()
            },
            HandClock::new().handle(),
            &trust,
            &server(),
            Deadline::Never,
        )
        .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pin!(client.handshake())
                .as_mut()
                .poll(&mut cx)
                .map(|r| r.map(|_| ()))
        }));
        match kind {
            Some(kind) => {
                assert!(matches!(result, Ok(Poll::Ready(Err(Error::Io(e)))) if e.kind() == kind));
            }
            None => assert!(result.is_err()),
        }
        assert!(matches!(
            pin!(client.handshake()).as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Closed))
        ));
        assert_eq!(client.stream.calls, 1);
    }
}

#[test]
fn caller_alarm_survives_pending_and_can_be_cancelled() {
    let clock = HandClock::new();
    let mut client = Client::start(
        Script::default(),
        clock.handle(),
        &trust(),
        &server(),
        Deadline::Never,
    )
    .unwrap();
    let bell = Arc::new(Bell::default());
    let waker = Waker::from(Arc::clone(&bell));
    let mut cx = Context::from_waker(&waker);
    let mut alarm = Alarm::off(HandClock::new().handle());
    assert!(matches!(
        client.poll_maintain(&mut cx, &mut alarm, Deadline::Never),
        Poll::Ready(Err(Error::Wait(WaitError::ForeignClock)))
    ));
    let mut alarm = Alarm::off(clock.handle());
    let second = Duration::from_secs(1);
    for cancel in [true, false] {
        let end = Deadline::after(clock.time(), second);
        assert!(client.poll_maintain(&mut cx, &mut alarm, end).is_pending());
        if cancel {
            alarm.disarm();
        }
        clock.advance(second);
        assert_eq!(bell.rang(), !cancel);
        assert!(matches!(
            client.poll_maintain(&mut cx, &mut alarm, end),
            Poll::Ready(Ok(Progress::Deadline))
        ));
    }
}

#[test]
fn input_probe_rechecks_the_connection_budget_after_reading() {
    for input in [None, Some(&b"S"[..])] {
        let clock = HandClock::new();
        let end = Deadline::after(clock.time(), Duration::from_secs(1));
        let mut client = Client::start(
            Script {
                input,
                delay_read: Some(Arc::clone(&clock)),
                ..Default::default()
            },
            clock.handle(),
            &trust(),
            &server(),
            end,
        )
        .unwrap();
        let mut alarm = Alarm::off(clock.handle());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            client.poll_input(&mut cx, &mut alarm, Deadline::Never),
            Poll::Ready(Err(Error::ConnectionTimeout))
        ));
        assert!(matches!(client.next_deadline(), Err(Error::Closed)));
        assert!(client.stream.sent.is_empty());
    }
}
