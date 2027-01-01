use super::*;
use std::sync::Mutex;
use std::time::Instant;
use straumr_base::time::Timeout;
use straumr_test_support::HandClock;

struct TestClock {
    time: Arc<straumr_base::time::TimeSource<Mutex<Instant>>>,
    armed: Arc<Mutex<Vec<Instant>>>,
}
// own clock: a sleep moves the time at its first poll, and not when it is made.
impl Clock for TestClock {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.time.base()
    }
    fn now(&self) -> Instant {
        *self.time.lock().unwrap()
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        self.armed.lock().unwrap().push(deadline);
        let time = Arc::clone(&self.time);
        Box::pin(async move {
            *time.lock().unwrap() = deadline;
        })
    }
}

#[test]
fn request_deadline_uses_supplied_clock_and_wakeup() {
    let armed = Arc::new(Mutex::new(Vec::new()));
    let time = Instant::now();
    let cfg = Config {
        clock: Some(straumr_base::Shared::new(Arc::new(TestClock {
            time: Arc::new(straumr_base::time::TimeSource::new(Mutex::new(time))),
            armed: Arc::clone(&armed),
        }))),
        total_timeout: Timeout::After(Duration::from_secs(2)),
        ..Config::default()
    };
    let client = Client::new(cfg, Driver::Blocking).unwrap();
    let request = Request::builder(Method::GET, "http://127.0.0.1/")
        .build()
        .unwrap();
    assert!(matches!(
        block_on(client.send(request)),
        Err(e) if e.kind() == ErrorKind::TotalTimeout
    ));
    assert!(
        armed
            .lock()
            .unwrap()
            .contains(&(time + Duration::from_secs(2)))
    );
}

struct LateFailure(Arc<HandClock>);

impl AsyncRead for LateFailure {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.0.slip(Duration::from_secs(1));
        Poll::Ready(Err(Error::new(crate::Reason::Truncated).into()))
    }
}

impl crate::body::BodySource for LateFailure {
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<Result<usize>> {
        self.0.slip(Duration::from_secs(1));
        Poll::Ready(Err(Error::new(crate::Reason::Truncated)))
    }
}

fn assert_late(error: &Error, cause: ErrorKind) {
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    let source = std::error::Error::source(error).unwrap();
    assert_eq!(source.downcast_ref::<Error>().unwrap().kind(), cause);
}

#[test]
fn total_keeps_the_failure_of_a_late_upload_probe() {
    let clock = HandClock::new();
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        total_timeout: Timeout::After(Duration::from_secs(1)),
        ..Config::default()
    })
    .unwrap();
    let request = Request::get("http://a.test/")
        .body(Body::stream(LateFailure(clock), Some(0)))
        .build()
        .unwrap();
    let error = client.send(request).err().unwrap();
    assert_late(&error, ErrorKind::RequestBody);
    assert!(error.unprocessed());
}

#[test]
fn total_keeps_the_failure_of_a_late_response_read() {
    let clock = HandClock::new();
    let mut reading = Reading {
        total: Cutoff::after(clock.handle(), Duration::from_secs(1)).alarm(),
        reader: Box::new(LateFailure(clock)),
        budget: BodyBudget::new(DecodedBytes(3), None, BufferedBytes(3)),
    };
    let read = std::future::poll_fn(|cx| reading.poll(cx, &mut [0]));
    assert_late(&block_on(read).unwrap_err(), ErrorKind::Truncated);
}

/// Time goes on between any two looks at the clock. When both limits end
/// together it is the total that is over.
#[test]
fn a_result_is_judged_at_one_moment() {
    let secs = Duration::from_secs;
    let failed = || {
        Err(Error::from(crate::ConnectError::new(
            crate::ConnectReason::Other,
        )))
    };
    for (total, connect, value, failure) in [
        // Each of the two results below is a second later than what is
        // before it, and the first of them two seconds into the total.
        (4, 9, None, ErrorKind::Connect),
        (3, 9, None, ErrorKind::TotalTimeout),
        (2, 9, Some(ErrorKind::TotalTimeout), ErrorKind::TotalTimeout),
        (9, 1, Some(ErrorKind::ConnectTimeout), ErrorKind::Connect),
    ] {
        let clock = HandClock::ticking(secs(1));
        let total = Cutoff::after(clock.handle(), secs(total));
        let connect = total.within(secs(connect));
        let got = in_time(&total, &connect, Ok(())).err().map(|e| e.kind());
        assert_eq!(got, value);
        let got = in_time::<()>(&total, &connect, failed()).unwrap_err();
        assert_eq!(got.kind(), failure);
        let kept = std::error::Error::source(&got).is_some();
        assert_eq!(kept, failure == ErrorKind::TotalTimeout);
    }
}

/// The connector is given the caller's own end, not one that counts from
/// when the request began, and a shorter timeout still holds.
#[test]
fn a_request_within_a_cutoff_ends_with_it() {
    struct Unread;
    impl AsyncRead for Unread {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            panic!("read too late")
        }
    }
    struct Asked(Mutex<Vec<straumr_base::time::Deadline>>);
    impl Connector for Asked {
        fn connect(&self, target: Target) -> Connect<'_> {
            self.0.lock().unwrap().push(target.deadline.end());
            Box::pin(async { Err(crate::ConnectError::new(crate::ConnectReason::Other)) })
        }
    }
    let secs = Duration::from_secs;
    let start = Instant::now();
    let clock = HandClock::at(start);
    let start = clock.time();
    let asked = Arc::new(Asked(Mutex::default()));
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::<Asked>::clone(&asked)),
        connect_timeout: Timeout::Off,
        ..Config::default()
    })
    .unwrap();
    let send = |timeout, cutoff: &Cutoff| {
        let request = Request::get("http://a.test/")
            .timeout(timeout)
            .build()
            .unwrap();
        client.send_within(request, cutoff).err().unwrap().kind()
    };
    let cutoff = Cutoff::after(clock.handle(), secs(5));
    clock.advance(secs(2));
    assert_eq!(send(Timeout::Off, &cutoff), ErrorKind::Connect);
    assert_eq!(send(Timeout::After(secs(1)), &cutoff), ErrorKind::Connect);
    clock.advance(secs(3));
    assert_eq!(send(Timeout::Off, &cutoff), ErrorKind::TotalTimeout);
    let other = Cutoff::after(Driver::Blocking.try_clock().unwrap(), secs(5));
    assert_eq!(send(Timeout::Off, &other), ErrorKind::Invalid);
    let ends = [5, 3].map(|s| straumr_base::time::Deadline::At(start + secs(s)));
    assert_eq!(*asked.0.lock().unwrap(), ends);

    // Without a clock of its own the client is on its driver's.
    let client = BlockingClient::default();
    assert!(straumr_base::Shared::ptr_eq(
        &Driver::Blocking.try_clock().unwrap(),
        straumr_host::SystemClock::shared()
    ));
    let spent = Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::ZERO);
    let mut request = Request::get("http://127.0.0.1/").build().unwrap();
    request.body = Body::stream(Unread, Some(0));
    let error = client.send_within(request, &spent).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
}
