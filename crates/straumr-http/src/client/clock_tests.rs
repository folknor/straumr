use super::*;
use std::sync::Mutex;

struct TestClock {
    time: Arc<Mutex<Instant>>,
    armed: Arc<Mutex<Vec<Instant>>>,
}
impl Clock for TestClock {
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
        clock: Some(Arc::new(TestClock {
            time: Arc::new(Mutex::new(time)),
            armed: Arc::clone(&armed),
        })),
        total_timeout: Duration::from_secs(2),
        ..Config::default()
    };
    let client = Client::new(cfg, Driver::Blocking).unwrap();
    let request = Request::new(Method::GET, "http://127.0.0.1/").unwrap();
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

struct LateFailure(Arc<straumr_test_support::HandClock>);

impl AsyncRead for LateFailure {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.0.slip(Duration::from_secs(1));
        Poll::Ready(Err(Error::new(ErrorKind::Truncated).into()))
    }
}

fn assert_late(error: &Error, cause: ErrorKind) {
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    let source = std::error::Error::source(error).unwrap();
    assert_eq!(source.downcast_ref::<Error>().unwrap().kind(), cause);
}

#[test]
fn total_keeps_the_failure_of_a_late_upload_probe() {
    let clock = straumr_test_support::HandClock::new();
    let client = BlockingClient::new(Config {
        clock: Some(clock.handle()),
        total_timeout: Duration::from_secs(1),
        ..Config::default()
    });
    let request = Request::get("http://a.test/")
        .unwrap()
        .body(Body::stream(LateFailure(clock), Some(0)));
    let error = client.send(request).err().unwrap();
    assert_late(&error, ErrorKind::RequestBody);
    assert!(error.unprocessed());
}

#[test]
fn total_keeps_the_failure_of_a_late_response_read() {
    let clock = straumr_test_support::HandClock::new();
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
    struct Ticking(Mutex<Instant>);
    impl Clock for Ticking {
        fn now(&self) -> Instant {
            let mut now = self.0.lock().unwrap();
            *now += Duration::from_secs(1);
            *now
        }
        fn sleep_until(&self, _: Instant) -> straumr_time::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let secs = Duration::from_secs;
    let failed = || Err(Error::new(ErrorKind::Connect));
    for (total, connect, value, failure) in [
        // Each of the two results below is a second later than what is
        // before it, and the first of them two seconds into the total.
        (4, 9, None, ErrorKind::Connect),
        (3, 9, None, ErrorKind::TotalTimeout),
        (2, 9, Some(ErrorKind::TotalTimeout), ErrorKind::TotalTimeout),
        (9, 1, Some(ErrorKind::ConnectTimeout), ErrorKind::Connect),
    ] {
        let clock = Arc::new(Ticking(Mutex::new(Instant::now())));
        let total = Cutoff::after(clock, secs(total));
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
    /// Moved by hand. Its sleeps never end.
    struct Manual(Mutex<Instant>);
    impl Clock for Manual {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> straumr_time::Sleep {
            Box::pin(std::future::pending())
        }
    }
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
    struct Asked(Mutex<Vec<straumr_time::Deadline>>);
    impl Connector for Asked {
        fn connect(&self, target: Target) -> Connect<'_> {
            self.0.lock().unwrap().push(target.deadline.end());
            Box::pin(async { Err(Error::new(ErrorKind::Connect)) })
        }
    }
    let secs = Duration::from_secs;
    let start = Instant::now();
    let time = Arc::new(Manual(Mutex::new(start)));
    let clock: Arc<dyn Clock> = Arc::<Manual>::clone(&time);
    let asked = Arc::new(Asked(Mutex::default()));
    let client = BlockingClient::new(Config {
        clock: Some(Arc::clone(&clock)),
        connector: Arc::<Asked>::clone(&asked),
        connect_timeout: NonZeroDuration::MAX,
        ..Config::default()
    });
    let send = |timeout, cutoff: &Cutoff| {
        let mut request = Request::get("http://a.test/").unwrap();
        request.timeout = Some(timeout);
        client.send_within(request, cutoff).err().unwrap().kind()
    };
    let cutoff = Cutoff::after(clock, secs(5));
    *time.0.lock().unwrap() += secs(2);
    assert_eq!(send(Duration::MAX, &cutoff), ErrorKind::Connect);
    assert_eq!(send(secs(1), &cutoff), ErrorKind::Connect);
    *time.0.lock().unwrap() += secs(3);
    assert_eq!(send(Duration::MAX, &cutoff), ErrorKind::TotalTimeout);
    let other = Cutoff::after(Driver::Blocking.clock(), secs(5));
    assert_eq!(send(Duration::MAX, &other), ErrorKind::Invalid);
    let ends = [5, 3].map(|s| straumr_time::Deadline::at(start + secs(s)));
    assert_eq!(*asked.0.lock().unwrap(), ends);

    // Without a clock of its own the client is on its driver's.
    let client = BlockingClient::default();
    let spent = Cutoff::after(Driver::Blocking.clock(), Duration::ZERO);
    let mut request = Request::get("http://127.0.0.1/").unwrap();
    request.body = Body::stream(Unread, Some(0));
    let error = client.send_within(request, &spent).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
}
