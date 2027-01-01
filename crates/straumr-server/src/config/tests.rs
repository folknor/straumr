use super::*;

#[test]
fn tcp_options_describe_host_policy() {
    let options = TcpOptions {
        keepalive: Timeout::After(Duration::ZERO),
        user_timeout_floor: Duration::ZERO,
    };
    assert_eq!(
        options.effective_keepalive(),
        Timeout::After(if cfg!(windows) {
            Duration::from_millis(1)
        } else {
            Duration::from_secs(1)
        })
    );
    assert_eq!(
        options.effective_user_timeout(Timeout::After(Duration::ZERO)),
        UserTimeout::new(Duration::from_millis(1))
    );
    assert_eq!(
        TcpOptions::default().effective_user_timeout(Timeout::Off),
        if UserTimeout::SUPPORTED {
            UserTimeout::Clear
        } else {
            UserTimeout::Unsupported
        }
    );
}

/// The kernel counts milliseconds in a signed integer, and zero is its own
/// default.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn tcp_timers_take_every_budget() {
    let ms = Duration::from_millis;
    let longest = ms(i32::MAX as u64);
    for (floor, write, set) in [
        (Timeout::After(ms(9)), Timeout::After(ms(5)), Some(ms(9))),
        (Timeout::After(ms(5)), Timeout::After(ms(9)), Some(ms(9))),
        (
            Timeout::After(ms(5)),
            Timeout::After(Duration::from_micros(9100)),
            Some(ms(10)),
        ),
        (
            Timeout::After(Duration::ZERO),
            Timeout::After(Duration::ZERO),
            Some(ms(1)),
        ),
        (
            Timeout::After(Duration::ZERO),
            Timeout::After(Duration::from_nanos(1)),
            Some(ms(1)),
        ),
        (
            Timeout::After(ms(5)),
            Timeout::After(longest + ms(1)),
            Some(longest),
        ),
        (Timeout::After(ms(5)), Timeout::Off, None),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = socket2::SockRef::from(&socket);
        let options = TcpOptions {
            keepalive: Timeout::Off,
            user_timeout_floor: floor.expect("finite floor"),
        };
        let limit = match options.effective_user_timeout(write) {
            UserTimeout::Set(limit) => Some(limit.duration()),
            UserTimeout::Clear => None,
            UserTimeout::Unsupported => panic!("this system has it"),
        };
        assert_eq!(limit, set);
        options.apply(&socket, ms(99).into()).unwrap();
        options.apply_write(&socket, write).unwrap();
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            set,
            "{floor:?} {write:?}"
        );
        assert!(!socket.keepalive().unwrap());
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn tcp_keepalive_rounds_up_to_what_the_kernel_takes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = socket2::SockRef::from(&stream);
    for (millis, seconds) in [
        (0, 1),
        (1, 1),
        (1000, 1),
        (1001, 2),
        (32_766_001, 32_767),
        (32_767_000, 32_767),
        (32_767_001, 32_767),
        (u64::MAX, 32_767),
    ] {
        TcpOptions {
            keepalive: Timeout::After(Duration::from_millis(millis)),
            ..TcpOptions::default()
        }
        .apply(&socket, Timeout::After(tuning::DEFAULT_WRITE_TIMEOUT))
        .unwrap();
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(seconds)
        );
    }
}

#[cfg(feature = "web")]
#[test]
fn server_timeouts_and_retries() {
    let blocking = crate::blocking::Config::default();
    assert_eq!(
        blocking.body_timeout,
        Timeout::After(Duration::from_secs(30))
    );
    assert_eq!(
        blocking.admission.accept_retry.get(),
        Duration::from_millis(25)
    );
    assert_eq!(
        crate::web::Config::default().upload_timeout,
        Timeout::After(Duration::from_secs(30))
    );
    assert_eq!(crate::BLOCK, 16 * 1024);
}
