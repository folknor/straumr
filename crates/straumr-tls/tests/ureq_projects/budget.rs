//! A single deadline covers the entire connection attempt.
use super::*;

/// Every clock reading costs a millisecond, including any between computing
/// the time left and arming the transport. The observer spends what remains.
#[test]
fn ureq_connect_budget_runs_until_the_connector_returns() {
    measured_connect(false);
}

pub(super) fn measured_connect(tunnel: bool) {
    use ureq::unversioned::{resolver::Resolver, transport::time};

    const BUDGET: u64 = 10_000;

    #[derive(Debug)]
    struct Measured<T>(T, Arc<Mutex<u64>>);

    impl<T: Transport> Measured<T> {
        fn check(&self, timeout: NextTimeout) {
            let elapsed = *self.1.lock().unwrap();
            if elapsed > BUDGET {
                assert_eq!(timeout.reason, Timeout::Global);
                return;
            }
            assert_eq!(timeout.after, time::Duration::from_millis(BUDGET - elapsed));
            assert_eq!(timeout.reason, Timeout::Connect);
        }
    }

    impl<T: Transport> Transport for Measured<T> {
        fn buffers(&mut self) -> &mut dyn Buffers {
            self.0.buffers()
        }
        fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
            self.check(timeout);
            self.0.transmit_output(n, timeout)
        }
        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
            self.check(timeout);
            self.0.await_input(timeout)
        }
        fn is_open(&mut self) -> bool {
            self.0.is_open()
        }
    }

    let (url, roots, _, task) = peer(move |listener, cfg| {
        let mut socket = accept(listener);
        if tunnel {
            assert!(read_head(&mut socket).starts_with("CONNECT localhost:443 "));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        }
        let mut tls = secure(socket, cfg).unwrap();
        if tunnel {
            let mut byte = [0];
            tls.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [b'o']);
            tls.write_all(b"k").unwrap();
            tls.close().unwrap();
        } else {
            assert!(tls.read(&mut [0]).is_err());
        }
    });
    let resolver = loopback::Loopback;
    let mut addrs = resolver.empty();
    let mut cfg = config();
    let target = if tunnel {
        cfg = cfg.proxy(Some(proxies::proxy("http", &url)));
        "https://localhost/"
    } else {
        addrs.push(([127, 0, 0, 1], port(&url)).into());
        &url
    };
    let start = time::Instant::now();
    let elapsed = Arc::new(Mutex::new(0_u64));
    let ticks = Arc::clone(&elapsed);
    let proxy_time = Arc::clone(&elapsed);
    let details = ConnectionDetails {
        uri: &target.parse().unwrap(),
        addrs,
        config: &cfg.build(),
        request_level: false,
        resolver: &resolver,
        now: start,
        timeout: NextTimeout {
            after: time::Duration::from_millis(BUDGET),
            reason: Timeout::Connect,
            ..NextTimeout::default()
        },
        current_time: Arc::new(move || {
            let mut ms = ticks.lock().unwrap();
            *ms += 1;
            start + time::Duration::from_millis(*ms)
        }),
        run_connector: Arc::new(move |proxy| {
            let tcp = TcpConnector::default().connect(proxy, None::<()>)?.unwrap();
            // Connecting to the proxy costs half the original budget.
            *proxy_time.lock().unwrap() += BUDGET / 2;
            Ok(tcp.boxed())
        }),
        register_shutdown: Arc::new(|_| Ok(())),
    };
    let transport =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .connect(&details, None::<()>)
            .unwrap()
            .unwrap();
    let measured = Measured(transport, Arc::clone(&elapsed));
    let expected_port = if tunnel { 443 } else { port(&url) };
    let connector =
        trusting(roots).on_handshake(move |secured| assert_eq!(secured.port, expected_port));
    if tunnel {
        assert!(*elapsed.lock().unwrap() >= BUDGET / 2);
        let mut tls = connector
            .connect(&details, Some(measured))
            .unwrap()
            .unwrap();
        // Force both a write and a fresh read after the connect deadline.
        // The peer cannot send the reply during the handshake.
        *elapsed.lock().unwrap() = BUDGET + 1;
        let request = NextTimeout {
            after: time::Duration::from_millis(BUDGET),
            reason: Timeout::Global,
            ..NextTimeout::default()
        };
        tls.buffers().output()[0] = b'o';
        tls.transmit_output(1, request).unwrap();
        assert!(tls.await_input(request).unwrap());
        assert_eq!(tls.buffers().input(), b"k");
    } else {
        let observer = Arc::clone(&elapsed);
        let connector = connector.on_handshake(move |secured| {
            assert_eq!(secured.port, expected_port);
            *observer.lock().unwrap() = BUDGET;
        });
        let result = connector.connect(&details, Some(measured));
        assert!(*elapsed.lock().unwrap() > BUDGET);
        assert!(matches!(result, Err(Error::Timeout(Timeout::Connect))));
    }
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
}
