use super::*;

#[test]
fn socks_tries_the_other_addresses() {
    // The connector supplies both loopback addresses, IPv4 first.
    for code in [4, 8] {
        refusal_before_silence(code);
    }
}
fn refusal_before_silence(code: u8) {
    let origin = greeter();
    let origin = origin.address();
    let clock = HandClock::new();
    let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tries = Arc::clone(&tried);
    let (addr, asked) = silent_after(move |s| {
        socks_greeting(s);
        s.write_all(&[5, 2]).unwrap();
        // The name and the password, of one byte each.
        s.read_exact(&mut [0; 5]).unwrap();
        s.write_all(&[1, 0]).unwrap();
        let mut request = [0; 4];
        s.read_exact(&mut request).unwrap();
        let address = if request[3] == 1 { 4 } else { 16 };
        let mut place = vec![0; address + 2];
        s.read_exact(&mut place).unwrap();
        let mut tries = tries.lock().unwrap();
        tries.push(place);
        // The second connection goes silent.
        if tries.len() == 1 {
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        }
    });
    let addr = addr.address();
    let c = through_on(&clock, &[&format!("socks5://u:p@{addr}"), "direct"]);
    let target = at(origin);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 2);
    clock.advance(CONNECT_TIME / 2);
    // It has answered, so it has the time of the direct route too.
    attempt.waits();
    clock.advance(CONNECT_TIME / 2);
    let e = why(attempt.end());
    let tried = tried.lock().unwrap();
    assert!(tried.len() == 2 && tried[0] != tried[1], "{tried:?}");
    // The refusal survives the silence, and direct is never tried.
    assert!(
        matches!(e, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Socks(reply)) if reply == SocksReply::V5(straumr_http::model::Socks5Reply::decode(code).unwrap_err())),
        "{e:?}"
    );
}

#[test]
fn socks_skips_an_unsupported_family_without_spending_the_address_limit() {
    use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, SystemNetwork};
    struct DualStack;
    impl Network for DualStack {
        fn lookup(&self, ask: Lookup) -> Looking {
            assert_eq!(ask.host(), "dual.test");
            let list = [
                "[2001:db8::1]:0",
                "[2001:db8::2]:0",
                "192.0.2.3:0",
                "[2001:db8::4]:0",
                "192.0.2.5:0",
            ]
            .map(|a| a.parse::<SocketAddr>().unwrap().ip());
            Looking::local(async move { Ok(Found::Addresses(list.to_vec())) })
        }
        fn connect(&self, ask: Dial) -> Dialling {
            SystemNetwork.connect(ask)
        }
    }
    for (limit, second, expected, attempts) in
        [(1, 4, 8, 1), (2, 4, 4, 2), (3, 8, 8, 2), (3, 4, 0, 3)]
    {
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&tried);
        let addr = serve(move |mut s| {
            socks_greeting(&mut s);
            s.write_all(&[5, 0]).unwrap();
            let mut request = [0; 4];
            s.read_exact(&mut request).unwrap();
            let mut address = vec![0; if request[3] == 4 { 16 } else { 4 }];
            s.read_exact(&mut address).unwrap();
            let mut port = [0; 2];
            s.read_exact(&mut port).unwrap();
            let mut seen = seen.lock().unwrap();
            seen.push((request, address, port));
            let code = [8, second, 0][seen.len() - 1];
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let addr = addr.address();
        let c = through(&[&format!("socks5://{addr}")])
            .with_network(Arc::new(DualStack))
            .with_socks_addresses(std::num::NonZeroUsize::new(limit).unwrap());
        let result = c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap());
        if expected == 0 {
            result.unwrap();
        } else {
            assert!(
                matches!(why(result), straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Socks(r)) if r == SocksReply::V5(straumr_http::model::Socks5Reply::decode(expected).unwrap_err()))
            );
        }
        let v6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let wire = [
            ([5, 1, 0, 4], v6.to_vec(), [0, 25]),
            ([5, 1, 0, 1], vec![192, 0, 2, 3], [0, 25]),
            ([5, 1, 0, 1], vec![192, 0, 2, 5], [0, 25]),
        ];
        assert_eq!(*tried.lock().unwrap(), wire[..attempts]);
    }
}
/// A mapped address is sent as the IPv4 one, so it is refused and chosen as that.
#[test]
fn a_mapped_address_is_of_the_family_that_it_is_sent_as() {
    use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, SystemNetwork};
    struct Mapped(Vec<SocketAddr>);
    impl Network for Mapped {
        fn lookup(&self, _: Lookup) -> Looking {
            let list = self.0.clone();
            Looking::local(async move {
                Ok(Found::Addresses(list.iter().map(SocketAddr::ip).collect()))
            })
        }
        fn connect(&self, ask: Dial) -> Dialling {
            SystemNetwork.connect(ask)
        }
    }
    const V4: &str = "[::ffff:192.0.2.1]:0";
    const V6: &str = "[2001:db8::1]:0";
    for (list, kinds) in [
        ([V4, "[::ffff:192.0.2.2]:0", V6], [1, 4]),
        ([V6, "[2001:db8::2]:0", V4], [4, 1]),
    ] {
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&tried);
        let addr = serve(move |mut s| {
            socks_greeting(&mut s);
            s.write_all(&[5, 0]).unwrap();
            let mut request = [0; 4];
            s.read_exact(&mut request).unwrap();
            let mut rest = vec![0; if request[3] == 4 { 18 } else { 6 }];
            s.read_exact(&mut rest).unwrap();
            let mut seen = seen.lock().unwrap();
            seen.push(request[3]);
            let code = if seen.len() == 1 { 8 } else { 0 };
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let addr = addr.address();
        let c = through(&[&format!("socks5://{addr}")])
            .with_network(Arc::new(Mapped(list.map(|a| a.parse().unwrap()).into())))
            .with_socks_addresses(std::num::NonZeroUsize::new(2).unwrap());
        let result = c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap());
        assert_eq!(*tried.lock().unwrap(), kinds);
        result.unwrap();
    }
    let addr = serve(|mut s| {
        let mut request = [0; 9];
        s.read_exact(&mut request).unwrap();
        assert_eq!(request, [4, 1, 0, 25, 192, 0, 2, 1, 0]);
        s.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).unwrap();
    });
    let addr = addr.address();
    let list = [V6, V4].map(|a| a.parse().unwrap()).into();
    let c = through(&[&format!("socks4://{addr}")]).with_network(Arc::new(Mapped(list)));
    c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap())
        .unwrap();
}

/// The same byte is a reason to go on only where it means that the proxy could not
/// get to this address.
#[test]
fn a_socks_code_is_read_by_its_version() {
    for (scheme, greeting, code, reply, tries) in [
        (
            "socks5",
            &[5, 0][..],
            3,
            SocksReply::V5(straumr_http::model::Socks5Reply::decode(3).unwrap_err()),
            2,
        ),
        (
            "socks5",
            &[5, 0],
            1,
            SocksReply::V5(straumr_http::model::Socks5Reply::decode(1).unwrap_err()),
            1,
        ),
        (
            "socks5",
            &[5, 0],
            91,
            SocksReply::V5(straumr_http::model::Socks5Reply::decode(91).unwrap_err()),
            1,
        ),
        (
            "socks4",
            &[],
            3,
            SocksReply::V4(straumr_http::model::Socks4Reply::decode(3).unwrap_err()),
            1,
        ),
        (
            "socks4",
            &[],
            91,
            SocksReply::V4(straumr_http::model::Socks4Reply::decode(91).unwrap_err()),
            1,
        ),
    ] {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let addr = serve(move |mut s| {
            seen.fetch_add(1, SeqCst);
            let mut buf = [0; 64];
            if !greeting.is_empty() {
                drop(s.read(&mut buf));
                drop(s.write_all(greeting));
            }
            drop(s.read(&mut buf));
            let version = if greeting.is_empty() { 0 } else { 5 };
            drop(s.write_all(&[version, code]));
        });
        let addr = addr.address();
        // `localhost` has two addresses, one of which SOCKS 4 can take.
        let c = through(&[&format!("{scheme}://{addr}")]);
        let e = why(c.connect_blocking(&Target::new("x", "localhost", 9).unwrap()));
        assert!(
            matches!(e, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Socks(r)) if r == reply),
            "{e:?}"
        );
        assert_eq!(count.load(SeqCst), tries, "{scheme} {code}");
    }
}
