use super::*;

#[test]
fn forwarding_spoofs() {
    use Forwarding::*;
    let resolve = |s: &str, which, hops| {
        Policy::new(which, hops, |ip| ip.is_loopback())
            .resolve(&head(s).view(), "127.0.0.1".parse().unwrap())
    };
    assert_eq!(
        resolve(
            "X-Forwarded-For: 10.0.0.1, 192.0.2.3\r\nX-Forwarded-For: ::ffff:127.0.0.1\r\n",
            XForwardedFor,
            2
        )
        .unwrap()
        .address
        .to_string(),
        "192.0.2.3"
    );
    assert_eq!(
        resolve(
            "Forwarded: for=192.0.2.2, for=\"[2001:db8::2]:42\"\r\n",
            Forwarded,
            1
        )
        .unwrap()
        .address
        .to_string(),
        "2001:db8::2"
    );
    assert_eq!(
        resolve("X-Real-IP: 192.0.2.2\r\n", RealIp, 1)
            .unwrap()
            .address
            .to_string(),
        "192.0.2.2"
    );
    let error = resolve("X-Real-IP: sentinel\r\n", RealIp, 3).unwrap_err();
    assert_eq!(error.field, RealIp);
    assert_eq!(error.max_hops, 3);
    assert_eq!(error.problem, WalkProblem::Malformed);
    assert!(!format!("{error} {error:?}").contains("sentinel"));
    for (s, h) in [
        ("X-Real-IP: 1.2.3.4\r\nX-Real-IP: 5.6.7.8\r\n", RealIp),
        ("Forwarded: for=unknown\r\n", Forwarded),
        ("Forwarded: for=1.1.1.1;for=2.2.2.2\r\n", Forwarded),
        ("X-Forwarded-For: 1.2.3.4, bad\r\n", XForwardedFor),
        ("X-Forwarded-For: 1.2.3.4, ::1\r\n", XForwardedFor),
        ("X-Real-IP: 1.2.3.4\r\n", XForwardedFor),
    ] {
        assert!(resolve(s, h, 1).is_err());
        let direct = Policy::new(h, 1, |_| false)
            .resolve(&head(s).view(), "192.0.2.9".parse().unwrap())
            .unwrap();
        assert_eq!(direct.address.to_string(), "192.0.2.9");
        assert_eq!(direct.origin, Origin::Peer);
    }
}
#[test]
fn web_contract_forwarded_element_grammar() {
    let resolve = |entry: &str| {
        Policy::new(Forwarding::Forwarded, 2, |ip| ip.is_loopback()).resolve(
            &head(&format!("Forwarded: {entry}\r\n")).view(),
            "127.0.0.1".parse().unwrap(),
        )
    };
    for invalid in [
        "for= 1.2.3.4",
        "for=1.2.3.4;proto=\thttps",
        "for=1.2.3.4;proto=h t",
        "for=1.2.3.4 ;proto=https",
        "for=1.2.3.4; proto=https",
        "for=\"192.0.2.1:_\"",
        "for=\"192.0.2.1:_invalid:port\"",
        "for=192.0.2.1;proto=http;Proto=https",
        "for=192.0.2.1;ext=a;EXT=b",
    ] {
        assert_eq!(
            resolve(invalid),
            Err(WalkError {
                field: Forwarding::Forwarded,
                max_hops: 2,
                problem: WalkProblem::Malformed
            }),
            "{invalid}"
        );
    }
    assert_eq!(
        resolve("for=\"192.0.2.1:_a-1._\";proto=https, for=127.0.0.2;proto=http").unwrap(),
        ClientAddress {
            address: "192.0.2.1".parse::<std::net::IpAddr>().unwrap(),
            origin: Origin::Header {
                field: Forwarding::Forwarded,
                hops: 2
            }
        }
    );
}
