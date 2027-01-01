use super::head;
use straumr_server::web::{Peer, forwarded::*};
fn loopback(peer: Peer) -> bool {
    matches!(peer,Peer::Tcp(socket) if socket.ip().is_loopback())
}
fn local() -> Peer {
    Peer::Tcp("[::ffff:127.0.0.1]:10".parse().unwrap())
}
#[test]
fn unix_trust_does_not_extend_to_ip_hops() {
    let policy = Policy::new(
        Forwarding::XForwardedFor,
        2,
        |peer| matches!(peer, Peer::Unix),
        |_| false,
    );
    let h = head("X-Forwarded-For: 192.0.2.1, 127.0.0.1\r\n");
    assert!(
        policy
            .resolve(&h.view(), Peer::Unix)
            .unwrap()
            .ip()
            .unwrap()
            .is_loopback()
    );
    assert!(matches!(
        policy.resolve(&h.view(), Peer::InProcess),
        Ok(ClientAddress::Transport(Peer::InProcess))
    ));
    assert_eq!(
        policy
            .resolve(&head("").view(), Peer::Unix)
            .unwrap_err()
            .problem,
        WalkProblem::Missing
    );
}

#[test]
fn forwarding_spoofs() {
    use Forwarding::*;
    let resolve = |s: &str, which, hops| {
        Policy::new(which, hops, loopback, |ip| ip.is_loopback()).resolve(&head(s).view(), local())
    };
    assert_eq!(
        resolve(
            "X-Forwarded-For: 10.0.0.1, 192.0.2.3\r\nX-Forwarded-For: ::ffff:127.0.0.1\r\n",
            XForwardedFor,
            2
        )
        .unwrap()
        .ip()
        .unwrap()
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
        .ip()
        .unwrap()
        .to_string(),
        "2001:db8::2"
    );
    assert_eq!(
        resolve("X-Real-IP: 192.0.2.2\r\n", RealIp, 1)
            .unwrap()
            .ip()
            .unwrap()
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
        let direct = Policy::new(h, 1, |_| false, |_| false)
            .resolve(&head(s).view(), Peer::Tcp("192.0.2.9:10".parse().unwrap()))
            .unwrap();
        assert_eq!(direct.ip().unwrap().to_string(), "192.0.2.9");
        assert!(matches!(direct, ClientAddress::Transport(Peer::Tcp(_))));
    }
}
#[test]
fn web_contract_forwarded_element_grammar() {
    let resolve = |entry: &str| {
        Policy::new(Forwarding::Forwarded, 2, loopback, |ip| ip.is_loopback())
            .resolve(&head(&format!("Forwarded: {entry}\r\n")).view(), local())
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
            resolve(invalid).unwrap_err(),
            WalkError {
                field: Forwarding::Forwarded,
                max_hops: 2,
                problem: WalkProblem::Malformed
            },
            "{invalid}"
        );
    }
    assert!(
        matches!(resolve(r#"for="192.0.2.1:_a-1._";proto=https, for=127.0.0.2;proto=http"#).unwrap(),ClientAddress::Header{address,field:Forwarding::Forwarded,hops:2} if address=="192.0.2.1".parse::<std::net::IpAddr>().unwrap())
    );
}
