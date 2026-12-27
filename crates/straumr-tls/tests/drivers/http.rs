use super::*;
use std::time::Duration;
use straumr_tls::TlsConnector;
use ureq::{
    Agent,
    unversioned::{
        resolver::DefaultResolver,
        transport::{Buffers, ConnectionDetails, Connector, NextTimeout, TcpConnector, Transport},
    },
};
/// Like bz's idle transport, require the ureq deadline to survive every
/// call into the underlying socket, including the first ClientHello.
#[derive(Debug)]
struct Observe;
impl<T: Transport> Connector<T> for Observe {
    type Out = Watched<T>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(previous.map(Watched))
    }
}

#[derive(Debug)]
struct Watched<T>(T);
impl<T: Transport> Transport for Watched<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        check_timeout(timeout);
        self.0.transmit_output(n, timeout)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        check_timeout(timeout);
        self.0.await_input(timeout)
    }
    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }
}
fn check_timeout(t: NextTimeout) {
    assert!(!t.after.is_not_happening());
    assert!(*t.after <= Duration::from_secs(8));
    assert_eq!(*t.per_read.unwrap(), Duration::from_millis(500));
    assert_eq!(*t.per_write.unwrap(), Duration::from_secs(2));
}

fn agent(connector: TlsConnector) -> Agent {
    let cfg = Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(8)))
        .timeout_per_read(Some(Duration::from_millis(500)))
        .timeout_per_write(Some(Duration::from_secs(2)))
        .build();
    Agent::with_parts(
        cfg,
        ().chain(TcpConnector::default())
            .chain(Observe)
            .chain(connector),
        DefaultResolver::default(),
    )
}
#[test]
fn drivers_ureq() {
    for mode in ["ok", "handshake", "body", "explicitly insecure"] {
        let (listener, cfg, roots) = local();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let peer = thread::spawn(move || {
            let mut socket = Peer::accept(&listener, patience());
            if mode == "handshake" {
                let mut bytes = [0; 5];
                socket.read_exact(&mut bytes).unwrap();
                thread::sleep(Duration::from_secs(1));
                return;
            }
            let mut s = TlsStream::new(socket, Connection::server(&cfg)).unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                let mut x = [0];
                s.read_exact(&mut x).unwrap();
                req.push(x[0]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe")
                .unwrap();
            if mode == "body" {
                thread::sleep(Duration::from_secs(1));
                return;
            }
            s.write_all(b"llo").unwrap();
            s.close().unwrap();
        });
        let trust = if mode == "explicitly insecure" {
            Trust::dangerously_accept_invalid_certificates()
        } else {
            Trust::roots(roots).unwrap()
        };
        let config = ClientConfig::builder(ClientPolicy::public(), trust);
        let connector = TlsConnector::new(&config.build().unwrap()).unwrap();
        let response = agent(connector).get(&url).call();
        if mode == "handshake" {
            assert!(matches!(
                response.unwrap_err(),
                ureq::Error::Timeout(ureq::Timeout::PerRead)
            ));
        } else {
            let body = response.unwrap().body_mut().read_to_string();
            if mode == "ok" || mode == "explicitly insecure" {
                assert_eq!(body.unwrap(), "hello");
            } else {
                assert!(matches!(
                    body.unwrap_err(),
                    ureq::Error::Timeout(ureq::Timeout::PerRead)
                ));
            }
        }
        peer.join().unwrap();
    }
}
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn public_https() {
    let config = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::roots(RootCertStore::mozilla()).unwrap(),
    );
    let a = agent(TlsConnector::new(&config.build().unwrap()).unwrap());
    for url in ["https://example.com/", "https://www.rust-lang.org/"] {
        assert!(a.get(url).call().unwrap().status().is_success());
    }
}
