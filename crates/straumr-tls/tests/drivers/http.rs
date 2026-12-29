use super::*;
use std::time::Duration;
use straumr_test_support::read_head;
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
#[derive(Clone, Copy, Debug)]
struct Observe {
    global: Duration,
    per_read: Duration,
    per_write: Duration,
}

impl Observe {
    fn check_timeout(&self, t: NextTimeout) {
        assert!(!t.after.is_not_happening());
        assert!(*t.after <= self.global);
        assert_eq!(*t.per_read.unwrap(), self.per_read);
        assert_eq!(*t.per_write.unwrap(), self.per_write);
    }
}

impl<T: Transport> Connector<T> for Observe {
    type Out = Watched<T>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(previous.map(|inner| Watched {
            inner,
            settings: *self,
        }))
    }
}

#[derive(Debug)]
struct Watched<T> {
    inner: T,
    settings: Observe,
}
impl<T: Transport> Transport for Watched<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.settings.check_timeout(timeout);
        self.inner.transmit_output(n, timeout)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.settings.check_timeout(timeout);
        self.inner.await_input(timeout)
    }
    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }
}

fn agent(connector: TlsConnector) -> Agent {
    let settings = Observe {
        global: Duration::from_secs(8),
        per_read: Duration::from_millis(500),
        per_write: Duration::from_secs(2),
    };
    let cfg = Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(settings.global))
        .timeout_per_read(Some(settings.per_read))
        .timeout_per_write(Some(settings.per_write))
        .build();
    Agent::with_parts(
        cfg,
        ().chain(TcpConnector::default())
            .chain(settings)
            .chain(connector),
        DefaultResolver::default(),
    )
}
#[test]
fn drivers_ureq() {
    for mode in ["ok", "handshake", "body", "explicitly insecure"] {
        let (cfg, roots) = local();
        let listener = listen();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let peer = thread::spawn(move || {
            let mut socket = Peer::accept(&listener, patience());
            if mode == "handshake" {
                let mut bytes = [0; 5];
                socket.read_exact(&mut bytes).unwrap();
                // Until the client goes away.
                std::io::copy(&mut socket, &mut std::io::sink()).ok();
                return;
            }
            let mut s = TlsStream::new(socket, Connection::server(&cfg)).unwrap();
            read_head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe")
                .unwrap();
            if mode == "body" {
                std::io::copy(&mut s, &mut std::io::sink()).ok();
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
        straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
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
    for host in [PUBLIC_HOST, "www.rust-lang.org"] {
        let url = format!("https://{host}/");
        assert!(a.get(&url).call().unwrap().status().is_success());
    }
}
