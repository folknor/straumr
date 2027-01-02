use super::*;
use io::ErrorKind;
use straumr_test_host::socket_abort;
use straumr_test_wait::patience;

struct FailedRead(Option<io::Error>);

impl Read for FailedRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.0.take().unwrap())
    }
}

impl Write for FailedRead {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("unexpected TLS output")
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Replace the transport after a real handshake so the next read fails
/// independently of scheduling and the way the system closes TCP.
fn failed_client(error: io::Error) -> TlsStream<FailedRead> {
    let (config, own) = certified(&[]);
    let (tx, rx) = mpsc::channel();
    let server = serve(move |peer| {
        let tls = TlsStream::new(peer, Connection::server(&config)).unwrap();
        tx.send(tls).unwrap();
    });
    let target = straumr_test_tls::localhost_client(own.trust());
    let peer = Peer::connect(server.address(), patience());
    let _client = TlsStream::new(peer, Connection::client(&target).unwrap()).unwrap();
    rx.recv_timeout(patience())
        .unwrap()
        .try_map_transport(|_| Ok(FailedRead(Some(error))))
        .unwrap()
}

#[test]
fn only_a_socket_abort_under_tls_is_a_departure() {
    for (error, departed) in [
        (ErrorKind::ConnectionAborted.into(), false),
        (
            straumr_host::stream::over(ErrorKind::TimedOut.into()),
            false,
        ),
        (socket_abort(), true),
    ] {
        let mut client = failed_client(error);
        let (_socket, mut origin) = Peer::tcp_backpressure();
        let peers = Peers::default();
        assert!(!transfer(
            &mut client,
            &mut origin,
            &mut [0],
            &peers,
            ["read client", "write origin", "shutdown origin"],
        ));
        let failures = peers.failures.into_inner().unwrap();
        if departed {
            assert!(failures.is_empty(), "proxy peer failures: {failures:?}");
            assert!(head_so_far(&mut client).is_empty());
        } else {
            assert_eq!(failures, [("read client", ErrorKind::ConnectionAborted)]);
        }
    }
}
