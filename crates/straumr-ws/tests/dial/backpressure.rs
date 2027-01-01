use super::*;

/// A socket that takes only so much, and then says that.
struct Choked {
    stream: Peer,
    room: usize,
    full: io::ErrorKind,
}

impl straumr_host::stream::BoundedIo for Choked {
    fn bounded(&self) -> bool {
        false
    }
}
impl Read for Choked {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for Choked {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.full.into());
        }
        let n = self.stream.write(&buf[..buf.len().min(self.room)])?;
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The blocking driver over blocking TLS, open and greeted.
fn choked(addr: SocketAddr, full: io::ErrorKind) -> blocking::WebSocket<TlsStream<Choked>> {
    let config = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .alpn(vec![b"http/1.1".to_vec()])
    .server_name("localhost")
    .build()
    .unwrap();
    let choked = Choked {
        stream: Peer::connect(addr, patience()),
        room: usize::MAX,
        full,
    };
    let tls = TlsStream::new(choked, Connection::client(&config).unwrap()).unwrap();
    let hs = ClientHandshake::template();
    let never = straumr_ws::Deadline::Never;
    let (mut ws, _) = blocking::connect_until(
        tls,
        straumr_ws::Destination::new("localhost", "/").unwrap(),
        &hs,
        &straumr_base::time::Cutoff::from_engine(
            std::sync::Arc::clone(straumr_host::SystemClock::shared()),
            never,
        ),
    )
    .unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("/"));
    ws
}

#[test]
fn test_blocking_tls_goes_on_after_a_write_without_room() {
    let (server, _) = secure_echo();
    let mut ws = choked(server.address(), io::ErrorKind::WouldBlock);
    let large = "x".repeat(40_000);
    ws.get_mut().get_mut().room = 20_000;
    assert!(ws.send_text(&large).unwrap_err().is_timeout());
    for _ in 0..3 {
        assert!(ws.flush().unwrap_err().is_timeout());
        // It is not left waiting for the echo of what is not out yet.
        assert!(ws.read().unwrap_err().is_timeout());
    }
    ws.get_mut().get_mut().room = usize::MAX;
    ws.flush().unwrap();
    assert_eq!(ws.read().unwrap(), Message::text(large));
    ws.finish().unwrap();
    ws.get_mut().close().unwrap();
}

#[test]
fn test_every_report_of_a_failure_has_its_cause() {
    use straumr_tls::{tls::Error as TlsError, transport_error};
    let io = |error: Error| match error {
        Error::Io(error) => error,
        error => panic!("{error:?}"),
    };

    // One client cuts off a record and the other two replace their sockets.
    // All three leave without a WebSocket Close or a TLS close_notify.
    let (config, _) = identity(&[b"h2", b"http/1.1"]);
    let server = serve(move |s| {
        let tls = TlsStream::new(s.into_timed(), Connection::server(&config)).unwrap();
        assert_eq!(tls.connection().alpn_selected(), Some(&b"http/1.1"[..]));
        let error = greet(tls).read().unwrap_err();
        assert_eq!(error.tls(), Some(&TlsError::Truncated), "{error:?}");
    });
    let mut ws = choked(server.address(), io::ErrorKind::TimedOut);
    ws.get_mut().get_mut().room = 3;
    // TLS takes this one, so its failure is found by the flush.
    for error in [
        ws.send_text("x").unwrap_err(),
        ws.send_text("y").unwrap_err(),
        ws.flush().unwrap_err(),
        ws.read().unwrap_err(),
    ] {
        assert!(!error.is_timeout());
        let error = io(error);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let said = transport_error(&error).unwrap();
        assert_eq!(said.kind(), io::ErrorKind::TimedOut);
        assert!(TlsError::of(&error).is_none());
    }

    // Our own session refuses what the peer never sent.
    let broken = |ws: &mut blocking::WebSocket<TlsStream<Choked>>| {
        let garbage = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
        let session = ws.get_mut();
        // Read below the WebSocket: the next to ask hears it repeated.
        let (client, server) = (session.get_mut(), TcpListener::bind("127.0.0.1:0").unwrap());
        let mut peer = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        client.stream = Peer::accept(&server, patience());
        peer.write_all(&garbage).unwrap();
        peer
    };
    let mac = Some(&TlsError::BadRecordMac);
    let mut ws = choked(server.address(), io::ErrorKind::WouldBlock);
    let _peer = broken(&mut ws);
    assert_eq!(TlsError::of(&io(ws.read().unwrap_err())), mac);

    let mut ws = choked(server.address(), io::ErrorKind::WouldBlock);
    let _peer = broken(&mut ws);
    let first = ws.get_mut().read(&mut [0; 8]).unwrap_err();
    assert_eq!(TlsError::of(&first), mac);
    for error in [
        ws.send_text("x").unwrap_err(),
        ws.send_text("y").unwrap_err(),
        ws.read().unwrap_err(),
    ] {
        assert_eq!(TlsError::of(&io(error)), mac);
    }
}

/// Takes a stream, reads nothing until asked to, and answers once it has all of the
/// messages.
fn answers_late<S: blocking::Punctual>(stream: S, go: &mpsc::Receiver<usize>) {
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let mut ws = blocking::accept_with(stream, &policy).unwrap().0;
    for _ in 0..go.recv_timeout(patience()).unwrap() {
        assert_eq!(ws.read().unwrap(), Message::Binary(vec![7; BLOCK]));
    }
    ws.send_text("all of it").unwrap();
    assert!(ws.read().unwrap().is_close());
}
const BLOCK: usize = 60_000;

/// No read timeout is set, and the peer is silent until it has the whole message, so
/// the read has to send the rest.
#[test]
fn test_a_dialled_read_sends_what_is_stuck() {
    let (config, policy) = identity(&[b"http/1.1"]);
    for secure in [false, true] {
        let (go, told) = mpsc::channel();
        let told = Mutex::new(told);
        let config = config.clone();
        let server = serve(move |s| {
            let (s, told) = (s.into_timed(), told.lock().unwrap());
            if secure {
                let tls = TlsStream::new(s, Connection::server(&config)).unwrap();
                answers_late(tls, &told);
            } else {
                answers_late(s, &told);
            }
        });
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://localhost:{}/", server.address().port());
        let dialer = Dialer::new()
            .with_connector(Arc::new(straumr_dial::Direct(policy.clone())))
            .with_address(server.address());
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        ws.get_mut()
            .set_write_timeout(straumr_base::time::Timeout::After(SHORT));
        let mut sent = 1;
        while ws.send_binary(&vec![7; BLOCK]).is_ok() {
            sent += 1;
        }
        let peer = thread::spawn(move || {
            // real-time: nothing tells that the read below waits, with the rest still to be sent.
            thread::sleep(SHORT * 2);
            go.send(sent).unwrap();
        });
        let (done, end) = mpsc::channel();
        let reader = thread::spawn(move || {
            assert_eq!(ws.read().unwrap(), Message::text("all of it"));
            ws.finish().unwrap();
            done.send(()).unwrap();
        });
        end.recv_timeout(patience()).expect("the read hangs");
        straumr_test_support::joined("the reader", straumr_test_support::patience(), reader);
        straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
    }
}
