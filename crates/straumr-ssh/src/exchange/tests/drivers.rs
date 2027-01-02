//! Drive both public clients against the same deterministic exchange. Release
//! responses on flush, except the read that races the last data tag.
use super::*;
use crate::{
    blocking::{self, Error as DriverError},
    packet::{Accepted, Ledger},
    settings::{Credential, Login},
    wait::Blocking,
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, Read, Write},
    rc::Rc,
    sync::Arc,
};
use straumr_host::{
    BlockingClock,
    stream::{
        BoundedIo,
        transport::{TransportWaits, Way},
    },
};
use straumr_test_support::HandClock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    EarlyLogin,
    Data(usize),
    Lost,
    Unwind,
    Refused,
    EarlyClose,
    LoginTimeout,
    RenewalTimeout,
    OuterTimeout,
}

#[derive(Default)]
struct Trace {
    outstanding: Option<usize>,
    confirmed: usize,
    lost: Option<usize>,
    flushed: usize,
    reads: usize,
    interrupted: bool,
    cut: bool,
}

#[derive(Clone, Default)]
struct Log(Rc<RefCell<Trace>>);
impl Ledger for Log {
    type Mark = (usize, usize);
    fn arrival(&mut self) -> Self::Mark {
        let mut t = self.0.borrow_mut();
        t.reads += 1;
        (t.reads, t.confirmed)
    }
    fn offer(&mut self, n: usize) {
        assert!(self.0.borrow_mut().outstanding.replace(n).is_none());
    }
    fn lose(&mut self) {
        let mut t = self.0.borrow_mut();
        t.lost = t.outstanding.take();
    }
    fn settle(&mut self, n: usize) {
        let mut t = self.0.borrow_mut();
        let offered = t.outstanding.take().unwrap();
        assert!(n == 0 || n == offered);
        t.confirmed += n;
    }
}

struct Peer {
    case: Case,
    clock: Arc<HandClock>,
    log: Log,
    input: VecDeque<(usize, Vec<u8>)>,
    race: Option<Vec<u8>>,
    rx: Direction,
    output: Vec<u8>,
}

fn server(port: u16) -> Server {
    Server {
        host: "FIXTURE".into(),
        port: port.try_into().unwrap(),
    }
}

impl Peer {
    fn new(case: Case, clock: Arc<HandClock>, log: Log, trust: &HostTrust) -> Self {
        let mut rng = drbg(b"driver", b"");
        let hosts = trust.resolve(&server(2222)).unwrap();
        let ours = offer::encode(&hosts, None, &mut rng).unwrap();
        clear::encode(&ours, &mut rng).unwrap();
        let id = b"SSH-2.0-peer";
        let offer = proposal(LISTS, false);
        let prefix = hybrid::transcript([identification::CLIENT, id, &ours, &offer]).unwrap();
        let a = hybrid::Hybrid::start(&mut rng)
            .unwrap()
            .finish(prefix, key(b"host").blob(), &[9; 1120])
            .unwrap();
        let mut reply = vec![31];
        reply.extend(sign_hash(b"host", b"host", &a.h));
        let mut keys = clear::encode(&reply, &mut rng).unwrap();
        keys.extend(clear::encode(&[21], &mut rng).unwrap());
        let mut input = VecDeque::from([
            (1, b"SSH-2.0-peer\r\n".to_vec()),
            (2, clear::encode(&offer, &mut rng).unwrap()),
            (3, keys),
        ]);
        let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
        let mut race = None;
        let mut send =
            |after, bytes: &[u8]| input.push_back((after, tx.seal(bytes, &mut rng).unwrap()));
        send(5, b"\x06\0\0\0\x0cssh-userauth");
        if case == Case::EarlyLogin {
            let packet = tx.seal(&[52], &mut rng).unwrap();
            input.back_mut().unwrap().1.extend(packet);
        } else {
            send(6, b"\x35\0\0\0\x01x\0\0\0\0");
            send(6, b"\x04\x01\0\0\0\x01\x1b\0\0\0\0");
            if !matches!(
                case,
                Case::LoginTimeout | Case::RenewalTimeout | Case::OuterTimeout
            ) {
                send(6, &[52]);
                send(7, b"\x5b\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\x80\0");
                match case {
                    Case::Refused => {
                        send(8, &[100, 0, 0, 0, 0]);
                        send(8, &[97, 0, 0, 0, 0]);
                    }
                    Case::EarlyClose => send(8, &[97, 0, 0, 0, 0]),
                    _ => {
                        send(8, &[93, 0, 0, 0, 0, 0, 0, 0, 3]);
                        send(8, &[99, 0, 0, 0, 0]);
                        let data = tx.seal(b"\x5e\0\0\0\0\0\0\0\x03abc", &mut rng).unwrap();
                        race = Some(data[..1].to_vec());
                        input.push_back((9, data[1..].to_vec()));
                        for msg in [
                            b"\x5f\0\0\0\0\0\0\0\x01\0\0\0\x01e".as_slice(),
                            &[96, 0, 0, 0, 0],
                            b"\x62\0\0\0\0\0\0\0\x0bexit-status\0\0\0\0\x07",
                            &[97, 0, 0, 0, 0],
                        ] {
                            input.push_back((10, tx.seal(msg, &mut rng).unwrap()));
                        }
                    }
                }
            }
        }
        Self {
            case,
            clock,
            log,
            input,
            race,
            rx: Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap(),
            output: vec![],
        }
    }
    fn incoming(&mut self, bytes: &mut [u8]) -> Option<usize> {
        let t = self.log.0.borrow();
        if t.cut
            && let Some(first) = self.race.take()
        {
            bytes[..first.len()].copy_from_slice(&first);
            return Some(first.len());
        }
        let (after, _) = self.input.front()?;
        if t.flushed < *after {
            return None;
        }
        let (_, piece) = self.input.pop_front()?;
        bytes[..piece.len()].copy_from_slice(&piece);
        Some(piece.len())
    }
}
impl BoundedIo for Peer {
    fn bounded(&self) -> bool {
        true
    }
}
impl Read for Peer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(n) = self.incoming(bytes) {
            return Ok(n);
        }
        let waits = TransportWaits::default();
        let u = waits.until(
            Way::Read,
            &straumr_base::time::Cutoff::after(
                self.clock.handle(),
                straumr_base::time::Timeout::Off,
            ),
        );
        assert_eq!(u.end(), Deadline::At(self.clock.time()));
        Err(waits.nothing_by(&u))
    }
}
impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut t = self.log.0.borrow_mut();
        let data = t.flushed == 8 && matches!(self.case, Case::Data(_) | Case::Lost | Case::Unwind);
        assert_eq!(t.outstanding, Some(if data { 3 } else { 0 }));
        if data && self.case == Case::Lost {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if data && self.case == Case::Unwind {
            panic!("lost data write");
        }
        let n = if data && !t.cut {
            if !std::mem::replace(&mut t.interrupted, true) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let Case::Data(tail) = self.case else {
                panic!()
            };
            t.cut = true;
            bytes.len() - tail
        } else {
            bytes.len()
        };
        self.output.extend(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut t = self.log.0.borrow_mut();
        assert!(t.outstanding.is_none());
        t.flushed += 1;
        if t.flushed >= 5 {
            let body = self
                .rx
                .open(&mut self.output)
                .map_err(|_| io::ErrorKind::InvalidData)?;
            match t.flushed {
                5 => assert_eq!(body[0], 5),
                6 => assert_eq!(body[0], 50),
                7 => assert_eq!(body[0], 90),
                8 => assert_eq!(body[0], 98),
                9 if matches!(self.case, Case::Data(_)) => {
                    assert_eq!(body, b"\x5e\0\0\0\x09\0\0\0\x03req");
                }
                10 => assert_eq!(body, [96, 0, 0, 0, 9]),
                9 | 11 => assert_eq!(body, [97, 0, 0, 0, 9]),
                _ => panic!("unexpected output"),
            }
        }
        self.output.clear();
        Ok(())
    }
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;
    use std::{
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    impl AsyncRead for Peer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(n) = self.incoming(buf.initialize_unfilled()) {
                buf.advance(n);
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }
    impl AsyncWrite for Peer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.write(bytes))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.flush())
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!()
        }
    }
    pub(super) fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut f = pin!(future);
        for _ in 0..8 {
            if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                return v;
            }
        }
        panic!("no progress")
    }
}

fn sync<T>(v: T) -> T {
    v
}
macro_rules! exercise {
    ($client:ident,$case:ident,$wait:ident,$clock:ident,$outer:ident) => {{
        let client = &mut $client;
        let evidence = $wait(client.handshake()).unwrap();
        assert_eq!(evidence.source, Source::File { import: 2, line: 2 });
        assert_eq!(
            evidence.fingerprint,
            straumr_crypto::hash::sha256(key(b"host").blob())
        );
        assert_eq!(evidence.host.blob(), key(b"host").blob());
        assert_eq!(client.next_deadline().unwrap(), $outer);
        let plan = || Login::new("user".into(), vec![Credential::NoCredentials]).unwrap();
        client.login(plan()).unwrap();
        assert!(client.login(plan()).is_err());
        let mut banners = vec![];
        let mut debug = None;
        for _ in 0..40 {
            assert!(!client.finished());
            if client.channel().is_some_and(channel::Channel::ready) {
                break;
            }
            let step = $wait(client.maintain(Deadline::Never));
            if $case == Case::EarlyLogin
                && matches!(
                    step,
                    Err(DriverError::Protocol(Error::Login(
                        login::Error::Unexpected
                    )))
                )
            {
                return;
            }
            if matches!(step, Err(DriverError::Protocol(Error::SubsystemRefused))) {
                assert!(matches!($case, Case::Refused | Case::EarlyClose));
                assert_eq!(client.ledger().0.borrow().flushed, 9);
                return;
            }
            step.unwrap();
            banners.extend(client.take_banners().unwrap());
            if let Some(text) = client.take_debug().unwrap() {
                debug = Some(text);
            }
            if debug.is_some()
                && matches!(
                    $case,
                    Case::LoginTimeout | Case::RenewalTimeout | Case::OuterTimeout
                )
            {
                let limit = match $case {
                    Case::RenewalTimeout => {
                        client.renew().unwrap();
                        client.renew().unwrap();
                        $wait(client.maintain(Deadline::At($clock.time()))).unwrap();
                        limits::REKEY
                    }
                    Case::OuterTimeout => std::time::Duration::from_secs(2),
                    _ => limits::LOGIN,
                };
                let end = Deadline::after($clock.time(), limit);
                assert_eq!(client.next_deadline().unwrap(), end);
                $clock.advance(limit);
                let result = $wait(client.maintain(Deadline::Never));
                if $outer == end {
                    assert!(matches!(result, Err(DriverError::ConnectionTimeout)));
                } else {
                    assert!(matches!(result, Err(DriverError::Protocol(Error::Timeout))));
                }
                return;
            }
        }
        assert_eq!(banners, [("x".into(), String::new())]);
        assert_eq!(debug.as_deref(), Some("\\u{1b}"));
        assert_eq!(
            client.next_deadline().unwrap(),
            Deadline::after($clock.time(), limits::KEY_AGE)
        );
        assert_eq!(
            client.send(b"request").unwrap(),
            Accepted::Queued(3.try_into().unwrap())
        );
        assert_eq!(client.send(b"more").unwrap(), Accepted::Blocked);
        if $case == Case::Unwind {
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                $wait(client.maintain(Deadline::Never))
            }));
            assert!(failed.is_err());
            assert_eq!(client.ledger().0.borrow().lost, Some(3));
            assert!(client.ledger().0.borrow().outstanding.is_none());
            assert!(matches!(
                $wait(client.maintain(Deadline::Never)),
                Err(DriverError::Closed)
            ));
            return;
        }
        if $case == Case::Lost {
            assert!(matches!(
                $wait(client.maintain(Deadline::Never)),
                Err(DriverError::Io(_))
            ));
            assert_eq!(client.ledger().0.borrow().lost, Some(3));
            assert!(client.ledger().0.borrow().outstanding.is_none());
            assert!(matches!(
                $wait(client.maintain(Deadline::Never)),
                Err(DriverError::Closed)
            ));
            return;
        }
        let before = client.ledger().0.borrow().reads;
        for _ in 0..16 {
            if client.channel().unwrap().data().is_some() {
                break;
            }
            $wait(client.maintain(Deadline::Never)).unwrap();
        }
        assert_eq!(client.ledger().0.borrow().confirmed, 3);
        for i in 0..3 {
            let d = client.channel().unwrap().data().unwrap();
            assert_eq!(d.bytes(), &b"abc"[i..]);
            assert_eq!(*d.mark(), (before + 1, 0));
            client.consume_data(1).unwrap();
        }
        client.send_eof().unwrap();
        for _ in 0..32 {
            if client.finished() {
                break;
            }
            $wait(client.maintain(Deadline::Never)).unwrap();
        }
        assert!(client.finished());
        assert_eq!(client.ledger().0.borrow().flushed, 11);
        let c = client.channel().unwrap();
        assert!(c.peer_eof() && c.sent_eof() && c.peer_closed() && c.sent_close());
        assert_eq!(c.exit(), Some(&channel::Exit::Status(7)));
        assert_eq!(c.stderr().0, b"e");
    }};
}

fn run(case: Case, asynchronous: bool) {
    let clock = HandClock::new();
    let log = Log::default();
    let host = key(b"host");
    let line = format!(
        "[fixture]:2222 {EC} {}",
        straumr_base::base64::encode(host.blob())
    );
    let text = format!("# comment\n{line}");
    let trust = HostStore::new()
        .import_known_hosts(b"# first")
        .unwrap()
        .import_known_hosts(text.as_bytes())
        .unwrap()
        .freeze()
        .unwrap();
    let peer = || Peer::new(case, Arc::clone(&clock), log.clone(), &trust);
    let outer = if case == Case::OuterTimeout || matches!(case, Case::Data(_)) {
        Deadline::after(clock.time(), std::time::Duration::from_secs(2))
    } else {
        Deadline::Never
    };
    let rng = drbg(b"driver", b"");
    if asynchronous {
        #[cfg(feature = "tokio")]
        {
            use asynchronous::ready;
            let start = |port| {
                crate::tokio::Client::start(peer(), clock.handle(), &trust, &server(port), outer)
            };
            assert!(matches!(
                start(22),
                Err(DriverError::Protocol(Error::Trust(TrustError::Unknown)))
            ));
            let mut client = crate::tokio::Client::tracked(
                peer(),
                clock.handle(),
                &trust,
                &server(2222),
                outer,
                rng,
                log.clone(),
            )
            .unwrap();
            exercise!(client, case, ready, clock, outer);
        }
    } else {
        let stream = || Blocking::new(peer(), BlockingClock::new(clock.handle()).unwrap()).unwrap();
        assert!(matches!(
            blocking::Client::start(stream(), &trust, &server(22), outer),
            Err(DriverError::Protocol(Error::Trust(TrustError::Unknown)))
        ));
        let mut client =
            blocking::Client::tracked(stream(), &trust, &server(2222), outer, rng, log.clone())
                .unwrap();
        exercise!(client, case, sync, clock, outer);
    }
}

#[test]
fn both_drivers_preserve_read_marks_and_loss() {
    for case in [
        Case::EarlyLogin,
        Case::Unwind,
        Case::Lost,
        Case::OuterTimeout,
        Case::LoginTimeout,
        Case::RenewalTimeout,
    ]
    .into_iter()
    .chain((1..=limits::TAG).map(Case::Data))
    {
        run(case, false);
        #[cfg(feature = "tokio")]
        run(case, true);
    }
}

#[test]
fn both_drivers_flush_before_reporting_subsystem_refusal() {
    for case in [Case::EarlyClose, Case::Refused] {
        run(case, false);
        #[cfg(feature = "tokio")]
        run(case, true);
    }
}
