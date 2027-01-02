//! Manual OpenSSH capture. The tests below only replay committed bytes.
use crate::{Evidence, Run};
use std::io::{self, Error};
#[cfg(any(unix, test))]
use std::{
    io::{Read, Write},
    num::NonZeroUsize,
};
#[cfg(any(unix, test))]
use straumr_base::time::Deadline;
#[cfg(any(unix, test))]
use straumr_host::BlockingClock;
#[cfg(any(unix, test))]
use straumr_live::ssh::{self, Fixture};
#[cfg(any(unix, test))]
use straumr_ssh::{
    blocking::Client, tokio::Client as AsyncClient, trust::HostTrust, wait::Blocking,
};
use straumr_ssh::{exchange::Cipher, settings::Scheme};
#[cfg(any(unix, test))]
use straumr_ssh::{
    exchange::{Exchange, Turn},
    key_file::{self, PrivateKey},
    packet::Marked,
    settings::Server,
    trust::{HostStore, PublicKey, Scope},
    wire::Writer,
};

#[cfg(any(unix, test))]
// embedded: replay the RSA exchanges with the same SSH key used for capture.
const RSA: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/rsa");
#[cfg(any(unix, test))]
// embedded: replay the P-384 exchange with the same SSH key used for capture.
const EC: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/p384");
const CASES_DATA: [Case; 3] = [
    Case("ssh.openssh.aes128-gcm", Scheme::RsaSha512, Cipher::Aes128),
    Case("ssh.openssh.aes256-gcm", Scheme::RsaSha256, Cipher::Aes256),
    Case("ssh.openssh.p384", Scheme::P384, Cipher::Aes128),
];
#[cfg(any(unix, test))]
mod session;
#[cfg(unix)]
use session::run_session;
#[cfg(not(unix))]
fn run_session(_: &str) -> io::Result<Evidence> {
    Err(Error::other("requires Unix"))
}
pub const CASES: &[(&str, Run)] = &[
    ("ssh.authentication", || run_session("ssh.authentication")),
    ("ssh.encrypted_key", || run_session("ssh.encrypted_key")),
    ("ssh.reconnect", || run_session("ssh.reconnect")),
    ("ssh.known_hosts", || run_session("ssh.known_hosts")),
    ("ssh.host_certificate", || {
        run_session("ssh.host_certificate")
    }),
    ("ssh.openssh.session256", || {
        run_session("ssh.openssh.session256")
    }),
    ("ssh.openssh.large", || run_session("ssh.openssh.large")),
    ("ssh.openssh.refusal", || run_session("ssh.openssh.refusal")),
    ("ssh.openssh.no_hybrid", || {
        run_session("ssh.openssh.no_hybrid")
    }),
    ("ssh.openssh.no_sftp", || run_session("ssh.openssh.no_sftp")),
    (CASES_DATA[0].0, || run(CASES_DATA[0])),
    (CASES_DATA[1].0, || run(CASES_DATA[1])),
    (CASES_DATA[2].0, || run(CASES_DATA[2])),
];
#[derive(Clone, Copy)]
struct Case(&'static str, Scheme, Cipher);
#[cfg(any(unix, test))]
fn failed(e: impl std::fmt::Debug) -> Error {
    Error::other(format!("SSH exchange: {e:?}"))
}
#[cfg(any(unix, test))]
impl Case {
    fn key(self) -> &'static [u8] {
        if self.1 == Scheme::P384 { EC } else { RSA }
    }
    fn pin(self) -> io::Result<PublicKey> {
        let mut w = Writer::new(1024).map_err(failed)?;
        match key_file::decode(self.key(), None).map_err(failed)? {
            PrivateKey::P384(key) => {
                w.name(Scheme::P384.name()).map_err(failed)?;
                w.name("nistp384").map_err(failed)?;
                w.string(&key.public_key().to_sec1()).map_err(failed)?;
            }
            PrivateKey::Rsa(key) => {
                w.name("ssh-rsa").map_err(failed)?;
                w.positive(&key.exponent().minimal_be_bytes())
                    .map_err(failed)?;
                w.positive(&key.modulus().minimal_be_bytes())
                    .map_err(failed)?;
            }
        }
        PublicKey::parse(&w.finish()).map_err(failed)
    }
}
#[cfg(any(unix, test))]
fn destination(case: Case) -> io::Result<(Server, HostTrust)> {
    let server = Server {
        host: "fixture".into(),
        port: 22.try_into().map_err(failed)?,
    };
    let mut store = HostStore::new();
    if case.0 == "ssh.known_hosts" {
        let line = format!(
            "fixture ssh-rsa {}\n",
            straumr_base::base64::encode(case.pin()?.blob())
        );
        store = store.import_known_hosts(line.as_bytes()).map_err(failed)?;
    } else {
        store
            .pin(Scope::exact(&server).map_err(failed)?, case.pin()?)
            .map_err(failed)?;
    }
    let trust = store.freeze().map_err(failed)?;
    Ok((server, trust))
}
#[cfg(any(unix, test))]
fn verify(case: Case, e: &straumr_ssh::exchange::Evidence<'_>) -> io::Result<()> {
    if e.scheme != case.1 || e.send != case.2 || e.receive != case.2 || e.server_sig_algs.is_none()
    {
        return Err(Error::other("unexpected SSH service evidence"));
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn drive(
    case: Case,
    mut fixture: Fixture,
    io: &mut (impl Read + Write),
    fragment: usize,
) -> io::Result<()> {
    let (server, trust) = destination(case)?;
    let mut exchange = Exchange::start(&trust, &server, fixture.now()).map_err(failed)?;
    let mut buf = [0; 8192];
    let mut pending = &[][..];
    let mut mark = 0;
    let mut wrote = false;
    loop {
        exchange
            .advance(fixture.now(), &mut fixture.entropy)
            .map_err(failed)?;
        let turn = exchange.turn(NonZeroUsize::MAX).map_err(failed)?;
        if wrote && !matches!(turn, Turn::Write(_)) {
            fixture.completed();
            wrote = false;
        }
        match turn {
            Turn::Write(offer) => {
                let n = io.write(&offer.wire()[..fragment.min(offer.wire().len())])?;
                offer.settle(n).map_err(failed)?;
                if n == 0 {
                    return Err(Error::other("short SSH write"));
                }
                wrote = true;
            }
            Turn::Input => {
                if pending.is_empty() {
                    // Preserve each recorded read before fragmenting it. One read can
                    // include the reply, NEWKEYS and encrypted extensions before our write.
                    let n = io.read(&mut buf)?;
                    if n == 0 {
                        return Err(Error::other("truncated SSH exchange"));
                    }
                    pending = &buf[..n];
                    mark += 1;
                }
                let read = Marked::new(&pending[..pending.len().min(fragment)], mark)
                    .ok_or_else(|| Error::other("empty read"))?;
                let used = exchange
                    .input(&read, &mut fixture.entropy)
                    .map_err(failed)?;
                pending = &pending[used..];
                if exchange.at_boundary() {
                    fixture.completed();
                }
            }
            Turn::Accepted(e) => {
                if !pending.is_empty() {
                    return Err(Error::other("extra SSH input"));
                }
                return verify(case, &e);
            }
        }
    }
}

#[cfg(unix)]
fn run(case: Case) -> io::Result<Evidence> {
    use std::{
        fs::OpenOptions,
        os::{
            fd::OwnedFd,
            unix::{fs::OpenOptionsExt, net::UnixStream},
        },
        process::{Command, Stdio},
    };
    use straumr_test_wait::{child, patience};
    let path = "/usr/sbin/sshd";
    let version = "OpenSSH_10.6p2";
    let check = child::exchange(Command::new(path).arg("-V"), &[], 1024, patience())?;
    check.success().map_err(Error::other)?;
    if !check.console_contains(version) {
        return Err(Error::other("expected OpenSSH 10.6p2"));
    }
    let dir = straumr_test_base::Scratch::new("ssh-host");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.path().join("host"))?
        .write_all(case.key())?;
    // Exercise the production clock and entropy independently of capture.
    let mut recording = None;
    enum Driver {
        Blocking,
        Tokio,
        Capture,
    }
    for driver in [Driver::Blocking, Driver::Tokio, Driver::Capture] {
        let (stream, peer) = UnixStream::pair()?;
        let interrupt = stream.try_clone()?;
        let guard = straumr_test_wait::Guard::new(patience(), move || {
            let _closed = interrupt.shutdown(std::net::Shutdown::Both);
        });
        let mut cmd = Command::new(path);
        let cipher = match case.2 {
            Cipher::Aes128 => "aes128-gcm@openssh.com",
            Cipher::Aes256 => "aes256-gcm@openssh.com",
        };
        cmd.current_dir(dir.path())
            .args([
                "-i",
                "-e",
                "-f",
                "/dev/null",
                "-h",
                "host",
                "-o",
                "UsePAM=no",
                "-o",
                &format!("Ciphers={cipher}"),
                "-o",
                &format!("HostKeyAlgorithms={}", case.1.name()),
            ])
            .stdin(Stdio::from(OwnedFd::from(peer.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(peer)));
        let fixture = matches!(driver, Driver::Capture)
            .then(|| ssh::capture(case.0, version, &cmd))
            .transpose()?;
        let mut child = child::Running::spawn(&mut cmd)?;
        drop(cmd);
        if let Some((fixture, mut recorder)) = fixture {
            drive(case, fixture, &mut recorder.tap(stream), 8192)?;
            recording = Some(recorder.finish()?);
        } else if matches!(driver, Driver::Tokio) {
            stream.set_nonblocking(true)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async move {
                    let (server, trust) = destination(case)?;
                    let socket = tokio::net::UnixStream::from_std(stream)?;
                    let clock = std::sync::Arc::new(
                        straumr_host::TokioClock::try_current().map_err(failed)?,
                    );
                    let mut client =
                        AsyncClient::start(socket, clock, &trust, &server, Deadline::Never)
                            .map_err(failed)?;
                    verify(case, &client.handshake().await.map_err(failed)?)
                })?;
        } else {
            let (server, trust) = destination(case)?;
            let socket = straumr_host::socket::TimedSocket::new(stream)?;
            let io = Blocking::new(socket, BlockingClock::system()).map_err(failed)?;
            let mut client = Client::start(io, &trust, &server, Deadline::Never).map_err(failed)?;
            verify(case, &client.handshake().map_err(failed)?)?;
        }
        guard.disarm();
        // The client stops before authentication. sshd reports pre-auth EOF.
        let status = child.wait(patience())?;
        if status.code() != Some(255) {
            return Err(failed(status));
        }
    }
    Ok(Evidence {
        version: version.into(),
        recording,
    })
}
#[cfg(not(unix))]
fn run(Case(_, scheme, cipher): Case) -> io::Result<Evidence> {
    Err(Error::other(format!(
        "OpenSSH capture for {scheme:?} and {cipher:?} requires Unix"
    )))
}

#[test]
fn openssh_rsa_sha512() -> io::Result<()> {
    check_replay(CASES_DATA[0], include_bytes!("../testdata/ssh128.wire"))
}

#[cfg(test)]
fn check_replay(case: Case, recording: &[u8]) -> io::Result<()> {
    for fragment in [1, 7, 8192] {
        let (fixture, mut stream) = ssh::replay(case.0, recording)?;
        let result = drive(case, fixture, &mut stream, fragment);
        stream.finish()?;
        result?;
        let (server, trust) = destination(case)?;
        for asynchronous in [false, true] {
            let (fixture, mut stream) = ssh::replay(case.0, recording)?;
            let mut pending = std::collections::VecDeque::new();
            let io = Fragments {
                stream: &mut stream,
                fragment,
                pending: &mut pending,
            };
            let result = if asynchronous {
                futures_lite::future::block_on(async {
                    let mut client = AsyncClient::with_rng(
                        io,
                        straumr_host::SystemClock::shared().clone(),
                        &trust,
                        &server,
                        Deadline::Never,
                        fixture.entropy,
                    )
                    .map_err(failed)?;
                    verify(case, &client.handshake().await.map_err(failed)?)
                })
            } else {
                (|| {
                    let io = Blocking::new(io, BlockingClock::system()).map_err(failed)?;
                    let mut client =
                        Client::with_rng(io, &trust, &server, Deadline::Never, fixture.entropy)
                            .map_err(failed)?;
                    verify(case, &client.handshake().map_err(failed)?)
                })()
            };
            stream.finish()?;
            result?;
            assert!(pending.is_empty());
        }
    }
    Ok(())
}

#[test]
fn openssh_rsa_sha256() -> io::Result<()> {
    check_replay(CASES_DATA[1], include_bytes!("../testdata/ssh256.wire"))
}

#[test]
fn openssh_p384() -> io::Result<()> {
    check_replay(CASES_DATA[2], include_bytes!("../testdata/sshp384.wire"))
}

// A finite in-memory script. No call can wait. Preserve each original
// read, which may straddle an intervening outbound NEWKEYS.
#[cfg(test)]
struct Fragments<'a, 'b> {
    stream: &'a mut straumr_test_wire::replay::Replay<'b>,
    fragment: usize,
    pending: &'a mut std::collections::VecDeque<u8>,
}
#[cfg(test)]
impl straumr_host::stream::BoundedIo for Fragments<'_, '_> {
    fn bounded(&self) -> bool {
        true
    }
}
#[cfg(test)]
impl Read for Fragments<'_, '_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            let n = self.stream.read(bytes)?;
            self.pending.extend(&bytes[..n]);
        }
        let n = bytes.len().min(self.fragment);
        self.pending.read(&mut bytes[..n])
    }
}
#[cfg(test)]
impl Write for Fragments<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(&bytes[..bytes.len().min(self.fragment)])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod asynchronous {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    impl AsyncRead for Fragments<'_, '_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = match self.read(buf.initialize_unfilled()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                result => result?,
            };
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Fragments<'_, '_> {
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
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
}

#[test]
fn openssh_through_connect() -> io::Result<()> {
    use straumr_proxy::{Handshake, Progress, Proxy, Target};
    struct Tunnel<'a, 'b> {
        response: &'static [u8],
        request: Vec<u8>,
        ssh: Fragments<'a, 'b>,
    }
    impl Read for Tunnel<'_, '_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.response.is_empty() {
                self.ssh.read(buf)
            } else {
                self.response.read(buf)
            }
        }
    }
    impl Write for Tunnel<'_, '_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.response.is_empty() {
                self.ssh.write(bytes)
            } else {
                self.request.write(bytes)
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl straumr_host::stream::BoundedIo for Tunnel<'_, '_> {
        fn bounded(&self) -> bool {
            true
        }
    }
    let case = CASES_DATA[2];
    let proxy = Proxy::parse("http://jump.example:8080").map_err(failed)?;
    for port in [22, 2222] {
        let server = Server {
            host: "fixture".into(),
            port: port.try_into().map_err(failed)?,
        };
        let mut store = HostStore::new();
        store
            .pin(Scope::exact(&server).map_err(failed)?, case.pin()?)
            .map_err(failed)?;
        let trust = store.freeze().map_err(failed)?;
        let target = Target::new("ssh", &server.host, port).map_err(failed)?;
        let mut handshake = Handshake::new(&proxy, &target).map_err(failed)?;
        let (fixture, mut stream) =
            ssh::replay(case.0, include_bytes!("../testdata/sshp384.wire"))?;
        let mut pending = std::collections::VecDeque::new();
        let mut tunnel = Tunnel {
            response: b"HTTP/1.1 200 OK\r\n\r\n",
            request: Vec::new(),
            ssh: Fragments {
                stream: &mut stream,
                fragment: 7,
                pending: &mut pending,
            },
        };
        assert!(matches!(
            straumr_proxy::drive(&mut tunnel, &mut handshake).map_err(failed)?,
            Progress::Open
        ));
        assert!(
            tunnel
                .request
                .starts_with(format!("CONNECT fixture:{port} HTTP/1.1\r\n").as_bytes())
        );
        assert!(tunnel.response.is_empty());
        let io = Blocking::new(tunnel, BlockingClock::system()).map_err(failed)?;
        let mut client = Client::with_rng(io, &trust, &server, Deadline::Never, fixture.entropy)
            .map_err(failed)?;
        verify(case, &client.handshake().map_err(failed)?)?;
        drop(client);
        stream.finish()?;
        assert!(pending.is_empty());
    }
    Ok(())
}
