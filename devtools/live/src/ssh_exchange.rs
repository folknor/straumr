//! Manual OpenSSH capture. The tests below only replay committed bytes.
use crate::{Evidence, Run};
use std::io::{self, Error};
#[cfg(any(unix, test))]
use std::{
    io::{Read, Write},
    num::NonZeroUsize,
};
#[cfg(any(unix, test))]
use straumr_live::ssh::{self, Fixture};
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
const RSA: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/rsa");
#[cfg(any(unix, test))]
const EC: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/p384");
const CASES_DATA: [Case; 3] = [
    Case("ssh.openssh.aes128-gcm", Scheme::RsaSha512, Cipher::Aes128),
    Case("ssh.openssh.aes256-gcm", Scheme::RsaSha256, Cipher::Aes256),
    Case("ssh.openssh.p384", Scheme::P384, Cipher::Aes128),
];
pub const CASES: &[(&str, Run)] = &[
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
fn drive(
    case: Case,
    mut fixture: Fixture,
    io: &mut (impl Read + Write),
    fragment: usize,
) -> io::Result<()> {
    let server = Server {
        host: "fixture".into(),
        port: 22.try_into().map_err(failed)?,
    };
    let mut store = HostStore::new();
    store
        .pin(Scope::exact(&server).map_err(failed)?, case.pin()?)
        .map_err(failed)?;
    let trust = store.freeze().map_err(failed)?;
    let mut exchange = Exchange::start(&trust, &server, fixture.now()).map_err(failed)?;
    let mut buf = [0; 8192];
    let mut pending = &[][..];
    let mut mark = 0;
    let mut wrote = false;
    loop {
        exchange.advance(fixture.now()).map_err(failed)?;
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
                if e.scheme != case.1
                    || e.send != case.2
                    || e.receive != case.2
                    || e.server_sig_algs.is_none()
                    || !pending.is_empty()
                {
                    return Err(Error::other("unexpected SSH service evidence"));
                }
                return Ok(());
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
    let (fixture, mut recorder) = ssh::capture(case.0, version, &cmd)?;
    let mut child = child::Running::spawn(&mut cmd)?;
    drop(cmd);
    drive(case, fixture, &mut recorder.tap(stream), 8192)?;
    guard.disarm();
    // The client stops before authentication. sshd reports pre-auth EOF.
    let status = child.wait(patience())?;
    if status.code() != Some(255) {
        return Err(failed(status));
    }
    Ok(Evidence {
        version: version.into(),
        recording: Some(recorder.finish()?),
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
