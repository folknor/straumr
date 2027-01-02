//! A small SFTP v3 conversation independent of the SFTP crate. Only the
//! manual runner starts a peer. The gate uses public, recorded streams.
use super::*;
use std::task::{Context, Waker};
use straumr_ssh::{
    channel::{Channel, Exit},
    exchange::Error as Protocol,
    login::{self, Identity},
    packet::Accepted,
    settings::{Credential, Login, Password},
    wire,
};

fn profile(id: &'static str) -> Case {
    if matches!(id, "ssh.openssh.session256" | "ssh.go.aes256-gcm") {
        Case(id, Scheme::P384, Cipher::Aes256)
    } else if id == "ssh.go.aes128-gcm" {
        Case(id, Scheme::P384, Cipher::Aes128)
    } else {
        Case(id, Scheme::RsaSha512, Cipher::Aes128)
    }
}

fn plan(case: Case, user: &str) -> io::Result<Login<Identity>> {
    let signer = ssh::fixture().signer;
    let key = Identity::external(
        PublicKey::parse(signer.identity()).map_err(failed)?,
        &[Scheme::P384],
        Box::new(signer),
    )
    .map_err(failed)?;
    let attempts = match case.0 {
        "ssh.go.aes128-gcm" => vec![Credential::Password(Password(
            straumr_base::wipe::Zeroizing::new("fixture".into()),
        ))],
        "ssh.go.aes256-gcm" => vec![Credential::NoCredentials],
        "ssh.openssh.refusal" => vec![
            Credential::NoCredentials,
            Credential::Password(Password(straumr_base::wipe::Zeroizing::new(
                "fixture".into(),
            ))),
        ],
        "ssh.openssh.session256" => vec![Credential::PublicKey(
            Identity::local(key_file::decode(RSA, None).map_err(failed)?).map_err(failed)?,
        )],
        "ssh.encrypted_key" => {
            // embedded: disposable one-round protected key, see SSH testdata.
            let bytes = include_bytes!("../../../../crates/straumr-ssh/testdata/protected");
            let pass = straumr_ssh::settings::Passphrase(straumr_base::wipe::Zeroizing::new(
                b"SECRET-PASS".to_vec(),
            ));
            let k = key_file::decode(bytes, Some(pass)).map_err(failed)?;
            vec![Credential::PublicKey(Identity::local(k).map_err(failed)?)]
        }
        "ssh.authentication" => vec![Credential::NoCredentials, Credential::PublicKey(key)],
        _ => vec![Credential::PublicKey(key)],
    };
    Login::new(
        if case.0 == "ssh.openssh.refusal" {
            "invalid-test-user".into()
        } else {
            user.into()
        },
        attempts,
    )
    .map_err(failed)
}

const BLOCK: u32 = 24576;
struct File {
    blocks: u32,
    minimum_renewals: u64,
    step: u32,
    handle: Vec<u8>,
    request: Vec<u8>,
    sent: usize,
    reply: Vec<u8>,
    eof: bool,
}
impl File {
    fn new(case: Case) -> io::Result<Self> {
        let mut f = Self {
            minimum_renewals: if matches!(case.0, "ssh.openssh.session256" | "ssh.openssh.large") {
                3
            } else {
                1
            },
            blocks: if case.0 == "ssh.openssh.large" {
                200
            } else {
                1
            },
            step: 0,
            handle: vec![],
            request: vec![],
            sent: 0,
            reply: vec![],
            eof: false,
        };
        f.encode().map_err(failed)?;
        Ok(f)
    }
    fn block(index: u32) -> Vec<u8> {
        (0..BLOCK)
            .map(|i| (i.wrapping_mul(137) ^ index).to_le_bytes()[0])
            .collect()
    }
    fn done(&self) -> bool {
        self.step == self.blocks * 2 + 3
    }
    fn encode(&mut self) -> wire::Result<()> {
        let mut w = Writer::new(32768)?;
        match self.step {
            0 => {
                w.byte(1)?;
                w.uint32(3)?;
            }
            1 => {
                w.byte(3)?;
                w.uint32(1)?;
                w.string(b"roundtrip")?;
                w.uint32(1 | 2 | 8 | 32)?;
                w.uint32(0)?;
            }
            i if i == self.blocks * 2 + 2 => {
                w.byte(4)?;
                w.uint32(i)?;
                w.string(&self.handle)?;
            }
            i => {
                let index = (i - 2) % self.blocks;
                let write = i - 2 < self.blocks;
                w.byte(if write { 6 } else { 5 })?;
                w.uint32(i)?;
                w.string(&self.handle)?;
                w.uint64(u64::from(index) * u64::from(BLOCK))?;
                if write {
                    w.string(&Self::block(index))?;
                } else {
                    w.uint32(BLOCK)?;
                }
            }
        }
        let mut frame = Writer::new(32768)?;
        frame.string(&w.finish())?;
        self.request = frame.finish().to_vec();
        self.sent = 0;
        Ok(())
    }
    fn receive(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.sent != self.request.len() || self.done() {
            return Err(Error::other("early SFTP reply"));
        }
        self.reply.extend(bytes);
        let Some(len) = self.reply.first_chunk::<4>() else {
            return Ok(());
        };
        let n = usize::try_from(u32::from_be_bytes(*len)).map_err(failed)?;
        if n > 32768 {
            return Err(Error::other("oversize SFTP reply"));
        }
        if self.reply.len() < 4 + n {
            return Ok(());
        }
        wire::decode(&self.reply, |r| {
            r.nested(|r| {
                let kind = r.byte()?;
                let id = r.uint32()?;
                if self.step == 0 && kind == 2 && id == 3 {
                    while !r.is_empty() {
                        r.string()?;
                        r.string()?;
                    }
                    return Ok(());
                }
                if id != self.step {
                    return Err(wire::Error::Invalid);
                }
                match self.step {
                    1 if kind == 102 => self.handle = r.string()?.to_vec(),
                    0 | 1 => return Err(wire::Error::Invalid),
                    i if (self.blocks + 2..self.blocks * 2 + 2).contains(&i) => {
                        if kind != 103 || r.string()? != Self::block(i - self.blocks - 2) {
                            return Err(wire::Error::Invalid);
                        }
                    }
                    _ if kind == 101 && r.uint32()? == 0 => {
                        r.string()?;
                        r.string()?;
                    }
                    _ => return Err(wire::Error::Invalid),
                }
                Ok(())
            })
        })
        .map_err(|e| failed((self.step, e)))?;
        self.reply.clear();
        self.step += 1;
        if !self.done() {
            self.encode().map_err(failed)?;
        }
        Ok(())
    }
    fn finish<M>(&self, c: &Channel<M>, renewals: u64) -> io::Result<()> {
        if !self.done()
            || !c.sent_eof()
            || !c.peer_eof()
            || c.exit() != Some(&Exit::Status(0))
            || renewals < self.minimum_renewals
        {
            return Err(failed((self.step, c.exit(), renewals)));
        }
        Ok(())
    }
}

enum SessionError {
    Io(io::Error),
    Protocol(Protocol),
}
impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<Protocol> for SessionError {
    fn from(e: Protocol) -> Self {
        Self::Protocol(e)
    }
}

fn drive_session(
    case: Case,
    user: &str,
    mut fixture: Fixture,
    io: &mut (impl Read + Write),
    fragment: usize,
) -> Result<(), SessionError> {
    let (server, trust) = destination(case)?;
    let mut x = Exchange::start(&trust, &server, fixture.now())?;
    let mut file = File::new(case)?;
    let mut buf = [0; 8192];
    let mut pending = &[][..];
    let mut mark = 0;
    let mut attempt = Default::default();
    let mut renewed = false;
    loop {
        x.poll_session(
            fixture.now(),
            &mut Context::from_waker(Waker::noop()),
            &mut fixture.entropy,
        )?;
        if let Some(c) = x.channel() {
            if c.finished() {
                file.finish(c, x.renewals())?;
                return Ok(());
            }
            if c.sent_close() && !c.ready() {
                return Err(Protocol::SubsystemRefused.into());
            }
            if let Some(d) = c.data() {
                file.receive(d.bytes())?;
                x.consume_data(d.bytes().len())?;
                continue;
            }
            if c.ready() {
                if !renewed {
                    x.renew()?;
                    renewed = true;
                    continue;
                }
                if file.done() && !file.eof {
                    x.send_eof()?;
                    file.eof = true;
                    continue;
                }
                if file.sent < file.request.len()
                    && let Accepted::Queued(n) =
                        x.send(&file.request[file.sent..], &mut fixture.entropy)?
                {
                    file.sent += n.get();
                }
            }
        }
        match x.turn(NonZeroUsize::new(fragment).ok_or(Protocol::Length)?)? {
            Turn::Accepted(e) => {
                verify(case, &e)?;
                x.login(plan(case, user)?)?;
            }
            Turn::Write(w) => {
                let len = w.wire().len();
                let last = w.finishes();
                let n = io.write(w.wire())?;
                if n == 0 {
                    return Err(Protocol::Truncated.into());
                }
                w.settle(n).map_err(failed)?;
                if n == len && last {
                    fixture.completed();
                }
            }
            Turn::Input => {
                if pending.is_empty() {
                    let n = io.read(&mut buf)?;
                    if n == 0 {
                        return Err(Protocol::Truncated.into());
                    }
                    pending = &buf[..n];
                    mark += 1;
                    attempt = x.read_mark();
                }
                let read = Marked::new(&pending[..pending.len().min(fragment)], mark)
                    .ok_or(Protocol::Length)?;
                let n = x.input_marked(&read, attempt, &mut fixture.entropy)?;
                pending = &pending[n..];
                if x.at_boundary() {
                    fixture.completed();
                }
            }
        }
    }
}

fn expected(case: Case, result: Result<(), SessionError>) -> io::Result<()> {
    let result = match result {
        Err(SessionError::Io(e)) => return Err(e),
        Err(SessionError::Protocol(e)) => Err(e),
        Ok(()) => Ok(()),
    };
    match (case.0, result) {
        ("ssh.openssh.refusal", Err(Protocol::Login(login::Error::Refused(r))))
            if r.last.slot == 1 =>
        {
            Ok(())
        }
        ("ssh.openssh.no_hybrid", Err(Protocol::NoMethod))
        | ("ssh.host_certificate", Err(Protocol::NoHostScheme))
        | ("ssh.openssh.no_sftp", Err(Protocol::SubsystemRefused)) => Ok(()),
        (
            "ssh.openssh.refusal"
            | "ssh.openssh.no_hybrid"
            | "ssh.host_certificate"
            | "ssh.openssh.no_sftp",
            Ok(()),
        ) => Err(Error::other("expected rejection")),
        (_, result) => result.map_err(failed),
    }
}

use straumr_ssh::{blocking::Error as DriverError, packet::Ledger};

struct Log {
    clock: Fixture,
    offer: Option<usize>,
    written: usize,
    reads: usize,
}
impl Ledger for Log {
    type Mark = (usize, usize);
    fn packet(&mut self) {
        self.clock.completed();
    }
    fn arrival(&mut self) -> Self::Mark {
        self.reads += 1;
        (self.reads, self.written)
    }
    fn offer(&mut self, n: usize) {
        assert!(self.offer.replace(n).is_none());
    }
    fn lose(&mut self) {
        self.offer = None;
    }
    fn settle(&mut self, n: usize) {
        let possible = self.offer.take().unwrap();
        assert!(n == 0 || n == possible);
        self.written += n;
    }
}

// Same calls and assertions for both drivers, with only the wait differing.
macro_rules! session {
        ($client:ident,$case:ident,$user:ident $(,$wait:ident)?) => {{
            let mut file=File::new($case)?;
            verify($case,&$client.handshake()$(.$wait)? ?)?;
            $client.login(plan($case,$user)?)?;
            let mut renewed=false;
            let mut total=0;
            loop {
                if let Some(c)=$client.channel(){
                    if $client.finished(){
                        file.finish(c,$client.renewals()?)?;
                        assert_eq!($client.ledger().written,total);
                        assert!($client.ledger().offer.is_none());
                        break Ok(());
                    }
                    if let Some(d)=c.data(){
                        let mark=*d.mark();
                        assert_eq!(mark.1,total);
                        let n=d.bytes().len().min(1021);
                        file.receive(&d.bytes()[..n])?;
                        $client.consume_data(n)?;
                        if let Some(rest)=$client.channel().and_then(Channel::data){assert_eq!(*rest.mark(),mark);}
                        continue;
                    }
                    if c.ready(){
                        if !renewed {$client.renew()?;renewed=true;}
                        if file.done() && !file.eof {$client.send_eof()?;file.eof=true;}
                        if file.sent<file.request.len() && let Accepted::Queued(n)=$client.send(&file.request[file.sent..])?{
                            total+=n.get();file.sent+=n.get();
                        }
                    }
                }
                $client.maintain(Deadline::Never)$(.$wait)? ?;
            }
        }};
    }

#[cfg(unix)]
fn connected(
    case: Case,
    user: &str,
    stream: std::os::unix::net::UnixStream,
    asynchronous: bool,
) -> io::Result<()> {
    let (server, trust) = destination(case)?;
    let log = Log {
        clock: ssh::fixture(),
        offer: None,
        written: 0,
        reads: 0,
    };
    let result: Result<(), DriverError> = if asynchronous {
        stream.set_nonblocking(true)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let socket = tokio::net::UnixStream::from_std(stream)?;
                let clock =
                    std::sync::Arc::new(straumr_host::TokioClock::try_current().map_err(failed)?);
                let mut client = AsyncClient::tracked(
                    socket,
                    clock,
                    &trust,
                    &server,
                    Deadline::Never,
                    straumr_base::entropy::OsRng,
                    log,
                )?;
                session!(client, case, user, await)
            })
    } else {
        (|| {
            let socket = straumr_host::socket::TimedSocket::new(stream)?;
            let io = Blocking::new(socket, BlockingClock::system())?;
            let mut client = Client::tracked(
                io,
                &trust,
                &server,
                Deadline::Never,
                straumr_base::entropy::OsRng,
                log,
            )?;
            session!(client, case, user)
        })()
    };
    expected(
        case,
        match result {
            Ok(()) => Ok(()),
            Err(DriverError::Protocol(e)) => Err(e.into()),
            Err(e) => return Err(failed(e)),
        },
    )
}

#[cfg(unix)]
fn configure_openssh(
    cmd: &mut std::process::Command,
    case: Case,
    user: &str,
    root: &std::path::Path,
    openssh: &str,
    tools: &openssh::OpenSsh,
) -> io::Result<()> {
    use std::{fs, process::Command};
    use straumr_test_wait::{child, patience};
    let id = case.0;
    let (kind, key) = if id == "ssh.openssh.session256" {
        ("ssh-rsa", CASES_DATA[0].pin()?.blob().to_vec())
    } else {
        (
            "ecdsa-sha2-nistp384",
            if id == "ssh.encrypted_key" {
                CASES_DATA[2].pin()?.blob().to_vec()
            } else {
                ssh::fixture().signer.identity().to_vec()
            },
        )
    };
    fs::write(
        root.join("authorized"),
        format!("restrict {kind} {}\n", straumr_base::base64::encode(&key)),
    )?;

    let cipher = match case.2 {
        Cipher::Aes128 => "aes128-gcm@openssh.com",
        Cipher::Aes256 => "aes256-gcm@openssh.com",
    };
    cmd.args([
        "-i",
        "-e",
        "-f",
        "/dev/null",
        "-h",
        "host",
        "-o",
        "UsePAM=no",
        "-o",
        "StrictModes=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        &format!("AllowUsers={user}"),
        "-o",
        &format!("AuthorizedKeysFile={}/authorized", root.display()),
        "-o",
        &format!("Ciphers={cipher}"),
    ]);
    if id == "ssh.host_certificate" {
        let blob = case.pin()?;
        fs::write(
            root.join("host.pub"),
            format!("ssh-rsa {}\n", straumr_base::base64::encode(blob.blob())),
        )?;
        openssh::executable(&tools.keygen)?;
        child::exchange(
            Command::new(&tools.keygen).current_dir(root).args([
                "-s", "host", "-I", "test", "-h", "-n", "fixture", "host.pub",
            ]),
            &[],
            4096,
            patience(),
        )?
        .success()
        .map_err(Error::other)?;
        cmd.args([
            "-o",
            "HostCertificate=host-cert.pub",
            "-o",
            "HostKeyAlgorithms=rsa-sha2-512-cert-v01@openssh.com",
        ]);
    } else {
        cmd.args(["-o", &format!("HostKeyAlgorithms={}", case.1.name())]);
    }
    if id != "ssh.openssh.no_sftp" {
        let mask = if id == "sftp.files_without_a_meaningful_size_can_be_read"
            && openssh::is_10_7(openssh)
        {
            "-u 0027 -O allow-procfs "
        } else if id.starts_with("sftp.") {
            "-u 0027 "
        } else {
            ""
        };
        cmd.args([
            "-o",
            &format!("Subsystem=sftp internal-sftp {mask}-d {}", root.display()),
        ]);
    }
    if id == "ssh.openssh.no_hybrid" {
        cmd.args(["-o", "KexAlgorithms=curve25519-sha256"]);
    }
    if id == "ssh.openssh.large" {
        cmd.args(["-o", "RekeyLimit=1M"]);
    } else if id == "ssh.openssh.session256" {
        cmd.args(["-o", "RekeyLimit=16K"]);
    }
    cmd.args([
        "-o",
        if id == "ssh.openssh.refusal" {
            "PasswordAuthentication=yes"
        } else {
            "PasswordAuthentication=no"
        },
    ]);
    Ok(())
}

#[cfg(unix)]
fn refusal_exit(id: &str, version: &str, code: Option<i32>) -> bool {
    // sshd-session cleanup_exit in 10.7 gives EXIT_INVALID_USER (7)
    // precedence over EXIT_AUTH_ATTEMPTED (5) for our nonexistent user.
    id == "ssh.openssh.refusal"
        && match code {
            Some(5) => version == "OpenSSH_10.6p2",
            Some(7) => openssh::is_10_7(version),
            _ => false,
        }
}

#[cfg(unix)]
pub(super) fn run_session(id: &'static str) -> io::Result<Evidence> {
    use std::{
        fs,
        os::{
            fd::OwnedFd,
            unix::{fs::OpenOptionsExt, net::UnixStream},
        },
        process::{Command, Stdio},
    };
    use straumr_test_wait::{child, patience};
    let go = id.starts_with("ssh.go.");
    let tools = openssh::OpenSsh::selected()?;
    let openssh = tools.version()?;
    if id.starts_with("ssh.openssh10.7.")
        && !(cfg!(target_os = "linux") && openssh::is_10_7(&openssh))
    {
        return Err(Error::other("requires Linux with OpenSSH 10.7"));
    }
    let id = if id == "ssh.openssh10.7.allow_procfs" {
        "sftp.files_without_a_meaningful_size_can_be_read"
    } else {
        id
    };
    let case = profile(id);
    let path = if go {
        std::env::current_dir()?.join("target/ssh8/peer")
    } else {
        tools.sshd.clone()
    };
    let version = if go {
        openssh::executable(&tools.sftp)?;
        let output = child::exchange(Command::new(&path).arg("version"), &[], 1024, patience())?;
        output.success().map_err(Error::other)?;
        let info = String::from_utf8(output.into_stdout()).map_err(failed)?;
        // An older peer silently uses the system SFTP server.
        let info = info
            .strip_prefix("sftp-env ")
            .ok_or_else(|| Error::other("rebuild target/ssh8/peer with SFTP path support"))?;
        if !info.trim().ends_with(" golang.org/x/crypto v0.38.0") {
            return Err(Error::other("unexpected Go SSH version"));
        }
        format!("{} and {openssh}", info.trim())
    } else {
        openssh.clone()
    };
    let user = if go {
        "fixture".to_owned()
    } else {
        String::from_utf8(child::checked(Command::new("/usr/bin/id").arg("-un"), 4096))
            .map_err(failed)?
    };
    let user = user.trim();
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(Error::other("unsupported fixture user"));
    }
    let mut recording = None;
    let drivers = if id.starts_with("sftp.") {
        &[None][..]
    } else if id == "ssh.reconnect" {
        &[Some(false), Some(false), Some(true), Some(true), None][..]
    } else {
        &[Some(false), Some(true), None][..]
    };
    for &driver in drivers {
        let dir = straumr_test_base::Scratch::new("ssh-session");
        let root = dir.path();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("host"))?
            .write_all(case.key())?;
        let mut cmd = Command::new(&path);
        if go {
            cmd.env("STRAUMR_LIVE_SFTP_SERVER", &tools.sftp).arg(id);
        }
        cmd.current_dir(root);
        if !go {
            configure_openssh(&mut cmd, case, user, root, &openssh, &tools)?;
            if id.starts_with("sftp.") {
                sftp::run(case, user, cmd)?;
                continue;
            }
        }
        let (stream, peer) = UnixStream::pair()?;
        let interrupt = stream.try_clone()?;
        let guard = straumr_test_wait::Guard::new(patience(), move || {
            let _closed = interrupt.shutdown(std::net::Shutdown::Both);
        });
        cmd.stdin(Stdio::from(OwnedFd::from(peer.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(peer)));
        let (fixture, mut recorder) = ssh::capture(id, &version, &cmd)?;
        let mut child = child::Running::spawn(&mut cmd)?;
        drop(cmd);
        let result = match driver {
            Some(asynchronous) => connected(case, user, stream, asynchronous),
            None => expected(
                case,
                drive_session(case, user, fixture, &mut recorder.tap(stream), 8192),
            ),
        };
        guard.disarm();
        let status = child.wait(patience())?;
        result?;
        if go && !status.success() {
            return Err(failed(status));
        }
        if !matches!(status.code(), Some(0 | 255)) && !refusal_exit(id, &openssh, status.code()) {
            return Err(failed(status));
        }
        if driver.is_none() {
            recording = Some(recorder.finish()?);
        }
    }
    Ok(Evidence { version, recording })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn replay(id: &'static str, recording: &[u8]) -> io::Result<()> {
        let case = profile(id);
        for fragment in [8192, 7, 1] {
            let (f, mut stream) = ssh::replay(id, recording)?;
            let user = if id.starts_with("ssh.go.") {
                "fixture"
            } else {
                stream
                    .peer
                    .argv
                    .iter()
                    .find_map(|v| v.strip_prefix("AllowUsers="))
                    .unwrap()
            };
            let result = drive_session(case, user, f, &mut stream, fragment);
            stream.finish()?;
            expected(case, result)?;
            let (server, trust) = destination(case)?;
            for asynchronous in [false, true] {
                let (f, mut stream) = ssh::replay(id, recording)?;
                let mut pending = std::collections::VecDeque::new();
                let io = Fragments {
                    stream: &mut stream,
                    fragment,
                    pending: &mut pending,
                };
                let log = Log {
                    clock: ssh::fixture(),
                    offer: None,
                    written: 0,
                    reads: 0,
                };
                let clock = std::sync::Arc::clone(&log.clock.clock);
                let result: Result<(), DriverError> = if asynchronous {
                    futures_lite::future::block_on(async {
                        let mut client = AsyncClient::tracked(
                            io,
                            clock,
                            &trust,
                            &server,
                            Deadline::Never,
                            f.entropy,
                            log,
                        )?;
                        session!(client, case, user, await)
                    })
                } else {
                    (|| {
                        let io = Blocking::new(io, BlockingClock::new(clock).unwrap())?;
                        let mut client =
                            Client::tracked(io, &trust, &server, Deadline::Never, f.entropy, log)?;
                        session!(client, case, user)
                    })()
                };
                let finish = stream.finish();
                expected(
                    case,
                    match result {
                        Ok(()) => Ok(()),
                        Err(DriverError::Protocol(e)) => Err(e.into()),
                        Err(e) => return Err(failed((fragment, asynchronous, e, finish))),
                    },
                )?;
                finish?;
                assert!(pending.is_empty());
            }
        }
        Ok(())
    }
    #[test]
    fn go_password_file_and_close() -> io::Result<()> {
        replay(
            "ssh.go.aes128-gcm",
            include_bytes!("../../testdata/ssh-go128.wire"),
        )
    }
    #[test]
    fn go_no_credentials_file_and_close() -> io::Result<()> {
        replay(
            "ssh.go.aes256-gcm",
            include_bytes!("../../testdata/ssh-go256.wire"),
        )
    }
    #[test]
    fn p384_login_file_and_close() -> io::Result<()> {
        replay(
            "ssh.authentication",
            include_bytes!("../../testdata/ssh-auth.wire"),
        )
    }
    #[test]
    fn rsa_login_file_and_close() -> io::Result<()> {
        replay(
            "ssh.openssh.session256",
            include_bytes!("../../testdata/ssh-rsa.wire"),
        )
    }
    #[cfg(unix)]
    #[test]
    fn refusal_exit_is_specific_to_case_and_release() {
        for (version, expected) in [("OpenSSH_10.6p2", 5), ("OpenSSH_10.7p2", 7)] {
            for code in [None, Some(5), Some(6), Some(7)] {
                assert_eq!(
                    refusal_exit("ssh.openssh.refusal", version, code),
                    code == Some(expected)
                );
                assert!(!refusal_exit("ssh.authentication", version, code));
            }
        }
    }

    #[test]
    fn password_refusal() -> io::Result<()> {
        replay(
            "ssh.openssh.refusal",
            include_bytes!("../../testdata/ssh-refusal.wire"),
        )
    }
}

#[cfg(unix)]
mod sftp;
