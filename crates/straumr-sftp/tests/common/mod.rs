//! A scripted server, a scratch directory and the real `sftp-server`.
// Cargo compiles this file independently into each integration harness, so
// even an item used by several harnesses can be dead in another. An expectation
// would therefore be unfulfilled in the harnesses that use the item.
#![allow(
    dead_code,
    reason = "each test harness uses a different subset of the fixtures"
)]

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use straumr_sftp::{Result, SessionOptions, Sftp};
pub use straumr_test_support::HandClock;

use straumr_sftp::proto::kinds as kind;

/// A field list being built.
#[derive(Debug, Default, Clone)]
pub struct Fields(pub Vec<u8>);

impl Fields {
    pub fn u32(mut self, value: u32) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }
    pub fn u64(mut self, value: u64) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }
    pub fn bytes(self, value: &[u8]) -> Self {
        let mut fields = self.u32(u32::try_from(value.len()).expect("a fixture field fits a u32"));
        fields.0.extend(value);
        fields
    }
    pub fn message(self, kind: u8) -> Vec<u8> {
        let mut out = (u32::try_from(self.0.len()).expect("a fixture message fits a u32") + 1)
            .to_be_bytes()
            .to_vec();
        out.push(kind);
        out.extend(self.0);
        out
    }
}

pub fn fields() -> Fields {
    Fields::default()
}

pub fn version(extensions: &[(&str, &str)]) -> Vec<u8> {
    let mut body = fields().u32(3);
    for (name, data) in extensions {
        body = body.bytes(name.as_bytes()).bytes(data.as_bytes());
    }
    body.message(kind::VERSION)
}

pub fn status(id: u32, code: u32) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(code)
        .bytes(b"text")
        .bytes(b"en")
        .message(kind::STATUS)
}

pub fn handle(id: u32, handle: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(handle).message(kind::HANDLE)
}

pub fn data(id: u32, data: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(data).message(kind::DATA)
}

pub fn names(id: u32, names: &[&[u8]]) -> Vec<u8> {
    let mut body = fields()
        .u32(id)
        .u32(u32::try_from(names.len()).expect("a fixture count fits a u32"));
    for name in names {
        body = body.bytes(name).bytes(b"-rw-r--r-- long").u32(0);
    }
    body.message(kind::NAME)
}

/// ATTRS with a size and a modification time.
pub fn attrs(id: u32, size: u64, mtime: u32) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(1 | 8)
        .u64(size)
        .u32(0)
        .u32(mtime)
        .message(kind::ATTRS)
}

/// A request as the server sees it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub kind: u8,
    pub id: u32,
    pub body: Vec<u8>,
}

impl Seen {
    /// The length-prefixed field at the start of `body`, and the rest.
    pub fn field(&self) -> (&[u8], &[u8]) {
        split(&self.body)
    }
    /// Offset and length of a READ, or offset and data length of a WRITE.
    pub fn range(&self) -> (u64, u32) {
        let rest = self.field().1;
        (
            u64::from_be_bytes(rest[..8].try_into().unwrap()),
            u32::from_be_bytes(rest[8..12].try_into().unwrap()),
        )
    }
    pub fn written(&self) -> &[u8] {
        split(&self.field().1[8..]).0
    }
}

pub fn split(body: &[u8]) -> (&[u8], &[u8]) {
    let length = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    (&body[4..4 + length], &body[4 + length..])
}

pub fn read_message(from: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let mut body = vec![0; u32::from_be_bytes(length) as usize];
    from.read_exact(&mut body)?;
    let kind = body.remove(0);
    Ok((kind, body))
}

pub fn read_request(from: &mut impl Read) -> io::Result<Seen> {
    let (kind, mut body) = read_message(from)?;
    let id = u32::from_be_bytes(body[..4].try_into().map_err(io::Error::other)?);
    body.drain(..4);
    Ok(Seen { kind, id, body })
}

pub fn quick() -> SessionOptions {
    SessionOptions {
        connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(5)).unwrap(),
        idle_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(5)).unwrap(),
        ..SessionOptions::default()
    }
}

/// Connect to a server that runs `script` after reading the opening message.
#[expect(
    clippy::unwrap_in_result,
    reason = "a test fixture: no pipe means a broken host"
)]
pub fn scripted(
    options: SessionOptions,
    script: impl FnOnce(&mut io::PipeReader, &mut io::PipeWriter) -> io::Result<()> + Send + 'static,
) -> Result<Sftp> {
    let (mut server_read, client_write) = io::pipe().unwrap();
    let (client_read, mut server_write) = io::pipe().unwrap();
    std::thread::spawn(move || {
        let (kind, body) = read_message(&mut server_read)?;
        assert_eq!((kind, body), (kind::INIT, vec![0, 0, 0, 3]));
        script(&mut server_read, &mut server_write)
    });
    Sftp::from_io(client_read, client_write, None, options)
}

/// Connect to a server that answers each request with what `answer` returns,
/// until that is `None`.
pub fn answering(
    options: SessionOptions,
    extensions: &'static [(&'static str, &'static str)],
    mut answer: impl FnMut(&Seen) -> Option<Vec<u8>> + Send + 'static,
) -> Sftp {
    scripted(options, move |read, write| {
        write.write_all(&version(extensions))?;
        loop {
            let request = read_request(read)?;
            match answer(&request) {
                Some(reply) => write.write_all(&reply)?,
                None => return Ok(()),
            }
        }
    })
    .unwrap()
}

/// A server on the other end of a small in-memory pipe. `answer` gets each
/// request, and returns the reply, or `None` to hang up.
#[cfg(feature = "tokio")]
pub async fn scripted_async<F: Future<Output = Option<Vec<u8>>> + Send>(
    extensions: &'static [(&'static str, &'static str)],
    answer: impl FnMut(Seen) -> F + Send + 'static,
) -> straumr_sftp::tokio::Sftp {
    scripted_async_with(quick(), extensions, answer).await
}

#[cfg(feature = "tokio")]
pub async fn scripted_async_with<F: Future<Output = Option<Vec<u8>>> + Send>(
    options: SessionOptions,
    extensions: &'static [(&'static str, &'static str)],
    mut answer: impl FnMut(Seen) -> F + Send + 'static,
) -> straumr_sftp::tokio::Sftp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client, mut server) = tokio::io::duplex(100);
    let (read, write) = tokio::io::split(client);
    tokio::spawn(async move {
        let mut init = [0; 9];
        server.read_exact(&mut init).await.unwrap();
        server.write_all(&version(extensions)).await.unwrap();
        loop {
            let mut length = [0; 4];
            if server.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut packet = length.to_vec();
            packet.resize(4 + u32::from_be_bytes(length) as usize, 0);
            server.read_exact(&mut packet[4..]).await.unwrap();
            let request = read_request(&mut packet.as_slice()).unwrap();
            let Some(reply) = answer(request).await else {
                return;
            };
            if server.write_all(&reply).await.is_err() {
                return;
            }
        }
    });
    straumr_sftp::tokio::Sftp::from_io(read, write, options)
        .await
        .unwrap()
}

/// A temporary directory that goes away with this value.
pub struct Scratch(straumr_test_support::Scratch);

impl Scratch {
    pub fn new() -> Self {
        Self(straumr_test_support::Scratch::new("sftp"))
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    /// The same as a remote path.
    pub fn remote(&self, name: &str) -> straumr_sftp::RemotePath {
        remote(self.path(name).to_str().unwrap())
    }
}

/// The installed OpenSSH server side. These tests need it.
pub fn sftp_server() -> Command {
    straumr_test_support::require_peer("sftp-server")
}

pub fn pattern(length: usize) -> Vec<u8> {
    (0..length as u64)
        .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
        .collect()
}

const VERSION: &str = "printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'";

pub const TAKE: &str = "take() { dd bs=1 count=\"$1\" 2>/dev/null || exit 1; }";

/// Runs `script`, with `$1` as `arg`. There, `take N` passes on the next N bytes
/// of the input and leaves what follows. `head -c` may take more than that.
pub fn shell(script: &str, arg: &std::path::Path) -> Command {
    let mut command = straumr_test_support::require_peer("sh");
    command
        .arg("-c")
        .arg(format!("{TAKE}; {script}"))
        .arg("sh")
        .arg(arg);
    command
}

/// As [`shell`]: speaks SFTP and then does `rest`.
///
/// It takes the opening message first, as a server does. One that ended without
/// that could be gone before the client had said anything.
pub fn process(rest: &str, arg: &std::path::Path) -> Command {
    shell(&format!("take 9 >/dev/null; {VERSION}; {rest}"), arg)
}

/// A command that closes its standard error and speaks SFTP once the scratch
/// directory holds `closed`, and the two ends of a pipe for that standard error.
#[cfg(unix)]
pub fn closes_stderr() -> (Scratch, io::PipeReader, Command, std::fs::File) {
    let scratch = Scratch::new();
    let (reader, writer) = io::pipe().unwrap();
    // Keep the shell holding stdout while cat drains stdin. The explicit exit
    // prevents a shell from replacing itself with cat as its last command.
    let mut command = straumr_test_support::require_peer("sh");
    command
        .args([
            "-c",
            &format!(
                "exec 2>&-; until [ -e \"$1\" ]; do sleep 0.02; done; \
             {VERSION}; cat >/dev/null; exit $?"
            ),
            "sh",
        ])
        .arg(scratch.path("closed"));
    let file = std::os::fd::OwnedFd::from(writer).into();
    (scratch, reader, command, file)
}

/// Says in the file `$1` that its input has ended, and stays.
pub const STAYS: &str = "cat >/dev/null; : > \"$1\"; exec sleep 30";

/// Closes its output once the first request comes, and stays. Closed any earlier,
/// it could be found closed while still connecting, and no session came about.
pub const HANGS_UP: &str = "take 1 >/dev/null; exec sleep 30 >&-";

/// For [`shell`]: closes its output instead of answering the opening message, and
/// stays.
pub const NEVER_SPEAKS: &str = "take 9 >/dev/null; exec sleep 30 >&-";

/// A short-lived descendant probes the pipe on descriptor `fd` after the session
/// closes, and says in the file `marker` whether anybody still reads from it.
/// The probe is a shell of its own: where `sh` is bash 3.2, as on macOS, what a
/// failed `printf` could not write came out with the next one.
pub fn inherited_pipe_command(marker: &std::path::Path, fd: u8) -> Command {
    let mut command = straumr_test_support::require_peer("sh");
    command
        .args([
            "-c",
            r#"
        exec 3>&"$2"
        (
            trap '' PIPE
            sleep 0.5
            if (printf late) >&3 2>/dev/null; then printf open; else printf closed; fi
        ) </dev/null > "$1" &
        printf 'final\n' >&2
        exit 7
    "#,
            "sftp-pipe-test",
        ])
        .arg(marker)
        .arg(fd.to_string());
    command
}

pub fn remote(path: &str) -> straumr_sftp::RemotePath {
    straumr_sftp::RemotePath::new(path).unwrap()
}

/// `quick`, on this clock.
pub fn on(clock: &Arc<HandClock>) -> SessionOptions {
    SessionOptions {
        clock: Some(clock.handle()),
        ..quick()
    }
}
