//! What `tests/sftp_process.rs` lets straumr-sftp start in place of `ssh`. It is
//! a program of its own, so that it runs alike on every platform and decides by
//! itself what it says and which pipes stay open.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use std::{io, thread};

use straumr_family_tests::sftp_contract::*;
use straumr_sftp::{StatusCode, proto::kinds};

fn main() -> ExitCode {
    let Some(Invocation { role, life }) = Invocation::parse(std::env::args_os().skip(1)) else {
        eprintln!("usage: sftp_peer ROLE LIFE_MS [ADDRESS PAUSE_MS]");
        return ExitCode::from(2);
    };
    thread::spawn(move || {
        // real-time: whatever goes wrong in the test, this process does not live longer.
        thread::sleep(life);
        std::process::exit(1);
    });
    match role {
        // Says why it fails.
        Role::Fail => {
            eprintln!("{FAILURE}");
            ExitCode::from(EXIT)
        }
        // Says more than a pipe holds and more than is kept.
        Role::Flood => {
            flood();
            ExitCode::from(EXIT)
        }
        // Says as much and then serves, in a way.
        Role::Chatty => {
            flood();
            if let Err(e) = refuse_everything(io::stdin().lock(), io::stdout().lock()) {
                eprintln!("SFTP peer: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        // Fails, and leaves only its stderr to a descendant.
        Role::Bequeath(callback) => {
            bequeath(callback, life);
            eprintln!("{FAILURE}");
            ExitCode::from(EXIT)
        }
        Role::Late(callback) => {
            let mut test = Line::connect(callback.addr);
            test.wait();
            eprintln!("{LATE}");
            test.say(LATE);
            ExitCode::SUCCESS
        }
        // Complains until nobody listens, and answers nothing.
        Role::Babble => {
            let lines = format!("\n\n\n\n{STILL_HERE}\n").into_bytes().repeat(1000);
            while io::stderr().write_all(&lines).is_ok() {}
            ExitCode::SUCCESS
        }
        Role::Silent => loop {
            thread::park();
        },
        // Leaves its pipes to a descendant that nobody kills.
        Role::Parent(callback) => {
            let mut heir = descendant(Role::Heir(callback), life)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            heir.wait().unwrap();
            ExitCode::SUCCESS
        }
        Role::Heir(callback) => {
            heir(callback);
            ExitCode::SUCCESS
        }
    }
}

#[expect(
    clippy::zombie_processes,
    reason = "it has to outlive this process, which ends at once"
)]
fn bequeath(callback: Callback, life: Duration) {
    descendant(Role::Late(callback), life)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
}

/// It gets as long to live, from its own start, and the address of the test.
fn descendant(role: Role, life: Duration) -> Command {
    Invocation { role, life }.command(std::env::current_exe().unwrap())
}

fn flood() {
    let mut stderr = io::stderr();
    for _ in 0..CHUNKS {
        stderr.write_all(&[b'x'; WIDTH]).unwrap();
    }
    writeln!(stderr, "\r\n{FINAL}\r").unwrap();
}

/// Opens an SFTP session and finds no file of any name, until its input ends.
fn refuse_everything(mut input: impl Read, mut stdout: impl Write) -> io::Result<()> {
    let mut length = [0; 4];
    loop {
        match input.read(&mut length[..1]) {
            Ok(0) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        input.read_exact(&mut length[1..])?;
        let mut body = vec![0; request_length(length)?];
        input.read_exact(&mut body)?;
        if body[0] == kinds::INIT {
            stdout.write_all(VERSION)?;
        } else {
            stdout.write_all(&[0, 0, 0, 17, kinds::STATUS])?;
            stdout.write_all(&body[1..5])?;
            stdout.write_all(&StatusCode::NoSuchFile.as_raw().to_be_bytes())?;
            stdout.write_all(&[0; 8])?;
        }
        stdout.flush()?;
    }
}

#[test]
fn sftp_peer_requires_complete_frames() {
    use straumr_sftp::proto::MAX_PACKET;
    let max = u32::try_from(MAX_PACKET).unwrap();
    let init = [0u8, 0, 0, 5, 1, 0, 0, 0, 3];
    for end in 1..init.len() {
        assert!(refuse_everything(&init[..end], io::sink()).is_err());
    }
    for size in [0u32, 4, max + 1, u32::MAX] {
        let error = refuse_everything(&size.to_be_bytes()[..], io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    let mut largest = max.to_be_bytes().to_vec();
    largest.push(kinds::STAT);
    largest.extend_from_slice(&[0; 4]);
    largest.extend_from_slice(&(max - 9).to_be_bytes());
    largest.resize(4 + MAX_PACKET, b'p');
    refuse_everything(&largest[..], io::sink()).unwrap();

    let mut out = Vec::new();
    refuse_everything(&init[..], &mut out).unwrap();
    assert_eq!(out, [0, 0, 0, 5, 2, 0, 0, 0, 3]);
    out.clear();
    refuse_everything(
        &[0, 0, 0, 10, 17, 1, 2, 3, 4, 0, 0, 0, 1, b'p'][..],
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out,
        [
            0, 0, 0, 17, 101, 1, 2, 3, 4, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
}

/// The connection of a descendant to the test, whose side is `Line` in `tests/sftp_process.rs`.
/// If the test is over, `wait` fails, and that ends the process.
struct Line(TcpStream);

impl Line {
    fn connect(addr: std::net::SocketAddr) -> Self {
        Self(TcpStream::connect(addr).unwrap())
    }
    /// Until the test says to go on.
    fn wait(&mut self) {
        self.0.read_exact(&mut [0]).unwrap();
    }
    fn say(mut self, words: &str) {
        self.0.write_all(words.as_bytes()).unwrap();
    }
}

/// Opens an SFTP session, answers nothing after that, and once the test says so
/// finds out whether anybody still has the other end of stderr, and tells the test.
fn heir(callback: Callback) {
    // Before the session is there, so that whoever has the session is called already.
    let mut test = Line::connect(callback.addr);
    let mut init = [0; 9];
    io::stdin().read_exact(&mut init).unwrap();
    assert_eq!(init, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    let mut stdout = io::stdout();
    stdout.write_all(VERSION).unwrap();
    stdout.flush().unwrap();
    test.wait();
    // real-time: longer than the drivers pause between two looks at stderr.
    thread::sleep(callback.pause);
    // Once only. A reader stuck in a read would be freed by these bytes, and
    // the next write would find the pipe closed after all.
    let found = match io::stderr().write_all(LATE.as_bytes()) {
        Ok(()) => "open".to_owned(),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => CLOSED.to_owned(),
        Err(error) => format!("unclear: {error:?}"),
    };
    test.say(&found);
}
