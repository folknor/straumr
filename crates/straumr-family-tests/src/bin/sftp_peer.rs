//! What `tests/sftp_process.rs` lets straumr-sftp start in place of `ssh`. It is
//! a program of its own, so that it runs alike on every platform and decides by
//! itself what it says and which pipes stay open.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use std::{io, thread};

use straumr_family_tests::sftp_contract::*;

#[derive(Clone, Copy)]
struct Callback {
    addr: std::net::SocketAddr,
    pause: Duration,
}

fn arguments() -> Option<(Role, Duration, Option<Callback>)> {
    let mut args = std::env::args_os().skip(1);
    let role = Role::parse(args.next()?.to_str()?)?;
    let mut duration = || {
        let ms = args.next()?.to_str()?.parse::<u64>().ok()?;
        (ms > 0).then(|| Duration::from_millis(ms))
    };
    let life = duration()?;
    let callback = if matches!(
        role,
        Role::Bequeath | Role::Late | Role::Parent | Role::Heir
    ) {
        let addr = args.next()?.to_str()?.parse().ok()?;
        let pause = Duration::from_millis(args.next()?.to_str()?.parse().ok()?);
        Some(Callback { addr, pause })
    } else {
        None
    };
    args.next().is_none().then_some((role, life, callback))
}

fn main() -> ExitCode {
    let Some((role, life, callback)) = arguments() else {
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
        Role::Bequeath => {
            bequeath();
            eprintln!("{FAILURE}");
            ExitCode::from(EXIT)
        }
        Role::Late => {
            let mut test = Line::connect(callback.unwrap().addr);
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
        Role::Parent => {
            let mut heir = descendant(Role::Heir)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            heir.wait().unwrap();
            ExitCode::SUCCESS
        }
        Role::Heir => {
            heir(callback.unwrap());
            ExitCode::SUCCESS
        }
    }
}

#[expect(
    clippy::zombie_processes,
    reason = "it has to outlive this process, which ends at once"
)]
fn bequeath() {
    descendant(Role::Late)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
}

/// It gets as long to live, from its own start, and the address of the test.
fn descendant(role: Role) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg(role.argument())
        .args(std::env::args_os().skip(2));
    command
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
        let size = u32::from_be_bytes(length);
        if !(5..=1024 * 1024).contains(&size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SFTP packet length",
            ));
        }
        let mut body = vec![0; size as usize];
        input.read_exact(&mut body)?;
        if body[0] == 1 {
            stdout.write_all(VERSION)?;
        } else {
            stdout.write_all(&[0, 0, 0, 17, 101])?;
            stdout.write_all(&body[1..5])?;
            stdout.write_all(&[0, 0, 0, 2])?;
            stdout.write_all(&[0; 8])?;
        }
        stdout.flush()?;
    }
}

#[test]
fn sftp_peer_requires_complete_frames() {
    let init = [0u8, 0, 0, 5, 1, 0, 0, 0, 3];
    for end in 1..init.len() {
        assert!(refuse_everything(&init[..end], io::sink()).is_err());
    }
    for size in [0u32, 4, u32::MAX] {
        let error = refuse_everything(&size.to_be_bytes()[..], io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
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
