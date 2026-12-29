//! What `tests/sftp_process.rs` lets straumr-sftp start in place of `ssh`. It is
//! a program of its own, so that it runs alike on every platform and decides by
//! itself what it says and which pipes stay open.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use std::{io, thread};

#[path = "../sftp_contract.rs"]
mod contract;
use contract::*;

/// The role, how many milliseconds this process may live, and for some the address of the test.
fn argument(n: usize) -> String {
    std::env::args().nth(n).unwrap()
}

fn main() -> ExitCode {
    let life = Duration::from_millis(argument(2).parse().unwrap());
    thread::spawn(move || {
        // real-time: whatever goes wrong in the test, this process does not live longer.
        thread::sleep(life);
        std::process::exit(1);
    });
    let role = Role::parse(&argument(1));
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
            refuse_everything();
            ExitCode::SUCCESS
        }
        // Fails, and leaves only its stderr to a descendant.
        Role::Bequeath => {
            bequeath();
            eprintln!("{FAILURE}");
            ExitCode::from(EXIT)
        }
        Role::Late => {
            let mut test = Line::connect();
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
            heir();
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
    command.arg(role.argument()).args(std::env::args().skip(2));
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
fn refuse_everything() {
    let mut stdout = io::stdout();
    let mut length = [0; 4];
    while io::stdin().read_exact(&mut length).is_ok() {
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        io::stdin().read_exact(&mut body).unwrap();
        if body[0] == 1 {
            stdout.write_all(VERSION).unwrap();
        } else {
            // SSH_FXP_STATUS with SSH_FX_NO_SUCH_FILE and two empty strings.
            stdout.write_all(&[0, 0, 0, 17, 101]).unwrap();
            stdout.write_all(&body[1..5]).unwrap();
            stdout.write_all(&[0, 0, 0, 2]).unwrap();
            stdout.write_all(&[0; 8]).unwrap();
        }
        stdout.flush().unwrap();
    }
}

/// The connection of a descendant to the test, whose side is `Line` in `tests/sftp_process.rs`.
/// If the test is over, `wait` fails, and that ends the process.
struct Line(TcpStream);

impl Line {
    fn connect() -> Self {
        Self(TcpStream::connect(argument(3)).unwrap())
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
fn heir() {
    // Before the session is there, so that whoever has the session is called already.
    let mut test = Line::connect();
    let mut init = [0; 9];
    io::stdin().read_exact(&mut init).unwrap();
    assert_eq!(init, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    let mut stdout = io::stdout();
    stdout.write_all(VERSION).unwrap();
    stdout.flush().unwrap();
    test.wait();
    // real-time: longer than the drivers pause between two looks at stderr.
    thread::sleep(HEIR_PAUSE);
    // Once only. A reader stuck in a read would be freed by these bytes, and
    // the next write would find the pipe closed after all.
    let found = match io::stderr().write_all(LATE.as_bytes()) {
        Ok(()) => "open".to_owned(),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => CLOSED.to_owned(),
        Err(error) => format!("unclear: {error:?}"),
    };
    test.say(&found);
}
