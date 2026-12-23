//! What `tests/sftp_process.rs` lets straumr-sftp start in place of `ssh`. It is
//! a program of its own, so that it runs alike on every platform and decides by
//! itself what it says and which pipes stay open.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

/// Whatever goes wrong in the test, nothing started here outlives this.
const LIFE: Duration = Duration::from_secs(20);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        // Says why it fails.
        ["fail"] => {
            io::stderr().write_all(b"went wrong\n").unwrap();
            ExitCode::from(7)
        }
        // Says more than a pipe holds and more than is kept.
        ["flood"] => {
            flood();
            ExitCode::from(7)
        }
        // Says as much and then serves, in a way.
        ["chatty"] => {
            flood();
            refuse_everything();
            ExitCode::SUCCESS
        }
        // Fails, and leaves only its stderr to a descendant.
        ["bequeath"] => {
            bequeath();
            io::stderr().write_all(b"went wrong\n").unwrap();
            ExitCode::from(7)
        }
        ["late"] => {
            if wait_for_go() {
                io::stderr().write_all(b"late\n").unwrap();
            }
            ExitCode::SUCCESS
        }
        // Complains until nobody listens, and answers nothing.
        ["babble"] => {
            // A write can block for ever.
            thread::spawn(|| {
                thread::sleep(LIFE);
                std::process::exit(1);
            });
            let lines = b"\n\n\n\nstill here\n".repeat(1000);
            while io::stderr().write_all(&lines).is_ok() {}
            ExitCode::SUCCESS
        }
        ["silent"] => {
            thread::sleep(LIFE);
            ExitCode::SUCCESS
        }
        // Leaves its pipes to a descendant that nobody kills.
        ["parent"] => {
            let mut heir = Command::new(std::env::current_exe().unwrap())
                .arg("heir")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            heir.wait().unwrap();
            ExitCode::SUCCESS
        }
        ["heir"] => {
            heir();
            ExitCode::SUCCESS
        }
        _ => panic!("unknown role {args:?}"),
    }
}

#[expect(
    clippy::zombie_processes,
    reason = "it has to outlive this process, which ends at once"
)]
fn bequeath() {
    Command::new(std::env::current_exe().unwrap())
        .arg("late")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
}

fn flood() {
    let mut stderr = io::stderr();
    for _ in 0..500 {
        stderr.write_all(&[b'x'; 1000]).unwrap();
    }
    stderr.write_all(b"\r\nfinal\r\n").unwrap();
}

/// Opens an SFTP session and finds no file of any name, until its input ends.
fn refuse_everything() {
    let mut stdout = io::stdout();
    let mut length = [0; 4];
    while io::stdin().read_exact(&mut length).is_ok() {
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        io::stdin().read_exact(&mut body).unwrap();
        if body[0] == 1 {
            stdout.write_all(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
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

/// Whether the working directory came to hold `go`.
fn wait_for_go() -> bool {
    let started = Instant::now();
    while !Path::new("go").exists() {
        if started.elapsed() > LIFE {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Opens an SFTP session, answers nothing after that, and once the working
/// directory holds `go` finds out whether anybody still has the other end of
/// stderr. The answer goes into `verdict`.
fn heir() {
    let mut init = [0; 9];
    io::stdin().read_exact(&mut init).unwrap();
    assert_eq!(init, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    let mut stdout = io::stdout();
    stdout.write_all(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
    stdout.flush().unwrap();
    if !wait_for_go() {
        return;
    }
    // Longer than the drivers pause between two looks at stderr.
    thread::sleep(Duration::from_millis(500));
    // Once only. A reader stuck in a read would be freed by these bytes, and
    // the next write would find the pipe closed after all.
    let found = match io::stderr().write_all(b"late") {
        Ok(()) => "open".to_owned(),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => "closed".to_owned(),
        Err(error) => format!("unclear: {error:?}"),
    };
    // Whoever sees the file sees all of it.
    fs::write("draft", found).unwrap();
    fs::rename("draft", "verdict").unwrap();
}
