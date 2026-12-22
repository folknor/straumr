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
            let mut stderr = io::stderr();
            for _ in 0..500 {
                stderr.write_all(&[b'x'; 1000]).unwrap();
            }
            stderr.write_all(b"\r\nfinal\r\n").unwrap();
            ExitCode::from(7)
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

/// Opens an SFTP session, answers nothing after that, and once the working
/// directory holds `go` finds out whether anybody still has the other end of
/// stderr. The answer goes into `verdict`.
fn heir() {
    let started = Instant::now();
    let mut init = [0; 9];
    io::stdin().read_exact(&mut init).unwrap();
    assert_eq!(init, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    let mut stdout = io::stdout();
    stdout.write_all(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
    stdout.flush().unwrap();
    while !Path::new("go").exists() {
        if started.elapsed() > LIFE {
            return;
        }
        thread::sleep(Duration::from_millis(10));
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
