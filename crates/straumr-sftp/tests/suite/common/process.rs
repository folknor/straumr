//! Servers that are processes, most of them shell scripts.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use super::Scratch;

/// The installed OpenSSH server side. These tests need it.
pub fn sftp_server() -> Command {
    straumr_test_support::HostTool::SftpServer.command()
}

use super::shell::VERSION;
use super::shell::shell;

#[test]
fn shell_opening_agrees_with_the_protocol() {
    let output = shell(VERSION, Path::new(".")).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, super::version(&[]));
}
/// A command that closes its standard error and speaks SFTP once the scratch
/// directory holds `closed`, and the two ends of a pipe for that standard error.
pub fn closes_stderr() -> (Scratch, io::PipeReader, Command, std::fs::File) {
    let scratch = Scratch::new();
    let (reader, writer) = io::pipe().unwrap();
    // Keep the shell holding stdout while cat drains stdin. The explicit exit
    // prevents a shell from replacing itself with cat as its last command.
    let mut command = straumr_test_support::HostTool::Sh.command();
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

pub fn failure_command() -> Command {
    shell("echo went wrong >&2; exit 7", Path::new("."))
}

pub fn check_failure(error: straumr_sftp::Error) {
    let straumr_sftp::Error::Connect(failure) = error else {
        panic!("{error}")
    };
    assert_eq!(failure.message(), "went wrong");
    assert_eq!(
        failure.exit_code().map(straumr_sftp::model::ExitCode::get),
        Some(7)
    );
}

pub fn probe(marker: &Path) {
    let mut release = marker.as_os_str().to_owned();
    release.push(".release");
    std::fs::write(release, "").unwrap();
    let status = || std::fs::read_to_string(marker).unwrap_or_default();
    straumr_test_support::eventually("the pipe probe", || !status().is_empty());
    assert_eq!(status(), "closed");
}

pub fn inherited_stderr(
    start: impl FnOnce(Command, straumr_sftp::SessionOptions) -> straumr_sftp::Error,
) {
    let scratch = Scratch::new();
    let marker = scratch.path("stderr-probe");
    let command = inherited_pipe_command(&marker, 2);
    let mut options = super::quick();
    options.last_words_timeout =
        straumr_sftp::SessionTimeout::new(std::time::Duration::from_millis(100)).unwrap();
    let started = std::time::Instant::now();
    let error = start(command, options);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(
        matches!(error, straumr_sftp::Error::Connect(failure) if failure.message() == "final" && failure.exit_code().map(straumr_sftp::model::ExitCode::get) == Some(7) && matches!(failure.capture().unwrap().state,straumr_sftp::Collection::Incomplete))
    );
    probe(&marker);
}

/// A short-lived descendant probes the pipe on descriptor `fd` after the session
/// closes, and says in the file `marker` whether anybody still reads from it.
/// The probe is a shell of its own: where `sh` is bash 3.2, as on macOS, what a
/// failed `printf` could not write came out with the next one.
pub fn inherited_pipe_command(marker: &Path, fd: u8) -> Command {
    let mut command = straumr_test_support::HostTool::Sh.command();
    command
        .args([
            "-c",
            r#"
        exec 3>&"$2"
        (
            trap '' PIPE
            # Wait for the test to return from the driver. Bound an abandoned probe.
            n=0
            until [ -f "$1.release" ]; do
                n=$((n+1)); [ "$n" -lt 1000 ] || exit 1
                sleep 0.02
            done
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

/// Makes an executable file. A child writes it, so that this process never has it open for
/// writing: whatever another test starts just then would hold that for a moment as well, and the
/// system runs no file that somebody can write to. Give each its own name.
pub fn script(path: &Path, text: &str) {
    let mut writer = straumr_test_support::HostTool::Sh
        .command()
        .args(["-c", "umask 077; cat >\"$1\" && chmod 700 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = writer.stdin.take().unwrap();
    input.write_all(text.as_bytes()).unwrap();
    drop(input);
    assert!(writer.wait().unwrap().success(), "{}", path.display());
}
