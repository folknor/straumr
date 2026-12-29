//! Servers that are processes, most of them shell scripts.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use super::Scratch;

/// The installed OpenSSH server side. These tests need it.
pub fn sftp_server() -> Command {
    straumr_test_support::require_peer("sftp-server")
}

const VERSION: &str = "printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'";

pub const TAKE: &str = "take() { dd bs=1 count=\"$1\" 2>/dev/null || exit 1; }";

/// Runs `script`, with `$1` as `arg`. There, `take N` passes on the next N bytes
/// of the input and leaves what follows. `head -c` may take more than that.
pub fn shell(script: &str, arg: &Path) -> Command {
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
pub fn process(rest: &str, arg: &Path) -> Command {
    shell(&format!("take 9 >/dev/null; {VERSION}; {rest}"), arg)
}

/// A command that closes its standard error and speaks SFTP once the scratch
/// directory holds `closed`, and the two ends of a pipe for that standard error.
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
pub fn inherited_pipe_command(marker: &Path, fd: u8) -> Command {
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

/// Makes an executable file. A child writes it, so that this process never has it open for
/// writing: whatever another test starts just then would hold that for a moment as well, and the
/// system runs no file that somebody can write to. Give each its own name.
pub fn script(path: &Path, text: &str) {
    let mut writer = straumr_test_support::require_peer("sh")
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
