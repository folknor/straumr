use std::path::Path;
use std::process::Command;

pub(super) const VERSION: &str = "printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'";

pub const TAKE: &str = "take() { dd bs=1 count=\"$1\" 2>/dev/null || exit 1; }";

/// Runs `script`, with `$1` as `arg`. There, `take N` passes on the next N bytes
/// of the input and leaves what follows. `head -c` may take more than that.
pub fn shell(script: &str, arg: &Path) -> Command {
    let mut command = straumr_test_support::HostTool::Sh.command();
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
