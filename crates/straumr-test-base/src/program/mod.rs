//! Stand-ins for programs started with the product's own arguments.
//! Install in private scratch before starting the product. Finish all
//! calls before changing the plan or dropping the scratch directory.
// Catch a regression even on hosts where linking during lint would succeed.
#[cfg(all(clippy, linked_test_child))]
compile_error!("Clippy must check the test child without a target linker");

#[cfg(all(test, not(clippy), not(linked_test_child)))]
compile_error!("tests require a linked target child");

mod wire;
use std::{
    fs,
    path::{Path, PathBuf},
};
use wire::*;

pub enum Action<'a> {
    Out(&'a [u8]),
    Err(&'a [u8]),
    Exit(u8),
    Block,
    Echo,
    CloseStdout,
    Terminate,
    Flood(u64),
    Env(&'a str),
    /// Atomically publish the PID beside the executable as NAME.pid.
    PublishPid,
    DelayMillis(u64),
    /// Exit with the supplied status unless the final argument matches.
    RequireLast(&'a str, u8),
}

/// Use the exact name the caller looks up, including .exe on Windows.
pub fn install(path: impl AsRef<Path>, actions: &[Action<'_>]) -> PathBuf {
    let path = path.as_ref();
    let mut bytes = Vec::new();
    let mut push = |tag, operand: &[u8]| {
        bytes.push(tag);
        bytes.extend_from_slice(&u32::try_from(operand.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(operand);
    };
    for action in actions {
        match action {
            Action::Out(data) => push(OUT, data),
            Action::Err(data) => push(ERR, data),
            Action::Exit(code) => push(EXIT, &[*code]),
            Action::Block => push(BLOCK, &[]),
            Action::Echo => push(ECHO, &[]),
            Action::CloseStdout => push(CLOSE, &[]),
            Action::Terminate => push(TERMINATE, &[]),
            Action::Flood(n) => push(FLOOD, &n.to_le_bytes()),
            Action::Env(name) => push(ENV, name.as_bytes()),
            Action::PublishPid => push(PID, &[]),
            Action::DelayMillis(ms) => push(DELAY, &ms.to_le_bytes()),
            Action::RequireLast(arg, code) => {
                push(REQUIRE_LAST, &[&[*code], arg.as_bytes()].concat());
            }
        }
    }
    let built =
        Path::new(env!("OUT_DIR")).join(format!("straumr_child{}", std::env::consts::EXE_SUFFIX));
    fs::copy(built, path).unwrap();
    fs::write(plan(path), bytes).unwrap();
    path.to_owned()
}

#[cfg(unix)]
pub fn fifo(path: impl AsRef<Path>) {
    use rustix::fs::{CWD, Mode, mkfifoat};
    mkfifoat(CWD, path.as_ref(), Mode::RUSR | Mode::WUSR).unwrap();
}

#[cfg(test)]
mod flags;
#[cfg(test)]
mod tests;
