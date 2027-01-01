//! From a command to a process with its pipes.

use std::io;
use std::process::{ChildStdin, ChildStdout};

use straumr_base::Full;
use straumr_host::ThreadRole;
use straumr_host::process::{Reaper, ReaperRefused};

use crate::cause::IoCause;
use crate::model::WorkerLimit;
use crate::ssh::ProgramChoice;

/// Why there is no process, or no thread to serve it. Nobody has been asked anything yet.
#[derive(Debug)]
pub(crate) enum LaunchError {
    Spawn {
        program_choice: ProgramChoice,
        source: IoCause,
    },
    Pipes {
        stage: PipeStage,
        source: IoCause,
    },
    Capacity {
        role: ThreadRole,
        limit: WorkerLimit,
    },
    Thread {
        role: ThreadRole,
        source: IoCause,
    },
}

impl LaunchError {
    pub(crate) fn capacity(role: ThreadRole, full: Full) -> Self {
        Self::Capacity {
            role,
            limit: WorkerLimit::new(full.limit),
        }
    }
}

pub(crate) fn streams(
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
) -> Result<(ChildStdin, ChildStdout), LaunchError> {
    let missing = |stream| PipeStage::Missing(stream).error(io::Error::other("pipe missing"));
    Ok((
        stdin.ok_or_else(|| missing(Stream::Stdin))?,
        stdout.ok_or_else(|| missing(Stream::Stdout))?,
    ))
}

pub(crate) fn check_stderr(collect: bool, present: bool) -> Result<(), LaunchError> {
    if collect != present {
        return Err(PipeStage::Missing(Stream::Stderr)
            .error(io::Error::other("the stderr pipe is missing")));
    }
    Ok(())
}

/// There is a thread that waits for the end of a process that was killed. Asked before one is
/// started, so that ending a session needs no thread.
pub(crate) fn reaper() -> Result<Reaper, LaunchError> {
    straumr_host::process::reaper().map_err(reaper_failure)
}

pub(super) fn reaper_failure(reason: ReaperRefused) -> LaunchError {
    let role = ThreadRole::Reaper;
    match reason {
        ReaperRefused::Full(full) => LaunchError::capacity(role, full),
        ReaperRefused::Thread(source) => LaunchError::Thread {
            role,
            source: source.into(),
        },
    }
}

/// Without a file, standard error is a pipe too.
pub(crate) fn prepare_process(command: &mut std::process::Command, stderr: Option<std::fs::File>) {
    crate::ssh::pipe_stdio(command);
    if let Some(stderr) = stderr {
        command.stderr(stderr);
    }
}

pub(crate) fn spawn_error(source: io::Error, program_choice: ProgramChoice) -> LaunchError {
    LaunchError::Spawn {
        program_choice,
        source: source.into(),
    }
}

/// Child stream, named from the child's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Child input.
    Stdin,
    /// Child output.
    Stdout,
    /// Child diagnostics.
    Stderr,
}
/// The failed step of driver setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeStage {
    /// Preparing the process on a blocking worker.
    Launch,
    /// Giving a worker its pipe.
    Handoff,
    /// Creating the cancellation pipe.
    Wake,
    /// Creating a child pipe.
    Create(Stream),
    /// Expected pipe absent or unexpected pipe present.
    Missing(Stream),
    /// Preparing nonblocking operations.
    Nonblocking(Stream),
    /// Registering a child stream with the runtime.
    Register(Stream),
}
impl PipeStage {
    pub(crate) fn error(self, source: io::Error) -> LaunchError {
        LaunchError::Pipes {
            stage: self,
            source: source.into(),
        }
    }
}
