pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use std::process::Command;
use std::time::Instant;

use crate::ssh::{SshCommand, Startup};
use crate::{Result, SessionOptions, SessionTimeout};

fn launch<R>(
    options: SessionOptions,
    build: impl FnOnce(SessionTimeout) -> Result<SshCommand>,
    start: impl FnOnce(Command, SessionOptions, Instant, Startup) -> R,
) -> Result<R> {
    let deadline = options.startup_deadline((options.clock)())?;
    let launch = build(options.connect_timeout)?.launch();
    Ok(start(launch.command, options, deadline, launch.startup))
}
