//! Node's WebSocket client against the servers exercised by driver_echo.
use crate::{Evidence, Run};
use std::{
    io::{self, Error},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};
use straumr_test_host::accept_until;
use straumr_test_wait::{child, patience};
use straumr_test_ws::echo;

pub const CASES: &[(&str, Run)] = &[
    ("ws.blocking_echo", || run(echo::blocking)),
    ("ws.tokio_echo", || run(echo::on_tokio)),
];

fn run(serve: fn(TcpStream)) -> io::Result<Evidence> {
    let output = child::checked(Command::new("node").arg("--version"), 256);
    let version = str::from_utf8(&output).map_err(Error::other)?.trim();
    let mut parts = version.strip_prefix('v').unwrap_or_default().split('.');
    let mut number = || parts.next().and_then(|s| s.parse::<u32>().ok());
    let (Some(major), Some(minor), Some(_)) = (number(), number(), number()) else {
        return Err(Error::other(format!("unexpected Node version {version}")));
    };
    if (major, minor) < (22, 15) {
        return Err(Error::other(format!(
            "need Node 22.15 or later, got {version}"
        )));
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = child::Running::spawn(
        Command::new("node")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ws.mjs"))
            .arg(listener.local_addr()?.port().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )?;
    serve(accept_until(&listener, Instant::now() + patience())?);
    // The close event waits for the server to drop the connection.
    let status = client.wait(patience())?;
    if !status.success() {
        return Err(Error::other(format!(
            "Node WebSocket client exited with {status}"
        )));
    }
    Ok(Evidence {
        version: format!("Node {version}"),
        recording: None,
    })
}
