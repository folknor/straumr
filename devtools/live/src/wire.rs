//! Exercise the recorder with Node's real HTTP parser and serializer over pipes.
use crate::Evidence;
use std::io::{self, Error};
use std::process::Command;
use straumr_live::Recorder;
use straumr_test_wait::{child, patience};
use straumr_test_wire::{http1, replay::Inputs};

pub const INPUTS: Inputs<'static> = Inputs {
    case: "wire.node",
    entropy: "none",
    clock: "none",
    signer: "none",
};
const REQUEST: &[u8] =
    b"POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc";
const SERVER: &str = r#"
const server = require("node:http").createServer((req, res) => {
    res.sendDate = false
    req.pipe(res)
})
const socket = require("node:stream").Duplex.from({readable:process.stdin, writable:process.stdout})
server.emit("connection", socket)
"#;

fn check(bytes: &[u8]) -> io::Result<()> {
    let answer =
        http1::answer(bytes, b"POST", None).map_err(|_| Error::other("invalid HTTP response"))?;
    if answer.status != 200
        || !answer.complete
        || answer.consumed != bytes.len()
        || answer.data != b"abc"
    {
        return Err(Error::other("incomplete or incorrect HTTP echo"));
    }
    Ok(())
}

pub fn run() -> io::Result<Evidence> {
    let version = child::checked(Command::new("node").arg("--version"), 256);
    let version = str::from_utf8(&version).map_err(Error::other)?.trim();
    let mut command = Command::new("node");
    command.args(["-e", SERVER]);
    let mut recorder = Recorder::new(INPUTS, version, &command)?;
    let result = child::exchange(&mut command, REQUEST, 4096, patience())?;
    result.success().map_err(Error::other)?;
    check(result.stdout())?;
    recorder.sent(REQUEST)?;
    recorder.received(result.stdout())?;
    recorder.eof();
    Ok(Evidence {
        version: version.to_owned(),
        recording: Some(recorder.finish()?),
    })
}
#[test]
fn node_echo() -> io::Result<()> {
    use std::io::{Read, Write};
    let mut replay =
        straumr_test_wire::replay::Replay::open(include_bytes!("../testdata/node.wire"), INPUTS)?;
    replay.write_all(REQUEST)?;
    let mut response = Vec::new();
    replay.read_to_end(&mut response)?;
    check(&response)?;
    replay.finish()
}
