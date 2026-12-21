//! `sftp-decode --arm session`: one download of `--bytes` through
//! `Sftp::from_io` and the public `download`, from a scripted server on a
//! thread of this process over two `std::io::pipe` pairs. The file is
//! served from memory, so no disk is touched, and the sink only counts.
//!
//! The window is the download call: it opens the file, reads it with the
//! driver's default chunk and window, and returns once the last byte has
//! reached the sink. The decoder sees whatever the blocking driver's reader
//! has collected when the session asks for it; the public API does not show
//! those sizes, so only the evidence build reports them, as
//! `decoder_feeds` and `decoder_fed_bytes` (their ratio is the mean feed).

use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::thread;
use std::time::Duration;

use straumr_sftp::proto::kinds;
use straumr_sftp::{RemotePath, SessionOptions, SessionTimeout, Sftp};

use super::{Counters, DECODER_KEYS};
use crate::common::{Args, Markers, Outcome, Phases, Report};

/// The file's contents repeat with this period.
const PERIOD: usize = 1024 * 1024;
/// The most a READ can ask of the server in one reply.
const MOST_READ: usize = straumr_sftp::proto::MAX_PACKET;

/// Runs the session arm.
pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let bytes = args.u64("bytes")?;
    let mut phases = Phases::start(markers);

    let (server_read, client_write) = io::pipe().map_err(|e| format!("pipe: {e}"))?;
    let (client_read, server_write) = io::pipe().map_err(|e| format!("pipe: {e}"))?;
    let server = thread::Builder::new()
        .name("bench-server".to_owned())
        .spawn(move || serve(server_read, server_write, bytes))
        .map_err(|e| format!("server thread: {e}"))?;
    // Well past any window, so no limit ends the run.
    let long = SessionTimeout::new(Duration::from_secs(86_400)).map_err(|e| e.to_string())?;
    let options = SessionOptions {
        connect_timeout: long,
        idle_timeout: long,
        shutdown_timeout: long,
        ..SessionOptions::default()
    };
    let mut sftp =
        Sftp::from_io(client_read, client_write, None, options).map_err(|e| format!("connect: {e}"))?;
    let path = RemotePath::new("/bench/file").map_err(|e| e.to_string())?;
    let mut sink = Counting(0);
    let counters = Counters::start();

    phases.open_window();
    let size = sftp
        .download(&path, &mut sink)
        .map_err(|e| format!("download: {e}"))?;
    let window = phases.close_window();
    counters.put(report, DECODER_KEYS);

    if size != bytes || sink.0 != bytes {
        return Err(format!(
            "downloaded {size} bytes, the sink took {}, the file has {bytes}",
            sink.0
        ));
    }
    report.put("bytes", bytes);
    report.put("gib_per_s", format!("{:.3}", super::decode::gib_per_s(bytes, window)));
    sftp.close().map_err(|e| format!("close: {e}"))?;
    // A reply the client closed on is no failure: the download was whole.
    match server.join().map_err(|_| "the server thread panicked")? {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => return Err(format!("server: {e}")),
        _ => {}
    }
    phases.finish(report);
    Ok(())
}

/// A sink that keeps only the count.
struct Counting(u64);

impl Write for Counting {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Answers the client until it closes its end: one file of `size` bytes,
/// whatever path it opens, and a refusal for anything a download does not
/// ask.
fn serve(mut from: PipeReader, mut to: PipeWriter, size: u64) -> io::Result<()> {
    let contents: Vec<u8> = (0..PERIOD + MOST_READ)
        .map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes()[3])
        .collect();
    let mut request = Vec::new();
    if !next_request(&mut from, &mut request)? || request.first() != Some(&kinds::INIT) {
        return Err(io::Error::other("the client did not open with INIT"));
    }
    to.write_all(&message(kinds::VERSION, &3u32.to_be_bytes()))?;
    let mut reply = Vec::new();
    while next_request(&mut from, &mut request)? {
        let (&kind, rest) = request.split_first().ok_or_else(short)?;
        let (id, rest) = take_u32(rest)?;
        reply.clear();
        match kind {
            kinds::OPEN => {
                // HANDLE: a one-byte handle.
                reply.extend_from_slice(&id.to_be_bytes());
                reply.extend_from_slice(&1u32.to_be_bytes());
                reply.push(b'h');
                to.write_all(&message(kinds::HANDLE, &reply))?;
            }
            kinds::FSTAT => {
                // ATTRS: size and times, the same every time.
                reply.extend_from_slice(&id.to_be_bytes());
                reply.extend_from_slice(&(1u32 | 8).to_be_bytes());
                reply.extend_from_slice(&size.to_be_bytes());
                reply.extend_from_slice(&[0; 8]);
                to.write_all(&message(kinds::ATTRS, &reply))?;
            }
            kinds::READ => {
                let (handle, rest) = take_u32(rest)?;
                let rest = rest
                    .get(usize::try_from(handle).map_err(io::Error::other)?..)
                    .ok_or_else(short)?;
                let (high, rest) = take_u32(rest)?;
                let (low, rest) = take_u32(rest)?;
                let (len, _) = take_u32(rest)?;
                let offset = (u64::from(high) << 32) | u64::from(low);
                if offset >= size {
                    to.write_all(&status(id, 1))?; // EOF
                    continue;
                }
                let len = u64::from(len).min(size - offset).min(MOST_READ as u64);
                let len = usize::try_from(len).map_err(io::Error::other)?;
                let start = usize::try_from(offset % PERIOD as u64).map_err(io::Error::other)?;
                let data = &contents[start..start + len];
                // DATA: the header, then the bytes straight from the file.
                let length = u32::try_from(9 + len).map_err(io::Error::other)?;
                reply.extend_from_slice(&length.to_be_bytes());
                reply.push(kinds::DATA);
                reply.extend_from_slice(&id.to_be_bytes());
                reply.extend_from_slice(&u32::try_from(len).map_err(io::Error::other)?.to_be_bytes());
                to.write_all(&reply)?;
                to.write_all(data)?;
            }
            kinds::CLOSE => to.write_all(&status(id, 0))?,
            _ => to.write_all(&status(id, 8))?, // OP_UNSUPPORTED
        }
    }
    Ok(())
}

/// Reads one request without its length prefix into `into`; false at the
/// end of the stream.
fn next_request(from: &mut PipeReader, into: &mut Vec<u8>) -> io::Result<bool> {
    let mut length = [0; 4];
    match from.read_exact(&mut length) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)?;
    into.resize(length, 0);
    from.read_exact(into)?;
    Ok(true)
}

fn take_u32(bytes: &[u8]) -> io::Result<(u32, &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<4>().ok_or_else(short)?;
    Ok((u32::from_be_bytes(*head), rest))
}

fn short() -> io::Error {
    io::Error::other("a request ends early")
}

/// A message of `kind` with its length prefix.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 1).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(body.len() + 5);
    out.extend_from_slice(&length.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

/// A STATUS with `code` and empty text.
fn status(id: u32, code: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&code.to_be_bytes());
    body.extend_from_slice(&[0; 8]);
    message(kinds::STATUS, &body)
}
