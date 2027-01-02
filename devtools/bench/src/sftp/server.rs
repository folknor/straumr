//! The in-process SFTP server of the benches that move data or ask for
//! metadata: one thread between two pipes that keeps no
//! data, checks what it is sent, and counts what it is asked for. The session
//! arm of `sftp-decode` has a simpler one of its own, so that what it measures
//! stays.
//!
//! It answers as OpenSSH's does where that decides what the client does:
//! `limits@openssh.com` with the same numbers (without them the client keeps
//! to 32 KiB), `posix-rename@openssh.com`, handles of four bytes, listings in
//! pages of a hundred names. Replies are collected while whole requests are
//! still buffered, and written together before it waits for more.
//!
//! With a round trip time it writes each reply on a second thread, when that
//! time has passed since the request was read whole. Nothing else about a
//! network is modelled: the pipes do not limit the bandwidth.

use std::collections::HashMap;
use std::io::{self, BufRead as _, BufReader, PipeReader, PipeWriter, Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;

use straumr_sftp::RemotePath;
use straumr_sftp::proto::{MAX_PACKET, kinds};

use super::session::{short, status, take_u32};
use crate::common::{Failure, Report};

/// The contents of every file repeat with this period, a prime, so that data
/// moved by any number of whole chunks is wrong.
const PERIOD: usize = 1_048_573;
/// How many names one READDIR reply holds, as with OpenSSH.
pub(super) const PAGE: u64 = 100;
/// What `limits@openssh.com` gives for one read or write.
const MOST_DATA: u64 = MAX_PACKET as u64 - 1024;
/// What is written at once when many replies are ready.
const REPLIES: usize = 64 * 1024;

const PFLAG_WRITE: u32 = 0x02;
const PFLAG_EXCL: u32 = 0x20;
const ATTR_PERMISSIONS: u32 = 0x04;
const STATUS_OK: u32 = 0;
const STATUS_EOF: u32 = 1;
const STATUS_FAILURE: u32 = 4;
const STATUS_UNSUPPORTED: u32 = 8;

/// Up to a packet of file number `file` from `offset` on. Each number starts at
/// another place of the same bytes, until there are `PERIOD` of them.
pub(super) fn contents(file: u64, offset: u64, len: usize) -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    let bytes = BYTES.get_or_init(|| {
        (0..PERIOD + MAX_PACKET)
            .map(|i| {
                let i = (i % PERIOD) as u64;
                let mixed = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                (mixed ^ (mixed >> 32))
                    .wrapping_mul(0xD6E8_FEB8_6659_FD93)
                    .to_be_bytes()[0]
            })
            .collect()
    });
    let period = PERIOD as u64;
    let start = (file % period * 4099 + offset % period) % period;
    let start = usize::try_from(start).expect("less than the period");
    &bytes[start..start + len.min(MAX_PACKET)]
}

/// What the server is to be.
#[derive(Clone)]
pub(super) struct Plan {
    /// The size of every file that is there.
    pub size: u64,
    /// The names in every directory.
    pub entries: u64,
    pub rtt: Duration,
    /// Upload number n brings the contents of file n modulo this.
    pub upload_files: u64,
    /// The files that are changed. Number n that is opened for writing, or the
    /// one that a temporary file then becomes, is these in turn, and one that
    /// is looked at or gets another mode is the first.
    pub targets: Arc<[RemotePath]>,
    /// Refuse to close files that were opened for writing.
    pub refuse_close: bool,
    /// Send one release handle per CLOSE and wait before replying.
    pub hold: Option<mpsc::Sender<mpsc::Sender<()>>>,
}

impl Plan {
    /// The target whose turn it is.
    fn target(&self, number: u64) -> Option<&[u8]> {
        let turn = number.checked_rem(self.targets.len() as u64)?;
        let target = self.targets.get(usize::try_from(turn).ok()?)?;
        Some(target.as_bytes())
    }

    pub fn new(rtt: Duration) -> Self {
        Self {
            size: 0,
            entries: 0,
            rtt,
            upload_files: u64::MAX,
            targets: Arc::new([]),
            refuse_close: false,
            hold: None,
        }
    }
}

/// Requests received whose reply is not being written yet, and the most there
/// were.
#[derive(Default)]
struct Unanswered {
    now: AtomicU64,
    peak: AtomicU64,
}

impl Unanswered {
    fn asked(&self) {
        let now = self.now.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(now, Ordering::Relaxed);
    }

    fn answered(&self, count: u64) {
        self.now.fetch_sub(count, Ordering::Relaxed);
    }
}

/// Reads and writes, and closes, apart from each other.
#[derive(Default)]
struct Load {
    data: Unanswered,
    closes: Unanswered,
}

/// What the client asked for over the whole session.
pub(super) struct Served {
    kinds: [u64; 256],
    pub renames: u64,
    pub exclusive: u64,
    pub write_opens: u64,
    pub refused_closes: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    largest: u64,
    load: Arc<Load>,
}

impl Served {
    pub fn count(&self, kind: u8) -> u64 {
        self.kinds[usize::from(kind)]
    }

    /// Every request, the handshake included.
    pub fn requests(&self) -> u64 {
        self.kinds.iter().sum()
    }

    pub fn put(&self, report: &mut Report) {
        report.measure(field::SERVER_REQUESTS, self.requests());
        report.measure(field::SERVER_OPENS, self.count(kinds::OPEN));
        report.measure(field::SERVER_EXCLUSIVE_OPENS, self.exclusive);
        report.measure(field::SERVER_CLOSES, self.count(kinds::CLOSE));
        report.measure(field::SERVER_READS, self.count(kinds::READ));
        report.measure(field::SERVER_WRITES, self.count(kinds::WRITE));
        report.measure(field::SERVER_RENAMES, self.renames);
        report.measure(field::SERVER_READ_BYTES, self.read_bytes);
        report.measure(field::SERVER_WRITTEN_BYTES, self.written_bytes);
        report.measure(field::SERVER_LARGEST_DATA, self.largest);
        let peak = |unanswered: &Unanswered| unanswered.peak.load(Ordering::Relaxed);
        report.measure(field::SERVER_PEAK_DATA_REQUESTS, peak(&self.load.data));
        report.measure(field::SERVER_PEAK_CLOSES, peak(&self.load.closes));
    }
}

/// The server's thread. It sends how it ended, so that it need not be joined,
/// and a thread that nobody joins leaves nothing behind.
pub(super) struct Server(mpsc::Receiver<io::Result<Served>>);

impl Server {
    /// Starts it, and returns the client's ends.
    pub fn start(plan: Plan) -> Result<(PipeReader, PipeWriter, Self), Failure> {
        let (server_read, client_write) = io::pipe().map_err(|e| format!("pipe: {e}"))?;
        let (client_read, server_write) = io::pipe().map_err(|e| format!("pipe: {e}"))?;
        let (sender, ended) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("bench-server".to_owned())
            .spawn(move || drop(sender.send(serve(server_read, server_write, &plan))))
            .map_err(|e| format!("server thread: {e}"))?;
        Ok((client_read, client_write, Self(ended)))
    }

    /// Waits for it to end, which it does once the client has.
    pub fn join(self) -> Result<Served, Failure> {
        let served = self.0.recv().map_err(|_| "the server thread panicked")?;
        served.map_err(|e| format!("server: {e}").into())
    }
}

/// How many of the replies in one write answer what [`Load`] counts.
#[derive(Default, Clone, Copy)]
struct Answers {
    data: u64,
    closes: u64,
}

fn answered(load: &Load, answers: Answers) {
    load.data.answered(answers.data);
    load.closes.answered(answers.closes);
}

enum To {
    Now(PipeWriter),
    /// The thread that writes when a reply is due. The client bounds what
    /// waits here by the requests it may have open.
    Later(
        mpsc::Sender<(Instant, Vec<u8>, Answers)>,
        JoinHandle<io::Result<()>>,
    ),
}

struct Replies {
    to: To,
    rtt: Duration,
    load: Arc<Load>,
    ready: Vec<u8>,
    answers: Answers,
}

impl Replies {
    fn new(mut to: PipeWriter, rtt: Duration, load: &Arc<Load>) -> io::Result<Self> {
        let to = if rtt.is_zero() {
            To::Now(to)
        } else {
            let (sender, due) = mpsc::channel::<(Instant, Vec<u8>, Answers)>();
            let load = Arc::clone(load);
            let writer = thread::Builder::new()
                .name("bench-delay".to_owned())
                .spawn(move || {
                    for (at, bytes, answers) in due {
                        thread::sleep(at.saturating_duration_since(Instant::now()));
                        answered(&load, answers);
                        to.write_all(&bytes)?;
                    }
                    Ok(())
                })?;
            To::Later(sender, writer)
        };
        Ok(Self {
            to,
            rtt,
            load: Arc::clone(load),
            ready: Vec::new(),
            answers: Answers::default(),
        })
    }

    /// Ends the reply to a request that was just read.
    fn done(&mut self) -> io::Result<()> {
        if self.ready.len() >= REPLIES || !self.rtt.is_zero() {
            return self.flush();
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.ready.is_empty() {
            return Ok(());
        }
        let answers = std::mem::take(&mut self.answers);
        match &mut self.to {
            To::Now(to) => {
                answered(&self.load, answers);
                to.write_all(&self.ready)?;
                self.ready.clear();
            }
            To::Later(sender, _) => {
                let bytes = std::mem::take(&mut self.ready);
                sender
                    .send((Instant::now() + self.rtt, bytes, answers))
                    .map_err(|_| io::Error::other("the delaying thread has ended"))?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.flush()?;
        if let To::Later(sender, writer) = self.to {
            drop(sender);
            writer
                .join()
                .map_err(|_| io::Error::other("the delaying thread panicked"))??;
        }
        Ok(())
    }

    /// The length, the kind and the id, for a reply with `body` bytes more.
    fn head(&mut self, kind: u8, id: u32, body: usize) -> io::Result<()> {
        let length = u32::try_from(5 + body).map_err(io::Error::other)?;
        self.ready.extend_from_slice(&length.to_be_bytes());
        self.ready.push(kind);
        self.ready.extend_from_slice(&id.to_be_bytes());
        Ok(())
    }

    fn status(&mut self, id: u32, code: u32) {
        self.ready.extend_from_slice(&status(id, code));
    }

    fn handle(&mut self, id: u32, handle: u32) -> io::Result<()> {
        self.head(kinds::HANDLE, id, 8)?;
        self.ready.extend_from_slice(&4u32.to_be_bytes());
        self.ready.extend_from_slice(&handle.to_be_bytes());
        Ok(())
    }

    fn attrs(&mut self, id: u32, size: u64) -> io::Result<()> {
        let mut attrs = Vec::with_capacity(32);
        put_attrs(&mut attrs, size);
        self.head(kinds::ATTRS, id, attrs.len())?;
        self.ready.extend_from_slice(&attrs);
        Ok(())
    }
}

/// Size, owner, mode and times of a regular file.
fn put_attrs(into: &mut Vec<u8>, size: u64) {
    into.extend_from_slice(&0x0fu32.to_be_bytes());
    into.extend_from_slice(&size.to_be_bytes());
    for value in [1000u32, 1000, 0o100_644, 1_700_000_000, 1_700_000_000] {
        into.extend_from_slice(&value.to_be_bytes());
    }
}

/// The name of entry `n` in a listing.
pub(super) fn entry_name(n: u64) -> String {
    format!("entry-{n:08}")
}

/// The pages of a listing, each from its count of names on.
fn pages(entries: u64) -> io::Result<Vec<Vec<u8>>> {
    let mut pages = Vec::new();
    let mut next = 0;
    while next < entries {
        let end = entries.min(next + PAGE);
        let count = u32::try_from(end - next).map_err(io::Error::other)?;
        let mut page = count.to_be_bytes().to_vec();
        for n in next..end {
            let name = entry_name(n);
            let long = format!("-rw-r--r--    1 1000     1000         4096 Nov 14  2023 {name}");
            for text in [name, long] {
                let length = u32::try_from(text.len()).map_err(io::Error::other)?;
                page.extend_from_slice(&length.to_be_bytes());
                page.extend_from_slice(text.as_bytes());
            }
            put_attrs(&mut page, 4096);
        }
        pages.push(page);
        next = end;
    }
    Ok(pages)
}

enum Open {
    Read {
        file: u64,
    },
    Write {
        /// Whose contents are to come.
        file: u64,
        next: u64,
        /// The path of a file that had to be new, and the one it is to get.
        temporary: Option<(Vec<u8>, Vec<u8>)>,
    },
    Dir {
        page: usize,
    },
}

/// The number at the end of a path, which is that of the file.
fn file_number(path: &[u8]) -> u64 {
    let digits = path.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    path[path.len() - digits..]
        .iter()
        .fold(0, |n: u64, b| n.wrapping_mul(10) + u64::from(b - b'0'))
}

fn wrong(what: &str) -> io::Error {
    io::Error::other(format!("the client {what}"))
}

/// Answers the client until it closes its end.
fn serve(from: PipeReader, to: PipeWriter, plan: &Plan) -> io::Result<Served> {
    let load = Arc::new(Load::default());
    let mut served = Served {
        kinds: [0; 256],
        renames: 0,
        exclusive: 0,
        write_opens: 0,
        refused_closes: 0,
        read_bytes: 0,
        written_bytes: 0,
        largest: 0,
        load: Arc::clone(&load),
    };
    let pages = pages(plan.entries)?;
    let mut from = BufReader::with_capacity(4 * MAX_PACKET, from);
    let mut replies = Replies::new(to, plan.rtt, &load)?;
    let mut request = Vec::new();
    let mut open: HashMap<u32, Open> = HashMap::new();
    let mut next_handle = 0u32;
    let mut names = Names::default();
    while next_request(&mut from, &mut request, &mut replies)? {
        let (&kind, rest) = request.split_first().ok_or_else(short)?;
        served.kinds[usize::from(kind)] += 1;
        let (id, rest) = take_u32(rest)?;
        match kind {
            // What INIT has in the place of an id is its version.
            kinds::INIT => version(&mut replies.ready)?,
            kinds::EXTENDED => match take_string(rest)?.0 {
                b"limits@openssh.com" => {
                    replies.head(kinds::EXTENDED_REPLY, id, 32)?;
                    for limit in [MAX_PACKET as u64, MOST_DATA, MOST_DATA, 1019] {
                        replies.ready.extend_from_slice(&limit.to_be_bytes());
                    }
                }
                b"posix-rename@openssh.com" => {
                    let (from, rest) = take_string(take_string(rest)?.1)?;
                    names.rename(from, take_string(rest)?.0, plan, served.renames)?;
                    served.renames += 1;
                    replies.status(id, STATUS_OK);
                }
                _ => replies.status(id, STATUS_UNSUPPORTED),
            },
            kinds::OPEN => {
                let (path, rest) = take_string(rest)?;
                let (flags, _) = take_u32(rest)?;
                let file = if flags & PFLAG_WRITE != 0 {
                    let number = served.write_opens;
                    served.write_opens += 1;
                    let target = plan.target(number);
                    let target = target.ok_or_else(|| wrong("opened a file for writing"))?;
                    let new = flags & PFLAG_EXCL != 0;
                    // A temporary file is never the target.
                    if (path == target) == new {
                        return Err(wrong("opened another file for writing"));
                    }
                    let temporary = new.then(|| (path.to_vec(), target.to_vec()));
                    Open::Write {
                        file: number % plan.upload_files,
                        next: 0,
                        temporary,
                    }
                } else {
                    Open::Read {
                        file: file_number(path),
                    }
                };
                served.exclusive += u64::from(flags & PFLAG_EXCL != 0);
                next_handle += 1;
                open.insert(next_handle, file);
                replies.handle(id, next_handle)?;
            }
            kinds::OPENDIR => {
                next_handle += 1;
                open.insert(next_handle, Open::Dir { page: 0 });
                replies.handle(id, next_handle)?;
            }
            kinds::CLOSE => {
                load.closes.asked();
                replies.answers.closes += 1;
                let (handle, _) = take_handle(rest)?;
                let file = open.remove(&handle);
                let file = file.ok_or_else(|| wrong("closed what is not open"))?;
                if let Some(hold) = &plan.hold {
                    let (release, wait) = mpsc::channel();
                    hold.send(release)
                        .map_err(|_| io::Error::other("close observer gone"))?;
                    wait.recv()
                        .map_err(|_| io::Error::other("close abandoned"))?;
                }
                let refused = plan.refuse_close && matches!(file, Open::Write { .. });
                served.refused_closes += u64::from(refused);
                if let Open::Write { temporary, .. } = file {
                    names.finished = temporary;
                }
                let code = if refused { STATUS_FAILURE } else { STATUS_OK };
                replies.status(id, code);
            }
            kinds::READ => {
                load.data.asked();
                replies.answers.data += 1;
                let (handle, rest) = take_handle(rest)?;
                let (offset, rest) = take_u64(rest)?;
                let (len, _) = take_u32(rest)?;
                let Some(Open::Read { file }) = open.get(&handle) else {
                    return Err(wrong("read from what is not open for that"));
                };
                served.largest = served.largest.max(u64::from(len));
                if offset >= plan.size {
                    replies.status(id, STATUS_EOF);
                } else {
                    let len = u64::from(len).min(plan.size - offset).min(MOST_DATA);
                    let len = usize::try_from(len).map_err(io::Error::other)?;
                    let data = contents(*file, offset, len);
                    replies.head(kinds::DATA, id, 4 + len)?;
                    let length = u32::try_from(len).map_err(io::Error::other)?;
                    replies.ready.extend_from_slice(&length.to_be_bytes());
                    replies.ready.extend_from_slice(data);
                    served.read_bytes += u64::from(length);
                }
            }
            kinds::WRITE => {
                load.data.asked();
                replies.answers.data += 1;
                let (handle, rest) = take_handle(rest)?;
                let (offset, rest) = take_u64(rest)?;
                let (data, _) = take_string(rest)?;
                let Some(Open::Write { file, next, .. }) = open.get_mut(&handle) else {
                    return Err(wrong("wrote to what is not open for that"));
                };
                if offset != *next {
                    return Err(wrong("left a gap in an upload, or wrote twice"));
                }
                let len = data.len() as u64;
                // The ends of each write, which cost next to nothing and show
                // data that went to the wrong place.
                let end = data.len().min(8);
                let tail = len - end as u64;
                if data[..end] != *contents(*file, offset, end)
                    || data[data.len() - end..] != *contents(*file, offset + tail, end)
                {
                    return Err(wrong("wrote what is not in the source"));
                }
                *next += len;
                served.largest = served.largest.max(len);
                served.written_bytes += len;
                replies.status(id, STATUS_OK);
            }
            kinds::FSTAT => {
                let (handle, _) = take_handle(rest)?;
                let size = match open.get(&handle) {
                    Some(Open::Write { next, .. }) => *next,
                    Some(_) => plan.size,
                    None => return Err(wrong("asked about what is not open")),
                };
                replies.attrs(id, size)?;
            }
            kinds::STAT => {
                if Some(take_string(rest)?.0) != plan.target(0) {
                    return Err(wrong("asked about another file"));
                }
                replies.attrs(id, plan.size)?;
            }
            kinds::SETSTAT => {
                let (path, attrs) = take_string(rest)?;
                let (flags, mode) = take_u32(attrs)?;
                if Some(path) != plan.target(0) {
                    return Err(wrong("changed another file"));
                }
                names.set_mode(flags, take_u32(mode)?.0)?;
                replies.status(id, STATUS_OK);
            }
            kinds::READDIR => {
                let (handle, _) = take_handle(rest)?;
                let Some(Open::Dir { page }) = open.get_mut(&handle) else {
                    return Err(wrong("listed what is no directory"));
                };
                if let Some(names) = pages.get(*page) {
                    *page += 1;
                    replies.head(kinds::NAME, id, names.len())?;
                    replies.ready.extend_from_slice(names);
                } else {
                    replies.status(id, STATUS_EOF);
                }
            }
            _ => replies.status(id, STATUS_UNSUPPORTED),
        }
        replies.done()?;
    }
    replies.finish()?;
    if !open.is_empty() {
        return Err(wrong("left files open"));
    }
    Ok(served)
}

/// What renames and changes of the mode have to agree with.
#[derive(Default)]
struct Names {
    /// The last file that was closed, if it is a temporary one.
    finished: Option<(Vec<u8>, Vec<u8>)>,
    changes: usize,
}

impl Names {
    fn rename(&mut self, from: &[u8], to: &[u8], plan: &Plan, number: u64) -> io::Result<()> {
        let right = if let Some((temporary, target)) = self.finished.take() {
            from == temporary && to == target
        } else {
            // Back and forth, each time from where it is.
            Some(from) == plan.target(number) && Some(to) == plan.target(number + 1)
        };
        right
            .then_some(())
            .ok_or_else(|| wrong("renamed another file"))
    }

    /// One file, to another mode each time.
    fn set_mode(&mut self, flags: u32, mode: u32) -> io::Result<()> {
        let expected = super::ops::MODES[self.changes % 2];
        self.changes += 1;
        (flags == ATTR_PERMISSIONS && mode == expected)
            .then_some(())
            .ok_or_else(|| wrong("set something else than another mode"))
    }
}

fn version(into: &mut Vec<u8>) -> io::Result<()> {
    let mut body = 3u32.to_be_bytes().to_vec();
    for (name, data) in [
        ("posix-rename@openssh.com", "1"),
        ("limits@openssh.com", "1"),
    ] {
        for text in [name, data] {
            let length = u32::try_from(text.len()).map_err(io::Error::other)?;
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(text.as_bytes());
        }
    }
    into.extend_from_slice(&super::session::message(kinds::VERSION, &body));
    Ok(())
}

/// Reads one request without its length prefix into `into`; false at the end
/// of the stream. The replies go out before this waits.
fn next_request(
    from: &mut BufReader<PipeReader>,
    into: &mut Vec<u8>,
    replies: &mut Replies,
) -> io::Result<bool> {
    let whole = from
        .buffer()
        .split_first_chunk::<4>()
        .is_some_and(|(n, rest)| {
            usize::try_from(u32::from_be_bytes(*n)).is_ok_and(|n| n <= rest.len())
        });
    if !whole {
        replies.flush()?;
    }
    if from.fill_buf()?.is_empty() {
        return Ok(false);
    }
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)?;
    if length > MAX_PACKET {
        return Err(wrong("sent a packet that is too long"));
    }
    into.resize(length, 0);
    from.read_exact(into)?;
    Ok(true)
}

fn take_u64(bytes: &[u8]) -> io::Result<(u64, &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<8>().ok_or_else(short)?;
    Ok((u64::from_be_bytes(*head), rest))
}

fn take_string(bytes: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let (length, rest) = take_u32(bytes)?;
    let length = usize::try_from(length).map_err(io::Error::other)?;
    rest.split_at_checked(length).ok_or_else(short)
}

fn take_handle(bytes: &[u8]) -> io::Result<(u32, &[u8])> {
    let (handle, rest) = take_string(bytes)?;
    Ok((take_u32(handle)?.0, rest))
}
