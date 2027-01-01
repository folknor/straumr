//! `sftp-transfer`: `--files` files of `--size` bytes, one after another over
//! one session. The benches `sftp-transfer` (large files) and `sftp-files`
//! (small ones) both run it.
//!
//! The files take turns with `--names` names. `--local memory` streams from and
//! to memory, `--local file` uses the calls that take the path of a local file.
//! What `--target` says of the file that is written holds where there is one:
//! `new` removes it before each transfer, inside the window, and `existing`
//! has it there from the start and replaces it.
//!
//! What shows that the work was done: the driver's own count of bytes for each
//! file, the checks and counts of the in-process server, and after the window
//! the contents of every file that was written last under its name.

use crate::common::Origin;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use straumr_bench::figure::field;

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use straumr_sftp::proto::{MAX_PACKET, kinds};
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, LocalPath, RemotePath, UploadCheckpoint, UploadOptions,
};

use super::open::{Driver, Opener, put_live, runtime, say};
use super::server::contents;
use crate::common::{Args, Failure, Outcome, Report};

/// Which file a call takes its contents from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Upload,
    UploadAtomic,
    UploadFile,
    Download,
    DownloadFile,
}

impl Call {
    fn is_upload(self) -> bool {
        !matches!(self, Self::Download | Self::DownloadFile)
    }
}

struct Work {
    call: Call,
    size: u64,
    files: u64,
    remote: Vec<RemotePath>,
    local: Vec<LocalPath>,
    /// The files on this machine's disk that the transfers write, if any.
    written: Vec<PathBuf>,
    /// Whether to remove a file before it is written.
    fresh: bool,
}

impl Work {
    fn names(&self) -> u64 {
        self.remote.len() as u64
    }

    /// The number that says what transfer `n` moves.
    fn source(&self, n: u64) -> u64 {
        match self.call {
            // Another one each time, so that nothing left over looks right.
            Call::Upload | Call::UploadAtomic => n,
            _ => n % self.names(),
        }
    }

    fn make_room(&self, n: u64, name: usize) -> Outcome {
        if !self.fresh {
            return Ok(());
        }
        let path = &self.written[name];
        match std::fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && n < self.names() => Ok(()),
            result => result.map_err(|e| format!("{}: {e}", path.display()).into()),
        }
    }
}

/// Runs `sftp-transfer`.
pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let mut opener = Opener::take(args, report)?;
    opener.take_sizes(args)?;
    let direction = args.string("direction")?;
    let local = args.string("local")?;
    let publish = args.string("publish")?;
    let target = args.string("target")?;
    let size = args.u64("size")?;
    let files = args.u64("files")?;
    let names = args.u64("names")?.min(files);
    let bytes = size
        .checked_mul(files)
        .ok_or_else(|| args.reject("transfer size overflows"))?;
    let call = match (direction.as_str(), local.as_str(), publish.as_str()) {
        ("upload", "memory", "plain") => Call::Upload,
        ("upload", "memory", _) => Call::UploadAtomic,
        ("upload", _, "plain") => Call::UploadFile,
        ("download", "memory", "plain") => Call::Download,
        ("download", _, "plain") => Call::DownloadFile,
        _ => return Err(args.reject("--publish atomic is for uploads from memory")),
    };
    for (key, value) in [
        ("direction", &direction),
        ("local", &local),
        ("publish", &publish),
        ("target", &target),
    ] {
        report.label(key, Origin::Asked, value);
    }
    report.measure(field::SIZE, size);
    report.measure(field::FILES, files);
    report.measure(field::ASKED_NAMES, names);
    report.measure(field::DERIVED_BYTES, bytes);

    let root = args.scratch()?;
    args.finish()?;
    let writes = call == Call::DownloadFile || (call.is_upload() && !opener.is_io());
    if writes == (target == "none") {
        return Err(
            args.reject("--target is for transfers that write a file here, and those need it")
        );
    }
    opener.start_clock()?;
    let disk = !opener.is_io() || local == "file";
    let iteration = disk
        .then(|| straumr_bench::scratch::Iteration::create(root))
        .transpose()?;
    let dir = iteration
        .as_ref()
        .map_or(Path::new("/memory"), |d| d.0.as_path());
    let (near, far) = (dir.join("local"), dir.join("remote"));
    let paths = |dir: &Path| -> Vec<PathBuf> {
        (0..names)
            .map(|n| dir.join(format!("file-{n:08}")))
            .collect()
    };
    let (local, remote) = (paths(&near), paths(&far));
    for dir in [&near, &far].into_iter().filter(|_| disk) {
        std::fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // What is read has to be there.
    if call == Call::UploadFile {
        make(&local, size)?;
    }
    if !call.is_upload() && !opener.is_io() {
        make(&remote, size)?;
    }
    let written = match call {
        Call::DownloadFile => local.clone(),
        Call::Download => Vec::new(),
        _ if opener.is_io() => Vec::new(),
        _ => remote.clone(),
    };

    if target == "existing" {
        // None of these contents is right for any transfer.
        for path in &written {
            straumr_bench::scratch::write_new(
                path,
                &vec![0; 4096.min(usize::try_from(size).map_err(say)?)],
            )
            .map_err(say)?;
        }
    }
    opener.plan.size = size;
    if call == Call::UploadFile {
        opener.plan.upload_files = names;
    }
    let work = Work {
        call,
        size,
        files,
        remote: remote
            .iter()
            .map(|path| RemotePath::new(path.as_os_str().as_encoded_bytes()))
            .collect::<Result<_, _>>()
            .map_err(say)?,
        local: local
            .iter()
            .map(LocalPath::resolve)
            .collect::<Result<_, _>>()
            .map_err(say)?,
        fresh: target == "new",
        written,
    };

    opener.plan.targets = work.remote.clone().into();
    let (server, measured) = match opener.driver {
        Driver::Blocking => {
            let (sftp, server) = opener.blocking()?;
            let measured = blocking::run(sftp, &opener, &work, report, setup)?;
            (server, measured)
        }
        Driver::Tokio => runtime()?.block_on(async {
            let (sftp, server) = opener.tokio().await?;
            let measured = tokio::run(sftp, &opener, &work, report, setup).await?;
            Ok::<_, Failure>((server, measured))
        })?,
    };
    if let Some(server) = server {
        let served = server.join()?;
        served.put(report);
        let commits = u64::from(work.call == Call::UploadAtomic) * files;
        for (what, count, wanted) in [
            (
                "uploads",
                served.write_opens,
                u64::from(work.call.is_upload()) * files,
            ),
            ("opens", served.count(kinds::OPEN), files),
            ("closes", served.count(kinds::CLOSE), files),
            ("renames", served.renames, commits),
            ("exclusive opens", served.exclusive, commits),
        ] {
            if count != wanted {
                return Err(format!("the server counted {count} {what}, not {wanted}").into());
            }
        }
        let (moved, idle) = if work.call.is_upload() {
            (served.written_bytes, served.read_bytes)
        } else {
            (served.read_bytes, served.written_bytes)
        };
        if (moved, idle) != (size * files, 0) {
            return Err(format!("the server moved {moved} bytes, and {idle} the other way").into());
        }
    }
    opener.put_clock(report);
    check_written(&work)?;
    let finished = measured.finish(report);
    Ok(finished)
}

/// Writes each file with the contents of its number.
fn make(paths: &[PathBuf], size: u64) -> Outcome {
    for (n, path) in paths.iter().enumerate() {
        let mut source = Memory::new(n as u64, size);
        let mut file = std::fs::File::create_new(path).map_err(say)?;
        io::copy(&mut source, &mut file).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// What the last transfer under each name left.
fn check_written(work: &Work) -> Outcome {
    let names = work.names();
    for (name, path) in work.written.iter().enumerate() {
        let name = name as u64;
        let last = name + (work.files - 1 - name) / names * names;
        let number = work.source(last);
        let mut file = std::fs::File::open(path).map_err(say)?;
        let mut data = vec![0; MAX_PACKET];
        let mut at = 0;
        loop {
            let count = file.read(&mut data).map_err(say)?;
            if count == 0 {
                break;
            }
            if data[..count] != *contents(number, at, count) {
                let path = path.display();
                return Err(format!("{path} does not hold what was sent last").into());
            }
            at += count as u64;
        }
        if at != work.size {
            return Err(format!("{} has {at} bytes", path.display()).into());
        }
    }
    // A temporary file that stayed.
    if let Some(dir) = work.written.first().and_then(|path| path.parent()) {
        let found = std::fs::read_dir(dir).map_err(say)?.count();
        if found != work.written.len() {
            return Err(format!("{found} files in {}", dir.display()).into());
        }
    }
    Ok(())
}

/// A file in memory, as a source that ends after its size, or as a sink that
/// keeps nothing and looks whether the ends of what it is given are right.
pub(super) struct Memory {
    file: u64,
    at: u64,
    size: u64,
}

impl Memory {
    pub(super) fn new(file: u64, size: u64) -> Self {
        Self { file, at: 0, size }
    }

    pub(super) fn position(&self) -> u64 {
        self.at
    }

    fn next(&mut self, room: usize) -> &'static [u8] {
        let left = usize::try_from(self.size - self.at).unwrap_or(usize::MAX);
        let part = contents(self.file, self.at, room.min(left).min(MAX_PACKET));
        self.at += part.len() as u64;
        part
    }

    fn accept(&mut self, data: &[u8]) -> io::Result<usize> {
        let data = &data[..data.len().min(MAX_PACKET)];
        let end = data.len().min(8);
        let tail = (data.len() - end) as u64;
        if data[..end] != *contents(self.file, self.at, end)
            || data[data.len() - end..] != *contents(self.file, self.at + tail, end)
        {
            return Err(io::Error::other("the contents are wrong"));
        }
        self.at += data.len() as u64;
        Ok(data.len())
    }
}

impl Read for Memory {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let part = self.next(buf.len());
        buf[..part.len()].copy_from_slice(part);
        Ok(part.len())
    }
}

impl Write for Memory {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.accept(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for Memory {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let part = self.next(buf.remaining());
        buf.put_slice(part);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Memory {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.accept(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The same loop for both drivers, as the crate writes their methods: `$async`
/// and `$wait` are `async` and `.await`, or nothing.
macro_rules! transfers {
    ($sftp:ty, [$($async:tt)?], [$($wait:tt)*]) => {
        use super::*;

        pub(super) $($async)? fn run(
            mut sftp: $sftp,
            opener: &Opener,
            work: &Work,
            report: &mut Report,
            setup: straumr_bench::window::Setup,
        ) -> Result<straumr_bench::window::Closed,Failure> {
            let limits = sftp.transfer_limits();
            let upload = UploadOptions::default();
            let download = DownloadOptions::default();
            let measuring = setup.open();
            for n in 0..work.files {
                let name = usize::try_from(n % work.names()).map_err(say)?;
                let remote = &work.remote[name];
                work.make_room(n, name)?;
                let mut memory = Memory::new(work.source(n), work.size);
                let moved = match work.call {
                    Call::Upload => sftp.upload(remote, &mut memory) $($wait)*,
                    Call::UploadAtomic => {
                        sftp.upload_atomic(remote, &mut memory, &upload) $($wait)*
                    }
                    Call::UploadFile => {
                        let mut checkpoint = UploadCheckpoint::default();
                        sftp.upload_file(&work.local[name], remote, &upload, &mut checkpoint)
                            $($wait)*
                    }
                    Call::Download => sftp.download(remote, &mut memory) $($wait)*,
                    Call::DownloadFile => {
                        let mut checkpoint = DownloadCheckpoint::default();
                        sftp.download_file(remote, &work.local[name], &download, &mut checkpoint)
                            $($wait)*
                    }
                };
                let moved = moved.map_err(|e| format!("transfer {n}: {e}"))?.end;
                if moved.get() != work.size {
                    return Err(format!("transfer {n} moved {moved} bytes").into());
                }
            }
            let measured=measuring.close();
            put_live(opener, report)?;
            report.measure(field::READ_CHUNK, limits.read_bytes.get());
            report.measure(field::WRITE_CHUNK, limits.write_bytes.get());
            report.measure(field::WINDOW, limits.requests.get());
            sftp.close() $($wait)* .map_err(say)?;
            Ok(measured)
        }
    };
}

mod blocking {
    transfers!(straumr_sftp::Sftp, [], []);
}

mod tokio {
    transfers!(straumr_sftp::tokio::Sftp, [async], [.await]);
}
