//! Options and results of the operations.

use std::fmt;
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::{Duration, Instant};

use crate::RemotePath;
use crate::error::{Error, Result, sanitize_line};
use crate::wire::{Attrs, Handle, Mode};

/// A session timeout, positive and at most one day. Construction does not
/// sample the clock. Drivers check deadline arithmetic at connection time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimeout(Duration);

impl SessionTimeout {
    /// Validate a configured duration.
    pub fn new(duration: Duration) -> Result<Self> {
        validate_timeout(duration)?;
        Ok(Self(duration))
    }

    /// The duration to apply to this phase.
    pub fn get(self) -> Duration {
        self.0
    }
}

/// Limits that hold for a whole session.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Monotonic time used for connection and I/O deadlines.
    pub clock: fn() -> Instant,
    /// Time allowed from the call until the session can be used. It covers
    /// the network connection, the key exchange and the login. Starting the
    /// process counts too but cannot be interrupted. Must be positive and at
    /// most one day.
    pub connect_timeout: SessionTimeout,
    /// How long to wait without progress. Progress is a complete reply, or
    /// output accepted by the transport; a server that sends a reply one byte
    /// at a time makes none. Time spent in a local source or sink is free.
    pub idle_timeout: SessionTimeout,
    /// Time allowed to flush output and wait for the peer during close.
    pub shutdown_timeout: SessionTimeout,
    /// Time allowed to collect process status and stderr after a pipe closes.
    pub last_words_timeout: SessionTimeout,
    /// Bytes per read and write request.
    /// The server's own limits can lower it.
    pub chunk_size: NonZeroU32,
    /// Limit on in-flight reads or writes per transfer.
    pub window: NonZeroUsize,
    /// How many entries one directory listing may have. A fixed limit on its
    /// memory holds as well.
    pub max_entries: usize,
}

impl SessionOptions {
    pub(crate) fn startup_deadline(&self, started: Instant) -> Result<Instant> {
        deadline(started, self.idle_timeout)?;
        deadline(started, self.shutdown_timeout)?;
        deadline(started, self.last_words_timeout)?;
        deadline(started, self.connect_timeout)
    }
}

impl PartialEq for SessionOptions {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::fn_addr_eq(self.clock, other.clock)
            && self.connect_timeout == other.connect_timeout
            && self.idle_timeout == other.idle_timeout
            && self.shutdown_timeout == other.shutdown_timeout
            && self.last_words_timeout == other.last_words_timeout
            && self.chunk_size == other.chunk_size
            && self.window == other.window
            && self.max_entries == other.max_entries
    }
}

impl Eq for SessionOptions {}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            clock: Instant::now,
            connect_timeout: SessionTimeout(Duration::from_secs(30)),
            idle_timeout: SessionTimeout(Duration::from_secs(60)),
            shutdown_timeout: SessionTimeout(Duration::from_secs(60)),
            last_words_timeout: SessionTimeout(Duration::from_secs(2)),
            chunk_size: NonZeroU32::new(DEFAULT_CHUNK).unwrap(),
            window: NonZeroUsize::new(DEFAULT_WINDOW).unwrap(),
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// How [`download_with`](crate::Sftp::download_with) decides where the file
/// ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Length {
    /// At the size the file has when it is opened. Falls back to
    /// [`Length::UntilEof`] if the server does not state a size.
    #[default]
    Stat,
    /// Where the server reports the end. For files whose stated size means
    /// nothing, such as those in `/proc`.
    UntilEof,
}

/// Options for a download.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Where the file ends.
    pub length: Length,
    /// Fail if the file is larger than this, counted from its first byte.
    pub max_size: Option<u64>,
    /// Accept a file whose size or modification time changes during the
    /// transfer. Otherwise that is [`Error::Changed`]. Files read with
    /// [`Length::UntilEof`] are never checked.
    pub allow_changes: bool,
}

/// Options for an upload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadOptions {
    /// Permission bits for the file. Without this the server decides.
    pub mode: Option<Mode>,
    /// Fail if the file exists.
    pub exclusive: bool,
    /// Ask the server to flush the file to storage before it is closed. Fails
    /// with [`Error::Unsupported`] if the server cannot. This does not flush
    /// the directory that holds the name.
    pub fsync: bool,
}

/// How far a download has come.
///
/// Keep it to resume: give the same value again, with the sink positioned at
/// `offset`. It is advanced as the sink accepts bytes, so it stays right when
/// an operation times out or its future is dropped.
///
/// Resuming is refused if the remote size or modification time differ. That
/// catches most changes but proves nothing: modification times count whole
/// seconds and can be set. The caller must know that the remote file, on the
/// same server and account, is the same version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadCheckpoint {
    /// The remote path. Unset until the first attempt.
    pub path: Option<RemotePath>,
    /// Bytes delivered to the sink.
    pub offset: u64,
    /// The size of the remote file when it was opened.
    pub size: Option<u64>,
    /// The modification time when the file was opened, in Unix epoch seconds.
    pub mtime: Option<u32>,
}

/// How far an upload has come.
///
/// `offset` covers only an unbroken run of writes that the server has
/// acknowledged. Acknowledged does not mean stored durably.
///
/// Keep it to resume: give the same value again, with the source positioned
/// at `offset`. The remote file is first cut back to `offset`. The caller must
/// know that the source is unchanged, that nobody else writes the remote file,
/// and, after a lost connection, that the server is done with the old one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadCheckpoint {
    /// The remote path. Unset until the first attempt.
    pub path: Option<RemotePath>,
    /// Bytes the server has acknowledged.
    pub offset: u64,
    /// Whether the server has opened the file for this upload. An exclusive
    /// upload that was cut short then continues in the file it made. If it was
    /// cut short before the server's answer to the open, this stays false and
    /// the file may exist; another attempt then fails.
    pub created: bool,
}

/// What is known about the target of an atomic upload that did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    /// The target has the new contents.
    Published,
    /// The target was not touched.
    NotPublished,
    /// The connection ended before the server answered the rename.
    Unknown,
}

/// What is known about a temporary file left by an atomic upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leftover {
    /// There is none.
    None,
    /// The server kept it: it refused to remove it, or could not be asked.
    Present,
    /// It may or may not exist.
    Unknown,
}

/// The record of an atomic upload that failed or whose future was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterruptedUpload {
    /// The path that was to be replaced.
    pub path: RemotePath,
    /// The temporary name next to it.
    pub temporary: RemotePath,
    /// The state of `path`.
    pub publication: Publication,
    /// The state of `temporary`.
    pub leftover: Leftover,
}

/// A name from a directory listing: never empty, never `.` or `..`, and
/// without a slash or a NUL byte.
///
/// That makes it safe to append to a remote directory. It may still hold any
/// other byte, so use [`RemoteName::as_local`] before making a local file.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteName(Vec<u8>);

impl RemoteName {
    /// Check a name sent by a server.
    pub(crate) fn new(name: Vec<u8>) -> Result<Self> {
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(Error::UnsafeName(sanitize_line(&name)));
        }
        Ok(Self(name))
    }

    /// The bytes of the name.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The name as text, if it is UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// The name, if it can be one local file name on Unix and on Windows: text
    /// without separators, drive or stream syntax, control characters or
    /// device names. A local file of that name may still exist, and may be a
    /// link that leads elsewhere.
    pub fn as_local(&self) -> Option<&str> {
        let name = self.to_str()?;
        let forbidden = |c: char| c.is_control() || r#"<>:"/\|?*"#.contains(c);
        if name.contains(forbidden) || name.ends_with(['.', ' ']) {
            return None;
        }
        let stem = name.split('.').next().unwrap_or(name).trim_end();
        let stem = stem.to_uppercase();
        let numbered = ["COM", "LPT"].iter().any(|device| {
            stem.strip_prefix(device).is_some_and(|rest| {
                matches!(
                    rest,
                    "0" | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "9"
                        | "\u{b9}"
                        | "\u{b2}"
                        | "\u{b3}"
                )
            })
        });
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        );
        (!numbered && !device).then_some(name)
    }
}

impl AsRef<[u8]> for RemoteName {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&sanitize_line(&self.0))
    }
}

impl fmt::Debug for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(&self.0))
    }
}

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's name.
    pub name: RemoteName,
    /// Its attributes, without following a symbolic link.
    pub attrs: Attrs,
}

/// An open remote file. It belongs to the session that opened it.
///
/// Use `close_file` to receive the server's close status. Dropping the file
/// schedules a best-effort close on the owning session's next operation.
#[derive(Debug)]
#[must_use = "dropping this file schedules it for cleanup"]
pub struct RemoteFile {
    pub(crate) handle: Handle,
    pub(crate) dropped_files: Option<std::sync::Weak<std::sync::Mutex<Vec<Handle>>>>,
    pub(crate) path: RemotePath,
}

impl Drop for RemoteFile {
    fn drop(&mut self) {
        if let Some(queue) = self
            .dropped_files
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(self.handle.clone());
        }
    }
}

pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(86_400);

pub(crate) fn validate_timeout(timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(Error::InvalidConfig(
            "timeouts must be positive and at most one day".into(),
        ));
    }
    Ok(())
}

pub(crate) fn deadline(start: Instant, timeout: crate::SessionTimeout) -> Result<Instant> {
    checked_deadline(start, timeout.get())
        .ok_or_else(|| Error::InvalidConfig("the deadline cannot be represented".into()))
}

pub(crate) fn checked_deadline(start: Instant, timeout: Duration) -> Option<Instant> {
    start.checked_add(timeout)
}

pub(crate) const DEFAULT_CHUNK: u32 = 32 * 1024;
const DEFAULT_WINDOW: usize = 64;
const DEFAULT_MAX_ENTRIES: usize = 1_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_limits_are_checked_independently_of_connection_start() {
        let tick = Duration::from_nanos(1);
        let day = Duration::from_secs(86_400);
        for valid in [tick, day] {
            assert_eq!(SessionTimeout::new(valid).unwrap().get(), valid);
        }
        for invalid in [Duration::ZERO, day + tick, Duration::MAX] {
            assert!(matches!(
                SessionTimeout::new(invalid),
                Err(Error::InvalidConfig(_))
            ));
        }
        let options = SessionOptions {
            connect_timeout: SessionTimeout::new(day).unwrap(),
            ..SessionOptions::default()
        };
        let start = Instant::now();
        for now in [start, start + tick] {
            assert_eq!(options.startup_deadline(now).unwrap(), now + day);
        }
    }

    #[test]
    fn every_deadline_must_fit_at_connection_start() {
        // Find a clock value within one second of the platform limit.
        let now = Instant::now();
        let mut last = now;
        for bit in (0..64).rev() {
            if let Some(later) = last.checked_add(Duration::from_secs(1 << bit)) {
                last = later;
            }
        }
        let start = last - Duration::from_secs(2);
        let short = SessionTimeout::new(Duration::from_secs(1)).unwrap();
        let long = SessionTimeout::new(Duration::from_secs(3)).unwrap();
        let options = SessionOptions {
            idle_timeout: short,
            shutdown_timeout: short,
            last_words_timeout: short,
            connect_timeout: short,
            ..SessionOptions::default()
        };
        assert!(options.startup_deadline(start).is_ok());
        for late in [
            SessionOptions {
                idle_timeout: long,
                ..options
            },
            SessionOptions {
                shutdown_timeout: long,
                ..options
            },
            SessionOptions {
                last_words_timeout: long,
                ..options
            },
            SessionOptions {
                connect_timeout: long,
                ..options
            },
        ] {
            assert!(late.startup_deadline(now).is_ok());
            assert!(matches!(
                late.startup_deadline(start),
                Err(Error::InvalidConfig(_))
            ));
        }
    }
}
