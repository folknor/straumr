//! `SSLKEYLOGFILE`-format key-material sink for TLS.
//!
//! Wireshark, NSS, curl and friends use a de-facto file format known as
//! `SSLKEYLOGFILE` to dump the per-handshake secrets needed to decrypt a
//! captured TLS trace offline. The format is one line per secret:
//!
//! ```text
//! <LABEL> <client_random_hex> <secret_hex>
//! ```
//!
//! [`KeyLog`] is the trait every TLS engine in this crate calls into
//! when it derives a logged secret. The sink is registered once, on the
//! [`super::ClientConfig`] or [`super::ServerConfig`], and the engine invokes
//! [`KeyLog::log`] right after each derivation. When no sink is registered
//! (the default), nothing is logged and the engine fast-paths the
//! [`Option::is_some`] check.
//!
//! Labels emitted by this crate are the NSS / Wireshark / curl canon:
//!
//! | label | scope |
//! |---|---|
//! | `CLIENT_RANDOM` | TLS 1.2: the 48-byte master secret |
//! | `CLIENT_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 |
//! | `SERVER_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 |
//! | `CLIENT_TRAFFIC_SECRET_0` | TLS 1.3 application secret |
//! | `SERVER_TRAFFIC_SECRET_0` | TLS 1.3 application secret |
//! | `EXPORTER_SECRET` | TLS 1.3 exporter master secret |
//!
//! The convenience implementation [`WriterKeyLog`] wraps any
//! `std::io::Write` (a dedicated private file or a test buffer) behind a
//! `Mutex` so it can be shared across connections from one configuration.
//!
//! ```no_run
//! use std::path::Path;
//! use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust, KeyLogMode, file_keylog};
//!
//! fn logged(trust: Trust, private_dir: &Path) -> Result<ClientConfig, Box<dyn std::error::Error>> {
//!     let sink = file_keylog(&private_dir.join("keys.log"), KeyLogMode::CreateNew, 1 << 20)?;
//!     Ok(ClientConfig::builder(ClientPolicy::public(), trust).key_log(sink).build()?)
//! }
//! ```

use super::limits::{KEY_LOG_BATCH_EXTRA, KEY_LOG_RETRIES};
use crate::model::{KeyLogEnd, KeyLogFailure};
use alloc::sync::Arc;
use straumr_base::ids::KeyLogId;

#[cfg(windows)]
mod windows;

/// Sink for handshake secrets in NSS `SSLKEYLOGFILE` format.
///
/// Implementations are called from the handshake state machine and must be
/// cheap: don't block on the network, don't take a slow lock. A
/// `Mutex<impl Write>` is fine.
///
/// `Send + Sync` because the same configuration (and therefore the same
/// `Arc<dyn KeyLog>`) can back multiple concurrent connections.
pub trait KeyLog: Send + Sync {
    /// Record one borrowed secret. Do not retain copies beyond their intended use.
    fn log(&self, record: KeyLogRecord<'_>);
}

/// A borrowed NSS record. Only the handshake constructs these views.
pub struct KeyLogRecord<'a> {
    random: &'a [u8; 32],
    value: Logged<'a>,
}

use crate::locks::KeyLogLock;

use super::crypto::{ApplicationSecrets, ExporterSecret, HandshakeSecrets, TrafficSecret};

enum Logged<'a> {
    Master(&'a [u8; 48]),
    ClientHandshake(&'a TrafficSecret),
    ServerHandshake(&'a TrafficSecret),
    ClientApplication(&'a TrafficSecret),
    ServerApplication(&'a TrafficSecret),
    Exporter(&'a ExporterSecret),
}

impl<'a> KeyLogRecord<'a> {
    /// Canonical NSS label.
    pub fn label(&self) -> &'static str {
        match self.value {
            Logged::Master(_) => "CLIENT_RANDOM",
            Logged::ClientHandshake(_) => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            Logged::ServerHandshake(_) => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            Logged::ClientApplication(_) => "CLIENT_TRAFFIC_SECRET_0",
            Logged::ServerApplication(_) => "SERVER_TRAFFIC_SECRET_0",
            Logged::Exporter(_) => "EXPORTER_SECRET",
        }
    }
    /// Random from the ClientHello.
    pub fn client_random(&self) -> &'a [u8; 32] {
        self.random
    }
    /// Raw secret bytes.
    pub fn secret(&self) -> &'a [u8] {
        match self.value {
            Logged::Master(s) => s,
            Logged::ClientHandshake(s)
            | Logged::ServerHandshake(s)
            | Logged::ClientApplication(s)
            | Logged::ServerApplication(s) => s.as_slice(),
            Logged::Exporter(s) => s.as_slice(),
        }
    }
}

impl dyn KeyLog {
    pub(crate) fn log_master_secret(
        &self,
        random: &crate::tls::codec::ClientRandom,
        master: &crate::tls::crypto::MasterSecret,
    ) {
        self.tell(random, Logged::Master(master.bytes()));
    }

    /// The sink is the application's, and its marks are none of the stream that shakes hands.
    fn tell(&self, random: &crate::tls::codec::ClientRandom, value: Logged<'_>) {
        straumr_base::ambient::foreign(|| {
            self.log(KeyLogRecord {
                random: &random.0,
                value,
            });
        });
    }

    pub(crate) fn log_handshake_secrets(
        &self,
        random: &crate::tls::codec::ClientRandom,
        secrets: &HandshakeSecrets,
    ) {
        for value in [
            Logged::ClientHandshake(&secrets.client),
            Logged::ServerHandshake(&secrets.server),
        ] {
            self.tell(random, value);
        }
    }

    pub(crate) fn log_application_secrets(
        &self,
        random: &crate::tls::codec::ClientRandom,
        secrets: &ApplicationSecrets,
    ) {
        for value in [
            Logged::ClientApplication(&secrets.client),
            Logged::ServerApplication(&secrets.server),
            Logged::Exporter(&secrets.exporter),
        ] {
            self.tell(random, value);
        }
    }
}

/// A [`KeyLog`] that writes one `SSLKEYLOGFILE` line per call to any
/// `std::io::Write`. The first caller writes synchronously, outside the
/// lock. While it drains, up to 64 more lines can join that batch in FIFO
/// order. Further calls count as dropped, even if the writer is reentering
/// on every line. An unwinding writer stops the sink and discards the batch.
/// There is no background worker. The draining call holds the sink alive.
/// I/O failures produce a `TlsKeyLogFailed` diagnostic when the errors change.
/// Exhaustion and unwinding each produce one final diagnostic.
pub struct WriterKeyLog<W: std::io::Write + Send> {
    /// Only the bookkeeping is locked, never the writer's code.
    writer: KeyLogLock<Output<W>>,
}

/// Snapshot of one writer, with no destination or secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyLogStatus {
    pub sink: KeyLogId,
    pub remaining: Option<u64>,
    pub written: u64,
    pub dropped: u64,
    /// Absent before the first attempt or after success. An end is permanent.
    pub failure: Option<KeyLogFailure>,
}

fn report_failure(sink: KeyLogId, failure: KeyLogFailure) {
    straumr_diagnostics::report!(crate::telemetry::Event::TlsKeyLogFailed { sink, failure });
}

type Line = straumr_base::wipe::Zeroizing<alloc::string::String>;

pub(crate) struct Output<W> {
    sink: Option<W>,
    status: KeyLogStatus,
    partial: bool,
    pending: alloc::collections::VecDeque<Line>,
    admitted: usize,
}

impl<W> Output<W> {
    fn stop(&mut self, end: KeyLogEnd, in_flight: bool) -> (KeyLogId, KeyLogFailure) {
        let failure = KeyLogFailure::Ended(end);
        self.status.failure = Some(failure);
        self.status.dropped = self
            .status
            .dropped
            .saturating_add(self.pending.len() as u64 + u64::from(in_flight));
        self.pending.clear();
        (self.status.sink, failure)
    }
}

/// An unwind while the writer is out leaves no reliable record boundary.
/// Stop permanently and wipe any outstanding lines.
struct Batch<'a, W> {
    shared: &'a KeyLogLock<Output<W>>,
    phase: Phase,
}

enum Phase {
    Writing,
    // The failed line already counts as dropped if the observer unwinds.
    Reporting,
    Done,
}

impl<W> Drop for Batch<'_, W> {
    fn drop(&mut self) {
        if !matches!(self.phase, Phase::Done) {
            let in_flight = matches!(self.phase, Phase::Writing);
            let (sink, failure) = self.shared.lock().stop(KeyLogEnd::Unwound, in_flight);
            // An observer may itself panic. Preserve the original unwind.
            straumr_base::panics::contain(|| report_failure(sink, failure));
        }
    }
}

fn write_line(
    sink: &mut impl std::io::Write,
    mut line: &[u8],
    partial: &mut bool,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let mut retries = KEY_LOG_RETRIES;
    // Finish any fragment first. The separator shares the line's retry limit.
    let mut separator = *partial;
    while !line.is_empty() {
        let bytes = if separator { &b"\n"[..] } else { line };
        match sink.write(bytes) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(_) if separator => {
                separator = false;
                *partial = false;
            }
            Ok(n) => {
                line = &line[n..];
                *partial = !line.is_empty();
            }
            Err(error) if error.kind() == ErrorKind::Interrupted && retries > 0 => retries -= 1,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
impl<W> Output<W> {
    pub(crate) fn sink(&self) -> &W {
        self.sink.as_ref().unwrap()
    }
}

impl<W: std::io::Write + Send> WriterKeyLog<W> {
    /// Share a writer across connections without a byte allowance.
    pub fn new(w: W) -> Self {
        Self::with_allowance(w, None)
    }

    /// Reserve whole lines before writing. A failed attempt consumes its
    /// reservation. Stop permanently when the next line would exceed the limit.
    pub fn bounded(w: W, allowance: u64) -> Self {
        Self::with_allowance(w, Some(allowance))
    }

    /// Snapshot of the most recent attempt and cumulative line counts.
    pub fn status(&self) -> KeyLogStatus {
        self.writer.lock().status
    }

    fn with_allowance(w: W, remaining: Option<u64>) -> Self {
        Self {
            writer: KeyLogLock::new(Output {
                sink: Some(w),
                admitted: 0,
                pending: alloc::collections::VecDeque::new(),
                status: KeyLogStatus {
                    sink: KeyLogId::next(),
                    remaining,
                    written: 0,
                    dropped: 0,
                    failure: None,
                },
                partial: false,
            }),
        }
    }
}

#[cfg(test)]
impl<W: std::io::Write + Send> WriterKeyLog<W> {
    /// The inner writer, to look at the key material that it was given.
    pub(crate) fn writer_lock_for_test(&self) -> straumr_base::RankedGuard<'_, Output<W>> {
        self.writer.lock()
    }
}

impl<W: std::io::Write + Send> KeyLog for WriterKeyLog<W> {
    fn log(&self, record: KeyLogRecord<'_>) {
        let mut line = keylog_line(record.label(), record.client_random(), record.secret());
        let mut out = self.writer.lock();
        if matches!(out.status.failure, Some(KeyLogFailure::Ended(_)))
            || out.admitted == KEY_LOG_BATCH_EXTRA
        {
            out.status.dropped = out.status.dropped.saturating_add(1);
            return;
        }
        let Some(mut sink) = out.sink.take() else {
            out.admitted += 1;
            out.pending.push_back(line);
            return;
        };
        let mut batch = Batch {
            shared: &self.writer,
            phase: Phase::Writing,
        };
        loop {
            let mut partial = out.partial;
            let required = line.len() as u64 + u64::from(partial);
            if let Some(left) = out.status.remaining {
                let Some(remaining) = left.checked_sub(required) else {
                    out.sink = Some(sink);
                    let (id, failure) = out.stop(KeyLogEnd::Exhausted, true);
                    batch.phase = Phase::Done;
                    drop(out);
                    report_failure(id, failure);
                    return;
                };
                out.status.remaining = Some(remaining);
            }
            drop(out);
            // The errors are the writer's as well, and so is their drop.
            let (write, flush) = straumr_base::ambient::foreign(|| {
                let write = write_line(&mut sink, line.as_bytes(), &mut partial);
                let write = write.err().map(|e| e.kind());
                (write, sink.flush().err().map(|e| e.kind()))
            });
            drop(line);
            out = self.writer.lock();
            out.partial = partial;
            let status = &mut out.status;
            let failure = match (write, flush) {
                (None, None) => None,
                (Some(error), None) => Some(KeyLogFailure::Write(error)),
                (None, Some(error)) => Some(KeyLogFailure::Flush(error)),
                (Some(write), Some(flush)) => Some(KeyLogFailure::Both { write, flush }),
            };
            let changed = status.failure != failure;
            status.failure = failure;
            if let Some(failure) = failure {
                status.dropped = status.dropped.saturating_add(1);
                if changed {
                    let id = status.sink;
                    batch.phase = Phase::Reporting;
                    drop(out);
                    report_failure(id, failure);
                    out = self.writer.lock();
                    batch.phase = Phase::Writing;
                }
            } else {
                status.written = status.written.saturating_add(1);
            }
            let Some(next) = out.pending.pop_front() else {
                out.sink = Some(sink);
                out.admitted = 0;
                batch.phase = Phase::Done;
                return;
            };
            line = next;
        }
    }
}

/// How the destination is opened. Both modes check the open handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLogMode {
    /// Fail if the destination already exists.
    CreateNew,
    /// Require an existing file.
    Append,
}

/// Path-free policy failure carried by [`std::io::Error::get_ref`].
/// Failures of system calls retain their native error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLogRefusal {
    SymbolicLink,
    FileKind,
    ChangedEntry,
    Owner,
    LinkCount,
    Mode,
    UnsupportedPlatform,
    PermissionsUnsupported,
    AccessList,
    Stream,
    Device,
    Nul,
}

impl core::fmt::Display for KeyLogRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::SymbolicLink => "key log path is a symbolic link",
            Self::FileKind => "key log requires a regular file",
            Self::ChangedEntry => "key log path no longer names the opened file directly",
            Self::Owner => "key log belongs to another user",
            Self::LinkCount => "key log requires exactly one hard link",
            Self::Mode => "key log did not take owner-only read and write permissions",
            Self::UnsupportedPlatform => "this system cannot enforce a private key log file",
            Self::PermissionsUnsupported => "key log volume lacks persistent permissions",
            Self::AccessList => "key log access is not limited to its owner",
            Self::Stream => "key log path does not name a plain file",
            Self::Device => "key log path names a device",
            Self::Nul => "key log path contains a NUL",
        })
    }
}
impl std::error::Error for KeyLogRefusal
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for KeyLogRefusal {}

/// Creates the file `path`, or appends to it, as a [`WriterKeyLog`] ready to register as the
/// `key_log` of a configuration. Whoever reads the file can read the traffic, so its
/// permissions have to be for the effective user alone, and it is refused where that cannot be had.
///
/// `path` itself may not be a symbolic link, and has to be a regular file. A new file has its
/// permissions from its first moment. A file that is there already must
/// belong to the user too, since its owner can always let others in, and have no other hard
/// link. Then the systems differ:
///
/// - On Unix a new file has the mode `0o600`, and one that was there gets it. The owner is
///   compared with the effective user ID, so one that was there is refused if the file system
///   reports another owner for the files of this user. One that refuses the mode makes this fail.
///   A mode does not take back what others have open already, nor does it overrule an access control
///   list of macOS, which a new file can take over from its directory. Neither is looked for.
/// - On Windows a new file has a list of permissions that gives something to the user alone and
///   takes nothing over from the directory. One that was there has to have such a list, as a file
///   has that this function made. Any other is refused and left as it was: delete it, or name a
///   new one. The user is the one that the thread impersonates, if it does. Volumes without permissions, such as FAT, are refused. So is a path to a stream of
///   a file or to a device. Administrators can take ownership of any file.
/// - On other systems it fails with [`ErrorKind::Unsupported`](std::io::ErrorKind::Unsupported).
///
/// Use a private directory controlled by the application. A failed check after opening
/// can leave an empty new file or changed Unix permissions. No file is removed on failure.
/// Share one returned Arc per destination. Concurrent opens for writing
/// through this function fail. Unix locks are advisory, so other programs
/// must cooperate or use separate files. Append requires read access and
/// charges a separating newline if the previous line was incomplete.
///
/// For a file of your own making, on any system, there is [`WriterKeyLog::new`], which checks
/// nothing. The allowance bounds new bytes reserved by this sink, including failed attempts.
/// Existing bytes are excluded. Rotation and retention belong to the caller.
pub fn file_keylog(
    path: &std::path::Path,
    mode: KeyLogMode,
    allowance: u64,
) -> std::io::Result<Arc<WriterKeyLog<std::fs::File>>> {
    // Give a clearer error before the system refuses the link that was opened.
    #[cfg(any(unix, windows))]
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(KeyLogRefusal::SymbolicLink));
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut file = open_private(path, mode)?;
    // Windows denies write sharing at open. Unix locks are advisory.
    #[cfg(unix)]
    file.try_lock()?;
    let partial = if file.metadata()?.len() == 0 {
        false
    } else {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        last != *b"\n"
    };
    let log = WriterKeyLog::bounded(file, allowance);
    log.writer.lock().partial = partial;
    Ok(Arc::new(log))
}

#[cfg(windows)]
use windows::open_private;

#[cfg(not(any(unix, windows)))]
fn open_private(_: &std::path::Path, _: KeyLogMode) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        KeyLogRefusal::UnsupportedPlatform,
    ))
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::open_private;
#[cfg(all(unix, test))]
use unix::{check_owner, check_private, same_entry};

/// Formats one `SSLKEYLOGFILE` line: `<label> <hex client_random> <hex
/// secret>\n`. The line carries the secret in hex, so it is built in a
/// [`Zeroizing`](straumr_base::wipe::Zeroizing) buffer reserved at its exact
/// final length up front - no reallocation leaves an unwiped partial copy
/// behind - and wiped once the writer has it.
fn keylog_line(
    label: &str,
    client_random: &[u8; 32],
    secret: &[u8],
) -> straumr_base::wipe::Zeroizing<alloc::string::String> {
    let mut line = straumr_base::wipe::Zeroizing::new(alloc::string::String::with_capacity(
        label.len() + 1 + 64 + 1 + secret.len() * 2 + 1,
    ));
    line.push_str(label);
    line.push(' ');
    append_hex(&mut line, client_random);
    line.push(' ');
    append_hex(&mut line, secret);
    line.push('\n');
    line
}

/// Appends `bytes` as lowercase hex to `out`.
fn append_hex(out: &mut alloc::string::String, bytes: &[u8]) {
    let digit = |n: u8| char::from(if n < 10 { b'0' + n } else { b'a' - 10 + n });
    for b in bytes {
        out.push(digit(b >> 4));
        out.push(digit(b & 0xf));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    #[test]
    fn named_secrets_keep_their_direction_and_client_random() {
        let sink = WriterKeyLog::new(Vec::<u8>::new());
        let log = &sink as &dyn KeyLog;
        let random = crate::tls::codec::ClientRandom([0x11; 32]);
        log.log_handshake_secrets(
            &random,
            &HandshakeSecrets {
                client: TrafficSecret::aes128([1; 32]),
                server: TrafficSecret::aes128([2; 32]),
            },
        );
        log.log_application_secrets(
            &random,
            &ApplicationSecrets {
                client: TrafficSecret::aes128([3; 32]),
                server: TrafficSecret::aes128([4; 32]),
                exporter: ExporterSecret::fixture([5; 32]),
            },
        );
        let out = sink.writer_lock_for_test();
        let mut lines = core::str::from_utf8(out.sink()).unwrap().lines();
        for (label, value) in [
            ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "01"),
            ("SERVER_HANDSHAKE_TRAFFIC_SECRET", "02"),
            ("CLIENT_TRAFFIC_SECRET_0", "03"),
            ("SERVER_TRAFFIC_SECRET_0", "04"),
            ("EXPORTER_SECRET", "05"),
        ] {
            assert!(
                lines.next().unwrap()
                    == alloc::format!("{label} {} {}", "11".repeat(32), value.repeat(32))
            );
        }
        assert!(lines.next().is_none());
    }

    #[test]
    fn writer_rearms_after_successful_write_and_flush() {
        struct Sink(bool);

        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Err(std::io::Error::other("write"));
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                if self.0 {
                    return Err(std::io::Error::other("flush"));
                }
                Ok(())
            }
        }

        let sink = WriterKeyLog::new(Sink(true));
        let id = sink.status().sink;
        let error = std::io::ErrorKind::Other;
        let both = KeyLogFailure::Both {
            write: error,
            flush: error,
        };
        let limited = WriterKeyLog::bounded(Vec::<u8>::new(), 177);
        let ((), events) = straumr_test_support::observed_as::<crate::telemetry::Event, _>(|| {
            let log = |target: &dyn KeyLog| {
                target.log(KeyLogRecord {
                    random: &[0; 32],
                    value: Logged::Master(&[0; 48]),
                });
            };
            for failed in [true, true, false, true] {
                sink.writer_lock_for_test().sink.as_mut().unwrap().0 = failed;
                log(&sink);
                assert_eq!(sink.status().failure, failed.then_some(both));
            }
            for _ in 0..3 {
                log(&limited);
            }
        });
        assert_eq!(limited.status().written, 1);
        assert_eq!(limited.status().dropped, 2);
        let exhausted = KeyLogFailure::Ended(KeyLogEnd::Exhausted);
        assert_eq!(limited.status().failure, Some(exhausted));
        assert_eq!(sink.status().dropped, 3);
        let failed = crate::telemetry::Event::TlsKeyLogFailed {
            sink: id,
            failure: both,
        };
        assert_eq!(
            events,
            [
                failed,
                failed,
                crate::telemetry::Event::TlsKeyLogFailed {
                    sink: limited.status().sink,
                    failure: exhausted,
                }
            ]
        );
    }

    #[test]
    fn writer_separates_a_partial_line_from_the_next_success() {
        struct Sink {
            bytes: Vec<u8>,
            remaining: usize,
        }

        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let n = self.remaining.min(bytes.len());
                self.bytes.extend_from_slice(&bytes[..n]);
                self.remaining -= n;
                Ok(n)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = WriterKeyLog::new(Sink {
            bytes: Vec::new(),
            remaining: 6,
        });
        for _ in 0..2 {
            sink.log(crate::tls::KeyLogRecord {
                random: &[1; 32],
                value: crate::tls::keylog::Logged::Master(&[2; 48]),
            });
            assert_eq!(
                sink.status().failure,
                Some(KeyLogFailure::Write(std::io::ErrorKind::WriteZero))
            );
        }
        sink.writer_lock_for_test().sink.as_mut().unwrap().remaining = usize::MAX;
        sink.log(crate::tls::KeyLogRecord {
            random: &[3; 32],
            value: crate::tls::keylog::Logged::Master(&[4; 48]),
        });
        let output = sink.writer_lock_for_test();
        let line = keylog_line("CLIENT_RANDOM", &[3; 32], &[4; 48]);
        assert_eq!(
            output.sink().bytes.strip_prefix(b"CLIENT\n"),
            Some(line.as_bytes())
        );
        assert!(output.status.failure.is_none());
    }

    /// An error is a value of the writer's own, and what its drop does is not
    /// known. One that logs again found the writer locked by its own thread.
    #[test]
    fn errors_of_the_writer_are_dropped_with_the_writer_free() {
        use alloc::sync::Weak;
        use core::sync::atomic::{AtomicUsize, Ordering};

        struct Sink(Weak<WriterKeyLog<Sink>>, Arc<AtomicUsize>, bool);

        #[derive(Debug)]
        struct Again(Weak<WriterKeyLog<Sink>>, Arc<AtomicUsize>);

        impl core::fmt::Display for Again {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("refused")
            }
        }

        impl core::error::Error for Again {}

        impl Drop for Again {
            fn drop(&mut self) {
                let sink = self.0.upgrade().unwrap();
                assert!(sink.writer.try_lock().is_some(), "the writer is locked");
                self.1.fetch_add(1, Ordering::Relaxed);
            }
        }

        impl Sink {
            fn refuse(&self) -> std::io::Error {
                std::io::Error::other(Again(Weak::clone(&self.0), Arc::clone(&self.1)))
            }
        }

        impl std::io::Write for Sink {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                if core::mem::take(&mut self.2) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        Again(Weak::clone(&self.0), Arc::clone(&self.1)),
                    ));
                }
                Err(self.refuse())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(self.refuse())
            }
        }

        let dropped = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new_cyclic(|own| {
            WriterKeyLog::new(Sink(Weak::clone(own), Arc::clone(&dropped), false))
        });
        for partial in [false, true] {
            {
                let mut out = sink.writer_lock_for_test();
                out.partial = partial;
                out.sink.as_mut().unwrap().2 = true;
            }
            sink.log(crate::tls::KeyLogRecord {
                random: &[0; 32],
                value: crate::tls::keylog::Logged::Master(&[0; 48]),
            });
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 6);
    }

    fn log_one(log: &dyn KeyLog) {
        log.log(KeyLogRecord {
            random: &[0; 32],
            value: Logged::Master(&[0; 48]),
        });
    }

    #[test]
    fn interruptions_cannot_occupy_the_writer_forever() {
        struct Interrupted(usize);
        impl std::io::Write for Interrupted {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                self.0 += 1;
                assert!(self.0 <= 9);
                Err(std::io::ErrorKind::Interrupted.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = WriterKeyLog::new(Interrupted(0));
        log_one(&log);
        assert_eq!(
            log.status().failure,
            Some(KeyLogFailure::Write(std::io::ErrorKind::Interrupted))
        );
        assert_eq!(log.writer_lock_for_test().sink().0, 9);
    }

    #[test]
    fn reentry_is_bounded_even_when_every_line_logs_again() {
        struct Again(alloc::sync::Weak<WriterKeyLog<Again>>);
        impl std::io::Write for Again {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let log = self.0.upgrade().unwrap();
                assert!(log.status().written <= KEY_LOG_BATCH_EXTRA as u64);
                log_one(&*log);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Arc::new_cyclic(|own| WriterKeyLog::new(Again(alloc::sync::Weak::clone(own))));
        log_one(&*log);
        assert_eq!(log.status().written, 65);
        assert_eq!(log.status().dropped, 1);
    }

    #[test]
    fn unwinding_stops_the_batch_and_discards_queued_lines() {
        struct Panics(alloc::sync::Weak<WriterKeyLog<Panics>>);
        impl std::io::Write for Panics {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                log_one(&*self.0.upgrade().unwrap());
                panic!("writer failed")
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Arc::new_cyclic(|own| WriterKeyLog::new(Panics(alloc::sync::Weak::clone(own))));
        let ((), events) = straumr_test_support::observed_as::<crate::telemetry::Event, _>(|| {
            assert!(std::panic::catch_unwind(|| log_one(&*log)).is_err());
            log_one(&*log);
        });
        let failure = KeyLogFailure::Ended(KeyLogEnd::Unwound);
        assert_eq!(log.status().failure, Some(failure));
        assert_eq!(
            events,
            [crate::telemetry::Event::TlsKeyLogFailed {
                sink: log.status().sink,
                failure,
            }]
        );
        assert_eq!(log.status().dropped, 3);
        assert!(log.writer_lock_for_test().pending.is_empty());
    }

    #[test]
    fn an_unwinding_observer_does_not_drop_the_same_line_twice() {
        struct FlushFails;
        impl std::io::Write for FlushFails {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }

        let log = Arc::new(WriterKeyLog::new(FlushFails));
        let observed = Arc::clone(&log);
        let result = straumr_test_support::observe(
            move |event| {
                if let Some(crate::telemetry::Event::TlsKeyLogFailed { sink, failure }) =
                    event.get()
                    && sink == observed.status().sink
                    && failure == KeyLogFailure::Flush(std::io::ErrorKind::BrokenPipe)
                {
                    panic!("observer failed");
                }
            },
            || std::panic::catch_unwind(|| log_one(&*log)),
        );
        assert!(result.is_err());
        assert_eq!(
            log.status().failure,
            Some(KeyLogFailure::Ended(KeyLogEnd::Unwound))
        );
        assert_eq!(log.status().dropped, 1);
    }

    #[cfg(not(any(unix, windows)))]
    #[test]
    fn private_files_require_platform_support() {
        let error = open_private(std::path::Path::new("keys"), KeyLogMode::CreateNew).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(
            error.get_ref().unwrap().downcast_ref::<KeyLogRefusal>(),
            Some(&KeyLogRefusal::UnsupportedPlatform)
        );
    }

    #[test]
    fn a_blocked_writer_accepts_only_one_bounded_batch() {
        use std::sync::mpsc;
        struct Blocked(Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>);
        impl std::io::Write for Blocked {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some((begun, resume)) = self.0.take() {
                    begun.send(()).map_err(std::io::Error::other)?;
                    resume
                        .recv_timeout(straumr_test_support::patience())
                        .map_err(std::io::Error::other)?;
                }
                Ok(bytes.len().min(3))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (begun, waiting) = mpsc::channel();
        let (resume, ready) = mpsc::channel();
        let log = WriterKeyLog::new(Blocked(Some((begun, ready))));
        std::thread::scope(|scope| {
            scope.spawn(|| log_one(&log));
            waiting
                .recv_timeout(straumr_test_support::patience())
                .unwrap();
            for _ in 0..65 {
                log_one(&log);
            }
            assert_eq!(log.status().dropped, 1);
            resume.send(()).unwrap();
        });
        assert_eq!(log.status().written, 65);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn file_keylog_has_one_writer_and_separates_an_unfinished_tail() {
        use std::io::Write;
        let scratch = straumr_test_support::Scratch::new("keylog-tail");
        let path = scratch.path().join("keys");
        let log = file_keylog(&path, KeyLogMode::CreateNew, 4096).unwrap();
        assert!(file_keylog(&path, KeyLogMode::Append, 4096).is_err());
        drop(log);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"fragment")
            .unwrap();
        let line = keylog_line("CLIENT_RANDOM", &[0; 32], &[0; 48]);
        let log = file_keylog(&path, KeyLogMode::Append, line.len() as u64).unwrap();
        log_one(&*log);
        assert_eq!(
            log.status().failure,
            Some(KeyLogFailure::Ended(KeyLogEnd::Exhausted))
        );
        drop(log);
        let log = file_keylog(&path, KeyLogMode::Append, line.len() as u64 + 1).unwrap();
        log_one(&*log);
        assert_eq!(log.status().remaining, Some(0));
        drop(log);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            [b"fragment\n".as_slice(), line.as_bytes()].concat()
        );
    }

    /// `WriterKeyLog` produces an NSS-compliant line: `<label> <hex cr> <hex
    /// secret>\n`, with lowercase hex throughout.
    #[test]
    fn writer_keylog_format() {
        let buf: Vec<u8> = Vec::new();
        let sink: Arc<WriterKeyLog<Vec<u8>>> = Arc::new(WriterKeyLog::new(buf));
        let cr: [u8; 32] = [0xab; 32];
        let secret: [u8; 48] = [0xcd; 48];
        sink.log(crate::tls::KeyLogRecord {
            random: &cr,
            value: crate::tls::keylog::Logged::Master(&secret),
        });
        // We cannot recover the `Vec<u8>` from the Mutex-wrapped sink
        // without consuming it; instead lock and inspect.
        let got = sink.writer_lock_for_test();
        let line = core::str::from_utf8(got.sink()).unwrap();
        let expected_cr = "ab".repeat(32);
        let expected_secret = "cd".repeat(48);
        let expected = alloc::format!("CLIENT_RANDOM {expected_cr} {expected_secret}\n");
        assert_eq!(line, expected.as_str());
    }

    /// The hex secret line was built in a plain `String` and freed
    /// unwiped. It is now a wipe-on-drop buffer whose up-front reservation
    /// is exact, so no reallocation copied the secret elsewhere first.
    #[test]
    fn keylog_line_is_wiped_and_never_reallocated() {
        fn wipes_on_drop<T: straumr_base::wipe::ZeroizeOnDrop>(_: &T) {}
        let line = keylog_line("CLIENT_TRAFFIC_SECRET_0", &[0x01; 32], &[0xfe; 48]);
        wipes_on_drop(&line);
        assert_eq!(line.len(), line.capacity(), "reservation must be exact");
        assert!(line.ends_with(&alloc::format!(" {}\n", "fe".repeat(48))));

        let mut line = line;
        straumr_base::wipe::Zeroize::zeroize(&mut line);
        assert!(line.is_empty());
    }

    /// `file_keylog` followed a symbolic link at the path and left a
    /// pre-existing file's permissions alone (`mode(0o600)` only governs
    /// creation). A link is now refused and an existing file is reset to
    /// owner-only.
    #[cfg(unix)]
    #[test]
    fn file_keylog_refuses_symlinks_and_tightens_existing_files() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = straumr_test_support::Scratch::new("keylog");
        let dir = scratch.path();

        // A pre-existing, group/world-readable file: opened and tightened.
        let existing = dir.join("existing.log");
        std::fs::write(&existing, b"").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sink = file_keylog(&existing, KeyLogMode::Append, 4096).unwrap();
        sink.log(crate::tls::KeyLogRecord {
            random: &[0x01; 32],
            value: crate::tls::keylog::Logged::Master(&[0x02; 48]),
        });
        drop(sink);
        let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing keylog file must be owner-only");

        // A symlink to it: refused, and nothing written through it.
        let before = std::fs::read(&existing).unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&existing, &link).unwrap();
        let err = file_keylog(&link, KeyLogMode::Append, 4096).err().unwrap();
        assert_eq!(
            err.get_ref().unwrap().downcast_ref::<KeyLogRefusal>(),
            Some(&KeyLogRefusal::SymbolicLink)
        );
        assert_eq!(std::fs::read(&existing).unwrap(), before);

        // A dangling symlink is refused too (it must not be created through).
        let dangling = dir.join("dangling.log");
        std::os::unix::fs::symlink(dir.join("nowhere.log"), &dangling).unwrap();
        assert!(file_keylog(&dangling, KeyLogMode::Append, 4096).is_err());
        assert!(!dir.join("nowhere.log").exists());

        // A directory is not a regular file.
        assert!(file_keylog(dir, KeyLogMode::Append, 4096).is_err());

        // A second hard link to an existing file: refused, mode untouched.
        let linked = dir.join("linked.log");
        std::fs::write(&linked, b"").unwrap();
        std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&linked, dir.join("second-name.log")).unwrap();
        assert!(
            file_keylog(&linked, KeyLogMode::Append, 4096).is_err(),
            "hard-linked file refused"
        );
        let mode = std::fs::metadata(&linked).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "a refused file must be left as it was");
        assert!(std::fs::read(&linked).unwrap().is_empty());

        // A file the call creates itself: owner-only, and reopened fine.
        let fresh = dir.join("fresh.log");
        assert!(file_keylog(&fresh, KeyLogMode::Append, 4096).is_err());
        let sink = file_keylog(&fresh, KeyLogMode::CreateNew, 4096).unwrap();
        assert!(file_keylog(&fresh, KeyLogMode::CreateNew, 4096).is_err());
        sink.log(crate::tls::KeyLogRecord {
            random: &[0x01; 32],
            value: crate::tls::keylog::Logged::Master(&[0x02; 48]),
        });
        drop(sink);
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let len = std::fs::metadata(&fresh).unwrap().len();
        let sink = file_keylog(&fresh, KeyLogMode::Append, 4096).unwrap();
        sink.log(crate::tls::KeyLogRecord {
            random: &[0x01; 32],
            value: crate::tls::keylog::Logged::Master(&[0x02; 48]),
        });
        drop(sink);
        assert_eq!(std::fs::metadata(&fresh).unwrap().len(), 2 * len, "appends");
    }

    /// Exercise the readback independently of whether the test filesystem
    /// can ignore a successful permission change.
    #[cfg(unix)]
    #[test]
    fn keylog_checks_the_mode_reported_by_the_open_file() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = straumr_test_support::Scratch::new("keylog");
        let file = std::fs::File::create(scratch.path().join("keys.log")).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        for mode in [0o644, 0o660, 0o400, 0o600] {
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .unwrap();
            assert_eq!(check_private(&file, uid).is_ok(), mode == 0o600);
        }
    }

    /// The post-open guard alone, without the pre-check or `O_NOFOLLOW`.
    #[cfg(unix)]
    #[test]
    fn same_entry_refuses_a_handle_reached_through_a_link() {
        let scratch = straumr_test_support::Scratch::new("keylog");
        let dir = scratch.path();
        let target = dir.join("target.log");
        std::fs::write(&target, b"").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // What a plain open through the link would have returned.
        let opened = std::fs::metadata(&link).unwrap();
        assert!(same_entry(&target, &opened).is_ok());
        assert!(
            same_entry(&link, &opened).is_err(),
            "the link must be refused"
        );
        // A different regular file swapped in under the name.
        let other = dir.join("other.log");
        std::fs::write(&other, b"").unwrap();
        assert!(
            same_entry(&other, &opened).is_err(),
            "another inode must be refused"
        );
    }

    /// A pre-existing keylog file owned by another user was accepted when
    /// the caller could `chmod` it anyway (root): its owner keeps read
    /// access whatever the mode. The decision is a pure function of the
    /// file's owner, the process's effective uid and the link count.
    #[cfg(unix)]
    #[test]
    fn check_owner_requires_own_single_link_file() {
        assert!(check_owner(1000, 1000, 1).is_ok());
        assert!(check_owner(0, 0, 1).is_ok());
        // Root opening a file planted by uid 1000 - the finding.
        assert!(check_owner(1000, 0, 1).is_err());
        // An unprivileged process and a root-owned file.
        assert!(check_owner(0, 1000, 1).is_err());
        assert!(check_owner(1001, 1000, 1).is_err());
        // Our own file, but reachable under a second name (or unlinked).
        assert!(check_owner(1000, 1000, 2).is_err());
        assert!(check_owner(1000, 1000, 0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_keylog_refuses_fifo_without_a_reader() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        let scratch = straumr_test_support::Scratch::new("keylog");
        let fifo = scratch.path().join("fifo");
        mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        assert!(file_keylog(&fifo, KeyLogMode::Append, 4096).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn o_nofollow_flag_refuses_links_by_itself() {
        use std::os::unix::fs::OpenOptionsExt;
        let flag = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();
        let scratch = straumr_test_support::Scratch::new("keylog");
        let dir = scratch.path();
        let target = dir.join("target.log");
        std::fs::write(&target, b"").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let open = |p: &std::path::Path| {
            std::fs::OpenOptions::new()
                .append(true)
                .custom_flags(flag)
                .open(p)
        };
        assert!(open(&target).is_ok(), "a regular file opens");
        assert!(open(&link).is_err(), "O_NOFOLLOW must refuse the link");
    }
}
