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
//! `std::io::Write` (file, stderr, `Vec<u8>` for tests, ...) behind a
//! `Mutex` so it can be shared across connections from one configuration.
//!
//! ```ignore
//! use std::sync::Arc;
//! use straumr_tls::tls::{ClientConfig, ClientPolicy, WriterKeyLog};
//!
//! let f = std::fs::OpenOptions::new()
//!     .create(true).append(true).open("keys.log").unwrap();
//! let cfg = ClientConfig::builder(ClientPolicy::public())
//!     .key_log(Arc::new(WriterKeyLog::new(f)))
//!     .build()
//!     .unwrap();
//! ```

use alloc::sync::Arc;

/// Sink for handshake secrets in NSS `SSLKEYLOGFILE` format.
///
/// Implementations are called from the handshake state machine and must be
/// cheap: don't block on the network, don't take a slow lock. A
/// `Mutex<impl Write>` is fine.
///
/// `Send + Sync` because the same configuration (and therefore the same
/// `Arc<dyn KeyLog>`) can back multiple concurrent connections.
pub trait KeyLog: Send + Sync {
    /// Record a secret. `label` is the NSS canonical label (e.g.
    /// `"CLIENT_HANDSHAKE_TRAFFIC_SECRET"`), `client_random` is the
    /// `ClientHello.random` keying the line, `secret` is the raw bytes.
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]);
}

impl dyn KeyLog {
    pub(crate) fn log_master_secret(&self, random: &[u8; 32], master: &[u8]) {
        self.log("CLIENT_RANDOM", random, master);
    }

    pub(crate) fn log_handshake_secrets(&self, random: &[u8; 32], client: &[u8], server: &[u8]) {
        self.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", random, client);
        self.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", random, server);
    }

    pub(crate) fn log_application_secrets(
        &self,
        random: &[u8; 32],
        client: &[u8],
        server: &[u8],
        exporter: &[u8],
    ) {
        self.log("CLIENT_TRAFFIC_SECRET_0", random, client);
        self.log("SERVER_TRAFFIC_SECRET_0", random, server);
        self.log("EXPORTER_SECRET", random, exporter);
    }
}

/// A [`KeyLog`] that writes one `SSLKEYLOGFILE` line per call to any
/// `std::io::Write`. The writer is held behind a `Mutex` so the sink is
/// `Send + Sync`. Writes and flushes are best effort. Failures produce
/// one `TlsKeyLogFailed` diagnostic per writer until a full line succeeds.
pub struct WriterKeyLog<W: std::io::Write + Send> {
    writer: std::sync::Mutex<W>,
    failing: core::sync::atomic::AtomicBool,
}

impl<W: std::io::Write + Send> WriterKeyLog<W> {
    /// Wraps `w` in a `Mutex` and returns a [`KeyLog`] that writes one line
    /// per call.
    pub fn new(w: W) -> Self {
        Self {
            writer: std::sync::Mutex::new(w),
            failing: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Test-only access to the inner writer. Used by loopback tests to
    /// inspect captured key material.
    #[cfg(test)]
    pub(crate) fn writer_lock_for_test(&self) -> std::sync::MutexGuard<'_, W> {
        self.writer.lock().expect("keylog mutex")
    }
}

impl<W: std::io::Write + Send> KeyLog for WriterKeyLog<W> {
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
        let line = keylog_line(label, client_random, secret);
        use straumr_diagnostics::{Event, report};
        // Key logging stays best effort. Report only local I/O kinds after
        // releasing the writer lock, without the line, label or destination.
        let failure = {
            let mut writer = self
                .writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let write = writer.write_all(line.as_bytes());
            let result = write.and(writer.flush());
            // The mutex orders updates. Report outside it so observers can reenter.
            let was_failing = self
                .failing
                .swap(result.is_err(), core::sync::atomic::Ordering::Relaxed);
            result.err().filter(|_| !was_failing)
        };
        if let Some(error) = failure {
            report!(Event::TlsKeyLogFailed { kind: error.kind() });
        }
    }
}

/// Opens `path` with `O_CREATE | O_APPEND` and (on Unix) mode `0o600`,
/// returning a [`WriterKeyLog`] ready to register on a
/// `key_log` of a configuration. The 0o600 mode keeps the file readable only
/// by its owner - these secrets are sensitive.
///
/// The path is opened without following a symbolic link at `path` itself
/// (an explicit symlink check plus `O_NOFOLLOW` on Unix), must be a
/// regular file once open, and on Unix its
/// permissions are reset to `0o600` even when it already existed: the
/// creation mode never applies to a pre-existing file, and a world-readable
/// file (or a link into someone else's directory) planted ahead of time
/// would otherwise collect the session secrets.
///
/// On Unix a file that already existed must also belong to this process
/// and have no other hard link. Resetting the mode is not enough for a
/// privileged caller: root may `chmod` a file another user planted, and
/// that user - still its owner - can read the secrets back (or simply
/// restore the mode). Such a file is refused, before its mode is touched.
/// Ownership is compared with the effective user ID. A filesystem that
/// reports a different owner for an existing file will fail this check.
///
/// On other platforms there is no ownership check: the protection there is
/// the symlink and regular-file checks only.
pub fn file_keylog(path: &std::path::Path) -> std::io::Result<Arc<WriterKeyLog<std::fs::File>>> {
    // Give a clearer error before the kernel enforces NOFOLLOW on Unix.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(
            "keylog path is a symbolic link; refusing to write secrets through it",
        ));
    }
    let options = |exclusive: bool| {
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true);
        if exclusive {
            // `O_CREAT | O_EXCL`: succeeds only by creating the file (and
            // never through a link), so the result is ours by construction.
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // A FIFO with no reader would block before the handle check.
            use rustix::fs::OFlags;
            opts.mode(0o600)
                .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed());
        }
        opts
    };
    // First try to create the file. Only when it is already there does the
    // question of whose file it is arise. Any failure of the exclusive
    // create falls back to the plain open - not only "already exists",
    // since a kernel may report an existing file in an unwritable directory
    // or on a read-only filesystem differently - and whatever that returns
    // is treated as pre-existing (if it lost a race and created the file
    // after all, the file is ours and passes the check).
    let (f, created) = match options(true).open(path) {
        Ok(f) => (f, true),
        Err(_) => (options(false).open(path)?, false),
    };
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::other(
            "keylog path is not a regular file; refusing to write secrets to it",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        same_entry(path, &meta)?;
        if !created {
            // Checked on the open handle (`fstat`), so the file examined is
            // the file written to, and before the mode reset, so a refused
            // file is left exactly as it was.
            check_owner(
                meta.uid(),
                rustix::process::geteuid().as_raw(),
                meta.nlink(),
            )?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = created;
    Ok(Arc::new(WriterKeyLog::new(f)))
}

/// Refuses the opened handle unless `path` names that same file directly:
/// an entry that is no link, on the handle's device and inode. Checked after
/// the open to catch changes between opening and checking the path.
#[cfg(unix)]
fn same_entry(path: &std::path::Path, opened: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let named = std::fs::symlink_metadata(path)?;
    if named.file_type().is_symlink() || named.dev() != opened.dev() || named.ino() != opened.ino()
    {
        return Err(std::io::Error::other(
            "keylog path does not name the file that was opened (a symbolic link?); \
             refusing to write secrets through it",
        ));
    }
    Ok(())
}

/// Whether a pre-existing keylog file may receive secrets: it must be owned
/// by `process_uid` (the effective user id of this process) and be the
/// only link to its inode. A file owned by anyone else stays readable - and
/// re-`chmod`-able - by that owner whatever mode we set; a second hard link
/// is a second name for the secrets that this call knows nothing about.
#[cfg(unix)]
fn check_owner(file_uid: u32, process_uid: u32, nlink: u64) -> std::io::Result<()> {
    if file_uid != process_uid {
        return Err(std::io::Error::other(
            "keylog file already exists and is owned by another user; refusing to write secrets to it",
        ));
    }
    if nlink != 1 {
        return Err(std::io::Error::other(
            "keylog file already exists and has more than one hard link; refusing to write secrets to it",
        ));
    }
    Ok(())
}

/// Formats one `SSLKEYLOGFILE` line: `<label> <hex client_random> <hex
/// secret>\n`. The line carries the secret in hex, so it is built in a
/// [`Zeroizing`](crate::zeroize::Zeroizing) buffer reserved at its exact
/// final length up front - no reallocation leaves an unwiped partial copy
/// behind - and wiped once the writer has it.
fn keylog_line(
    label: &str,
    client_random: &[u8; 32],
    secret: &[u8],
) -> crate::zeroize::Zeroizing<alloc::string::String> {
    let mut line = crate::zeroize::Zeroizing::new(alloc::string::String::with_capacity(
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
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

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
        for failed in [true, true, false, true] {
            sink.writer_lock_for_test().0 = failed;
            sink.log("CLIENT_RANDOM", &[0; 32], &[0; 48]);
            assert_eq!(
                sink.failing.load(core::sync::atomic::Ordering::Relaxed),
                failed
            );
        }
    }

    /// `WriterKeyLog` produces an NSS-compliant line: `<label> <hex cr> <hex
    /// secret>\n`, with lowercase hex throughout.
    #[test]
    fn writer_keylog_format() {
        let buf: Vec<u8> = Vec::new();
        let sink: Arc<WriterKeyLog<Vec<u8>>> = Arc::new(WriterKeyLog::new(buf));
        let cr: [u8; 32] = [0xab; 32];
        let secret: [u8; 48] = [0xcd; 48];
        sink.log("CLIENT_RANDOM", &cr, &secret);
        // We cannot recover the `Vec<u8>` from the Mutex-wrapped sink
        // without consuming it; instead lock and inspect.
        let got = sink.writer_lock_for_test();
        let line = core::str::from_utf8(&got).unwrap();
        let expected_cr = "ab".repeat(32);
        let expected_secret = "cd".repeat(48);
        let expected = alloc::format!("CLIENT_RANDOM {expected_cr} {expected_secret}\n");
        assert_eq!(line, expected.as_str());
    }

    /// Finding: the hex secret line was built in a plain `String` and freed
    /// unwiped. It is now a wipe-on-drop buffer whose up-front reservation
    /// is exact, so no reallocation copied the secret elsewhere first.
    #[test]
    fn keylog_line_is_wiped_and_never_reallocated() {
        fn wipes_on_drop<T: crate::zeroize::ZeroizeOnDrop>(_: &T) {}
        let line = keylog_line("CLIENT_TRAFFIC_SECRET_0", &[0x01; 32], &[0xfe; 48]);
        wipes_on_drop(&line);
        assert_eq!(line.len(), line.capacity(), "reservation must be exact");
        assert!(line.ends_with(&alloc::format!(" {}\n", "fe".repeat(48))));

        let mut line = line;
        crate::zeroize::Zeroize::zeroize(&mut line);
        assert!(line.is_empty());
    }

    /// CFG-F4: `file_keylog` followed a symbolic link at the path and left a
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
        let sink = file_keylog(&existing).unwrap();
        sink.log("CLIENT_RANDOM", &[0x01; 32], &[0x02; 48]);
        drop(sink);
        let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing keylog file must be owner-only");

        // A symlink to it: refused, and nothing written through it.
        let before = std::fs::read(&existing).unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&existing, &link).unwrap();
        assert!(file_keylog(&link).is_err(), "symlink must be refused");
        assert_eq!(std::fs::read(&existing).unwrap(), before);

        // A dangling symlink is refused too (it must not be created through).
        let dangling = dir.join("dangling.log");
        std::os::unix::fs::symlink(dir.join("nowhere.log"), &dangling).unwrap();
        assert!(file_keylog(&dangling).is_err());
        assert!(!dir.join("nowhere.log").exists());

        // A directory is not a regular file.
        assert!(file_keylog(dir).is_err());

        // A second hard link to an existing file: refused, mode untouched.
        let linked = dir.join("linked.log");
        std::fs::write(&linked, b"").unwrap();
        std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&linked, dir.join("second-name.log")).unwrap();
        assert!(file_keylog(&linked).is_err(), "hard-linked file refused");
        let mode = std::fs::metadata(&linked).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "a refused file must be left as it was");
        assert!(std::fs::read(&linked).unwrap().is_empty());

        // A file the call creates itself: owner-only, and reopened fine.
        let fresh = dir.join("fresh.log");
        let sink = file_keylog(&fresh).unwrap();
        sink.log("CLIENT_RANDOM", &[0x01; 32], &[0x02; 48]);
        drop(sink);
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let len = std::fs::metadata(&fresh).unwrap().len();
        let sink = file_keylog(&fresh).unwrap();
        sink.log("CLIENT_RANDOM", &[0x01; 32], &[0x02; 48]);
        drop(sink);
        assert_eq!(std::fs::metadata(&fresh).unwrap().len(), 2 * len, "appends");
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
        assert!(file_keylog(&fifo).is_err());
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
