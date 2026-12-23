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

/// A [`KeyLog`] that writes one `SSLKEYLOGFILE` line per call to any
/// `std::io::Write`. The writer is held behind a `Mutex` so the sink is
/// `Send + Sync`. Writes and flushes are best effort. Failures produce
/// `TlsKeyLogFailed` diagnostics and the handshake continues.
pub struct WriterKeyLog<W: std::io::Write + Send> {
    writer: std::sync::Mutex<W>,
}

impl<W: std::io::Write + Send> WriterKeyLog<W> {
    /// Wraps `w` in a `Mutex` and returns a [`KeyLog`] that writes one line
    /// per call.
    pub fn new(w: W) -> Self {
        Self {
            writer: std::sync::Mutex::new(w),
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
        let (write, flush) = {
            let mut writer = self
                .writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (writer.write_all(line.as_bytes()), writer.flush())
        };
        for error in [write.err(), flush.err()].into_iter().flatten() {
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
/// (`O_NOFOLLOW` where the platform's flag is known, plus an explicit
/// symlink check), must be a regular file once open, and on Unix its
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
/// "This process" means the user id new files are created with, which is
/// read off a short-lived, owner-only probe file created next to `path`;
/// the crate has no `libc` dependency to ask the kernel directly. Nothing is
/// created anywhere else: if the directory holding `path` is not writable, a
/// pre-existing `path` is refused (let this call create the file, or make
/// the directory writable). The error says that the check failed, and what
/// the system said about the probe is its source. A file this call creates
/// needs no probe.
///
/// On other platforms there is no ownership check: the protection there is
/// the symlink and regular-file checks only.
pub fn file_keylog(path: &std::path::Path) -> std::io::Result<Arc<WriterKeyLog<std::fs::File>>> {
    // A link at `path` is refused rather than opened through: `O_NOFOLLOW`
    // makes the kernel do it (`ELOOP`) where its value is spelled out below;
    // everywhere on Unix the handle is checked against the name after the
    // open (`same_entry`), which no swap of the name can pass. This early
    // check only gives the clearer error.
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
            opts.mode(0o600);
            if let Some(flag) = o_nofollow() {
                opts.custom_flags(flag);
            }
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
            check_owner(meta.uid(), file_creation_uid(path)?, meta.nlink())?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = created;
    Ok(Arc::new(WriterKeyLog::new(f)))
}

/// Refuses the opened handle unless `path` names that same file directly:
/// an entry that is no link, on the handle's device and inode. Checked after
/// the open, so a link swapped in or out around it is caught on every Unix,
/// whether or not the kernel's `O_NOFOLLOW` value is known here.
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
/// by `process_uid` (the user id this process creates files with) and be the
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

/// The user id this process creates files with - the effective uid (on
/// Linux the filesystem uid, which tracks it) - as it shows on the
/// filesystem holding `path`.
///
/// Without `libc` there is no `geteuid()`, so the id is read from the
/// metadata of a file this process has just created: an owner-only probe
/// file made with `O_CREAT | O_EXCL` under a name nobody else can have
/// prepared, examined through its open handle, and removed again. The probe
/// goes in `path`'s own directory, the one the caller named, so that any id
/// translation the filesystem applies (an id-mapped or squashing mount)
/// applies to both files alike. An error is returned when it cannot be
/// created, examined or removed; the caller then refuses the file.
#[cfg(unix)]
fn file_creation_uid(path: &std::path::Path) -> std::io::Result<u32> {
    let beside = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    probe_uid_in(beside).map_err(|error| std::io::Error::new(error.kind(), OwnerUnknown(error)))
}

/// The probe failed. By itself its error would be taken for one about the
/// key log, which may be perfectly writable: "permission denied" is about the
/// directory here. The system's error is the source, with its code.
#[cfg(unix)]
#[derive(Debug)]
struct OwnerUnknown(std::io::Error);

#[cfg(unix)]
impl core::fmt::Display for OwnerUnknown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(
            "keylog file already exists and its ownership cannot be checked with a probe file \
             beside it; refusing to write secrets to it",
        )
    }
}

#[cfg(unix)]
impl core::error::Error for OwnerUnknown {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Check the open handle and try to remove the probe even if metadata
/// failed. Return the first filesystem error with its OS code intact.
#[cfg(unix)]
fn finish_probe(file: std::fs::File, path: &std::path::Path) -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let uid = file.metadata().map(|m| m.uid());
    drop(file);
    let removed = std::fs::remove_file(path);
    let uid = uid?;
    removed?;
    Ok(uid)
}

/// Creates an owner-only file in `dir`, returns the uid it was created
/// with, and removes it. See [`file_creation_uid`].
#[cfg(unix)]
fn probe_uid_in(dir: &std::path::Path) -> std::io::Result<u32> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let mut last = None;
    // The name only has to be unused: `create_new` fails on any existing
    // entry (a symbolic link included) rather than opening it, so a name
    // somebody guessed costs a retry, never a wrong answer.
    for _ in 0..8 {
        let name = alloc::format!(
            ".straumr-tls-keylog-probe-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let probe = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
        {
            Ok(file) => return finish_probe(file, &probe),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free probe file name")))
}

/// The platform's `O_NOFOLLOW` open flag, or `None` where its value is not
/// known here (the caller's post-open `same_entry` check then refuses links
/// alone, after the open rather than at it). Kept
/// as literals so the crate stays free of a `libc` dependency; the values are
/// the kernels' ABI constants, which do not change (cross-checked against
/// the `libc` crate's per-target definitions). Getting one wrong is not
/// harmless: on Linux the bit means something else on other architectures
/// (`O_LARGEFILE` on arm / aarch64), so the open would quietly follow links.
///
/// One match, first arm wins, one fallback: a target nobody listed gets
/// `None`. `o_nofollow_flag_refuses_links_by_itself` checks the value
/// against the kernel wherever the tests run.
#[cfg(unix)]
fn o_nofollow() -> Option<i32> {
    // Linux / Android: the value is per architecture. arm, aarch64,
    // powerpc(64) and m68k use 0o100000 (there 0o400000 is `O_LARGEFILE`
    // or `O_DIRECT`, which would silently follow links); the asm-generic
    // value 0o400000 holds for the rest Rust targets (sparc and mips spell
    // it 0x20000 in their own headers - the same number).
    core::cfg_select! {
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        ) => Some(0o100000),
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "mips32r6",
                target_arch = "mips64r6",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "csky",
                target_arch = "hexagon"
            )
        ) => Some(0o400000),
        any(target_os = "solaris", target_os = "illumos") => Some(0o400000),
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ) => Some(0x0100),
        _ => None,
    }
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

        // No probe file is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("keylog-probe"))
            .collect();
        assert!(leftovers.is_empty(), "probe files left: {leftovers:?}");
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
    /// file's owner, the process's file-creation uid and the link count.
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

    /// The probe reports the uid this process creates files with: the same
    /// one an ordinary file it creates carries. Nothing is probed outside the
    /// directory the caller named.
    #[cfg(unix)]
    #[test]
    fn file_creation_uid_matches_files_this_process_creates() {
        use core::error::Error as _;
        use std::os::unix::fs::MetadataExt;
        let scratch = straumr_test_support::Scratch::new("keylog");
        let dir = scratch.path();
        let mine = dir.join("mine.log");
        std::fs::write(&mine, b"").unwrap();
        let uid = std::fs::metadata(&mine).unwrap().uid();
        assert_eq!(probe_uid_in(dir).unwrap(), uid);
        assert_eq!(file_creation_uid(&mine).unwrap(), uid);
        // A directory that does not exist: refused, never probed elsewhere.
        let missing = dir.join("missing");
        let cause = probe_uid_in(&missing).unwrap_err();
        let error = file_creation_uid(&missing.join("x.log")).unwrap_err();
        assert!(cause.raw_os_error().is_some());
        // It is about the check and not about the key log. What the system said
        // is behind it, code and all.
        assert_eq!(error.kind(), cause.kind());
        let said = alloc::format!("{error}");
        assert!(said.contains("ownership cannot be checked"), "{said}");
        let behind = error.source().unwrap().downcast_ref::<std::io::Error>();
        assert_eq!(behind.unwrap().raw_os_error(), cause.raw_os_error());
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1, "probes removed");
    }

    #[cfg(unix)]
    #[test]
    fn the_uid_probe_reports_a_failed_removal() {
        let scratch = straumr_test_support::Scratch::new("keylog");
        let path = scratch.path().join("probe");
        let file = std::fs::File::create_new(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let error = finish_probe(file, &path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(error.raw_os_error().is_some());
    }

    /// The `O_NOFOLLOW` value is the kernel's for this target: on its own
    /// (without the symlink pre-check) it makes opening a link fail. A wrong
    /// value - the arm / aarch64 / powerpc builds once used the x86 one,
    /// which is `O_LARGEFILE` there - opens straight through the link.
    #[cfg(unix)]
    #[test]
    fn o_nofollow_flag_refuses_links_by_itself() {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        assert!(o_nofollow().is_some());
        let Some(flag) = o_nofollow() else {
            return;
        };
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
