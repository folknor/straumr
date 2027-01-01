//! Transfers against a filesystem peer over pipes.

use crate::common;

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::time::{Duration, Instant};

use common::{Peer, Scratch, filesystem, pattern, quick};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use straumr_sftp::{
    AttrPatch, ChunkSize, DownloadCheckpoint, DownloadOptions, Error, Length, SessionOptions, Sftp,
    Times, TransferWindow, UploadCheckpoint, UploadMode, UploadOptions,
};
use straumr_sftp::{Extension, Mode, OpenOptions, Owner, PathPair, SymlinkTarget};

fn connect() -> (Peer, Sftp) {
    filesystem::blocking(quick())
}

#[test]
fn the_server_offers_what_we_use() {
    let (_peer, sftp) = connect();
    assert!(
        sftp.limits()
            .read
            .is_some_and(|n| n.get().get() >= u64::from(quick().chunk_size.get()))
    );
    for extension in [
        Extension::POSIX_RENAME,
        Extension::FSYNC,
        Extension::STATVFS,
        Extension::HARDLINK,
        Extension::LIMITS,
    ] {
        let name = extension.name;
        assert!(sftp.extensions().supports(extension), "{name}");
    }
    sftp.close().unwrap();
}

#[test]
fn files_of_every_awkward_size_survive_the_round_trip() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let limits = sftp.transfer_limits();
    let chunk = limits.write_bytes.get();
    let window = limits.requests.get();
    let mut sizes = vec![
        0,
        1,
        chunk - 1,
        chunk,
        chunk + 1,
        chunk * window,
        chunk * (window + 1) + 7,
        10_000_000,
    ];
    let read = limits.read_bytes.get() as usize;
    sizes.extend([
        read - 1,
        read,
        read + 1,
        read * window,
        read * (window + 1) + 7,
    ]);
    sizes.sort_unstable();
    sizes.dedup();
    for size in sizes {
        let content = pattern(size);
        let path = dir.remote("file");
        assert_eq!(
            sftp.upload(&path, content.as_slice()).unwrap().end.get(),
            size as u64
        );
        assert!(fs::read(dir.path("file")).unwrap() == content, "{size}");
        assert!(
            sftp.read(&path, straumr_sftp::ByteCount::new(u64::MAX))
                .unwrap()
                == content,
            "{size}"
        );
        let options = DownloadOptions {
            length: Length::UntilEof,
            ..DownloadOptions::default()
        };
        let mut got = Vec::new();
        sftp.download_with(
            &path,
            &mut got,
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap();
        assert!(got == content, "{size}");
    }
    sftp.close().unwrap();
}

#[test]
fn transfers_work_up_to_the_chunk_and_window_maxima() {
    let dir = Scratch::new();
    let content = pattern(300_001);
    for (chunk_size, window) in [
        (1, 1),
        (997, 3),
        (ChunkSize::MAX, 2),
        (997, TransferWindow::MAX),
    ] {
        let options = SessionOptions {
            chunk_size: ChunkSize::new(chunk_size).unwrap(),
            window: TransferWindow::new(window).unwrap(),
            ..quick()
        };
        let (_peer, mut sftp) = filesystem::blocking(options);
        let content = if chunk_size == 1 {
            &content[..500]
        } else {
            &content
        };
        sftp.upload(dir.remote("f"), content).unwrap();
        assert!(
            sftp.read(dir.remote("f"), straumr_sftp::ByteCount::new(u64::MAX))
                .unwrap()
                == content
        );
    }
}

#[test]
fn files_without_a_meaningful_size_can_be_read() {
    let mut sftp = common::answering(common::Driver::Blocking, quick(), &[], |r| {
        use straumr_sftp::proto::kinds::*;
        Some(match r.kind {
            OPEN => common::handle(r.id, b"h"),
            FSTAT => common::attrs(r.id, 0, 1),
            READ if r.range().0 == 0 => common::data(r.id, b"Name:\tsftp-server"),
            READ => common::status(r.id, straumr_sftp::StatusCode::Eof),
            CLOSE => common::status(r.id, straumr_sftp::StatusCode::Ok),
            _ => panic!("{r:?}"),
        })
    });
    assert_eq!(
        sftp.read(
            common::remote("/proc/self/status"),
            straumr_sftp::ByteCount::new(1 << 20)
        )
        .unwrap(),
        b"",
        "its size is zero"
    );
    let options = DownloadOptions {
        length: Length::UntilEof,
        ..DownloadOptions::default()
    };
    let mut got = Vec::new();
    sftp.download_with(
        common::remote("/proc/self/status"),
        &mut got,
        &options,
        &mut DownloadCheckpoint::default(),
    )
    .unwrap();
    assert!(got.starts_with(b"Name:\tsftp-server"));
}

#[test]
fn metadata_and_names() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let file = dir.remote("file");
    sftp.upload(&file, &b"12345"[..]).unwrap();

    sftp.set_permissions(&file, Mode::new(0o640)).unwrap();
    let times = AttrPatch {
        times: Some(Times {
            accessed: straumr_sftp::UnixSeconds::new(1_000_000_000u32),
            modified: straumr_sftp::UnixSeconds::new(1_100_000_000u32),
        }),
        ..AttrPatch::default()
    };
    sftp.set_attrs(&file, &times).unwrap();
    let attrs = sftp.stat(&file).unwrap();
    assert_eq!(attrs.size.map(straumr_sftp::ByteCount::get), Some(5));
    assert_eq!(attrs.permissions, Some(Mode::new(0o640)));
    assert_eq!(
        attrs.mtime().map(straumr_sftp::UnixSeconds::get),
        Some(1_100_000_000)
    );
    assert_eq!(
        attrs.times.unwrap().modified_at(),
        Some(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_100_000_000))
    );
    assert!(attrs.is_file());
    assert_eq!(attrs.times, times.times);
    // Look past the server too: fields swapped both in the request and in the
    // reply would agree with each other. Give the two owner fields distinct values.
    let seen = fs::metadata(dir.path("file")).unwrap();
    assert_eq!((seen.atime(), seen.mtime()), (1_000_000_000, 1_100_000_000));
    assert_eq!(
        attrs.owner,
        Some(Owner {
            uid: straumr_sftp::UserId::new(seen.uid()),
            gid: straumr_sftp::GroupId::new(seen.gid())
        })
    );
    let mut owner_peer = common::answering(common::Driver::Blocking, quick(), &[], |r| {
        assert_eq!(r.kind, straumr_sftp::proto::kinds::STAT);
        Some(
            common::fields()
                .u32(r.id)
                .u32(2)
                .u32(71)
                .u32(93)
                .message(straumr_sftp::proto::kinds::ATTRS),
        )
    });
    assert_eq!(
        owner_peer.stat(&file).unwrap().owner,
        Some(Owner {
            uid: straumr_sftp::UserId::new(71),
            gid: straumr_sftp::GroupId::new(93)
        })
    );

    sftp.symlink(&SymlinkTarget::new("file").unwrap(), &dir.remote("link"))
        .unwrap();
    assert_eq!(
        fs::read_link(dir.path("link")).unwrap().to_str(),
        Some("file")
    );
    assert_eq!(
        sftp.read_link(dir.remote("link")).unwrap().as_bytes(),
        b"file"
    );
    assert!(sftp.lstat(dir.remote("link")).unwrap().is_symlink());
    assert!(sftp.stat(dir.remote("link")).unwrap().is_file());
    sftp.hard_link(PathPair {
        from: &file,
        to: &dir.remote("hard"),
    })
    .unwrap();
    assert_eq!(fs::read(dir.path("hard")).unwrap(), b"12345");

    // The temporary directory can itself be behind a symbolic link.
    let real = fs::canonicalize(dir.path("file")).unwrap();
    assert_eq!(
        sftp.real_path(dir.remote(".//file")).unwrap(),
        common::remote(real.to_str().unwrap())
    );
    assert!(sftp.exists(&file).unwrap());
    assert!(!sftp.exists(dir.remote("none")).unwrap());
    assert!(sftp.stat_vfs(&file).unwrap().block_size.get() > 0);
    assert!(sftp.stat(dir.remote("none")).unwrap_err().is_not_found());
    assert!(sftp.is_usable());
}

#[test]
fn directories_and_listings() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let deep = dir.remote("a//b/c/");
    sftp.create_dir_all(&deep).unwrap();
    sftp.create_dir_all(&deep).unwrap();
    assert!(dir.path("a/b/c").is_dir());
    sftp.create_dir(dir.remote("private"), Some(Mode::new(0o700)))
        .unwrap();
    let mode = fs::metadata(dir.path("private"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(sftp.create_dir(dir.remote("private"), None).is_err());
    fs::write(dir.path("plain"), "").unwrap();
    assert!(sftp.create_dir_all(dir.remote("plain/x")).is_err());

    // More than fit in one reply, with names that need care.
    let many = dir.path("many");
    fs::create_dir(&many).unwrap();
    let mut expected: Vec<String> = (0..1500).map(|i| format!("file {i:04}")).collect();
    expected.extend(["-rf", "new\nline", "æøå", "back\\slash", "..."].map(String::from));
    for name in &expected {
        fs::write(many.join(name), "").unwrap();
    }
    symlink("/etc/passwd", many.join("link")).unwrap();
    expected.push("link".to_owned());
    let entries = sftp.read_dir(dir.remote("many")).unwrap();
    for entry in &entries {
        assert_eq!(
            entry.attrs.is_symlink(),
            entry.name.to_str() == Some("link")
        );
    }
    let mut got: Vec<String> = entries
        .iter()
        .map(|entry| entry.name.to_str().unwrap().to_owned())
        .collect();
    got.sort();
    expected.sort();
    assert_eq!(got, expected);

    assert!(sftp.remove_dir(dir.remote("many")).is_err(), "not empty");
    for entry in entries {
        sftp.remove_file(dir.remote("many").join(&entry.name))
            .unwrap();
    }
    sftp.remove_dir(dir.remote("many")).unwrap();
    assert!(!many.exists());
    assert!(
        sftp.read_dir(dir.remote("many"))
            .unwrap_err()
            .is_not_found()
    );
    assert!(
        sftp.remove_file(dir.remote("many"))
            .unwrap_err()
            .is_not_found()
    );
}

#[test]
fn the_two_renames_differ_on_an_existing_target() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let (a, b) = (dir.remote("a"), dir.remote("b"));
    sftp.upload(&a, &b"a"[..]).unwrap();
    sftp.upload(&b, &b"b"[..]).unwrap();
    assert!(sftp.rename(PathPair { from: &a, to: &b }).is_err());
    assert_eq!(
        sftp.read(&b, straumr_sftp::ByteCount::new(1)).unwrap(),
        b"b"
    );
    sftp.posix_rename(PathPair { from: &a, to: &b }).unwrap();
    assert_eq!(
        sftp.read(&b, straumr_sftp::ByteCount::new(1)).unwrap(),
        b"a"
    );
    sftp.rename(PathPair { from: &b, to: &a }).unwrap();
    assert!(!dir.path("b").exists());
}

#[test]
fn open_files_are_read_and_written_in_place() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let flags = OpenOptions::read_write().create_new();
    let mode = AttrPatch::with_permissions(Mode::new(0o600));
    let file = sftp.open(dir.remote("f"), flags, &mode).unwrap();
    assert!(sftp.open(dir.remote("f"), flags, &mode).is_err());
    let content = pattern(100_000);
    sftp.write_at(&file, straumr_sftp::Offset::new(10), &content)
        .unwrap();
    sftp.sync_file(&file).unwrap();
    let mut buf = vec![0; 100_000];
    assert_eq!(
        sftp.read_at(&file, straumr_sftp::Offset::new(10), &mut buf)
            .unwrap()
            .get(),
        100_000
    );
    assert!(buf == content);
    sftp.set_file_attrs(
        &file,
        &AttrPatch::with_size(straumr_sftp::ByteCount::new(12)),
    )
    .unwrap();
    assert_eq!(
        sftp.file_attrs(&file)
            .unwrap()
            .size
            .map(straumr_sftp::ByteCount::get),
        Some(12)
    );
    assert_eq!(
        sftp.read_at(&file, straumr_sftp::Offset::new(10), &mut buf)
            .unwrap()
            .get(),
        2
    );
    sftp.close_file(file).unwrap();
}

#[test]
fn an_atomic_upload_leaves_the_target_or_the_new_file() {
    let dir = Scratch::new();
    let (_peer, mut sftp) = connect();
    let target = dir.remote("target");
    let options = UploadOptions {
        mode: UploadMode::Exact(Mode::new(0o604)),
        durability: straumr_sftp::Durability::Fsync,
        ..UploadOptions::default()
    };
    sftp.upload(&target, &b"old"[..]).unwrap();
    sftp.upload_atomic(&target, pattern(100_000).as_slice(), &options)
        .unwrap();
    assert!(fs::read(dir.path("target")).unwrap() == pattern(100_000));
    let mode = fs::metadata(dir.path("target"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o604);
    assert_eq!(sftp.interrupted_upload(), None);

    let exclusive = UploadOptions {
        overwrite: straumr_sftp::Overwrite::Exclusive,
        ..UploadOptions::default()
    };
    assert!(
        sftp.upload_atomic(&target, &b"new"[..], &exclusive)
            .is_err()
    );
    sftp.upload_atomic(dir.remote("other"), &b"new"[..], &exclusive)
        .unwrap();

    // A source that fails halfway.
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let source = io::repeat(1).take(200_000).chain(Broken);
    let error = sftp.upload_atomic(&target, source, &options).unwrap_err();
    assert!(matches!(error, Error::Local { .. }), "{error}");
    assert!(fs::read(dir.path("target")).unwrap() == pattern(100_000));
    assert_eq!(
        sftp.read_dir(dir.remote("")).unwrap().len(),
        2,
        "no temporary file"
    );
}

#[test]
fn transfers_resume_after_the_peer_stops() {
    let dir = Scratch::new();
    let content = pattern(20_000_000);
    fs::write(dir.path("remote"), &content).unwrap();
    fs::write(dir.path("source"), &content).unwrap();

    // Ends the server once `left` bytes have gone through.
    struct Fuse<T>(T, usize, Arc<AtomicBool>);
    impl<T> Fuse<T> {
        fn burn(&mut self, count: usize) {
            self.1 = self.1.saturating_sub(count);
            if self.1 == 0 {
                self.2.store(true, Ordering::Release);
            }
        }
    }
    impl<T: Read> Read for Fuse<T> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self.0.read(buf)?;
            self.burn(count);
            Ok(count)
        }
    }
    impl<T: io::Write> io::Write for Fuse<T> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let count = self.0.write(buf)?;
            self.burn(count);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    let start = || {
        let stop = Arc::default();
        let (peer, sftp) = filesystem::interruptible(quick(), Arc::clone(&stop));
        (peer, sftp, stop)
    };

    let (_first, mut sftp, stop) = start();
    let mut down = DownloadCheckpoint::default();
    let local = fs::File::create(dir.path("local")).unwrap();
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(
            dir.remote("remote"),
            Fuse(local, 5_000_000, stop),
            &options,
            &mut down,
        )
        .unwrap_err();
    assert!(matches!(&error, Error::Closed(_)), "{error}");
    assert!(!sftp.is_usable());
    assert!(down.offset().get() >= 5_000_000 && down.offset().get() < 20_000_000);

    let (_second, mut sftp, stop) = start();
    let size = sftp
        .download_file(
            dir.remote("remote"),
            &common::local(dir.path("local")),
            &options,
            &mut down,
        )
        .unwrap();
    assert_eq!(size.end.get(), 20_000_000);
    assert!(fs::read(dir.path("local")).unwrap() == content);

    let mut up = UploadCheckpoint::default();
    #[expect(clippy::disallowed_methods, reason = "a regular file of this test")]
    let source = fs::File::open(dir.path("source")).unwrap();
    let options = UploadOptions::default();
    let error = sftp
        .upload_with(
            dir.remote("up"),
            Fuse(source, 5_000_000, stop),
            &options,
            &mut up,
        )
        .unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
    assert!(up.offset().get() < 5_100_000);

    let (_third, mut sftp) = connect();
    let size = sftp
        .upload_file(
            &common::local(dir.path("source")),
            dir.remote("up"),
            &options,
            &mut up,
        )
        .unwrap();
    assert_eq!(size.end.get(), 20_000_000);
    assert!(fs::read(dir.path("up")).unwrap() == content);
}

#[test]
fn a_resume_drops_what_lies_beyond_the_checkpoint() {
    let dir = Scratch::new();
    let content = pattern(50_000);
    // The end is wrong and too long, as after writes that overtook a lost one.
    fs::write(dir.path("up"), [&content[..30_000], &[0; 90_000]].concat()).unwrap();
    let mut checkpoint = UploadCheckpoint::resume(
        dir.remote("up"),
        straumr_sftp::Offset::new(30_000),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    let (_peer, mut sftp) = connect();
    fs::write(dir.path("short"), b"short").unwrap();
    let before = checkpoint.clone();
    let error = sftp
        .upload_file(
            &common::local(dir.path("short")),
            dir.remote("up"),
            &UploadOptions::default(),
            &mut checkpoint,
        )
        .unwrap_err();
    assert!(
        matches!(error, Error::LocalFile { source:straumr_sftp::LocalFault::ShortPrefix{required,actual}, .. } if required.get()>actual.get())
    );
    assert_eq!(checkpoint, before);
    assert_eq!(fs::metadata(dir.path("up")).unwrap().len(), 120_000);
    sftp.upload_with(
        dir.remote("up"),
        &content[30_000..],
        &UploadOptions::default(),
        &mut checkpoint,
    )
    .unwrap();
    assert!(fs::read(dir.path("up")).unwrap() == content);
}

#[test]
fn a_download_does_not_resume_onto_another_version() {
    let dir = Scratch::new();
    let path = dir.remote("f");
    fs::write(dir.path("f"), pattern(1000)).unwrap();
    let (_peer, mut sftp) = connect();
    let mut checkpoint = DownloadCheckpoint::resume(
        path.clone(),
        straumr_sftp::Offset::new(500),
        Some(straumr_sftp::ByteCount::new(999)),
        sftp.stat(&path).unwrap().mtime(),
    );
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(&path, io::sink(), &options, &mut checkpoint)
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::Changed(_, straumr_sftp::Change::CheckpointMismatch)
        ),
        "{error}"
    );
    assert_eq!(checkpoint.offset().get(), 0);
}

#[test]
fn a_refused_download_leaves_the_local_file_alone() {
    let dir = Scratch::new();
    let local = dir.path("local");
    fs::write(&local, "precious").unwrap();
    fs::write(dir.path("remote"), "").unwrap();
    let (_peer, mut sftp) = connect();
    let options = DownloadOptions::default();
    let mut fresh = DownloadCheckpoint::default();
    sftp.download_file(
        dir.remote("none"),
        &common::local(&local),
        &options,
        &mut fresh,
    )
    .unwrap_err();
    let mut other = DownloadCheckpoint::resume(
        common::remote("/other"),
        straumr_sftp::Offset::new(2),
        None,
        None,
    );
    sftp.download_file(
        dir.remote("remote"),
        &common::local(&local),
        &options,
        &mut other,
    )
    .unwrap_err();
    assert_eq!(fs::read(&local).unwrap(), b"precious");
    let mut fresh = DownloadCheckpoint::default();
    sftp.download_file(
        dir.remote("remote"),
        &common::local(&local),
        &options,
        &mut fresh,
    )
    .unwrap();
    assert_eq!(
        fs::read(&local).unwrap(),
        b"",
        "an empty file is copied too"
    );
}

#[test]
fn a_killed_server_reports_its_signal() {
    let command = common::process("take 1 >/dev/null; kill -9 $$", std::path::Path::new("."));
    let mut sftp = Sftp::from_command(command, quick()).unwrap();
    let error = sftp.stat(common::remote("/a")).unwrap_err();
    assert!(
        matches!(&error, Error::Closed(f) if f.signal() == Some(straumr_sftp::SignalNumber::new(9))),
        "{error}"
    );
}

#[test]
fn processes_that_hang_fail_or_talk_are_handled() {
    let scratch = Scratch::new();
    let start = |script: &str, connect: u64| {
        let mut command = straumr_test_base::HostTool::Sh.command();
        command.args(["-c", script, "sh"]).arg(scratch.path(""));
        let options = SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(connect))
                .unwrap(),
            ..quick()
        };
        let started = Instant::now();
        let error = Sftp::from_command(command, options).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3), "{script}");
        error
    };
    assert!(matches!(
        start("exec sleep 30", 200),
        Error::TimedOut { .. }
    ));
    // A child that outlives the killed process and holds its pipes, for as long as this test
    // has its directory.
    assert!(matches!(
        start(
            "(n=0; while [ -e \"$1\" ] && [ $n -lt 400 ]; do sleep 0.02; n=$((n+1)); done) & wait",
            200
        ),
        Error::TimedOut { .. }
    ));
    // Far more than is kept, and more than a pipe holds.
    match start(
        "head -c 500000 /dev/zero | tr '\\0' x >&2; echo >&2; echo end >&2",
        5000,
    ) {
        Error::Connect(failure) => assert_eq!(failure.message(), "end"),
        error => panic!("{error}"),
    }
    let scratch = Scratch::new();
    let missing = Sftp::from_command(Command::new(scratch.path("missing-ssh")), quick());
    assert!(matches!(missing, Err(Error::Spawn { .. })));
}

/// The thread that reads it must not stay for as long as the descendant does.
#[test]
fn inherited_stdout_is_let_go_when_the_session_ends() {
    let scratch = Scratch::new();
    let marker = scratch.path("stdout-probe");
    let command = common::inherited_pipe_command(&marker, 1);
    let options = SessionOptions {
        connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(100)).unwrap(),
        ..quick()
    };
    // The process is gone at once. Whether the opening message still went out
    // decides which error this is.
    drop(Sftp::from_command(command, options).unwrap_err());
    common::probe(&marker);
}

#[test]
fn resume_respects_exclusive_creation_even_with_a_saved_offset() {
    let dir = Scratch::new();
    let path = dir.remote("file");
    fs::write(dir.path("file"), b"original").unwrap();
    let (_peer, mut sftp) = connect();
    let options = UploadOptions {
        overwrite: straumr_sftp::Overwrite::Exclusive,
        ..UploadOptions::default()
    };
    let mut checkpoint = UploadCheckpoint::resume(
        path.clone(),
        straumr_sftp::Offset::new(3),
        straumr_sftp::Provenance::Unknown,
    );
    let before = checkpoint.clone();
    let result = sftp.upload_with(&path, &b"new"[..], &options, &mut checkpoint);
    assert!(
        matches!(result, Err(Error::CheckpointMismatch)),
        "{result:?}"
    );
    assert_eq!(checkpoint, before);
    assert_eq!(fs::read(dir.path("file")).unwrap(), b"original");

    let mut checkpoint = UploadCheckpoint::resume(
        path.clone(),
        straumr_sftp::Offset::new(3),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    sftp.upload_with(&path, &b"new"[..], &options, &mut checkpoint)
        .unwrap();
    assert_eq!(fs::read(dir.path("file")).unwrap(), b"orinew");
}

#[test]
fn write_at_respects_append_even_at_the_largest_offset() {
    let dir = Scratch::new();
    fs::write(dir.path("file"), b"first").unwrap();
    let options = SessionOptions {
        chunk_size: ChunkSize::new(2).unwrap(),
        ..quick()
    };
    let (_peer, mut sftp) = filesystem::blocking(options);
    let file = sftp
        .open(
            dir.remote("file"),
            OpenOptions::write().append(),
            &AttrPatch::default(),
        )
        .unwrap();
    sftp.write_at(&file, straumr_sftp::Offset::new(u64::MAX), b"second")
        .unwrap();
    sftp.close_file(file).unwrap();
    assert_eq!(fs::read(dir.path("file")).unwrap(), b"firstsecond");
}
