//! Transfers against a filesystem peer over pipes.

use crate::common;

use std::fs;
use std::io::{self, Read};

use std::process::Command;
use std::time::{Duration, Instant};

use common::{Peer, Scratch, filesystem, pattern, quick};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use straumr_sftp::Owner;
use straumr_sftp::{
    ChunkSize, DownloadCheckpoint, DownloadOptions, Error, Length, SessionOptions, Sftp,
    TransferWindow, UploadCheckpoint, UploadOptions,
};

fn connect() -> (Peer, Sftp) {
    filesystem::blocking(quick())
}

#[test]
fn the_server_offers_what_we_use() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::the_server_offers_what_we_use(&mut sftp);
    sftp.close().unwrap();
}

#[test]
fn files_of_every_awkward_size_survive_the_round_trip() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::files_of_every_awkward_size_survive_the_round_trip(&mut sftp);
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
    let (_peer, mut sftp) = connect();
    let file = common::remote("file");
    // The real filesystem can give both owner fields the same value.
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

    straumr_test_sftp::blocking::metadata_and_names(&mut sftp);
}

#[test]
fn directories_and_listings() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::directories_and_listings(&mut sftp);
}

#[test]
fn the_two_renames_differ_on_an_existing_target() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::the_two_renames_differ_on_an_existing_target(&mut sftp);
}

#[test]
fn open_files_are_read_and_written_in_place() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::open_files_are_read_and_written_in_place(&mut sftp);
}

#[test]
fn an_atomic_upload_leaves_the_target_or_the_new_file() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::an_atomic_upload_leaves_the_target_or_the_new_file(&mut sftp);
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
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::a_resume_drops_what_lies_beyond_the_checkpoint(&mut sftp);
}

#[test]
fn a_download_does_not_resume_onto_another_version() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::a_download_does_not_resume_onto_another_version(&mut sftp);
}

#[test]
fn a_refused_download_leaves_the_local_file_alone() {
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::a_refused_download_leaves_the_local_file_alone(&mut sftp);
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
    let (_peer, mut sftp) = connect();
    straumr_test_sftp::blocking::resume_respects_exclusive_creation_even_with_a_saved_offset(
        &mut sftp,
    );
}

#[test]
fn write_at_respects_append_even_at_the_largest_offset() {
    let options = SessionOptions {
        chunk_size: ChunkSize::new(2).unwrap(),
        ..quick()
    };
    let (_peer, mut sftp) = filesystem::blocking(options);
    straumr_test_sftp::blocking::write_at_respects_append_even_at_the_largest_offset(&mut sftp);
}
