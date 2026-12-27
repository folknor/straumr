//! Servers that lie, stall or vanish.

mod common;

use straumr_sftp::proto::StatusCode;
use straumr_sftp::{Change, Extension, Limit, PathFault, PipeOp, RemoteName, RemotePath, Timeout};

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use straumr_sftp::proto::kinds::{
    self as kind, CLOSE, EXTENDED, FSTAT, MKDIR, OPEN, OPENDIR, READ, READDIR, REMOVE, STAT, WRITE,
};
use straumr_sftp::{
    Attrs, DownloadCheckpoint, DownloadOptions, Error, Leftover, Length, Publication,
    SessionOptions, UploadCheckpoint, UploadOptions,
};

#[test]
fn caller_supplied_remote_name() {
    for (name, expected) in [
        (&b""[..], PathFault::Empty),
        (b"a\0b", PathFault::Nul),
        (b".", PathFault::InvalidComponent),
        (b"..", PathFault::InvalidComponent),
        (b"a/b", PathFault::InvalidComponent),
    ] {
        assert!(
            matches!(RemoteName::new(name), Err(Error::InvalidPath(reason)) if reason == expected)
        );
    }
    let directory = RemotePath::new("/out").unwrap();
    let name = RemoteName::new("report").unwrap();
    assert_eq!(directory.join(&name).as_bytes(), b"/out/report");
    let raw = RemoteName::new(b"a:\\b\xff").unwrap();
    assert_eq!(directory.join(&raw).as_bytes(), b"/out/a:\\b\xff");
    assert_eq!(raw.as_local(), None);
}

#[test]
fn pipe_read_error_keeps_its_subject() {
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    let result = straumr_sftp::Sftp::from_io(BrokenReader, io::sink(), None, quick());
    let Err(Error::Connect(failure)) = result else {
        panic!("the read failure should stop SFTP startup");
    };
    let error = failure.io.expect("pipe error");
    assert_eq!(error.operation, PipeOp::ReadOutput);
    assert_eq!(error.source.kind(), io::ErrorKind::PermissionDenied);
}

/// What is in the buffer behind the real bytes is old, and no message of the
/// server.
#[test]
fn a_reader_that_claims_more_than_the_buffer_holds_is_not_believed() {
    struct Boastful;
    impl Read for Boastful {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let version = version(&[]);
            buf[..version.len()].copy_from_slice(&version);
            Ok(buf.len() + 1)
        }
    }

    let result = straumr_sftp::Sftp::from_io(Boastful, io::sink(), None, quick());
    let Err(Error::Connect(failure)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(failure.io.unwrap().operation, PipeOp::ReadOutput);
}

const POSIX_RENAME: &[(&str, &str)] = &[(Extension::POSIX_RENAME.name, "1")];

/// Serves `content` as any file, with `chunk` bytes per reply at most.
fn file(content: Vec<u8>, chunk: usize) -> impl FnMut(&Seen) -> Option<Vec<u8>> + Send {
    move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            CLOSE => status(r.id, StatusCode::Ok.as_raw()),
            FSTAT => attrs(r.id, content.len() as u64, 1),
            READ => {
                let (offset, len) = r.range();
                let rest = content
                    .get(usize::try_from(offset).unwrap_or(usize::MAX)..)
                    .unwrap_or_default();
                match rest.len().min(len as usize).min(chunk) {
                    0 => status(r.id, StatusCode::Eof.as_raw()),
                    n => data(r.id, &rest[..n]),
                }
            }
            kind => panic!("request {kind}"),
        })
    }
}

#[test]
fn a_fresh_download_without_fstat_reads_to_eof() {
    let mut serve = file(b"content".to_vec(), 7);
    let mut sftp = answering(quick(), &[], move |r| {
        if r.kind == FSTAT {
            return Some(status(r.id, StatusCode::OpUnsupported.as_raw()));
        }
        serve(r)
    });
    let mut output = Vec::new();
    let count = sftp.download(common::remote("/a"), &mut output).unwrap();
    assert_eq!(count, 7);
    assert_eq!(output, b"content");
}

#[test]
fn a_protocol_error_during_startup_is_reported_as_such() {
    for (reply, text) in [
        (vec![0, 0, 0, 0], "length"),
        (vec![255, 255, 255, 255], "length"),
        (b"motd: hello\n".to_vec(), "text instead of SFTP"),
        (
            fields().u32(2).message(straumr_sftp::proto::kinds::VERSION),
            "version 2",
        ),
        (status(0, StatusCode::Ok.as_raw()), "unknown request"),
    ] {
        let error = scripted(quick(), move |_, write| write.write_all(&reply)).unwrap_err();
        assert!(
            matches!(&error, Error::Protocol { violation, .. } if violation.to_string().contains(text)),
            "{error}"
        );
    }
}

#[test]
fn a_server_that_says_nothing_hits_the_connect_timeout() {
    // By hand here and below: a bound on real time would fail on a busy machine.
    let clock = HandClock::new();
    clock.run_out(Duration::from_secs(5), || true);
    let options = on(&clock);
    let error = scripted(options, |read, _| {
        read.read_to_end(&mut Vec::new()).map(drop)
    })
    .unwrap_err();
    assert!(
        matches!(
            error,
            Error::TimedOut {
                limit: Timeout::Connect,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn a_reply_to_an_unknown_request_ends_the_session() {
    let mut sftp = answering(quick(), &[], |r| {
        Some(status(r.id + 1, StatusCode::Ok.as_raw()))
    });
    assert!(matches!(
        sftp.stat(common::remote("/a")),
        Err(Error::Protocol { .. })
    ));
    assert!(!sftp.is_usable());
    assert!(matches!(
        sftp.stat(common::remote("/a")),
        Err(Error::Disconnected)
    ));
}

#[test]
fn a_trickle_of_bytes_is_not_progress() {
    let clock = HandClock::new();
    let mut sftp = scripted(on(&clock), move |read, write| {
        write.write_all(&version(&[]))?;
        let request = read_request(read)?;
        for byte in attrs(request.id, 1, 1) {
            write.write_all(&[byte])?;
            clock.advance(Duration::from_secs(1));
        }
        read.read_to_end(&mut Vec::new()).map(drop)
    })
    .unwrap();
    assert!(matches!(
        sftp.stat(common::remote("/a")),
        Err(Error::TimedOut {
            limit: Timeout::Idle,
            ..
        })
    ));
}

#[test]
fn the_deadline_holds_against_a_busy_server() {
    // Every reply is prompt and carries one byte of an endless file.
    let clock = HandClock::new();
    let mut sftp = answering(on(&clock), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
            READ => {
                clock.advance(Duration::from_millis(10));
                data(r.id, b"x")
            }
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    sftp.set_deadline(Duration::from_millis(300));
    let error = sftp
        .download(common::remote("/endless"), io::sink())
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::TimedOut {
                limit: Timeout::Deadline,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn a_server_that_stops_reading_cannot_hold_an_upload() {
    let clock = HandClock::new();
    let (release, stopped) = mpsc::channel::<()>();
    let mut sftp = scripted(on(&clock), move |read, write| {
        write.write_all(&version(&[]))?;
        let open = read_request(read)?;
        write.write_all(&handle(open.id, b"h"))?;
        // Leave the upload in the pipe until the client has timed out.
        read_request(read)?;
        clock.run_out(Duration::from_secs(5), || true);
        let _released = stopped.recv();
        Ok(())
    })
    .unwrap();
    let error = sftp
        .upload(common::remote("/a"), io::repeat(7))
        .unwrap_err();
    drop(release);
    assert!(matches!(error, Error::TimedOut { .. }), "{error}");
}

#[test]
fn both_sides_writing_at_once_do_not_deadlock() {
    // The server sends a reply as large as it can for every write it reads,
    // without reading ahead. The pipes hold far less than one window.
    let padded = |id| {
        fields()
            .u32(id)
            .u32(0)
            .bytes(&[b'.'; 100_000])
            .bytes(b"")
            .message(straumr_sftp::proto::kinds::STATUS)
    };
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
            _ => padded(r.id),
        })
    });
    assert_eq!(
        sftp.upload(common::remote("/a"), io::repeat(1).take(5_000_000))
            .unwrap(),
        5_000_000
    );
}

#[test]
fn transfer_limits_without_an_extension() {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(128 * 1024).unwrap(),
        ..quick()
    };
    let sftp = answering(options, &[], |r| panic!("request {}", r.kind));
    let limits = sftp.transfer_limits();
    assert_eq!((limits.read_bytes, limits.write_bytes), (32768, 32768));
    assert_eq!(limits.requests, 64);
}

#[test]
fn listing_budget_includes_the_filename() {
    let limit = size_of::<straumr_sftp::DirEntry>();
    let options = SessionOptions {
        max_listing_bytes: limit,
        ..quick()
    };
    let mut sftp = answering(options, &[], |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR => names(r.id, &[b"a"]),
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    assert!(matches!(
        sftp.read_dir(common::remote("/")),
        Err(Error::LimitExceeded(Limit::ListingBytes { limit: n })) if n == limit
    ));
    assert!(sftp.is_usable());
}

#[test]
fn an_endless_listing_is_cut_off() {
    const ENTRIES: [[&[u8]; 2]; 2] = [[b"a", b"b"], [b".", b".."]];
    for entries in &ENTRIES {
        let options = SessionOptions {
            max_entries: 1000,
            ..quick()
        };
        let mut sftp = answering(options, &[], move |r| {
            Some(match r.kind {
                OPENDIR => handle(r.id, b"d"),
                READDIR => names(r.id, entries),
                _ => status(r.id, StatusCode::Ok.as_raw()),
            })
        });
        let error = sftp.read_dir(common::remote("/")).unwrap_err();
        assert!(
            matches!(
                error,
                Error::LimitExceeded(Limit::MaxEntries { limit: 1000 })
            ),
            "{error}"
        );
        assert!(sftp.is_usable(), "the server kept to the protocol");
    }
}

fn listing_of(name: &'static [u8]) -> straumr_sftp::Result<Vec<straumr_sftp::DirEntry>> {
    let mut sent = false;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR if !std::mem::replace(&mut sent, true) => names(r.id, &[b".", name, b".."]),
            READDIR => status(r.id, StatusCode::Eof.as_raw()),
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    let result = sftp.read_dir(common::remote("/in"));
    assert!(sftp.is_usable());
    assert!(matches!(sftp.read_dir(common::remote("/in")), Ok(entries) if entries.is_empty()));
    result
}

#[test]
fn names_that_are_paths_are_refused() {
    for name in [
        b"".as_slice(),
        b"/",
        b"../x",
        b"/etc/passwd",
        b"a/b",
        b"a\0b",
    ] {
        let error = listing_of(name).unwrap_err();
        assert!(matches!(error, Error::UnsafeName(_)), "{name:?}: {error}");
    }
    // Harmless on the server, not all of them here.
    for (name, local) in [
        (b"order.edi".as_slice(), true),
        ("ordre-æøå.edi".as_bytes(), true),
        (b"...x", true),
        (b"COMMON.txt", true),
        (b"\xff", false),
        (b"..\\x", false),
        (b"C:x", false),
        (b"x\x1b[2J", false),
        (b"con.txt", false),
        (b"COM1", false),
        ("lpt\u{b2}.a".as_bytes(), false),
        (b"x.", false),
        (b"x ", false),
    ] {
        let entries = listing_of(name).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_bytes(), name);
        assert_eq!(entries[0].name.as_local().is_some(), local, "{name:?}");
        assert!(!entries[0].name.to_string().contains('\x1b'));
        assert_eq!(
            remote("/in").join(&entries[0].name).as_bytes(),
            [b"/in/", name].concat()
        );
    }
}

#[test]
fn an_error_in_the_middle_of_a_listing_is_not_its_end() {
    let mut first = true;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR if std::mem::take(&mut first) => names(r.id, &[b"a"]),
            READDIR => status(r.id, StatusCode::Failure.as_raw()),
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    assert_eq!(
        sftp.read_dir(common::remote("/")).unwrap_err().status(),
        Some(StatusCode::Failure)
    );
}

#[test]
fn text_in_an_error_is_made_safe_to_print() {
    let mut sftp = answering(quick(), &[], |r| {
        let body = fields()
            .u32(r.id)
            .u32(3)
            .bytes(b"no\x1b[2J\r\nroot: ok")
            .bytes(b"");
        Some(body.message(straumr_sftp::proto::kinds::STATUS))
    });
    let path = format!("/a\nb{}", "x".repeat(160));
    let error = sftp.stat(common::remote(&path)).unwrap_err();
    assert!(error.to_string().contains(&path.replace('\n', "\\n")));
    assert!(error.is_permission_denied());
    assert!(!error.to_string().contains(char::is_control), "{error}");
}

#[test]
fn bad_paths_are_refused_before_anything_is_sent() {
    let mut sftp = answering(quick(), &[], |r| panic!("request {}", r.kind));
    assert!(matches!(
        RemotePath::new(""),
        Err(Error::InvalidPath(PathFault::Empty))
    ));
    assert!(matches!(
        RemotePath::new("a\0b"),
        Err(Error::InvalidPath(PathFault::Nul))
    ));
    assert!(matches!(
        straumr_sftp::SymlinkTarget::new("b\0"),
        Err(Error::InvalidPath(PathFault::Nul))
    ));
    assert!(matches!(
        sftp.upload_atomic(
            common::remote("/dir/"),
            io::empty(),
            &UploadOptions::default()
        ),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn invalid_atomic_destinations_and_server_paths_are_rejected() {
    let mut sftp = answering(quick(), POSIX_RENAME, |r| {
        Some(match r.kind {
            kind::REALPATH => names(r.id, &[b""]),
            kind::READLINK => names(r.id, &[b"a\0b"]),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    for dest in ["/dir/", ".", "/dir/.."] {
        assert!(matches!(
            sftp.upload_atomic(common::remote(dest), io::empty(), &UploadOptions::default()),
            Err(Error::InvalidPath(PathFault::MissingFileName))
        ));
    }
    assert!(matches!(
        sftp.real_path(common::remote(".")),
        Err(Error::Protocol { .. })
    ));
    assert!(matches!(
        sftp.read_link(common::remote("link")),
        Err(Error::Protocol { .. })
    ));
}

#[test]
fn short_reads_are_completed() {
    let content = pattern(100_000);
    for chunk in [1000, 4097, 32_768] {
        let mut sftp = answering(quick(), &[], file(content.clone(), chunk));
        assert_eq!(
            sftp.read(common::remote("/a"), 100_000).unwrap(),
            content,
            "{chunk}"
        );
    }
}

#[test]
fn replies_out_of_order_are_put_in_order() {
    let content = pattern(500_000);
    let served = content.clone();
    let mut sftp = scripted(quick(), move |read, write| {
        write.write_all(&version(&[]))?;
        let mut answer = file(served.clone(), usize::MAX);
        let mut held = Vec::new();
        let mut reads = 0;
        loop {
            let request = read_request(read)?;
            let reply = answer(&request).unwrap();
            if request.kind != READ {
                write.write_all(&reply)?;
                continue;
            }
            held.push(reply);
            reads += 1;
            // 500 000 bytes are sixteen reads, all asked for at once.
            if reads == 16 {
                for reply in held.drain(..).rev() {
                    write.write_all(&reply)?;
                }
            }
        }
    })
    .unwrap();
    assert_eq!(sftp.read(common::remote("/a"), 500_000).unwrap(), content);
}

#[test]
fn the_size_limit_holds_for_every_kind_of_file() {
    for length in [Length::Stat, Length::UntilEof] {
        for (max, fits) in [(9_999, false), (10_000, true), (10_001, true)] {
            let mut sftp = answering(quick(), &[], file(pattern(10_000), usize::MAX));
            let options = DownloadOptions {
                length,
                max_size: Some(max),
                ..DownloadOptions::default()
            };
            let mut got = Vec::new();
            let result = sftp.download_with(
                common::remote("/a"),
                &mut got,
                &options,
                &mut DownloadCheckpoint::default(),
            );
            assert!(got.len() as u64 <= max);
            match result {
                Ok(size) => assert!(fits && size == 10_000),
                Err(Error::LimitExceeded(Limit::MaxSize { limit })) => {
                    assert!(!fits && max == limit);
                }
                Err(error) => panic!("{error}"),
            }
            assert!(sftp.is_usable());
        }
    }
}

#[test]
fn a_file_without_a_meaningful_size_is_read_to_its_end_on_request() {
    let content = pattern(10_000);
    let reads = Arc::new(Mutex::new(0));
    let count = Arc::clone(&reads);
    let mut inner = file(content.clone(), 997);
    let mut sftp = answering(quick(), &[], move |r| match r.kind {
        FSTAT => Some(attrs(r.id, 0, 1)),
        kind => {
            *count.lock().unwrap() += u32::from(kind == READ);
            inner(r)
        }
    });
    let mut download = |length| {
        let options = DownloadOptions {
            length,
            ..DownloadOptions::default()
        };
        let mut got = Vec::new();
        sftp.download_with(
            common::remote("/a"),
            &mut got,
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap();
        got
    };
    assert_eq!(download(Length::Stat), b"");
    assert_eq!(*reads.lock().unwrap(), 0);
    assert!(download(Length::UntilEof) == content);
    assert_eq!(download(Length::Stat), b"");
}

#[test]
fn a_file_that_shrinks_or_changes_is_reported() {
    // Says 5000 bytes, has 3000.
    let mut inner = file(pattern(3000), usize::MAX);
    let mut sftp = answering(quick(), &[], move |r| match r.kind {
        FSTAT => Some(attrs(r.id, 5000, 1)),
        _ => inner(r),
    });
    let mut checkpoint = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(common::remote("/a"), io::sink(), &options, &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::Changed(Change::EarlyEof)), "{error}");
    assert_eq!(checkpoint, DownloadCheckpoint::default());

    // Gets a new modification time during the transfer.
    let changing = || {
        let mut inner = file(pattern(3000), usize::MAX);
        let mut time = 0;
        answering(quick(), &[], move |r| match r.kind {
            FSTAT => {
                time += 1;
                Some(attrs(r.id, 3000, time))
            }
            _ => inner(r),
        })
    };
    assert!(matches!(
        changing().download(common::remote("/a"), io::sink()),
        Err(Error::Changed(Change::DuringTransfer))
    ));
    let options = DownloadOptions {
        allow_changes: true,
        ..DownloadOptions::default()
    };
    let size = changing()
        .download_with(
            common::remote("/a"),
            io::sink(),
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap();
    assert_eq!(size, 3000);
}

/// Accepts a number of bytes, then fails.
struct Full(Vec<u8>, usize);

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = (self.1 - self.0.len()).min(buf.len()).min(777);
        if room == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.0.extend(&buf[..room]);
        Ok(room)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_sink_leaves_an_exact_checkpoint_and_a_usable_session() {
    let content = pattern(300_000);
    let mut sftp = answering(quick(), &[], file(content.clone(), usize::MAX));
    let mut sink = Full(Vec::new(), 123_456);
    let mut checkpoint = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(common::remote("/a"), &mut sink, &options, &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::Local { .. }), "{error}");
    assert_eq!(checkpoint.offset(), 123_456);
    assert!(matches!(
        sftp.download_with(common::remote("/b"), &mut sink, &options, &mut checkpoint),
        Err(Error::CheckpointMismatch)
    ));
    sink.1 = usize::MAX;
    let size = sftp
        .download_with(common::remote("/a"), &mut sink, &options, &mut checkpoint)
        .unwrap();
    assert_eq!(size, 300_000);
    assert!(sink.0 == content);
}

#[test]
fn an_upload_checkpoint_stops_at_the_first_failed_write() {
    let (sender, handles) = mpsc::channel();
    let mut writes = 0;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            // The fourth write fails, and those after it succeed.
            WRITE => {
                writes += 1;
                status(r.id, if writes == 4 { 4 } else { 0 })
            }
            CLOSE => {
                sender.send(r.field().0.to_vec()).unwrap();
                status(r.id, StatusCode::Ok.as_raw())
            }
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::default();
    let source = pattern(1_000_000);
    let error = sftp
        .upload_with(
            common::remote("/a"),
            source.as_slice(),
            &UploadOptions::default(),
            &mut checkpoint,
        )
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    assert_eq!(checkpoint.offset(), 3 * 32 * 1024);
    assert_eq!(handles.recv().unwrap(), b"h", "the file was closed");
    assert!(sftp.is_usable());
}

#[test]
fn resume_requires_a_size_from_the_open_file() {
    for code in [4, 8] {
        let mut sftp = answering(quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => status(r.id, code),
                CLOSE => status(r.id, StatusCode::Ok.as_raw()),
                kind => panic!("request {kind}"),
            })
        });
        let mut checkpoint = UploadCheckpoint::resume(remote("/a"), 11, true);
        let options = UploadOptions::default();
        let error = sftp
            .upload_with(common::remote("/a"), io::empty(), &options, &mut checkpoint)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Unsupported(straumr_sftp::Capability::OpenFileSize)
        ));
    }
}

#[test]
fn an_upload_resumes_only_onto_a_long_enough_file() {
    let mut sftp = answering(quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, 10, 1),
            CLOSE => status(r.id, StatusCode::Ok.as_raw()),
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::resume(remote("/a"), 11, true);
    let options = UploadOptions::default();
    let error = sftp
        .upload_with(common::remote("/a"), io::empty(), &options, &mut checkpoint)
        .unwrap_err();
    assert!(
        matches!(error, Error::Changed(Change::ShorterThanCheckpoint)),
        "{error}"
    );
    assert_eq!(checkpoint, UploadCheckpoint::default());
}

#[test]
fn a_failed_close_or_wrong_size_fails_the_upload() {
    for (size, close) in [(5, 4), (4, 0)] {
        let mut closes = 0;
        let mut sftp = answering(quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => attrs(r.id, size, 1),
                CLOSE => {
                    closes += 1;
                    assert_eq!(closes, 1);
                    status(r.id, close)
                }
                _ => status(r.id, StatusCode::Ok.as_raw()),
            })
        });
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let result = sftp.upload_with(
            common::remote("/a"),
            &b"12345"[..],
            &options,
            &mut checkpoint,
        );
        match result.unwrap_err() {
            Error::SizeMismatch {
                expected: 5,
                actual: 4,
            } => assert_eq!(size, 4),
            error => assert_eq!((error.status(), size), (Some(StatusCode::Failure), 5)),
        }
        assert_eq!(checkpoint == UploadCheckpoint::default(), size == 4);
        sftp.remove_file(common::remote("/a")).unwrap();
    }
}

/// A server for atomic uploads: `fault` picks the status for a request or ends
/// the connection.
fn atomic(
    fault: impl Fn(&Seen) -> Option<u32> + Send + 'static,
) -> (straumr_sftp::Sftp, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let kinds = Arc::clone(&log);
    let sftp = answering(quick(), POSIX_RENAME, move |r| {
        kinds.lock().unwrap().push(r.kind);
        Some(match fault(r)? {
            0 if r.kind == OPEN => handle(r.id, b"h"),
            0 if r.kind == FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
            code => status(r.id, code),
        })
    });
    (sftp, log)
}

#[test]
fn a_failed_atomic_upload_removes_only_its_own_file() {
    // Which request fails, and what must follow it.
    use straumr_sftp::Op;
    for (bad, expected, rest) in [
        (OPEN, Op::Open, &[][..]),
        (WRITE, Op::Write, &[CLOSE, REMOVE]),
        (CLOSE, Op::Close, &[REMOVE]),
        (EXTENDED, Op::PosixRename, &[REMOVE]),
    ] {
        let (mut sftp, log) = atomic(move |r| Some(if r.kind == bad { 4 } else { 0 }));
        let error = sftp
            .upload_atomic(common::remote("/d/a"), &b"x"[..], &UploadOptions::default())
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::Failure), "{bad}");
        assert!(matches!(error, Error::Status {operation, ..} if operation == expected));
        let log = log.lock().unwrap();
        let after = log.iter().position(|&kind| kind == bad).unwrap() + 1;
        assert_eq!(&log[after..], rest, "{bad}");
        if bad != OPEN {
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.publication, Publication::NotPublished);
            assert_eq!(record.leftover, Leftover::None);
            assert!(record.temporary.as_bytes().starts_with(b"/d/.straumr-"));
        }
    }
}

#[test]
fn a_temporary_file_that_stays_is_reported() {
    let (mut sftp, _) = atomic(|r| {
        Some(if matches!(r.kind, EXTENDED | REMOVE) {
            3
        } else {
            0
        })
    });
    let options = UploadOptions::default();
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    assert!(error.is_permission_denied(), "{error}");
    assert_eq!(
        sftp.interrupted_upload().unwrap().leftover,
        Leftover::Present
    );
}

/// Over NFS a rename that is sent again after it was done finds its source gone.
#[test]
fn a_refused_rename_without_a_file_to_remove_is_an_unknown_outcome() {
    let absent = StatusCode::NoSuchFile.as_raw();
    for code in [absent, StatusCode::Failure.as_raw()] {
        for exclusive in [false, true] {
            let (mut sftp, log) = atomic(move |r| {
                Some(match r.kind {
                    EXTENDED | kind::RENAME => code,
                    REMOVE => absent,
                    _ => 0,
                })
            });
            let options = UploadOptions {
                exclusive,
                ..UploadOptions::default()
            };
            let error = sftp
                .upload_atomic(remote("/a"), &b"x"[..], &options)
                .unwrap_err();
            assert_eq!(error.status(), None);
            assert!(!error.is_not_found());
            let Error::CommitUnknown { temporary, source } = &error else {
                panic!("{error}");
            };
            assert!(
                matches!(&**source, Error::Status { path, .. } if *path == remote("/a")),
                "{source}"
            );
            assert_eq!(source.status().map(StatusCode::as_raw), Some(code));
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(&record.temporary, temporary);
            assert_eq!(record.publication, Publication::Unknown);
            assert_eq!(record.leftover, Leftover::None);
            assert!(sftp.is_usable());
            let rename = if exclusive { kind::RENAME } else { EXTENDED };
            assert!(log.lock().unwrap().ends_with(&[rename, REMOVE]));
        }
    }

    // Without a rename nothing contradicts anything.
    let (mut sftp, _) = atomic(move |r| {
        Some(match r.kind {
            WRITE => 4,
            REMOVE => absent,
            _ => 0,
        })
    });
    let error = sftp
        .upload_atomic(remote("/a"), &b"x"[..], &UploadOptions::default())
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication, Publication::NotPublished);
    assert_eq!(record.leftover, Leftover::None);
}

#[test]
fn a_connection_lost_during_the_rename_is_an_unknown_outcome() {
    let (mut sftp, _) = atomic(|r| (r.kind != EXTENDED).then_some(0));
    let options = UploadOptions::default();
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    let Error::CommitUnknown { temporary, source } = &error else {
        panic!("{error}");
    };
    assert!(matches!(**source, Error::Closed(_)));
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(&record.temporary, temporary);
    assert_eq!(record.publication, Publication::Unknown);
    assert_eq!(record.leftover, Leftover::Unknown);

    // Lost earlier, the target is certainly untouched.
    let (mut sftp, _) = atomic(|r| (r.kind != WRITE).then_some(0));
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication, Publication::NotPublished);
    assert_eq!(record.leftover, Leftover::Present);
}

#[test]
fn write_at_checks_the_whole_range_before_sending_any_chunk() {
    let mut sftp = answering(
        SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(1).unwrap(),
            ..quick()
        },
        &[],
        |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                WRITE => {
                    assert_eq!(r.range(), (u64::MAX - 1, 1));
                    assert_eq!(r.written(), b"a");
                    status(r.id, 0)
                }
                CLOSE => status(r.id, 0),
                kind => panic!("request {kind}"),
            })
        },
    );
    let file = sftp
        .open(
            remote("/a"),
            straumr_sftp::OpenOptions::write(),
            &Attrs::default(),
        )
        .unwrap();
    sftp.write_at(&file, u64::MAX - 1, b"a").unwrap();
    assert!(matches!(
        sftp.write_at(&file, u64::MAX - 1, b"bc"),
        Err(Error::LimitExceeded(Limit::Offset))
    ));
    sftp.close_file(file).unwrap();
}

#[test]
fn upload_does_not_queue_an_overflowing_chunk_for_cleanup_to_send() {
    let mut sftp = answering(quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, u64::MAX, 1),
            kind::FSETSTAT | CLOSE => status(r.id, 0),
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::resume(remote("/a"), u64::MAX, true);
    assert!(matches!(
        sftp.upload_with(
            remote("/a"),
            &b"x"[..],
            &UploadOptions::default(),
            &mut checkpoint
        ),
        Err(Error::LimitExceeded(Limit::Offset))
    ));
    assert!(sftp.is_usable());
}

#[test]
fn a_dropped_file_is_closed_before_the_next_operation() {
    let mut closed = false;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            CLOSE => {
                assert!(!closed);
                assert_eq!(r.field().0, b"h");
                closed = true;
                status(r.id, 0)
            }
            REMOVE => {
                assert!(closed);
                status(r.id, 0)
            }
            kind => panic!("request {kind}"),
        })
    });
    let file = sftp
        .open(
            remote("/a"),
            straumr_sftp::OpenOptions::read(),
            &Attrs::default(),
        )
        .unwrap();
    drop(file);
    sftp.remove_file(remote("/a")).unwrap();
}

/// Some servers store the last of the data only at the close, and report a full
/// disk there. A file opened only to read has nothing to lose.
#[test]
fn a_refused_close_of_a_dropped_file_is_told_if_it_was_open_for_writing() {
    use straumr_sftp::{Mutation, OpenOptions, Outcome};
    for options in [
        OpenOptions::read(),
        OpenOptions::write(),
        OpenOptions::read_write(),
        OpenOptions::write().append(),
    ] {
        let mut sftp = answering(quick(), &[], |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                CLOSE => status(r.id, StatusCode::Failure.as_raw()),
                kind => panic!("request {kind}"),
            })
        });
        let file = sftp.open(remote("/a"), options, &Attrs::default()).unwrap();
        drop(file);
        match sftp.close() {
            Ok(()) => assert_eq!(options, OpenOptions::read()),
            Err(Error::Unsettled { dropped, source }) => {
                assert_ne!(options, OpenOptions::read());
                assert!(source.is_none(), "{source:?}");
                let [change] = &dropped.changes[..] else {
                    panic!("{dropped:?}");
                };
                assert_eq!(change.change, Mutation::CloseFile { path: remote("/a") });
                assert!(matches!(change.outcome, Outcome::Refused { .. }));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn a_file_from_another_session_is_refused() {
    let server = || answering(quick(), &[], file(pattern(10), 10));
    let (mut one, mut two) = (server(), server());
    let file = one
        .open(
            common::remote("/a"),
            straumr_sftp::OpenOptions::read(),
            &Attrs::default(),
        )
        .unwrap();
    assert!(matches!(two.file_attrs(&file), Err(Error::ForeignHandle)));
    let mut buf = [0; 20];
    assert_eq!(one.read_at(&file, 4, &mut buf).unwrap(), 6);
    one.close_file(file).unwrap();
}

#[test]
fn the_interrupt_is_called_when_the_session_ends() {
    let (server_read, client_write) = io::pipe().unwrap();
    let (client_read, _server_write) = io::pipe().unwrap();
    let (sender, called) = mpsc::channel();
    let clock = HandClock::new();
    clock.run_out(Duration::from_secs(5), || true);
    let options = on(&clock);
    let interrupt = Box::new(move || sender.send(()).unwrap());
    let result = straumr_sftp::Sftp::from_io(client_read, client_write, Some(interrupt), options);
    assert!(matches!(result, Err(Error::TimedOut { .. })));
    called.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(server_read);
}

#[test]
fn only_a_missing_fstat_is_forgiven() {
    for (code, fine) in [(8, true), (4, true), (3, false), (2, false)] {
        let mut sftp = answering(quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => status(r.id, code),
                _ => status(r.id, StatusCode::Ok.as_raw()),
            })
        });
        assert_eq!(
            sftp.upload(common::remote("/a"), &b"x"[..]).is_ok(),
            fine,
            "{code}"
        );
    }
}

#[test]
fn an_exclusive_upload_continues_in_the_file_it_made() {
    let mut exists = false;
    let mut failed = false;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => {
                let exclusive = r.field().1[3] & 0x20 != 0;
                if exclusive && std::mem::replace(&mut exists, true) {
                    status(r.id, StatusCode::Failure.as_raw())
                } else {
                    handle(r.id, b"h")
                }
            }
            FSTAT => attrs(r.id, 0, 1),
            WRITE if !std::mem::replace(&mut failed, true) => {
                status(r.id, StatusCode::Failure.as_raw())
            }
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    let options = UploadOptions {
        exclusive: true,
        ..UploadOptions::default()
    };
    let mut checkpoint = UploadCheckpoint::default();
    let data = &b"x"[..];
    sftp.upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert_eq!((checkpoint.offset(), checkpoint.created()), (0, true));
    // The second attempt gets past the open. This server then states a size
    // of zero, so the upload as a whole still fails.
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::SizeMismatch { .. }), "{error}");
    // Somebody else may have written to it or replaced it, so it counts as
    // somebody else's from here on, and that is refused.
    assert_eq!(checkpoint, UploadCheckpoint::default());
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    assert!(!checkpoint.created());
    // A caller who knows better goes on in it, from the start.
    let mut known = UploadCheckpoint::resume(remote("/a"), 0, true);
    let sent = sftp
        .upload_with(common::remote("/a"), &b""[..], &options, &mut known)
        .unwrap();
    assert_eq!((sent, known.created()), (0, true));

    // The same goes for a file that is shorter than the checkpoint.
    let mut longer = UploadCheckpoint::resume(remote("/a"), 1, true);
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut longer)
        .unwrap_err();
    assert!(
        matches!(error, Error::Changed(Change::ShorterThanCheckpoint)),
        "{error}"
    );
    assert_eq!(longer, UploadCheckpoint::default());
}

#[test]
fn attributes_without_content_count_against_a_listing() {
    // Thirty thousand empty pairs per entry: small on the wire, not in memory.
    let mut attrs = fields().u32(0x8000_0000).u32(30_000);
    for _ in 0..30_000 {
        attrs = attrs.bytes(b"").bytes(b"");
    }
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR => {
                let mut body = fields().u32(r.id).u32(1).bytes(b"a").bytes(b"");
                body.0.extend(&attrs.0);
                body.message(straumr_sftp::proto::kinds::NAME)
            }
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    assert!(matches!(
        sftp.read_dir(common::remote("/")),
        Err(Error::LimitExceeded(_))
    ));
}

#[test]
fn nothing_is_sent_once_the_deadline_has_passed() {
    let mut sftp = answering(quick(), &[], |r| panic!("request {}", r.kind));
    sftp.set_deadline(Duration::ZERO);
    assert!(matches!(
        sftp.upload(common::remote("/a"), &b"x"[..]),
        Err(Error::TimedOut { .. })
    ));
}

/// Hands out one chunk at a time, each only after the server has the last.
struct InStep(mpsc::Receiver<()>, u32);

impl Read for InStep {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 == 0 {
            return Ok(0);
        }
        if self.1 < 20 {
            let wait = Duration::from_secs(5);
            self.0.recv_timeout(wait).map_err(io::Error::other)?;
        }
        self.1 -= 1;
        buf.fill(1);
        Ok(buf.len())
    }
}

#[test]
fn chunks_are_sent_while_the_source_blocks() {
    let (sender, arrived) = mpsc::channel();
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
            WRITE => {
                sender.send(()).unwrap();
                status(r.id, StatusCode::Ok.as_raw())
            }
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    let sent = sftp
        .upload(common::remote("/a"), InStep(arrived, 20))
        .unwrap();
    assert_eq!(sent, 20 * 32 * 1024);
}

#[test]
fn an_empty_file_that_grows_does_not_empty_the_local_one() {
    let dir = Scratch::new();
    let local = dir.path("local");
    std::fs::write(&local, "precious").unwrap();
    let mut size = 0;
    let mut sftp = answering(quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => {
                size += 1;
                attrs(r.id, size - 1, 1)
            }
            _ => status(r.id, StatusCode::Ok.as_raw()),
        })
    });
    let options = DownloadOptions::default();
    let error = sftp
        .download_file(
            common::remote("/a"),
            &local,
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap_err();
    assert!(matches!(error, Error::Changed(_)), "{error}");
    assert_eq!(std::fs::read(&local).unwrap(), b"precious");
}

#[test]
fn a_lost_connection_is_noticed_before_the_source_is_read_again() {
    struct Slow(u32);
    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            assert!(self.0 < 20, "still reading long after the end");
            // Give the real pipe reader time to observe EOF on another thread.
            #[expect(
                clippy::disallowed_methods,
                reason = "give the pipe reader time to observe EOF"
            )]
            std::thread::sleep(Duration::from_millis(50));
            Ok(buf.len())
        }
    }
    let mut sftp = answering(quick(), &[], |r| {
        (r.kind == OPEN).then(|| handle(r.id, b"h"))
    });
    let error = sftp.upload(common::remote("/a"), Slow(0)).unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
}

#[test]
fn mkdir_all_checks_directory_type_when_stat_omits_it() {
    let mut sftp = answering(quick(), &[], |r| {
        Some(match r.kind {
            STAT => fields().u32(r.id).u32(0).message(kind::ATTRS),
            OPENDIR => status(r.id, StatusCode::Failure.as_raw()),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    assert_eq!(
        sftp.create_dir_all(common::remote("/file"))
            .unwrap_err()
            .status(),
        Some(StatusCode::Failure)
    );

    let mut sftp = answering(quick(), &[], |r| {
        Some(match r.kind {
            STAT => fields().u32(r.id).u32(0).message(kind::ATTRS),
            OPENDIR if r.field().0 == b"/parent" => handle(r.id, b"d"),
            OPENDIR => status(r.id, StatusCode::NoSuchFile.as_raw()),
            CLOSE | MKDIR => status(r.id, StatusCode::Ok.as_raw()),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    sftp.create_dir_all(common::remote("/parent/child"))
        .unwrap();
}

/// Permission bits alone are all that the draft asks for. They do not say that
/// a directory is none.
#[test]
fn mkdir_all_takes_a_mode_without_a_type_for_no_answer() {
    let mut sftp = answering(quick(), &[], |r| {
        Some(match r.kind {
            STAT if r.field().0 == b"/parent" => {
                fields().u32(r.id).u32(4).u32(0o755).message(kind::ATTRS)
            }
            STAT => status(r.id, StatusCode::NoSuchFile.as_raw()),
            OPENDIR => {
                assert_eq!(r.field().0, b"/parent");
                handle(r.id, b"d")
            }
            CLOSE | MKDIR => status(r.id, StatusCode::Ok.as_raw()),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    sftp.create_dir_all(common::remote("/parent/child"))
        .unwrap();
}

#[test]
fn mkdir_all_reports_a_known_non_directory() {
    let mut sftp = answering(quick(), &[], |r| {
        assert_eq!(r.kind, STAT);
        Some(fields().u32(r.id).u32(4).u32(0o100644).message(kind::ATTRS))
    });
    let error = sftp.create_dir_all(common::remote("/file")).unwrap_err();
    assert!(matches!(&error, Error::NotADirectory { path } if path.as_bytes() == b"/file"));
    assert_eq!(error.status(), None);
    assert_eq!(
        std::io::Error::from(error).kind(),
        std::io::ErrorKind::NotADirectory
    );
}

#[test]
fn until_eof_respects_the_last_representable_offset() {
    for at_end in [true, false] {
        let mut sftp = answering(quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => attrs(r.id, 0, 1),
                READ => {
                    assert_eq!(r.range(), (u64::MAX, 1));
                    if at_end {
                        status(r.id, StatusCode::Eof.as_raw())
                    } else {
                        data(r.id, b"x")
                    }
                }
                CLOSE => status(r.id, 0),
                kind => panic!("request {kind}"),
            })
        });
        let mut checkpoint = DownloadCheckpoint::resume(remote("/a"), u64::MAX, None, None);
        let options = DownloadOptions {
            length: Length::UntilEof,
            ..DownloadOptions::default()
        };
        let mut got = Vec::new();
        let result = sftp.download_with(remote("/a"), &mut got, &options, &mut checkpoint);
        if at_end {
            assert_eq!(result.unwrap(), u64::MAX);
        } else {
            assert!(matches!(result, Err(Error::LimitExceeded(Limit::Offset))));
        }
        assert!(got.is_empty());
        assert_eq!(checkpoint.offset(), u64::MAX);
    }
}

/// The writer can be blocked in the first part of a request when the read
/// side ends. Only that write can still reach the server.
#[test]
fn a_blocking_session_respects_the_last_byte_offered_to_the_writer() {
    struct Paused {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        counts: mpsc::Sender<usize>,
    }
    impl Write for Paused {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.counts.send(buf.len()).map_err(io::Error::other)?;
            if self.entered.send(()).is_ok() {
                let _released = self.release.recv_timeout(Duration::from_secs(10));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for length in [1, 100_000] {
        let (read, mut server) = io::pipe().unwrap();
        let (entered, writing) = mpsc::channel();
        let (release, paused) = mpsc::channel();
        let (counts, written) = mpsc::channel();
        let writer = Paused {
            entered,
            release: paused,
            counts,
        };
        let init = release.clone();
        let peer = std::thread::spawn(move || {
            writing.recv().unwrap();
            init.send(()).unwrap();
            server.write_all(&version(&[])).unwrap();
            writing.recv().unwrap();
        });
        let interrupt = Box::new(move || drop(release));
        let mut sftp = straumr_sftp::Sftp::from_io(read, writer, Some(interrupt), quick()).unwrap();
        let result = sftp.remove_file(RemotePath::new(vec![b'a'; length]).unwrap());
        peer.join().unwrap();
        if length == 1 {
            assert!(
                matches!(result, Err(Error::Unconfirmed { .. })),
                "{result:?}"
            );
        } else {
            assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        }
        assert_eq!(written.iter().count(), 2);
    }
}
