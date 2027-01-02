//! Servers that lie, stall or vanish.

use crate::common;

mod atomic;
mod downloads;
mod files;
mod paths;
mod uploads;

use straumr_sftp::StatusCode;
use straumr_sftp::{Change, Extension, Limit, PathFault, PipeOp, RemoteName, RemotePath};

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::on_both;
use common::*;
use straumr_sftp::proto::kinds::{
    self as kind, CLOSE, EXTENDED, FSTAT, MKDIR, OPEN, OPENDIR, READ, READDIR, REMOVE, STAT, WRITE,
};
use straumr_sftp::{
    AttrPatch, DownloadCheckpoint, DownloadOptions, Error, Leftover, Length, Publication,
    SessionOptions, UploadCheckpoint, UploadOptions,
};

on_both! {
    a_protocol_error_during_startup_is_reported_as_such,
    a_server_that_says_nothing_hits_the_connect_timeout,
    a_reply_to_an_unknown_request_ends_the_session,
    a_trickle_of_bytes_is_not_progress,
    the_deadline_holds_against_a_busy_server,
    a_server_that_stops_reading_cannot_hold_an_upload,
    both_sides_writing_at_once_do_not_deadlock,
    limits_preserve_the_reason_for_fallback,
    packet_budget_counts_the_actual_handle_and_only_request_bodies,
    transfer_limits_without_an_extension,
    text_in_an_error_is_made_safe_to_print,
    nothing_is_sent_once_the_deadline_has_passed,
    reported_handle_limit_leaves_admission_to_the_server,
}

#[test]
fn pipe_read_error_keeps_its_subject() {
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    let result = straumr_sftp::test_peer::blocking(BrokenReader, io::sink(), None, quick());
    let Err(Error::Connect(failure)) = result else {
        panic!("the read failure should stop SFTP startup");
    };
    let error = failure.io().expect("pipe error");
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

    let result = straumr_sftp::test_peer::blocking(Boastful, io::sink(), None, quick());
    let Err(Error::Connect(failure)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(failure.io().unwrap().operation, PipeOp::ReadOutput);
}

const POSIX_RENAME: &[Extension] = &[Extension::POSIX_RENAME];

/// Serves `content` as any file, with `chunk` bytes per reply at most.
fn file(content: Vec<u8>, chunk: usize) -> impl FnMut(&Seen) -> Option<Vec<u8>> + Send {
    move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            CLOSE => status(r.id, StatusCode::Ok),
            FSTAT => attrs(r.id, content.len() as u64, 1),
            READ => {
                let (offset, len) = r.range();
                let rest = content
                    .get(usize::try_from(offset).unwrap_or(usize::MAX)..)
                    .unwrap_or_default();
                match rest.len().min(len as usize).min(chunk) {
                    0 => status(r.id, StatusCode::Eof),
                    n => data(r.id, &rest[..n]),
                }
            }
            kind => panic!("request {kind}"),
        })
    }
}

fn a_protocol_error_during_startup_is_reported_as_such(driver: Driver) {
    for (reply, text) in [
        (vec![0, 0, 0, 0], "length"),
        (vec![255, 255, 255, 255], "length"),
        (b"motd: hello\n".to_vec(), "text instead of SFTP"),
        (
            fields().u32(2).message(straumr_sftp::proto::kinds::VERSION),
            "version 2",
        ),
        (status(0, StatusCode::Ok), "unknown request"),
    ] {
        let error = scripted(driver, quick(), move |_, write| write.write_all(&reply)).unwrap_err();
        assert!(
            matches!(&error, Error::Protocol { violation, .. } if violation.to_string().contains(text)),
            "{error}"
        );
    }
}

fn a_server_that_says_nothing_hits_the_connect_timeout(driver: Driver) {
    straumr_test_wait::watched(straumr_test_wait::patience(), move || {
        // By hand here and below: a bound on real time would fail on a busy machine.
        let clock = HandClock::new();
        let options = on(&clock);
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(options.connect_timeout.get()),
            || true,
        );
        let error = silent(driver, options).unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Connect(_),
                    ..
                }
            ),
            "{error}"
        );
    });
}

fn a_reply_to_an_unknown_request_ends_the_session(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(status(r.id + 1, StatusCode::Ok))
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

fn a_trickle_of_bytes_is_not_progress(driver: Driver) {
    let clock = HandClock::new();
    let (done, finished) = mpsc::channel();
    let mut sftp = scripted(driver, on(&clock), move |read, write| {
        write.write_all(&version(&[]))?;
        let request = expect_request(read)?;
        // A pipe write need not wait for a read. Without pacing, the whole
        // reply can arrive while the client is still counting its own write
        // as progress. Spend each second in a fresh client wait instead.
        let mut previous = None;
        for byte in attrs(request.id, 1, 1) {
            let mut stopped = false;
            straumr_test_wait::eventually("stat to finish or wait again", || {
                stopped = finished.try_recv().is_ok();
                stopped || (Some(clock.mark()) != previous && !clock.pending().is_empty())
            });
            if stopped {
                break;
            }
            previous = Some(clock.mark());
            clock.advance(Duration::from_secs(1));
            if !send(write, &[byte])? {
                break;
            }
        }
        read.read_to_end(&mut Vec::new()).map(drop)
    })
    .unwrap();
    let result = sftp.stat(common::remote("/a"));
    let _sent = done.send(());
    assert!(
        matches!(
            result,
            Err(Error::TimedOut {
                limit: straumr_sftp::Expired::Idle(_),
                ..
            })
        ),
        "stat returned {result:?}"
    );
}

fn the_deadline_holds_against_a_busy_server(driver: Driver) {
    // Every reply is prompt and carries one byte of an endless file.
    let clock = HandClock::new();
    let mut sftp = answering(driver, on(&clock), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported),
            READ => {
                clock.advance(Duration::from_millis(10));
                data(r.id, b"x")
            }
            _ => status(r.id, StatusCode::Ok),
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
                limit: straumr_sftp::Expired::Deadline,
                ..
            }
        ),
        "{error}"
    );
}

fn a_server_that_stops_reading_cannot_hold_an_upload(driver: Driver) {
    straumr_test_wait::watched(straumr_test_wait::patience(), move || {
        let clock = HandClock::new();
        let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release_wait = std::sync::Arc::clone(&ready);
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().idle_timeout.get()),
            move || ready.load(std::sync::atomic::Ordering::Acquire),
        );
        let (release, stopped) = mpsc::channel::<()>();
        let mut sftp = scripted(driver, on(&clock), move |read, write| {
            write.write_all(&version(&[]))?;
            let open = expect_request(read)?;
            write.write_all(&handle(open.id, b"h"))?;
            // Leave the upload in the pipe until the client has timed out.
            expect_request(read)?;
            release_wait.store(true, std::sync::atomic::Ordering::Release);
            let _released = stopped.recv();
            Ok(())
        })
        .unwrap();
        let error = sftp
            .upload(common::remote("/a"), io::repeat(7))
            .unwrap_err();
        drop(release);
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
    });
}

fn both_sides_writing_at_once_do_not_deadlock(driver: Driver) {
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
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported),
            _ => padded(r.id),
        })
    });
    assert_eq!(
        sftp.upload(common::remote("/a"), io::repeat(1).take(5_000_000))
            .unwrap()
            .end
            .get(),
        5_000_000
    );
}

fn limits_preserve_the_reason_for_fallback(driver: Driver) {
    use straumr_sftp::LimitNegotiation as Outcome;
    const V1: &[Extension] = &[Extension::LIMITS];
    for (extensions, expected) in [
        (&[][..], Outcome::Absent),
        (
            &[Extension {
                version: b"2",
                ..Extension::LIMITS
            }][..],
            Outcome::OtherVersion,
        ),
    ] {
        let sftp = answering(driver, quick(), extensions, |_| panic!("unexpected query"));
        assert_eq!(sftp.limit_negotiation(), &expected);
    }
    for code in [
        StatusCode::Failure,
        StatusCode::OpUnsupported,
        StatusCode::PermissionDenied,
    ] {
        let sftp = answering(driver, quick(), V1, move |r| Some(status(r.id, code)));
        assert!(matches!(sftp.limit_negotiation(), Outcome::Declined(s) if s.code == code));
        assert_eq!(sftp.limits(), Default::default());
    }
    let sftp = answering(driver, quick(), V1, |r| {
        Some(
            fields()
                .u32(r.id)
                .u64(0)
                .u64(0)
                .u64(0)
                .u64(0)
                .message(kind::EXTENDED_REPLY),
        )
    });
    assert_eq!(
        sftp.limit_negotiation(),
        &Outcome::Reported(Default::default())
    );
    let broken = scripted(driver, quick(), |read, write| {
        send(write, &version(V1))?;
        let request = read_request(read)?.unwrap();
        send(
            write,
            &fields()
                .u32(request.id)
                .u64(1)
                .message(kind::EXTENDED_REPLY),
        )?;
        Ok(())
    });
    assert!(matches!(broken, Err(Error::Protocol { .. })));
}

fn packet_budget_counts_the_actual_handle_and_only_request_bodies(driver: Driver) {
    for (packet, len) in [(1024_usize, 1_usize), (1024, 128), (22, 1), (21, 1)] {
        let room = packet.saturating_sub(21 + len);
        let mut sftp = answering(driver, quick(), &[Extension::LIMITS], move |r| {
            if r.kind != EXTENDED {
                assert!(r.body.len() + 5 <= packet);
            }
            Some(match r.kind {
                EXTENDED => fields()
                    .u32(r.id)
                    .u64(packet as u64)
                    .u64(0)
                    .u64(0)
                    .u64(1)
                    .message(kind::EXTENDED_REPLY),
                OPEN => handle(r.id, &vec![1; len]),
                WRITE => {
                    assert_eq!(r.written().len(), room);
                    status(r.id, StatusCode::Ok)
                }
                CLOSE => status(r.id, StatusCode::Ok),
                _ => panic!("unexpected {r:?}"),
            })
        });
        assert_eq!(sftp.transfer_limits().read_bytes.get(), 32768);
        assert!(matches!(
            sftp.stat(RemotePath::new(vec![1; packet]).unwrap()),
            Err(Error::LimitExceeded(Limit::RequestTooLong { .. }))
        ));
        let file = sftp
            .open(
                remote("p"),
                straumr_sftp::OpenOptions::write(),
                &AttrPatch::default(),
            )
            .unwrap();
        let result = sftp.write_at(&file, straumr_sftp::Offset::new(0), &vec![1; room.max(1)]);
        if room == 0 {
            assert!(matches!(
                result,
                Err(Error::LimitExceeded(Limit::NoWriteRoom { .. }))
            ));
        } else {
            result.unwrap();
        }
        sftp.close_file(file).unwrap();
    }
}

fn transfer_limits_without_an_extension(driver: Driver) {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(128 * 1024).unwrap(),
        ..quick()
    };
    let sftp = answering(driver, options, &[], |r| panic!("request {}", r.kind));
    let limits = sftp.transfer_limits();
    assert_eq!(
        (limits.read_bytes.get(), limits.write_bytes.get()),
        (32768, 32768)
    );
    assert_eq!(limits.requests.get(), 64);
}

fn text_in_an_error_is_made_safe_to_print(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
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
fn the_interrupt_is_called_when_the_session_ends() {
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let (server_read, client_write) = io::pipe().unwrap();
        let (client_read, _server_write) = io::pipe().unwrap();
        let (sender, called) = mpsc::channel();
        let clock = HandClock::new();
        let options = on(&clock);
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(options.connect_timeout.get()),
            || true,
        );
        let interrupt = Box::new(move || sender.send(()).unwrap());
        let result =
            straumr_sftp::test_peer::blocking(client_read, client_write, Some(interrupt), options);
        assert!(matches!(result, Err(Error::TimedOut { .. })));
        called.recv_timeout(straumr_test_wait::patience()).unwrap();
        drop(server_read);
    });
}

fn nothing_is_sent_once_the_deadline_has_passed(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| panic!("request {}", r.kind));
    sftp.set_deadline(Duration::ZERO);
    assert!(matches!(
        sftp.upload(common::remote("/a"), &b"x"[..]),
        Err(Error::TimedOut { .. })
    ));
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
                let _released = self.release.recv_timeout(straumr_test_wait::patience());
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
        let peer = Peer::start(move || {
            writing.recv().map_err(io::Error::other)?;
            init.send(()).map_err(io::Error::other)?;
            server.write_all(&version(&[]))?;
            writing.recv().map_err(io::Error::other)
        });
        let interrupt = Box::new(move || drop(release));
        let mut sftp =
            straumr_sftp::test_peer::blocking(read, writer, Some(interrupt), quick()).unwrap();
        let result = sftp.remove_file(RemotePath::new(vec![b'a'; length]).unwrap());
        drop(peer);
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

fn reported_handle_limit_leaves_admission_to_the_server(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[Extension::LIMITS], |r| {
        Some(match r.kind {
            EXTENDED => fields()
                .u32(r.id)
                .u64(0)
                .u64(0)
                .u64(0)
                .u64(1)
                .message(kind::EXTENDED_REPLY),
            OPEN if r.field().0 == b"first" => handle(r.id, b"h"),
            OPEN => status(r.id, StatusCode::Failure),
            CLOSE => status(r.id, StatusCode::Ok),
            _ => panic!("unexpected {r:?}"),
        })
    });
    let first = sftp
        .open(
            remote("first"),
            straumr_sftp::OpenOptions::read(),
            &AttrPatch::default(),
        )
        .unwrap();
    let error = sftp
        .open(
            remote("second"),
            straumr_sftp::OpenOptions::read(),
            &AttrPatch::default(),
        )
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    sftp.close_file(first).unwrap();
}
