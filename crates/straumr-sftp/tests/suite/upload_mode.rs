//! Which permissions an upload asks for, with which request, and when.

use crate::common;

use std::io;
use std::sync::{Arc, Mutex};

use common::{Seen, Served, answering, attrs, handle, quick, remote, status};
use straumr_sftp::Extension;
use straumr_sftp::proto::StatusCode;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSETSTAT, FSTAT, OPEN, REMOVE, RENAME, WRITE};
use straumr_sftp::{
    Error, Leftover, Mode, Mutation, Op, Publication, UploadCheckpoint, UploadMode, UploadOptions,
};

const EXTENSIONS: &[Extension] = &[Extension::POSIX_RENAME, Extension::FSYNC];

// With a special bit, which has to get through as well.
const WANTED: Mode = Mode::new(0o1444);
const MODES: [UploadMode; 3] = [
    UploadMode::ServerDefault,
    UploadMode::OnCreate(WANTED),
    UploadMode::Exact(WANTED),
];

/// One file, and what was asked for in words.
#[derive(Default, Clone)]
struct Server {
    size: u64,
    /// It answers every write with success and keeps nothing.
    loses_data: bool,
    /// The requests to refuse.
    refuses: &'static [&'static str],
    /// The request after which it is gone.
    vanishes: &'static str,
    log: Arc<Mutex<Vec<String>>>,
}

/// The attributes of a request in words, and the size if it is among them.
fn shown(attrs: &[u8]) -> (String, Option<u64>) {
    let word = |at: usize| u32::from_be_bytes(attrs[at..at + 4].try_into().unwrap());
    let length = match word(0) {
        1 => 12,
        4 => 8,
        _ => 4,
    };
    assert_eq!(attrs.len(), length, "{attrs:?}");
    match word(0) {
        0 => ("nothing".to_owned(), None),
        1 => {
            let size = u64::from_be_bytes(attrs[4..12].try_into().unwrap());
            (format!("size {size}"), Some(size))
        }
        4 => (format!("mode {:o}", word(4)), None),
        flags => panic!("attributes {flags:#x}"),
    }
}

impl Server {
    #[expect(
        clippy::unwrap_in_result,
        reason = "a test fixture: `None` hangs up, and a bad request is a bug"
    )]
    fn answer(&mut self, r: &Seen) -> Option<Vec<u8>> {
        let (field, rest) = r.field();
        let step = match r.kind {
            OPEN => {
                let flags = u32::from_be_bytes(rest[..4].try_into().unwrap());
                if flags & 0x10 != 0 {
                    self.size = 0;
                }
                format!("open {flags:#x} {}", shown(&rest[4..]).0)
            }
            FSETSTAT => {
                let (text, size) = shown(rest);
                self.size = size.unwrap_or(self.size);
                text
            }
            WRITE => {
                if !self.loses_data {
                    self.size = r.range().0 + r.written().len() as u64;
                }
                "write".to_owned()
            }
            FSTAT => "fstat".to_owned(),
            CLOSE => "close".to_owned(),
            REMOVE => {
                assert!(field.starts_with(b"/.straumr-"), "{field:?}");
                "remove".to_owned()
            }
            RENAME => "rename".to_owned(),
            EXTENDED => String::from_utf8(field.to_vec()).unwrap(),
            kind => panic!("request {kind}"),
        };
        let kind = step.split([' ', '@']).next().unwrap().to_owned();
        self.log.lock().unwrap().push(step);
        if kind == self.vanishes {
            return None;
        }
        Some(match r.kind {
            _ if self.refuses.contains(&kind.as_str()) => {
                status(r.id, StatusCode::PermissionDenied)
            }
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, self.size, 1),
            _ => status(r.id, StatusCode::Ok),
        })
    }

    fn connect(&self) -> Served {
        let mut server = self.clone();
        answering(quick(), EXTENSIONS, move |r| server.answer(r))
    }

    /// What was asked for since the last look.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }
}

/// The same upload with the other driver.
#[cfg(feature = "tokio")]
fn asked_by_tokio(
    server: &Server,
    options: &UploadOptions,
    checkpoint: Option<UploadCheckpoint>,
) -> Vec<String> {
    let mut scripted = server.clone();
    common::with_peers(async |peers| {
        let mut sftp = common::scripted_async(peers, EXTENSIONS, move |r| {
            let reply = scripted.answer(&r);
            async move { reply }
        })
        .await;
        let (path, source) = (remote("/a"), &b"x"[..]);
        match checkpoint {
            Some(mut checkpoint) => {
                sftp.upload_with(path, source, options, &mut checkpoint)
                    .await
            }
            None => sftp.upload_atomic(path, source, options).await,
        }
        .unwrap();
    });
    server.asked()
}

/// What comes before the permissions are set, and after.
fn expect(
    server: &Server,
    options: &UploadOptions,
    checkpoint: Option<UploadCheckpoint>,
    before: &[&str],
    after: &[&str],
) {
    let set: &[&str] = match options.mode {
        UploadMode::Exact(_) => &["mode 1444"],
        UploadMode::ServerDefault | UploadMode::OnCreate(_) => &[],
    };
    let expected = [before, set, after].concat();
    #[cfg(feature = "tokio")]
    assert_eq!(
        asked_by_tokio(server, options, checkpoint.clone()),
        expected
    );
    let mut sftp = server.connect();
    let (path, source) = (remote("/a"), &b"x"[..]);
    match checkpoint {
        Some(mut checkpoint) => sftp.upload_with(path, source, options, &mut checkpoint),
        None => sftp.upload_atomic(path, source, options),
    }
    .unwrap();
    assert_eq!(server.asked(), expected);
}

#[test]
fn each_mode_asks_for_its_permissions_and_no_more() {
    let path = remote("/a");
    for mode in MODES {
        let created = match mode {
            UploadMode::ServerDefault => "nothing",
            UploadMode::OnCreate(_) => "mode 1444",
            UploadMode::Exact(_) => "mode 600",
        };
        let options = |exclusive| UploadOptions {
            mode,
            overwrite: if exclusive {
                straumr_sftp::Overwrite::Exclusive
            } else {
                straumr_sftp::Overwrite::Replace
            },
            durability: straumr_sftp::Durability::Fsync,
        };
        let finish = [Extension::FSYNC.name, "close"];

        // A nonexclusive one that got nowhere starts over, and may create again.
        let open = format!("open 0x1a {created}");
        let fresh = Server::default();
        let nowhere = UploadCheckpoint::resume(
            path.clone(),
            straumr_sftp::Offset::new(0),
            straumr_sftp::Provenance::MadeByThisUpload,
        );
        for checkpoint in [UploadCheckpoint::default(), nowhere.clone()] {
            let before = [&open, "write", "fstat"];
            expect(&fresh, &options(false), Some(checkpoint), &before, &finish);
        }
        let open = format!("open 0x2a {created}");
        let before = [&open, "write", "fstat"];
        let checkpoint = UploadCheckpoint::default();
        expect(&fresh, &options(true), Some(checkpoint), &before, &finish);

        // Resumed, also at the first byte of a file that is known to be ours.
        let before = ["open 0x2 nothing", "fstat", "size 0", "write", "fstat"];
        expect(&fresh, &options(true), Some(nowhere), &before, &finish);
        let before = ["open 0x2 nothing", "fstat", "size 3", "write", "fstat"];
        let begun = Server {
            size: 5,
            ..Server::default()
        };
        for exclusive in [false, true] {
            // Only an exclusive one has to know who made the file.
            let checkpoint = UploadCheckpoint::resume(
                path.clone(),
                straumr_sftp::Offset::new(3),
                if exclusive {
                    straumr_sftp::Provenance::MadeByThisUpload
                } else {
                    straumr_sftp::Provenance::Unknown
                },
            );
            let options = options(exclusive);
            expect(&begun, &options, Some(checkpoint), &before, &finish);
        }

        let before = [&open, "write", "fstat"];
        for (exclusive, rename) in [(false, Extension::POSIX_RENAME.name), (true, "rename")] {
            let after = [finish[0], finish[1], rename];
            expect(&fresh, &options(exclusive), None, &before, &after);
        }
    }
}

fn exact() -> UploadOptions {
    UploadOptions {
        mode: UploadMode::Exact(WANTED),
        durability: straumr_sftp::Durability::Fsync,
        ..UploadOptions::default()
    }
}

/// The final bits could keep the next attempt from opening the file.
#[test]
fn a_file_of_the_wrong_size_does_not_get_its_final_mode() {
    let server = Server {
        loses_data: true,
        ..Server::default()
    };
    let mut sftp = server.connect();
    let mut checkpoint = UploadCheckpoint::default();
    let error = sftp
        .upload_with(remote("/a"), &b"x"[..], &exact(), &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::SizeMismatch { .. }), "{error}");
    drop(sftp.close());
    let expected = ["open 0x1a mode 600", "write", "fstat", "close"];
    assert_eq!(server.asked(), expected);
}

#[test]
fn a_mode_that_is_refused_fails_the_upload_after_all_of_its_data() {
    let server = Server {
        refuses: &["mode"],
        ..Server::default()
    };
    let mut sftp = server.connect();
    let mut checkpoint = UploadCheckpoint::default();
    let refused = |error: Error| {
        assert!(
            matches!(
                &error,
                Error::Status {
                    operation: Op::FsetStat,
                    ..
                }
            ),
            "{error}"
        );
        assert!(error.is_permission_denied());
    };
    refused(
        sftp.upload_with(remote("/a"), &b"x"[..], &exact(), &mut checkpoint)
            .unwrap_err(),
    );
    assert_eq!(checkpoint.offset().get(), 1);
    // The next attempt has only the mode to see to, or with another one nothing.
    refused(
        sftp.upload_with(remote("/a"), io::empty(), &exact(), &mut checkpoint)
            .unwrap_err(),
    );
    let on_create = UploadOptions {
        mode: UploadMode::OnCreate(WANTED),
        ..UploadOptions::default()
    };
    sftp.upload_with(remote("/a"), io::empty(), &on_create, &mut checkpoint)
        .unwrap();

    let result = sftp.upload_atomic(remote("/a"), &b"x"[..], &exact());
    refused(result.unwrap_err());
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication(), Publication::NotPublished);
    assert_eq!(record.leftover(), Leftover::None);
    sftp.close().unwrap();
    let resumed = ["open 0x2 nothing", "fstat", "size 1", "fstat"];
    let expected = [
        &["open 0x1a mode 600", "write", "fstat", "mode 1444", "close"][..],
        &resumed,
        &["mode 1444", "close"],
        &resumed,
        &["close"],
        &["open 0x2a mode 600", "write", "fstat", "mode 1444"],
        &["close", "remove"],
    ]
    .concat();
    assert_eq!(server.asked(), expected);
}

#[test]
fn a_file_that_has_its_mode_can_still_fail_in_the_flush_the_close_or_the_answer() {
    let done = ["open 0x1a mode 600", "write", "fstat", "mode 1444"];
    for (refuses, operation) in [(&["fsync"], Op::Fsync), (&["close"], Op::Close)] {
        let server = Server {
            refuses,
            ..Server::default()
        };
        let mut sftp = server.connect();
        let mut checkpoint = UploadCheckpoint::default();
        let result = sftp.upload_with(remote("/a"), &b"x"[..], &exact(), &mut checkpoint);
        match result.unwrap_err() {
            Error::Status { operation: op, .. } => assert_eq!(op, operation),
            error => panic!("{error}"),
        }
        assert_eq!(checkpoint.offset().get(), 1);
        drop(sftp.close());
        let expected = [&done[..], &[Extension::FSYNC.name, "close"]].concat();
        assert_eq!(server.asked(), expected);
    }

    let server = Server {
        vanishes: "mode",
        ..Server::default()
    };
    let mut sftp = server.connect();
    let mut checkpoint = UploadCheckpoint::default();
    let result = sftp.upload_with(remote("/a"), &b"x"[..], &exact(), &mut checkpoint);
    let Err(Error::Unconfirmed { change, .. }) = result else {
        panic!("{result:?}");
    };
    assert!(matches!(change, Mutation::SetFileAttrs { attrs, .. }
        if attrs.permissions == Some(WANTED)));
    assert_eq!(checkpoint.offset().get(), 1);
    assert_eq!(server.asked(), done);
}

#[test]
fn a_temporary_file_that_gets_neither_its_mode_nor_its_removal_is_reported() {
    let server = Server {
        refuses: &["mode", "remove"],
        ..Server::default()
    };
    let mut sftp = server.connect();
    let result = sftp.upload_atomic(remote("/a"), &b"x"[..], &exact());
    assert!(matches!(
        result,
        Err(Error::Status {
            operation: Op::FsetStat,
            ..
        })
    ));
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication(), Publication::NotPublished);
    assert_eq!(record.leftover(), Leftover::Present);
    assert_eq!(server.asked().last().unwrap(), "remove");
}

#[test]
fn an_exclusive_atomic_upload_needs_no_extension() {
    for mode in MODES {
        let server = Server::default();
        let mut scripted = server.clone();
        let mut sftp = answering(quick(), &[], move |r| scripted.answer(r));
        let options = UploadOptions {
            mode,
            overwrite: straumr_sftp::Overwrite::Exclusive,
            durability: straumr_sftp::Durability::Close,
        };
        sftp.upload_atomic(remote("/a"), &b"x"[..], &options)
            .unwrap();
        assert_eq!(server.asked().last().unwrap(), "rename");
    }
}

/// Against OpenSSH's server, whose umask is its own here.
#[cfg(unix)]
mod openssh {
    use std::fs;
    use std::io::{self, Read};
    use std::os::unix::fs::PermissionsExt;

    use straumr_sftp::TransferWindow;

    use super::common::{Scratch, quick, sftp_server};
    use straumr_sftp::{
        Error, Mode, Op, SessionOptions, Sftp, UploadCheckpoint, UploadMode, UploadOptions,
    };

    fn connect() -> Sftp {
        let mut command = sftp_server();
        command.args(["-u", "027"]);
        // With one write at a time, the first has its answer before the source is
        // asked for more than the second.
        let options = SessionOptions {
            window: TransferWindow::new(1).unwrap(),
            ..quick()
        };
        Sftp::from_command(command, options).unwrap()
    }

    fn with(mode: UploadMode, exclusive: bool) -> UploadOptions {
        UploadOptions {
            mode,
            overwrite: if exclusive {
                straumr_sftp::Overwrite::Exclusive
            } else {
                straumr_sftp::Overwrite::Replace
            },
            ..UploadOptions::default()
        }
    }

    fn mode_of(dir: &Scratch, name: &str) -> u32 {
        fs::metadata(dir.path(name)).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies() {
        let all = Mode::new(0o777);
        let mut sftp = connect();
        for (mode, new, existing) in [
            (UploadMode::ServerDefault, 0o640, 0o604),
            (UploadMode::OnCreate(all), 0o750, 0o604),
            (UploadMode::Exact(all), 0o777, 0o777),
        ] {
            let dir = Scratch::new();
            for (name, exclusive) in [("new", false), ("exclusive", true)] {
                let mut checkpoint = UploadCheckpoint::default();
                let options = with(mode, exclusive);
                sftp.upload_with(dir.remote(name), &b"x"[..], &options, &mut checkpoint)
                    .unwrap();
                assert_eq!(mode_of(&dir, name), new, "{mode:?} {name}");
                let name = format!("atomic {name}");
                sftp.upload_atomic(dir.remote(&name), &b"x"[..], &options)
                    .unwrap();
                assert_eq!(mode_of(&dir, &name), new, "{mode:?} {name}");
            }
            // One that exists is written in place or, by an atomic one, replaced.
            let options = with(mode, false);
            fs::write(dir.path("old"), "old").unwrap();
            fs::set_permissions(dir.path("old"), fs::Permissions::from_mode(0o604)).unwrap();
            let mut checkpoint = UploadCheckpoint::default();
            sftp.upload_with(dir.remote("old"), &b"x"[..], &options, &mut checkpoint)
                .unwrap();
            assert_eq!(fs::read(dir.path("old")).unwrap(), b"x");
            assert_eq!(mode_of(&dir, "old"), existing, "{mode:?}");
            fs::set_permissions(dir.path("old"), fs::Permissions::from_mode(0o604)).unwrap();
            sftp.upload_atomic(dir.remote("old"), &b"y"[..], &options)
                .unwrap();
            assert_eq!(mode_of(&dir, "old"), new, "{mode:?}");
        }
        sftp.close().unwrap();
    }

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    fn refused_open(error: &Error) {
        let operation = Op::Open;
        assert!(
            matches!(error, Error::Status { operation: op, .. } if *op == operation),
            "{error}"
        );
        assert!(error.is_permission_denied(), "{error}");
    }

    #[test]
    fn an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written() {
        let dir = Scratch::new();
        let mut sftp = connect();
        let read_only = Mode::new(0o444);
        for (name, mode, between) in [
            ("exact", UploadMode::Exact(read_only), 0o600),
            ("on create", UploadMode::OnCreate(read_only), 0o440),
        ] {
            let path = dir.remote(name);
            let options = with(mode, false);
            let mut checkpoint = UploadCheckpoint::default();
            let error = sftp
                .upload_with(&path, Broken, &options, &mut checkpoint)
                .unwrap_err();
            assert!(matches!(error, Error::Local { .. }), "{error}");
            assert_eq!(
                (checkpoint.offset().get(), mode_of(&dir, name)),
                (0, between)
            );
            #[expect(clippy::disallowed_methods, reason = "a regular file of this test")]
            let file = fs::OpenOptions::new().write(true).open(dir.path(name));
            let result = sftp.upload_with(&path, &b"x"[..], &options, &mut checkpoint);
            if file.is_ok() {
                assert_eq!(result.unwrap().get(), 1);
            } else {
                assert_eq!(between, 0o440);
                refused_open(&result.unwrap_err());
            }
        }
    }

    #[test]
    fn a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end() {
        let content = [1; 200_000];
        let read_only = Mode::new(0o444);
        let exact = UploadMode::Exact(read_only);
        let dir = Scratch::new();
        let mut sftp = connect();
        for exclusive in [false, true] {
            // The mode of either attempt, and what the file has after each.
            for (name, first, between, second, after) in [
                ("exact", exact, 0o600, exact, 0o444),
                (
                    "exact, then on create",
                    exact,
                    0o600,
                    UploadMode::OnCreate(Mode::new(0o777)),
                    0o600,
                ),
                (
                    "on create, then exact",
                    UploadMode::OnCreate(Mode::new(0o666)),
                    0o640,
                    exact,
                    0o444,
                ),
                (
                    "on create",
                    UploadMode::OnCreate(read_only),
                    0o440,
                    UploadMode::OnCreate(read_only),
                    0o440,
                ),
            ] {
                let name = format!("{name} {exclusive}");
                let path = dir.remote(&name);
                let mut checkpoint = UploadCheckpoint::default();
                let source = content.as_slice().chain(Broken);
                let error = sftp
                    .upload_with(&path, source, &with(first, exclusive), &mut checkpoint)
                    .unwrap_err();
                assert!(matches!(error, Error::Local { .. }), "{error}");
                let offset = usize::try_from(checkpoint.offset().get()).unwrap();
                assert!(0 < offset && offset < content.len(), "{offset}");
                assert_eq!(mode_of(&dir, &name), between, "{name}");

                // Some users may write to any file.
                #[expect(clippy::disallowed_methods, reason = "a regular file of this test")]
                let writable = fs::OpenOptions::new()
                    .write(true)
                    .open(dir.path(&name))
                    .is_ok();
                let options = with(second, exclusive);
                let result = sftp.upload_with(&path, &content[offset..], &options, &mut checkpoint);
                if writable {
                    result.unwrap();
                    assert_eq!(fs::read(dir.path(&name)).unwrap(), content);
                } else {
                    assert_eq!(between, 0o440, "{name}");
                    refused_open(&result.unwrap_err());
                }
                assert_eq!(mode_of(&dir, &name), after, "{name}");
            }
        }
    }
}
