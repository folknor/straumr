use crate::Scratch;
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::PermissionsExt,
};
use straumr_sftp::{Error, Mode, Op, Sftp, UploadCheckpoint, UploadMode, UploadOptions};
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

pub fn only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies(sftp: &mut Sftp) {
    let all = Mode::new(0o777);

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

pub fn an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
        let file = fs::OpenOptions::new().write(true).open(dir.path(name));
        let result = sftp.upload_with(&path, &b"x"[..], &options, &mut checkpoint);
        if file.is_ok() {
            assert_eq!(result.unwrap().end.get(), 1);
        } else {
            assert_eq!(between, 0o440);
            refused_open(&result.unwrap_err());
        }
    }
}

pub fn a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end(sftp: &mut Sftp) {
    let content = [1; 200_000];
    let read_only = Mode::new(0o444);
    let exact = UploadMode::Exact(read_only);
    let dir = Scratch::new();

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
