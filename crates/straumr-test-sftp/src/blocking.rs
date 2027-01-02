use crate::{self as common, Scratch, pattern};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    time::Duration,
};
use straumr_sftp::{
    AttrPatch, DownloadCheckpoint, DownloadOptions, Error, Extension, Length, Mode, OpenOptions,
    Owner, PathPair, SessionOptions, Sftp, SymlinkTarget, Times, UploadCheckpoint, UploadMode,
    UploadOptions,
};
pub fn the_server_offers_what_we_use(sftp: &mut Sftp) {
    assert!(
        sftp.limits()
            .read
            .is_some_and(|n| n.get().get() >= u64::from(SessionOptions::default().chunk_size.get()))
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
}
pub fn files_of_every_awkward_size_survive_the_round_trip(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
}
pub fn metadata_and_names(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
    // reply would agree with each other.
    let seen = fs::metadata(dir.path("file")).unwrap();
    assert_eq!((seen.atime(), seen.mtime()), (1_000_000_000, 1_100_000_000));
    assert_eq!(
        attrs.owner,
        Some(Owner {
            uid: straumr_sftp::UserId::new(seen.uid()),
            gid: straumr_sftp::GroupId::new(seen.gid())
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
pub fn directories_and_listings(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
pub fn the_two_renames_differ_on_an_existing_target(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
pub fn open_files_are_read_and_written_in_place(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
pub fn an_atomic_upload_leaves_the_target_or_the_new_file(sftp: &mut Sftp) {
    let dir = Scratch::new();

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
pub fn a_resume_drops_what_lies_beyond_the_checkpoint(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let content = pattern(50_000);
    // The end is wrong and too long, as after writes that overtook a lost one.
    fs::write(dir.path("up"), [&content[..30_000], &[0; 90_000]].concat()).unwrap();
    let mut checkpoint = UploadCheckpoint::resume(
        dir.remote("up"),
        straumr_sftp::Offset::new(30_000),
        straumr_sftp::Provenance::MadeByThisUpload,
    );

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
pub fn a_download_does_not_resume_onto_another_version(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let path = dir.remote("f");
    fs::write(dir.path("f"), pattern(1000)).unwrap();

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
pub fn a_refused_download_leaves_the_local_file_alone(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let local = dir.path("local");
    fs::write(&local, "precious").unwrap();
    fs::write(dir.path("remote"), "").unwrap();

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
pub fn resume_respects_exclusive_creation_even_with_a_saved_offset(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let path = dir.remote("file");
    fs::write(dir.path("file"), b"original").unwrap();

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
pub fn write_at_respects_append_even_at_the_largest_offset(sftp: &mut Sftp) {
    let dir = Scratch::new();
    fs::write(dir.path("file"), b"first").unwrap();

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
