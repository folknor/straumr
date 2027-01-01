use super::*;

#[test]
fn only_component_open_can_turn_failure_into_absence() {
    let attempt = Attempt {
        tail_bytes: 17,
        representation: ContentCoding::Gzip,
        component: NonZeroUsize::new(2).unwrap(),
    };
    assert!(
        attempt
            .opened(Err(io::ErrorKind::NotFound.into()))
            .unwrap()
            .is_none()
    );
    for op in [
        FileOperation::Metadata,
        FileOperation::Read,
        FileOperation::Seek,
    ] {
        let error = attempt.error(op, io::Error::from_raw_os_error(2));
        assert!(error.to_string().contains("17 bytes, representation gzip"));
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<FileError>()
            .unwrap();
        assert_eq!(detail.tail_bytes, 17);
        assert_eq!(detail.source.raw_os_error(), Some(2));
        assert_eq!(
            detail.step,
            FileStep::Component {
                operation: op,
                index: attempt.component,
                representation: attempt.representation
            }
        );
    }
}

#[cfg(unix)]
#[test]
fn root_uses_directory_semantics_and_follows_trusted_links() {
    use rustix::fs::{CWD, Mode, mkfifoat};
    let root = straumr_test_base::Scratch::new("directory-root");
    let fifo = root.path().join("fifo");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    let rescue = fifo.clone();
    straumr_test_wait::guarded(
        move || {
            let _result = File::options().read(true).write(true).open(rescue);
        },
        || {
            assert_eq!(
                Directory::open(&fifo).err().unwrap().kind(),
                io::ErrorKind::NotADirectory
            );
        },
    );
    std::os::unix::fs::symlink(".", root.path().join("link")).unwrap();
    assert!(Directory::open("link").is_err());
    Directory::open_at(root.path(), Path::new("link")).unwrap();
}
