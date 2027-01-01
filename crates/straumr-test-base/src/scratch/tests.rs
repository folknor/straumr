use super::*;

#[test]
fn scratch_directories_are_isolated_and_removed() {
    let first = Scratch::new("cleanup");
    let second = Scratch::new("cleanup");
    let path = first.path().to_owned();
    assert_ne!(path, second.path());
    std::fs::write(path.join("file"), b"test output").unwrap();
    drop(first);
    assert!(!path.exists());
    assert!(second.path().is_dir());
}

#[test]
fn scratch_label_does_not_consume_socket_path_space() {
    let scratch = Scratch::new(&"long".repeat(100));
    assert!(scratch.path().is_dir());
}

#[test]
fn scratch_rejects_ambiguous_roots_and_exhaustion() {
    assert!(scratch_root(Path::new(".")).is_err());
    assert!(scratch_root(Path::new(env!("CARGO_MANIFEST_DIR"))).is_err());
    let dir = Scratch::new("collisions");
    for n in 0..64 {
        std::fs::write(
            dir.path()
                .join(format!("str-{:x}-{n:x}", std::process::id())),
            [],
        )
        .unwrap();
    }
    let next = AtomicUsize::new(0);
    assert!(Scratch::create(dir.path(), &next).is_err());
    assert_eq!(next.load(Ordering::Relaxed), 64);
    assert_eq!(dir.path().read_dir().unwrap().count(), 64);
    #[cfg(unix)]
    {
        let long = dir.path().join("x".repeat(120));
        std::fs::create_dir(&long).unwrap();
        assert!(scratch_root(&long).is_err());
    }
}
