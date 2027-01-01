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
            dir.path().join(format!("s{:x}-{n:x}", std::process::id())),
            [],
        )
        .unwrap();
    }
    let next = AtomicU32::new(0);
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

#[test]
fn killed_child_leaves_only_its_owners_work() {
    use straumr_test_wait::{
        child::{Captured, Case},
        eventually, patience,
    };
    let case = Case::new(
        "scratch::tests::killed_child_leaves_only_its_owners_work",
        "blocked",
    );
    if let Some(_entered) = case.enter() {
        // The parent stands in for a run directory. Avoid requiring room
        // for two scratch names and a socket in this nested fixture.
        let root = PathBuf::from(std::env::var_os(crate::settings::SCRATCH).unwrap());
        let abandoned = Scratch::create(&root, &AtomicU32::new(0)).unwrap();
        std::fs::write(abandoned.path().join("partial"), b"data").unwrap();
        std::fs::write(root.join("ready"), []).unwrap();
        loop {
            std::thread::park();
        }
    }
    let neighbor = Scratch::new("neighbor");
    let owner = Scratch::new("run");
    let root = owner.path().to_owned();
    let mut invocation = case.command();
    invocation.env(crate::settings::SCRATCH, &root);
    let mut child = Captured::test(invocation, vec![], 8192, patience()).unwrap();
    eventually("child scratch", || root.join("ready").exists());
    let id = child.live(std::process::Child::id).unwrap().unwrap();
    drop(child);
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Pid, WaitOptions, waitpid};
        let pid = Pid::from_raw(id.try_into().unwrap()).unwrap();
        assert_eq!(
            waitpid(Some(pid), WaitOptions::NOHANG).unwrap_err(),
            rustix::io::Errno::CHILD
        );
    }
    assert!(root.join(format!("s{id:x}-0/partial")).exists());
    drop(owner);
    assert!(!root.exists());
    assert!(neighbor.path().is_dir());
}

#[test]
fn scratch_is_private_under_concurrent_creation() {
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| Scratch::new("same")))
            .collect();
        let dirs: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        let paths: std::collections::HashSet<_> = dirs.iter().map(Scratch::path).collect();
        assert_eq!(paths.len(), dirs.len());
        #[cfg(unix)]
        for path in paths {
            let socket = path.join("server.sock");
            drop(std::os::unix::net::UnixListener::bind(socket).unwrap());
        }
    });
}

#[test]
fn configured_build_roots_are_excluded() {
    use straumr_test_wait::child;
    let test = "scratch::tests::configured_build_roots_are_excluded";
    if let Some(entered) = child::enter_selected(test) {
        let root = PathBuf::from(std::env::var_os(entered.id()).unwrap());
        assert_eq!(
            scratch_root(&root).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        entered.complete();
        return;
    }
    let dir = Scratch::new("external-build");
    for key in [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
    ] {
        let mut invocation = child::Case::new(test, key).command();
        invocation.env(key, dir.path());
        invocation.run();
    }
    assert!(scratch_root(Path::new(env!("OUT_DIR"))).is_err());
}
