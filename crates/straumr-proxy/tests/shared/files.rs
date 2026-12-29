//! Only the parent changes trust files. All names are relative to its own scratch directory.
use straumr_test_support::Scratch;

pub(super) fn install(home: &Scratch, pem: &[u8]) {
    std::fs::write(home.path().join("roots.pem"), pem).unwrap();
}

pub(super) fn remove(home: &Scratch) {
    std::fs::remove_file(home.path().join("roots.pem")).unwrap();
}

#[cfg(feature = "pac")]
pub(super) fn settings(home: &Scratch, settings: &str) {
    std::fs::write(home.path().join("kioslaverc"), settings).unwrap();
}

pub(super) fn decoys(home: &Scratch) {
    install(home, b"keep");
    std::fs::write(home.path().join("later.pem"), b"later").unwrap();
}

pub(super) fn assert_untouched(home: &Scratch) {
    assert_eq!(
        std::fs::read(home.path().join("roots.pem")).unwrap(),
        b"keep"
    );
    assert_eq!(
        std::fs::read(home.path().join("later.pem")).unwrap(),
        b"later"
    );
}
