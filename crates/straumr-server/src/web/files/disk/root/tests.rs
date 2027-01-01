use super::*;

#[test]
fn configuration_errors_are_distinct() {
    use super::super::{Directory, Path};
    let base = std::env::current_dir().unwrap();
    let child = Path::new("child");
    assert!(matches!(
        Directory::open(child),
        Err(RootError::RelativeRoot)
    ));
    assert!(matches!(
        Directory::open_at(child, child),
        Err(RootError::RelativeBase)
    ));
    assert!(matches!(
        Directory::open_at(&base, &base),
        Err(RootError::RootedChild)
    ));
    #[cfg(windows)]
    assert!(matches!(
        Directory::open_at(&base, Path::new("C:child")),
        Err(RootError::PrefixedChild)
    ));
}
