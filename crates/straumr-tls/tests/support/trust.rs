/// The trust of a test machine and of `roots`, for tests that are not about the machine that
/// runs them. Call it within `straumr_test_support::on_test_machine`.
///
/// The sibling crates include this file too, each with `SystemTrust` in scope. The
/// path is good in any of them.
pub(crate) fn test_trust(roots: impl IntoIterator<Item = Vec<u8>>) -> SystemTrust {
    assert!(straumr_test_support::is_test_machine());
    SystemTrust::with_extra_roots(roots).unwrap()
}
