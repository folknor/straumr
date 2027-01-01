use super::*;

#[test]
fn selected_paths_are_absolute_and_nonempty() {
    assert!(selected_path("fixture", "relative".into()).is_absolute());
    assert!(std::panic::catch_unwind(|| selected_path("fixture", "".into())).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(selected_path("fixture", raw.clone()).ends_with(raw));
    }
}
