use super::*;

#[test]
fn what_is_printed_is_not_what_others_wrote() {
    #[derive(Debug)]
    struct Theirs;
    impl fmt::Display for Theirs {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("SECRET")
        }
    }
    impl std::error::Error for Theirs {}
    let owned = Reported::new(io::Error::other(Theirs));
    let shared = Reported::new(Arc::new(io::Error::other("SECRET")));
    for shown in [format!("{owned:?}"), format!("{shared:#?}")] {
        assert!(!shown.contains("SECRET") && !shown.contains("Theirs"));
        assert!(shown.contains("Other"));
    }
    // The error is still there, for whoever asks for it.
    assert_eq!(owned.to_string(), "SECRET");
    assert!(
        owned
            .into_inner()
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Theirs>)
    );
    let again = shared.shared();
    assert!(std::ptr::eq(&*again, &*shared.into_inner()));
}
