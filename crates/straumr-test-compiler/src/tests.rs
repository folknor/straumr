use super::*;

#[test]
fn compiler_query_preserves_paths_and_checks_unlisted_features() {
    let command = query(
        OsStr::new("my compiler"),
        "other-target",
        "-Ctarget-feature=+aes",
    );
    assert_eq!(command.get_program(), "my compiler");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "--print",
            "cfg",
            "--target",
            "other-target",
            "-Ctarget-feature=+aes"
        ]
    );
    assert_eq!(beyond("sse2,future", &["sse2".into()]), ["future"]);
}
