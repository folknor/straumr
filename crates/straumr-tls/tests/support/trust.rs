/// The trust of a machine, for tests that are not about this one. Where trust comes from
/// files, its only installed root is one that nobody signs with here, so no bundle is
/// needed. Windows and macOS are asked themselves.
///
/// The sibling crates include this file too, each with `SystemTrust` in scope. The
/// path is good in any of them.
pub(crate) fn test_trust(roots: impl IntoIterator<Item = Vec<u8>>) -> SystemTrust {
    #[cfg(any(windows, target_os = "macos"))]
    return SystemTrust::with_extra_roots(roots).unwrap();
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../straumr-tls/testdata/ed25519_refusal_root.pem");
        SystemTrust::from_sources(Some(&file), Some(&[]), roots).unwrap()
    }
}
