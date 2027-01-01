use super::*;
use crate::Scratch;

#[test]
fn an_openssl_is_judged_by_its_version_line() {
    for (said, version) in [
        (
            "OpenSSL 3.6.0 1 Oct 2025 (Library: OpenSSL 3.6.0 1 Oct 2025)",
            Some((3, 6)),
        ),
        ("OpenSSL 3.10.1 1 Jan 2030", Some((3, 10))),
        ("OpenSSL 1.1.1w  11 Sep 2023", Some((1, 1))),
        ("LibreSSL 4.1.0", None),
        ("", None),
    ] {
        assert_eq!(openssl_version(said), version, "{said}");
    }
    assert!((3, 5) < OPENSSL && (3, 10) > OPENSSL && (4, 0) > OPENSSL);
}

#[cfg(unix)]
#[test]
fn an_openssl_that_fails_is_refused_whatever_it_says() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = Scratch::new("host-tools");
    let tool = || Tool {
        check: check_openssl,
        name: "openssl",
        hints: &[],
        selected: OnceLock::new(),
    };
    assert!(tool().resolve(None).unwrap().is_none());
    assert!(
        tool()
            .resolve(Some(std::ffi::OsStr::new(":.:relative")))
            .unwrap()
            .is_none()
    );
    let named = |name: &str, end: &str| {
        let dir = root.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("openssl");
        std::fs::write(&script, format!("#!/bin/sh\necho OpenSSL 3.6.0\n{end}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    };
    let good = named("good", "exit 0");
    let bad = named("bad", "exit 1");
    let killed = named("killed", "kill -TERM $$");
    let denied = named("denied", "exit 0");
    std::fs::set_permissions(
        denied.join("openssl"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(tool().resolve(Some(denied.as_os_str())).is_err());
    let selected = tool();
    let path = std::env::join_paths([&good, &bad]).unwrap();
    assert_eq!(
        selected.resolve(Some(&path)).unwrap(),
        Some(good.join("openssl"))
    );
    for other in [bad, killed] {
        assert_eq!(
            selected.resolve(Some(other.as_os_str())).unwrap(),
            Some(good.join("openssl"))
        );
        assert!(std::panic::catch_unwind(|| tool().resolve(Some(other.as_os_str()))).is_err());
    }
}

#[test]
#[cfg_attr(not(windows), should_panic(expected = "a feature is missing"))]
fn what_the_host_lacks_is_optional_only_on_windows() {
    lacking("a feature is missing");
}

#[test]
#[cfg_attr(
    not(windows),
    should_panic(expected = "required host program straumr-absent-peer is missing")
)]
fn a_missing_test_peer_is_optional_only_on_windows() {
    assert!(test_peer(HostTool::StraumrAbsentPeer).is_none());
}

#[cfg(unix)]
#[test]
fn host_peers_are_installed() {
    #[cfg(target_os = "linux")]
    crate::require_process_descriptors();
    executable(Path::new("/bin/sh")).expect("Unix fixtures use /bin/sh");
    let scratch = Scratch::new("script");
    let script = scratch.path().join("probe");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        Command::new(&script)
            .status()
            .expect("test scratch must allow executable scripts")
            .success()
    );
    for &(tool, required) in HostTool::ALL {
        if required {
            drop(tool.path());
        }
    }
}
