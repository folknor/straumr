//! Read the settings through the desktop reader using the resolver's environment.
#![cfg(all(unix, not(target_os = "macos")))]

use straumr_proxy::{LookupError as Error, Origin, Proxy, Resolver, Route, Target};

#[test]
fn discovery_kde_named_variables() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kde");
    let resolver = Resolver::builder()
        .environment([
            ("XDG_CURRENT_DESKTOP", "KDE"),
            ("XDG_CONFIG_DIRS", "relative"),
            ("XDG_CONFIG_HOME", dir),
            ("OfficeHttp", "office:8123"),
            ("OfficeTls", "https://secure"),
            // Only the settings name it. It does not decide by itself, which
            // would keep them from being read.
            ("FTP_PROXY", "files:8021"),
            ("OfficeSocks", "gateway:1081"),
            ("OfficeLocal", "local.example,other.example"),
            ("NO_PROXY", "extra.example"),
        ])
        .build();
    let lookup = |url| resolver.lookup(&Target::parse(url).unwrap()).unwrap();
    for (url, proxy) in [
        ("ws://a.example/", "office:8123"),
        ("wss://a.example/", "https://secure"),
        ("ftp://a.example/", "files:8021"),
        ("imap://a.example:143", "socks5h://gateway:1081"),
    ] {
        assert_eq!(lookup(url), [Route::Proxy(Proxy::parse(proxy).unwrap())]);
    }
    for url in [
        "http://local.example/",
        "https://other.example/",
        "ftp://local.example/",
        "http://extra.example/",
    ] {
        assert_eq!(lookup(url), [Route::Direct]);
    }

    let broken = Resolver::builder()
        .environment([
            ("XDG_CURRENT_DESKTOP", "KDE"),
            ("XDG_CONFIG_DIRS", "relative"),
            ("XDG_CONFIG_HOME", dir),
            ("OfficeHttp", "bad:port"),
            ("OfficeSocks", "gateway"),
        ])
        .build();
    for url in [
        "http://a.example/",
        "https://a.example/",
        "ftp://a.example/",
    ] {
        assert!(matches!(
            broken.lookup(&Target::parse(url).unwrap()),
            Err(Error::InvalidSystemSettings(straumr_proxy::SystemProblem {
                origin: Origin::Kde,
                ..
            }))
        ));
    }
}
