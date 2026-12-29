//! The process may open nothing more, so the resolver of the system cannot ask about a name.
//!
//! The limit holds for the whole process, so this file has only the one test.
#![cfg(all(target_os = "linux", target_env = "gnu", feature = "pac"))]
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use std::time::Duration;
use straumr_proxy::{PacScript, Target};

/// glibc says then that there is no such name. The script would take that for an answer, and it
/// would be kept.
#[test]
fn a_host_without_descriptors_tells_no_script_that_a_name_is_missing() {
    // Localhost and its subdomains are answered without consulting the system.
    // Use a real hosts-file entry so the second lookup proves recovery without DNS.
    let hosts = std::fs::read_to_string("/etc/hosts").unwrap();
    let name = hosts
        .lines()
        .flat_map(|line| line.split('#').next().unwrap().split_whitespace().skip(1))
        .find(|name| {
            !name.eq_ignore_ascii_case("localhost")
                && !name.to_ascii_lowercase().ends_with(".localhost")
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .expect("a local name other than localhost");
    let text = format!(
        "function FindProxyForURL() {{
        try {{ return '' + isResolvableEx('{name}'); }} catch (e) {{ return 'no answer'; }} }}"
    );
    let script = PacScript::new(&text, Duration::from_secs(20)).unwrap();
    let ask = |url| script.find_proxy(&Target::parse(url).unwrap()).unwrap();
    let before = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(3),
        maximum: before.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    let without = ask("http://a.test/");
    setrlimit(Resource::Nofile, before).unwrap();
    assert_eq!(without, "no answer");
    assert_eq!(ask("http://a.test/"), "true");
}
