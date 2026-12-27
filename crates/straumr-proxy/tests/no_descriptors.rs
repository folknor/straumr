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
    let text = "function FindProxyForURL() {
        try { return '' + isResolvableEx('localhost'); } catch (e) { return 'no answer'; } }";
    let script = PacScript::new(text, Duration::from_secs(20)).unwrap();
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
