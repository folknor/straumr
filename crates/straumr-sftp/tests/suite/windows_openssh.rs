//! Use Win32 OpenSSH in isolated mode. No service or listening port is needed.
use super::common::{Scratch, quick};
use straumr_sftp::{Error, Sftp, SshConfig};

fn connect(proxy: &str, dir: &Scratch) -> Error {
    let known = dir.path("known");
    std::fs::write(&known, []).unwrap();
    let config = SshConfig::new("sftp.test.invalid")
        .unwrap()
        .program(straumr_test_support::HostTool::Ssh.path())
        .known_hosts(known)
        .option("ProxyCommand", proxy)
        .unwrap();
    Sftp::connect_with(&config, quick()).unwrap_err()
}

#[test]
fn closed_proxy_is_a_connection_failure() {
    let error = connect("cmd.exe /d /c exit 1", &Scratch::new());
    assert!(matches!(error, Error::Connect(_)), "{error}");
}

#[test]
fn unknown_host_key_is_refused() {
    let dir = Scratch::new();
    let key = dir.path("host");
    let status = straumr_test_support::HostTool::SshKeygen
        .command()
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status()
        .unwrap();
    assert!(status.success());
    let config = dir.path("sshd_config");
    std::fs::write(&config, "LogLevel ERROR\n").unwrap();
    let proxy = format!(
        r#""{}" -i -f "{}" -h "{}""#,
        straumr_test_support::HostTool::Sshd.path().display(),
        config.display(),
        key.display(),
    );
    let error = connect(&proxy, &dir);
    assert!(matches!(error, Error::HostKey(_)), "{error}");
    assert!(std::fs::read(dir.path("known")).unwrap().is_empty());
}
