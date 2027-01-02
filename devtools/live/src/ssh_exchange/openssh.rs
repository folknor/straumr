//! Resolve once per case, before changing the child's working directory.
use std::{
    io::{self, Error, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use straumr_test_wait::{child, patience};

pub(super) struct OpenSsh {
    pub sshd: PathBuf,
    pub keygen: PathBuf,
    pub sftp: PathBuf,
}

impl OpenSsh {
    pub fn selected() -> io::Result<Self> {
        Self::paths(
            std::env::var_os("STRAUMR_OPENSSH_PREFIX")
                .as_deref()
                .map(Path::new),
        )
    }

    fn paths(prefix: Option<&Path>) -> io::Result<Self> {
        let root = prefix.unwrap_or(Path::new("/usr"));
        if !root.is_absolute() {
            return Err(Error::other(
                "STRAUMR_OPENSSH_PREFIX must be an absolute directory",
            ));
        }
        Ok(Self {
            sshd: root.join("sbin/sshd"),
            keygen: root.join("bin/ssh-keygen"),
            sftp: root.join(if prefix.is_some() {
                "libexec/sftp-server"
            } else {
                "lib/openssh/sftp-server"
            }),
        })
    }

    pub fn version(&self) -> io::Result<String> {
        executable(&self.sshd)?;
        // sshd -V writes to stderr. Keep the patch level for evidence.
        let (reader, writer) = io::pipe()?;
        let mut server = child::Running::spawn(
            Command::new(&self.sshd)
                .arg("-V")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(writer),
        )?;
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _sent = send.send(io::read_to_string(reader.take(1025)));
        });
        if !server.wait(patience())?.success() {
            return Err(Error::other(format!("{} -V failed", self.sshd.display())));
        }
        let output = receive.recv_timeout(patience()).map_err(Error::other)??;
        version(&output).map(str::to_owned)
    }
}

pub(super) fn executable(path: &Path) -> io::Result<()> {
    let metadata = path
        .metadata()
        .map_err(|e| Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(Error::other(format!(
            "expected executable {}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn is_10_7(name: &str) -> bool {
    name == "OpenSSH_10.7"
        || name
            .strip_prefix("OpenSSH_10.7p")
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn version(output: &str) -> io::Result<&str> {
    let name = output.split([',', ' ', '\n']).next().unwrap_or_default();
    if output.len() <= 1024 && (name == "OpenSSH_10.6p2" || is_10_7(name)) {
        Ok(name)
    } else {
        Err(Error::other("expected OpenSSH 10.6p2 or 10.7"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_layout() -> io::Result<()> {
        let system = OpenSsh::paths(None)?;
        assert_eq!(system.sshd, Path::new("/usr/sbin/sshd"));
        assert_eq!(system.keygen, Path::new("/usr/bin/ssh-keygen"));
        assert_eq!(system.sftp, Path::new("/usr/lib/openssh/sftp-server"));
        let private = OpenSsh::paths(Some(Path::new("/private build")))?;
        assert_eq!(private.sshd, Path::new("/private build/sbin/sshd"));
        assert_eq!(private.keygen, Path::new("/private build/bin/ssh-keygen"));
        assert_eq!(
            private.sftp,
            Path::new("/private build/libexec/sftp-server")
        );
        for relative in ["", "target/install"] {
            assert!(OpenSsh::paths(Some(Path::new(relative))).is_err());
        }
        Ok(())
    }

    #[test]
    fn server_release() -> io::Result<()> {
        assert_eq!(version("OpenSSH_10.7p2, OpenSSL")?, "OpenSSH_10.7p2");
        assert!(is_10_7(version("OpenSSH_10.7, OpenSSL")?));
        assert!(!is_10_7(version("OpenSSH_10.6p2 Debian-2, OpenSSL")?));
        for other in ["OpenSSH_10.70", "OpenSSH_10.7p", "other OpenSSH_10.7"] {
            assert!(version(other).is_err());
        }
        Ok(())
    }
}
