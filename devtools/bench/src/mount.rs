//! No proxy workload can reach a network, a name server or the settings of
//! this machine: each runs in namespaces of its own.
//!
//! The measured process writes two files into its scratch directory and becomes
//! `unshare`, which becomes a shell that prepares the namespaces, which becomes
//! this binary again with the same arguments and the namespace marker. It is the same
//! process throughout, so the wall and the sidecar are about it. The wall
//! includes these few milliseconds, no phase does, and the markers are early by
//! as much.
//!
//! Inside there is loopback and nothing else, and an empty `/run`: no resolver
//! daemon, no D-Bus. Names are asked of 127.0.0.1 alone, where nobody answers
//! unless the workload has a name server. The home directory is the scratch one.
//!
//! Unprivileged user namespaces have to be allowed. Where they are not,
//! `unshare` says so and the run fails.

use crate::common::{Args, Failure, Outcome};
use crate::network;
use std::path::{Path, PathBuf};
use straumr_test_support::HostTool;
pub const HELPERS: &str = "helpers";

const RESOLV: &str = "nameserver 127.0.0.1\noptions timeout:5 attempts:1\n";
const NSSWITCH: &str = "hosts: dns\n";

/// `$1` scratch, `$2` the file behind `/etc/resolv.conf`, `$3` the only
/// directory of the later `PATH` or nothing, `$4` this binary.
const SETUP: &str = r#"
set -eu
scratch=$1 target=$2 path=$3 exe=$4 mount=$5 mkdir=$6 cp=$7 ip=$8
shift 8
"$mount" -t tmpfs tmpfs /run
if [ -d /var/run ] && ! [ /var/run -ef /run ]; then "$mount" -t tmpfs tmpfs /var/run; fi
case $target in
/run/* | /var/run/*) "$mkdir" -p "${target%/*}"; "$cp" "$scratch/resolv.conf" "$target" ;;
*) "$mount" --bind "$scratch/resolv.conf" "$target" ;;
esac
"$mount" --bind "$scratch/nsswitch.conf" /etc/nsswitch.conf
"$ip" link set lo up
export HOME="$scratch/home" XDG_CONFIG_HOME="$scratch/home" XDG_CONFIG_DIRS="$scratch/home"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$scratch/no-bus"
unset XDG_RUNTIME_DIR
if [ -n "$path" ]; then export PATH="$path"; fi
exec "$exe" "$@"
"#;

fn namespaces() -> Result<String, Failure> {
    let link = "/proc/self/ns/mnt";
    let mounts = std::fs::read_link(link).map_err(|e| format!("{link}: {e}"))?;
    Ok(format!("{}+{}", network::id()?, mounts.display()))
}

fn read(path: &str) -> Result<String, Failure> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}").into())
}

/// The scratch directory, once inside. The first call does not return: the
/// process starts over. `helpers` names a directory below the scratch one that
/// is then the whole `PATH`.
pub fn start(args: &mut Args, helpers: Option<&str>) -> Outcome {
    let scratch = args.scratch()?;
    let inside = network::outside();
    if inside.is_none()
        && ["helper-shell", "helper-sleep"]
            .iter()
            .any(|k| args.forwarded(k).is_some())
    {
        return Err(args.reject("helper paths are internal"));
    }
    match inside {
        Some(outside) => {
            check(&outside)?;
            if helpers.is_some() {
                args.mounted = Some(scratch.join("instrument"));
            }
            Ok(())
        }
        None => {
            let root = isolated_root(args, &scratch)?;
            let iteration = crate::scratch::Iteration::create(root)?;
            // A successful exec transfers cleanup to the runner.
            leave(&iteration.0, helpers)
        }
    }
}

fn isolated_root(args: &mut Args, path: &Path) -> Result<PathBuf, Failure> {
    let root = path
        .canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if root.starts_with("/run") || root.starts_with("/var/run") || root != path {
        return Err(args.reject("--scratch must be a resolved directory outside /run"));
    }
    Ok(root)
}

#[test]
fn isolation_rejects_redirected_scratch() {
    let root = straumr_test_support::Scratch::new("isolation");
    let link = root.path().join("link");
    std::os::unix::fs::symlink(root.path(), &link).unwrap();
    for path in [link.as_path(), Path::new("/run")] {
        let mut args = Args::parse(&[]).unwrap();
        assert!(isolated_root(&mut args, path).is_err());
        assert_eq!(args.failure_code(), 2.into());
    }
    let mut args = Args::parse(&[]).unwrap();
    assert!(isolated_root(&mut args, root.path()).is_ok());
    assert!(isolated_root(&mut args, &root.path().join("missing")).is_err());
    assert_eq!(args.failure_code(), std::process::ExitCode::FAILURE);
}

/// Becomes the isolated process. What it returns is why it could not.
fn leave(scratch: &Path, helpers: Option<&str>) -> Outcome {
    let write = |name: &str, text: &str| {
        crate::scratch::write_new(&scratch.join(name), text.as_bytes())
            .map_err(|e| format!("{name}: {e}"))
    };
    write("resolv.conf", RESOLV)?;
    write("nsswitch.conf", NSSWITCH)?;
    let make = |name: &str| {
        std::fs::create_dir(scratch.join(name)).map_err(|e| format!("creating {name}: {e}"))
    };
    make("home")?;
    if let Some(name) = helpers {
        make(name)?;
    }
    let target =
        std::fs::canonicalize("/etc/resolv.conf").map_err(|e| format!("/etc/resolv.conf: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
    let shell = HostTool::Sh.try_path()?;
    let mut options = Vec::new();
    if helpers.is_some() {
        let sleep = HostTool::Sleep.try_path()?;
        for path in [&shell, &sleep] {
            let text = path.to_str().ok_or("non-Unicode helper path")?;
            if text.contains(char::is_whitespace) || text.contains('\'') {
                return Err(format!("unsupported helper path {path:?}").into());
            }
        }
        let probe = scratch.join("check-exec");
        write(
            "check-exec",
            &format!("#!{}\nexec '{}' 0.001\n", shell.display(), sleep.display()),
        )?;
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let child = crate::process::SpawnPeer::spawn_peer(&mut std::process::Command::new(probe))
            .map_err(|e| format!("testing executable scratch: {e}"))?;
        child
            .finish()
            .map_err(|e| crate::common::Class::Unavailable.error(e))?;
        options.extend([
            PathBuf::from("--helper-shell"),
            shell.clone(),
            PathBuf::from("--helper-sleep"),
            sleep,
        ]);
    }
    Err(network::restart(
        std::process::Command::new(HostTool::Unshare.try_path()?)
            .args(["--user", "--map-root-user", "--net", "--mount"])
            .arg(shell)
            .args(["-c", SETUP, "sh"])
            .arg(scratch)
            .arg(target)
            .arg(helpers.map(|name| scratch.join(name)).unwrap_or_default())
            .arg(exe)
            .args(
                [HostTool::Mount, HostTool::Mkdir, HostTool::Cp, HostTool::Ip]
                    .map(HostTool::try_path)
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .args(std::env::args_os().skip(1))
            .args(options),
        &namespaces()?,
    ))
}

/// That the setup did what it is there for.
fn check(outside: &str) -> Outcome {
    let inside = namespaces()?;
    let same = outside
        .split('+')
        .zip(inside.split('+'))
        .any(|(a, b)| a == b);
    if same || outside.split('+').count() != 2 {
        return Err("the namespaces are those of the caller".to_owned().into());
    }
    network::only_loopback()?;
    let mounts = read("/proc/self/mounts")?;
    let run = mounts
        .lines()
        .rfind(|line| line.split_whitespace().nth(1) == Some("/run"));
    if !run.is_some_and(|line| line.starts_with("tmpfs /run tmpfs")) {
        return Err("/run is not covered".to_owned().into());
    }
    // Older systems have it apart from `/run`. A cache daemon there would ask for us.
    if Path::new("/var/run/nscd").exists() {
        return Err("/var/run is not covered".to_owned().into());
    }
    if read("/etc/resolv.conf")? != RESOLV || read("/etc/nsswitch.conf")? != NSSWITCH {
        return Err("the name server of this machine is still in use"
            .to_owned()
            .into());
    }
    Ok(())
}
