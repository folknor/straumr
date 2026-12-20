use std::fs::File;
use straumr::sftp::{Sftp, SshConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [host, user, known_hosts, local, remote] = args.as_slice() else {
        return Err("usage: sftp_upload HOST USER KNOWN_HOSTS LOCAL REMOTE".into());
    };
    let config = SshConfig::new(host).user(user).known_hosts(known_hosts);
    let mut sftp = Sftp::connect(&config)?;
    println!(
        "Uploaded {} bytes",
        sftp.upload(remote, File::open(local)?)?
    );
    Ok(())
}
