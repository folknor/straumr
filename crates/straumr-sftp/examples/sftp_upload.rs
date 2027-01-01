use straumr_sftp::{LocalPath, RemotePath, Sftp, SshConfig, UploadCheckpoint, UploadOptions};

#[expect(clippy::print_stdout, reason = "show the completed upload size")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [host, user, known_hosts, local, remote] = args.as_slice() else {
        return Err("usage: sftp_upload HOST USER KNOWN_HOSTS LOCAL REMOTE".into());
    };
    let local = LocalPath::resolve(local)?;
    let remote = RemotePath::new(remote)?;
    let config = SshConfig::new(host)?.user(user)?.known_hosts(known_hosts);
    let mut sftp = Sftp::connect(&config)?;
    let sent = sftp.upload_file(
        &local,
        remote,
        &UploadOptions::default(),
        &mut UploadCheckpoint::default(),
    )?;
    println!("Uploaded {} bytes", sent.end);
    Ok(())
}
