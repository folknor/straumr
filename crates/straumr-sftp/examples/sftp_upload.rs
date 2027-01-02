use straumr_sftp::{LocalPath, RemotePath, SessionOptions, Sftp, UploadCheckpoint, UploadOptions};

#[expect(clippy::print_stdout, reason = "show the completed upload size")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [host, user, known_hosts, key, local, remote] = args.as_slice() else {
        return Err("usage: sftp_upload HOST USER KNOWN_HOSTS KEY LOCAL REMOTE".into());
    };
    let local = LocalPath::resolve(local)?;
    let remote = RemotePath::new(remote)?;
    use straumr_ssh::{
        key_file,
        login::Identity,
        settings::{Credential, Login, Server, Settings},
        trust::HostStore,
    };
    let server = Server {
        host: host.clone(),
        port: 22.try_into()?,
    };
    let trust = HostStore::new()
        .import_known_hosts(&std::fs::read(known_hosts)?)
        .map_err(|e| format!("invalid known_hosts line {} ({:?})", e.line, e.reason))?
        .freeze()
        .map_err(|e| format!("host trust failed ({e:?})"))?;
    let bytes = straumr_base::wipe::Zeroizing::new(std::fs::read(key)?);
    let private = key_file::decode(&bytes, None)?;
    drop(bytes);
    let identity = Identity::local(private).map_err(|_| "invalid identity")?;
    let login = Login::new(user.clone(), vec![Credential::PublicKey(identity)])
        .map_err(|_| "invalid user")?;
    let stream = std::net::TcpStream::connect((host.as_str(), server.port.get()))?;
    let socket = straumr_host::socket::TimedSocket::new(stream)?;
    let mut sftp = Sftp::over_ssh(
        socket,
        Settings {
            server,
            trust,
            login,
        },
        SessionOptions::default(),
    )?;
    let sent = sftp.upload_file(
        &local,
        remote,
        &UploadOptions::default(),
        &mut UploadCheckpoint::default(),
    )?;
    sftp.close()?;
    println!("Uploaded {} bytes", sent.end);
    Ok(())
}
