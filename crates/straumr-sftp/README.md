# straumr-sftp

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

An SFTP version 3 client with a sans-I/O core and blocking and Tokio drivers.
Both drivers offer `Sftp::over_ssh(stream, settings, options)`. Connect the
socket yourself and supply `straumr_ssh::settings::Settings` with the intended
server name and port, host trust and login identity. This path runs SSH in
Rust. The blocking driver takes a bounded stream such as a timed socket.
The Tokio driver takes an asynchronous stream. Use `close_with_report` to
retain SSH observations on successful shutdown. When available,
`Failure::subsystem` carries the SSH error, exit and stderr tail.

## Connecting

Add `straumr-sftp`, `straumr-ssh`, `straumr-base` and `straumr-host` at
the same version. Ask the administrator for the server's host public key,
verify it independently and have your **login** public key authorized
for your account. No driver reads SSH configuration, default files or agents.

The suite is narrower than RFC 4253 requires. A server needs OpenSSH
strict key exchange, the `mlkem768x25519-sha256` hybrid, OpenSSH AES-GCM
(128 or 256 bits) and no compression. Both host and user keys can be
ECDSA P-384 or RSA (3072-16384 bits with SHA-2 signatures). Servers with
only Ed25519, P-256 or host certificates are refused.

For port 22 a trusted `known_hosts` line has the form
`files.example.org ssh-rsa BASE64_KEY`. For port 2222 use
`[files.example.org]:2222 ssh-rsa BASE64_KEY` and set `server.port` to
2222. Another port never falls back to the bare name. Repeat any
`@revoked` entries for the intended ports. For P-384 use the key type
`ecdsa-sha2-nistp384`.

The example uploads a local file using a plain OpenSSH private key.
From the checkout run
`brokkr run --debug sftp_upload -- HOST USER KNOWN_HOSTS KEY LOCAL REMOTE`
with the names and paths substituted. Choose a remote destination you
are willing to overwrite.

```rust,no_run
use straumr_sftp::{LocalPath, RemotePath, SessionOptions, Sftp, UploadCheckpoint, UploadOptions};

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
```

### Direct pin and password

Instead of reading files, build the settings from a verified binary SSH
public key blob (the decoded Base64 field) and a password you obtain locally.
Pass the result as the second argument to `over_ssh` above.

```rust
use straumr_base::wipe::Zeroizing;
use straumr_ssh::{
    login::Identity, settings::{Credential, Login, Password, Server, Settings},
    trust::{HostStore, HostTrust, PublicKey, Scope},
};

fn settings(server: Server, blob: &[u8], user: String, secret: Zeroizing<String>)
    -> Result<Settings<HostTrust, Identity>, String>
{
    let mut store = HostStore::new();
    let scope = Scope::exact(&server).map_err(|e| format!("{e:?}"))?;
    let key = PublicKey::parse(blob).map_err(|e| format!("{e:?}"))?;
    store.pin(scope, key).map_err(|e| format!("{e:?}"))?;
    let trust = store.freeze().map_err(|e| format!("{e:?}"))?;
    let login = Login::new(user, vec![Credential::Password(Password(secret))])
        .map_err(|e| format!("{e:?}"))?;
    Ok(Settings { server, trust, login })
}
```

Use one nonempty user and one to six ordered credentials. SSH sends your
UTF-8 user and password verbatim. Add `Credential::NoCredentials` only for
a server you allow to grant login by the SSH method `none`.

Nothing progresses while a blocking application makes no call. Budget
dialing separately. The connection timeout covers handoff through the
SFTP version reply and any initial limits query. Enable `tokio` to pass an asynchronous stream to
`tokio::Sftp::over_ssh` and await each operation. Neither driver runs a
background task. Call `close` to observe shutdown before dropping the client.

### If you cannot connect

For an opening failure inspect `failure.subsystem` and its `error`. The
SSH driver's `Protocol` variant gives the reason.

| Failure | What to check |
|---|---|
| Invalid import | Correct the indicated line and import the whole file again. Skipping it may omit a revocation. |
| `PassphraseRequired` or `WrongPassphraseOrCorruptKey` | Supply `Some(Passphrase(Zeroizing::new(bytes)))` to `key_file::decode` and check both passphrase and file. For unsupported formats or cost limits use one armored OpenSSH P-384 or two-prime RSA key up to 256 KiB, plain or bcrypt with AES-256-CTR (at most 256 rounds, 64 salt bytes). |
| `HostKey` with `Unknown`, `Unsupported` or `NoHostScheme` | Check the intended port and name, the imported records and the server's enabled plain keys. Verify a compatible key independently. |
| `HostKey` with revocation, mismatch, changed key or invalid signature | Stop and confirm the route and any rotation with the administrator. A matching revocation overrides pins. |
| `Connect` with `MissingStrict`, `NoMethod`, `NoCipher` or `Compression` | Ask the administrator to enable the suite above. There is no fallback. |
| `Authentication` | For `Refused` inspect completed factors, the last attempt and `methods()`. Check authorization and any additional factor. Keyboard-interactive is unavailable. Change expired passwords separately. For signer errors check the signer and its public key. |
| `OpenFailed` or `SubsystemRefused` | Check the account's session permissions and the server's SFTP subsystem configuration. |
| Timeout or disconnect | Check budgets, connection activity and server logs. Before reconnecting, account for unconfirmed changes as described below. |

Protect the original key bytes against disclosure and replacement. Someone
monitoring this machine's cache can observe secret-dependent accesses during
bcrypt decoding. Use `Identity::external` for an isolated signer if needed.
See [straumr-ssh](https://docs.rs/straumr-ssh) for the full opening sequence.

## Remote files and transfers

- `RemotePath::new` accepts nonempty byte paths without NULs, including
  non-UTF-8 names. Use `RemoteName::as_local` before using a server-supplied
  name locally.
- `OpenOptions` (`read`, `write`, `read_write`, `create_new`, `truncate`,
  `append`), `Mode::new`, `PathPair`, and `SymlinkTarget` cover file operations
  and links.
- `read`, `download`, `upload`, `upload_with` and `upload_atomic` pipeline requests.
  For an open file, `write_at` waits for each chunk's reply. By default a download with a reported size checks it and
  any reported modification time again at the end. Early EOF or a difference
  gives `Error::Changed`. A required field disappearing gives
  `Error::Unsupported`. Without an initial size, or with `Length::UntilEof`,
  the client reads to EOF and skips the final comparison. A transfer returns a
  `Transferred` value. Its `end` is the offset reached, including any resumed
  prefix. Its `evidence` records the server's answer before a download or
  after an upload. The reported size can differ from `end`, for example
  when reading a virtual file with `Length::UntilEof`. When resuming at a
  nonzero offset it checks the fields saved in `DownloadCheckpoint` before
  reading. Its `size()` and `mtime()` show the evidence available. Times have
  whole-second resolution, so edits of equal size within a second can pass.
  `ChangePolicy::Allow` disables the comparisons.
- `download_file` and `upload_file` take a `LocalPath`. `LocalPath::resolve` reads the
  process working directory for a relative name, and `LocalPath::under` counts from a
  directory of yours. Both refuse a path that cannot name a file, such as `file/.`, and
  on Windows one that is relative to a drive. The value stays the same after a change
  of the working directory, so keep it for a retry.
- Keep `DownloadCheckpoint` or `UploadCheckpoint` to resume across attempts or
  sessions (`UploadCheckpoint::resume` reconstructs one from saved state).
  `UploadOptions` controls permissions (`UploadMode::ServerDefault`, `OnCreate`,
  `Exact`), `Overwrite` and `Durability`. `Overwrite::Exclusive` asks for an
  exclusive open on direct uploads and a non-replacing rename on atomic uploads.
  `Durability::Fsync` requires server-side fsync before close.
  Restore a checkpoint with an `Offset` and `Provenance::Unknown` unless you
  can vouch for creation. `Provenance::MadeByThisUpload` authorizes truncation
  even at offset zero when resuming an exclusive upload.

### Unconfirmed changes and dropped futures

Nothing is retried automatically. If the session ends before a sent change
such as a `write_at` chunk is answered, look for `Error::Unconfirmed` in the
error chain. Upload data and operations on an atomic upload's temporary file
are exceptions.

For upload data, `upload_with` updates the caller's `UploadCheckpoint`.
Its `offset()` is the acknowledged prefix. More bytes may have reached the
server. Plain `upload` discards its private checkpoint.

```rust,no_run
use straumr_sftp::{RemotePath, Result, Sftp, UploadCheckpoint, UploadOptions};

fn send(sftp: &mut Sftp, path: &RemotePath, data: &[u8]) -> Result<straumr_sftp::Transferred> {
    let mut checkpoint = UploadCheckpoint::default();
    let result = sftp.upload_with(path, data, &UploadOptions::default(), &mut checkpoint);
    eprintln!("Acknowledged {} bytes", checkpoint.offset());
    result
}
```

For `upload_atomic`, check `interrupted_upload()` and its `leftover()` for a leftover temporary
file. An unanswered final rename gives `Error::CommitUnknown`. This error also
means that the server refused the rename but then had no temporary file to remove,
so the target may have been replaced all the same.

After `Error::SizeMismatch` or `Error::Changed` an upload starts over, and an
exclusive one is refused while its file is there. `UploadCheckpoint` says how to
go on in it.

With `tokio`, dropping a future does not cancel an in-flight request. The next
operation waits for the reply first, `take_dropped_changes` reports what became
of dropped mutations, and `close` returns `Error::Unsettled` if any dropped
change failed or was left unanswered. With either driver that includes the close
of a `RemoteFile` that was open for writing and was dropped instead of passed to
`close_file`. After dropping or timing out a
`download_file`, await `tokio::local_file_at_rest` before touching the local
file directly.

## Timeouts and errors

See [`SessionOptions`](https://docs.rs/straumr-sftp/latest/straumr_sftp/struct.SessionOptions.html)
for timeout, transfer, listing and clock defaults. Each `SessionTimeout` must be
positive and at most one day. `set_deadline` bounds all subsequent work on a
session.

SFTP maps SSH host verification and login failures to `Error::HostKey`
and `Error::Authentication`. Other opening failures can give `Error::Connect`.
If the connection budget expires during SSH setup, `Error::TimedOut`
carries `Expired::Connect` and the SSH driver's `ConnectionTimeout` in
`failure.subsystem`. Remote diagnostics are untrusted. Use `close_with_report` to inspect
shutdown even after all SFTP replies succeeded. An absent exit status,
a remote signal and a nonzero exit are distinct from an SSH transport fault.
After the first session-ending error later calls return Error::Disconnected.

For a log use `Error::metadata`, which omits the text of SSH. That can include account names, hosts and
paths. Its `kind`, `session` and `status` fields are available separately. `OperatorError` says less: of
an error of this crate only that there is one, since its `Debug` quotes paths. Each error's `Display`
describes its own layer, and `WithCauses` prints it with every cause behind it, for whoever may read all
of that. `Error::LocalFile` carries the failed
operation, path and a `LocalFault`. Match `LocalFault::ShortPrefix { required, actual }`
to inspect a local resume mismatch or `LocalFault::Io` for the underlying I/O error.

```rust
fn report(error: &straumr_sftp::Error) {
    eprintln!("{}", error.metadata());
}
```

## A driver of your own

Both drivers run over `session::Session`, which has no I/O and no clock, and you
can write another. It takes the bytes of the server with `receive`, and has those
for the server in `output`.

- The session opens itself. It sends the opening message and, if the server has
  the extension, asks for its limits. Requests are taken once `is_ready()`, and
  then they keep to those limits. `write_room(&file)` says how much data fits
  into one write, and `limit_negotiation()` what came of the question.
- Build typed requests with `session::calls`, queue them with
  `Session::request`, and collect the answers with `Session::take_reply(ticket)?`.
  This yields `None` while waiting, and for foreign, abandoned or already
  collected tickets. An answered ticket yields `Some(Ok(value))` or
  `Some(Err(status))`. `Session::remaining_capacity()` counts the free slots,
  and an answer that nobody has collected still takes one. Return read buffers
  with `Session::recycle` to avoid an allocation per reply.
- `open` returns a `FileHandle` and `open_dir` a `DirHandle`. Both support
  `close` and `fstat`. A `proto::RawHandle` carries only wire bytes.
- When nothing more can be written, call `end_output()`. Then `delivery(ticket)`
  says whether the server can have the request: `NotSent` is certain, and
  `MaybeSent` is not. Answers to what was sent can still come.
- A driver that queues output, or writes on a thread of its own, takes the
  session's one `OutputLog`. It offers each write there before it begins and says
  how it ended, takes an `Arrival` for what was just read, and uses `receive_at`
  and `end_logged_output` in place of the two above. The session can then tell an
  answer from one that came before its request, whatever the threads did
  meanwhile.

A session does not keep track of changes, checkpoints or atomic uploads. Those,
and the settlement of dropped calls, are in the client of the two drivers. Its
methods fail with a `SessionError`, which says no more than a session can know.

```rust
use std::io::{Read, Write};
use straumr_sftp::RemotePath;
use straumr_sftp::session::{Session, calls};

fn exists(
    mut input: impl Read,
    mut output: impl Write,
    path: &RemotePath,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut session = Session::new();
    let mut buffer = vec![0; 64 * 1024];
    let mut asked = None;
    loop {
        if session.is_ready() && asked.is_none() {
            asked = Some(session.request(calls::stat(path))?);
        }
        output.write_all(&session.take_output())?;
        if let Some(ticket) = asked
            && let Some(answer) = session.take_reply(ticket)?
        {
            return Ok(answer.is_ok());
        }
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Err("the server has gone".into());
        }
        session.receive(&buffer[..count])?;
    }
}
```

## Guides

- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## Licence and acknowledgements

Dual-licensed under MIT OR Apache-2.0.

The wire protocol codec and models in `src/proto/`, `src/model.rs` and `src/model/` began from
`plainwire` (`plainwire-sftp-proto`, MIT OR Apache-2.0). See the crate's
`NOTICE` file and `LICENSES/` for details.
