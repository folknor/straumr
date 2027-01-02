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
The Tokio driver takes an asynchronous stream. On close or failure,
`Failure::subsystem` carries the observed SSH error, exit and stderr tail.

The system `ssh` path below requires OpenSSH 8.5 or later (8.7 or later to read SSH
configuration files or classify host-key and authentication failures).

## Quick start

```rust,no_run
use straumr_sftp::{Auth, RemotePath, Result, Secret, Sftp, SshConfig, UploadOptions, User};

fn exchange() -> Result<()> {
    let config = SshConfig::new("sftp.example.com")?
        .known_hosts("/etc/service/known_hosts")
        .auth(Auth::Password(
            User::new("partner")?,
            Secret::password("secret")?.into(),
        ));
    let mut sftp = Sftp::connect(&config)?;
    let inbox = RemotePath::new("/inbox")?;
    for entry in sftp.read_dir(&inbox)? {
        // A server can send any name. This refuses those unsafe as a file here.
        let (true, Some(_)) = (entry.attrs.is_file(), entry.name.as_local()) else {
            continue;
        };
        let data = sftp.read(inbox.join(&entry.name), straumr_sftp::ByteCount::new(10_000_000))?;
        println!("{}: {} bytes", entry.name, data.len());
    }
    let order = RemotePath::new("/outbox/order.edi")?;
    sftp.upload_atomic(order, &b"UNA:+.? '"[..], &UploadOptions::default())?;
    sftp.close()
}
```

### Drivers and features

- **Blocking (default):** `Sftp` runs over `std::process::Command` (or any
  `Read`/`Write` via `Sftp::from_io`, or any SFTP command via
  `Sftp::from_command`).
- **Tokio (`tokio` feature):** adds `straumr_sftp::tokio::Sftp` with the same
  operations as async functions.
- **Sans-I/O (`session::Session`):** the protocol without I/O, for a driver of
  your own. See [A driver of your own](#a-driver-of-your-own).

## Connecting and authentication

By default, `SshConfig` runs `ssh` isolated: it reads no SSH configuration file,
passes `ssh` only the variables listed under `SshConfigFile::Isolated`, refuses
unknown host keys, and never prompts the terminal. `SshConfig::inherit_env` adds
a variable to those. Use `SshConfig::validate` to resolve paths and build a reusable
command template for `connect_validated`.

`SshConfig::new`, `user`, `option`, `inherit_env` and `environment` check their
inputs as you supply them. `Port::new` rejects zero. `Auth::Password` carries
a checked `User` and its answer source. Setting `user` later changes the login
and the expected password prompt together. `Secret::password` and
`Secret::passphrase` check the single-line, 1023-byte limit of the built-in helper.

Direct connections and validation both resolve the executable and snapshot the
environment at command preparation. On Unix the default prefers executable
`/usr/bin/ssh`. Bare names use only `PATH`. An absent `PATH` supplies no
candidates. Empty entries search the working directory on Unix and are skipped
on Windows. Use `SshConfig::environment` to replace the parent environment,
including the search path. Use `base_directory` for relative SSH settings.
Relative search directories count from `working_directory`, which is also that of
`ssh`, or else from the process working directory. A resolved path can change on
disk before spawn.

Authentication modes (`Auth`):

- `Auth::Default` - whatever `ssh` finds without prompting (agent, default
  keys, or settings from an explicit `SshConfigFile`).
- `Auth::Password` / `Auth::Key` - password or private key (with optional
  passphrase).

**Host keys:** the known hosts are read as `ssh` reads them. On a port other than
22 it looks for `[host]:port`, and if it finds no key there, a key recorded for the
bare host counts too, with every version of OpenSSH. A key marked `@revoked` for the
bare host is refused on every port only from OpenSSH 10.7 on: for older versions
revoke it for each port as well. A host certificate for the ordinary name verifies on
any port.

To insist on an entry for each port, as where different people run the services of one
host, set `.option("HostKeyAlias", "[host]:port")?`. Then `ssh` looks up that name alone:
a key or a revocation of the bare host no longer counts there, and a host certificate has
to name `[host]:port`. `SshConfig::known_hosts` has the details.

`ssh` can learn new host keys from a server by itself (`UpdateHostKeys`), and does so
by default with the user's own known hosts. straumr-sftp always turns that off: permission
to use a recorded key is not permission to rewrite the file that says whom to trust. So
record the new keys of a server before it retires the old ones. Without a host
certificate, a server that has retired every key recorded for its host and port is
refused as changed, also with `HostKeyPolicy::AcceptNew`.

**Key exchange:** By default OpenSSH 10.1 and later warn if a connection has no post-quantum key
exchange. The client reports `straumr_sftp::telemetry::Event::SftpKeyExchangeWarned`. No
event proves nothing. To insist on such a key exchange, name the algorithms with
`SshConfig::option("KexAlgorithms", ...)`.

**Credential handling:** the built-in askpass passes a password or passphrase
through `ssh`'s environment, where the same user and root can read it while the
connection lasts. It is not available on Windows or together with an SSH
configuration file. Use `AnswerSource::Helper(path)` there. The built-in
helper runs `printenv`, which looks up any variable named by a prompt.
Only expected prompts receive the configured secret, but other inherited
values can be returned too.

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
  `Transferred`: `end` is the size of the file, and `evidence` what the server
  said of it, so you can tell whether anybody has verified that. When resuming at a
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

What can only fail in one way has an error of its own, which `?` turns into an
`Error`: `RemotePath::new` a `PathFault`, `LocalPath::resolve` a `LocalPathFault`,
and `SshConfig` and the settings an `InvalidConfig`.

The client recognizes `Error::HostKey` and `Error::Authentication` from `ssh`
stderr. Unclassified connection failures give `Error::Connect`.
Inspect `Failure::login_marks` to see whether the reader saw a matching process
ID. When `Failure::rejected_option` is present, `required_version()` gives the
OpenSSH requirement for that option. Anyone sharing stderr can supply that
message, so it cannot establish the installed version. The session
clock reports `Error::TimedOut`. Use these
categories for messages only. Validation checks the crate's syntax and path
requirements and reports `Error::InvalidConfig` without echoing setting values.
The installed SSH program interprets raw options, configuration files and
version-dependent user names at launch. It can reject a validated command. The first session-ending error is returned once; subsequent
calls return `Error::Disconnected`.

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

## Process diagnostics

Both drivers collect a bounded stderr tail with `from_command`. Use
`close_with_report` to inspect the exit status, collection outcome and
truncation even after all requests succeeded. `Failure::write_diagnostics`
copies that tail synchronously to a sink you choose and reports write errors.
Treat the bytes as untrusted.

`Failure::process` holds the child report. It is absent for `from_io`. Within
that report, `termination` distinguishes a pending wait, an exit and a failed
wait. The optional `capture` holds the stderr reader's state, retention and
text. It is absent when stderr was redirected. Use `failure.message()` for the
retained text and `failure.io()` for the first I/O error across the transport,
reader and wait. A cleanup failure stays separate in the child report.

`from_command_with_stderr` gives the child your handle directly. You own
rotation, quotas and any pipe reader. A full pipe can stall the child and
descendants can keep writing after the session closes.

On Linux both drivers try to watch a process descriptor during shutdown.
`straumr_host::process::WatchFallback::count` distinguishes unavailable descriptors, resource limits
and runtime registration or readiness failures. The Tokio fallback on Unix
subscribes to the process-wide child signal facility and polls with backoff.

## Guides

- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## Licence and acknowledgements

Dual-licensed under MIT OR Apache-2.0.

The wire protocol codec and models in `src/proto/`, `src/model.rs` and `src/model/` began from
`plainwire` (`plainwire-sftp-proto`, MIT OR Apache-2.0). See the crate's
`NOTICE` file and `LICENSES/` for details.
