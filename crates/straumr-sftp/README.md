# straumr-sftp

An SFTP version 3 client that runs over the system's `ssh`. There is no SSH
or cryptography code in the process. Needs OpenSSH 8.5 or later.

```rust,no_run
use straumr_sftp::{Auth, Result, Sftp, SshConfig, UploadOptions};

fn exchange() -> Result<()> {
    let config = SshConfig::new("sftp.example.com")
        .user("partner")
        .known_hosts("/etc/service/known_hosts")
        .auth(Auth::Password("secret".into()));
    let mut sftp = Sftp::connect(&config)?;
    for entry in sftp.read_dir("/inbox")? {
        // A server can send any name. This refuses those unsafe as a file here.
        let (true, Some(name)) = (entry.attrs.is_file(), entry.name.as_local()) else {
            continue;
        };
        let data = sftp.read(entry.name.in_dir("/inbox"), 10_000_000)?;
        println!("{name}: {} bytes", data.len());
    }
    sftp.upload_atomic("/outbox/order.edi", &b"UNA:+.? '"[..], &UploadOptions::default())?;
    sftp.close()
}
```

The feature `tokio` adds `straumr_sftp::tokio::Sftp` with the same methods as
async functions. `session::Session` is the protocol alone, for other drivers.

## Connecting

`ssh` reads no configuration file unless told to, gets a small fixed
environment, and refuses unknown host keys. It never asks the terminal for
anything. An unknown or changed host key is `Error::HostKey`, refused
credentials are `Error::Authentication`, and everything else is
`Error::Connect` with what `ssh` said. These categories rest on OpenSSH's
wording, so use them for messages and not for security decisions.

A password or passphrase reaches `ssh` through its environment. The same user
and root can read it there while the connection lasts. `SshConfig::askpass`
takes a program of your own instead. If `ssh` ever words its question
differently it gets no answer and sends an empty password, which the server
refuses unless the account accepts one.

`Sftp::from_io` takes any reader and writer, and `Sftp::from_command` any
program that speaks SFTP.

## Time limits

Both connection and idle timeouts must be positive and at most one day.
`connect_timeout` covers everything until the session is usable, though
checking the files in the settings and starting the process cannot be
interrupted.
`idle_timeout` is the longest wait without a complete reply or accepted
output. `set_deadline` adds a fixed point in time. They hold even if `ssh`
hangs, and reaching one ends the session and kills `ssh`. A blocking
reader or writer of your own cannot be interrupted, and the idle timeout does
not run while it works.

## Transfers

Reads and writes are pipelined. A download ends at the size the file had when
opened, and fails with `Error::Changed` if the size or modification time
changes meanwhile. `Length::UntilEof` reads files without a meaningful size.

To resume, keep the checkpoint and pass it again, on this session or a new one.
It counts only bytes that were delivered or acknowledged in order. The caller
must know that the file behind the path is still the same one, and that nobody
else writes to it: the protocol cannot show that.

`upload_atomic` writes to a temporary name and renames it. If the connection is
lost during the rename, nobody can tell whether it happened. That is
`Error::CommitUnknown`. In the same way, any change whose reply was lost may or
may not have been made.

## Memory allocator

The crate never sets a global allocator and needs none in particular. A read
reply is tens to hundreds of KiB, so the client hands each one's buffer back
with `Session::recycle` once its bytes are delivered, and the next reply is
decoded into it; a driver of its own does the same. Which allocator a service
runs on is the application's decision.
