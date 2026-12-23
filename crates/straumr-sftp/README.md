# straumr-sftp

An SFTP version 3 client that runs over the system's `ssh`. There is no SSH
or cryptography code in the process. Needs OpenSSH 8.5 or later.

```rust,no_run
use straumr_sftp::{Auth, RemotePath, Result, Sftp, SshConfig, UploadOptions};

fn exchange() -> Result<()> {
    let config = SshConfig::new("sftp.example.com")
        .user("partner")
        .known_hosts("/etc/service/known_hosts")
        .auth(Auth::Password("secret".into()));
    let mut sftp = Sftp::connect(&config)?;
    let inbox = RemotePath::new("/inbox")?;
    for entry in sftp.read_dir(&inbox)? {
        // A server can send any name. This refuses those unsafe as a file here.
        let (true, Some(name)) = (entry.attrs.is_file(), entry.name.as_local()) else {
            continue;
        };
        let data = sftp.read(inbox.join(&entry.name), 10_000_000)?;
        println!("{name}: {} bytes", data.len());
    }
    let order = RemotePath::new("/outbox/order.edi")?;
    sftp.upload_atomic(order, &b"UNA:+.? '"[..], &UploadOptions::default())?;
    sftp.close()
}
```

The feature `tokio` adds `straumr_sftp::tokio::Sftp` with the same methods as
async functions. Other drivers can use the sans-IO `session::Session`.
Build a typed request with `session::calls`, queue it with
`Session::request`, and pass its ticket to `Session::take_reply` after
feeding the server's bytes into the session. A request before the server's
version is `Error::NotReady` and does no harm.

## Remote files

`RemotePath::new` accepts nonempty byte paths without NULs, including
non-UTF-8 names. Use `as_bytes()` for their exact spelling and `Display` for
logs. Renames and hard links take `PathPair { from, to }`. A symbolic link
stores a `SymlinkTarget`, which may be relative or dangling.

For an open file, choose `OpenOptions::read()`, `write()` or `read_write()`.
Add `create_new()` for exclusive creation or `truncate()` to create or replace
the contents. With `append()`, `write_at` ignores its offset and the server
places each chunk at the end. `Mode::new` keeps the low twelve permission bits.
Server attributes report the file type separately in `Attrs::file_type`.

## Connecting

`ssh` reads no configuration file unless told to, gets a small fixed
environment, and refuses unknown host keys. It never asks the terminal for
anything. An unknown or changed host key is `Error::HostKey`, a login that
fails is `Error::Authentication`, and everything else is
`Error::Connect` with what `ssh` said. If the time ran out first it is
`Error::TimedOut`, with what `ssh` had said by then.

The categories are read from the standard error of `ssh`. A jump host, a `ProxyCommand`,
the server and the remote command write there as well, so `ssh` is told to mark
its messages about the login with its process ID (`LogVerbose`). A category needs a
message with the ID of the `ssh` that was started, and there is none once `ssh` was seen
to say that the login succeeded. If the server wants no more attempts, the words for it are in the unmarked message right before,
which has to name the same peer. A refusal at a jump host is `Error::Connect`, with its
text. The ID can be guessed, so use the categories for messages and not for security
decisions.

Without that mark there is no category, and a refused host key or login is
`Error::Connect` too. That is so with OpenSSH before 8.7, with a program that is a script
running `ssh` as a child and not with `exec`, and with a program whose path has a `%`.
Since OpenSSH 10.0 the path is part of the mark, which `ssh` cuts off after 127 bytes, so
a long path can cost the category too.

With diagnostics active, `HostKeyPolicy::AcceptNew` reports that OpenSSH says it has
recorded a new key. That is read beside the session, so it can come a little after
the connection is made, and not at all if that is dropped at once. The event contains no
host, key or process output.

A password or passphrase reaches `ssh` through its environment. The same user
and root can read it there while the connection lasts. `SshConfig::askpass`
takes a program of your own instead. If `ssh` ever words its question
differently it gets no answer and sends an empty password, which the server
refuses unless the account accepts one.

`Sftp::from_io` takes any reader and writer, and `Sftp::from_command` any
program that speaks SFTP. `Sftp::from_command_with_stderr` leaves the standard error of
that program to a file of yours, and then a `Failure` has no message.

A setting that the checks before the start refuse is `Error::InvalidConfig`. It
names the setting and the rule it broke, and never the value, since a password or
a whole URL can end up in any setting by mistake. `SshConfig::validate` checks the
`ssh` program too. Without it, one that cannot be run is `Error::Spawn`.

## Time limits

`SessionTimeout::new` checks each duration before connecting. It must be
positive and at most one day.
`connect_timeout` covers everything until the session is usable, though
checking the files in the settings and starting the process cannot be
interrupted.
`idle_timeout` applies once the session is usable. It is the longest wait
without a complete reply or accepted output. It does not run between operations,
but dropping an operation's future does not give back what it waited.
`set_deadline` adds a limit on everything
from now on. They hold even if `ssh` hangs. An operation that reaches one while it
has something to send or to wait for ends the session and kills `ssh`. A blocking reader or writer of your own cannot be interrupted, and
the idle timeout does not run while it works. A reply that is there when the
session looks counts, even if the time runs out while it looks.

All of these run on `SessionOptions::clock`, which wakes the session as well. By
default that is the system's clock, or the time of the Tokio runtime in which the
connection was begun. Two things keep to real time: `ssh` applies
`connect_timeout` to the network connection itself, and the blocking driver looks
every few milliseconds whether a process that should end has done so.

## Errors

A message is one line about what this crate was doing. What caused it is only in
`source()`, so print the whole chain:

```rust
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text.push_str(": ");
        text.push_str(&error.to_string());
        cause = error.source();
    }
    text
}
```

Messages name local and remote paths, and what the server and `ssh` said. That
text is `ForeignText`: printed with control characters and line breaks escaped,
and available without that. The error of your own reader or writer is the source of
`Error::Local`, unchanged. `Debug` leaves out what it says.

The first failure that ends a session is told once, by whichever call returns next
after it. All calls after that give `Error::Disconnected`. If the answer to a call
came before the end, that call has its answer and the next one is told.

As an `io::Error`, everything that nobody should simply try again is `Other`: a
refused host key, a session that could not be set up, an outcome that is not
known.

## Changes with an unknown outcome

If the session ends after a request that changes something was sent and before it
was answered, nobody can tell whether it was carried out. That is
`Error::Unconfirmed`, with the change and its operands. With any other error every
such request of the call was answered, or cannot have been carried out. Only the
data of an upload is different: its checkpoint has what is known to be written,
and more can be. For the temporary file of an atomic upload ask
`interrupted_upload`. A failed `write_at` says how much is confirmed, in
`Error::PartialWrite` or in the change.
Nothing is ever repeated automatically.

Dropping a Tokio future does not take back what it asked for. The next operation
waits for the answer first, and never fails because of it.
`take_dropped_changes` tells what became of such changes. `close` returns
`Error::Unsettled` if one that nobody has asked about was refused, not completed or
not answered. A dropped atomic upload that is published or undone is no error
there. A file handed to `close_file` is closed and accounted for even if
the future is never polled.

## Transfers

Reads and writes are pipelined. A download ends at the size the file had when
opened, and fails with `Error::Changed` if the size or modification time
changes meanwhile. `Length::UntilEof` reads files without a meaningful size.

To resume, keep the checkpoint and pass it again, on this session or a new one.
`UploadCheckpoint::resume` makes one from saved numbers. An upload checkpoint
belongs to one path and one choice of `exclusive`. If an exclusive upload was cut
short, it goes on in the file it made as soon as a session has read that the file
was made. Until then each attempt insists on a new file. A saved nonzero offset
without confirmation of creation (`created = false`) cannot resume an
exclusive upload and gives `Error::CheckpointMismatch`.

A checkpoint counts only bytes delivered or acknowledged in order. The caller
must know that the file behind the path is still the same one, and that nobody
else writes to it: the protocol cannot show that.

`UploadOptions::mode` says which permissions to ask for. `ServerDefault` asks for
none. `OnCreate` gives the bits with an open that can create the file, as `put` without `-p` does in
OpenSSH's `sftp`: the server uses them for a new file, with its umask applied, and
leaves those of a file that exists. `Exact` asks for `0600` with such an open, and for
the bits once the data is complete, past the umask and whether or not the file existed.
A file whose owner may not write to it usually cannot be opened again to resume. One
that `OnCreate(0444)` made is like that from the start, and one of `Exact(0444)` after
the bits were asked for, if then the answer is lost or the flush or the close fails.

`upload_atomic` writes to a temporary name and renames it. The target is then a new
file, without the permissions of the one it replaced. If the connection is
lost during the rename, nobody can tell whether it happened. That is
`Error::CommitUnknown`. With any other error the rename was not sent, or the server
reported that it failed. Nobody else may write to, rename or replace the temporary file
meanwhile, since the protocol only knows names.

With `exclusive`, `upload_atomic` depends on the server's plain rename to refuse a
target that exists. OpenSSH does so without a race only where the file system has hard
links. `upload_with` with `exclusive` creates the target itself with an exclusive open,
for when no file may ever be replaced. Readers can then see it grow.

A Tokio `download_file` that was dropped, or returned because its time ran out, can
leave one step going on that opens the local file or writes to it. Any later `download_file` or
`upload_file` with the same path waits for that before it opens the file, on whatever
session and with either driver.
Before you rename, read or remove the file yourself, wait for
`tokio::local_file_at_rest`. A sink of your own looks after itself: a
`tokio::fs::File` still writes what it has accepted, so flush it or go on with the
same one.

## Memory allocator

The crate never sets a global allocator and needs none in particular. A read
reply is tens to hundreds of KiB, so the client hands each one's buffer back
with `Session::recycle` once its bytes are delivered, and the next reply is
decoded into it; a driver of its own does the same. Which allocator a service
runs on is the application's decision.

## Resource limits

| Resource | Limit |
|---|---|
| Wire packet body and received handle | 256 KiB and 256 bytes |
| Ordinary outstanding requests and uncollected replies combined | 1024 |
| Additional abandoned-handle closes | 1024, each at most 269 bytes including framing |
| Tokio queued output | At most 268,715,008 encoded bytes in the session, including consumed prefixes awaiting compaction. Each write offers at most 64 KiB to the pipe or caller-supplied writer, which has its own buffering. |
| Blocking queued output | At most 4 MiB in the handoff queue and 4 MiB in the writer's current batch, in addition to the session output bound |
| Blocking received queue | At most 1 MiB plus one 64 KiB read, less one byte |
| Driver read/write batch | 64 KiB for both drivers |
| Process stderr | Last 16 KiB retained, without what `ssh` was asked to say only to be recognised, read in 4 KiB batches. None of it if it goes to a file of yours. |
| Undecoded input buffered by the session | At most one message: 256 KiB and its four-byte length |
| Reusable reply buffers | Up to four data buffers of at most 256 KiB capacity each |
| Transfer defaults and ceiling | 32 KiB chunks and 64 requests by default. Transfer windows are capped at half the ordinary slots. Negotiated server limits and packet framing can reduce chunks. |
| Directory listing | One million entries by default and a fixed 256 MiB estimated memory limit |
| Outcomes of dropped calls | 1024 changes and 1024 atomic uploads that have ended. Beyond that those that succeeded go first, and what goes is counted. |
| Transfer size | Optional caller limit for downloads. File offsets are unsigned 64-bit values. |
| Timeouts | Connection 30 s, idle 60 s, shutdown 60 s and stderr/status collection 2 s by default. Each must be positive and at most one day. |

The output bound counts encoded bytes, with up to 1024 full ordinary packets
plus 1024 close packets. Allocator capacity and operating-system pipe buffers
are separate. The blocking driver has its pipes to the process nonblocking on Unix, so
that its threads end with the session whoever holds the other ends. On Windows it checks
stderr for available bytes, and a descendant that holds stdin or stdout open keeps a
thread until it ends. A descendant holding stderr open can delay diagnostic collection
until its deadline. Tokio uses readiness on Unix and checks for available bytes
on Windows, and cancels the stderr task when the child is released. Its process and
time APIs are enabled only with the crate's `tokio` feature.

`SshConfig::validate` prepares a reusable command template for
`connect_validated`. It resolves the executable and captures the environment
at validation time. Use a trusted absolute `SshConfig::program` path when
the system copy is older than the supported floor or PATH contains a shadowing
binary. The command sets `PermitRemoteOpen=none` with forwarding disabled.
That option requires the OpenSSH 8.5 parser before authentication can begin.
Reading a user or explicit SSH configuration file requires OpenSSH 8.7 for
`StdinNull` and `ForkAfterAuthentication`. On
Windows the password and passphrase methods require an explicit askpass program. System configuration and key file contents are read by ssh itself
on each connection. `Secret` clears its own storage on drop. Copies held by
the prepared command, the OS, and ssh are outside that storage.
