# straumr-ssh

Open one SSH session channel to the `sftp` subsystem on a connected stream.
For file operations, use [straumr-sftp](https://docs.rs/straumr-sftp).
Use this crate directly to drive the SFTP byte stream yourself.

## Check the server first

Ask the administrator for the **host public key** over a trusted channel.
Verify its fingerprint independently before you pin it. The account's login
key is separate. Supply the intended DNS name or IP and port even if your
socket connects through a proxy.

The suite is narrower than RFC 4253's mandatory suite. Servers without
OpenSSH strict key exchange or the `mlkem768x25519-sha256` hybrid are
refused. Both directions require AES-128-GCM or AES-256-GCM in OpenSSH
framing, with compression disabled. Host and login keys can be ECDSA
P-384 or RSA (3072-16384 bits, SHA-512 or SHA-256 signatures). The RSA
key name in a file remains `ssh-rsa`. No SHA-1 signatures, Ed25519,
P-256, certificates or automatic key enrollment.

## Open the subsystem

Add `straumr-ssh`, `straumr-host` and `straumr-base` at the same version.
Here `host_blob` is the binary SSH public key blob, obtained by decoding
the Base64 field of the administrator's public key. The caller supplies
a password from its own secret store.

```rust,no_run
use std::{io, net::TcpStream};
use straumr_base::{time::Deadline, wipe::Zeroizing};
use straumr_host::socket::TimedSocket;
use straumr_ssh::{
    blocking::Client, channel::Channel,
    settings::{Credential, Login, Password, Server},
    trust::{HostStore, PublicKey, Scope}, wait::Blocking,
};

fn problem(e: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{e:?}"))
}

fn open(host_blob: &[u8], password: Zeroizing<String>) -> io::Result<Client<TimedSocket>> {
    let server = Server { host: "files.example.org".into(), port: 2222.try_into().unwrap() };
    let mut hosts = HostStore::new();
    hosts.pin(Scope::exact(&server).map_err(problem)?,
              PublicKey::parse(host_blob).map_err(problem)?).map_err(problem)?;
    let trust = hosts.freeze().map_err(problem)?;
    let login = Login::new("partner".into(), vec![Credential::Password(Password(password))])
        .map_err(problem)?;
    let socket = TcpStream::connect((server.host.as_str(), server.port.get()))?;
    let stream = Blocking::tcp(TimedSocket::new(socket)?).map_err(problem)?;
    let mut client = Client::start(stream, &trust, &server, Deadline::Never).map_err(problem)?;
    client.handshake().map_err(problem)?;
    client.login(login).map_err(problem)?;
    while !client.channel().is_some_and(Channel::ready) {
        client.maintain(Deadline::Never).map_err(problem)?;
    }
    Ok(client)
}
```

Alternatively, import the complete contents of a trusted `known_hosts`
file. This example also builds a login from an OpenSSH private key.

```rust
use straumr_ssh::{
    key_file, login::Identity, settings::{Credential, Login, Passphrase},
    trust::{HostStore, HostTrust},
};

fn prepare(hosts: &[u8], key: &[u8], pass: Option<Passphrase>)
    -> Result<(HostTrust, Login<Identity>), String>
{
    let store = HostStore::new().import_known_hosts(hosts)
        .map_err(|e| format!("line {} is invalid ({:?})", e.line, e.reason))?;
    let trust = store.freeze().map_err(|e| format!("{e:?}"))?;
    let private = key_file::decode(key, pass).map_err(|e| e.to_string())?;
    let identity = Identity::local(private).map_err(|e| format!("{e:?}"))?;
    let login = Login::new("partner".into(), vec![Credential::PublicKey(identity)])
        .map_err(|e| format!("{e:?}"))?;
    Ok((trust, login))
}
```

Use `files.example.org` for port 22 and `[files.example.org]:2222` for
2222. **Another port never falls back to the bare name**, even for
`@revoked`. Scope revocations to every intended endpoint or use
`HostStore::revoke` with `Scope::any()` for a key banned everywhere.
An applicable revocation overrides all grants. Rebuild trust and reconnect
after a change. No default files, agent, prompts or SSH configuration are read.

Use one nonempty user and one to six ordered credentials. Prepare UTF-8
user and password text yourself. For hardware keys supply `Identity::external`.
Only include `Credential::NoCredentials` if you want to request login by
the SSH method `none`. It never bypasses host verification.

## If opening fails

Import and freeze errors come from `HostStore`. The driver wraps exchange
errors in `Error::Protocol` and reports `Error::ConnectionTimeout` directly.

| Result | What to do |
|---|---|
| Import error, `Empty`, `Name` | Check the indicated line, spelling and store contents. Fix the file as a whole. Dropping a bad line could lose a revocation. |
| Trust `Unknown` or `Unsupported` | Check the name and port. Inspect `HostStore::records` before freezing. An authority, certificate or unsupported key cannot grant access. Obtain a verified plain key. |
| `Revoked`, `Mismatch`, `Signature`, `ChangedHost` | Stop. Check the route and key with the administrator. A renewal must prove possession of the same key, even during a planned rotation. |
| `MissingStrict`, `NoMethod`, `NoCipher`, `Compression` | Ask for strict exchange, the hybrid, OpenSSH AES-GCM and compression `none` on the server. There is no downgrade switch. |
| `NoHostScheme` | The server offers no signature scheme for the usable pins. Check its enabled host keys and your pins together. |
| Login `Refused` | Inspect `completed`, `last` (zero-based slots) and `methods()`. Check the account, authorized keys and any additional factor. The reply cannot distinguish a wrong user from a bad password. Keyboard-interactive is unsupported. |
| `NoCommonSignature`, `Signer`, `InvalidSignature` | Check the allowed signing schemes, signer availability and public key. A failed signer ends login. |
| `PasswordChangeRequired` | Change the password separately, then reconnect. |
| `Channel(OpenFailed { .. })` or `SubsystemRefused` | Ask whether the account may open a session and run the SFTP subsystem. |
| `ConnectionTimeout`, `Timeout`, disconnect or truncation | Check the dial and setup budgets, server logs and how often you drive the client. Reconnect with a fresh stream. |
| `Authentication` at the exchange layer, malformed packets or unexpected messages | Packet protection or protocol checks failed. Stop and investigate the peer and route before retrying. |

For `PassphraseRequired`, pass `Some(Passphrase(Zeroizing::new(bytes)))`
to the decoder. `WrongPassphraseOrCorruptKey` calls for checking both the
secret and file integrity. For format or cost errors supply one armored
OpenSSH P-384 or two-prime RSA key, up to 256 KiB, plain or bcrypt with
AES-256-CTR (up to 256 rounds and 64 salt bytes). Protect and wipe your
input. Opening a protected key uses secret-dependent bcrypt tables that
someone monitoring this machine's cache can observe. Use an external signer
if that exposure matters.

## Driving the connection

Call the blocking driver to advance the connection. There is no
background worker. Even with `Deadline::Never`, SSH caps handshake at 30 s,
login through subsystem acceptance at 60 s and each renewal at 30 s. Budget
the dial separately. Use `next_deadline` to schedule a wake and `maintain`
to service traffic and renewals. With the optional `tokio` feature, poll
the handshake and maintenance futures on the clock used for your deadlines.

Advance outgoing SFTP bytes only by the count in `Accepted::Queued` from
`send`. On backpressure keep driving and draining `channel().data()`.
Return credit with `consume_data` for exactly the bytes consumed. Use
`send_eof` for a half-close, `close` for local close and drive through
`finished`. Check exit, peer EOF and stderr separately. A peer can close
without reporting an exit. Read both slices from `Channel::stderr` in order
for the last 16 KiB of remote stderr. Treat banners,
diagnostics and server text as untrusted before display.

## Custom transports and signers

For blocking I/O pair a `BoundedIo` stream with a `BlockingClock` that
progresses with it. `WaitError::Unbounded` means the transport cannot
promise bounded calls. `ForeignClock` means a deadline belongs to a
different timeline. Use system time with a direct timed TCP socket.
A blocked call cannot enforce a contract the stream itself breaks.

For an external identity, implement `settings::LoginSigner`. Sign the
complete message with the requested scheme after checking the verified
destination. Return two positive SSH mpints for P-384 or PKCS#1 v1.5
signature bytes for RSA, without an outer algorithm wrapper. A pending
`SignOp` must register the latest waker and must be able to progress
while the blocking caller waits.

To drive the sans-I/O core, keep one `exchange::Exchange` for the whole
connection. Call `poll_session` with a current context and nondecreasing
clock readings before taking a `turn`, including after waits. On
`Turn::Accepted` inspect the borrowed evidence and start login. For
input, save `read_mark()` and the application's arrival mark at each
raw read. Give both to `input_marked` and keep the unconsumed suffix
with its original marks. Plain `input` cannot authorize login or channel
answers. On `Turn::Write` publish `possible()` before offering exactly
`wire()` and settle with the actual count. Zero means known non-delivery.
Abandoning an offer terminates the packet. The drivers' `tracked`
constructors expose this accounting through `packet::Ledger`.
