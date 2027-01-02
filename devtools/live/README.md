# Foreign peers

Run from the checkout root. Only an explicit `record` writes a file.

```
brokkr run straumr-live -- list
brokkr run straumr-live -- run wire.node
brokkr run straumr-live -- record wire.node devtools/live/testdata/node.new
brokkr run straumr-live -- audit
brokkr run straumr-live -- all
```

`list` prints runnable IDs. `audit` compares those IDs with the independent
release inventory in `src/required.rs`. On Unix it also checks the three
OpenSSH executables below. `all` requires a clean audit before
starting peers. A single case can run during migration. A missing program,
bad version, failed check or absent case must fail the run. Keep the version
output with the release results. Use a release machine with the selected
versions installed on its trusted PATH. Never take a command from a recording.

Each protocol owns its module under `devtools/live/src/` and the recordings
in its consuming crate's `testdata/`. Register a slice of pairs of ID and
function in the call to `registry` in `main.rs`. Each function runs the real
peer directly with `Command`, bounds its lifetime and output, checks its
version and asserts the protocol result. Return `Evidence` with every peer's
actual version and either the completed recording or `None` for live-only
work. See `wire.rs` for Node's HTTP server on pipes. Use separate processes
where a case owns global state. Keep the original matrix inside each ID,
including both protocols or drivers where applicable.

## Recording and review

Use public test credentials throughout. The argument vector and wire traffic will be published.
SSH records the executable basename and all arguments. Keep passwords, personal paths, private
keys and ambient user configuration out of arguments and metadata. Use
fixed fixture IDs and public seeds. Run only against isolated test peers.

1. Define `straumr_test_wire::replay::Inputs` in terms of the actual test
   configuration. Include the case, entropy generator and seed, initial
   clock and advance schedule, signer fixture and nonce source. Use
   `none` explicitly where appropriate. Include other deterministic
   choices such as the cipher in the case ID. The driver installs these
   inputs during capture and replay. The recorder never sets global
   randomness or time.
2. Give `straumr_live::Recorder::new` the final peer command and version.
   Wrap the connected stream with `tap`, or report each committed slice
   with `sent` and `received`. For split drivers serialize those events in
   observed order. Record EOF only when actually observed. Check peer
   status and the application result before accepting `finish()`.
3. Run `record ID NEW_PATH`. The destination must be new. Inspect provenance,
   bytes and credentials before replacing the fixture manually. Review any
   change to the client bytes against the protocol. Run the consuming test
   and the full gate. No test has a refresh switch.
4. In the test, pass the crate's own fixture and independently constructed
   inputs to `Replay::open`. Drive the same code over its `Read + Write`
   stream. A read before our turn to send has completed returns
   `WouldBlock`. Honor partial writes. Assert the protocol outcome and
   always require `finish()` to succeed, even for an expected refusal.
   An unconsumed suffix, unrecorded operation or different output fails.
   A recorded peer EOF permits subsequent local writes. A recording can
   also stop at a protocol milestone without implying EOF.

Version 1 begins with ASCII `straumr-wire` and byte 1. Integers are big-endian
u32. A field is a length followed by that many bytes. The four input fields
in the order above, version, argument count and argument fields (including
the executable) use UTF-8. Each `>` (local send) or `<` (peer send) carries
one nonempty binary field. `!` marks peer EOF. A single `.` ends the exchange.
A CRC-32 of everything through the dot detects accidental edits. Review
establishes provenance.

## What the release inventory covers

IDs retain the old test names under their crate prefix where possible.
Keep each independent live observation when replacing a gate test. Record
the corresponding new gate test and what it proves at migration time.

| IDs | Independent observation |
|---|---|
| crypto | OpenSSL imports and exports ML-DSA keys and signs and verifies in both directions, exchanges ML-KEM-1024 both ways and accepts freshly generated RSA keys. Stored ML-KEM-768 answers already run offline. |
| pki | OpenSSL's path verdict and refusal reasons for each differential case. |
| tls | The nine suite IDs retain all key, group, mutual and retry combinations. Other IDs cover public groups in each role, hybrid and malformed shares, ML-DSA, extended negotiation, chain staples, PSK fallback with early data and retry, certificate alerts and Ed25519 refusal. |
| server | curl Expect and callback uploads, Node streaming POST and HTTP/2 against both servers, HTTPS with Node and OpenSSL, generated identities and non-UTF8 CA paths. Stalling and private error pipes exercise child handling alone. |
| server coding cases | External gzip and zstd readers verify output, including progress before source completion and the blocking writer. Gate readers must check decoded prefixes separately from final completeness and reject missing members and inconclusive results. |
| proxy | Node forwarding and curl over the local routes, with the same requests by our client. |
| http | Node streams, payloads, compression, reuse races, Tokio and byte streams, curl comparison and HTTPS negotiation. The ignored public Internet survey is separate. |
| ws | Node WebSocket echo for both drivers. |
| sftp | Remote extensions, transfers and windows, files with unknown length, metadata and names, listings, rename and atomicity, interruption and resume, creation permissions, local files, cancellation and deadlines. Keep protocol outcomes when the transport changes. |
| ssh | Host trust, certificates, authentication, encrypted keys and reconnect. On Linux with OpenSSH 10.7 exercise bare-host revocation on other ports and procfs with explicit allow-procfs. Force both AES-GCM sizes against OpenSSH and Go. |

For SSH, independently check the hybrid exchange and hash against foreign
fixtures. Capture RSA host authentication, GCM and P-384 through service
acceptance, then complete OpenSSH and Go sessions and SFTP with both
drivers. Check rekey counters in the core. Replaying a valid GCM stream
cannot establish those counters or current peer acceptance.

### Selecting OpenSSH

With `STRAUMR_OPENSSH_PREFIX` unset, the runner uses `/usr/sbin/sshd`,
`/usr/bin/ssh-keygen` for host certificates and `/usr/lib/openssh/sftp-server`
for the Go peer. To use a private installation, set an absolute prefix
containing `sbin/sshd`, `bin/ssh-keygen` and `libexec/sftp-server`.
The runner uses the selected `sshd -V` for evidence. A missing executable
fails the check without searching PATH or trying another installation.

```sh
export STRAUMR_OPENSSH_PREFIX="$PWD/target/openssh-10.7/install"
brokkr run --debug straumr-live -- audit
brokkr run --debug straumr-live -- run sftp
brokkr run --debug straumr-live -- run ssh.openssh10.7.revoked_bare_host
brokkr run --debug straumr-live -- run ssh.openssh10.7.allow_procfs
```

### SFTP over SSH

Run `brokkr run --debug straumr-live -- run sftp` by hand on Unix.
The 34 cases use both public `over_ssh` drivers against
OpenSSH internal-sftp with umask 0027 and disposable keys. The connection
uses a private socket pair. The trust lookup names fixture on port 2222
and checks that the same pin cannot authorize port 22. The shared filesystem
assertions live in `straumr-test-sftp`. The interrupted transfer closes the
socket as well as stopping the parent, since a descendant can hold it open.

### SSH service recordings

On Unix with OpenSSH 10.6p2 or 10.7, run these by hand from the
checkout root. Each case starts three successive inetd-mode peers over private
socket pairs with a disposable host key from straumr-ssh. The first exercises
the blocking client with a timed socket and system time. The second uses
a nonblocking Unix socket and the Tokio runtime clock. Both use OS entropy.
The third records the deterministic fixture. No port is opened. Each peer
uses an empty configuration and a forced host signature and cipher. The
client closes after encrypted acceptance of ssh-userauth, before login.
The peer reports pre-authentication EOF (exit 255).

```sh
brokkr run straumr-live -- record ssh.openssh.aes128-gcm devtools/live/testdata/ssh128.new
brokkr run straumr-live -- record ssh.openssh.aes256-gcm devtools/live/testdata/ssh256.new
brokkr run straumr-live -- record ssh.openssh.p384 devtools/live/testdata/sshp384.new
```

The first two force RSA-SHA-512 and RSA-SHA-256 respectively. The third
uses P-384 and AES-128-GCM. Review each new recording before replacing
the corresponding .wire file. The ssh_exchange tests replay all three
offline through the core and both clients with read and write
fragments of one, seven and up to 8192 bytes. Only the core replay checks
the fixture clock schedule. The drivers share an in-memory transport that never waits.

### SSH sessions

Run these by hand on the same Unix peer. Each successful session checks INIT,
VERSION, exclusive creation of a file in a fresh scratch directory, WRITE,
READ with exact byte comparison, CLOSE, both EOFs, status zero and both
channel closes. The driver runs use OS entropy. The last peer supplies the
recording. It uses public deterministic inputs, including disposable keys.
The recorded command identifies the local test user and scratch path.
Replay never executes that command or opens those files.

```sh
brokkr run straumr-live -- record ssh.authentication devtools/live/testdata/ssh-auth.new
brokkr run straumr-live -- record ssh.openssh.session256 devtools/live/testdata/ssh-rsa.new
brokkr run straumr-live -- record ssh.openssh.refusal devtools/live/testdata/ssh-refusal.new
```

Review and replace the matching .wire files. The first tries explicit none
then a P-384 signer against an RSA host with AES-128-GCM. The second uses a
local RSA key against a P-384 host with AES-256-GCM and a 16 KiB server
renewal threshold. Both request fresh keys before INIT. The last requires a
refusal of the test password after none for an invalid user. The three tests
replay through the core and both drivers at all three fragment sizes with
the packet clock. They check the result and require complete replay.

Use `brokkr run straumr-live -- run ID` for the other observations.

| ID | Required result |
|---|---|
| ssh.openssh.large | 200 blocks of 24,576 bytes each way and multiple renewals with a 1 MiB server limit |
| ssh.known_hosts | Pin imported from supplied text |
| ssh.host_certificate | Certificate-only host refused during negotiation |
| ssh.encrypted_key | P-384 login after decoding the protected test key |
| ssh.reconnect | Two fresh connections per driver |
| ssh.openssh.no_hybrid | Curve-only offer refused |
| ssh.openssh.no_sftp | Missing subsystem refused and channel close sent |

### Go SSH sessions

Use Go 1.27.4, the cached `golang.org/x/crypto` v0.38.0 and the local
OpenSSH SFTP server selected above. From the root,
build the foreign peer before running the inventory. Go is only needed
for this manual interop check. The gate replays the captures in Rust.

```sh
mkdir -p target/ssh8/work target/ssh8/cache
brokkr lock run -- env CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOTMPDIR="$PWD/target/ssh8/work" GOCACHE="$PWD/target/ssh8/cache" go build -C devtools/live/go-ssh -mod=readonly -o ../../../target/ssh8/peer .
brokkr run --debug straumr-live -- run ssh.go.aes128-gcm
brokkr run --debug straumr-live -- run ssh.go.aes256-gcm
```

The peer takes a private socket pair on stdin and the disposable P-384
host key in its working directory. It opens no listener and uses no host
account database. The AES-128 case requires the fixture password. The
AES-256 case accepts explicit `NoCredentials`. Both run the same renewal,
SFTP file round trip and shutdown checks as the OpenSSH sessions. To
refresh the captures, use `record` with new destinations as above and
review before replacing `ssh-go128.wire` and `ssh-go256.wire`.

### Linux with OpenSSH 10.7

The 10.7 cases refuse to run on 10.6p2. Run all three commands on 10.7.

```sh
brokkr run --debug straumr-live -- run ssh.openssh10.7.revoked_bare_host
brokkr run --debug straumr-live -- run ssh.openssh10.7.allow_procfs
brokkr run --debug straumr-live -- run sftp
```

The first checks that the bare revocation defeats a matching pin on 22
and that the same key, separately pinned on 2222, can complete a session.
The client never falls back to the bare name on that port. The second
runs `sftp.files_without_a_meaningful_size_can_be_read` with
`-O allow-procfs` and checks that reading /proc/self/status through EOF
returns content despite its reported size. The full 34-case run uses that
option for the same case only.
