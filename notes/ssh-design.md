# straumr-ssh: design

State of 2027-01-01, for straumr#251. The owner has decided the questions at the end. Two reviews are worked in. Both are attached to the ticket, and what they say of our code was not checked again.
It rests on `ssh.md` and on six reports of Codex readers, which are attached to straumr#251 and hold the field-level detail,
the RFC sections and the places in other people's code. The initial reports predate the contract crate. Where the readers disagreed, this says
which way it goes and why.

## What it is

A client for one thing: reach a server that the application trusts, log in with what the application gives, and hand over
one byte stream to the `sftp` subsystem. straumr-sftp uses it in place of the system's `ssh`.

It is no command-line tool. It reads no home directory, no configuration file, no environment and no agent socket by itself,
starts no program, and never asks a person anything.

What decided most of the questions at the end: a weaker or rarer way is left out until a server that somebody measured needs it.

Left out: a server, terminals, shells and commands, forwarding of ports, agents and X11, compression, SSH 1, CBC, SHA-1
signatures, DSA, finite-field key exchange, GSSAPI, login by host, keyboard-interactive login, and host certificates.

## Place in the family

| Layer | What it does |
|---|---|
| straumr-crypto | gets a context for ML-DSA, the composite of ML-DSA-87 with P-384, and AES-CTR with bcrypt-pbkdf for key files. No Ed25519 |
| **straumr-ssh** | the core without I/O or clock, and thin blocking and Tokio drivers over a connected duplex transport |
| straumr-sftp | its protocol, transfers and local files as today, over the new stream |

straumr-ssh depends on base, crypto, diagnostics and, for the drivers, host. It takes a **connected socket**. Dialling is not in
it, since straumr-dial brings TLS with it: the application connects, and says by name which server it means.

## Driving and waiting

The application owns progress. Both drivers run one pump on calls, including an explicit maintenance call
that services the connection until progress or the caller's deadline. No worker, runtime task or automatic
renewal while nobody calls. Expose the earliest wake to callers that park a connection. Advance time on
entry, before new work and after a wait. An overdue renewal starts before new application output, even
on the first call after a long pause. Its timeout starts when renewal begins. An exchange already under
way can expire while parked. A caller that needs uninterrupted service must keep driving.

- `wait::Blocking::tcp` takes a connected `TimedSocket` with `BlockingClock::system()`. The generic entry
  pairs `BoundedIo` with a `BlockingClock` that progresses with it. Check `bounded()` at admission and
  again via `for_call` for each read, write and flush. A false promise cannot be policed by a thread
  inside the call. Use the returned hard write bound in the persistent host `Operation`. Leave projection
  to transport waits. A direct timed socket deadline must be on system time.
- Try writes and flushes without waiting while input needs service. On backpressure try reading immediately,
  then use host exchange and its two-way wait where available. Wait only after neither side moved.
  Tokio polls both directions with the current task context and arms the same earliest timer. Bound each
  turn and reschedule if work remains. No pending poll retains a borrowed write offer.
- `Deadlines::next` checks every finite end against the supplied reading, including later ends. Take the
  earliest of connection setup, current phase, renewal, SFTP operation and signer retry. Absent means
  `Deadline::Never`. A foreign timeline fails before I/O. The driver owns one clock and its alarm.
  The core gets nondecreasing readings on that timeline. Never restart a budget on wake, rekey or retry.
- Start a signer once per attempt, then resume immediately. `SignOp::resume` registers the latest waker
  before returning pending. Only `SignProgress::Pending` gives the operation back. Async uses that waker. Blocking passes a no-op waker and schedules a retry
  within 10 ms of each pending result, since socket readiness alone misses signer completion. Check that
  absolute retry even on a busy socket. Clear it on completion or cancellation. A signer must progress
  independently of a blocked caller. Keep the operation across rekey, defer sending until allowed and
  verify the answer locally. No out-of-band completion slot that a stale response could fill.
  Refusal or failure ends login. On timeout, cancellation or disconnect drop the operation.

The blocking entry is `blocking::Client::start` over `wait::Blocking`, frozen trust,
the intended server and an absolute connection deadline. It uses OS entropy.
`handshake` drives through encrypted service acceptance. `maintain` returns after progress
or at a caller deadline, and `next_deadline` gives the next required wake while parked.
The client retains the exchange and read-ahead and lends the evidence.

With the optional `tokio` feature, `tokio::Client::start` takes a connected
`AsyncRead + AsyncWrite + Unpin` stream, a shared clock, frozen trust, server and
connection deadline. Use the runtime's `TokioClock` for runtime deadlines.
`maintain` and `handshake` are futures. Dropping either cancels its alarm and
parks the client with all settled output and read-ahead intact. A new poll
registers the current waker. A busy handshake yields after a bounded turn.

Keep `pump::Pump` across the service transition. Its `Core` supplies deadlines, advances
with a reading and task context, and signals when input may cross pending output.
Its `Port` supplies raw read marks, receives the possible and settled counts and
returns pending only for known non-delivery. A polling driver can run the same bounded
step and supply its own context. A blocking call probes with a zero wait inside the
hard write bound. A stream without a two-way watch gets short waits on output.

## Replacing SshConfig

The application supplies a connected transport and `settings::Settings<HostTrust, Identity>`. These
parameters name the concrete frozen store and identity once built. The client entry accepts only those
types. No custom trust implementation, command template, implicit migration or fallback.

| Current field | Replacement |
|---|---|
| host | `Server.host`, the intended name supplied separately from routing. Normalize once in trust before use |
| port | `Server.port`, nonzero, supply 22 for an omitted port |
| user | One required nonempty UTF-8 `Login` user, today's effective `remote_user()` including the password variant. No local user lookup |
| auth | Explicit ordered plan below |
| known_hosts | Application reads bytes and imports them in full before freeze, or pins directly. No default files |
| host_key_policy | Strict only. AcceptNew has no equivalent and no file is updated |
| config | Isolation always. User and File go away. Application supplies any routing, trust and identity choices itself |
| extra_env | No inheritance or agent discovery |
| environment | No child environment |
| base | Application resolves its own paths |
| working_directory | No directory change |
| program | No executable selection |
| options | No pass-through. Supply additional IdentityFile keys explicitly in order and establish proxies before handoff |

`Auth::Default` needs an explicit replacement. An empty plan fails. Only an explicit `NoCredentials`
requests that method. Each credential consumes one of six slots, including that one. Reject an overlong
plan instead of truncating. Password becomes one `Credential::Password` with the chosen user. For Key the
application reads and decodes the named key first, supplying a local `Passphrase` if needed. A helper path
has no meaning for either answer. The application obtains the secret or supplies a signer.
It prepares username and password text. SSH sends the supplied UTF-8 verbatim. Password text and
passphrase bytes have separate wiping owners. Drop askpass line and environment restrictions. Check the
complete encoded request against packet limits before signing or queuing.

Keep `SessionOptions` transfer and listing settings and entropy. One session clock drives SSH and SFTP.
Connect timeout runs from connected handoff through SFTP VERSION, including login and subsystem startup.
The application owns the earlier dial budget. Idle and shutdown keep their SFTP meanings. Use last_words_timeout
to bound the final wait for exit information and stderr within shutdown. Cancellation stops new offers,
resolves the outstanding write and drops any pending signature before reporting delivery.

## Connection

The private `Client` enum owns the connection state. Its action table selects the decoder before reading message fields.
The shape below omits boxes and type parameters for read marks.

```rust
enum Client {
    Identification(Identification),
    Initial(Kex<(Verified, Deadline)>),
    Running(Running),
    Rekey(Running, Kex<Direction>, Deadline),
    Closed,
}

enum Kex<T> {
    Start(Vec<u8>, Option<Reply>),
    AwaitOffer(Vec<u8>),
    Init(Reply),
    DiscardGuess(Reply),
    AwaitReply(Reply),
    WriteNewKeys(Verified),
    AwaitNewKeys(T),
}
```

- Sending and receiving have their own keys, counters and switch. There is no common "encrypted" flag.
- The first exchange and every later one use the same code.
- Only `WriteNewKeys` can install keys for sending, and only `AwaitNewKeys` for receiving. A failure uses up the exchange.
- The first exchange hash stays the session identifier.
- While keys are renewed, application data waits and the peer's traffic that is still allowed is handled. Every queue has a limit.
- New keys after 1 GiB in a direction or an hour, whichever is first, earlier where a cipher asks for it.
- "The service waits inside" has two gates, one for each direction. After our `KEXINIT` the peer's service packets still arrive, until its
  own. After our `NEWKEYS` we may send again while the peer's is still to come. Either side can start, both at once too, and it can
  happen during login, while a signature is pending, and while the channel closes.
- **Strict key exchange**: the first offer carries `kex-strict-c-v00@openssh.com`, and the server's has to carry `kex-strict-s-v00@openssh.com`.
  The first binary packet must already be `KEXINIT` or a terminal disconnect. Apart from disconnect and the one discarded guess, only the expected exchange messages are taken,
  not even `IGNORE` or `DEBUG`. Each direction's sequence number starts over after its `NEWKEYS`, every time.
- `ext-info-c` stands in the first offer too. `EXT_INFO` is taken in the two places that RFC 8308 allows, and nowhere else.
  None of these markers can be chosen as an exchange.
- Four cases are kept apart: a message number that nobody knows, answered with `UNIMPLEMENTED` and its sequence number, a known message in
  the wrong state, which ends the connection, an unknown request, answered by the rules for requests, and the numbers 60 to 79,
  which mean what the login method in progress says.
- We introduce ourselves as `SSH-2.0-straumr`, without a version. It tells a server less, and recordings outlive a release.
- `SSH-1.99` is read as 2.0, as RFC 4253 asks, also with a line that ends in LF alone.
  In the first exchange strictness wins: there an unknown message ends the connection too.
- The suite is narrower than what RFC 4253 makes mandatory. Step 8 must say so in the README.

Rules on the wire that an implementer would otherwise have to guess:

- **The secret of the hybrid** (RFC 10042): we send 1,216 bytes and get 1,120, the ML-KEM part first in both. The secret is the SHA-256 of the two secrets,
  ML-KEM first, and goes as an SSH *string* into the exchange hash and the keys. Neither TLS's construction nor SSH's usual `mpint` will do.
  The length is checked first, and an X25519 result of zero is refused.
- **Three counters for each direction**: wire bytes under this key, packet sequence and GCM invocation.
  On each directional switch the byte count and sequence start at zero. The invocation starts at the low 64 bits of the new IV.
- **GCM**: the length is clear and authenticated, the encrypted part alone is padded to 16, the tag has 16 bytes.
- **The server's reply and its `NEWKEYS` can come together**, before ours has left. What is not yet due stays in the input. A packet gets its keys
  and number when it is built, and is never changed afterwards.
- **A wrong guess** of the server is judged by the preferred exchange *and* the preferred host key, and exactly one packet is dropped.
- **Renewal**: strict markers in later offers mean nothing. A reply that may not be sent yet waits. When the queue for those is full, we go on
  reading up to the peer's `KEXINIT` if that is allowed, and otherwise end the connection. Waiting alone could hang both sides.
- **The second `EXT_INFO`** comes right before "logged in" and replaces the first. It can come without a first. `server-sig-algs` may never come:
  then RSA is tried with SHA-512. We do not offer `ext-info-in-auth@openssh.com`.
- **RSA has two kinds of names**: `rsa-sha2-512` is the signature, `ssh-rsa` the key, in `known_hosts` too.
- **P-384 signatures** are two `mpint`s, not DER.
- **OpenSSH opens the channel without any credit.** The request for `sftp` goes out all the same, credit may come before the answer, and data waits for both.
- There is no second service request after the login.

**Offered by default**

| | In this order |
|---|---|
| Key exchange | `mlkem768x25519-sha256` and nothing else, so that recorded traffic is never protected by a curve alone. A server without it is refused |
| Cipher | `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`. The OpenSSH 10.6p2 recordings exercise both |
| MAC | `hmac-sha2-256`, for form's sake. These ciphers need none, and none is built |
| Compression | `none` |

**Decided 2027-01-01: X25519 is allowed inside the ML-KEM hybrid**, as in TLS, and never alone. `docs/crypto-transition.md` has the reasons. The one machine that straumr
has to reach today is nas, with OpenSSH 10.6p2, which has the hybrid. The order of the ciphers follows straumr-tls and OpenSSH.

The initial exchange and renewal run in `exchange::Exchange`. Start with frozen trust, the intended server
and the initial reading. Call `advance(now, rng)` before each turn, including after a write or wait. `turn` gives one write offer, asks
for input or lends the evidence of service acceptance. Settle each offer before calling again.
`input` borrows a marked read and consumes at most one identification or packet. Keep its suffix
with its mark, including across the outbound NEWKEYS. An accepted exchange owns the authenticated
transport, session ID and verified host. The evidence alone cannot start a service on another connection.

The private `Client` in src/client.rs keeps `Running` inside `Rekey`. Its service moves from acceptance
through login to the channel. Dispatch service input only through the
receive gate in `Client::action` and take new output only through `Client::sender`, with the
wire slot empty and the reply FIFO drained. An already sealed packet keeps its place.
Queue required replies in order. Keep reading when full and fail if another reply cannot fit.
Renewal offers only schemes for the first host key. The key age starts at the outbound
switch. At 64 remaining sequence or invocation increments start renewal early, and fail
on exhaustion even during renewal.

## Trust

The application fills a store before anything is sent. The example takes known_hosts bytes and parsed public keys. There is no callback that says yes, no "accept any", and no "accept new".

```rust
let mut hosts = HostStore::new();
hosts.pin(Scope::exact(&server)?, key)?;             // this key
hosts.revoke(Scope::any(), old_key)?;               // never this one
let hosts = hosts.import_known_hosts(text)?;        // text, never a path. Takes the store and gives it back only if all went well
let trust: HostTrust = hosts.freeze()?;
```

- `start` takes the name and port that the application means. A proxy's address or the address that won a race says nothing of trust.
- Without a usable entry for that server it fails before a byte is sent.
- Call `HostTrust::resolve` before identification and keep its snapshot for the exchange.
  `Candidates::schemes` gives the offer order. Check `Candidates::source` with the negotiated
  scheme and parsed key. The returned entry tells where the pin came from and proves no signature.
  `HostStore::records` reports import decisions with one-based file and line numbers.
- Only algorithms that an entry could satisfy are offered. So a server with several keys shows one that we can judge.
- `HostMatch` can only be made by the verifier, after signature, revocation and entry. Without one there is no way to login in the types.
  It belongs to one exchange and one server, and cannot be carried to another connection.
- A revocation wins over every grant.
- No host certificates in the first version, so no certificate algorithm is offered. The host trust report has the rules for the day
  that somebody needs them.
- `known_hosts` text is taken whole or not at all, with the line that failed. A line left out could have been a revocation.
  A plain line for a key kind we do not accept grants nothing, is reported and lets the import continue.
  The same holds for `@cert-authority`. The line must parse, the Base64 must decode and the kind on the
  line must match the kind inside the blob. For an unknown kind those checks suffice. The rest of the
  blob is opaque. This also applies to plain `ssh-mldsa87-p384` until we implement it.
- An unknown kind on a `@revoked` line fails the whole import. Read the fields of known revoked keys,
  including `ssh-mldsa87-p384`. A revoked key of a kind we never grant may remain reporting metadata alone.
  If the line holds a certificate, revoke the key inside it, as with OpenSSH. Refuse the text if that key
  cannot be read. Whenever the fields are parsed, nothing may follow them.
- The supported known_hosts syntax includes lists with commas, `*`, `?`, `!` before a name, which wins within its line, `[host]:port`, and hashed names.
  The last need HMAC-SHA1, for this alone. A hashed line that we could not match might be a revocation, so they are not optional.
- A failed import uses up the store. Else a program that ignores the error would go on without the revocations of that text.
- Keys are compared as keys, whatever the spelling or the signature's hash. A revoked RSA key is revoked for both.
- Usable entries are counted after the revocations, before a byte is sent.
- A host name has one form everywhere: pins, patterns, hashes and revocations. Strip the server name's outer brackets, format literal IP addresses canonically,
  lowercase ASCII names and use the bare name at port 22 or `[name]:port` otherwise. Match globs and hashes against that token.
  An explicit `[pattern]:22` is confined to port 22. Hashes and individual list patterns share the import budget.
- All this holds for the store as it was when the connection began. Later revocations need a new connection.
- If only keys of other kinds are known for a server, `start` says so, and not that the server is unknown.
- Another port never falls back to the bare name. That differs from `ssh`, and the README has to say so.
- On new keys the server has to show the same host key again, with a fresh signature that is checked.
- OpenSSH announces its other host keys after the login. That changes nothing here.
- At service acceptance, `exchange::Evidence` lends the host key and reports the matching entry and SHA-256 fingerprint of the canonical key blob.
  Both drivers lend it through `handshake` and `evidence` before login. Copy what the application needs later.

**Current offer order** is `ecdsa-sha2-nistp384`, `rsa-sha2-512`, `rsa-sha2-256`. RSA requires at least 3072 bits.
The separate composite work in Order of work must land before `ssh-mldsa87-p384` can head the list.
No P-256 and no Ed25519, alone or in a composite. nas is reached by its RSA key of 3072 bits. Its OpenSSH does not have
`ssh-mldsa87-p384` yet, so until then the proof of who the server is stays classical. We log in there with a P-384 key of our own.

## Login

```rust
struct Login<I> { user: String, attempts: Vec<Credential<I>> }

enum Credential<I> {
    NoCredentials,   // the server knows the user by other means
    Password(Password),
    PublicKey(I),
}
```

- Credentials are tried in the application's order, and only after the server is trusted.
- The signer works as in straumr-tls: `start_sign`, `resume`, and the session goes on meanwhile. It gets the whole message, the
  scheme and the verified server. Agents and hardware keys fit behind it. An agent helper is not in the first version.
- Our own check of each signature comes before it is sent.
- The server's list of signature algorithms picks between SHA-512 and SHA-256 for RSA. SHA-1 is never used.
- A key is used by signing at once. Asking first whether the server would take it saves a signature, and costs a state and its checks. It is left out.
- "Logged in" is taken only as the answer to a signed request, to a password, or to `NoCredentials` if the application chose that. We never
  ask without credentials on our own. A server that is sent a signature and does not check it looks like one that did: nobody can tell.
- "Sent" and "prepared" are told apart. A signature still pending, a request still in our queue, or an attempt that failed cannot be what the server
  says yes to.
- A pending signature belongs to one attempt. It is dropped when the connection ends.
  Keep polling it during renewal. A completed answer waits for the send gate.
- A refused login says which steps succeeded, what was tried last and what the server still offers. It never guesses whether the
  password or the user was wrong, since the server does not say.
- The server's banner is untrusted text, limited, and shown only when asked for.
- A password that has to be changed is an error of its own. Nothing is changed.
- Wipe owned passwords, passphrases, decoded private key material, signer answers and plaintext packets on drop.
  The application owns the original key file bytes and any copies its signer makes.

After encrypted service acceptance the connection supplies its own `login::Destination`
to `login::Machine::start`. Use `Identity::local` with the decoded key or `Identity::external`
with a canonical public key, permitted schemes and a signer. After a failure, intersect the
remaining plan in order with the latest methods. An explicit `NoCredentials` can never be
advertised. Skip a subject already credited by partial success. Refusal uses original
zero-based plan slots and exposes the latest methods separately from Debug.

Call `advance` before taking output and while `signing`. Take each payload once with the
send gate open and call `sent` only when the whole packet settles. Capture `read_mark`
at each raw read (default before login), then pass the first byte's mark to `input`.
A banner borrows its text for that event. The connection copies it for `take_banners`, which drains the untrusted message and language pairs. Its whole payload counts toward the budget.
While `requires_success` holds, dispatch the next packet to login before ordinary transport
handling or terminate. Only `Event::Authenticated` starts the channel, with the final
extension list replacing the earlier one. Drop the machine on cancellation.

Key files: a decoder for bytes in OpenSSH's format, plain and with a passphrase. The latter needs bcrypt-pbkdf and AES-CTR. Its
errors never quote the key.

## The channel

One `session` channel, one request for `sftp`, and data only after the server agreed.

- 2 MiB receive window and 32 KiB packets, as OpenSSH has. Credit goes back as SFTP takes the bytes, never twice.
- A server that opens a channel always gets a refusal. Requests other than the exit status and the exit signal are refused, in order, with a
  reply only where one is asked for. Once our close is committed, crossing channel requests get no reply.
- Half-closes, the exit status and the close are recorded apart. A peer may send them in several orders.
- The server's error output goes into a limited tail and takes part in the same window.
- Reading goes on while a write waits. Control messages move without credit.

After either driver's `handshake`, call `login(plan)` once. Drive `maintain` until
`channel().is_some_and(Channel::ready)`. A subsystem failure or a peer close before acceptance schedules a close.
Both drivers flush that close before returning `SubsystemRefused` if the transport remains usable. During transfers alternate `send` and `maintain`,
draining `channel().data()` with `consume_data`. Use `send_eof` for a half-close,
`close` for local close and drive through `Client::finished` for both closes and
the final flush. Driver completion requires successful setup and drained mandatory replies. Inspect exit, stderr and peer EOF separately on the channel. Both drivers offer
`take_debug` for the latest requested display with control characters escaped.
`renew` schedules a local key change and `renewals` counts completed renewals.
The driver connection budget remains visible through `next_deadline` at the handshake handoff and runs through subsystem acceptance. Step 7 must
keep that same absolute deadline through SFTP VERSION.

In the core, call `Exchange::poll_session` with a current context. Capture
`Exchange::read_mark` alongside each raw read and give both marks to
`input_marked`, including for every suffix. Plain `input` is for the handshake
and cannot authorize login or channel request answers. The connection drains
mandatory replies before channel control, then data. Only complete packet
settlement advances the pending request or returns advertised credit.
Batch released credit once the receive deficit exceeds three maximum data packets.
Keep up to 4 KiB of the open failure description or exit signal message.
`Event::Refused` schedules close. `finished` requires both closes and drained input.

**Step 7 adapter requirements for straumr-sftp.** After a lost connection it says whether a change may have reached the server. Its
`OutputLog` and `Arrival` do that today and keep their meaning:

- **Before a write**, the driver has to know which of the SFTP bytes could become readable for the server by it. Those are the bytes of each
  packet whose end, tag included, lies within what is offered to the socket. They may have arrived from then on, also if the write never
  returns. "Written whole" afterwards would be too late.
- **After a write**, only the packets that the count covers are settled. One write finishes at most one packet.
- **On reading**, each piece of SFTP data carries the mark of the read that brought the first byte of its packet, through decryption and
  buffers. Else an answer that came before a request was sent could pass for the answer to it.

**`OutputLog` and `Arrival` stay in straumr-sftp.** straumr-ssh knows nothing of them. It gives two things, and the adapter in straumr-sftp does the rest:

- It carries a mark that the caller puts on each read, and hands it back with the data. The mark is opaque and can be cloned.
- It shows **one finished packet at a time**, with the bytes still to be written and the number of SFTP bytes that are complete at its end. A control
  packet has none. The packet stays as it is until it is written.

`Accepted::Queued` advances Link consumption once. Blocked consumes nothing. Keep one owned
`Outgoing` in the core. The adapter calls `offer(cap)` and publishes `Offer::possible()` to OutputLog
before writing exactly `Offer::wire()`. Settle the log with the return of `Offer::settle(actual)`,
including zero for a known no-write. Abandoning an offer or returning an impossible count
seals the packet. Call `lose` on the log in either case, including unwind. Freeze with
`end_logged_output` before reporting failure. A retry is a fresh offer on the same immutable suffix.
Preserve stop_output, look_ahead and take_end, draining received replies before terminal failure.

Take `OutputLog::arrival` at the raw read. Give each packet a `PacketMark` from the first nonempty
piece, even if the header spans reads. A shared read can start several packets. After authentication,
`data` carries that mark to the channel. Consume only the prefix accepted into SFTP storage, retaining
the suffix and its mark ahead of later data. Return credit only for that prefix. Session still judges a
fragmented SFTP reply by its own first byte. Raw EOF after buffered input ends the transport with `Truncated`, distinct from channel EOF.
The pump retains the marked suffix across blocked output. It returns `Progress::Ready` for data awaiting consumption.
While signing it keeps reading, using the signer wake or retry time.

Both drivers' `tracked` constructors take an RNG and a `packet::Ledger`.
The adapter supplies `arrival`, `offer`, `settle` and `lose`. A pending write settles
zero. On failure or unwind with an outstanding offer, the pump calls `lose`
before returning control to the caller. The ledger remains accessible through `ledger()` after driver failure.
The default unit ledger ignores counts and uses unit marks.

The case that decides it: a read races a write that returns short, and a later write finishes the request before the read is looked at. That read still
counts as early. So the mark is taken at the read and never again. New keys, error output and other control traffic do not keep an idle SFTP operation alive.

`Sftp::from_command` and `Sftp::from_io` both go. Tests and benches put a peer behind straumr-sftp through an internal entry. Integration
tests, family tests and benches are crates of their own, so `pub(crate)` does not reach them, and a hidden public function would still be
published. So it stands behind a build setting of this repository, as `straumr_probe` does, and a test shows that an ordinary build lacks it.
It bypasses SSH as a whole, and never the trust inside of it. Brief 10 owns `test_peer::{blocking, tokio}` under `straumr_sftp_peer`. It must let a
controlled peer drive both drivers with SessionOptions, fragment and defer replies, stall, short-write,
lose output and close independently. The SSH adapter needs the same Link and ledger semantics under
test, with no alternate verification switch or test constructor in SSH.

**What goes from straumr-sftp**: `ssh.rs`, `ssh/`, `process.rs`, `process/`, `driver/blocking/pipes.rs`, `driver/tokio/{child,stderr}.rs`, and the
parts of the drivers, settings, errors and events that describe a process. The protocol, the session, transfers, the ledger and local files
stay. The channels report has the list file by file.

## Limits

| | Limit |
|---|---|
| Identification line | 255 bytes. Before it at most 64 KiB in 1,023 lines of at most 8 KiB each. Include terminators |
| Packet | packet_length through 256 KiB before allocation, plus four length bytes and up to 16 tag bytes |
| Waiting control replies | 32, and 64 KiB in all |
| Server's error output | 16 KiB kept |
| Login | six attempts, 16 KiB of banners in total, signing input at most 256 KiB plus the 36-byte encoded session ID |
| Channel | 2 MiB shared receive credit, 32 KiB data per packet, one wire packet per direction |
| Phase deadlines | 30 s handshake through service acceptance, 60 s login through subsystem success, 30 s per renewal |
| Open at once | one signature, one exchange, one channel |

Keep the numbers in straumr-ssh/src/limits.rs. The phase caps bound a silent peer even without
an outer timeout. Login allows extra time for device interaction. Renewal replaces the key-age wake
while in progress. Rekey never extends a phase. Bound the retained banner bytes even when ignored.
Coalesce window adjustments and keep close and credit state separate from the reply queue.

### Where the client promises are checked

Paths below start at `crates/straumr-ssh/src`. The two public clients use the same `pump::Session`
and `exchange::Exchange`. The driver tests in `exchange/tests/drivers.rs` run the same script through
blocking and Tokio. The OpenSSH recordings in `devtools/live/src/ssh_exchange` exercise both and the core.
Step 7 owns the SFTP side of the ledger, VERSION, idle accounting and the process removal.

| Connection and limits | Code | Tests |
|---|---|---|
| Greeting, compatibility line, prelines, terminators and limits | `identification.rs`, `Exchange::receive` | `every_split`, `inclusive_limits`, `first_version_is_final`, `exact_identification_hash_prefix` |
| Initial suite, markers, guesses, no fallback | `exchange/offer.rs`, `Kex::initiated` | `exact_initial_offer_and_no_initial_wrap`, `directional_selection_and_both_guesses`, `exact_one_discard_and_strict_sequence_switches` |
| State ownership, strict first packet, wrong state, disconnect, unknown numbers and replies | `client.rs`, `Exchange::{dispatch,service}` | `every_message_in_every_state`, `every_message_during_renewal`, `unilateral_extensions_and_service_controls`, `message_matrix_through_the_machine` |
| Hybrid lengths, order, zero result, secret encoding and derivation | `exchange/hybrid.rs`, `Direction::new` | `foreign_exchanges`, `openssh_p384`, `openssh_rsa_sha512`, `openssh_rsa_sha256` |
| Alignment, authentication, packet storage, splits and EOF | `wire/clear.rs`, `exchange/gcm.rs`, `Exchange::receive` | `lengths_and_padding`, `authenticated_before_dispatch`, `retained_packet_capacity`, `framing_at_every_cut_and_eof` |
| Coalesced keys, switches, first hash, crossed offers, service gates and immutability | `Exchange::{method,settled,dispatch,prepare}`, `Client::{action,sender}` | `three_renewals_keep_service_and_first_hash_across_both_switches`, `peer_offer_does_not_replace_a_partially_written_packet`, `signing_login_open_subsystem_data_and_close_cross_renewals` |
| Directional counters, renewal reserve, age and phase deadlines | `Direction::{due,next}`, `Exchange::{tick,deadline,prepare}`, `Session::advance` | `invocation_is_not_the_packet_sequence`, `age_and_both_byte_limits_start_one_bounded_exchange`, `renewal_preserves_the_earlier_phase_and_closes_extension_window`, `both_drivers_preserve_read_marks_and_loss` |
| Both extension slots, replacement and immediate success | `Reader::extensions`, `Client::action`, `Machine::input` | `extension_slots_agree`, `service_requires_exact_accept_and_immediate_extensions`, `extensions_replace_and_require_immediate_success`, `late_extensions_exclude_transport_and_login_expiry_survives_rekey` |

| Trust and login | Code | Tests |
|---|---|---|
| Intended endpoint, immutable snapshot, usable pins, provenance, evidence | `HostStore::{freeze,records}`, `HostTrust::resolve`, `Exchange::start`, `Verified::evidence` | `both_drivers_preserve_read_marks_and_loss`, `openssh_through_connect`, `unsupported_is_reported_and_grants_nothing` |
| Name lists, negation, wildcards, port isolation and hashes | `trust/scope.rs` | `scoped_names_hashes_and_ports`, `default_port_wildcard_stays_on_port_22`, `hashed_and_plain_entries_share_one_pattern_limit` |
| All-or-nothing imports, unsupported and unknown kinds, authorities and certificates | `HostStore::{import_known_hosts,line}`, `trust/key.rs` | `invalid_file_never_returns_a_store`, `known_unsupported_plain_and_revoked_keys`, `unknown_plain_and_revoked_keys`, `unimplemented_composite_plain_and_revoked`, `import_limits_count_across_files` |
| Canonical subjects, revocation priority, scheme order, proof and continuity | `Candidates::{schemes,source}`, `Reply::verify`, `exchange/offer.rs` | `expired_certificate_revokes_subject_across_files_in_both_orders`, `p384_point_identity_and_exact_pins`, `possession_and_pin_are_both_required`, `mixed_pins_narrow_to_the_original_key_on_renewal`, `renewal_rechecks_the_signature_and_rejects_a_second_trusted_key` |
| Ordered explicit attempts, filtering, partial factors and refusal detail | `Login::new`, `Active::choose`, `Machine::input` | `no_implicit_login_or_silent_truncation`, `partial_success_survives_rejection_and_skips_completed_subject`, `changing_lists_filter_credentials_and_preserve_last_partial`, `password_refusal` |
| Verified destination, direct signing, scheme names, signature format and cancellation | `Exchange::login`, `login/{identity,request}.rs`, `PublicKey::verify` | `pending_is_one_attempt_and_the_answer_is_checked`, `rsa_request_and_signature_names_follow_advertisement`, `disconnect_cancels_signing_and_stops_at_packet_end`, `signer_failure_never_falls_back` |
| Answer eligibility, banners, change refusal and input budgets | `login/reply.rs`, `Machine::{sent,input}`, `Exchange::deliver` | `delayed_read_and_failed_attempt_cannot_authorize_a_write`, `a_buffered_answer_cannot_overtake_login_open_or_subsystem`, `banner_budget_is_cumulative_even_when_ignored`, `banner_and_signature_boundaries`, `password_and_none_exact_bytes_and_change` |
| Key files, opaque errors, wiping through encryption and verification | `key_file.rs`, `settings.rs`, `Writer`, `Pending::resume`, `PublicKey::verify`, `Direction::seal` | `openssh_fingerprints`, `protected_failures_are_opaque`, `login_secrets_are_wiped_before_free` |

| Channel and driver boundary | Code | Tests |
|---|---|---|
| Single session, immediate subsystem request, no second service, zero window and refusal | `Exchange::deliver`, `Channel::{control,written,send}`, `Session::work` | `openssh_zero_window_and_packet_commitment`, `unilateral_extensions_and_service_controls`, `both_drivers_flush_before_reporting_subsystem_refusal` |
| Control FIFO, mandatory replies, limits and shutdown ordering | `Replies`, `Exchange::{prepare,finished}`, `channel/input.rs` | `ordered_refusals_even_at_zero_credit`, `full_queue_keeps_reading_until_another_reply_is_required`, `closing_does_not_strand_mandatory_replies` |
| Shared credit, batching, packet size, stderr tail and diagnostics | `Receive`, `Channel::{consume_data,written}`, `diagnostic` | `shared_credit_only_for_consumed_bytes_and_only_once`, `packet_and_window_product`, `stalled_tail_and_control_at_zero_in_both_directions`, `adjustment_threshold_and_signal_diagnostic`, `diagnostic_and_last_window_byte` |
| Half-closes, exit and final flush | `Shutdown`, `Channel::dispatch`, both clients' `finished` | `independent_halves_and_exit_evidence`, `close_crossings_preserve_unread_input_and_finish_once`, `p384_login_file_and_close`, `rsa_login_file_and_close` |
| Offer publication, short writes, pending polls, loss, read marks, suffixes, DEBUG and banners | `packet.rs`, `Pump::{step,read,consume}`, both `Socket` implementations, `Exchange::{receive,service}` | `every_tag_cut_and_retry_keeps_the_first_offer`, `only_the_offered_end_counts_and_loss_is_final`, `pending_releases_the_offer_and_a_busy_writer_preserves_input_and_wakes`, `both_drivers_preserve_read_marks_and_loss`, `stalled_consumer_keeps_one_packet_and_renewal_deadline` |

## Tests

Use the version 1 recorder and Inputs in devtools/live/README.md, including the clock schedule,
entropy seed and signer fixture. Record committed slices only. Preserve byte order across fragmentation.
Use the same packetization for both drivers, one data packet per accepted prefix up to credit and
the packet cap. Replay through the core with explicit read marks, including EOF only when recorded.
A replay stream alone has no blocking wait contract. Require finish even for expected refusals.

For SSH capture and replay use `straumr_live::ssh::{capture, replay}`. Call `Fixture::completed`
once at the end of each identification or packet in either direction. Fragments never advance
the clock. Use the fixture's entropy and P-384 signer. The five targets for the unpublished
wire and trust readers are `ssh_wire`, `ssh_clear`, `ssh_identification`, `ssh_key` and `ssh_hosts`.
Register their readers in the published inventory when changing the package status.

The conformance report lists 68 requirements with the section and the test for each. That table is the plan.

- **Foreign evidence first.** A client that is tested against a server of ours proves little: both can be wrong in the same way. No
  algorithm is switched on before a foreign fixture for it passes.
- **Two fixtures exist** for the hybrid exchange: RustCrypto's from OpenSSH, and the Go recording in neotales-ssh.
- **Recorded sessions** with OpenSSH and Go, replayed byte by byte with fixed entropy and clock. The first difference stops the test.
  Nobody has a recorded SFTP session that we could use, so we make our own.
- **Live runs** against both before a release, with each cipher forced, in `reference/releasing.md`.
- GCM hides a wrong sequence number, so tests of renewed keys check the counters directly.

The known failures in `ssh.md` were compared with the 68 requirements. All that concern a client are covered by them but these, which are added:

- Any error while a host key is judged, an internal one among them, ends the connection.
- No error, cause or `Debug` of the key file decoder shows secret material from its input. Tested with secrets that are easy to recognise.

And two for straumr-sftp, before any of its present code goes:

- The write that carries the end of a request never returns. The request may have arrived.
- An answer whose first byte came before its request was offered is not taken for its answer.

The tests that straumr-sftp has for this today stay, those in `driver/blocking/state/tests.rs` above all, and get cases for a tag cut at every byte,
control packets in between, retries, cancelling and an early end.

The two hybrid fixtures have other host keys or ciphers. The additional OpenSSH 10.6p2 recordings in
devtools/live/testdata cover RSA-SHA-512 with AES-128-GCM, RSA-SHA-256 with AES-256-GCM and
P-384 with AES-128-GCM through acceptance of ssh-userauth. Only the manual live runner starts sshd. It exercises both drivers with OS
entropy separately from recording. The gate replays each recording through the
core and both clients with three fragment sizes. The ssh_exchange fuzz target drives
server wire input through the same core.

OpenSSH session replays in devtools/live now include P-384 and RSA login,
both ciphers, client and server renewals, SFTP write and readback and a
refused login. See [the requirement matrix](ssh-conformance.md) for coverage.
The encrypted test peer accepts explicit NoCredentials and password logins.
Step 8 retains successful live cases on a peer provisioned for those methods,
plus the Go and OpenSSH 10.7 cases.

## Order of work

Step 1 is the contract in crates/straumr-ssh and above. Keep the crate unpublished through
construction and in all four workspace sweeps. Switch to the published library lanes with the
family integration. Remaining steps keep their numbers. Each is done when its tests pass.

7. The SSH clients own their resolved public keys. Blocking has a zero-wait
   `probe` and Tokio has `poll_maintain` with a caller-owned Alarm from the same
   clock. SFTP OutputLog implements the SSH Ledger. The tests in driver/packet.rs
   cover the two boundary cases above through Outgoing and PacketMark.
   Both SFTP drivers now have over_ssh, a shared Link adapter and read-only
   lookahead. Manual clock tests cover late VERSION, partial VERSION at EOF
   and idle expiry under extended data. All 34 manual SFTP cases ran on OpenSSH 10.6p2. Still needed
   are deterministic encrypted driver tests combining the packet cases with
   SFTP, including VERSION, idle and EOF, the 10.7 checks, SSH workloads,
   the family and library lanes, then removal of the process and direct
   constructors and their callers together.
8. Live runs, README, `docs/security.md`, CHANGELOG.

On its own, whenever a server has such a key: a context for ML-DSA in straumr-crypto (`representative` takes one already, the public
functions do not) and the composite with P-384. `ssh-mldsa87-p384` is not offered before that.

This meets the hygiene briefs from step 1 on. `hygiene.md` has the one order for both plans, at the start of part D. Step 7 has one owner for all that it touches:
straumr-sftp, host, the family tests, the fuzzers, benches, manifests, the gate and CI.

## Decided by the owner

| | Question | Answer |
|---|---|---|
| 1 | Servers without strict key exchange, the repair for Terrapin | **Decided 2027-01-01: always refused, with no setting.** No server that was measured needs it. The error says what the server lacks |
| 2 | Ed25519 and P-256 host keys, which NIST phases out | **Neither.** An earlier yes to Ed25519 was given without knowing that it had been removed on purpose on 2026-12-22 (370dea41). The one machine that straumr has to reach has an RSA host key |
| 3 | Login that the server grants without a check | **Decided 2027-01-01: the library's user decides**, with a login method `NoCredentials`, as Tailscale SSH needs. With any other method chosen, such a login is an error |
| 4 | Host certificates in the first version | **Decided 2027-01-01: no.** No measured server used one, and a mistake there trusts the wrong server. The changelog has to say that straumr-sftp loses them |
| 5 | Key files with a passphrase in the first version | **Decided 2027-01-01: yes.** The application passes the passphrase along. Without one the decoder says `PassphraseRequired`. We never ask anybody |
| 6 | Keyboard-interactive in the first version | **Decided 2027-01-01: no, for now.** straumr-sftp does not have it today either, and no measured server needs it. The error of a refused login names what the server offers, so a need will show |
| 7 | `from_command` and `from_io` in straumr-sftp | **Decided 2027-01-01: both go.** The one way in is straumr-ssh. `session::Session` stays public for a transport of one's own. Tests and benches get an internal entry |
| 8 | Certificates for `*.example.org` | falls away with 4 |
| 9 | Code from others | **Decided 2027-01-01: the client is our own**, from the specifications. Borrowed with `NOTICE` are test data where the licence is clear, and small pieces that stand alone, such as what opens a protected key file |
| 10 | When | **now**, after the owner's objection of 2027-01-01. No further release of straumr-sftp starts `ssh`. If straumr-ssh is not ready when the P-256 rule has to go out, that release goes without straumr-sftp |

## Not settled

- The licences of some test files, which are not those of the projects around them.
- Servers other than OpenSSH. None is known that straumr has to reach.
