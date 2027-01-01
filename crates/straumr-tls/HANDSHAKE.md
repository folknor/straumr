# Handshake and record layer

## Connecting

Use `Connection::client` or `Connection::server` with the same configuration
for either driver. With the optional `tokio` feature, upgrade an existing
`AsyncRead + AsyncWrite + Unpin` transport with
`TlsStream::new_async(transport, connection).await?`. For STARTTLS, finish
the cleartext exchange first. Pass through any buffered TLS bytes in order.
Apply the application deadline to the entire upgrade. If the upgrade fails
or is cancelled, discard the transport.

While an external signer works, the asynchronous driver listens to the peer as well. A
fatal alert or the end of the connection ends the handshake and drops the operation of the signer,
so that nobody is asked for a signature that no one wants. A read that is pending must not
keep the transport from writing. The signer's readiness descriptor is waited on by
another thread, which a cancelled handshake releases within one poll slice.
`TlsStream::new` waits for the signer alone, with no regard to the peer or to any timeout. On a
thread `TlsStream::new_awaiting` does better: the caller waits for both, with a deadline if there
is one. Either driver stops listening once the session has taken in 512 KiB, since a TLS 1.3 server
may send data by then that nobody can read yet. An end behind that is not heard.
A close_notify during the handshake counts as giving up, although it ends one direction alone. A
`user_canceled` by itself does not, unless it comes at the fatal level while TLS 1.2 is spoken or
can still be chosen.

Use `AsyncWriteExt::flush` before waiting for a response and
`AsyncWriteExt::shutdown` for orderly closure. The blocking equivalents
are `Write::flush` and `TlsStream::close`. The drivers treat transport EOF
without close_notify as truncation. TLS 1.3 allows the two write sides to
close independently. Before that a reader that reaches the end owes the peer a
close_notify. Both readers offer it once. Shut down the stream to finish
the reply if the transport could not take it. With `wait_for_answer()` an
asynchronous reader waits for that reply before reporting the end. A peer
that stops reading can keep such a reader waiting indefinitely.

A write that returns a count has handed that many bytes to the session,
even when pushing their records to the transport then failed: the peer may
have them. That failure is kept and reported, with its cause, by every later
write, flush, close and shutdown, and by reads once there is nothing left for them
to return, unless the peer had said goodbye by then. An asynchronous read, and
`TlsStream::read_past_output`, take what the transport has ready before they report
it, so an early answer or an alert is not lost with the write that ran into the
closed connection. A caller with a limit of its own can read through
`straumr_host::stream::ask_past_loss`, or `read_past_loss` if the read blocks. Then the read goes on to wait for input, and the loss is
said beside it. Otherwise a blocking `read` does not look, since it could wait for a peer
that waits for the lost output. A transport that
only has no room (`WouldBlock`) has not failed: the next call sends the rest.

A connection that failed forgets its secrets
([RFC 8446 section 6](https://www.rfc-editor.org/rfc/rfc8446.html#section-6)), and exporters are
refused from then on. A `TlsStream` that loses its transport, a panic in that included, or gives its peer up does the same once
no record is to be opened or sealed any more. A failed read alone does not count, since writes go on after it, nor
does a failed write while input may still come. Data that could be read before still can, and so
can what was negotiated. Two goodbyes without a failure change nothing for an exporter.

A certificate verifier that says it blocks, as `SystemTrust` does on Windows and macOS, is asked
on another thread by the asynchronous driver. Nothing can stop such a check. A handshake that is
given up leaves it behind, with its thread and its session, until the verifier returns. The process
has limits on such threads, for all verifiers together, which `VerifierStats` tells. Once
`abandoned_limit` of them work for handshakes that
were given up, no other handshake gets one, so attempts that are repeated against a system that hangs
do not pile up. At most `at_once_limit` are at work at all, so that is the worst that handshakes given up
together can leave.

The driver also waits on such a thread for the descriptor of a signer. Checks and these waits share
`thread_limit` threads, with those that have no work at the moment. `guaranteed` of them are kept for
each of the two, and the rest is for whichever comes first. A thread counts for its work until it has also
woken the task of the handshake.

A handshake that needs one more thread for a check fails with `Error::VerifierUnavailable`, whose source is a
`VerifierLimit`, and one that needs it for its signer with `Error::Worker`. So does one for which the system
starts no thread, or whose thread ended without a result. In each case the driver tries to tell the peer
`internal_error`, and nothing queues. The driver
cannot tell which input of a handshake leads to the verifier, so each piece takes a place among these
until the handshake is complete, and a handshake can be refused although its peer was verified. If a
verifier never returns, its place is gone for as long as the process lives: a verifier that waits
for something needs a timeout of its own. The threads are used again, and end when idle.

## Negotiation

One policy per role decides versions, groups, suites and signatures. It starts from a
profile, `ClientPolicy::public` and `ServerPolicy::public` for peers of others or
`private` for a connection with both ends our own, and can only be narrowed.
`ClientConfig::builder` and `ServerConfig::builder` take it, and `build` works out what
comes of it. A combination that cannot be used fails there, before there is a peer.
Both builders offer `check` to validate a request without enabling a key log.
`ClientConfig::offer` says what the first hello offers. Bind the configuration
to a `ReferenceName` with `with_server_name` to obtain a `ClientTarget`.
On the server, `OfferedName` preserves the peer's SNI text. Use `as_dns_name`
before comparing it as a DNS name. A valid SNI identifies what the client
asked for and says nothing about who the client is.

`Connection::negotiation` distinguishes provisional values during the
handshake from a completed `HandshakeInfo`. Failure preserves the last
snapshot. Only `Negotiation::Complete` means the handshake finished.

| | Public | Private |
| --- | --- | --- |
| Versions | TLS 1.3 and 1.2 | TLS 1.3 |
| Key exchange | see below | SecP384r1MLKEM1024 by default, X25519MLKEM768 by explicit choice |
| Handshake signatures | RSA from 2048 bits, P-256, P-384 | P-384 with SHA-384 by default, optional ML-DSA modes below |
| Certificates | the same, P-521 and RSA PKCS#1 with SHA-512 | P-384 by default, same optional modes |
| Verification | can be switched off, in part or in whole | always |
| Extended Master Secret | can be switched off for TLS 1.2 | not needed, and cannot be switched off |

The effective versions decide whether an option can be used. Allowing a
legacy master secret requires TLS 1.2. Choosing first key shares or requesting or
stapling a CRL requires TLS 1.3. These checks apply after narrowing by algorithms and identity.

A version for which the suites, the groups or the identity leave nothing is off
for both roles: a client does not offer it. A hybrid-only policy excludes
TLS 1.2 this way. TLS 1.2 cannot suspend for a signature, so it is also off
with a manual external key or any `Identity::with_signer`, including `LocalSigner`.
`Identity::is_external` reports whether signing may require an external device.

`cipher_suites` takes an ordered slice of `tls::SupportedCipherSuite`. Decode numeric
configuration with `SupportedCipherSuite::from_codepoint`. An empty list fails.

Without a list, each version's suites are ranked for the CPU:
AES-128-GCM, AES-256-GCM, then ChaCha20-Poly1305 where AES-GCM runs on
hardware instructions, and ChaCha20-Poly1305 first where it does not. A
client offering both versions lists the TLS 1.3 suites first. An observer
can tell the two orders apart; configure a list for an offer that is the
same everywhere.

The opening reads the first peer hello for every version policy. A client
sends its offer once. Its configured versions and the server's answer decide
which handshake continues. A retry commits the connection to TLS 1.3.
The selected engine receives the decoded hello, the exact transcript bytes,
the receive counters and any bytes behind the hello. Neither side replays
records. Closing during the opening leaves only queued output to drain.

`Connection::negotiated_version` returns the version once a hello fixes the
suite or a HelloRetryRequest establishes TLS 1.3. Until then it returns
`None` even with only one version configured.
`Connection::negotiated_cipher_suite` returns the selected suite once known.
Use its `codepoint()` or `name()` for diagnostics. Signers, pending requests
and `Connection::peer_signature_scheme` use
`signature_registry::SignatureScheme`.

The policy decides which signatures of the peer count, and which this side makes. A key
with which it permits none for the use at hand is refused as a key. In the public profile
handshakes are signed with RSA, P-256 or P-384, and not with ECDSA and SHA-512 or PKCS#1 and
SHA-512. P-521 counts in certificate chains only. RSA keys have 2048 to 8192 bits. The
maximum bounds the cost of verifying for a peer, also where a larger key could be read, and
a minimum above it leaves no RSA at all. An identity that may sign in no version
fails at `build` with `ConfigError::IdentityNotPermitted`.

The offer follows from the policy, the groups and the suites together. A scheme can
mean different things: in TLS 1.2 `0x0403` is ECDSA with SHA-256 and any curve, in
TLS 1.3 with P-256. In TLS 1.2 the curve of a server's key is one of the client's
groups. So a client offers the ECDSA suites of TLS 1.2 only if every scheme it lists is
acceptable with every curve among its groups, and in TLS 1.3 as well if it offers that. It
keeps its groups and TLS 1.3 before it keeps those suites. A list of groups without
P-256 and P-384 leaves the RSA suites of TLS 1.2. A version for which nothing is left is
off. Without any left the configuration cannot be built:
`ConfigError::NoUsableSignatureSchemes`.

Two things cannot be said on the wire and are checked on the key alone: the size of an
RSA key, and in TLS 1.2 the curve of a client's key. A client with a key that may make no
signature at all is refused with `CertificateReason::DisallowedKey`. One that signs with a
curve the policy does not have for that hash is refused with `Error::DisallowedSignature`,
which names the pair.

A peer can ignore the offer. To select a group for the key exchange that was not offered, or
to sign the handshake under a scheme that was not, is an `Error::Protocol` with the rule that says so and
the alert `illegal_parameter`, whether or not it would be permitted. That is not all that is checked, nor always what fails first. The
key of the leaf has to be good for a handshake signature, and those of its issuers and of OCSP
responders for certificates. A CRL with a signature that is not permitted counts as one that
cannot be used.

`signature_algorithms_cert` is advice: a certificate with a signature that is not in our list
counts if the policy permits it. In TLS 1.3 the list can name P-384 with SHA-384 alone, and
a client with the private profile takes certificates with SHA-256 and SHA-512 from such a
key as well.

A TLS 1.2 client sends its certificates only if the server listed the algorithms they
are signed with, as [RFC 5246 section 7.4.4](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.4)
has it. Self-signed ones are exempt. A TLS 1.2 server sends its chain although the client's
list lacks an algorithm in it, and there it departs from section 7.4.2: it has no other
chain, the client may hold the issuer or the leaf already, and one that cannot check it refuses it. The
list still decides what the server signs the handshake with.

What this side shows is looked at before there is a peer. An `Identity` has no certificate
signed with SHA-1 or something older, unless that signed itself, and its leaf lets the key
sign. When a configuration is built, the issuers that the chain shows are held to the
policy, for one good path to its end. Issuers that are not in the chain, or whose algorithm
this crate does not know, are not judged. A signature from outside of this crate is verified under the
key of the leaf before it is sent.

Check `peer_certificates()` for the credentials presented, once the handshake has
completed. A server that requires a certificate completes none without having verified one.

`Connection::alpn_selected` reports the protocol when the server queues
its selection or the client accepts the message carrying it. TLS 1.2
carries it in ServerHello and TLS 1.3 in EncryptedExtensions. A retry
leaves it undecided.

An empty server protocol list disables ALPN. With a nonempty list, a
client offering ALPN must offer a protocol the server can select.

HTTP/2 has demands of its own on TLS 1.2
([RFC 9113 section 9.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.2.2)).
We depart from the RFC by allowing P-384 in place of P-256. A client that
offers `h2` and TLS 1.2 without either curve or without
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` fails at `build` with `Http2Baseline`. A server
chooses `h2` in TLS 1.3 alone. In TLS 1.2 it takes another protocol of its
nonempty list or sends `no_application_protocol` if none match. A client
that offers no ALPN is served.

A server that has nothing in common with a client returns `Error::NothingInCommon`, with
what is missing: the group, the suite, the signature scheme, or any key exchange beside a
pre-shared key. The client only hears `handshake_failure`. If an alert ends the handshake before
the server's hello, the client returns `Error::OfferRefused`, with the alert, the offer and
what the server had asked for in a retry. `Error::peer_alert` has the alert of the peer in
either case, before the hello or after it.

A client that refuses the server's certificate often says so in plaintext, since it has put
no key to use by then, and a TLS 1.3 server understands that until it opens
the first record under the client's handshake key. The reason in such an alert is not authenticated: anybody on the path can end
the handshake with one of his choice. A client that has sent early data may send its alert
under the key for that, which no server here has. It is skipped with the early data.

During the opening, each alert occupies one record. No other record can
interrupt a fragmented hello. Once TLS 1.2 is selected, alerts can share a
record or span records, but cannot interrupt a handshake message.

The versions differ about which alerts end a connection. In TLS 1.2 every fatal one does, and the
description decides about a warning. In TLS 1.3 the description alone decides. While both are possible neither rule is assumed, and only a `user_canceled` at the
warning level is passed over. That holds for a server of both versions before the client's hello, and for a
client that offered both until a ServerHello or a HelloRetryRequest settles the version.

### Private authentication

`ClientPolicy::private_with(exchange, authentication)` and
`ServerPolicy::private_with(exchange, authentication)` choose the starting profile.
The second argument is a `PrivateAuthentication`. It applies both to the local identity
and to peer authentication, including client certificates. All modes require TLS 1.3
and built-in verification.

| Mode | Handshake and certificate lists in preference order |
| --- | --- |
| `P384` (default) | P-384 with SHA-384 |
| `P384OrMlDsa` | ML-DSA-87, -65, -44, P-384 with SHA-384 |
| `MlDsa` | ML-DSA-87, -65, -44 |

When P-384 is allowed it can also sign certificates with SHA-256 or SHA-512.
A transition path may mix the two families. The rule applies to the leaf, the
issuers on the chosen path through the anchor, CRL signatures and OCSP responders.
An exact pin on a CA-issued leaf relies on no issuer. The signature on each
handshake is still required. After completion, `handshake_info().unwrap().peer_signature_scheme()`
identifies the signature actually verified, or is `None` for a client without a
certificate. In transition mode this says nothing about the family of each issuer, so it is
for a migration and promises less than either family alone.

P-384 stays the default for now. Someone who can forge a signature one day cannot
read with that what was recorded before, so authentication can move to ML-DSA later than the key
exchange moved to ML-KEM. It has to move before a forgery is possible.
[When that is](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md#private-authentication)
is written down. For new trust anchors needed beyond 2028 choose ML-DSA already.

The [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/#tls-signaturescheme)
assigns `0x0904`, `0x0905` and `0x0906` to ML-DSA-44, -65 and -87 respectively.
[Use of ML-DSA in TLS 1.3 §3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06#section-3)
requires the exact set of the leaf. Local and external signers sign the complete
CertificateVerify input, including the TLS context string, with pure ML-DSA,
empty FIPS 204 context and a raw signature. For directly installed local keys the client reserves signing
entropy before its first hello and the server draws when it signs. A `LocalSigner`
installed as a device draws when asked on either side.

Neither TLS 1.2 list can authorize an ML-DSA signature, even in a mixed offer.
A local identity disables TLS 1.2 if **any** transmitted certificate uses an
ML-DSA subject key or signature, even if self-signed or missing its issuer, or
if the subject algorithm cannot be read. On receipt, only signatures relied on
for authentication count. Unused certificates cannot invalidate a permitted path.

## Key exchange

| | Client | Server |
| --- | --- | --- |
| TLS 1.3 | X25519MLKEM768, SecP384r1MLKEM1024, P-384, X25519, P-256 | X25519MLKEM768, SecP384r1MLKEM1024, P-384 |
| TLS 1.2 | P-384, X25519, P-256 | P-384 |

These are the groups of the public profile, best first. `ClientPolicy::private()` and
`ServerPolicy::private()` use SecP384r1MLKEM1024 alone. To use X25519MLKEM768 alone, choose
`PrivateExchange::X25519MlKem768` in `private_with` at both ends. The other choice
is `PrivateExchange::Secp384r1MlKem1024`. Each permits one hybrid. There is no fallback.

A hybrid protects as long as one of its halves does. P-384 is what the private profile trusts
for signatures as well. If a curve of 256 bits gives no protection, X25519MLKEM768 rests on
ML-KEM-768 alone, and that is why it is not the default. It is for peers that do not have the
other one, and takes less work and 994 bytes less for the two shares. Both hybrids are in
the public profile. A private client sends its single share immediately. A
public client can reach a private server after a retry for SecP384r1MLKEM1024
if authentication also agrees.

`key_exchange_groups`, `hybrid_only` and `no_256_bit_key_exchange` can only remove groups
from the starting choice. The order stays.

[RFC 10024 §§4 and 7.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
assigns SecP384r1MLKEM1024 code point `0x11ed`. Each share starts with a 97-byte uncompressed
P-384 point. The client appends a 1568-byte ML-KEM-1024 encapsulation key and the server
a 1568-byte ciphertext. The 48-byte ECDHE x-coordinate precedes the 32-byte ML-KEM
secret. X25519MLKEM768 puts ML-KEM first throughout.

Both ends [validate the point](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8.2).
The server checks the encapsulation key under FIPS 203 §7.2. A ciphertext of the
right length goes through ML-KEM decapsulation with implicit rejection.

A bad point, an invalid key, an all-zero X25519 secret or a wrong length in a well-framed
share is `illegal_parameter`, for every group, in both versions and from either role. Only a
share that cannot be read, or is empty, is `decode_error`.

* A server uses its first group that the client supports. In TLS 1.3 it asks for a
  key share if the client sent none for that group, even if it has one for a worse
  group. So a client that supports P-384 and shares only X25519 pays a round trip.
* A public client can only prefer. Its first hello has key shares for X25519MLKEM768 and
  P-384. Deferring SecP384r1MLKEM1024 saves 1665 bytes of key material.
  A server can request any offered group without a share, including X25519 or
  P-256. `ClientPolicy::first_shares` can omit more shares.
* A public server refuses standalone X25519 and P-256 in both versions, and no setting
  changes that. Omitting
  P-256 in TLS 1.3 departs from
  [RFC 9846 section 9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1).
* In TLS 1.2 the signature of the server does not cover the client's list. So its order of
  preference is no protection by itself if a group that both ends have can be broken during the
  handshake, and each group counts that the handshake can otherwise use.
* The client keeps X25519 and P-256 for public servers that refuse an offer without
  them. Use `no_256_bit_key_exchange` where possible. P-384 alone still leaves
  recorded traffic exposed if that curve falls. Use `hybrid_only` to require ML-KEM.
* There is no profile below the public one, for mail between servers either. Whether a
  mail that cannot be sent that way goes in plaintext is for the application to say.
* In TLS 1.2 the client's list limits the curves of certificates as well. That is
  why P-256 is in it. A server without P-256 in its own list can still have a P-256
  certificate.

`Connection::handshake_info` says after the handshake which group was used and
whether there was a retry. The ureq connector reports the same to
`TlsConnector::on_handshake`.

## Every handshake authenticates

There is no session resumption, no pre-shared key and no early data. A peer is
authenticated by an X.509 certificate, never by a raw public key. No leaf may have
an Ed25519 key, whichever verifier decides, and the built-in one takes no issuer
with one. A CA-issued leaf installed as an exact pin is trusted
as it is, whoever signed it. `SignatureScheme::ED25519` is only a name to report
what a peer did. What a peer sends of these all the same is answered so:

* A server checks the form of an offered PSK and passes it over for the
  certificate. A client that offers it for PSK-only key exchange and sends no
  key share gets `handshake_failure`. A TLS 1.2 `session_ticket` is ignored.
* A server skips early data within 32 KiB, record headers included, and fails
  the connection past that, with `TlsLimit::EarlyDataSkip` or `EarlyDataSkipAfterRetry`. After a HelloRetryRequest it ends with the first byte
  of the second ClientHello.
* A TLS 1.3 client asks for no tickets, checks one it gets and drops it. A
  TLS 1.2 client refuses one, since a server may not send it unasked.
* An extension for any of these in a message where it does not belong, or in
  answer to nothing, is refused like every other.

## Key updates

`request_key_update` changes this side's key at once and asks a TLS 1.3 peer to do
the same. A second request may not follow before an update of the peer
([RFC 9846 section 4.7.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.3)),
so until then the call changes this side's key alone. Both roles answer a request
at once, a client not before its own Finished, and further ones, if they sent no application data since, right before
the next data they send. So does a client whose Finished waited for a signature, with the first one too. After its own close_notify, or its last possible update, a side
follows without an answer. So there is no telling when a silent peer follows.

## Extended Master Secret

Both roles require EMS by default in TLS 1.2. A missing extension gives
`Error::ExtendedMasterSecretRequired`. For a known legacy peer only, set
`require_extended_master_secret(false)` on the builder of its configuration. The client still sends the extension. There is no automatic
retry. Certificate checks and the version range remain independent.

Use `Connection::extended_master_secret()` after the handshake. A result
of `Some(false)` means the master secret lacks the transcript binding
provided by [RFC 7627](https://www.rfc-editor.org/rfc/rfc7627.html#section-5).
Neither endpoint can export keying material then. Protocols relying on
channel binding should keep the default. TLS 1.3 and incomplete handshakes
return `None`.

The engines support initial secure renegotiation signalling for TLS 1.2.
They decline renegotiation.

## What a peer did wrong

A peer that breaks a rule of TLS ends the connection with `Error::Protocol`, whose `ProtocolFault`
names the rule, and the message and the field where there is one. `ProtocolFault::alert` is the alert
for it, which goes by the rule and by nothing else. It is not always sent: peeking sends none, nor does a connection that has said goodbye. Two ends that have no version in common are
`Error::UnsupportedVersion`, with a `VersionFault`. If a message breaks several rules, the first
that was checked is told, and that says nothing about the others. `tls::ExtensionType` prints an extension by name and
number, so an unknown one can be looked up. Beside such numbers of extensions and messages nothing that the peer sent is in these errors.

Some failures have variants of their own because more depends on them: a record that does not
authenticate, a wrong Finished, a refused certificate or signature, nothing in common, no
Extended Master Secret. A first byte that cannot begin a TLS record is `Error::NotTls`.

## Limits

Use `Error::disposition()` after a connection operation. `Unchanged` leaves
the prior state intact. `Peer(alert)` ends the connection without a reply.
`Abandoned` covers a truncated transport or a stream that made no progress.
For a local `Failed` outcome, `Connection::fatal_alert_outcome()` reports
whether TLS queued an alert, suppressed it after closure, failed to write it,
or requested none. Queueing does not imply delivery.

A handshake message that comes behind our own goodbye ends the connection with
`Error::HandshakeCancelled`. The alert for it is always suppressed.

Both versions consume the write sequence number as the AEAD is called.
A seal failure discards the unfinished record and prevents further writes.
An opening consumes its number only after authentication. For TLS 1.2 GCM
the explicit nonce comes from the peer and the local sequence number goes
into the additional data.

`Error::WriteRefused` identifies a record or key update budget exhausted
before sealing. A smaller write may still fit. `Error::Limit` ends the
connection. Excess certificates in a readable list give `Error::Certificate`. A record of the peer that is longer than TLS
or the negotiated `record_size_limit` allows is a broken rule, an `Error::Protocol`.

* Drain `Connection::pop` and `recv` regularly. A failed `feed` is terminal.
  A prefix may already have been accepted. Never retry the same bytes.
* Once output is queued, `Connection::send` refuses a write that would take
  the queue past 4 MiB, counting framing and key updates. On
  `Error::OutputBufferFull`, drain the queue and retry the whole write.
  An empty queue can take a single larger write.
* Servers and the public peeker allow a 64 KiB ClientHello including its
  handshake header. Record headers and later messages do not count. While a
  hello is incomplete a server keeps the message and a bounded input buffer,
  whichever versions it speaks, and no history of the records. The input needed for one-shot inspection
  can approach 407 KiB. Incremental inspection accepts fresh chunks and
  reports the consumed prefix through the record completing the hello.
  `ClientHelloPeeker::accept` continues from that point.
* A client offering both versions allows 64 KiB of wire input while the
  version remains undecided, including record headers and ignored alerts.
  The chunk completing the reply does not count against this limit.
* The other handshake messages have a limit by the length that their header gives, so one that is too
  long is refused before it is kept: 128 KiB for any other message, and 128 KiB for the Certificate
  of a peer where one is due. The latter alone can be set, to 512 KiB at most, with
  `ClientConfigBuilder::max_certificate_message` and `ClientAuth::max_certificate_message`. A
  chain has 64 certificates at most, of 128 KiB each, whatever is set. Once the complete messages are processed, a connection keeps a buffer for
  reassembly only while part of another waits, and one for wire bytes only while part of a record does. A
  `TlsStream` holds sealed records and plaintext only until the last byte is taken. At most 4 MiB of plaintext may await collection.
* The receiver permits 32 empty application records without data or a handshake fragment among them. A separate
  1,024-event budget covers empty records, alerts that end nothing, change_cipher_spec
  and every complete handshake message between nonempty application records. 64 key
  updates in a row are accepted. Neither counts a key update that may answer a request
  of ours. These are local resource limits.
* What a peer sends obliges this side to at most one key update, and one more for
  each application record it sends itself, so output that the peer does not take
  stays as it is while input is read.

## Conformance evidence

Paths starting with `pki/` or `system/` are relative to `straumr-pki/src`. The others are relative to `src/tls`. The checks cover the
implemented ECDHE and TLS 1.3 profile. The table identifies executable
examples and the code responsible for each rule.

| Requirement | Implementation | Regression examples |
| --- | --- | --- |
| [TLS 1.3 negotiation](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1), retry, PSK identity order and transcript | `conn/client.rs`, `conn/server.rs`, `codec/extension/` | `retry_keeps_unknown_extensions_and_psk_order`, `empty_retry_cookie_is_not_a_valid_change`, `rejects_hrr_nonempty_session_id_echo` |
| [The group and its key share](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8): what each role prefers, what a client shares and when a server asks | `groups.rs`, `policy/groups.rs`, `conn/client.rs`, `conn/server.rs` | `default_hellos_have_exactly_these_groups_and_shares`, `the_best_common_group_wins_shared_or_not`, `default_server_refuses_clients_without_a_common_group`, `public_ends_take_the_second_hybrid_before_a_curve_alone`, `a_public_server_has_nothing_for_curves_of_256_bits_alone`, `server_key_exchange_groups_selects_and_retries`, `key_exchange_groups_restricts_the_client_offer`, `cookie_only_hrr_keeps_ch1_key_shares`, `a_retry_never_repeats_an_x25519_key`, `rejects_server_hello_key_share_for_a_group_without_a_client_share` |
| [Hybrid key shares](https://www.rfc-editor.org/rfc/rfc10024.html#section-4), order, validation and retry | `crypto/kex/tls13.rs`, `crypto/kex/ecdhe.rs` | `a_bad_share_is_an_illegal_parameter_for_every_group_version_and_role`, `mutual_mldsa_with_either_hybrid`, `a_changed_hybrid_ciphertext_fails_record_authentication`, `hybrid_share_lengths_are_illegal_parameters`, `a_retry_never_repeats_a_p384_key` |
| What a profile forbids is refused as a leaf, an issuer, a responder, a signature and a group, for each role and version, from peers that ignore the offer | `policy.rs`, `conn/peer.rs`, `pki/`, `conn/sign.rs`, all engines | `a_client_takes_only_the_leaves_of_its_profile`, `a_server_takes_only_the_leaves_of_its_profile`, `the_issuers_of_a_server_have_keys_of_the_profile`, `the_issuers_of_a_client_have_keys_of_the_profile`, `an_ocsp_responder_has_a_key_of_the_profile`, `a_crl_is_signed_with_what_the_policy_permits`, `a_handshake_signature_is_one_that_was_offered`, `a_client_that_has_only_rsa_left_is_as_strict_with_it`, `every_engine_holds_the_signature_to_its_own_policy`, `a_client_that_checks_no_chain_still_checks_the_signature`, `a_key_exchange_has_a_group_of_the_profile`, `a_server_cannot_choose_another_group` |
| The exact offer of a client and the exact terms of a server, by profile | `policy.rs`, `plan.rs` | `the_exact_offer_of_each_profile`, `the_exact_terms_of_each_server_profile`, `a_profile_takes_more_certificates_than_it_can_name`, `an_impossible_narrowing_builds_nothing` |
| Versions follow the range, the suites and the groups, and no peer lowers them | `config.rs`, `connection/mod.rs`, `conn/opening.rs` | `suites_decide_the_versions_of_both_roles`, `auto_client_aborts_on_downgrade_sentinel` |
| Both roles carry opening record checks, alert counts and handshake bytes into the chosen engine | `conn/opening.rs`, `conn/records.rs`, `peek.rs` | `what_is_no_hello_gets_one_alert`, `what_is_behind_the_hello_is_judged_last`, `the_major_version_of_an_early_record_is_judged_by_the_version_chosen`, `alerts_ahead_of_the_hello_count_for_the_engine`, `test_an_endless_hello_is_kept_without_its_records`, `routed_hello_continues_at_the_end_of_its_record`, `a_client_carries_early_record_checks_into_tls12`, `the_certificate_can_begin_in_the_record_completing_server_hello` |
| A client that offered both versions passes over an alert only where both would, until the server has chosen | `codec/alert.rs`, `conn/opening.rs` | `a_client_judges_alerts_by_both_versions_until_one_is_chosen` |
| [Where a server's extensions may appear](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2), and that they answer the last ClientHello | `codec/extension/`, `conn/client.rs`, `conn/peer.rs` | `every_extension_of_a_server_certificate_is_judged`, `requests_and_tickets_refuse_only_misplaced_extensions`, `client_rejects_unsolicited_extensions` |
| [Key updates](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.3): who is silent answers once, one request at a time, and the limit of a sender | `conn/record13.rs`, `conn/record13/epoch.rs` | `a_silent_endpoint_answers_once_and_again_before_its_data`, `a_request_waits_for_the_one_before_it`, `there_is_a_last_key_update` |
| An offer that says only what is accepted, and a request that names the keys that can answer | `plan.rs`, all engines | `every_choice_of_a_server_is_acceptable`, `tls12_offers_ecdsa_only_if_every_answer_is_acceptable`, `what_tls12_cannot_have_is_still_offered_in_tls13`, `a_request_names_the_kinds_of_keys_that_can_answer`, `a_client_sends_no_chain_that_the_server_cannot_take` |
| What a [signature scheme](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.3) stands for in each version, in offers and checks alike, and no empty lists | `../signature_registry/`, `config.rs`, `conn/sign.rs`, `identity/signing.rs`, `codec/handshake12.rs` | `a_tls_scheme_has_one_meaning_for_a_version_and_use`, `a_policy_means_the_same_in_both_versions`, `a_version_without_permitted_signatures_is_off`, `certificate_request_12_has_no_empty_vectors` |
| [TLS 1.2 record boundaries](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.2.1), plaintext length and alert reassembly | `conn/record12.rs`, `codec/alert.rs` | `tls12_plaintext_records_have_no_room_for_ciphertext_expansion`, `tls12_alerts_follow_message_boundaries`, `tls12_alerts_after_version_selection` |
| [Record size limits](https://www.rfc-editor.org/rfc/rfc8449.html#section-4) as the version has them | `config.rs`, both TLS 1.2 engines | `a_record_size_limit_is_announced_as_its_version_has_it` |
| TLS 1.3 key transitions, Finished, authentication and alerts | `conn/engine.rs`, `conn/record13.rs`, both role engines, `conn/sign.rs` | `client_rejects_handshake_bytes_trailing_finished_across_key_change`, `finished_mismatch_is_decrypt_error`, `signature_lists_have_distinct_scopes`, `a_server_takes_a_plaintext_alert_until_a_record_opens`, `drivers_untrusted_peer_gets_fatal_alert` |
| [Record layer](https://www.rfc-editor.org/rfc/rfc8446.html#section-5), fragmentation, nonce limits and closure | `crypto/record_key.rs`, `crypto/aead.rs`, `crypto/aead12.rs`, `conn/records.rs`, `conn/record12.rs`, `conn/record13.rs`, `connection/` | `inner_plaintext_limit_includes_padding`, `per_aead_record_caps_and_the_closing_alert_exception`, `capacity_and_terminal_alert_slot`, `an_unwinding_seal_keeps_only_finished_records`, `legacy_record_version_is_ignored_but_authenticated`, `receive_limits_and_progress`, `no_alert_follows_our_close_notify` |
| [TLS 1.2 state transitions](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4), downgrade protection and EMS | `conn/client12.rs`, `conn/server12.rs`, `crypto/prf.rs` | `tls12_client_rejects_handshake_fragment_spanning_ccs`, `tls12_change_of_keys_has_one_order_of_faults`, `tls12_server_writes_downgrade_sentinel`, `tls12_no_ems_carries_data_and_exports_nothing`, `tls12_finished_mismatch_is_decrypt_error` |
| [The version a server chooses](https://www.rfc-editor.org/rfc/rfc5246.html#appendix-E.1), and that a TLS 1.2 ServerHello answers what was offered | `codec/handshake.rs`, both client engines | `a_server_that_chooses_an_older_version_is_told_that`, `a_tls12_server_hello_may_have_no_extensions`, `client12_refuses_alpn_it_did_not_offer` |
| [ECC groups, signing keys and point formats](https://www.rfc-editor.org/rfc/rfc8422.html#section-5) | Both TLS 1.2 roles, `crypto/kex/ecdhe.rs`, `conn/sign.rs` and `identity/signing.rs` | `tls12_optional_ec_extensions_and_explicit_versions`, `tls12_group_policy_covers_exchange_and_signing_curve`, `shares_are_an_ordered_subset_of_supported_groups` |
| One judgement of a server's chain, staples and verifier, at one clock reading, before anything relies on them | `conn/peer.rs`, both client engines, `connection/mod.rs` | `tls12_chain_staple_and_verifier_share_one_reading`, `tls12_server_is_judged_with_its_key_exchange`, `what_a_peer_presented_is_reported_only_after_completion` |
| A verifier's own policy judges at that same reading, on the same evidence | `evidence.rs`, `pki/verify.rs`, `conn/peer.rs` | `a_verifier_with_a_policy_judges_as_the_handshake_does`, `a_verifier_with_a_policy_judges_clients_too`, `an_unreadable_stapled_crl_is_refused` |
| [OCSP responses on any certificate](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.1), judged on the path that is accepted | `pki/search.rs`, `pki/search/judge.rs`, `pki/revocation.rs`, `conn/client.rs` | `a_staple_on_an_issuer_is_judged_like_one_on_the_leaf`, `a_refused_staple_leaves_another_path`, `a_response_is_judged_by_whoever_it_names`, `a_client_with_nothing_but_pins_asks_for_no_responses`, `openssl_staples_for_the_whole_chain` |
| A refusal has the alert its version asks for: [RFC 8446 section 4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3), [RFC 5246 section 7.4.6](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.6). A verifier that could not check refuses nobody | `error.rs`, `refusal.rs`, `conn/peer.rs`, `conn/sign.rs` | `a_peer_without_the_key_of_its_certificate_is_no_bad_certificate`, `a_missing_client_certificate_has_the_alert_of_its_version`, `a_verifier_that_cannot_check_is_told_from_one_that_refuses` |
| The keys of issuers follow the `IssuerPolicy`, on every path and for both roles, and a refused path hides no other | `pki/issuers.rs`, `pki/search.rs`, `pki/search/judge.rs`, `conn/peer.rs`, `system/path.rs` | `every_issuer_is_judged_and_the_leaf_is_not`, `a_private_authority_is_exempt_only_as_the_named_anchor`, `refused_issuers_cost_the_others_nothing`, `a_handshake_applies_the_issuer_policy`, `system_judges_the_issuers_of_the_path` |
| The path that Windows or macOS chose has only permitted keys and signatures | `system/path.rs` | `the_operation_is_worked_out_from_the_real_key`, `a_key_that_is_not_permitted_by_name_is_none`, `system_judges_the_issuers_of_the_path` |
| Offered PSKs, early data and session tickets lead to a full handshake or a refusal | `codec/extension/`, `codec/handshake.rs`, `conn/server.rs`, `conn/record13.rs`, both client engines | `an_offered_psk_is_checked_and_passed_over`, `skip_early_data_discards_records_without_burning_read_sequence_numbers`, `the_second_hello_ends_the_early_data`, `skip_early_data_budget_is_bounded`, `unasked_session_tickets_are_dropped`, `client12_refuses_a_session_ticket`, `client_hellos_ask_for_no_tickets` |
| A client sends its certificate only with its signature, and one that cannot sign says no more than `internal_error` | both client engines, `connection/mod.rs`, `../stream.rs`, `../stream/drive.rs` | `a_client_shows_its_certificate_only_with_a_signature`, `a_client_whose_own_key_fails_shows_no_certificate`, `a_wrong_signature_stays_here`, `a_blocking_handshake_that_is_not_signed_says_so` |
| Each direction has its own time: a server is read under its application key from its Finished on, also while a client waits for a signature, and what it sent is given out after completion | `conn/client.rs`, `conn/record13.rs`, `conn/engine.rs` | `a_server_goes_on_while_the_client_waits_for_a_signature`, `a_server_that_gives_up_withdraws_the_request`, `provide_signature_after_failure_does_not_resurrect_connection` |
| A message is taken only in the state that waits for it, and a handshake is complete only with a verified Finished and the evidence of who the peer is | `conn/input.rs`, `conn/engine.rs`, `conn/completion.rs`, `conn/peer.rs`, all four handshakes | `each_state_takes_only_the_message_that_is_due`, `a_required_certificate_cannot_be_passed_over`, `tls12_no_change_of_keys_comes_before_the_proof`, `nothing_begins_while_a_server_waits_for_its_signature`, `a_failure_behind_the_handshake_leaves_what_came_before_it` |
| A broken rule is told by its name and place, and has one alert | `fault.rs`, `codec/`, `conn/` | `a_rule_is_a_sentence_with_its_place_and_an_alert`, `the_first_fault_of_a_server_hello_is_told`, `retry_precedence`, `version_precedence`, `identities_and_binders` |
| Nobody who has said goodbye during the handshake sends more of it | `conn/engine.rs`, `conn/record12.rs` | `tls12_no_flight_follows_an_early_close_notify`, `a_goodbye_withdraws_the_request`, `a_goodbye_keeps_the_limit_of_the_certificate_that_was_due` |
| [Secrets are forgotten](https://www.rfc-editor.org/rfc/rfc8446.html#section-6) with a connection that failed, whoever noticed | `connection/session.rs`, `../stream/failure.rs` | `a_failed_handshake_leaves_no_engine`, `a_connection_that_fails_later_keeps_what_was_settled`, `a_stream_that_failed_and_is_over_has_no_secrets_left`, `a_blocking_transport_that_panics_ends_both_directions`, `a_goodbye_after_a_failed_read_needs_no_secrets_once_it_is_said` |
| Nothing goes to a peer that has ended the connection with an alert | `connection/mod.rs` | `a_client_that_gives_up_early_is_heard_and_sent_nothing`, `an_alert_of_the_peer_drops_what_was_queued` |
| Ed25519 authenticates nobody | `../signature_registry/`, `conn/peer.rs`, `conn/sign.rs` | `ed25519_is_refused_from_either_role`, `a_missing_client_certificate_has_the_alert_of_its_version`, `verifiers_refuse_by_cause` |

The gate runs `mutual_authentication_on_every_suite`, `mutual_mldsa_with_either_hybrid`
and a recorded OpenSSL handshake with both staples. For live peers, choose a `tls.` case
from `brokkr run straumr-live -- list` and run it by its full name, for example
`brokkr run straumr-live -- run tls.openssl_mldsa`. Use an installed OpenSSL that
supports X25519MLKEM768, SecP384r1MLKEM1024, the EMS switch and `s_server -status_all` (3.6). The local peers exchange data
in both directions. The suite tests cross compatible group and signing
choices, check client certificates per suite, and force a retry on each
TLS 1.3 suite. A peer that wants PKCS#1 with SHA-512 is refused in either role. An OpenSSL
server with a P-521 key is refused, and a server of ours with one cannot be built.
Run `brokkr test -p straumr-tls tokio_` for the tests on a duplex of one byte.
