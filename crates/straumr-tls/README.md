# straumr-tls

A Rust TLS client and server with a sans-I/O core. Both roles are always
available. The defaults enable `webpki-roots` and `public-suffix`.
With `native-roots`, the configured trust store also loads the root bundle and
certificate directories of the system, and fails if they give no usable root.
Only Unix systems have them: elsewhere, as on
Windows, the feature adds nothing unless `SSL_CERT_FILE` or `SSL_CERT_DIR` names
a source. An explicit
`RootCertStore::new()` starts empty.

```rust,no_run
use straumr_tls::{TlsStream, tls::{ClientConfig, ClientPolicy, Connection, RootCertStore}};
use straumr_time::TimedSocket;
use std::{io::Write, net::TcpStream, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let roots = RootCertStore::configured()?;
    let config = ClientConfig::builder(ClientPolicy::public()).roots(roots)
        .server_name("example.com").alpn(vec![b"http/1.1".to_vec()]).build()?;
    let mut tcp = TimedSocket::new(TcpStream::connect("example.com:443")?)?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)));
    tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let mut tls = TlsStream::new(tcp, Connection::client(&config)?)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
    std::io::copy(&mut tls, &mut std::io::stdout())?;
    tls.close()?;
    Ok(())
}
```

The stream takes any `Read + Write`. `TimedSocket` comes with
`straumr-time = { version = "0.0.1", features = ["socket"] }`. With a bare `TcpStream`
signals can put a timeout off for ever, and on Windows one that has passed is the end of the
socket.

Use `RootCertStore::add_der` or `add_pem` for a private CA. For a server,
make a `tls::Identity` of a leaf-first DER chain and a `tls::SigningKey`, hand it to
`ServerConfig::builder` with a policy and call `Connection::server`.
`x509::Certificate::loopback_server` makes a self-signed pair for tests, see
[Local identities and signing](#local-identities-and-signing).

A policy says which versions, key exchanges, suites and signatures are permitted.
`ClientPolicy::public()` and `ServerPolicy::public()` are for peers of others.
Where both ends are yours, `private()` guarantees a post-quantum hybrid key exchange and no
authentication by a curve of 256 bits. Both can be narrowed and never widened:

```rust
use straumr_tls::tls::{ClientConfig, ClientPolicy};

let policy = ClientPolicy::public().tls13_only().no_256_bit_key_exchange();
let config = ClientConfig::builder(policy).build().unwrap();
println!("{:?}", config.offer());
```

What a narrowed policy offers, and what it cannot, is in `HANDSHAKE.md`.
For virtual hosting, call `tls::ClientHelloPeeker::default()` once per
connection. Pass the entire growing buffer to `feed` until it returns
`Some(info)`, then feed the original bytes to the selected server connection.
A client that sends an alert in place of its hello is `Error::AlertReceived` there too,
and gets no answer. Only a `user_canceled` at warning level is passed over.
Use `tls::RecordSizeLimit::new(bytes)` to validate a limit before passing it to
the configuration builder.

`x509::AnyPrivateKey` reads RSA, ECDSA, ML-DSA and X25519 keys in PKCS#8.
An ECDSA key whose private scalar lacks its leading zero octets, as OpenSSL wrote
them until 2015, is read too, and written back in the full width.
For PEM input, supply one key with the matching `PRIVATE KEY` or
`ENCRYPTED PRIVATE KEY` label. An encrypted key that cannot be opened is
`x509::Error::Decryption`, whose cause is a `der::pkcs8::pbes2::Error`: the
password is wrong, say, or the iteration count of PBKDF2 is out of range.
What `openssl pkcs8 -topk8` writes by default is read, although its 2048
iterations hardly slow down whoever guesses at the password: give it `-iter`.
`Pkcs8ReadOptions::limits` raises the minimum or refuses CBC. Keys written here
have 600 000 iterations unless told otherwise, and never fewer than 10 000.
PBES2 export reports a failed salt or IV draw as
`der::pkcs8::pbes2::Error::Entropy`.

`Connection::drive` reports whether to feed or drain the wire buffers.
After the handshake, call `send` and `recv` for plaintext. Drain `pop`
after every `feed`, including post-handshake messages. Handle transport
EOF without `received_close_notify()` as truncation. The blocking stream
does this automatically and returns `UnexpectedEof` with `tls::Error::Truncated`.
`tls::Error::of(&e)` gives the TLS cause of an error of the stream, and
`transport_error(&e)` what the connection under it said, where that is not the
error itself. A failure is repeated with its cause: one of TLS by every later
operation, one of the transport by those of its direction, and one of the output
by reads too. A read first returns what was decrypted before the failure. An
asynchronous read, and `read_past_output`, also take what a transport whose output
failed still has: often the peer answered, or sent the alert that says why, before
it closed. An asynchronous read that finds nothing after lost output schedules one
more poll to give the reactor a chance to report input, and does so again after
each input that came. Once either read has exhausted that input and returned the output
failure, later reads repeat it.
Call `close()` explicitly
before dropping the stream to send the alert.

A write, flush or `close()` that gives `WouldBlock` can be made again and goes
on where it stopped. A transport that fails otherwise ends the output for good,
with a timeout too: that is then `ConnectionAborted`, with the timeout as its source.
A blocking read can be made again after `WouldBlock` and `TimedOut`. For an
asynchronous one a timeout of the transport is the end, as for a write. A read sends what is
owed first. If there is no room for that within the write timeout, a blocking read over a
`TimedSocket` takes what input there is, without waiting for more while the output is stuck,
and its `WouldBlock` says that no data and no end had come. Over any other transport it can
be for want of room, with nobody having looked for input. There `output_owed()` tells which it
was, unless there is TLS below too, and `read_past_output` reads all the same if the transport
never waits.

With the `tokio` feature, `TlsStream::new_async(transport, connection).await?`
does the same for either role over a Tokio transport, and the stream
implements tokio's `AsyncRead` and `AsyncWrite`, so it goes straight to tokio
code. With the `futures-io` feature, `TlsStream::new_futures` does the same
over a futures-io transport (async-io, smol) and the stream implements those
traits. Both share one driver: a verifier that blocks runs off the executor,
and a peer sending 1 MiB without application data is cut off. See [HANDSHAKE.md](HANDSHAKE.md) for
STARTTLS, receive limits and TLS 1.2 peers without Extended Master Secret.

If the first byte from the peer cannot begin a TLS record, as with plain HTTP
on a TLS port, either role fails at once with `Error::NotTls`.

## Using it with ureq

Enable the `ureq` feature and put `TlsConnector` last in the connector chain.
`ConnectProxyConnector` comes first so that a proxy from the agent's
configuration is used, which by default is that of the environment. It knows HTTP and
HTTPS proxies alone: with a SOCKS proxy this chain goes to the server directly or fails. If
you never want a proxy, leave it out and set `.proxy(None)` on the configuration of the
agent as well.

```rust
use straumr_tls::{TlsConnector, tls::{ClientConfig, ClientPolicy, ConfigError, RootCertStore}};
use ureq::{Agent, unversioned::{
    resolver::DefaultResolver,
    transport::{ConnectProxyConnector, Connector, TcpConnector},
}};

fn agent() -> Result<Agent, ConfigError> {
    let config = ClientConfig::builder(ClientPolicy::public())
        .roots(RootCertStore::mozilla())
        .build()?;
    Ok(Agent::with_parts(
        Agent::config_builder().build(),
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(TlsConnector::new(&config)?),
        DefaultResolver::default(),
    ))
}
```

Without a proxy `TlsConnector::agent` makes the whole agent. Prefer it there: it also marks a
lookup or a dial that failed as such, which nobody does in the chain above.

The `ClientConfig` has every setting, so one that cannot be used is known before
there is an agent. It trusts nobody that it was not given. The connector takes the
server's name from each URL and speaks HTTP/1.1 alone. It refuses a configuration
with a client identity, which any server along a redirect could ask for.
`dangerously_accept_invalid_certificates()` on the builder
is for unauthenticated testing and exposes the connection to
interception. `dangerously_accept_invalid_hostnames()` accepts
a certificate issued for another name and still checks everything else, see
below. The integration uses the public unversioned interface of ureq 3.6
and turns ureq's default features off. Enable the ones you need, such as `json`
or `gzip`, on your own ureq dependency.

`TlsConnector::on_handshake` calls you with the server's name and a
`tls::HandshakeInfo` after every handshake: the version, the cipher suite, the group
of the key exchange and whether there was a HelloRetryRequest. Which groups
are used is described in [HANDSHAKE.md](HANDSHAKE.md#key-exchange).

What ureq has settings for itself, its `tls_config`, is not read: neither roots nor a switch
for verification in there change anything here.

A response body without a length ends with the server's close_notify. If the connection is
cut before that, reading the body fails, also where ureq over another TLS would take it for
complete. A decoder that stops at the end of its own data hears of no cut after that.

`UreqFailure::of` tells from the `ureq::Error` of a call which layer failed, and
`UreqFailure::of_body` from the `io::Error` of a body's reader. Where TLS or the connection under
it fails, a timeout apart, that is a `ureq::Error::Other`, which only these two can read:

```rust
use straumr_tls::{UreqFailure, tls::{CertificateReason as Reason, Error}};

fn explain(error: &ureq::Error) -> &'static str {
    match UreqFailure::of(error) {
        Some(UreqFailure::Timeout(_)) => "it took too long",
        Some(UreqFailure::ServerName) => "no certificate can be checked for this host",
        Some(UreqFailure::Lookup(_)) => "the lookup gave no address to use",
        Some(UreqFailure::Connection(_)) => "the connection could not be made, or broke",
        Some(UreqFailure::Peer(Error::Certificate(refusal))) => match refusal.reason() {
            Reason::NameMismatch => "issued for another name",
            Reason::Expired => "expired or not yet valid",
            Reason::SelfSigned => "self-signed and not trusted",
            Reason::UnknownIssuer => "issued by an unknown CA",
            _ => "refused for another reason",
        },
        Some(UreqFailure::Peer(Error::NotTls)) => "the server does not speak TLS",
        Some(UreqFailure::Peer(_)) => "TLS with the server failed",
        Some(UreqFailure::Local(_)) => "TLS cannot go on here",
        Some(UreqFailure::Io(_)) => "an I/O error, and nobody knows of what",
        _ => "for ureq to say",
    }
}
```

It names a layer and does not say whether to try again. Its documentation has what it cannot
tell, such as whose failure it is when the response of another request is the body of this one.

## What a refusal says

`Error::Certificate` is the refusal of a certificate by this side. Its `reason()` is what the check found, and `alert()` what the peer is
told. `position()` counts from the leaf, 0, in the chain as the peer sent it. It is
evidence from one attempted path and not a verdict: the fault can lie with the
issuer that was tried, and other certificates may be at fault too. It is `None`
where no single certificate the peer sent explains the failure, as with a limit
on the work as a whole or a local trust anchor, or where the system does not say.

The built-in verification and those of Windows and macOS use the same reasons,
as far as the system says what is wrong. Where it says less, the reason is
`Verifier`, with the system's code. The alert for one reason can differ between
them.

`Error::VerifierUnavailable` means that a `CertificateVerifier` could not check,
because a system call failed for one, and `Error::NoVerificationTime` that there
was no time to check at. Neither says anything about the certificate, and the
peer hears `internal_error`. A handshake signature that does not verify, or that
the policy refuses, says nothing about the certificate either:
`Error::DecryptError` and `Error::DisallowedSignature`.

Each error describes its own layer, and the cause is only in `source()`. This
prints them all, down to why an intermediate or a stapled response was turned
down. The errors of this crate quote neither the peer nor a setting. What code of
yours hands to `VerifierError::unavailable` or `SignerFailure::new` is printed as it is:

```rust
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut next = error.source();
    while let Some(cause) = next {
        text += &format!(": {cause}");
        next = cause.source();
    }
    text
}
```

Some old TLS 1.2 servers lack Extended Master Secret and are refused with
`Error::ExtendedMasterSecretRequired`. For such a server only, use
`require_extended_master_secret(false)` on the builder of its configuration. This gives up
exporters. See [HANDSHAKE.md](HANDSHAKE.md).

The vendored implementation includes shared internal code from a larger
toolkit. Some low-level modules and their upstream documentation refer to
algorithms and transports outside this TLS profile. See NOTICE for provenance.

## Certificate trust

A configuration trusts nobody until it is given `roots`, `system_trust` or a
`platform_verifier`. A `certificate_verifier` can only refuse more.
`RootCertStore::mozilla()` has the bundled Mozilla roots of the `webpki-roots` feature.
A root of the bundle that this crate cannot use is left out. `add_webpki_roots` on an empty store
returns which and why. `straumr-diagnostics`, if you turn it on, reports how many when `mozilla()`
is first called.
To extend a single source,
start with `RootCertStore::mozilla()` or `RootCertStore::native()?` and call
`add_pem` once per private certificate. The native loader reads the first
installed CA bundle and the hashed certificate directories, and skips
unsupported entries. On Windows, which has neither, `native()` fails unless one
of the two variables names a source. Use
`configured()` for the union of all enabled sources, which is an error if it
holds no root. Each certificate counts once across sources. Adding a bundle
that contains only roots already in the store succeeds and adds zero roots.

The two variables count in a program with raised privileges (setuid) as well, where
OpenSSL passes over them. Whoever starts it says with them whom it trusts. Such a program
names its sources itself, with `add_native_roots_from` or `SystemTrust::from_sources`.

None of these stores knows what Windows or macOS trusts or distrusts. A root
installed only in the Windows certificate store or the macOS keychain is missing
from them, and a certificate the machine
distrusts can still pass, below the Mozilla roots too. `SystemTrust`, below,
lets the machine decide.

The client configuration normalizes a DNS name with IDNA and drops one
terminal dot. Supply IP addresses without URL brackets. Only DNS names
go into SNI. The same `tls::ReferenceName` identifies the peer for certificate
checks. A label can have an underscore, as in `mail_internal.example`, though no
valid host name has one: internal networks have such servers. The certificate has to name
the host with it or by a wildcard. Every other character outside letters, digits and
hyphens is refused.

Server identity requires a SAN. The verifier matches IP SANs by address
bytes and never falls back to the common name. A wildcard covers one entire leftmost label and
may not cover a public suffix, as in browsers: `*.co.uk` matches nothing.
The rules are the ICANN section of the Public Suffix List, embedded at build
time and regenerated by `src/tls/pki/public_suffix_list.py`.

The list is MPL-2.0 data and is compiled in by the `public-suffix` feature,
on by default. The default features of straumr-http and straumr-proxy forward
it, as does straumr-ws when built with `dial`. The TLS listener in straumr-server
does not enable it. To leave out the list, disable the feature everywhere in
the dependency graph. Without the list only single-label
suffixes are known, so `*.com` and `*.intranet` still match nothing, but a
wildcard one level above a multi-label public suffix, such as `*.co.uk` over
`example.co.uk` or `*.kawasaki.jp` over `foo.kawasaki.jp`, then matches. Every
other wildcard rule stays: leftmost label only, exactly one label, no partial
labels, never over an IP address. The file still ships in the published
package, so the licence stays `(MIT OR Apache-2.0) AND MPL-2.0`.

The first DER certificate is the leaf. The rest form an unordered issuer
pool. Issuer names must match the subject DER exactly. Multi-valued RDNs
must use DER set ordering. Up to 64 certificates, 128 KiB each and 512 KiB
total, can supply a path of at most ten certificates below the anchor. In a handshake
the whole message with them has to fit into 128 KiB.
Search shares a budget of 64 signatures including CRLs and OCSP responses, 512
candidate expansions, 32 complete paths and 100,000 name comparisons. Exhaustion
fails validation. The default policy requires RSA keys of at least 2048 bits
and permits SHA-512 with RSA PKCS#1 for certificates and status signatures.

For `directoryName` constraints, attribute values are case folded and
normalized to Unicode NFKC as RFC 4518 prescribes, without white space and
invisible characters that do not count. The tables are those of current
Unicode, not of version 3.2, so a name may use what was added since. A value
with unassigned, private or replacement characters, or with an invisible
Hangul filler, cannot be compared. It cannot establish a permitted match and
counts as a possible match for exclusion under the same attribute type.
An `x500UniqueIdentifier` that is a BIT STRING is compared by its bits. A certificate
with any other value in a name that is no string is refused, and so is a CRL by a store. The cause is
`x509::Error::UnsupportedName`, or `Malformed` for an attribute that has to be a string, such as the
common name.

`RootCertStore::distrust_spki_sha256` checks both compressed and uncompressed
EC point encodings. Other keys match the exact SPKI encoding.
`distrust_cert_sha256` applies to the exact certificate only.

An issuing v3 anchor needs CA basic constraints and, if key usage is
present, permission to sign certificates. A non-issuing anchor pins the
exact certificate. An explicit pin on a CA-issued leaf bypasses issuer
discovery and its CRLs. The leaf still needs valid dates, usage and SAN.
The issuing anchor's own dates are outside the path. CRLs are opt-in per
issuer. An issuer no configured or stapled CRL names is not checked. A CRL names it
whatever string type, case and spacing the two use, unlike in the path. Once one
does, a usable CRL must decide: signed by the issuer under the policy,
current, with a CRL number, from an issuer whose key usage allows CRL
signing. If none is usable the path fails. A CRL without a `nextUpdate`, which no
authority may issue, still revokes what it lists and vouches for nothing else, so add a
dated one beside it. It also goes on refusing a certificate whose hold was lifted since,
until you replace it. An OCSP response has to vouch for
the certificate it is stapled on: signed by its issuer or a responder the
issuer authorized, whichever the response names as its signer, current, and
`good`. One without a `nextUpdate` counts for a day. That holds for the leaf and, in TLS 1.3,
for every intermediate of the path. A path with a response that does not is
passed over, like one a CRL revokes a certificate of, and the server is refused
if no other holds. A response counts only on a path that is complete but for it,
so one on a certificate of no such path decides nothing. A server that sends none is
accepted, also if its certificate asks for one with the TLS feature extension
("must-staple", RFC 7633), which is not evaluated and is refused if critical.
Pinning a CA-issued leaf leaves nobody to judge its response by. A client whose
store holds nobody who may issue certificates therefore asks for no responses. With
others beside the pin it asks, and a response on the pinned leaf then refuses the
server unless the store also trusts its CA. So keep pins in a store of their own.
A verifier of yours that judges by a store of pins has the same trouble on a client
with verification off, which always asks. A stapled CRL
must be one `CrlStore::add_der` takes, even when the
leaf is pinned or another CRL is usable: malformed or beyond what this crate reads, or with a critical
extension the crate does not know, a delta indicator or an issuing distribution
point, it refuses the server, with `CertificateReason::StapledCrl` if nothing else
is wrong. A delegated responder certificate is checked for distrust, usage,
issuer and validity, and against the CRLs like the leaf unless it carries
`id-pkix-ocsp-nocheck`.

A CRL is stapled only between two programs using this crate, in TLS 1.3, under
a private extension: the client asks with `request_stapled_crl(true)` and the
server has one from `stapled_crl(der)`. Nothing makes a server send one, so
its absence is no error, and an issuer without any CRL stays unchecked. The
server's `build` refuses a CRL that clients could not read. Many public CAs
publish only CRLs with an issuing distribution point, which are among those.

Chrome and Firefox stop accepting certificate authorities with P-256 keys in
public chains on 2027-03-15. `tls::IssuerPolicy` is such a rule for every chain, with
private roots and of clients too. It is off by
default for now, and the default will change in a release. Set it with
`issuers` on a policy or the builder of a configuration, or `with_issuer_policy` on a `CertificatePolicy`:

```rust
use straumr_tls::tls::{ClientPolicy, IssuerPolicy};

let policy = ClientPolicy::public().issuers(IssuerPolicy::refuse_p256());
```

It is about whoever issued a certificate of the path, the trust anchor included,
and never about the peer's own key. The peer need not send the root for it to
count. A path that is refused gives way to another that holds. The reason
`CertificateReason::P256Issuer` means that a path has nothing else wrong with it.
A revocation, for one, is reported instead. Servers judge client certificates by
the rule too.

A root you add is not private for that. Name a private authority with a P-256 key
by the SHA-256 fingerprint of its certificate, in
`IssuerPolicy::only_private_p256([fingerprint])`. This exempts everything below that
one trust anchor, trusts nobody by itself, and has to be done again for a reissued
certificate. `refuse_p256()` knows no exception, and is the only rule of the private profile
and of a policy with `no_256_bit_authentication`.

To reach a server whose authority has not moved, pin its certificate: one that is
trusted as itself has no issuer. Do that in a store of its own. A pin beside
ordinary roots adds a path and does not restrict the server to it. `SystemTrust`
takes no pin of a certificate that a CA issued.

`CertificatePolicy` holds roots, CRLs, a signature policy and an issuer policy for checks of
your own. It has no clock: every check is told the moment it judges at. A
`CertificateVerifier` hands it the peer it was shown:

```rust
use straumr_tls::tls::{CertificatePolicy, CertificateVerifier, PeerCertificates, VerifierError};

struct OwnPolicy(CertificatePolicy);

impl CertificateVerifier for OwnPolicy {
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        Ok(peer.verify_server_with(&self.0)?)
    }
}
```

`?` keeps the reason of a refusal, and turns anything else, such as a missing time,
into `VerifierError::Unavailable`. For a check of your own, a `CertificateReason` or
an `AlertDescription` converts into a refusal, and
`VerifierError::unavailable(cause)` says that it could not be made. A refusal
that chooses the alert `internal_error` counts as that too. One that chooses a
closure code (0 or 90) is sent as `internal_error` and stays a refusal.

Beside the built-in verification this is a second judgement and not a look at the first. It
searches the chain anew under the policy it is given and nothing else, so it can accept
another path than the handshake did. It can only refuse a server that the handshake
accepted.

That judges at the handshake's own verification time and covers the stapled
OCSP responses and CRL. The service name is compared unless the configuration of
the handshake exempts it, see `dangerously_accept_invalid_hostnames` below.
Turning certificate verification off is no exemption. `verify_client_with` does
the same for a client certificate, against the policy's roots, and the
application still authorizes the client.

For a chain from elsewhere, `verify_server_chain` checks the path and the
service name at the time given, `verify_server_path` omits the name and
`verify_client_chain` checks the client purpose. They know nothing of staples,
so they do not replace the calls above. `ClientConfig::server_policy` and
`ServerConfig::client_policy` return what a configuration checks with. `server_policy` is
`None` if a platform verifier decides or verification is off, `client_policy`
without `client_auth`.
`ClientConfigBuilder::platform_verifier`
delegates server trust, time and revocation to a mandatory X.509 verifier.
The TLS layer checks leaf syntax, usage, SAN and proof of possession. This
mode excludes separate roots, CRLs, a custom time, an issuer
policy that refuses anything, a request for a stapled CRL where TLS 1.3 is offered, and a second verifier. Nobody tells
that verifier of a policy, so one that permits less on certificates than the public profile
is excluded as well: `private()`, `no_256_bit_authentication()` and a higher `min_rsa_bits`.
The same goes for `SystemTrust` on Windows and macOS, but for the issuer policy, which is
applied to the path that it reports.

With the `system-trust` feature, `SystemTrust` asks the machine. One line
serves every platform:

```rust
use straumr_tls::{SystemTrust, tls::{ClientConfig, ClientPolicy}};

fn config() -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let trust = SystemTrust::new()?; // or with_extra_roots(ders)
    Ok(ClientConfig::builder(ClientPolicy::public()).system_trust(&trust).build()?)
}
```

On Windows CryptoAPI decides in every handshake, with the trusted and
disallowed stores of the account the process runs as. It checks every
certificate below the root for revocation, and is told to spend at most five
seconds in total on fetching revocation data. A status that stays unknown,
as without a network, does not fail the handshake. Missing intermediates and
roots are fetched under the limits Windows has for that. The whole check
blocks the thread that feeds the connection and no timeout interrupts it.
On macOS Security.framework decides in every handshake, with the current keychain
trust settings. Both are given every stapled OCSP response. If one verifies along
the path the system chose and says that a certificate there is revoked, the
server is refused even if the system did not use it. An issuer policy is applied
to that path as well, after the system has accepted it. An issuer whose key cannot
be told from a P-256 key is refused with `DisallowedKey` where a P-256 key would
be. The refusal is
final, even if the system could have found another path. Elsewhere, and on macOS
with explicit sources, `SystemTrust` is the built-in verifier over an installed root bundle, read once.

Extra roots must be self-issued. On Windows they count only if the root being
unknown is the sole thing wrong with the path Windows chose.
Unknown issuer, wrong name, expired and revoked are the same reasons on every
platform. A call to the system that fails is `Error::VerifierUnavailable` with a
`PlatformError` as its cause, and no refusal.

To reach a server under a name its certificate does not carry, such as a mail
server behind an alias, keep the trust and drop the name:

```rust
use straumr_tls::{SystemTrust, tls::{ClientConfig, ClientPolicy, ConfigError}};

fn any_name(trust: &SystemTrust) -> Result<ClientConfig, ConfigError> {
    ClientConfig::builder(ClientPolicy::public())
        .system_trust(trust)
        .dangerously_accept_invalid_hostnames() // after choosing the trust
        .build()
}
```

Whoever holds a certificate this trust accepts, for any name, can then pose as
the server. With public roots that is anyone. Every other check still counts:
chain, validity, usage and revocation, and on Windows and macOS the machine's
own trust and distrust settings. The server name is still required, and a DNS
name still goes into SNI. The same call works with explicit roots. It applies to every connection made from the configuration, so keep a
separate one for the server that needs it.

Windows and macOS are first asked with the name, and asked again without the
comparison only if the name was what they objected to. macOS has no documented
way to leave out the comparison alone, since the name also selects keychain
settings and pinned keys. The verifier therefore reads the list of faults that
`SecTrustCopyExceptions` returns, whose layout Apple does not document, and
hands it back only if it holds the name mismatch and nothing else. A list that
looks any different is a refusal.

Every connection makes a full handshake and judges the peer's certificate afresh.
There is no session resumption, no pre-shared key, no early data, no raw public
key and no Ed25519 certificate. See
[HANDSHAKE.md](HANDSHAKE.md) for what happens to a peer that uses one.

## Local identities and signing

`x509::Certificate::loopback_server(&validity, &["localhost", "::1"])`
generates a self-signed P-384 certificate and private key. The IP SAN
127.0.0.1 is always present. Pass the key as `tls::SigningKey::Ecdsa` and
install the exact certificate in the client's store.

For ML-DSA-44, -65 or -87, use `tls::SigningKey::MlDsa` with an
`mldsa::PrivateKey` and a matching certificate. For tests,
`Certificate::loopback_mldsa(set, &validity, &["localhost"])` generates both.
Choose authentication explicitly on both sides, including for client certificates.

```rust
use straumr_tls::tls::{ClientPolicy, PrivateAuthentication, PrivateExchange, ServerPolicy};

let exchange = PrivateExchange::Secp384r1MlKem1024;
let auth = PrivateAuthentication::MlDsa;
let client = ClientPolicy::private_with(exchange, auth);
let server = ServerPolicy::private_with(exchange, auth);
```

Choose `P384OrMlDsa` during migration to permit either family throughout the path.
`private()` uses `X25519MlKem768` and `P384`. Public policies exclude ML-DSA.
After the handshake, inspect `Connection::handshake_info` for the actual
`peer_signature_scheme`. External signers sign the complete request message with
pure ML-DSA and an empty context, returning raw bytes. An identity containing
an ML-DSA key or certificate signature disables TLS 1.2.

To issue under a CA, give `ca.subject()` as the issuer. Certificates, requests and
CRLs give and take an `x509::Name`, which is the name exactly as it is encoded, because
a verifier finds the CA by those bytes. A name written anew from the same words can
be another one. `DistinguishedName` is for writing the name of somebody new:

```rust
use straumr_tls::x509::{
    CertSigner, Certificate, CertificationRequest, Error, GeneralName, NameValue, Validity, oid,
};

fn issue(
    ca: &Certificate,
    ca_key: &CertSigner<'_>,
    request: &CertificationRequest,
    validity: &Validity,
    serial: u64,
) -> Result<Certificate, Error> {
    // Everything in the subject is certified, so nothing may be passed over.
    for attribute in request.subject()?.attributes() {
        match (attribute.arcs(), attribute.value()) {
            (oid::COMMON_NAME, NameValue::Text(name)) if name == "host.example" => {}
            _ => return Err(Error::NameMismatch),
        }
    }
    if request.requested_alt_names()? != [GeneralName::Dns("host.example".into())] {
        return Err(Error::NameMismatch);
    }
    Certificate::issue_from_csr(ca_key, &ca.subject()?, request, validity, serial, false)
}
```

`Certificate::issue_from_csr` copies the complete subject and every name that
`requested_alt_names` lists: DNS names, addresses, mailboxes, URIs and directory names. A request
with a name of another form, such as an `otherName`, is refused. No other extension of the request is
taken over, also none by which a CA would be restricted.
The `subjectAltName` is critical if the subject is empty and only then, whatever the request says.

Issuing fails for an identity that verifiers would refuse, such as an empty issuer, a serial
number of zero, a control character in a name, a CA without a subject or an empty entry in
the `subjectAltName`. It also fails for a name with nothing but white space, although one can be
read, and `DistinguishedName` refuses each part that is blank. `CertificationRequest::create` and
`create_with_extensions` do not sign such names either.

Use `Certificate::parse_der` to check structure before reading the issuer,
subject, SANs, validity, SPKI or SHA-256 and legacy SHA-1 thumbprints.
`from_der` and `from_pem` only check the outer envelope. `check_well_formed`, on a
certificate from either, is in between: it checks what `parse_der` does except for the public
key itself, the parameters of the signature algorithm and the contents of extensions other than the
DNS names. So it takes a certificate that is signed with, or for, an algorithm this crate
does not know, such as your own from an authority that you do not judge. Parsing alone
does not establish trust.

`x509::Error::LimitExceeded` and `UnsupportedName` say that this crate reads no further, and
nothing about whether the certificate is sound. `UnsupportedName` also comes for a critical
`subjectAltName` with an `otherName`, `x400Address`, `ediPartyName` or `registeredID`.

For PS256, as in a JWT client assertion, `rsa::Ps256Signer::from_pem` accepts
unencrypted RSA PKCS#1 or PKCS#8 keys, `from_pkcs8_der` binary PKCS#8, and `new`
any `rsa::BoxedRsaPrivateKey` of 2048 to 16384 bits with a sound public exponent. `sign` takes the original message bytes.
`rsa::Ps256Verifier` checks them under the key of a certificate:

```rust
use straumr_tls::{rsa::{Ps256Signer, Ps256Verifier}, x509::{AnyPublicKey, Certificate}};

fn assertion(
    key: &str,
    certificate: &str,
    input: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signer = Ps256Signer::from_pem(key)?;
    let certificate = Certificate::from_pem(certificate)?;
    let verifier = Ps256Verifier::new(certificate.subject_public_key()?)?;
    if !certificate.subject_public_key_matches(&AnyPublicKey::Rsa(signer.public_key()))? {
        return Err("this is the certificate of another key".into());
    }
    let signature = signer.sign(input)?;
    verifier.verify(input, &signature)?;
    Ok(signature)
}
```

`rsa::BoxedRsaPrivateKey::try_generate(bits, &mut OsRng)` makes a new key of 2048 to 8192
bits. That is slow, and many times slower without optimization. If your tests generate
keys, have Cargo optimize this crate in the dev profile too, with `opt-level = 2` under
`[profile.dev.package.straumr-tls]`.

## Memory allocator

The crate never sets a global allocator and needs none in particular.
Records are sealed and opened in place. `Connection::pop_into` and
`recv_into` move the engine's output and plaintext buffers into the
caller's: into an empty buffer the two trade places, so a driver that empties
and reuses one buffer each way allocates nothing per record. `TlsStream`
does this itself; `pop` and `recv` still return owned buffers. Which
allocator a service runs on (glibc, `tikv-jemallocator`, `mimalloc`, glibc
tuned with `GLIBC_TUNABLES`) is the application's decision.

## Comparisons with other verifiers

The tests compare the certificate checks with OpenSSL and with the x509-limbo corpus.
They are in the repository, whose `docs/test-environment.md` says how to run them.
