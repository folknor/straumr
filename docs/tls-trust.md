# TLS trust and certificates

This guide is for developers using `straumr-pki`, `straumr-tls`, `straumr-http`,
`straumr-proxy`, `straumr-ws`, or the TLS listener of `straumr-server`. It
covers how to choose trust roots per platform, how trust features combine across
a dependency graph, what happens when no roots are enabled, and the certificate
validation rules you can run into.

For the workspace's overall security posture, see [security.md](security.md).
For TLS protocol negotiation, cipher suites, key exchange, private profiles,
Extended Master Secret, and record-layer limits, see
[HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md).

## Choosing whom to trust

`ClientConfig::builder` of `straumr-tls` takes a `tls::Trust` beside the policy. A client that
verifies servers has exactly one source for it: `Trust::configured()?` for the roots of the
enabled features, `Trust::roots(store)?`,
`Trust::system(&system_trust)`, or `Trust::platform_verifier(verifier)`. The stores, names and
certificates are types of `straumr-pki`, which `straumr-tls` exports as `straumr_tls::straumr_pki`, so
they take no dependency of your own. (The one that verifies nothing is under [opt-outs](#private-roots-pins-and-client-authentication).) A store without a certificate is refused with
`tls::EmptyRoots`. To change the trust of a configuration that
you have, give another one to `trust(...)` on its `to_builder()`, which replaces it whole.

What goes with the built-in checks is set on a `tls::RootTrust`, which is what `Trust::roots` makes
when nothing is set:

| `RootTrust::new(store)?` with | Effect |
| --- | --- |
| `distrust(list)` | Refuses the [keys and certificates](#private-roots-pins-and-client-authentication) on a `DistrustList` |
| `crls(store)` | [Revocation lists](#crls-and-private-crl-stapling) of yours |
| `certificate_verifier(verifier)` | Runs after the built-in checks and can only refuse more |
| `request_stapled_crl(true)` | Asks a TLS 1.3 server of this crate for a CRL |
| `verification_time(time)` | Checks as of that instant. No clock is asked then, nor one that a driver sets |

It converts into a `Trust` wherever one is taken. To change some of it later, start from
`config.trust().as_roots()`. `with_roots(store)?` on a clone exchanges the roots and keeps
everything else, the distrust list included. This is the way to go on with roots that were loaded
again. It exchanges all of them, so add your pins and private roots to the new store as well. A new
`RootTrust` or `Trust::roots` has nothing of what the old one had, so do not exchange roots that way.

The other kinds of trust have no use for these settings and no place for them. `as_roots()` is
`None` for them, and for `Trust::system` on Windows and macOS. Elsewhere `Trust::system` is
trust in the installed roots, and `as_roots()` gives those. If a program must have its CRLs, let it
fail on `None` rather than go on without them.

The `clock` of the builders and `TlsPolicy::with_clock` say what the date is, for every kind of
trust that needs one.

| Source | Feature | Platforms | Notes |
| --- | --- | --- | --- |
| Bundled Mozilla roots (`RootCertStore::mozilla()`) | `webpki-roots` | All | Compiled in from `webpki-root-certs`. Consistent across machines; ignores local enterprise CAs and OS distrust lists. |
| Installed OS files (`RootPlan::from_env()`) | `native-roots` (or `system-trust`) | Unix; elsewhere only via env vars | Reads the first readable Unix CA bundle and `c_rehash`-named hashed directories, plus `SSL_CERT_FILE` / `SSL_CERT_DIR`. Does not read the Windows certificate store or macOS keychains. |
| OS verifier (`SystemTrust::new()`) | `system-trust` | All | Uses CryptoAPI on Windows, Security.framework on macOS, and the built-in verifier over the installed root bundle elsewhere. |
| Private CAs and pins (`RootCertStore::new()`) | None | All | Starts empty. Add DER/PEM roots or exact leaf pins with `add_der` / `add_pem`, or all in one PEM text with `add_all_pem`. |

### `webpki-roots`

`RootCertStore::mozilla()` loads the bundled Mozilla server roots from
`webpki-root-certs` (pinned by your `Cargo.lock`). Any root in the bundle that
`straumr-pki` cannot use is skipped; `RootCertStore::add_webpki_roots` returns
which roots were skipped and why, and `straumr-diagnostics` (if enabled) reports
the skipped count on the first call to `mozilla()`.

Mozilla trusts some roots only for certain names, such as that of the Turkish government for
names below `.tr`. The certificate does not say so, and `straumr-pki` applies that limit when
it loads the root from a bundle, whether compiled in or installed. A root that you add yourself
with `add_der`, `add_pem` or `add_all_pem` is trusted as its certificate says, even if a bundle has it too.
`add_der` and `add_pem` return an `Admission`: `Inserted` for a new anchor, `AlreadyGranted` if the store
trusted it as much already, and `Relaxed` if this lifted the limit of a bundle. `add_all_pem` counts the
last in `PemRoots::relaxed`.

### `native-roots`

`RootPlan::from_env()?.load(&mut store)?` adds roots from Unix bundle files
and hash directories to a store:

1. `SSL_CERT_FILE`, or else the first readable bundle file from the standard
   Linux, BSD, and macOS paths (such as `/etc/ssl/certs/ca-certificates.crt` or
   `/etc/ssl/cert.pem`).
2. `SSL_CERT_DIR` (split like `PATH`: `:` on Unix, `;` on Windows), or else the
   standard hashed directories, reading only `c_rehash`-named files
   (`5ad8a5d6.0`).

`straumr_pki::RootPlan::from_env()?` captures the locations, at startup for instance.
Use `RootPlan::with_overrides(file, dirs)?` to ignore the environment. Both
constructors resolve relative paths against the current directory once, at capture.
If every path is absolute, they never ask for the current directory. To choose
the base yourself, use `RootPlan::relative_to(base)?.from_env()?` or
`RootPlan::relative_to(base)?.with_overrides(file, dirs)?` with an absolute directory.
Failure to resolve a path gives an `InstalledRootsError` with an empty report.

Inspect the absolute paths with `files()` and `directories()`. Use `without_bundle()`
for a directories-only installation or `without_directories()` for a bundle alone.
`RootCertStore::configured_loader()` captures the same locations when created
with `native-roots`. A capture error persists across calls. Create a new loader to
try capture again. A read error can clear on the next call to the same loader.

Each `plan.load(&mut store)` reads the files again and adds to the store.
For a replacement, load a fresh store and switch with `with_roots` once that succeeded.

A load that succeeds gives `NativeRoots`, and the store has the roots. One that fails gives an
`InstalledRootsError`, and the store is as it was. A duplicate-only load succeeds, and `loaded()` is zero then. `reason()` of
the error is an `InstalledRootsReason`:

- `Stopped` with a `LoadStop`: the load was given up, for instance because a named source cannot be read.
- `NotInstalled`: where the plan looks there is neither a bundle nor a directory.
- `Unusable`: no usable root, with the first read failure, or the first other reason for skipping
  an entry if all reads succeeded. It has none if nothing was skipped, as in an empty directory.

Both have a `report()` of what was found, a `RootLoadReport`. `usable()` counts the occurrences
of usable certificates, with duplicates. If the load failed, they were dropped.
`summary()` counts everything that was skipped and `skipped()` samples the first 64, which need not include the
one in `Unusable`. Treat paths in `sources()` and `skipped()` as private. The errors do not
print them.

`SystemTrust::new` fails with an `InstalledRootsError` too, and `SystemTrust::with_extra_roots` with
`SystemTrustError::Installed` for that and with `SystemTrustError::Extra` for a rejected input. The
latter identifies the zero-based position in the original input, including duplicates.
`RootCertStore::configured` fails with a `RootsError`: `Installed` has the error of the
load, and `NoSource` says that no source applies to this build. As an `io::Error`, each failure of installed
roots has a `RootsError` as its payload.

Duplicates across sources are added once. Unparseable or unsupported entries
(such as OpenSSL `TRUSTED CERTIFICATE` blocks) are skipped and recorded in
the report. An unreadable path named explicitly by
`SSL_CERT_FILE` or `SSL_CERT_DIR` aborts loading.

If the system reports a shortage of descriptors, buffers or memory, the load stops
with `LoadStop::Exhausted`, even at a usual location or a single file in a hash
directory. This takes precedence over earlier read failures and usable roots.
A file in a named directory keeps the setting and index of that directory.
Both `InstalledRootsError::shortage()` and `RootsError::shortage()` give the original
I/O error even when the sample is full.

An explicitly selected directory with no hash names counts as one skipped entry, with
`SkipReason::NoHashedFiles`, even when a separate bundle loads successfully.

By default `RootRequirement::Aggregate` accepts any usable source among those
read. Use `plan.load_with(&mut roots, RootRequirement::EachNamed)` to require
a usable root in each explicitly named file and directory. A load examines up
to 65,536 locations and directory entries, reads up to 64 MiB and tries up to
16,384 certificates, counting duplicates. Exceeding any limit rolls back the
whole load.

The report retains the first 64 failures. `skipped_count()` includes every skip.
`PkiInstalledRootsSkipped` has the `summary()` of the report: usable occurrences
from bundles and directories, and counts of read, format and admission failures. Its `aborted`
says whether the load was stopped. The event comes if something was skipped or the load was stopped.

A file is PEM text with any number of certificates, or one certificate in DER. A DER file that is damaged or
refused is not searched for PEM.

Bundles must be regular files of at most 16 MiB. Each hashed file must be
a regular file of at most 1 MiB. An empty variable restores the defaults of its
source. A nonempty directory list containing only separators selects no
directories.

Platform caveats:

- **Windows and other non-Unix targets** have no built-in file locations.
  The load fails unless `SSL_CERT_FILE` or `SSL_CERT_DIR` names a readable
  source.
- **macOS** uses the Unix search above, which includes `/etc/ssl/cert.pem`. Roots
  added to or distrusted in a keychain are not seen.
- **Setuid / raised-privilege programs:** unlike OpenSSL, `native-roots` honours
  `SSL_CERT_FILE` and `SSL_CERT_DIR` even under raised privileges. Pass explicit
  paths with `RootPlan::with_overrides` instead. With both a file and a list of
  directories, which can be empty, it reads those and nothing else, on every platform.
  `SystemTrust` reads the two variables too
  on every target except Windows and macOS.

### `system-trust`

Enable `system-trust` when you want the machine's own trust and distrust
settings on Windows and macOS, with one code path across platforms:

```rust
use straumr_tls::straumr_pki::SystemTrust;
use straumr_tls::tls::{ClientConfig, ClientPolicy, ClientTarget, Trust};

fn config() -> Result<ClientTarget, Box<dyn std::error::Error>> {
    let trust = Trust::system(&SystemTrust::new()?); // or with_extra_roots(ders)
    Ok(ClientConfig::builder(ClientPolicy::public(), trust)
        .server_name("example.com")
        .build()?)
}
```

On Windows and macOS, `SystemTrust` asks the OS. Elsewhere it loads the same files as
`RootPlan::from_env()`, including environment overrides, and requires at least one usable root
from those files even when you supply extra roots. `installed_report()` has the report of that load,
with what was left out. It is `None` where the OS is asked. To select files independently
of the environment, load them into a
`RootCertStore` with `RootPlan::with_overrides` and pass that to `Trust::roots`.

In `straumr-http`, `straumr-proxy`, and `straumr-ws` (with `dial`), pass the
same `Trust` to `TlsPolicy::with_trust(trust)`. In `straumr-proxy`,
`shared_system()` on either connector does that for proxies, origins and the servers of PAC
scripts, see
[one connector for the program](proxy-discovery.md#one-connector-for-the-program).

`SystemTrust::with_extra_roots` adds private CAs or self-signed leaves on top of
system trust. Every extra root must be self-issued (subject equals issuer); a
non-issuing certificate only vouches for itself. `SystemTrust` does not accept a
pin of a leaf whose issuer has another name. On every platform it refuses a root that
`RootCertStore::add_der` refuses, and does so when it is constructed (see
[below](#private-roots-pins-and-client-authentication)). Windows and macOS also
import each distinct certificate during construction. If import fails,
`SystemTrustError::Extra` identifies its first zero-based input index.
`ExtraRootFault::Platform` carries the operation and any native error code.
The OS still evaluates trust for each handshake.

Wherever an extra root provides the
trust in a server, its own name constraints, extended key usage, path length and policy limits
are enforced, on every platform (see
[Windows and macOS verifiers](#windows-and-macos-verifiers-systemtrust-and-platform_verifier)).

### Private roots, pins, and client authentication

- **Private CAs:** start from `RootCertStore::new()` (or extend `mozilla()` or
  a store with the installed roots) and call `add_der` or `add_pem`, which take one certificate, or
  `add_all_pem` for every certificate in a PEM text. The last leaves out what
  cannot be an anchor, says what and why, and fails if nothing is left. An issuing v3 anchor must carry
  CA basic constraints and, if `keyUsage` is present, `keyCertSign`. An issuing
  anchor's own validity dates are not checked.
- **Refused roots:** a root, pins included, is refused if it has a critical
  extension that `straumr-pki` does not recognize on a trust anchor
  (`StoreError::UnsupportedCritical`). `certificatePolicies` and `policyMappings`
  are not recognized there, although a certificate that a peer sends may have them.
  Where `straumr-pki` checks the critical extensions of a certificate, one with something in it that
  it does not know counts as unsupported too (`CertificateReason::UnsupportedCritical`):
  `certificatePolicies` with a qualifier other than the two of RFC 5280, and a `subjectAltName` with an
  `otherName`, `x400Address`, `ediPartyName` or `registeredID`, whatever other names it has.
  An ML-DSA root is also refused if its `keyUsage` asserts encryption or key
  agreement (`StoreError::ForbiddenKeyUsage`).
- **Exact pins:** adding a non-issuing certificate to `RootCertStore` pins that
  exact certificate. A self-issued one that may issue, such as a server's self-signed certificate
  that says CA, is a pin and an issuer. One that may issue and has another issuer, as
  intermediates commonly have, is an issuer only: a peer that presents it as its own certificate gets no
  trust from that. If it says CA, no other anchor helps either, and the peer needs a different
  certificate. Certificates of version 1 and 2 count as ones that may issue.
  A pin on a leaf whose issuer has a different name bypasses issuer discovery
  and CRLs. A self-issued pin must verify under its own key and
  pass any applicable CRL checks. Both still undergo the leaf checks for validity,
  usage and, for server authentication, the requested name unless exempt. Put pins
  in their own `RootCertStore`: a pin beside ordinary roots adds a path rather
  than restricting the server to the pin (and interacts with OCSP stapling; see
  [Pins together with OCSP](#pins-together-with-ocsp)).
- **Distrust lists:** a `straumr_pki::DistrustList` has what is refused whatever the roots say. It is
  no part of a `RootCertStore`, so exchanging roots leaves it alone. Give it to `distrust(...)` of a
  `RootTrust` or `ClientAuth`, and to `CertificatePolicy::with_distrust`: each of them needs it. To add an entry
  later, start from a clone of `distrusted()`. For a compromised key, use
  `list.add_key(certificate.decoded_key())`. It covers every supported encoding and
  restriction anywhere in a path, including anchors. If you have only a hash,
  `add_spki_sha256` matches the exact SPKI bytes and both EC point encodings.
  A plain RSA or unrestricted PSS pin also covers all PSS restrictions on the same
  key. A restricted PSS hash alone covers only that exact SPKI.
  `add_cert_sha256` refuses one exact certificate by DER SHA-256.
  Use `SpkiSha256` for a key and `CertSha256` for a certificate. Both parse
  64 hexadecimal digits and display lowercase hex.
- **Mutual TLS on `straumr-server`:** with the `tls` feature, pass a
  `straumr_tls::tls::ServerConfig` with `ClientAuth::new(roots, ClientAuthMode::Required)?` to
  `straumr_server::tls::Acceptor::with_config`. Handlers read verified client
  certificates from `request.info().tls` or `Context::tls()`. Without a certificate in
  `roots` it is `tls::EmptyRoots`, also where clients may stay anonymous.
  A distrust list, CRLs, a verifier of yours and a fixed time of verification are set on the `ClientAuth` too. For
  newer CRLs or other roots, change a clone of `config.client_auth()` with `crls(...)` or
  `with_roots(...)?`, which keep the rest, and give the new configuration to
  `Acceptor::replace` while the server runs. They count
  for handshakes that start later: existing TLS connections are not checked again or closed.
- **Opt-outs for testing or aliases:** `dangerously_accept_invalid_hostnames()`,
  called on a `Trust` from any source, skips only the
  hostname/IP check while keeping chain, validity, usage, revocation, and OS
  trust/distrust checks; `server_name` is still required and DNS names still go
  into SNI. `Trust::dangerously_accept_invalid_certificates()` disables peer
  verification altogether (the policy still checks the leaf key and handshake
  signature), and the exemption of names adds nothing to it. Settings that let a user
  choose both have to decide which one is meant. `SoleVerifier::dangerously_trust(verifier)`
  turns the same checks off and leaves the server to a verifier of yours alone. That one has to check
  everything, the name included, for which it is told of no exemption, and any
  `IssuerPolicy` of yours: the one of the `ClientPolicy` is not applied. `ClientPolicy::private()`
  forbids all of these opt-outs.

### Key logs

A `key_log` on a configuration hands out the secrets of its connections, and whoever has
them can read the traffic. It weakens no check, so nothing else shows that one was
left in. `logs_keys()` on `ClientConfig` and `ServerConfig` says whether there is one, and
every `build()` with one reports `TlsKeyLogEnabled` to `straumr-diagnostics`, with the side
(`TlsRole`) that the configuration is for. A [variant](#variants-of-a-configuration) keeps the key log
and is not reported again.

Choose `KeyLogMode::CreateNew` or `KeyLogMode::Append` for an existing file and pass
a byte allowance to `file_keylog`. Each attempt reserves a whole line, even if writing fails.
When the next line cannot fit, logging stops. `WriterKeyLog::status` counts the lines that were
written and dropped. Its `failure` is `None` before the first line and after one that succeeds. Otherwise
it is a `KeyLogFailure`: the errors of the last line, or `Ended` with the reason why no other line is
taken. The event `TlsKeyLogFailed` has the same, with the same `KeyLogId`. The application controls rotation and retention.

Share the returned `Arc` for each file. A second writer through `file_keylog` is refused
while the first holds the file. Unix locking is advisory, so use separate files for
programs that do not cooperate. Append needs read access to inspect the last byte.
A missing newline costs one byte of the new allowance before the first new record.

The first caller writes and flushes synchronously. While it drains the batch, up to 64
more records can join it. Further records count as dropped. Each line allows eight
retries after interrupted writes, including any separator. A writer that unwinds stops
the sink and discards pending lines, which is an end like that of the allowance and is reported too.

`file_keylog` makes one that writes to a file whose permissions are for the effective user
alone. On Unix it sets the mode of a file that is there already, and refuses one of another
user. On Windows such a file has to have permissions like that before. Neither takes the file away
from somebody who has it open, and an access control list of macOS is not looked at: use a directory
that gives none on. On other systems it fails with `KeyLogRefusal::UnsupportedPlatform`. A log through `WriterKeyLog::new` goes
wherever its writer does, and nothing is checked.

### Variants of a configuration

What `build()` works out from the policy, the identity and the trust does not depend on the server
that is dialled. A builder without a server name produces a reusable `ClientConfig`.
Bind it to a `ReferenceName` with `with_server_name` to get the `ClientTarget` that
`Connection::client` requires. A builder with a name produces a target directly.
Both `ClientConfig::with_alpn` and `ServerConfig::with_alpn` reuse the compiled policy. `with_alpn` holds the list to the rules of `build()`.
`ClientConfig::with_runtime` replaces the requirement of the extended master secret, the source of
randomness and the clock, for a driver that imposes its own on a configuration made by
somebody else. A `verification_time` that the trust fixes is no clock and stays. Everything else is changed with `to_builder()` and built anew.

A `TlsPolicy` and its clones share one compiled configuration for all destinations. A setting that is
changed on one of them gives that one a configuration of its own. The factory of `TlsPolicy::custom` is
asked for each connection. It receives a checked `ReferenceName` and `AlpnOffer`
and returns a `ClientConfig`. HTTP binds the requested name itself.

## Features across crates and builds without defaults

Cargo unifies features across the whole dependency graph. Enabling
`webpki-roots` or `native-roots` on `straumr-pki`, or on *any* crate that forwards them to it,
adds that source to `RootCertStore::configured()`, which is what the default
`TlsPolicy` uses in `straumr-http`, `straumr-proxy`, and `straumr-ws`. If you
want a fixed trust store regardless of other dependencies, take
`RootCertStore::mozilla()`, or fill a `RootCertStore::new()` with a `RootPlan` or roots of your own,
and pass it to `Trust::roots`, for `ClientConfig::builder` or `TlsPolicy::with_trust`.

| Crate | Default features | Trust-related features |
| --- | --- | --- |
| `straumr-tls` | `webpki-roots`, `public-suffix` | Forwards all four to `straumr-pki` |
| `straumr-pki` | `webpki-roots`, `public-suffix` | `webpki-roots`, `native-roots`, `system-trust`, `public-suffix` |
| `straumr-dial` | `blocking`, `webpki-roots`, `public-suffix` | Forwards all four to `straumr-tls` |
| `straumr-http` | `h2`, `blocking`, `webpki-roots`, `public-suffix` | Forwards all four to `straumr-dial` |
| `straumr-proxy` | `http-connector`, `webpki-roots`, `public-suffix` | Forwards all four to `straumr-dial` and, with `pac`, `straumr-http` |
| `straumr-ws` | `public-suffix` | `tls` enables `straumr-tls` with no default features; `dial` does too, and enables `straumr-dial` without root features; `webpki-roots`, `native-roots`, `system-trust`, `public-suffix` forward to `straumr-dial` when `dial` is on |
| `straumr-server` | *(none)* | `tls` enables `straumr-tls` with no default features (no roots, no `public-suffix`) |

Enabling `system-trust` alone makes `SystemTrust` and the native file loaders
available. It adds no roots to `configured()` and leaves the default `TlsPolicy`
unchanged. To use the OS verifier, select [system trust](#system-trust) explicitly.

### `public-suffix`

The `public-suffix` feature embeds the ICANN section of the Public Suffix List
(MPL-2.0 data) so wildcards cannot match directly under multi-label public
suffixes such as `*.co.uk` or `*.kawasaki.jp` (private-section domains such as
`github.io` are not blocked). Nothing is fetched at run time.

Because Cargo unifies features, omitting the list from a binary requires
disabling `public-suffix` on every crate in the graph that enables it (using
`default-features = false`). Without `public-suffix`, only single-label suffixes
(`*.com`, `*.intranet`) are rejected; every other wildcard rule still applies.
The data file still ships in the published `straumr-pki` package, so its licence
remains `(MIT OR Apache-2.0) AND MPL-2.0`.

### Building without default features

- **`straumr-http` (Tokio-only):** disable default features and enable
  `tokio`, `public-suffix`, and either `webpki-roots` or
  `native-roots` for the default TLS policy. Add `h2` for HTTP/2. For `system-trust`, pass a policy
  built with `TlsPolicy::with_trust(Trust::system(&SystemTrust::new()?))`.
- **`straumr-ws` (dialling `wss://`):** `dial` enables no roots of its own.
  Enable a root feature alongside it, for example
  `features = ["dial", "webpki-roots"]`, or pass a policy with
  explicit trust via `Dialer::with_connector(Arc::new(Direct(policy)))`.
- **`straumr-server`:** `tls` needs no root features unless you verify client
  certificates against public or OS roots.

## When no roots are enabled

- **`straumr-pki`:** `RootCertStore::configured()` returns
  `Err(RootsError::NoSource)` if no root source is enabled, or on non-Unix targets
  when only `native-roots` is enabled without `SSL_CERT_FILE` / `SSL_CERT_DIR`.
  Note also that with `native-roots` enabled on Unix (or with a file or
  directory named in the environment), `configured()` fails if the native source
  cannot be read or yields no usable root, even when `webpki-roots` is also enabled. On Windows with both
  `webpki-roots` and `native-roots` and neither env var set, `configured()`
  returns the Mozilla roots. There is no configuration without trust: `Trust::roots`
  fails for an empty store. Settings that are known before the roots are loaded can be
  checked with `ClientConfig::builder_without_trust(...).check()`, which cannot be built.
- **`straumr-http`:** `TlsPolicy::default()` captures the configured root locations at
  construction. It reads them lazily on the first TLS connection. If the source fails,
  `TlsSetupError::Roots` carries the `RootsError`. The kind is `ErrorKind::TlsSetup`
  unless `RootsError::shortage()` reports a shortage on this host. Then it is `ErrorKind::Local(LocalKind::Tls)`.
  If no worker can load them or return a result, the kind is `ErrorKind::Local(LocalKind::TlsWorker(why))`.
  Clones share the roots once they are loaded. Connections that wait for the same
  load share its failure too. The next connection after that loads again, without a pause: a
  source that has been repaired is used from then on, and one that stays broken is read
  again each time. A new policy samples the environment again. Abandoned loads
  and worker failures let waiters try again. Startup and lazy loads share 16
  process slots. Use `TlsPolicy::lazy(pool)` with clones of a `RootPool` to
  apply a smaller limit first. Use `policy.prepared().await` for a ready
  policy, the blocking `TlsPolicy::configured()`, or
  `TlsPolicy::preload()` on a policy, to fail at startup instead. Making a client
  only checks what needs neither a file nor a server name (`Connector::check`):
  settings of the policy that cannot work together are `ErrorKind::TlsSetup` there.
  A client that is to go on without certificates takes `TlsPolicy::disabled()`: every TLS
  connection fails before dialling with `ErrorKind::TlsSetup`, and plain HTTP works.
- **`straumr-proxy`:** a `ProxyConnector` from `new` or `shared` uses `TlsPolicy::default()`
  for both `https://` proxies and `HttpConnector` origins. Without roots, both
  fail before dialling (`RouteError::ProxyTlsSetup` / `ConnectFailure::OriginTlsSetup`, which
  `HttpConnector` maps to `ErrorKind::TlsSetup`). Configure them together
  with `with_tls`, or separately with `with_proxy_tls` and `with_origin_tls`. Making an HTTP client checks the
  settings of the second, and those of the first if the resolver was given an
  `https://` proxy. One that the system or a script names is not known by then.
  None of these is for the HTTPS server of a PAC script. Where this crate fetches the script
  itself, that is `TlsPolicy::default()` too, unless `Resolver::with_pac_tls` or
  `ProxyConnector::with_pac_tls` gives another one. See
  [whom scripts are fetched from](proxy-discovery.md#whom-scripts-are-fetched-from).
- **`straumr-ws`:** without configured roots, the default dialler fails before
  dialling `wss://` with `DialError::TlsSetup`. `Dialer::with_connector` gives the
  connector control of TLS and trust. Set proxy trust on the proxy connector.
- **`straumr-server`:** servers load no roots automatically. For client
  authentication you supply the store to `ClientAuth::new`.

## Issuing certificates and status documents

Start with `issue::Issuer::from_certificate(&certificate, signer)`. This checks
that the key belongs to the certificate. The application establishes trust in
that certificate, allocates unique serial numbers and decides who may receive
which names. To bootstrap a root, use `Issuer::self_signed(signer, profile)`.

Build a `Profile` with the subject, public key, validity, serial and role.
Use `with_names` for alternative names. `GeneralName::hosts` normalizes hosts,
addresses and leftmost wildcard patterns. `GeneralName::email` accepts an
ASCII dot-atom mailbox with a DNS domain. For a verified request, authorize
the proposed grant and pass it to `Profile::from_request`. The issuer applies
the same checks to `Profile::from_extensions`, including caller-encoded DER.

`issuer.issue(profile)` requires a CA with explicit `keyCertSign`. It checks
the immediate issuer's validity, name constraints, purposes and path length.
A CA that is limited to other purposes can still certify an OCSP responder.
A subordinate CA inherits the remaining path length if the profile omits
it. A CA profile defaults to certificate signing, CRL signing and digital
signatures. The authority key identifier follows the issuer's subject key
identifier, falling back to a digest of its original subject public key bits.
An application issuing below an intermediate still has to account for the
rest of the chain.

For OCSP, start with `issuer.ocsp(&leaf, status, this_update, next_update)`.
The issuer checks the leaf's issuer name and signature. Use `delegated` to
supply a signing identity directly certified for OCSP by that CA. On receipt,
`check_for_cert` returns a `straumr_pki::VerifiedStaple`. Call `require_good` to
obtain the authenticated signer only for a good status.

For two-phase signing, prepare the document and sign `Prepared::tbs()` with
the indicated algorithm. `finish` verifies the signature against the key
bound at preparation. This also applies to certification requests and to
local signing with a supplied random source.

## Certificate validation rules

### Host names, SANs, wildcards, and underscores

- **SAN only:** server authentication requires a matching `subjectAltName`. The
  Common Name is never used.
- **Normalization:** `straumr_pki::ReferenceName` normalizes DNS names with IDNA
  (UTS 46) and strips one trailing dot. Supply IP addresses without URL
  brackets; IP SANs are matched by address bytes and are never sent in SNI.
  IP-shaped strings (including `inet_aton` short forms such as `10.1` or
  `0x7f.1`) and names with empty labels (`a..b`) never match a `dNSName` SAN.
- **Underscores:** DNS labels may contain `_` (such as `mail_internal.example`)
  for internal networks. They match literally or under a wildcard. Any other
  character outside ASCII letters, digits, `-`, and `_` is refused.
- **Wildcards:** a wildcard must be the entire leftmost label (`*.example.com`,
  not `f*.example.com`), covers exactly one label, never matches an IP address,
  and never covers a public suffix (see [`public-suffix`](#public-suffix)).

### Path limits and search budgets

The first DER certificate from the peer is the leaf. The built-in verifier treats
the rest as an unordered issuer pool. It requires issuer names to match subject
DER byte-for-byte and multi-valued RDNs to use DER set ordering.

Shared peer-pool limits (applied before both the built-in and platform
verifiers):

- At most **64 certificates** in the chain.
- At most **128 KiB** per certificate and **512 KiB** total across the pool.
- In a TLS handshake, the entire `Certificate` message, with what is stapled in it, has at most
  **128 KiB**. A chain that needs more, as one of large post-quantum certificates can, takes
  `ClientConfigBuilder::max_certificate_message`, or at a server
  `ClientAuth::max_certificate_message`. They go up to **512 KiB** (see
  [HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md#limits)).

At most **10 certificates** below the trust anchor (the leaf plus up to 9
intermediates) are allowed by the built-in verifier. A branch that goes deeper is skipped.
A shorter path can still succeed within the work limits shared across branches.
The search fails if it needs more than any of these allowances:

- **64** signature verifications, including CRLs and OCSP responses.
  A mismatched key or a policy refusal before verification spends none.
  A signature that fails verification costs one.
- **512** candidate expansions.
- **32** complete path closures.
- **100,000** name-constraint comparisons.

Limits on what is read:

- At most **64** extensions in one list, of a certificate, a CRL or an OCSP response.
- At most **256** entries in one `certificatePolicies` or `policyMappings` extension.
- At most **32** SCTs in one list. A certificate with a longer one can be used, unless the
  extension is critical, and `embedded_scts()` returns the error.
- A relative distinguished name with more than **8** attributes satisfies no permitted
  `directoryName` subtree, and counts as a match for an excluded one.

A path that Windows or macOS has chosen is held to the limits on the peer pool as well, with the
certificates in it that the peer did not send. Encrypted private keys have limits of their own,
`Pbes2Limits` in `straumr-crypto`.

<!-- guide_tables pbes2 -->

| PBES2 profile | PBKDF2 iterations | Salt bytes | Ciphers |
|---|---|---|---|
| Default reader | 1,000-10,000,000 | 8-1,024 | AES-256-GCM and AES-256-CBC |
| Writer | 10,000-10,000,000 | 8-1,024 | AES-256-GCM and AES-256-CBC |

<!-- /guide_tables pbes2 -->

The writer defaults to HMAC-SHA-256, 600,000 iterations, a 16-byte salt and
AES-256-GCM. Both profiles also support HMAC-SHA-512. CBC provides no
authentication. Use `Pbes2Limits::gcm_only` to refuse CBC envelopes.

Certificate policies are worked out as in RFC 5280 section 6.1: where an anchor, an issuer or the
peer's own certificate demands one with `policyConstraints`, the path has to be valid for some policy.
Which one does not matter, and a caller cannot ask for a certain one.

The default `public()` profile requires RSA keys of at least 2048 bits, permits
SHA-512 with RSA PKCS#1 for certificates and revocation signatures, and rejects
Ed25519 keys everywhere. See
[HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md#negotiation) for the full
algorithm rules.

### Name constraints

`nameConstraints` extensions are enforced on both in-chain intermediates and
trust anchors in `RootCertStore`, and on an extra root of `SystemTrust` where it
provides the trust. A root whose `nameConstraints` cannot be
parsed is rejected by `add_der` / `add_pem` and left out by `add_all_pem`. That goes for
an IPv4-mapped IPv6 network (below `::ffff:0:0/96`) too: such an address is refused in a certificate, so
an exclusion of it would hold against nobody.

- **Supported forms:** `dNSName`, `iPAddress`, `rfc822Name` (falling back to
  subject `emailAddress` when no `rfc822Name` SAN is present; requires an ASCII
  host), `uniformResourceIdentifier` (constrains the URI's host; requires a
  host), and `directoryName` (the non-empty subject DN plus SAN `directoryName`
  entries, matched by RDN prefix).
- **Unsupported forms:** `otherName`, `x400Address`, `ediPartyName`, and
  `registeredID` fail closed if an in-scope CA constrains that form *and* a
  subordinate certificate presents a name of that form.
- **Wildcards and nameless leaves:** a wildcard `dNSName` SAN is checked as the
  subtree it spans against excluded constraints. A leaf with no SAN and no
  DNS-plausible CN is refused if any in-scope CA declares a permitted `dNSName`
  or `iPAddress` subtree.
- **`directoryName` comparison:** attribute values are case-folded and
  normalized to Unicode NFKC per RFC 4518, collapsing whitespace and dropping
  default-ignorable characters, using current Unicode tables rather than
  Unicode 3.2. Values containing unassigned, private-use, replacement
  (`U+FFFD`), or invisible Hangul filler characters cannot satisfy a permitted
  subtree and count as a possible match for exclusion. `x500UniqueIdentifier` as
  a `BIT STRING` is compared by its bits; any other non-string attribute value
  in a name is refused (for both certificates and CRLs).

### Stapled OCSP and must-staple

The following rules apply to the built-in verifier. For a path trusted by the
OS itself, see [post-verdict checks](#windows-and-macos-verifiers-systemtrust-and-platform_verifier).

A stapled OCSP response must vouch for the certificate it accompanies: signed
by that certificate's issuer on the validated path (or a delegated responder
authorized by that issuer), current, and `good`. A response without a
`nextUpdate` counts for 24 hours from its `thisUpdate`. In TLS 1.3, this applies
to every intermediate on the accepted path as well as the leaf.

- The whole response has to be well-formed before any status in it counts, a revocation
  included: every row, every list of extensions, the name or key hash of the responder, and
  a nonce that is marked critical. What `straumr-pki` does not know, such as an extension that is
  not critical or an unknown hash algorithm, is only checked for its framing. Of
  the certificates in it, only one that the response names as its signer is judged.
- A nonce or an SCT list that is not critical has no part in the status, nor has an extension of
  the responder's certificate that says nothing about its authority. If one cannot be read, or the
  serial number of that certificate is zero, a revocation still counts, and any other status does
  not. The same goes for a path trusted by the OS. A subject key identifier or SCT list in that
  certificate is not looked at, unless it is critical.
- A delegated responder certificate is checked for issuer, validity,
  `id-kp-OCSPSigning` EKU, distrust, and CRLs (unless it carries
  `id-pkix-ocsp-nocheck`).
- A failing response rules out that path, allowing another valid path to
  succeed. Responses on certificates off any complete path are not evaluated.
- A server that sends no OCSP staple is accepted. The TLS Feature extension
  ("must-staple", RFC 7633) is not evaluated; if marked critical, it is rejected
  as an unsupported critical extension.

### Pins together with OCSP

Pinning a CA-issued leaf leaves no trusted issuer to verify an OCSP response
for it. Because a client must verify any OCSP response it asked for, a client
whose `RootCertStore` holds no certificate that may issue others (only
non-issuing pins) does not send `status_request`.

If issuing roots are in the same `RootCertStore` alongside a pin, the client
*does* request OCSP, since it cannot know yet which of them the server will need; a stapled
response on the pinned leaf then refuses the
server unless the store also trusts the leaf's CA. So a root that has nothing to do with a
pinned server can turn it from accepted to refused. That is on purpose: a response that was
asked for has to satisfy, and one that nobody here can verify can be the one by which the CA has
revoked the certificate. Keep exact pins in a
`RootCertStore` of their own, or add the CA of the pinned leaf. A custom `CertificateVerifier` checking against a
store of pins hits the same issue if built-in verification is turned off,
because an unchecked client always requests OCSP.

### Checking a certificate chain offline

Depend on `straumr-pki` alone for [offline verification](../crates/straumr-pki/README.md#verify-a-server).
Pass the original DER entries in presentation order and supply the time to check.

`CertificatePolicy::verify_server_chain` checks the requested host as well as
the path. `verify_server_path` alone cannot authenticate a host.
`verify_client_chain` checks the client purpose and leaves authorization to
the application. All three return `Result<VerifiedPath, CertificateError>`.
On success, `anchor()` is the certificate fingerprint of the selected root or
exact pin. `crl_checked()` counts certificates whose status a current CRL
established on that path. Attempts on discarded paths contribute nothing.

Use `cert.fingerprint()` for a `CertSha256` and
`cert.spki_der().fingerprint()` for a `SpkiSha256` over the original
SubjectPublicKeyInfo. Both types parse 64 hexadecimal digits for configured
pins. A key identifier in an SKI or AKI extension has its own type,
`KeyIdentifier`.

On refusal, `position()` identifies the first occurrence of a certificate
in the peer chain. Pass `ocsp_position()`'s `OcspIndex` to
`PeerCertificates::ocsp_response` or `Connection::peer_ocsp_response` to
retrieve the response. A repeated certificate can carry a response at a
different position. `platform_code()` retains the Windows or macOS code
even when the verifier can give a more precise certificate reason.

### CRLs and private CRL stapling

CRLs are opt-in per issuer via `CrlStore`. Use `add_der` or `add_pem` for one
list, or `add` for one that you have read. Each returns `CrlError` on failure.
For a bundle, `add_all_pem` reports admitted lists, new
lists and the zero-based candidate index and cause of every refusal.
Count a block if either boundary names a CRL, including an unsupported CRL
label, or if damage could conceal one. A broken block clearly belonging to a
key or certificate takes no position. Check the skipped blocks
even on success. If no list was admitted, it returns `PemCrlsError` and
leaves the store unchanged.

All of these, and `refresh`, admit a list only if it could decide something: it needs a valid
`cRLNumber`, and signature parameters that can be read. Without them it would never count and still
name its issuer, so every certificate of that issuer would fail. The signature is checked later, once
a path gives the key of the issuer.

A list can have up to 16 MiB and 262,144 entries (`ParseBudget::STANDARD`). `add_der_with_budget`,
`add_pem_with_budget`, `add_all_pem_with_budget`, and `CrlLimits::budget` for `refresh`, take another
limit, such as `ParseBudget::LARGE_CRL` with 256 MiB and 4,194,304 entries. It holds for each list.
The size of a whole bundle is yours to bound.

Unlike path
building, CRL issuer lookup normalizes names (RFC 5280 §7.1) so string-type,
case, or spacing differences do not hide a CRL. Identical DER counts once,
including a staple matching a configured list. Use `CrlStore::retain` to
retire obsolete lists during refresh, but only once their successor is in the
store: an issuer without any list is not checked at all. Distinct current lists
still share the signature budget with path validation.

- **Accepted CRLs:** only complete CRLs are admitted. Delta CRLs
  (`deltaCRLIndicator`), indirect CRLs (`certificateIssuer`), CRLs carrying
  `issuingDistributionPoint` (even non-critical - note that many public CAs
  publish only IDP CRLs), and unknown critical extensions are refused. So is a CRL
  that breaks the rules of RFC 5280 for its structure: an issuer that is empty or
  cannot be read, extensions without the version that has them, a list of extensions
  that is empty or has one twice, a critical `cRLReason` or `invalidityDate`, or two
  different signature algorithms. A CRL is also refused if it lists the same serial
  number twice or if `nextUpdate` precedes `thisUpdate`. An empty list of revoked
  certificates, which some issuers write where the field should be left out, is
  taken for no list.
- **Decision rule:** an issuer with no matching CRL is not checked. Once any
  CRL names an issuer, at least one usable CRL (signed by the issuer under the
  active policy, current, carrying `cRLNumber`, from an issuer whose key usage
  permits `cRLSign`) must decide, or the path fails closed. A CRL without
  `nextUpdate` still revokes listed serials (including lifted holds until
  replaced) but vouches for nothing else; add a dated CRL beside it.
- Use `issuer.crl(number, this_update, next_update)` to start a complete list.
  The issuer needs `cRLSign`. The application allocates the number from its
  persistent sequence. The list carries the issuer's key identifier.
- **Where they go:** a client gives its `CrlStore` to `RootTrust::crls`, and a server to
  `ClientAuth::crls`. No other trust would look at it.
- **Private CRL stapling:** in TLS 1.3, two `straumr-tls` peers can staple a
  CRL to the leaf using a private extension. Enable `request_stapled_crl(true)`
  on `RootTrust` or `SoleVerifier`, and give the server a `ServerIdentity` with
  `stapled_crl(der)?`. That rejects a CRL that a `CrlStore` does not admit or that lacks a
  `nextUpdate`. A client cannot refuse a staple as a `CrlStore` refuses what you configure. One that
  can be read names its issuer even without a valid number or with unreadable signature parameters. It
  is then skipped as unusable, and without another usable list of that issuer the server is refused
  (`CertificateReason::RevocationUndetermined`). Absence of a stapled CRL is not an error, but an unreadable
  stapled CRL refuses the server (`CertificateReason::StapledCrl`) even if the
  leaf is pinned or another CRL is usable.

### Restricting P-256 certificate authorities

Chrome and Firefox have [announced changes for 2027-03-15](crypto-transition.md)
affecting P-256 authorities in public chains. A P-256 leaf key alone does
not trigger those changes. `straumr_pki::IssuerPolicy::refuse_p256()` rejects P-256
issuer keys in every
chain (including private roots and client certificates). The default is
`IssuerPolicy::accept_p256()`. The project owner decides when to change it.

```rust
use straumr_tls::straumr_pki::IssuerPolicy;
use straumr_tls::tls::ClientPolicy;

let policy = ClientPolicy::public().issuers(IssuerPolicy::refuse_p256());
```

The rule is part of the policy: set it with `issuers(...)` on a `ClientPolicy` or a
`ServerPolicy`, before the configuration is made from it. A configuration keeps its policy, also
through `to_builder()`. `TlsPolicy::with_client_policy(...)` takes the policy for HTTP, proxies and
WebSockets, and the configurations from `TlsPolicy::custom` bring their own. A `CertificatePolicy`
checks `with_issuer_policy(...)` against `with_signature_policy(...)` in either order. Both return a `Result`.

- It judges every issuer on the path, including the trust anchor (even if not
  sent by the peer), and never the peer's own leaf key, exact pins, or
  delegated OCSP responders.
- `IssuerPolicy::refuse_p256()` allows no exceptions (and is mandatory under
  `private()` and `no_256_bit_authentication()`).
- `IssuerPolicy::only_private_p256([anchor.fingerprint()])` exempts everything
  below each named trust anchor certificate. Match is by exact certificate
  SHA-256 (not public key), grants no trust on its own, and must be updated if
  the anchor is reissued.
- In the built-in verifier, a path refused for a P-256 issuer gives way to
  another valid path. `CertificateReason::P256Issuer` is reported only if
  nothing more severe (such as revocation) was found.

### Windows and macOS verifiers (`SystemTrust` and `platform_verifier`)

When `SystemTrust` delegates to Windows or macOS (or when you supply a custom
`platform_verifier`), `straumr-pki` still checks the leaf's syntax, critical
extensions, usage, EKU, SAN (unless `dangerously_accept_invalid_hostnames()`),
leaf key policy and handshake signature. Only an exact extra root may serve as
a leaf with the CA flag set. Even then, name constraints, policy mappings and
`inhibitAnyPolicy` on the leaf are refused.

A custom `platform_verifier` decides chain trust, validity, chain algorithms
and revocation, including how to handle stapled OCSP responses. It can receive
`None` from `PeerCertificates::verification_time()` if the clock fails.
The following OS checks apply to `SystemTrust` on Windows and macOS.

- **Windows (CryptoAPI):** evaluates against the process account's trusted and
  Disallowed stores (including machine and enterprise stores), checks validity
  at the configuration's clock, and checks revocation below the root with a
  5-second accumulative fetch timeout (unknown or offline revocation does not
  fail). Missing intermediates and roots may be fetched under Windows' own
  limits. The OS call blocks the thread that feeds the connection and cannot be
  interrupted by a timeout (async drivers run it off the executor, with a limit
  on [checks that hang](#checks-that-hang)). Extra roots
  apply only when an unknown root is the sole fault on a single simple chain;
  machine distrust and revocation still apply below them.
- **macOS (Security.framework):** evaluates against current keychain trust
  settings (which can block while fetching missing intermediates). An extra
  root that already has keychain trust settings in any domain is left to macOS.
  One for which macOS reports no settings in all three, and that may issue or is
  the server's own certificate, is handed over as an anchor, the latter only within its
  validity. A path that ends at it counts as trusted because of it.
  Under `dangerously_accept_invalid_hostnames()`, macOS is
  asked with the hostname first, and exceptions from `SecTrustCopyExceptions`
  are re-applied only if the undocumented plist structure records a hostname
  mismatch on the leaf and no other fault; any other layout is refused.
- **Post-verdict checks (Windows and macOS):** macOS receives the responses
  separately. Windows receives each response with its certificate. If an
  intermediate cannot be imported, Windows also skips its response. A
  `PkiSystemDetail` event identifies the skipped entry and response handling. After the OS accepts a path under its own trust, `straumr-pki`
  independently checks any stapled OCSP response along that path, refusing if it
  verifies as `revoked`. One that cannot be verified, is out of date or says
  `unknown` is left to the OS, and the event `PkiStapleSkipped` tells why it was passed
  over. These checks share an allowance of **64** signature verifications of their own.
  A server whose responses need more is refused with `PathLimit::Signatures`, unless a
  revocation was found before. `straumr-pki` also holds the path's issuers and signatures to the
  configuration's signature policy (whose rules for chains are always the public
  ones here: SHA-1 or RSA below 2048 bits is refused even if the OS accepted it),
  and enforces `IssuerPolicy`. Of an issuer on that path, whether the server sent it or the OS had
  it, no more has to be readable for that than its key and algorithms. The rest, such as the
  limits that a root of the machine sets itself, is left to the OS. A post-verdict refusal is final even if
  another path might have worked.
- **Below an extra root (Windows and macOS):** when a root that you supplied
  provides the trust for the path that the OS chose, that same path also has to
  pass the built-in verifier, with every certificate on it. So the root's own name
  constraints, extended key usage, path length and policy limits are enforced,
  whether or not the OS reads them, and so is everything else in this section that
  holds for a `RootCertStore`: issuer names that match byte for byte, the path
  limits, and stapled OCSP responses that vouch for their certificates (a stale
  or unverifiable one refuses). A path that breaks one of these rules is refused even
  if the OS tolerates it, and that is final as well.
- **Disallowed combinations (`ConfigError::PlatformVerifierConflict`):**
  Windows/macOS `SystemTrust` and a custom `platform_verifier` cannot be held to
  a certificate policy narrower than `public()` (`private()`,
  `no_256_bit_authentication()`, or a higher `min_rsa_bits`). They have no place for
  CRLs, a second verifier, a fixed time or a request for a stapled CRL. A custom
  `platform_verifier` also conflicts with a restricting `IssuerPolicy`, because
  it does not report its accepted path.
- **Before the OS is asked:** the time comes first. Without one it is
  `Error::NoVerificationTime`, as with the built-in verifier, and a clock that is not between
  1970 and the end of 9999 is `Error::VerifierUnavailable` with a `PlatformError`. Then
  the leaf is refused if it cannot be read, has a key outside the
  policy, or does not have the profile or the name. The limits on the chain come last.
- **Refusals vs. unavailable verifiers:** certificate faults report
  `Error::Certificate` (with `reason()`, `alert()`, and optional `position()`;
  platform-specific faults without a common reason use
  `CertificateReason::Verifier { code }`). A failed OS call reports
  `Error::VerifierUnavailable` with a `PlatformError` cause and says nothing
  about the certificate. If the OS had come to a verdict on a server that is refused, the
  [event](timeouts-and-errors.md#process-wide-diagnostics-straumr-diagnostics)
  `PkiSystemVerdict` has it: the code of its refusal, or that it had accepted.

### Checks that hang

An OS call or a verifier of yours that blocks cannot be stopped. On an async
driver, a handshake that is cancelled or runs into your timeout leaves the check
running on its thread, which keeps the thread and the TLS session until the
check returns. While 64 threads work for such handshakes, no other check begins: a handshake
that needs one fails with `Error::VerifierUnavailable`, whose `source()` is a
`straumr_tls::VerifierLimit`.

Checks and the waits for a [signer with a descriptor](timeouts-and-errors.md#straumr-tls) share
1,024 threads in the whole process. 64 of them are kept for each, so neither can keep the other from
all of its work, and the rest is for whoever comes first. A handshake that finds none is
refused at once and does not queue: for a check with the same `Error::VerifierUnavailable` and
`VerifierLimit::AtOnce`, and for a signer with `Error::Worker`. A thread counts until it has also
woken its handshake. If the system gives no thread, or one ends without a result, that is
`Error::Worker` too. The peer hears `internal_error` for all of these, and none says anything about its
certificate.

The limits are for the whole process, so a verifier of yours that hangs can keep
`SystemTrust` from being asked, and the other way round. They go away by
themselves as checks return. Give a verifier that waits for something a timeout
of its own. `straumr-diagnostics` (if enabled) warns when handshakes are refused for a limit, at
most once a minute for each: with `TlsVerifierLimitReached` for either limit on checks, and with
`TlsSignerWaitLimitReached` for signers. `straumr_tls::VerifierStats::current()` has the limits, how
many threads are busy with what, and every refusal.

### Custom checks with `CertificatePolicy`

To add application-specific certificate checks beside built-in verification,
implement `CertificateVerifier` and pass it to `certificate_verifier(...)` of `RootTrust` or `ClientAuth`,
calling `PeerCertificates::verify_with(&policy)`. That re-evaluates the chain and its staples at
the handshake's verification time against your `CertificatePolicy`, and can only
refuse a peer that passed the preceding checks. The returned `VerifiedPath`
counts authenticated responses in `ocsp_checked()`, including separate responses
on duplicate entries. `PeerCheckError` distinguishes a missing name or time
from a certificate refusal. Propagate the error with `?`.
The server check needs a name and a verification time. It respects the explicit
hostname exemption, but disabling certificate verification alone still leaves
this check comparing the name.
