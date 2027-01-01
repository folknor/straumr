# straumr-pki

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository. They cover the readers of certificates, requests,
CRLs, OCSP responses and SCTs, and path validation. What loads installed roots
or asks Windows and macOS has no fuzzer.

X.509 for the straumr networking stack and for tools without a connection, in pure
Rust: read, issue and verify certificates, requests, CRLs and OCSP responses, and
find the roots to trust. It knows no TLS, opens no socket and starts no thread.
[`straumr-tls`](https://github.com/folknor/straumr/blob/main/crates/straumr-tls/README.md)
builds on it and exports it whole, so a program that only connects needs no
dependency on this crate.

A `CertificatePolicy` holds trust anchors, CRLs, signature policy and issuer
policy. The caller supplies the time. Path searches use only the supplied
material and do no network I/O.

## Verify a server

Pass the original DER certificates, leaf first. Supply the intended host
independently of what the server sent.

```rust
use straumr_pki::{CertificatePolicy, ReferenceName, RootCertStore, VerifiedPath, x509::Time};

fn verify(chain: &[Vec<u8>], host: &str, now: Time)
    -> Result<VerifiedPath, Box<dyn std::error::Error>>
{
    let roots = RootCertStore::configured()?;
    let policy = CertificatePolicy::new(roots);
    Ok(policy.verify_server_chain(chain, &ReferenceName::parse(host)?, &now)?)
}
```

`verify_server_path` omits the host check. `verify_client_chain` checks
the client purpose and leaves authorization to the caller. A refusal carries
its reason and, where known, the position in the original chain.

For a chain that came with stapled OCSP responses or a CRL, make a `CertChain`
with `CertChain::presented` and give it to `policy.borrowed().server(..)`.

## What is here

| Where | Contents |
| --- | --- |
| `CertificatePolicy`, `CertificatePolicyRef` | Path validation with name constraints, certificate policies and revocation |
| `RootCertStore`, `DistrustList`, `CrlStore` | Trust anchors and exact pins, what is refused whatever they say, and revocation lists |
| `ReferenceName` | The host that is asked for, matched against the names of a certificate |
| `IssuerPolicy`, `signature_registry` | Which keys may issue, and which signatures count |
| `x509` | Reading certificates, requests, CRLs, OCSP and SCTs, and writing requests |
| `issue` | Issuing certificates, CRLs and OCSP responses with an `Issuer` |
| `RootPlan`, `SystemTrust` | Installed roots, and the verifiers of Windows and macOS |
| `telemetry` | Events about a search for a path, for an observer of `straumr-diagnostics` |

The keys are those of `straumr-crypto`, exported as `straumr_pki::straumr_crypto`.

## Features

- `webpki-roots` and `public-suffix` are on by default. They provide the
  Mozilla bundle and protection against wildcards over multi-label public suffixes.
- `native-roots` adds the installed root sources to `RootCertStore::configured`.
- `system-trust` enables `SystemTrust`. Windows and macOS use their platform
  verifiers, which can block. Other systems load installed roots.
- `test-support` is for the tests of the straumr crates and no part of the API. Do
  not turn it on.

See the [trust guide](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md)
for policy defaults, limits and the treatment of revocation evidence.

## Licence and acknowledgements

Licensed under `(MIT OR Apache-2.0) AND MPL-2.0`. The code is dual-licensed
under MIT OR Apache-2.0; the embedded ICANN Public Suffix List data
(`src/ident/public_suffix_list.rs`) is MPL-2.0 and ships in the published
package even when the `public-suffix` feature is disabled.

See [NOTICE](NOTICE) and `LICENSES/` for provenance and licences.
