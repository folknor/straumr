# straumr-pki

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Read, issue and verify X.509 certificates without a connection. A
`CertificatePolicy` holds trust anchors, CRLs, signature policy and issuer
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
its reason and, where known, the position in the original chain. Use
`Trust::server` for a presentation with stapled responses.

## Features

- `webpki-roots` and `public-suffix` are on by default. They provide the
  Mozilla bundle and protection against wildcards over multi-label public suffixes.
- `native-roots` adds the installed root sources to `RootCertStore::configured`.
- `system-trust` enables `SystemTrust`. Windows and macOS use their platform
  verifiers, which can block. Other systems load installed roots.
- `test-support` provides fixtures for tests of the family.

See the [trust guide](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md)
for policy defaults, limits and the treatment of revocation evidence.

## Licence and acknowledgements

Licensed under `(MIT OR Apache-2.0) AND MPL-2.0`. The code is dual-licensed
under MIT OR Apache-2.0; the embedded ICANN Public Suffix List data
(`src/pki/public_suffix_list.rs`) is MPL-2.0 and ships in the published
package even when the `public-suffix` feature is disabled.

See [NOTICE](NOTICE) and `LICENSES/` for provenance and licences.
