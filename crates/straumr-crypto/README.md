# straumr-crypto

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository. They cover the readers of keys, DER and PEM, and
ML-DSA signatures and an ML-KEM share. The other arithmetic has no fuzzer.

Pure-Rust cryptography of the straumr networking stack, with no C and no
assembly files. `straumr-pki` builds X.509 on it and `straumr-tls` TLS, and it can be used
alone.

It says what a key can do: read it, write it, sign, verify and agree on a
secret. What is allowed, and whom to trust, is for the caller to decide.
Signature policies and certificates are in
[`straumr-pki`](https://github.com/folknor/straumr/blob/main/crates/straumr-pki/README.md), versions and cipher suites in
[`straumr-tls`](https://github.com/folknor/straumr/blob/main/crates/straumr-tls/README.md).

See [Security](https://github.com/folknor/straumr/blob/main/docs/security.md) for
what is tested and what is not.

## Moving away from elliptic curves

**What is on its way out.** On 2026-12-30 ODNI, ONCD, NSA, CISA and NIST urged a move to
post-quantum cryptography on an accelerated timeline for prime-field curves other than P-384
and P-521. NIST deprecates P-256 and Ed25519 now and disallows new protection with
them after 2027-12-31. X25519 is not named. We read NIST's rules as already excluding it
where it stands alone, and as allowing it beside ML-KEM. P-384 is an interim choice:
NIST deprecates it after 2028-12-31 and plans a general ban on quantum-vulnerable
public-key algorithms after 2032-12-31.

**What we do by default.** The public TLS profiles prefer X25519MLKEM768, then
SecP384r1MLKEM1024, then P-384. A server accepts no other key exchange. A client also offers
X25519 and P-256 alone, last, because some public servers still have nothing better.
`ClientPolicy::public().no_256_bit_key_exchange()` turns those two off. In our tests
of 2026-12-31 that cost access to github.com, ghcr.io and directory.peppol.eu.

**What is not protected.** Traffic recorded today can be read later if it went over a
curve without ML-KEM and that curve falls. No update repairs that. `hybrid_only()` requires
ML-KEM. It costs the same three hosts, TLS 1.2, and every other peer without a hybrid.
Neither setting changes signatures: both public profiles still accept
P-256 there. Private authentication defaults to P-384. Choose ML-DSA for new private trust
anchors needed beyond 2028. See [transition dates and primary sources](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md).

## What is here

| Module | Contents |
| --- | --- |
| `cipher` | `Aead`: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with a 96-bit nonce and a detached tag |
| `hash` | SHA-1, SHA-2, SHA-3 and SHAKE, HMAC, and `with_digest!` for a digest known only at run time |
| `kdf` | HKDF and PBKDF2 |
| `rng` | `RngCore`, `CryptoRng`, entropy-backed `SecureDrbg` and deterministic `HmacDrbg` |
| `ec` | ECDSA and ECDH over P-256, P-384 and P-521, and X25519 |
| `rsa` | PKCS#1 v1.5 and PSS signatures, key generation, the sizes a caller accepts, and the numbers in a key: `BoxedUint` for the public and `SecretInt` for the private ones, without arithmetic |
| `mlkem`, `mldsa` | ML-KEM-768 and ML-KEM-1024, and the three sets of ML-DSA |
| `signature` | `SignatureAlgorithm`, its identifier in certificates, and signing and verifying with a key that fits it |
| `keys` | `PrivateKeyReadOptions` and `AnyPrivateKey` for PKCS#8, encrypted or not, and for the SEC 1 and PKCS#1 keys of a PEM file, and `AnyPublicKey` for `SubjectPublicKeyInfo` |
| `jose` | `Ps256Signer` and `Ps256Verifier`: PS256 for JOSE |
| `der` | Strict DER and PEM primitives |
| `algorithm_oid` | The object identifiers of algorithms, kinds of key, curves and digests |
| `ct` | Constant-time comparison and selection |
| `telemetry` | The events that this crate reports to diagnostics |

`straumr_base::wipe` provides `Zeroizing` and the traits behind it. This crate exports
`Choice`, a truth value that is not branched on. An exported
private key is a `SecretBytes` or a `SecretPem`. Both wipe themselves too, and can
be read and written to a file but not changed. What two sides agree on is a
`SharedSecret`, which does the same and has the kind of agreement in its type.

## Sealing a message

This example and the next one take `OsRng` from `straumr-base`: depend on that crate too, with its feature
`entropy`.

```rust
use straumr_base::entropy::OsRng;
use straumr_crypto::cipher::{Aead, AeadAlgorithm, AeadError, Nonce96, SealNonce};
use straumr_crypto::rng::RngCore;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = AeadAlgorithm::Aes256Gcm.derive_key(|out| OsRng.try_fill_bytes(out))?;
    let aead = Aead::new(&key);

    let mut message = *b"attack at dawn";
    // Never seal two messages with one nonce under one key.
    let tag = key.seal_once(SealNonce([0; 12]), b"header", &mut message)?;
    aead.open(Nonce96([0; 12]), b"header", &mut message, &tag)?;
    assert_eq!(&message, b"attack at dawn");
    // A message that is refused comes back as it was given.
    let refused = aead.open(Nonce96([1; 12]), b"header", &mut message, &tag);
    assert_eq!(refused, Err(AeadError::TagMismatch));
    Ok(())
}
```

## Signing

```rust
use straumr_base::entropy::OsRng;
use straumr_crypto::ec::{EcdsaPrivateKey, CurveId};
use straumr_crypto::hash::Sha384;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = EcdsaPrivateKey::try_generate(CurveId::P384, &mut OsRng)?;
    let signature = key.sign::<Sha384>(b"message")?;
    key.public_key().verify::<Sha384>(b"message", &signature)?;

    let stored = key.to_pkcs8_pem();
    let read = PrivateKeyReadOptions::new().read_pem(&stored)?.key;
    assert!(matches!(read, AnyPrivateKey::Ecdsa(_)));
    Ok(())
}
```

Use `read_pem_as::<EcdsaPrivateKey>` or `read_der_as::<EcdsaPrivateKey>` when
you know the key type. The same readers support RSA, X25519 and ML-DSA.
`PrivateKeyReadOptions::authenticated(kdf::Password(bytes))` requires authenticated
encryption. The reader checks any embedded public key against the private
key and rejects inconsistent RSA CRT values.

Generating RSA keys (`RsaPrivateKey::try_generate`) is slow in unoptimized
builds. If your tests generate keys, set `opt-level = 2` under
`[profile.dev.package.straumr-crypto]`.

## Features

| Feature | Default | Purpose |
| --- | --- | --- |
| `legacy-digests` | no | MD4 and MD5 in `hash::legacy`, for legacy protocol interoperability. |

## Platforms

The kernels for a CPU's own instructions are chosen at run time, and a portable
one stands behind each. [CPU.md](CPU.md) says what is chosen when, which sizes of
RSA keys are taken, and what is done to keep secrets out of the timing.

`straumr_base::entropy::OsRng` asks the operating system through
[`getrandom`](https://docs.rs/getrandom). `wasm32-unknown-unknown` has none, so
there the application has to choose a
[backend](https://docs.rs/getrandom/latest/getrandom/#webassembly-support) of that
crate, or nothing compiles. The documentation of `OsRng` says what else a program
has to know about its system.

## License

Dual-licensed under MIT or Apache-2.0, at your option. See [NOTICE](NOTICE) and
`LICENSES/` for what was adapted from purecrypto, BearSSL, PuTTY and the Valgrind
headers, and for the test vectors of Wycheproof and NIST.
