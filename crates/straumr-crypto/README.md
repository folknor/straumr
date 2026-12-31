# straumr-crypto

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Pure-Rust cryptography of the straumr networking stack, with no C and no
assembly files. `straumr-tls` builds TLS and X.509 on it, and it can be used
alone.

It says what a key can do: read it, write it, sign, verify and agree on a
secret. What is allowed, and whom to trust, is for the caller to decide.
Versions, cipher suites, signature policies and certificates are in
[`straumr-tls`](https://github.com/folknor/straumr/blob/main/crates/straumr-tls/README.md).

See
[Security](https://github.com/folknor/straumr/blob/main/docs/security.md) for
what is tested and what is not.

## Moving away from elliptic curves

On 2026-12-30 ODNI, ONCD, NSA, CISA and NIST urged rapid migration off prime-field
curves other than P-384 and P-521. NIST deprecates P-256 and Ed25519 now and
disallows new protection with them after 2027-12-31. We read its rules as
already excluding plain X25519 while allowing it alongside ML-KEM. P-384 is
an interim choice. NIST deprecates it after 2028-12-31 and plans a general
ban on quantum-vulnerable public-key algorithms after 2032-12-31.

Straumr's public TLS client and server prefer X25519MLKEM768, then
SecP384r1MLKEM1024, then P-384. The client sends the larger hybrid share
only on retry by default. Only the client also offers plain X25519 and P-256.
Calling `ClientPolicy::public().no_256_bit_key_exchange()` removes both and
costs access to github.com, ghcr.io and directory.peppol.eu in our
2026-12-31 tests. All three refused both hybrids and P-384 together.

Without a hybrid, a later break of the curve could expose recorded traffic.
Use `hybrid_only()` to require ML-KEM. This leaves signatures unchanged.
Both public profiles still allow P-256 signatures. Private authentication
defaults to P-384. Choose ML-DSA for new private trust anchors needed beyond
2028. See [transition dates and primary sources](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md).

## What is here

| Module | Contents |
| --- | --- |
| `cipher` | `Aead`: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with a 96-bit nonce and a detached tag |
| `hash` | SHA-1, SHA-2, SHA-3 and SHAKE, HMAC, and `with_digest!` for a digest known only at run time |
| `kdf` | HKDF and PBKDF2 |
| `rng` | `OsRng`, entropy-backed `SecureDrbg`, deterministic `HmacDrbg`, and `EntropySource` for a source of your own |
| `ec` | ECDSA and ECDH over P-256, P-384 and P-521, and X25519 |
| `rsa` | PKCS#1 v1.5 and PSS signatures, key generation, and the sizes a caller accepts |
| `mlkem`, `mldsa` | ML-KEM-768 and ML-KEM-1024, and the three sets of ML-DSA |
| `signature` | `SignatureAlgorithm`, its identifier in certificates, and signing and verifying with a key that fits it |
| `keys` | `PrivateKeyReadOptions` and `AnyPrivateKey` for PKCS#8, encrypted or not, and for the SEC 1 and PKCS#1 keys of a PEM file, and `AnyPublicKey` for `SubjectPublicKeyInfo` |
| `jose` | `Ps256Signer` and `Ps256Verifier`: PS256 for JOSE |
| `der` | Strict DER and PEM primitives |
| `algorithm_oid` | The object identifiers of algorithms, kinds of key, curves and digests |
| `ct` | Constant-time comparison and selection |
| `bignum` | The numbers in an RSA key, `BoxedUint` for the public and `SecretInt` for the private ones, without arithmetic |
| `telemetry` | The events that this crate reports to diagnostics |

At the root are `Zeroizing` and the traits behind it, which wipe a value when it
is dropped, and `Choice`, a truth value that is not branched on. An exported
private key is a `SecretBytes` or a `SecretPem`. Both wipe themselves too, and can
be read and written to a file but not changed.

## Sealing a message

```rust
use straumr_crypto::cipher::{Aead, AeadAlgorithm, AeadError, Nonce96};
use straumr_crypto::rng::{OsRng, RngCore, RngError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = AeadAlgorithm::Aes256Gcm.derive_key(|out| OsRng.try_fill_bytes(out))?;
    let aead = Aead::new(&key);

    let mut message = *b"attack at dawn";
    // Never seal two messages with one nonce under one key.
    let tag = aead.seal(Nonce96([0; 12]), b"header", &mut message)?;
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
use straumr_crypto::ec::{EcdsaPrivateKey, CurveId};
use straumr_crypto::hash::Sha384;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_crypto::rng::OsRng;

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
`PrivateKeyReadOptions::authenticated(password)` requires authenticated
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

`OsRng` asks the operating system through
[`getrandom`](https://docs.rs/getrandom). `wasm32-unknown-unknown` has none, so
there the application has to choose a
[backend](https://docs.rs/getrandom/latest/getrandom/#webassembly-support) of that
crate, or nothing compiles. The documentation of `OsRng` says what else a program
has to know about its system.

## License

Dual-licensed under MIT or Apache-2.0, at your option. See [NOTICE](NOTICE) and
`LICENSES/` for what was adapted from purecrypto, BearSSL, PuTTY and the Valgrind
headers, and for the test vectors of Wycheproof and NIST.
