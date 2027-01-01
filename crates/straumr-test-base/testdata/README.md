# Shared PEM fixtures

The OpenSSL commands and the deterministic composite key generator are documented in
[the crypto inventory](../../straumr-crypto/testdata/README.md).
Replace the 512-bit RSA key with its [PKI certificate](../../straumr-pki/testdata/README.md).
The test machine uses the [TLS refusal root](../../straumr-tls/testdata/README.md).
Keep it with its matching chain when replacing fixtures. SHA256SUMS pins every file here except itself.
