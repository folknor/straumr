# Shared test inputs

The OpenSSL commands and the deterministic composite key generator are documented in
[the crypto inventory](../../straumr-crypto/testdata/README.md).
Replace the 512-bit RSA key and its certificate together using the [PKI commands](../../straumr-pki/testdata/README.md).
The same crypto inventory gives the explicit parameters command for params-prime256v1.der.
The file rfc8448_client_hello.hex holds the ClientHello from RFC 8448 section 3.
The test machine uses the [TLS refusal root](../../straumr-tls/testdata/README.md).
Keep it with its matching chain when replacing fixtures. SHA256SUMS pins every file here except itself.
