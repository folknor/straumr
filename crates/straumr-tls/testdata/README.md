# TLS test inputs

The cryptographic vectors are in crates/straumr-crypto/testdata. Shared RSA keys,
rfc8448_client_hello.hex and ed25519_refusal_root.pem are in crates/straumr-test-base/testdata.

SHA256SUMS records every file here except itself. Review changes against the
sources before refreshing it from this directory with GNU coreutils.

    find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS

For rfc8448_*.hex transcribe the matching ClientHello, ServerHello and encrypted
server flight payload and record from RFC 8448 section 3 as hexadecimal octets.

## OpenSSL fixtures

These commands describe equivalent specimens. Random keys, salts, serials,
and issuance dates change bytes. Keep the original files for byte comparisons.

    openssl genrsa -traditional -out rsa1024_test_a.pem 1024
    openssl genrsa -traditional -out rsa1024_test_b.pem 1024

For ed25519_*.pem the two chains isolate the leaf and intermediate refusal.
Preserve the verification time in the authentication test when replacing them.

    openssl ecparam -name prime256v1 -genkey -noout -out p256.key
    openssl genpkey -algorithm ED25519 -out ed.key
    openssl req -x509 -key p256.key -subj '/CN=Ed25519 refusal root' -addext basicConstraints=critical,CA:TRUE -not_before 20240101000000Z -not_after 20450101000000Z -out ed25519_refusal_root.pem
    echo 'basicConstraints=critical,CA:TRUE' > ca.ext
    echo 'subjectAltName=DNS:loopback.example' > leaf.ext
    openssl req -new -key ed.key -subj '/CN=Ed25519 refusal intermediate' -out ca.csr
    openssl req -new -key ed.key -subj /CN=loopback.example -out ed.csr
    openssl req -new -key p256.key -subj /CN=loopback.example -out ec.csr
    issue() {
        openssl x509 -req -in "$1.csr" -CA "ed25519_$2.pem" -CAkey "$3.key" -extfile "$4.ext" -not_before 20240101000000Z -not_after 20450101000000Z -out "ed25519_$5.pem"
    }
    issue ca refusal_root p256 ca intermediate
    issue ed refusal_root p256 leaf leaf
    issue ec intermediate ed leaf issued_leaf

## Chain stapling

The successful TLS 1.3 handshake in staples.wire came from OpenSSL 4.0.3.
The client, test chain and OCSP inputs are in straumr-test-tls::staples.
To capture a new specimen run this from the repository root with a new path.

    brokkr run straumr-live -- record tls.openssl_staples_for_the_whole_chain staples.new

Review the arguments and traffic before replacing the file. The same command
also requires the live client to reject a revoked leaf and a revoked issuer.
