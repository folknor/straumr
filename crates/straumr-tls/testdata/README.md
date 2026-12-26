# TLS test inputs

The vectors of the cryptography, and the RSA keys that its tests use as well, are in
crates/straumr-crypto/testdata.

SHA256SUMS records every file here except itself. Review changes against the
sources before refreshing it from this directory with GNU coreutils.

    find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS

For rfc8448_*.hex transcribe the matching ClientHello, ServerHello and encrypted
server flight payload and record from RFC 8448 section 3 as hexadecimal octets.

## OpenSSL fixtures

These commands describe equivalent specimens. Random keys, salts, serials,
and issuance dates change bytes. Keep the original files for byte comparisons.
Run in a separate working directory with OpenSSL 3.6. rsa512_selfsigned_key.pem, which
is made here, and rsa2048_test_a.pem, which is read, are in crates/straumr-crypto/testdata.

    openssl genrsa -traditional -out rsa1024_test_a.pem 1024
    openssl genrsa -traditional -out rsa1024_test_b.pem 1024
    openssl req -x509 -newkey rsa:512 -nodes -sha256 -not_before 20261029121219Z -not_after 20461024121219Z -subj /CN=tls.example -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:tls.example -addext extendedKeyUsage=serverAuth,clientAuth -keyout rsa512_selfsigned_key.pem -out rsa512_selfsigned_cert.pem
    openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_pss_keygen_md:sha384 -pkeyopt rsa_pss_keygen_mgf1_md:sha384 -pkeyopt rsa_pss_keygen_saltlen:48 -out restricted.key
    openssl req -x509 -key restricted.key -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=PSS -sha384 -sigopt rsa_pss_saltlen:48 -out rsa_pss_pss_sha384_openssl.pem
    openssl req -x509 -key rsa2048_test_a.pem -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=RSA -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -out rsa_pss_sha384_openssl.pem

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
