# PKI test inputs

The certificate in rfc8448_certificate.hex is the 432-byte DER entry in the server flight of RFC 8448 section 3.

limbo-pin.json records the x509-limbo revision, its UTC commit time, the SHA-256
of limbo.json and the digest of the cases named by the ledger. To check a new
revision use the comparisons in docs/test-environment.md before updating the pin.

limbo-policy.txt records the expected direction and rationale for each policy
divergence from that corpus. Keep the case identifiers as published upstream.

## OpenSSL fixtures

These commands describe equivalent specimens. Random keys, salts, serials,
and issuance dates change bytes. Keep the original files for byte comparisons.
Run in a separate working directory with OpenSSL 3.6. rsa512_selfsigned_key.pem and
rsa512_selfsigned_cert.pem, which are made here, and rsa2048_test_a.pem, which is read, are in crates/straumr-test-base/testdata.

    openssl req -x509 -newkey rsa:512 -nodes -sha256 -not_before 20261029121219Z -not_after 20461024121219Z -subj /CN=tls.example -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:tls.example -addext extendedKeyUsage=serverAuth,clientAuth -keyout rsa512_selfsigned_key.pem -out rsa512_selfsigned_cert.pem
    openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_pss_keygen_md:sha384 -pkeyopt rsa_pss_keygen_mgf1_md:sha384 -pkeyopt rsa_pss_keygen_saltlen:48 -out restricted.key
    openssl req -x509 -key restricted.key -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=PSS -sha384 -sigopt rsa_pss_saltlen:48 -out rsa_pss_pss_sha384_openssl.pem
    openssl req -x509 -key rsa2048_test_a.pem -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=RSA -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -out rsa_pss_sha384_openssl.pem
