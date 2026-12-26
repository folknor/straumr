# TLS test inputs

SHA256SUMS records every file here except itself. Review changes against the
sources before refreshing it from this directory with GNU coreutils.

    find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS

Run these from the crate root with clean checkouts at the commits in NOTICE.
Omit --check to replace the outputs and prune retired suites. A check that finds
no difference prints nothing.

    python3 -IB tools/wycheproof/convert.py /path/to/wycheproof --check
    python3 -IB tools/mldsa/convert.py /path/to/ACVP-Server /path/to/wycheproof --check

Each needs few of the upstream files, so a shallow and sparse checkout will do.
The repository ignores research/ at its root, which is a place for it. DIRS is
testvectors_v1 for wycheproof, and for ACVP-Server the three directories
gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204.

    git init CHECKOUT
    git -C CHECKOUT sparse-checkout set DIRS
    git -C CHECKOUT fetch --depth 1 --filter=blob:none URL COMMIT
    git -C CHECKOUT checkout --detach COMMIT

The first produces wycheproof/*.txt. The second checks mldsa/sources.sha256
against the upstream JSON and produces mldsa/full.bin and mldsa/sample.bin.
For mlkem*.kat copy the selections from the purecrypto revision in NOTICE.
For rfc8448_*.hex transcribe the matching ClientHello, ServerHello and encrypted
server flight payload and record from RFC 8448 section 3 as hexadecimal octets.

rsa2048_composite_factor.pem is a private key whose "p" is the product of two
primes. A reader takes it, since it does not test for primes, and the key signs
nothing. The script makes the same key every time.

    python3 -IB tools/rsa/composite_factor.py --check

## OpenSSL fixtures

These commands describe equivalent specimens. Random keys, salts, serials,
and issuance dates change bytes. Keep the original files for byte comparisons.
Run in a separate working directory with OpenSSL 3.6. Replace CURVE with the
part between params- and .der for each ec-explicit/params-*.der.

    openssl ecparam -name CURVE -param_enc explicit -outform DER -out params-CURVE.der
    openssl ecparam -name prime256v1 -param_enc explicit -genkey -noout -out key-prime256v1-explicit.pem
    openssl ecparam -name prime256v1 -genkey -noout -out p256.key
    openssl pkcs8 -topk8 -in p256.key -passout pass:swordfish -out p256_pkcs8_openssl_default.pem
    openssl genrsa -traditional -out rsa2048_test_a.pem 2048
    openssl genrsa -traditional -out rsa2048_test_b.pem 2048
    openssl genrsa -traditional -out rsa1024_test_a.pem 1024
    openssl genrsa -traditional -out rsa1024_test_b.pem 1024
    openssl req -x509 -newkey rsa:512 -nodes -sha256 -not_before 20261029121219Z -not_after 20461024121219Z -subj /CN=tls.example -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:tls.example -addext extendedKeyUsage=serverAuth,clientAuth -keyout rsa512_selfsigned_key.pem -out rsa512_selfsigned_cert.pem
    openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_pss_keygen_md:sha384 -pkeyopt rsa_pss_keygen_mgf1_md:sha384 -pkeyopt rsa_pss_keygen_saltlen:48 -out restricted.key
    openssl req -x509 -key restricted.key -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=PSS -sha384 -sigopt rsa_pss_saltlen:48 -out rsa_pss_pss_sha384_openssl.pem
    openssl req -x509 -key rsa2048_test_a.pem -not_before 20240101000000Z -not_after 20450101000000Z -subj /CN=RSA -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -out rsa_pss_sha384_openssl.pem

For ed25519_*.pem the two chains isolate the leaf and intermediate refusal.
Preserve the verification time in the authentication test when replacing them.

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

For mlkem768_openssl_ct.hex use the ML-KEM-768 public key derived from
two all-zero 32-byte seeds in the interop test, exported as public.pem.
Replace the matching shared secret and tampered ciphertext expectations
in src/mlkem/tests.rs together when regenerating.

    openssl pkeyutl -encap -pubin -inkey public.pem -out ct -secret secret
    od -An -v -tx1 ct | tr -d ' \n' > mlkem768_openssl_ct.hex
