# Test inputs of the cryptography

The shared PEM keys and params-prime256v1.der described below live in
crates/straumr-test-base/testdata.
The generation commands here still describe their provenance.

SHA256SUMS records every file here except itself. Review changes against the
sources before refreshing it from this directory with GNU coreutils.

    find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS

Run these from the crate root with clean checkouts at the commits in upstream.json.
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

rsa2048_composite_factor.pem is a private key whose "p" is the product of two
primes. A reader takes it, since it does not test for primes, and the key signs
nothing. The script makes the same key every time.

    python3 -IB tools/rsa/composite_factor.py --check

## OpenSSL fixtures

These commands describe equivalent specimens. Random keys and salts change
bytes. Keep the original files for byte comparisons.
Run in a separate working directory with OpenSSL 3.6. Replace CURVE with the
part between params- and .der for each ec-explicit/params-*.der.

    openssl ecparam -name CURVE -param_enc explicit -outform DER -out params-CURVE.der
    openssl ecparam -name prime256v1 -param_enc explicit -genkey -noout -out key-prime256v1-explicit.pem
    openssl ecparam -name prime256v1 -genkey -noout -out p256.key
    openssl pkcs8 -topk8 -in p256.key -passout pass:swordfish -out p256_pkcs8_openssl_default.pem
    openssl genrsa -traditional -out rsa2048_test_a.pem 2048
    openssl genrsa -traditional -out rsa2048_test_b.pem 2048

rsa512_selfsigned_key.pem comes from the command that makes its certificate, in the README
beside that: crates/straumr-pki/testdata/README.md. Replace the two together.

For mlkem768_openssl_ct.hex use the ML-KEM-768 public key derived from
two all-zero 32-byte seeds in the interop test, exported as public.pem.
Replace the matching shared secret and tampered ciphertext expectations
in src/mlkem/tests.rs together when regenerating.

    openssl pkeyutl -encap -pubin -inkey public.pem -out ct -secret secret
    od -An -v -tx1 ct | tr -d ' \n' > mlkem768_openssl_ct.hex
