#!/bin/sh
# Wrote the client certificates beside it, once, with OpenSSL (3.5 or later, for
# ML-DSA). Each is for client authentication, which the leaves in
# devtools/bench/fixtures/tls are not good for, has the key of the server leaf of
# the same kind, and is signed by a root of its own whose key is not kept. The
# benches bind the files; running this again makes others, and no run on them
# pairs with an earlier one.
set -eu
cd "$(dirname "$0")"
keys=../../../devtools/bench/fixtures/tls
from=20200101000000Z
until=21000101000000Z

make() {
    kind=$1 digest=$2
    shift 2
    mkdir -p "$kind"
    root_key=$(openssl genpkey "$@")
    printf '%s\n' "$root_key" | openssl req -x509 -new -key /dev/stdin $digest \
        -subj "/CN=bench client root" -not_before "$from" -not_after "$until" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -outform DER -out "$kind/root.der"
    printf '%s\n' "$root_key" | openssl req -x509 -new -key "$keys/$kind/leaf-key.p8" \
        -CA "$kind/root.der" -CAkey /dev/stdin $digest -subj "/CN=bench client" \
        -not_before "$from" -not_after "$until" \
        -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
        -addext "extendedKeyUsage=clientAuth" -outform DER -out "$kind/leaf.der"
}

make ecdsa-p256 -sha256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
make ecdsa-p384 -sha384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384
make rsa2048 -sha256 -algorithm RSA -pkeyopt rsa_keygen_bits:2048
make rsa3072 -sha256 -algorithm RSA -pkeyopt rsa_keygen_bits:3072
make mldsa65 "" -algorithm ML-DSA-65
