#!/bin/sh
# Wrote the client identity beside it, once, with OpenSSL: a P-256 root and a
# leaf for client authentication, which the leaves in devtools/bench/fixtures/tls
# are not good for. The benches bind the files; running this again makes other
# keys, and no run on them pairs with an earlier one.
set -eu
cd "$(dirname "$0")"
root_key=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256)
from=20200101000000Z
until=21000101000000Z
printf '%s\n' "$root_key" | openssl req -x509 -new -key /dev/stdin -sha256 \
    -subj "/CN=bench tls client root" -not_before "$from" -not_after "$until" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -outform DER -out root.der
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER -out leaf-key.p8
printf '%s\n' "$root_key" | openssl req -x509 -new -key leaf-key.p8 -CA root.der \
    -CAkey /dev/stdin -sha256 -subj "/CN=bench client" -not_before "$from" -not_after "$until" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=clientAuth" -outform DER -out leaf.der
