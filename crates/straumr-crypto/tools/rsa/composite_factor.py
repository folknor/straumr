"""Makes straumr-test-base/testdata/rsa2048_composite_factor.pem, an RSA key that signs nothing.

Its "p" is the product of two primes. The exponents are right modulo p - 1 and
q - 1, which is all that a reader of PKCS#1 can check without a primality test,
but the private operation needs them right modulo the order of each real factor.
"""

import argparse
import base64
import hashlib
from pathlib import Path
import sys

PEM = Path(__file__).resolve().parents[3] / "straumr-test-base/testdata/rsa2048_composite_factor.pem"
E = 65537


def stream(label, size):
    """`size` octets that depend on `label` alone."""
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"{label} {counter}".encode()).digest()
        counter += 1
    return out[:size]


def is_prime(n):
    """Miller-Rabin with fixed bases, for numbers nobody chose."""
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]
    if any(n % p == 0 for p in small):
        return n in small
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for base in small:
        x = pow(base, odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(label, bits):
    """The first suitable prime at or above the number `label` gives."""
    n = int.from_bytes(stream(label, bits // 8), "big")
    # The two highest bits, so that a product has twice the length.
    n |= 3 << (bits - 2) | 1
    while not is_prime(n) or (n - 1) % E == 0:
        n += 2
    assert n.bit_length() == bits
    return n


def tlv(tag, body):
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def integer(n):
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    check = parser.parse_args().check

    factors = prime("composite factor, first", 512), prime("composite factor, second", 512)
    p, q = factors[0] * factors[1], prime("composite factor, other", 1024)
    phi = (p - 1) * (q - 1)
    d = pow(E, -1, phi)
    # What makes the key useless: d is wrong for both factors of p.
    assert all(E * d % (factor - 1) != 1 for factor in factors)
    body = [0, p * q, E, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)]
    der = tlv(0x30, b"".join(integer(n) for n in body))

    text = base64.b64encode(der).decode()
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    pem = "\n".join(
        ["-----BEGIN RSA PRIVATE KEY-----", *lines, "-----END RSA PRIVATE KEY-----", ""]
    ).encode()
    if not check:
        PEM.write_bytes(pem)
    elif not PEM.is_file() or PEM.read_bytes() != pem:
        sys.exit(f"missing or different {PEM}")


if __name__ == "__main__":
    main()
