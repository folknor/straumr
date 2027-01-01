# OpenSSH key file fixtures

Disposable test keys generated locally with OpenSSH 10.6p2. Never use these
keys or the one-round derivation outside tests. The tests pin the public
fingerprints from ssh-keygen. The protected copy has the same scalar as p384.

```sh
ssh-keygen -t ecdsa -b 384 -N '' -C SECRET-COMMENT -f p384
cp p384 protected
ssh-keygen -p -a 1 -P '' -N SECRET-PASS -f protected
ssh-keygen -t rsa -b 3072 -N '' -C SECRET-COMMENT -f rsa
ssh-keygen -lf p384.pub
ssh-keygen -lf rsa.pub
```

## Hybrid exchange

See NOTICE for sources. Each .bin holds nine SSH strings in order, V_C,
V_S, I_C, I_S, K_S, Q_C, Q_S, K and H. Each .coins holds the corresponding
64 bytes of ML-KEM randomness followed by 32 bytes for X25519. For the
OpenSSH vector these are the first 96 bytes of ChaCha20 with key byte
0x43 repeated 32 times, zero nonce and counter zero. Neither host key is
accepted by the client. These vectors exercise the method in isolation.
