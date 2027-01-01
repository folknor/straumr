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
