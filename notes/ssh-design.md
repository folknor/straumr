# SSH work remaining

When a server with an `ssh-mldsa87-p384` key is available, expose the
ML-DSA context in straumr-crypto and implement the composite signature
with P-384. Require foreign fixtures and a successful interop run before
offering the scheme. Keep Ed25519 and P-256 out of composites too.
