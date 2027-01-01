//! Shared PEM test keys. The crypto crate owns the files and their provenance.

pub const RSA_2048: &str = include_str!("../../straumr-crypto/testdata/rsa2048_test_a.pem");
pub const RSA_2048_B: &str = include_str!("../../straumr-crypto/testdata/rsa2048_test_b.pem");
pub const RSA_512: &str = include_str!("../../straumr-crypto/testdata/rsa512_selfsigned_key.pem");
pub const RSA_COMPOSITE_FACTOR: &str =
    include_str!("../../straumr-crypto/testdata/rsa2048_composite_factor.pem");
pub const P256_ENCRYPTED: &str =
    include_str!("../../straumr-crypto/testdata/p256_pkcs8_openssl_default.pem");
