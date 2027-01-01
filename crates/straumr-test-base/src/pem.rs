//! Shared PEM keys and the test machine bundle. See testdata/README.md.

pub const RSA_2048: &str = include_str!("../testdata/rsa2048_test_a.pem");
pub const RSA_2048_B: &str = include_str!("../testdata/rsa2048_test_b.pem");
pub const RSA_512: &str = include_str!("../testdata/rsa512_selfsigned_key.pem");
pub const RSA_COMPOSITE_FACTOR: &str = include_str!("../testdata/rsa2048_composite_factor.pem");
pub const P256_ENCRYPTED: &str = include_str!("../testdata/p256_pkcs8_openssl_default.pem");

pub const TEST_ROOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/ed25519_refusal_root.pem"
);
pub const ROOT_PEM: &str = include_str!("../testdata/ed25519_refusal_root.pem");
