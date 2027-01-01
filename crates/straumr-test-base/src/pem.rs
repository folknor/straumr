//! Shared keys, certificates and protocol inputs. See testdata/README.md.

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
pub const EXPLICIT_P256: &[u8] = include_bytes!("../testdata/params-prime256v1.der");
pub const RFC8448_CLIENT_HELLO: &str = include_str!("../testdata/rfc8448_client_hello.hex");
pub const RSA_512_CERT: &str = include_str!("../testdata/rsa512_selfsigned_cert.pem");

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise the exported bytes. A repeated constant or an unexposed input
    /// changes this multiset even if all the files on disk are correctly pinned.
    #[test]
    fn shared_inputs_match_the_inventory() {
        let mut exported = [
            RSA_2048.as_bytes(),
            RSA_2048_B.as_bytes(),
            RSA_512.as_bytes(),
            RSA_COMPOSITE_FACTOR.as_bytes(),
            P256_ENCRYPTED.as_bytes(),
            ROOT_PEM.as_bytes(),
            EXPLICIT_P256,
            RFC8448_CLIENT_HELLO.as_bytes(),
            RSA_512_CERT.as_bytes(),
        ];
        let root = std::path::Path::new(TEST_ROOT);
        assert_eq!(std::fs::read(root).unwrap(), ROOT_PEM.as_bytes());
        let mut pinned: Vec<_> = include_str!("../testdata/SHA256SUMS")
            .lines()
            .map(|line| line.split_whitespace().nth(1).unwrap())
            .filter(|name| *name != "README.md")
            .map(|name| std::fs::read(root.parent().unwrap().join(name)).unwrap())
            .collect();
        exported.sort_unstable();
        pinned.sort_unstable();
        assert_eq!(exported.as_slice(), pinned.as_slice());
    }
}
