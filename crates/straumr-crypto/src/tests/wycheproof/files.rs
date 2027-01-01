//! Each registered file gets a constructor used by its suite. The inventory
//! enumerates names independently, so it cannot keep an unused constructor alive.
#![deny(dead_code)]

#[derive(Clone, Copy)]
pub(super) struct File(&'static str);

impl File {
    pub(super) fn name(self) -> &'static str {
        self.0
    }
}

// A suite imports only its own constructors. Removing a suite leaves dead
// constructors, and removing the registration too leaves uncovered data.
macro_rules! suites {
    ($($suite:ident { $($name:ident,)+ })+) => {
        pub(super) const ALL: &[(&str, &[&str])] = &[
            $((stringify!($suite), &[$(stringify!($name)),+])),+
        ];
        $(
            pub(super) mod $suite {
                $(
                    pub(in super::super) fn $name() -> super::File {
                        super::File(stringify!($name))
                    }
                )+
            }
        )+
    };
}

suites! {
    aead {
        aes_gcm,
        chacha20_poly1305,
    }
    ec_agree {
        ec_prime_order_curves,
        ecdh_secp256r1,
        ecdh_secp256r1_ecpoint,
        ecdh_secp384r1,
        ecdh_secp384r1_ecpoint,
        ecdh_secp521r1,
        ecdh_secp521r1_ecpoint,
        x25519,
        x25519_asn,
    }
    ecdsa {
        ecdsa_secp256r1_sha256,
        ecdsa_secp256r1_sha512,
        ecdsa_secp384r1_sha256,
        ecdsa_secp384r1_sha384,
        ecdsa_secp384r1_sha512,
        ecdsa_secp521r1_sha512,
    }
    mac_kdf {
        aes_cbc_pkcs5,
        hkdf_sha1,
        hkdf_sha256,
        hkdf_sha384,
        hkdf_sha512,
        hmac_sha1,
        hmac_sha256,
        hmac_sha384,
        hmac_sha3_256,
        hmac_sha3_512,
        hmac_sha512,
        pbes2_hmacsha1_aes_128,
        pbes2_hmacsha1_aes_256,
        pbes2_hmacsha256_aes_128,
        pbes2_hmacsha256_aes_256,
        pbes2_hmacsha384_aes_128,
        pbes2_hmacsha384_aes_256,
        pbes2_hmacsha512_aes_128,
        pbes2_hmacsha512_aes_256,
        pbkdf2_hmacsha1,
        pbkdf2_hmacsha256,
        pbkdf2_hmacsha384,
        pbkdf2_hmacsha512,
    }
    pq {
        mlkem_1024,
        mlkem_1024_encaps,
        mlkem_1024_keygen_seed,
        mlkem_1024_semi_expanded_decaps,
        mlkem_768,
        mlkem_768_encaps,
        mlkem_768_keygen_seed,
        mlkem_768_semi_expanded_decaps,
    }
    rsa {
        rsa_pkcs1_1024_sig_gen,
        rsa_pkcs1_1536_sig_gen,
        rsa_pkcs1_2048_sig_gen,
        rsa_pkcs1_3072_sig_gen,
        rsa_pkcs1_4096_sig_gen,
        rsa_pss_2048_sha1_mgf1_20,
        rsa_pss_2048_sha1_mgf1_20_params,
        rsa_pss_2048_sha256_mgf1_0,
        rsa_pss_2048_sha256_mgf1_0_params,
        rsa_pss_2048_sha256_mgf1_32,
        rsa_pss_2048_sha256_mgf1_32_params,
        rsa_pss_2048_sha256_mgf1sha1_20,
        rsa_pss_2048_sha384_mgf1_48,
        rsa_pss_2048_sha512_mgf1sha256_32_params,
        rsa_pss_3072_sha256_mgf1_32,
        rsa_pss_3072_sha256_mgf1_32_params,
        rsa_pss_4096_sha256_mgf1_32,
        rsa_pss_4096_sha384_mgf1_48,
        rsa_pss_4096_sha512_mgf1_32,
        rsa_pss_4096_sha512_mgf1_32_params,
        rsa_pss_4096_sha512_mgf1_64,
        rsa_pss_4096_sha512_mgf1_64_params,
        rsa_pss_misc,
        rsa_pss_misc_params,
        rsa_signature_2048_sha256,
        rsa_signature_2048_sha384,
        rsa_signature_2048_sha512,
        rsa_signature_3072_sha256,
        rsa_signature_3072_sha384,
        rsa_signature_3072_sha512,
        rsa_signature_4096_sha256,
        rsa_signature_4096_sha384,
        rsa_signature_4096_sha512,
        rsa_signature_8192_sha256,
        rsa_signature_8192_sha384,
        rsa_signature_8192_sha512,
    }
}
