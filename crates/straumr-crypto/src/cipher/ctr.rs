use super::aes::{Aes256, AesKey};
use straumr_base::wipe::Zeroizing;

/// XOR one complete OpenSSH key file section with AES-256-CTR.
/// The entire 128-bit counter increments big-endian modulo 2¹²⁸.
/// This provides no authentication. Never reuse a counter block under
/// the same key, including across calls.
pub fn aes256_ctr(key: &Zeroizing<[u8; 32]>, iv: &[u8; 16], bytes: &mut [u8]) {
    let aes = AesKey::from(Aes256::new(key));
    let mut counter = Zeroizing::new(u128::from_be_bytes(*iv));
    let mut block = Zeroizing::new([0; 16]);
    for chunk in bytes.chunks_mut(16) {
        *block = counter.to_be_bytes();
        aes.encrypt_block(&mut block);
        for (byte, mask) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= mask;
        }
        *counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nist_sp800_38a_f5_5_including_partial_tail() {
        use straumr_test_base::from_hex;
        let key = Zeroizing::new(from_hex(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        ));
        let iv = from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let plain =
            from_hex::<32>("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let cipher =
            from_hex::<32>("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5");
        for n in 0..=32 {
            let mut data = plain;
            aes256_ctr(&key, &iv, &mut data[..n]);
            assert_eq!(data[..n], cipher[..n]);
            assert_eq!(data[n..], plain[n..]);
        }
    }
}
