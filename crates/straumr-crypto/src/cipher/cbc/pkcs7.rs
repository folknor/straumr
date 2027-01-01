use crate::ct::{ConstantTimeEq, ConstantTimeLess, declassify};

/// Returns the unpadded length of PKCS#7 data with 16-byte blocks.
///
/// The input length is public. For aligned, nonempty inputs the entire last
/// block is checked before releasing the verdict and, on success, the length.
/// The caller owns the buffer and handles rejection and wiping.
pub(in crate::cipher) fn pkcs7_unpad(buf: &[u8]) -> Option<usize> {
    let block_octets = u8::try_from(super::Cbc::BLOCK_LEN).ok()?;
    let block_size = usize::from(block_octets);
    let len = buf.len();
    if !super::valid_cbc_ciphertext_len(len) {
        return None;
    }

    let pad = buf[len - 1];
    let mut mismatch = 0;
    for (position, &byte) in (1..=block_octets).zip(buf[len - block_size..].iter().rev()) {
        mismatch |= position.ct_le(&pad).to_mask_u8() & (byte ^ pad);
    }

    let valid = 1.ct_le(&pad) & pad.ct_le(&block_octets) & mismatch.ct_eq(&0);
    valid
        .declassify()
        .then(|| len - usize::from(declassify(pad)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_every_padding_length_and_position() {
        assert_eq!(pkcs7_unpad(&[]), None);
        assert_eq!(pkcs7_unpad(&[1]), None);
        for pad in 0..=u8::MAX {
            let mut buf = [pad; 32];
            if (1..=16).contains(&pad) {
                let end = buf.len() - usize::from(pad);
                assert_eq!(pkcs7_unpad(&buf), Some(end));
                for index in 16..buf.len() - 1 {
                    buf[index] ^= 1;
                    assert_eq!(pkcs7_unpad(&buf), (index < end).then_some(end));
                    buf[index] ^= 1;
                }
            } else {
                assert_eq!(pkcs7_unpad(&buf), None);
            }
        }
    }
}
