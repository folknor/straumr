use super::*;
// Exercise the byte limits without constructing outsize slices.
#[test]
fn gcm_input_length_limits() {
    let aad = (1_u64 << 61) - 1;
    let payload = (1_u64 << 36) - 32;
    assert_eq!(
        Gcm::validate_lengths(aad, payload),
        Ok(LengthBlock(
            ((u128::from(aad) * 8) << 64) | (u128::from(payload) * 8)
        ))
    );
    assert_eq!(Gcm::validate_lengths(0, 0), Ok(LengthBlock(0)));
    for (a, p) in [(aad + 1, 0), (0, payload + 1), (u64::MAX, 0), (0, u64::MAX)] {
        let expected = if a > aad {
            AeadLengthError::AssociatedData(aad)
        } else {
            AeadLengthError::Payload(payload)
        };
        assert_eq!(Gcm::validate_lengths(a, p), Err(expected));
        let open = AeadError::from(expected);
        assert_eq!(
            core::error::Error::source(&open).unwrap().downcast_ref(),
            Some(&expected)
        );
    }
}

#[test]
fn counter_wrap_keeps_nonce_bytes() {
    let counter = GcmCounter(0x0123_4567_89ab_cdef_0123_4567_ffff_fffe);
    assert_eq!(counter.advance(0).0, counter.0);
    assert_eq!(counter.advance(1).0, counter.0 + 1);
    assert_eq!(
        counter.advance(3).0,
        0x0123_4567_89ab_cdef_0123_4567_0000_0001
    );
}

crate::cpu::observed::kernel_suite! {
    fn known_answers_at_every_level => vectors;
    "aarch64" {
        FUSED_ARM_CTR_GHASH_FUSED: ARMV8_CRYPTO;
        PMULL_ARM_GHASH_TABLE: ARMV8_CRYPTO;
        PMULL_ARM_GF_MUL: ARMV8_CRYPTO;
        PMULL_ARM_GHASH_BLOCKS: ARMV8_CRYPTO;
    }
}
/// The published answers at every capability level.
fn vectors() -> crate::cpu::observed::Coverage {
    crate::cpu::observed::at_every_level("gcm vectors", || {
        tc1_empty();
        tc2_one_block();
        tc3_multiblock();
        tc4_with_aad();
        tc5_iv_8_bytes();
        tc6_iv_60_bytes();
        tc15_tc16_aes256();
        decrypt_roundtrip_and_reject();
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        super::engines::fused_matches_two_pass();
    })
}

// McGrew & Viega GCM test vectors (AES-128).

#[test]
fn tc1_empty() {
    let g = gcm128("00000000000000000000000000000000");
    let nonce = from_hex::<12>("000000000000000000000000");
    let mut buf: [u8; 0] = [];
    let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
    assert_eq!(tag.0, from_hex::<16>("58e2fccefa7e3061367f1d57a4e7455a"));
}

#[test]
fn tc2_one_block() {
    let g = gcm128("00000000000000000000000000000000");
    let nonce = from_hex::<12>("000000000000000000000000");
    let mut buf = from_hex::<16>("00000000000000000000000000000000");
    let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
    assert_eq!(buf, from_hex::<16>("0388dace60b6a392f328c2b971b2fe78"));
    assert_eq!(tag.0, from_hex::<16>("ab6e47d42cec13bdf53a67b21257bddf"));
}

#[test]
fn tc3_multiblock() {
    let g = gcm128("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
    let mut buf = from_hex::<64>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    );
    let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
    assert_eq!(
        buf,
        from_hex::<64>(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("4d5c2af327cd64a62cf35abd2ba6fab4"));
}

#[test]
fn tc4_with_aad() {
    let g = gcm128("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
    let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let mut buf = from_hex::<60>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
    assert_eq!(
        buf,
        from_hex::<60>(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("5bc94fbc3221a5db94fae95ae7121a47"));
}

/// McGrew-Viega GCM spec Test Case 5: the same key/AAD/plaintext as TC4
/// with a 64-bit IV, so J0 goes through the GHASH derivation rather than
/// the `IV ‖ 0³¹ ‖ 1` shortcut.
#[test]
fn tc5_iv_8_bytes() {
    let g = gcm128("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex::<8>("cafebabefacedbad");
    let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = from_hex::<60>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let mut buf = plaintext;
    let tag = g
        .encrypt_with_variable_nonce(&nonce, &aad, &mut buf)
        .unwrap();
    assert_eq!(
        buf,
        from_hex::<60>(
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423\
             73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("3612d2e79e3b0785561be14aaca2fccb"));
    g.decrypt_with_variable_nonce(&nonce, &aad, &mut buf, &tag)
        .unwrap();
    assert_eq!(buf, plaintext);
}

/// McGrew-Viega GCM spec Test Case 6: a 480-bit IV - several full GHASH
/// blocks plus a partial one in the J0 derivation.
#[test]
fn tc6_iv_60_bytes() {
    let g = gcm128("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex::<60>(
        "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
         c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
    );
    let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = from_hex::<60>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let mut buf = plaintext;
    let tag = g
        .encrypt_with_variable_nonce(&nonce, &aad, &mut buf)
        .unwrap();
    assert_eq!(
        buf,
        from_hex::<60>(
            "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
             01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("619cc5aefffe0bfa462af43c1699d050"));
    g.decrypt_with_variable_nonce(&nonce, &aad, &mut buf, &tag)
        .unwrap();
    assert_eq!(buf, plaintext);
}

/// McGrew-Viega GCM spec Test Cases 15 and 16: AES-256 (the 14-round
/// schedule) with a 96-bit IV, without and with AAD.
#[test]
fn tc15_tc16_aes256() {
    let g = Gcm::new(crate::cipher::Aes256::new(
        &straumr_base::wipe::Zeroizing::new(from_hex::<32>(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        )),
    ));
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

    // TC15: 64-byte plaintext, no AAD.
    let plaintext = from_hex::<64>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    );
    let mut buf = plaintext;
    let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
    assert_eq!(
        buf,
        from_hex::<64>(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("b094dac5d93471bdec1a502270e3cc6c"));
    g.try_decrypt(Nonce96(nonce), &[], &mut buf, &tag).unwrap();
    assert_eq!(buf, plaintext);

    // TC16: 60-byte plaintext with 20 bytes of AAD.
    let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = from_hex::<60>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let mut buf = plaintext;
    let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
    assert_eq!(
        buf,
        from_hex::<60>(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        )
    );
    assert_eq!(tag.0, from_hex::<16>("76fc6ece0f4e1768cddf8853bb2d551b"));
    g.try_decrypt(Nonce96(nonce), &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, plaintext);
}

#[test]
fn decrypt_roundtrip_and_reject() {
    let g = gcm128("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
    let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = from_hex::<60>(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );

    let mut buf = plaintext;
    let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
    // Correct tag decrypts back to the plaintext.
    g.try_decrypt(Nonce96(nonce), &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, plaintext);

    // A corrupted tag is rejected, and the buffer is left as ciphertext.
    let mut ct = plaintext;
    let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut ct).unwrap();
    let ciphertext = ct;
    let mut bad_tag = tag;
    bad_tag.0[0] ^= 1;
    assert_eq!(
        g.try_decrypt(Nonce96(nonce), &aad, &mut ct, &bad_tag),
        Err(AeadError::TagMismatch)
    );
    assert_eq!(ct, ciphertext, "buffer must be unchanged on auth failure");

    // Tampered AAD is also rejected.
    let mut ct = ciphertext;
    let mut bad_aad = aad;
    bad_aad[0] ^= 1;
    assert_eq!(
        g.try_decrypt(Nonce96(nonce), &bad_aad, &mut ct, &tag),
        Err(AeadError::TagMismatch)
    );
}

/// The vector harness rejects an empty nonce without changing the buffer.
/// With a 96-bit nonce it agrees with the fixed-nonce API in both directions.
#[test]
fn variable_nonce_rejects_empty_and_matches_fixed_nonce() {
    let g = gcm128("00000000000000000000000000000000");
    let mut buf = *b"twelve bytes";
    assert_eq!(
        g.encrypt_with_variable_nonce(&[], b"", &mut buf)
            .unwrap_err(),
        VectorError::InvalidNonceLength
    );
    assert_eq!(&buf, b"twelve bytes", "buffer untouched on error");
    assert_eq!(
        g.decrypt_with_variable_nonce(&[], b"", &mut buf, &AeadTag([0; 16])),
        Err(VectorError::InvalidNonceLength)
    );
    assert_eq!(&buf, b"twelve bytes");

    let nonce = [7u8; 12];
    let mut a = *b"twelve bytes";
    let mut b = *b"twelve bytes";
    let tag_a = g.try_encrypt(Nonce96(nonce), b"aad", &mut a).unwrap();
    let tag_b = g
        .encrypt_with_variable_nonce(&nonce, b"aad", &mut b)
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(tag_a.0, tag_b.0);

    let ciphertext = a;
    let mut bad = tag_b;
    bad.0[3] ^= 1;
    assert_eq!(
        g.decrypt_with_variable_nonce(&nonce, b"aad", &mut a, &bad),
        Err(VectorError::Operation(AeadError::TagMismatch))
    );
    assert_eq!(a, ciphertext, "variable nonce restored ciphertext");
    assert_eq!(
        g.try_decrypt(Nonce96(nonce), b"aad", &mut b, &bad),
        Err(AeadError::TagMismatch)
    );
    assert_eq!(b, ciphertext, "fixed nonce restored ciphertext");
    assert_eq!(
        g.decrypt_with_variable_nonce(&nonce, b"aad", &mut a, &tag_a),
        Ok(())
    );
    assert_eq!(&a, b"twelve bytes");
    assert_eq!(
        g.try_decrypt(Nonce96(nonce), b"aad", &mut b, &tag_b),
        Ok(())
    );
    assert_eq!(&b, b"twelve bytes");
}
