//! PEM and the Base64 in it.

use straumr_crypto::der;
use straumr_fuzz_engine::{Marks, Seed, Target};

use crate::text::text;

/// Base64 that decodes encodes back to something that decodes the same.
fn pem(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    if let Ok(body) = der::pem_decode(s, straumr_crypto::der::PemLabel::Certificate) {
        let again = der::pem_encode(straumr_crypto::der::PemLabel::Certificate, &body);
        assert_eq!(
            der::pem_decode(&again, straumr_crypto::der::PemLabel::Certificate).as_ref(),
            Ok(&body)
        );
        let mut blocks = der::pem_blocks(s).filter(|block| block.label() == Some("CERTIFICATE"));
        assert_eq!(blocks.next().map(|block| block.decode()), Some(Ok(body)));
        assert!(blocks.next().is_none());
        marks.reached("document");
    }
    if let Ok(bytes) = der::base64_decode(s)
        && !bytes.is_empty()
    {
        assert_eq!(
            der::base64_decode(&der::base64_encode(&bytes)).ok(),
            Some(bytes)
        );
        marks.reached("base64");
    }
}

const WORDS: &[&[u8]] = &[
    b"-----BEGIN CERTIFICATE-----\n",
    b"-----END CERTIFICATE-----\n",
    b"=",
    b"==",
    b"\r\n",
];

pub const TARGETS: &[Target] = &[Target {
    name: "pem",
    run: pem,
    words: WORDS,
    seeds: || {
        let document = b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
        vec![
            Seed::new("document", document, &["document"]),
            Seed::new("base64", b"MAA=", &["base64"]),
        ]
    },
    mutate: None,
}];
