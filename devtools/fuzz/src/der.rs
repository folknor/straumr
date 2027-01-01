//! DER by itself, without an object that it stands for.

use straumr_crypto::der::{self, Oid, OidBuf, Reader};
use straumr_fuzz_engine::{Marks, Seed, Target};

/// Numbers and contents are two views of one identifier.
fn identifier(body: &[u8], marks: &mut Marks) {
    let Ok(oid) = Oid::from_body(body) else {
        return;
    };
    drop(oid.to_string());
    if let Some(arcs) = oid.arcs() {
        assert_eq!(OidBuf::from_arcs(&arcs).expect("they were read"), oid);
        marks.reached("identifier");
    }
}

/// Walks every element, into constructed ones, as deep as DER nests.
fn der_walk(data: &[u8], marks: &mut Marks) {
    let mut pending = vec![Reader::new(data)];
    while let Some(mut r) = pending.pop() {
        straumr_fuzz_engine::turn();
        while !r.is_empty() {
            straumr_fuzz_engine::turn();
            // The typed readers take the tag and length too. Compare how much
            // they consume with the generic reader, even with siblings after.
            let mut typed = r.clone();
            let Ok((tag, body)) = r.read_element().map(straumr_crypto::der::DerElement::parts)
            else {
                break;
            };
            match tag {
                der::tag::INTEGER => {
                    assert_eq!(typed.read_integer_body(), Ok(body));
                    assert_eq!(typed.remaining().len(), r.remaining().len());
                    marks.reached("integer");
                }
                der::tag::BOOLEAN => {
                    let expected = match body {
                        [0] => Ok(false),
                        [0xff] => Ok(true),
                        _ => Err(der::Error::At {
                            position: typed.position(),
                            expected: Some(der::tag::BOOLEAN),
                            fault: der::Fault::Boolean,
                        }),
                    };
                    assert_eq!(typed.read_boolean(), expected);
                    if let Ok(value) = expected {
                        assert_eq!(typed.remaining().len(), r.remaining().len());
                        marks.reached(if value { "true" } else { "false" });
                    }
                }
                der::tag::OID => identifier(body, marks),
                _ if tag & 0x20 != 0 => pending.push(Reader::new(body)),
                _ => {}
            }
        }
    }
    if let Ok(contents) = Reader::only_sequence(data) {
        assert_eq!(der::encode_sequence(contents.remaining()), data);
        marks.reached("whole");
    }
}

pub const WORDS: &[&[u8]] = &[
    b"\x30\x80",
    b"\x30\x81\xff",
    b"\x30\x82\x01\x00",
    b"\x02\x01\x00",
    b"\x06\x03\x55\x1d\x11",
    b"\x04\x00",
    b"\x03\x01\x00",
    b"\x05\x00",
    b"\xa0\x03",
    b"\x17\x0d",
    b"\x18\x0f",
    b"\x0c\x00",
    b"\x13\x00",
    b"\x01\x01\xff",
];

pub const TARGETS: &[Target] = &[Target {
    name: "der",
    run: der_walk,
    words: WORDS,
    seeds: || {
        let der = b"\x30\x0b\x02\x01\x05\x01\x01\xff\x06\x03\x55\x1d\x11";
        let mut deep = der::encode_boolean(false);
        for _ in 0..65 {
            deep = der::encode_sequence(&deep);
        }
        vec![
            Seed::new("sequence", der, &["whole", "integer", "true", "identifier"]),
            Seed::new("nested", deep, &["whole", "false"]),
            Seed::new("noncanonical boolean", [1, 1, 1], &[]),
        ]
    },
    mutate: None,
}];
