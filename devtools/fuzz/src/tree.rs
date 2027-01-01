//! Changes to DER that leave it DER. The length of an element is in every element around it,
//! so a change of a byte or two is refused at the outermost one, and nobody behind that sees
//! it. Here the input is taken apart into elements, one of them is changed, and all of
//! it is written again with the lengths that it has then.

use straumr_crypto::{
    algorithm_oid,
    der::{Oid, Reader, encode_tlv, tag},
};
use straumr_fuzz_engine::{Rng, edit};
use straumr_pki::x509::oid;

/// Deeper than anything that is read here.
const DEPTH: u32 = 32;

#[derive(Clone)]
struct Element {
    tag: u8,
    body: Body,
}

#[derive(Clone)]
enum Body {
    Bytes(Vec<u8>),
    /// Elements, one after the other. An OCTET STRING has them too if it holds nothing else.
    Elements(Vec<Element>),
    /// The same in a BIT STRING, behind the octet that counts unused bits.
    Bits(Vec<Element>),
    /// No element at all but bytes that nothing can be made of. They are written as they are,
    /// without the tag.
    Unread(Vec<u8>),
}

impl Element {
    fn new(tag: u8, contents: &[u8], depth: u32) -> Self {
        let inner = || (depth < DEPTH).then(|| read(contents, depth + 1));
        let whole = |contents| {
            let elements = read(contents, depth + 1);
            let unread = |e: &Element| matches!(e.body, Body::Unread(_));
            (!elements.is_empty() && !elements.iter().any(unread)).then_some(elements)
        };
        let body = match (tag, contents) {
            (t, _) if t & 0x20 != 0 => inner().map(Body::Elements),
            (tag::OCTET_STRING, _) if depth < DEPTH => whole(contents).map(Body::Elements),
            (tag::BIT_STRING, [0, bits @ ..]) if depth < DEPTH => whole(bits).map(Body::Bits),
            _ => None,
        };
        let body = body.unwrap_or_else(|| Body::Bytes(contents.to_vec()));
        Self { tag, body }
    }

    fn inner(&mut self) -> Option<&mut Vec<Element>> {
        match &mut self.body {
            Body::Elements(inner) | Body::Bits(inner) => Some(inner),
            Body::Bytes(_) | Body::Unread(_) => None,
        }
    }

    /// Itself and all in it.
    fn count(&self) -> usize {
        match &self.body {
            Body::Elements(inner) | Body::Bits(inner) => {
                1 + inner.iter().map(Self::count).sum::<usize>()
            }
            Body::Bytes(_) | Body::Unread(_) => 1,
        }
    }

    fn write(&self) -> Vec<u8> {
        match &self.body {
            Body::Bytes(bytes) => {
                encode_tlv(straumr_crypto::der::tag::Tag::new(self.tag).unwrap(), bytes)
            }
            Body::Elements(inner) => encode_tlv(
                straumr_crypto::der::tag::Tag::new(self.tag).unwrap(),
                &write(inner),
            ),
            Body::Bits(inner) => encode_tlv(
                straumr_crypto::der::tag::Tag::new(self.tag).unwrap(),
                &[&[0], &write(inner)[..]].concat(),
            ),
            Body::Unread(bytes) => bytes.clone(),
        }
    }
}

fn read(der: &[u8], depth: u32) -> Vec<Element> {
    let mut elements = Vec::new();
    let mut rest = Reader::new(der);
    while !rest.is_empty() {
        straumr_fuzz_engine::turn();
        let here = rest.remaining();
        elements.push(
            match rest
                .read_element()
                .map(straumr_crypto::der::DerElement::parts)
            {
                Ok((tag, contents)) => Element::new(tag, contents, depth),
                Err(_) => {
                    rest = Reader::new(&[]);
                    Element {
                        tag: 0,
                        body: Body::Unread(here.to_vec()),
                    }
                }
            },
        );
    }
    elements
}

fn write(elements: &[Element]) -> Vec<u8> {
    elements.iter().flat_map(Element::write).collect()
}

/// The list that the element number `at` is in, counted from the outside in, and its place
/// there.
fn find(list: &mut Vec<Element>, mut at: usize) -> Option<(&mut Vec<Element>, usize)> {
    for i in 0..list.len() {
        if at == 0 {
            return Some((list, i));
        }
        let count = list[i].count();
        if at < count {
            return find(list[i].inner()?, at - 1);
        }
        at -= count;
    }
    None
}

/// Any of the elements, whatever it is in.
fn pick<'a>(list: &'a mut Vec<Element>, rng: &mut Rng) -> Option<(&'a mut Vec<Element>, usize)> {
    let count = list.iter().map(Element::count).sum();
    find(list, rng.below(count))
}

/// What there is a type for in what is read here.
const TAGS: &[u8] = &[
    tag::BOOLEAN,
    tag::INTEGER,
    tag::BIT_STRING,
    tag::OCTET_STRING,
    tag::NULL,
    tag::OID,
    tag::ENUMERATED,
    tag::UTF8_STRING,
    tag::PRINTABLE_STRING,
    tag::TELETEX_STRING,
    tag::IA5_STRING,
    tag::UTC_TIME,
    tag::GENERALIZED_TIME,
    tag::UNIVERSAL_STRING,
    tag::BMP_STRING,
    tag::SEQUENCE,
    tag::SET,
];

/// Identifiers that some reader acts on.
const IDENTIFIERS: &[Oid<'static>] = &[
    oid::BASIC_CONSTRAINTS,
    oid::KEY_USAGE,
    oid::EXT_KEY_USAGE,
    oid::SUBJECT_ALT_NAME,
    oid::SUBJECT_KEY_IDENTIFIER,
    oid::AUTHORITY_KEY_IDENTIFIER,
    oid::NAME_CONSTRAINTS,
    oid::CERTIFICATE_POLICIES,
    oid::ANY_POLICY,
    oid::CPS_URI,
    oid::USER_NOTICE,
    oid::POLICY_MAPPINGS,
    oid::POLICY_CONSTRAINTS,
    oid::INHIBIT_ANY_POLICY,
    oid::SCT_LIST,
    oid::CT_POISON,
    oid::CRL_NUMBER,
    oid::CRL_REASON_CODE,
    oid::INVALIDITY_DATE,
    oid::CERTIFICATE_ISSUER,
    oid::DELTA_CRL_INDICATOR,
    oid::ISSUING_DISTRIBUTION_POINT,
    oid::ID_PKIX_OCSP_BASIC,
    oid::ID_PKIX_OCSP_NONCE,
    oid::ID_PKIX_OCSP_NOCHECK,
    oid::ID_KP_OCSP_SIGNING,
    oid::EXTENSION_REQUEST,
    oid::COMMON_NAME,
    oid::COUNTRY,
    oid::EMAIL_ADDRESS,
    oid::X500_UNIQUE_IDENTIFIER,
    algorithm_oid::RSA_ENCRYPTION,
    algorithm_oid::SHA1_WITH_RSA,
    algorithm_oid::SHA256_WITH_RSA,
    algorithm_oid::ID_RSASSA_PSS,
    algorithm_oid::EC_PUBLIC_KEY,
    algorithm_oid::PRIME256V1,
    algorithm_oid::SECP384R1,
    algorithm_oid::ECDSA_WITH_SHA256,
    algorithm_oid::ECDSA_WITH_SHA384,
    algorithm_oid::ID_X25519,
    algorithm_oid::ID_ED25519,
    algorithm_oid::ID_ML_DSA_44,
    algorithm_oid::ID_SHA1,
    algorithm_oid::ID_SHA256,
    algorithm_oid::PBES2,
    algorithm_oid::PBKDF2,
    algorithm_oid::HMAC_WITH_SHA256,
    algorithm_oid::HMAC_WITH_SHA512,
    algorithm_oid::AES256_CBC_PAD,
    algorithm_oid::AES256_GCM,
];

/// Changes one element of `list`, or takes one from `other`.
fn change(list: &mut Vec<Element>, other: &mut Vec<Element>, words: &[&[u8]], rng: &mut Rng) {
    let guest = pick(other, rng).map(|(from, i)| from[i].clone());
    let Some((list, i)) = pick(list, rng) else {
        list.extend(guest);
        return;
    };
    match rng.below(12) {
        0 => drop(list.remove(i)),
        1 => {
            let again = list[i].clone();
            list.insert(i, again);
        }
        2 => {
            let with = rng.below(list.len());
            list.swap(i, with);
        }
        // Where the order counts, a change to one of them has mostly broken it.
        3 => list.sort_by_cached_key(Element::write),
        4 => {
            list[i].tag = match rng.below(3) {
                0 => TAGS[rng.below(TAGS.len())],
                1 => tag::context::<0>() | (rng.byte() & 7),
                _ => tag::context_primitive::<0>() | (rng.byte() & 7),
            }
        }
        5 => list.splice(i..i, guest).for_each(drop),
        6 => list.splice(i..=i, guest).for_each(drop),
        7 => {
            let tag = [
                tag::SEQUENCE,
                tag::SET,
                tag::OCTET_STRING,
                tag::context::<0>(),
            ][rng.below(4)];
            let inner = vec![list.remove(i)];
            let body = Body::Elements(inner);
            list.insert(i, Element { tag, body });
        }
        8 => {
            if let Some(inner) = list[i].inner() {
                let inner = std::mem::take(inner);
                drop(list.splice(i..=i, inner));
            }
        }
        // The other places go by bytes, so that most changes are to contents. Half of the
        // identifiers become another one that is known, the rest something close to it.
        _ => {
            let known = rng.below(2) == 0;
            let Element { tag, body } = &mut list[i];
            match body {
                Body::Bytes(bytes) if *tag == tag::OID && known => {
                    *bytes = IDENTIFIERS[rng.below(IDENTIFIERS.len())].body().to_vec();
                }
                Body::Bytes(bytes) | Body::Unread(bytes) => edit(bytes, &[], words, rng),
                Body::Elements(inner) | Body::Bits(inner) => inner.extend(guest),
            }
        }
    }
}

/// Changes a few of the elements in `der`. What cannot be read of either input is kept as it is.
pub fn mutate(der: &mut Vec<u8>, other: &[u8], words: &[&[u8]], rng: &mut Rng) {
    let mut elements = read(der, 0);
    let mut guests = read(other, 0);
    for _ in 0..1 + rng.below(3) {
        change(&mut elements, &mut guests, words, rng);
    }
    *der = write(&elements);
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::der::{encode_bit_string, encode_octet_string, encode_sequence};

    /// Taking apart and writing again changes nothing, whether or not it can be read, and a
    /// change leaves the lengths around it right.
    #[test]
    fn every_change_keeps_the_lengths() {
        let key = encode_bit_string(&encode_sequence(&[2, 1, 5, 2, 1, 7]));
        let long = encode_octet_string(&[7; 300]);
        let nested = encode_octet_string(&encode_sequence(&long));
        let der = encode_sequence(&[key, nested, vec![6, 3, 0x55, 0x1d, 0x11]].concat());
        assert!(matches!(
            &read(&der, 0)[0].body,
            Body::Elements(inner) if matches!(inner[0].body, Body::Bits(_))
                && matches!(inner[1].body, Body::Elements(_))
        ));
        for same in [&der[..], &der[..40], &[0x30, 0x80, 1], &[0, 1, 2], &[]] {
            assert_eq!(write(&read(same, 0)), same);
        }
        let mut rng = Rng::from_seed(3);
        let mut lengths = std::collections::BTreeSet::new();
        for _ in 0..2_000 {
            let mut new = der.clone();
            mutate(&mut new, &der, &[], &mut rng);
            let _new = lengths.insert(new.len());
            let mut rest = Reader::new(&new);
            while !rest.is_empty() {
                straumr_fuzz_engine::turn();
                assert!(rest.read_element().is_ok(), "{new:02x?}");
            }
        }
        assert!(lengths.len() > 50, "{}", lengths.len());
    }

    /// Input of any depth is written as it was read, without running out of stack.
    #[test]
    fn nesting_has_an_end() {
        let mut der = vec![5, 0];
        while der.len() < straumr_fuzz_engine::MAX_INPUT {
            straumr_fuzz_engine::turn();
            der = encode_sequence(&der);
        }
        assert_eq!(write(&read(&der, 0)), der);
    }
}
