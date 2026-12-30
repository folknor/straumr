//! X.500 comparison and index keys. Exact issuer linking uses NameRef equality.
use super::Name;
use super::NameValue;
use alloc::{string::String, vec::Vec};
use straumr_crypto::der::Oid;

pub(crate) struct CanonicalName<'a>(Directory<'a>);

impl Name {
    pub(crate) fn canonical(&self) -> CanonicalName<'_> {
        let rdns = self
            .attributes
            .chunk_by(|a, b| a.rdn == b.rdn)
            .map(|rdn| {
                rdn.iter()
                    .map(|index| {
                        let a = index.get(&self.der);
                        Attribute {
                            oid: a.oid,
                            der: a.value_der,
                            value: prepared(Some(a.value())),
                        }
                    })
                    .collect()
            })
            .collect();
        CanonicalName(Some(rdns))
    }

    pub(crate) fn canonical_key(&self) -> Vec<u8> {
        encode_key(self.to_der(), self.canonical().0)
    }
}

fn prepared(value: Option<NameValue<'_>>) -> Option<NameValue<'_>> {
    match value {
        Some(NameValue::Text(s)) => normalize_dir_string(&s).map(NameValue::Text),
        other => other,
    }
}

impl CanonicalName<'_> {
    /// An unpreparable value can exclude but can never permit.
    pub(crate) fn is_within(&self, base: &Self) -> Option<bool> {
        if in_directory(&self.0, &base.0, false) {
            Some(true)
        } else if in_directory(&self.0, &base.0, true) {
            None
        } else {
            Some(false)
        }
    }
}

/// A prepared attribute. An undefined comparison still requires equal OIDs.
pub(crate) struct Attribute<'a> {
    pub(crate) oid: Oid<'a>,
    /// The value as encoded, the whole element.
    pub(crate) der: &'a [u8],
    pub(crate) value: Option<NameValue<'a>>,
}

pub(crate) type Directory<'a> = Option<Vec<Vec<Attribute<'a>>>>;

/// Splits a DER `Name` TLV into its RDNs, each as the list of its
/// `AttributeTypeAndValue`s, or `None` if the bytes are not a well-formed
/// `SEQUENCE OF SET OF SEQUENCE { OID, ANY }`.
#[cfg(test)]
pub(crate) fn dn_rdns(name_der: &[u8]) -> Directory<'_> {
    use straumr_crypto::der::{Reader, tag};
    let mut reader = Reader::new(name_der);
    let mut out = Vec::new();
    super::walk_attributes(
        crate::x509::fault::NameField::Name,
        &mut reader,
        |seq| Ok(Reader::new(seq.read_tlv(tag::SET)?)),
        |rdn, _, ty, der| {
            if out.len() == rdn {
                out.push(Vec::new());
            }
            // Framed already, so what fails here is a tag number that no known type has.
            let value = straumr_crypto::der::Reader::new(der)
                .read_element()
                .map(straumr_crypto::der::DerElement::parts);
            let value = value.ok().and_then(|(t, v)| NameValue::decode(ty, t, v));
            out[rdn].push(Attribute {
                oid: ty,
                der,
                value: prepared(value),
            });
            Ok(())
        },
    )
    .ok()?;
    reader.finish().ok()?;
    Some(out)
}

/// The same bytes for two DER `Name`s exactly if RFC 5280 §7.1 makes them one
/// name: the same RDNs in the same order, each with the same attributes in any
/// order, whatever string type, case and spacing their values are written in.
/// A value that cannot be compared stands for its own encoding alone, and so do
/// bytes that are no `Name`.
#[cfg(test)]
pub(crate) fn name_key(name_der: &[u8]) -> Vec<u8> {
    encode_key(name_der, dn_rdns(name_der))
}

fn encode_key(name_der: &[u8], directory: Directory<'_>) -> Vec<u8> {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
    let Some(rdns) = directory else {
        return name_der.to_vec();
    };
    let mut key = Vec::with_capacity(name_der.len());
    for rdn in &rdns {
        let mut attributes: Vec<Vec<u8>> = rdn
            .iter()
            .map(|attribute| {
                let value = match &attribute.value {
                    Some(NameValue::Text(text)) => encode_string(tag::UTF8_STRING, text),
                    Some(NameValue::Bits(_)) | None => attribute.der.to_vec(),
                };
                encode_sequence(&[encode_oid(attribute.oid), value].concat())
            })
            .collect();
        attributes.sort_unstable();
        key.extend_from_slice(&encode_tlv(tag::SET, &attributes.concat()));
    }
    encode_sequence(&key)
}

/// The form in which two spellings of one value are the same string: RFC 5280
/// §7.1 with the string preparation of RFC 4518 §2 for caseIgnoreMatch, by the
/// Unicode version of the tables and not the 3.2 that the RFC was written for.
/// Characters that are not assigned, private, or stand for one that was lost
/// give `None`, since nobody can say what they equal.
pub(crate) fn normalize_dir_string(s: &str) -> Option<String> {
    use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
    use icu_properties::{
        CodePointMapData, CodePointSetData,
        props::{DefaultIgnorableCodePoint, GeneralCategory as Category},
    };
    let category = CodePointMapData::<Category>::new();
    let ignorable = CodePointSetData::new::<DefaultIgnorableCodePoint>();

    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        match (category.get(c), c) {
            (Category::Unassigned | Category::PrivateUse, _) | (_, '\u{fffd}') => return None,
            // §2.2 makes a space of every separator, tabs and line ends
            // included, and drops the other control characters and what has
            // no glyph, and by name U+1806 and U+FFFC.
            (
                Category::SpaceSeparator | Category::LineSeparator | Category::ParagraphSeparator,
                _,
            )
            | (_, '\t'..='\r' | '\u{85}') => mapped.push(' '),
            (Category::Control | Category::Format, _) | (_, '\u{1806}' | '\u{fffc}') => {}
            // A filler takes the place of a Hangul letter and is not seen.
            // The RFC does not drop it, and nobody would see it left.
            (Category::OtherLetter, c) if ignorable.contains(c) => return None,
            (_, c) if ignorable.contains(c) => {}
            (_, c) => mapped.push(c),
        }
    }

    // Folding can undo a normalization and the other way around, so both are
    // done twice (Unicode §3.13, compatibility caseless match).
    let nfkc = ComposingNormalizerBorrowed::new_nfkc();
    let decomposed = DecomposingNormalizerBorrowed::new_nfd().normalize_iter(mapped.chars());
    let folded: String = nfkc.normalize_iter(fold_case(decomposed)).collect();
    let mut chars = nfkc.normalize_iter(fold_case(folded.chars())).peekable();

    let mut out = String::with_capacity(folded.len());
    let mut space = false;
    while let Some(c) = chars.next() {
        // For equality the common outer padding can be omitted and
        // each internal run represented by one separator (§2.6.1). A space
        // that carries a combining mark belongs to the text.
        let padding = c == ' '
            && !chars.peek().is_some_and(|&next| {
                matches!(
                    category.get(next),
                    Category::NonspacingMark | Category::SpacingMark | Category::EnclosingMark
                )
            });
        if padding {
            space = !out.is_empty();
        } else {
            if space {
                out.push(' ');
                space = false;
            }
            out.push(c);
        }
    }
    Some(out)
}

/// Full case folding, by the case mappings of the standard library: down, up
/// and down again takes every spelling to one form (`ẞ`, `ß` and `SS` to `ss`).
/// The dotless i has its capital in common with the other one and is still
/// another letter, which Unicode does not fold.
fn fold_case(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    chars.flat_map(char::to_lowercase).flat_map(|c| {
        let kept = (c == '\u{131}').then_some(c);
        let folded = kept
            .is_none()
            .then(|| c.to_uppercase().flat_map(char::to_lowercase));
        kept.into_iter().chain(folded.into_iter().flatten())
    })
}

/// Whether two RDNs (sets of `AttributeTypeAndValue`) match: same number of
/// attributes and a one-to-one pairing of matching attributes, irrespective
/// of order (an RDN is a SET).
///
/// A value that could not be prepared matches none, or with `fail_closed`
/// any of its attribute type. Equal values can be paired off first in any
/// order: whoever takes one of them takes nothing from the others. So there
/// is nothing to try out, which a CA could make expensive.
pub(crate) fn rdn_matches(
    name: &[Attribute<'_>],
    base: &[Attribute<'_>],
    fail_closed: bool,
) -> bool {
    fn count(attributes: &[&Attribute<'_>], oid: Oid<'_>, known: bool) -> usize {
        let of_type = attributes.iter().filter(|a| a.oid == oid);
        of_type.filter(|a| a.value.is_some() == known).count()
    }
    if name.len() != base.len() {
        return false;
    }
    // Multi-valued RDNs are rare and tiny.
    if name.len() > crate::tls::pki::VERIFY_LIMITS.rdn_attributes {
        return fail_closed;
    }
    let mut bases: Vec<&Attribute<'_>> = base.iter().collect();
    let mut names: Vec<&Attribute<'_>> = Vec::new();
    for attribute in name {
        let equal = bases.iter().position(|b| {
            b.oid == attribute.oid && attribute.value.is_some() && b.value == attribute.value
        });
        match equal {
            Some(at) => {
                bases.swap_remove(at);
            }
            None => names.push(attribute),
        }
    }
    if !fail_closed {
        return names.is_empty();
    }
    // What is left differs in every known value, so each of those needs a
    // partner on the other side that is not known. With as many of the type on
    // both sides, enough for one side is enough for the other.
    names.iter().all(|a| {
        let (known, unknown) = (count(&names, a.oid, true), count(&names, a.oid, false));
        let partners = count(&bases, a.oid, false);
        known + unknown == count(&bases, a.oid, true) + partners && known <= partners
    })
}

/// True if the distinguished name `name` (a DER `Name` TLV) falls within
/// the directoryName subtree `base` (likewise): RFC 5280 §4.2.1.10 - the
/// subtree's RDN sequence is a prefix of the name's. RDNs are compared per
/// RFC 5280 §7.1 / RFC 4518: attribute types exactly, values
/// decoded from whichever string type carries them (PrintableString,
/// UTF8String, IA5String, TeletexString as Latin-1, BMPString,
/// UniversalString), case-folded and whitespace-normalized
/// ([`normalize_dir_string`]), so an encoding or case difference can no
/// longer slip a name past an `excluded` subtree. The bits of an
/// `x500UniqueIdentifier` are compared as they are. A different RDN order is
/// a non-match. An empty subtree is a prefix of every name.
///
/// `fail_closed` selects how bytes that cannot be decoded are treated:
/// `true` (excluded subtrees) counts them as a match and `false` (permitted
/// subtrees) as a non-match, so either way a name the validator cannot
/// read is refused rather than admitted.
fn in_directory(name: &Directory<'_>, base: &Directory<'_>, fail_closed: bool) -> bool {
    match (name, base) {
        (Some(n), Some(b)) => {
            b.len() <= n.len() && n.iter().zip(b).all(|(x, y)| rdn_matches(x, y, fail_closed))
        }
        _ => fail_closed,
    }
}

#[cfg(test)]
pub(crate) fn dn_in_subtree(name: &[u8], base: &[u8], fail_closed: bool) -> bool {
    in_directory(&dn_rdns(name), &dn_rdns(base), fail_closed)
}
