//! `AlgorithmIdentifier`, read in one place whatever it stands in, and written in one.

#[cfg(test)]
use super::encode_sequence;
use super::{Error, Oid, Reader, encode_null, encode_oid};
use alloc::vec::Vec;

/// A borrowed `AlgorithmIdentifier`: `SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`.
///
/// Its framing has been checked: an identifier, then at most one element, then nothing. What
/// the parameters have to be depends on the algorithm and on where it stands, so whoever
/// knows both says so, with [`no_parameters`](Self::no_parameters), [`null`](Self::null),
/// [`null_or_nothing`](Self::null_or_nothing) or [`parameters`](Self::parameters).
///
/// DER has one encoding of each, so two are equal exactly if their encodings are. Absent
/// parameters and `NULL` are not the same.
#[derive(Clone, Copy)]
pub struct AlgorithmIdentifier<'a> {
    pub(crate) oid_position: usize,
    parameters_position: usize,
    key: bool,
    oid: Oid<'a>,
    /// One element with its tag and length.
    parameters: Option<&'a [u8]>,
}

// Location is provenance, not part of the algorithm.
impl PartialEq for AlgorithmIdentifier<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.oid == other.oid && self.parameters == other.parameters
    }
}
impl Eq for AlgorithmIdentifier<'_> {}

impl core::fmt::Debug for AlgorithmIdentifier<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AlgorithmIdentifier")
            .field("oid", &self.oid)
            .field("parameter_bytes", &self.parameters.map(<[u8]>::len))
            .finish()
    }
}

impl<'a> AlgorithmIdentifier<'a> {
    /// The identifier without parameters.
    pub const fn new(oid: Oid<'a>) -> Self {
        Self {
            oid,
            parameters: None,
            oid_position: 0,
            parameters_position: 0,
            key: false,
        }
    }

    /// Reads the one that comes next.
    pub fn read(reader: &mut Reader<'a>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let oid_position = fields.position();
        let oid = fields.read_oid()?;
        let parameters_position = fields.position();
        // Nobody knows their type yet, so any tag will do.
        let parameters = (!fields.is_empty())
            .then(|| fields.read_unknown().map(crate::der::DerElement::encoded))
            .transpose()?;
        fields.finish()?;
        Ok(Self {
            oid,
            parameters,
            oid_position,
            parameters_position,
            key: reader.key,
        })
    }

    /// Reads one that is all there is in `der`.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let algorithm = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(algorithm)
    }

    /// Which algorithm it is.
    pub const fn oid(&self) -> Oid<'a> {
        self.oid
    }

    /// The element that its parameters are, with tag and length.
    pub const fn raw_parameters(&self) -> Option<&'a [u8]> {
        self.parameters
    }

    /// A reader over its parameters, which is empty if there are none. One element is all
    /// that can be in it.
    pub fn parameters(&self) -> Reader<'a> {
        Reader::at(
            self.parameters.unwrap_or_default(),
            self.parameters_position,
            self.key,
        )
    }

    /// Fails with [`Error::TrailingData`] if there are parameters, `NULL` included.
    pub fn no_parameters(&self) -> Result<(), Error> {
        self.parameters().finish()
    }

    /// Fails unless the parameters are `NULL`.
    pub fn null(&self) -> Result<(), Error> {
        self.parameters().read_null()
    }

    /// Fails unless the parameters are `NULL` or absent.
    pub fn null_or_nothing(&self) -> Result<(), Error> {
        match self.parameters {
            Some(_) => self.null(),
            None => Ok(()),
        }
    }
}

/// Permitted parameter framing. The algorithm determines which form to use.
#[derive(Clone, Copy, Debug)]
pub enum Parameters<'a> {
    /// No parameter field.
    Absent,
    /// An explicit NULL.
    Null,
    /// One complete element of any tag.
    Element(super::DerElement<'a>),
    /// A whole element from the encoder, already framed.
    Encoded(&'a super::Encoded),
}
impl<'a> Parameters<'a> {
    /// Checks the framing of exactly one parameter element.
    pub fn element(bytes: &'a [u8]) -> Result<Self, Error> {
        super::DerElement::from_der(bytes).map(Self::Element)
    }
}
/// Encodes an identifier with its optional parameter element.
pub fn algorithm_identifier(algorithm: Oid<'_>, parameters: Parameters<'_>) -> Vec<u8> {
    super::Encoded::algorithm(algorithm, parameters).into_bytes()
}

impl super::Encoded {
    pub fn algorithm(algorithm: Oid<'_>, parameters: Parameters<'_>) -> Self {
        let mut body = encode_oid(algorithm);
        match parameters {
            Parameters::Encoded(element) => body.extend_from_slice(element.as_ref()),
            Parameters::Absent => {}
            Parameters::Null => body.extend(encode_null()),
            Parameters::Element(element) => body.extend_from_slice(element.encoded()),
        }
        Self::tlv(super::tag::Tag::SEQUENCE, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm_oid::{RSA_ENCRYPTION, SHA256_WITH_RSA};

    /// The three rules for parameters, over all that can stand there.
    #[test]
    fn parameters_are_one_element_or_none() {
        for (parameters, none, null, either) in [
            (&[][..], true, false, true),
            (&[5, 0], false, true, true),
            (&[5, 1, 0], false, false, false),
            (&[0x30, 0], false, false, false),
            (&[4, 1, 7], false, false, false),
            // A tag number of 31 and more takes further octets.
            (&[0x9f, 0x1f, 0], false, false, false),
            (&[0xbf, 0x81, 0x00, 2, 5, 0], false, false, false),
        ] {
            let der = algorithm_identifier(
                RSA_ENCRYPTION,
                if none {
                    Parameters::Absent
                } else if null {
                    Parameters::Null
                } else {
                    Parameters::element(parameters).unwrap()
                },
            );
            let read = AlgorithmIdentifier::from_der(&der).unwrap();
            assert_eq!(read.oid(), RSA_ENCRYPTION);
            assert_eq!(read.raw_parameters().unwrap_or_default(), parameters);
            assert_eq!(read.no_parameters().is_ok(), none, "{parameters:02x?}");
            assert_eq!(read.null().is_ok(), null, "{parameters:02x?}");
            assert_eq!(read.null_or_nothing().is_ok(), either, "{parameters:02x?}");
        }
        for parameters in [
            &[5, 0, 5, 0][..],
            &[5],
            &[4, 2, 7],
            &[0, 0],
            &[0x9f, 0x1e, 0],
        ] {
            assert!(Parameters::element(parameters).is_err());
            let der = encode_sequence(&[encode_oid(RSA_ENCRYPTION), parameters.to_vec()].concat());
            assert!(
                AlgorithmIdentifier::from_der(&der).is_err(),
                "{parameters:02x?}"
            );
        }
        for der in [
            &[][..],
            &[0x30, 0],
            &[5, 0],
            &[0x31, 4, 6, 2, 0x2a, 3],
            &[0x30, 4, 6, 2, 0x80, 3],
            &[0x30, 4, 6, 2, 0x2a, 3, 0],
        ] {
            assert!(AlgorithmIdentifier::from_der(der).is_err(), "{der:02x?}");
        }
    }

    #[test]
    fn absent_and_null_parameters_are_not_the_same() {
        let [plain, null, again] = [Parameters::Absent, Parameters::Null, Parameters::Null]
            .map(|params| algorithm_identifier(SHA256_WITH_RSA, params));
        let read = |der| AlgorithmIdentifier::from_der(der).unwrap();
        assert_eq!(read(&plain), AlgorithmIdentifier::new(SHA256_WITH_RSA));
        assert_eq!(read(&null), read(&again));
        assert_ne!(read(&plain), read(&null));
        let other = algorithm_identifier(RSA_ENCRYPTION, crate::der::Parameters::Null);
        assert_ne!(read(&null), read(&other));
    }
}
