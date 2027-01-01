//! Limits follow the declared input even when the runner renames it.
use crate::common::Failure;
use std::fs::File;

#[derive(Clone, Copy)]
pub enum Fixture {
    Manifest,
    Revocations,
    Roads,
    Object,
}
impl Fixture {
    pub fn read(self, path: &std::path::Path) -> Result<Vec<u8>, Failure> {
        (|| {
            use std::io::Read as _;
            let limit = match self {
                Self::Manifest => 16 << 10,
                Self::Revocations => 4 << 20,
                Self::Roads => 2 << 20,
                Self::Object => 1 << 20,
            };
            let mut bytes = Vec::new();
            File::open(path)
                .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if bytes.len() as u64 > limit {
                return Err(format!("{} exceeds {limit} bytes", path.display()).into());
            }
            Ok(bytes)
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Fixture))
    }
}
/// Splits a concatenation of whole DER objects, each a SEQUENCE with a
/// definite length.
pub fn split_der(mut rest: &[u8], what: &str) -> Result<Vec<Vec<u8>>, Failure> {
    (|| {
        let malformed =
            || -> Failure { format!("{what}: not a concatenation of DER SEQUENCEs").into() };
        let mut out = Vec::new();
        while let [tag, first, tail @ ..] = rest {
            if *tag != 0x30 {
                return Err(malformed());
            }
            let (len, header) = if *first < 0x80 {
                (usize::from(*first), 2)
            } else {
                let octets = usize::from(*first & 0x7f);
                if octets == 0 || octets > 4 {
                    return Err(malformed());
                }
                let digits = tail.get(..octets).ok_or_else(malformed)?;
                let len = digits
                    .iter()
                    .fold(0usize, |len, &b| (len << 8) | usize::from(b));
                if len < 128 || digits.first() == Some(&0) {
                    return Err(malformed());
                }
                (len, 2 + octets)
            };
            let total = header.checked_add(len).ok_or_else(malformed)?;
            let object = rest.get(..total).ok_or_else(malformed)?;
            out.push(object.to_vec());
            rest = rest.get(total..).ok_or_else(malformed)?;
        }
        if rest.is_empty() {
            Ok(out)
        } else {
            Err(malformed())
        }
    })()
    .map_err(|e: Failure| e.at(crate::common::Class::Fixture))
}

#[test]
fn sizes_follow_the_kind() {
    let dir = straumr_test_support::Scratch::new("fixture-size");
    let name = dir.path().join("crl.der");
    std::fs::write(&name, vec![0; (1 << 20) + 1]).unwrap();
    assert!(Fixture::Object.read(&name).is_err());
    assert!(Fixture::Manifest.read(&name).is_err());
    assert!(Fixture::Revocations.read(&name).is_ok());
}
#[test]
fn whole_sequences_only() {
    for input in [&[48, 1][..], &[48, 0, 48], &[48, 128], &[48, 129, 0]] {
        assert!(split_der(input, "test").is_err());
    }
    assert_eq!(split_der(&[48, 0, 48, 1, 0], "test").unwrap().len(), 2);
}

#[test]
fn missing_input_is_a_fixture_failure() {
    let scratch = straumr_test_support::Scratch::new("absent");
    let error = Fixture::Object
        .read(&scratch.path().join("missing"))
        .unwrap_err();
    assert_eq!(error.class, crate::common::Class::Fixture);
}
