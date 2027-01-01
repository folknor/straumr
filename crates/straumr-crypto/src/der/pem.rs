//! Base64 and PEM encoding (RFC 4648 / RFC 7468).

use super::Error;
use crate::secret::{SecretBytes, SecretPem};
use alloc::string::String;
use alloc::vec::Vec;
use straumr_base::base64;
use straumr_base::wipe::Zeroizing;

mod blocks;
pub(crate) use blocks::private_candidate;
use blocks::{BEGIN, DASHES, END, is_label, only_labelled};
pub use blocks::{CrlBoundary, PemBlock, PemBlocks, pem_blocks};

macro_rules! labels {
    ($($name:ident $text:literal,)*) => {
        /// The labels of PEM that are known here. [`pem_encode`], [`pem_decode`] and their forms for
        /// secrets accept checked custom labels as well.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum PemLabel {
            $(#[doc = concat!("`", $text, "`")] $name,)*
        }

        impl PemLabel {
            /// The label with exactly this text.
            pub fn of(label: &str) -> Option<Self> {
                match label {
                    $($text => Some(Self::$name),)*
                    _ => None,
                }
            }

            /// The text in the boundaries.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }
        }
    };
}

labels! {
    Certificate "CERTIFICATE",
    TrustedCertificate "TRUSTED CERTIFICATE",
    CertificateRequest "CERTIFICATE REQUEST",
    X509Crl "X509 CRL",
    OcspResponse "OCSP RESPONSE",
    PublicKey "PUBLIC KEY",
    RsaPublicKey "RSA PUBLIC KEY",
    PrivateKey "PRIVATE KEY",
    EncryptedPrivateKey "ENCRYPTED PRIVATE KEY",
    EcPrivateKey "EC PRIVATE KEY",
    RsaPrivateKey "RSA PRIVATE KEY",
    OpensshPrivateKey "OPENSSH PRIVATE KEY",
    EcParameters "EC PARAMETERS",
}

impl PemLabel {
    /// A single secret document with no surrounding text. Require exact
    /// boundary lines and nonempty Base64 lines, with LF or CRLF. As in
    /// [pem_decode_secret], the decoded bytes stay in wiping storage.
    pub fn decode_secret_document(self, text: &str) -> Result<SecretBytes, Error> {
        let mut lines = text.lines();
        let boundary = |line: Option<&str>, marker: &str| {
            line.and_then(|s| s.strip_prefix(marker))
                .and_then(|s| s.strip_suffix(DASHES))
                == Some(self.as_str())
        };
        if !boundary(lines.next(), BEGIN)
            || !boundary(lines.next_back(), END)
            || lines.clone().next().is_none()
            || lines.any(|s| s.is_empty() || s.contains(whitespace) || s.contains('-'))
        {
            return Err(PemError::Boundary.into());
        }
        pem_decode_secret(text, self)
    }
}

impl AsRef<str> for PemLabel {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Why there is nothing to be had from a PEM text. It quotes nothing of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PemError {
    /// Storage for the decoded body could not be reserved.
    Capacity,
    /// No line of the text begins with a PEM boundary.
    NoBlock,
    /// There is a sound block, and it is of another kind than the one that was asked for.
    OtherLabel {
        /// Its label, or `None` if that is not known here.
        found: Option<PemLabel>,
    },
    /// There is more than one block of a kind of which there can be only one.
    Several,
    /// The block has no end.
    Unterminated,
    /// A boundary is damaged, stands where none can be, or lacks the other one, or the labels of
    /// the two differ.
    Boundary,
    /// The block has headers, which are not read. A private key that OpenSSL has encrypted in its
    /// traditional format has them.
    Headers,
    /// The Base64 is invalid.
    Base64,
}

impl core::fmt::Display for PemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Capacity => "cannot reserve decoded PEM storage",
            Self::NoBlock => "no line begins with a PEM boundary",
            Self::OtherLabel { found: Some(found) } => {
                return write!(
                    f,
                    "a PEM block of another kind is needed, not {}",
                    found.as_str()
                );
            }
            Self::OtherLabel { found: None } => "a PEM block of another kind is needed",
            Self::Several => "more than one PEM block of a kind of which there can be one",
            Self::Unterminated => "unterminated PEM block",
            Self::Boundary => "damaged or misplaced PEM boundary",
            Self::Headers => "PEM headers, as of a traditionally encrypted key, are not supported",
            Self::Base64 => "invalid Base64",
        })
    }
}

impl core::error::Error for PemError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for PemError {}

/// Base64-encodes `data` (standard alphabet, with `=` padding).
pub fn base64_encode(data: &[u8]) -> String {
    base64::encode(data)
}

/// Base64-decodes `s`, treating ASCII whitespace (including vertical tab) as transparent and `=` only
/// as trailing padding (RFC 4648 §3.2). Enforces:
///   * the total non-whitespace character count is a multiple of 4 (canonical
///     padded form),
///   * `=` characters appear only at the end of the stream, in a count of
///     0, 1, or 2,
///   * the dropped low bits of the final non-padding group are all zero
///     (no spurious bits riding inside a padded final group).
///
/// These checks make the decoder strict-DER-friendly: an encoder that
/// emits a slightly different but technically valid Base64 form (e.g. no
/// padding) is rejected, so two parsers reading the same PEM document
/// agree on byte boundaries.
///
/// What is returned is an ordinary buffer. For a secret there is
/// [`base64_decode_secret`].
pub fn base64_decode(s: &str) -> Result<Vec<u8>, Error> {
    Ok(core::mem::take(&mut *decode(s)?))
}

/// [`base64_decode`] for a secret, by the same rules. It leaves no copy behind,
/// also if it fails.
pub fn base64_decode_secret(s: &str) -> Result<SecretBytes, Error> {
    decode(s).map(SecretBytes::new)
}

fn decode(s: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    Ok(base64_decode_into(s, decoded_len(s)?)?)
}

/// The buffer is as large as the bytes can become, so it never grows. It is
/// guarded for everybody: what fails here can be a private key all the same.
fn base64_decode_into(s: &str, len: usize) -> Result<Zeroizing<Vec<u8>>, PemError> {
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(len).map_err(|_| PemError::Capacity)?;
    run_base64(s, |byte| out.push(byte))?;
    Ok(out)
}

/// Whether the contents of a block can be decoded. Nothing is copied.
fn decoded_len(s: &str) -> Result<usize, PemError> {
    let mut len = 0;
    run_base64(s, |_| len += 1)?;
    Ok(len)
}

fn check_base64(s: &str) -> Result<usize, PemError> {
    decoded_len(s).map_err(|error| {
        if has_headers(s) {
            PemError::Headers
        } else {
            error
        }
    })
}

/// Whether the contents of a block begin with the name of a header.
fn has_headers(body: &str) -> bool {
    let name = body.trim_start_matches(whitespace).split_once(':');
    name.is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

/// RFC 7468 §2 includes vertical tab, which Rust's ASCII whitespace predicate omits.
fn whitespace(c: char) -> bool {
    c.is_ascii_whitespace() || c == '\x0b'
}

/// The one reader of Base64 here, for [`base64_decode`] and for whoever only checks. RFC 7468 lets
/// whitespace be anywhere.
fn run_base64(s: &str, push: impl FnMut(u8)) -> Result<(), PemError> {
    let text = s.bytes().filter(|&c| !whitespace(char::from(c)));
    base64::decode(text, push).map_err(|base64::Malformed| PemError::Base64)
}

/// The requested label cannot appear in a PEM boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPemLabel;
impl core::fmt::Display for InvalidPemLabel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid PEM label")
    }
}
impl core::error::Error for InvalidPemLabel
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidPemLabel {}

/// A custom label that can be read back from a PEM boundary.
#[derive(Clone, Copy)]
pub struct CheckedPemLabel<'a>(&'a str);
impl<'a> TryFrom<&'a str> for CheckedPemLabel<'a> {
    type Error = InvalidPemLabel;
    fn try_from(label: &'a str) -> Result<Self, InvalidPemLabel> {
        is_label(label)
            .then_some(Self(label))
            .ok_or(InvalidPemLabel)
    }
}
impl From<PemLabel> for CheckedPemLabel<'static> {
    fn from(label: PemLabel) -> Self {
        Self(label.as_str())
    }
}
/// Writes a document under a known label or a validated custom one.
pub fn pem_encode<'a>(label: impl Into<CheckedPemLabel<'a>>, der: &[u8]) -> String {
    let label = label.into().0;
    let mut out = String::with_capacity(document_len(label, der));
    push_document(&mut out, label, der);
    out
}

/// [`pem_encode`] for a secret, such as a private key in a format of your own.
/// The document that is returned is the only copy it makes.
pub fn pem_encode_secret<'a>(label: impl Into<CheckedPemLabel<'a>>, der: &[u8]) -> SecretPem {
    let label = label.into().0;
    let mut out = Zeroizing::new(String::with_capacity(document_len(label, der)));
    push_document(&mut out, label, der);
    SecretPem::new(out)
}

/// What makes a line of 64 characters.
const LINE: usize = 48;

fn document_len(label: &str, der: &[u8]) -> usize {
    /// The two boundaries with their line ends and without the label.
    const BOUNDARIES: usize = BEGIN.len() + END.len() + 2 * (DASHES.len() + 1);
    label
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(BOUNDARIES))
        .and_then(|n| n.checked_add(base64::encoded_len(der)))
        .and_then(|n| n.checked_add(der.len().div_ceil(LINE)))
        .expect("PEM document exceeds address space")
}

/// Writes exactly [`document_len`] bytes into `out` and nothing anywhere else.
fn push_document(out: &mut String, label: &str, der: &[u8]) {
    // Check every append *before* writing. A size miscalculation cannot
    // reallocate the guarded string and abandon its old contents.
    let size = out.capacity();
    let mut append = |part: &str| {
        assert!(part.len() <= size - out.len());
        out.push_str(part);
    };
    for part in [BEGIN, label, DASHES, "\n"] {
        append(part);
    }
    for line in der.chunks(LINE) {
        for group in base64::groups(line) {
            append(core::str::from_utf8(&group).expect("ASCII Base64"));
        }
        append("\n");
    }
    for part in [END, label, DASHES, "\n"] {
        append(part);
    }
    assert_eq!(out.len(), document_len(label, der));
}

/// Returns what is in the only block of `pem` with this label, as found by [`pem_blocks`].
///
/// Blocks with other labels are passed over. Two with this one are an error, so that a bundle
/// is not taken for its first entry, and so is a damaged boundary that has to do with it.
/// If there is none, the error says what there is instead.
///
/// What is returned is an ordinary buffer. For a secret there is
/// [`pem_decode_secret`].
pub fn pem_decode<'a>(
    pem: &str,
    expected_label: impl Into<CheckedPemLabel<'a>>,
) -> Result<Vec<u8>, Error> {
    Ok(only_labelled(pem, expected_label.into().0)?.decode()?)
}

/// [`pem_decode`] for a secret, by the same rules. It leaves no copy behind, also
/// if it fails. A label says what somebody called the document, so take this also
/// for `ENCRYPTED PRIVATE KEY`: there can be a key in the open under it.
pub fn pem_decode_secret<'a>(
    pem: &str,
    expected_label: impl Into<CheckedPemLabel<'a>>,
) -> Result<SecretBytes, Error> {
    Ok(only_labelled(pem, expected_label.into().0)?.decode_secret()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, expected) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input), expected);
            assert_eq!(base64_decode(expected).unwrap(), input);
            assert_eq!(&base64_decode_secret(expected).unwrap()[..], input);
        }
    }

    #[test]
    fn pem_whitespace_includes_vertical_tab() {
        let body = " \tZ\x0bg\x0c=\r=\n";
        let pem = alloc::format!("-----BEGIN DATA-----\n{body}-----END DATA-----");
        assert_eq!(base64_decode(body).unwrap(), b"f");
        assert_eq!(&base64_decode_secret(body).unwrap()[..], b"f");
        assert_eq!(
            pem_decode(&pem, CheckedPemLabel::try_from("DATA").unwrap()).unwrap(),
            b"f"
        );
        assert_eq!(
            &pem_decode_secret(&pem, CheckedPemLabel::try_from("DATA").unwrap()).unwrap()[..],
            b"f"
        );
        let headers = "\x0bProc-Type: 4,ENCRYPTED";
        assert_eq!(check_base64(headers), Err(PemError::Headers));
        for invalid in ["Z\x08g==", "Z\u{a0}g==", "Zg=\x0b=A"] {
            assert_eq!(check_base64(invalid), Err(PemError::Base64));
        }
    }

    #[test]
    fn base64_rejects_invalid() {
        let invalid = Error::Pem(PemError::Base64);
        for text in ["****", "=", "====", "AA=A", "AAA", "AB==", "AAB="] {
            assert_eq!(base64_decode(text), Err(invalid), "{text}");
            assert_eq!(base64_decode_secret(text).err(), Some(invalid));
        }
    }

    #[test]
    fn pem_roundtrip() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x2a]; // SEQUENCE { INTEGER 42 }
        let pem = pem_encode(
            crate::der::CheckedPemLabel::try_from("TEST KEY").unwrap(),
            &der,
        );
        assert!(pem.starts_with("-----BEGIN TEST KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END TEST KEY-----"));
        assert_eq!(
            pem_decode(&pem, CheckedPemLabel::try_from("TEST KEY").unwrap()).unwrap(),
            der
        );
        // Wrong label is rejected.
        let other = Error::Pem(PemError::OtherLabel { found: None });
        assert_eq!(
            pem_decode(&pem, CheckedPemLabel::try_from("OTHER").unwrap()),
            Err(other)
        );

        // The same for a secret.
        assert_eq!(
            pem_encode_secret(
                crate::der::CheckedPemLabel::try_from("TEST KEY").unwrap(),
                &der
            )
            .as_str(),
            pem
        );
        assert_eq!(
            pem_decode_secret(&pem, CheckedPemLabel::try_from("TEST KEY").unwrap()).unwrap()[..],
            der
        );
        let twice = [&pem[..], &pem].concat();
        let several = Error::Pem(PemError::Several);
        for (pem, label, error) in [(&pem, "OTHER", other), (&twice, "TEST KEY", several)] {
            let label = CheckedPemLabel::try_from(label).unwrap();
            assert_eq!(pem_decode_secret(pem, label).err(), Some(error));
            assert_eq!(pem_decode(pem, label), Err(error));
        }
    }

    /// A buffer that grows leaves its old contents to the allocator, and they
    /// can be a private key.
    #[test]
    fn pem_documents_are_allocated_at_their_size() {
        for len in [0, 1, 47, 48, 49, 96, 1200, 2400, 5000] {
            let der = alloc::vec![0x5a; len];
            let pem = pem_encode(crate::der::PemLabel::PrivateKey, &der);
            assert_eq!(pem.capacity(), pem.len(), "{len}");
            assert_eq!(
                pem_decode(&pem, crate::der::PemLabel::PrivateKey).unwrap(),
                der
            );
        }
        // Not a whole number of groups: more bytes come out than of the last
        // whole one, and all of it is an error.
        assert_eq!(base64_decode("AAAAAAA"), Err(Error::Pem(PemError::Base64)));
    }

    #[test]
    fn pem_line_wrapping() {
        // 120 bytes -> 160 base64 chars -> wrapped into 64-char lines.
        let der = [0xabu8; 120];
        let pem = pem_encode(crate::der::CheckedPemLabel::try_from("DATA").unwrap(), &der);
        for line in pem.lines() {
            assert!(line.len() <= 64, "line too long: {}", line.len());
        }
        assert_eq!(
            pem_decode(&pem, CheckedPemLabel::try_from("DATA").unwrap()).unwrap(),
            der
        );
    }

    /// Nobody writes a document that is not read again.
    #[test]
    fn a_label_that_cannot_be_read_is_not_written() {
        for label in ["", " A", "A ", "A-", "A\nB", "A-----B", "\u{feff}A"] {
            assert!(matches!(
                CheckedPemLabel::try_from(label),
                Err(InvalidPemLabel)
            ));
        }
        for label in ["A", "A B", "A--B", "é"] {
            for der in [&b""[..], b"x"] {
                assert_eq!(
                    pem_decode(
                        &pem_encode(CheckedPemLabel::try_from(label).unwrap(), der),
                        CheckedPemLabel::try_from(label).unwrap()
                    ),
                    Ok(der.to_vec())
                );
            }
        }
    }

    #[test]
    fn whitespace_is_not_reserved_as_decoded_storage() {
        let text = alloc::format!(
            "-----BEGIN PRIVATE KEY-----\n{}AA==\n-----END PRIVATE KEY-----",
            " ".repeat(65536)
        );
        let block = pem_blocks(&text).next().unwrap();
        assert_eq!(block.decoded_len(), Ok(1));
        let bytes = block.decode().unwrap();
        assert_eq!(bytes, [0]);
        assert!(bytes.capacity() < 64);
    }

    #[test]
    fn known_labels_are_found_by_their_text() {
        for label in [PemLabel::Certificate, PemLabel::EcPrivateKey] {
            assert_eq!(PemLabel::of(label.as_str()), Some(label));
        }
        assert_eq!(PemLabel::of("certificate"), None);
    }
}
