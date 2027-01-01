//! `subjectAltName` (RFC 5280 §4.2.1.6), by the form of its names.
use super::{Extension, Kind, Processing};
use crate::x509::fault::NameField;
use crate::x509::general_name::{DecodedName, GeneralName, GeneralNameForms, walk_general_names};
use crate::x509::presented::PresentedDns;
use crate::x509::{DnsPattern, Error, Mailbox, Name, Uri};
use alloc::vec::Vec;
use core::net::IpAddr;
use straumr_crypto::der::{OidBuf, encode_sequence};

/// The names of a certificate, each list in the order of the encoding.
#[derive(Default)]
pub(crate) struct SubjectAltNames<'a> {
    pub(in crate::x509) count: Option<core::num::NonZeroUsize>,
    pub forms: GeneralNameForms,
    pub dns: Vec<PresentedDns<&'a str>>,
    pub ips: Vec<IpAddr>,
    pub emails: Vec<&'a str>,
    pub uris: Vec<&'a str>,
    pub directory: Vec<Name>,
    /// There is a directoryName with an attribute that this crate does not read. A strict
    /// reader refuses the certificate for it. Whoever issues one cannot hold that name to a
    /// constraint.
    pub unread_directory: bool,
}

impl core::fmt::Debug for SubjectAltNames<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectAltNames").finish_non_exhaustive()
    }
}

impl<'a> SubjectAltNames<'a> {
    pub(crate) fn len(&self) -> usize {
        self.count.map_or(0, core::num::NonZeroUsize::get)
    }
    pub(crate) fn present(&self) -> bool {
        self.count.is_some()
    }

    pub(super) fn decode(&mut self, der: &'a [u8]) -> Result<Processing, Error> {
        let mut all = Processing::Understood;
        walk_general_names(der, |entry| {
            self.count = core::num::NonZeroUsize::new(self.len() + 1);
            self.forms.insert(entry.form);
            let decoded = entry.decode();
            self.unread_directory |= matches!(decoded, Err(Error::UnsupportedName));
            match decoded? {
                DecodedName::Dns(name) => self.dns.push(name),
                DecodedName::Ip(ip) => self.ips.push(ip),
                DecodedName::Email(name) => self.emails.push(name),
                DecodedName::Uri(name) => self.uris.push(name),
                DecodedName::Directory(name) => self.directory.push(name),
                DecodedName::Unsupported => all = Processing::Unsupported,
            }
            Ok(())
        })?;
        Ok(all)
    }

    /// Refuses, for whoever signs, a value with an entry that no strict reader
    /// takes, or with a directoryName that is blank. What only this crate cannot
    /// read passes, because others can: a form it does not know, or a directoryName
    /// with an attribute it does not support.
    pub(super) fn check_for_signing(der: &'a [u8]) -> Result<(), Error> {
        let checked = walk_general_names(der, |entry| {
            match entry.decode()? {
                DecodedName::Directory(name) => {
                    name.check_for_signing(NameField::AltName)?;
                }
                DecodedName::Dns(name) => {
                    DnsPattern::encoded(name.encoded())?;
                }
                DecodedName::Email(name) => {
                    Mailbox::parse(name)?;
                }
                DecodedName::Uri(name) => {
                    Uri::parse(name)?;
                }
                _ => {}
            }
            Ok(())
        });
        match checked {
            Err(Error::UnsupportedName) => Ok(()),
            checked => checked,
        }
    }
}

/// `subjectAltName` (RFC 5280 §4.2.1.6). Non-critical when subject is
/// non-empty; the caller is expected to mark it critical (by post-mutating
/// the returned struct) when the subject DN is empty.
///
/// # Errors
///
/// Refuses an empty list or a name that fails the signing checks.
pub fn subject_alt_name(names: &[GeneralName]) -> Result<Extension, Error> {
    let mut body = Vec::new();
    for n in names {
        body.extend_from_slice(&n.to_der());
    }
    let value = encode_sequence(&body);
    SubjectAltNames::check_for_signing(&value)?;
    Ok(Extension {
        oid: OidBuf::from_static(Kind::San.oid()),
        critical: Kind::San.write_critical(),
        value,
    })
}
