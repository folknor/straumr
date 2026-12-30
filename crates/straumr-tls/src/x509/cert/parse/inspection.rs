//! Retain offsets in immutable DER, never references into a movable owner.
//! Each question depends only on the fields it used to read. In particular
//! neither a bad TBS nor an absent signature hides the outer algorithm.

use super::*;
use crate::x509::extension::ExtensionRef;
use crate::x509::signed::KeptEnvelope;
use alloc::boxed::Box;
use core::ops::Range;
use std::sync::OnceLock;

pub(in crate::x509::cert) struct Inspection {
    pub(super) envelope: KeptEnvelope,
    pub(super) broken_hash: Result<bool, Error>,
    tbs: Result<Fields, Error>,
}

impl CertificateInspection {
    pub(super) fn inspection(&self) -> Result<&Inspection, Error> {
        self.document
            .inspection
            .get_or_init(|| {
                let envelope = Envelope::from_der(&self.document.der)?;
                let tbs = Tbs::read(envelope.tbs)
                    .map(|tbs| Fields::keep(&self.document.der, &tbs, envelope));
                Ok(Box::new(Inspection {
                    envelope: KeptEnvelope::of(&self.document.der, envelope),
                    broken_hash: crate::x509::sigalg::uses_broken_hash(&envelope.algorithm),
                    tbs,
                }))
            })
            .as_deref()
            .map_err(|e| *e)
    }

    pub(super) fn tbs(&self) -> Result<&Fields, Error> {
        self.inspection()?.tbs.as_ref().map_err(|e| *e)
    }
}

pub(super) struct Fields {
    der: alloc::sync::Arc<Vec<u8>>,
    pub(super) version: Version,
    pub(super) serial: Result<SerialNumber, Error>,
    pub(super) consistent: bool,
    issuer: Range<usize>,
    validity: Range<usize>,
    subject: Range<usize>,
    spki: Range<usize>,
    fields: Range<usize>,
    issuer_check: OnceLock<Result<Name, Error>>,
    dates: OnceLock<Result<Validity, Error>>,
    subject_check: OnceLock<Result<Name, Error>>,
    extensions: OnceLock<Result<List, Error>>,
}

impl Fields {
    pub(super) fn issuer_der(&self) -> &[u8] {
        &self.der[self.issuer.clone()]
    }
    pub(super) fn subject_der(&self) -> &[u8] {
        &self.der[self.subject.clone()]
    }
    pub(super) fn spki_der(&self) -> Result<&[u8], Error> {
        Ok(&self.der[self.spki.clone()])
    }

    fn keep(der: &alloc::sync::Arc<Vec<u8>>, tbs: &Tbs<'_>, outer: Envelope<'_>) -> Self {
        let tbs_range = outer.tbs_range(der.len());
        let at = tbs_range.start;
        let loc = tbs.locations();
        let spki = at + loc.spki_end - tbs.spki.len()..at + loc.spki_end;
        Self {
            der: std::sync::Arc::clone(der),
            version: tbs.version,
            serial: tbs.serial(),
            consistent: Envelope::agrees(tbs.algorithm, outer.algorithm),
            issuer: at + loc.issuer..at + loc.validity,
            validity: at + loc.validity..at + loc.subject,
            subject: at + loc.subject..spki.start,
            spki,
            fields: tbs_range.end - loc.fields_len..tbs_range.end,
            issuer_check: OnceLock::new(),
            dates: OnceLock::new(),
            subject_check: OnceLock::new(),
            extensions: OnceLock::new(),
        }
    }

    pub(super) fn issuer_name(&self) -> Result<Name, Error> {
        self.issuer_check
            .get_or_init(|| Name::from_field(NameField::Issuer, self.issuer_der()))
            .clone()
    }

    pub(super) fn validity(&self) -> Result<Validity, Error> {
        let der = &self.der;
        self.dates
            .get_or_init(|| Validity::decode(&mut Reader::new(&der[self.validity.clone()])))
            .clone()
    }

    pub(super) fn subject_name(&self) -> Result<Name, Error> {
        self.subject_check
            .get_or_init(|| Name::from_field(NameField::Subject, self.subject_der()))
            .clone()
    }

    pub(super) fn extensions<'a>(&'a self) -> Result<(&'a [u8], IndexedExtensions<'a>), Error> {
        let der = &self.der;
        let list = self
            .extensions
            .get_or_init(|| {
                let rest = Reader::new(&der[self.spki.end..self.fields.end]);
                let (prefix, extensions) =
                    Tbs::split_at_extensions(self.version, &der[self.fields.clone()], rest)?;
                Ok(List::keep(self.fields.clone(), prefix, &extensions))
            })
            .as_ref()
            .map_err(|e| *e)?;
        Ok((
            &der[list.prefix.clone()],
            IndexedExtensions {
                der,
                entries: &list.entries,
            },
        ))
    }
}

pub(super) struct List {
    prefix: Range<usize>,
    entries: Vec<Entry>,
}

struct Entry {
    id: OidBuf,
    value: Range<usize>,
    der: Range<usize>,
    critical: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct IndexedExtensions<'a> {
    der: &'a [u8],
    entries: &'a [Entry],
}

impl<'a> IndexedExtensions<'a> {
    fn at(self, entry: &'a Entry) -> ExtensionRef<'a> {
        ExtensionRef {
            id: entry.id.as_oid(),
            value: &self.der[entry.value.clone()],
            der: &self.der[entry.der.clone()],
            critical: entry.critical,
        }
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = ExtensionRef<'a>> {
        self.entries.iter().map(move |entry| self.at(entry))
    }

    pub(super) fn get(self, id: Oid<'_>) -> Option<ExtensionRef<'a>> {
        self.entries
            .iter()
            .find(|entry| entry.id.as_oid() == id)
            .map(|entry| self.at(entry))
    }
}
impl List {
    pub(super) fn keep(fields: Range<usize>, prefix: &[u8], extensions: &Extensions<'_>) -> Self {
        // Each extension ends in its value, and the list is the last TBS field.
        let mut end = fields.end;
        let mut entries = Vec::new();
        for ext in extensions.iter().rev() {
            let start = end - ext.der.len();
            entries.push(Entry {
                id: ext.id.into(),
                value: end - ext.value.len()..end,
                der: start..end,
                critical: ext.critical,
            });
            end = start;
        }
        entries.reverse();
        Self {
            prefix: fields.start..fields.start + prefix.len(),
            entries,
        }
    }
    pub(super) fn get<'a>(&'a self, der: &'a [u8]) -> (&'a [u8], IndexedExtensions<'a>) {
        (
            &der[self.prefix.clone()],
            IndexedExtensions {
                der,
                entries: &self.entries,
            },
        )
    }
}
