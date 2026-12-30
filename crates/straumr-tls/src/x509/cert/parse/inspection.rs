//! Retain offsets in immutable DER, never references into a movable owner.
//! Each question depends only on the fields it used to read. In particular
//! neither a bad TBS nor an absent signature hides the outer algorithm.

use super::*;
use crate::x509::extension::ExtensionRef;
use crate::x509::signed::{KeptEnvelope, place};
use alloc::boxed::Box;
use core::ops::Range;
use std::sync::OnceLock;

pub(in crate::x509::cert) struct Inspection {
    pub(super) envelope: KeptEnvelope,
    pub(super) broken_hash: Result<bool, Error>,
    tbs: Result<Fields, Error>,
}

impl Certificate {
    pub(super) fn inspection(&self) -> Result<&Inspection, Error> {
        self.document
            .inspection
            .get_or_init(|| {
                let envelope = Envelope::from_der(&self.document.der)?;
                let tbs = Tbs::read(envelope.tbs)
                    .map(|tbs| Fields::keep(&self.document.der, &tbs, envelope.algorithm));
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
    issuer_check: OnceLock<Result<(), Error>>,
    dates: OnceLock<Result<Validity, Error>>,
    subject_check: OnceLock<Result<(), Error>>,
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
        self.check_names_and_validity()?;
        Ok(&self.der[self.spki.clone()])
    }

    fn keep(
        der: &alloc::sync::Arc<Vec<u8>>,
        tbs: &Tbs<'_>,
        outer: AlgorithmIdentifier<'_>,
    ) -> Self {
        Self {
            der: std::sync::Arc::clone(der),
            version: tbs.version,
            serial: tbs.serial(),
            consistent: tbs.algorithm == outer,
            issuer: place(der, tbs.issuer.as_bytes()),
            validity: place(der, tbs.validity),
            subject: place(der, tbs.subject.as_bytes()),
            spki: place(der, tbs.spki.as_bytes()),
            fields: place(der, tbs.fields),
            issuer_check: OnceLock::new(),
            dates: OnceLock::new(),
            subject_check: OnceLock::new(),
            extensions: OnceLock::new(),
        }
    }

    fn check_issuer(&self) -> Result<(), Error> {
        *self
            .issuer_check
            .get_or_init(|| check_issuer(self.issuer_der()))
    }

    pub(super) fn issuer_name(&self) -> Result<Name, Error> {
        let der = &self.der;
        self.check_issuer()?;
        Ok(Name::from_checked_der(&der[self.issuer.clone()]))
    }

    pub(super) fn validity(&self) -> Result<Validity, Error> {
        let der = &self.der;
        self.dates
            .get_or_init(|| read_dates(self.check_issuer(), &der[self.validity.clone()]))
            .clone()
    }

    pub(super) fn check_names_and_validity(&self) -> Result<(), Error> {
        *self
            .subject_check
            .get_or_init(|| check_subject(self.validity(), self.subject_der()))
    }

    pub(super) fn subject_name(&self) -> Result<Name, Error> {
        let der = &self.der;
        self.check_names_and_validity()?;
        Ok(Name::from_checked_der(&der[self.subject.clone()]))
    }

    pub(super) fn extensions<'a>(&'a self) -> Result<(&'a [u8], IndexedExtensions<'a>), Error> {
        let der = &self.der;
        let list = self
            .extensions
            .get_or_init(|| {
                self.check_names_and_validity()?;
                let rest = Reader::new(&der[self.spki.end..self.fields.end]);
                let (prefix, extensions) =
                    Tbs::split_at_extensions(self.version, &der[self.fields.clone()], rest)?;
                let entries = extensions
                    .iter()
                    .map(|ext| Entry {
                        id: place(der, ext.id.body()),
                        value: place(der, ext.value),
                        der: place(der, ext.der),
                        critical: ext.critical,
                    })
                    .collect();
                Ok(List {
                    prefix: place(der, prefix),
                    entries,
                })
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

struct List {
    prefix: Range<usize>,
    entries: Vec<Entry>,
}

struct Entry {
    id: Range<usize>,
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
    fn at(self, entry: &Entry) -> ExtensionRef<'a> {
        ExtensionRef {
            id: Oid::from_body(&self.der[entry.id.clone()]).expect("checked extension identifier"),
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
            .find(|entry| &self.der[entry.id.clone()] == id.body())
            .map(|entry| self.at(entry))
    }
}
