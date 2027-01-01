//! What only tests ask of a certificate.
use crate::x509::extension::{Kind, SubjectAltNames};
use crate::x509::general_name::walk_general_names;
use crate::x509::signed::Envelope;
use crate::x509::{Certificate, CertificateInspection, Error, GeneralNameForms};
use alloc::vec::Vec;
use straumr_crypto::der::Oid;

impl Certificate {
    /// The bytes that the signature is over, where the certificate keeps them.
    pub(crate) fn tbs_der(&self) -> &[u8] {
        self.input().tbs()
    }

    pub(crate) fn critical_extension_oids(&self) -> Vec<Oid<'_>> {
        let extensions = self.split_at_extensions().1;
        let critical = extensions.iter().filter(|e| e.critical);
        critical.map(|e| e.id).collect()
    }

    /// The names as path validation has them.
    pub(crate) fn sans(&self) -> SubjectAltNames<'_> {
        Self::decode_checked(self.to_der()).unwrap().fields.san
    }
}

impl CertificateInspection {
    pub(crate) fn tbs_der(&self) -> Result<&[u8], Error> {
        Ok(Envelope::from_der(self.to_der())?.tbs)
    }

    pub(crate) fn critical_extension_oids(&self) -> Result<Vec<Oid<'_>>, Error> {
        let extensions = self.split_at_extensions()?.1;
        let critical = extensions.iter().filter(|e| e.critical);
        Ok(critical.map(|e| e.id).collect())
    }

    /// The forms of name in the `subjectAltName`.
    pub(crate) fn subject_alt_name_forms(&self) -> Result<GeneralNameForms, Error> {
        let mut forms = GeneralNameForms::default();
        if let Some(names) = self.split_at_extensions()?.1.get(Kind::San.oid()) {
            walk_general_names(names.value, |entry| {
                forms.insert(entry.form);
                Ok(())
            })?;
        }
        Ok(forms)
    }
}
