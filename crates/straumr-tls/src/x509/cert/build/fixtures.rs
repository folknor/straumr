//! Construct peer fixtures with arbitrary grants, including unlinked
//! issuers, missing extensions and combinations no CA here would sign.
//! The general DER and name checks are shared with production.
use super::*;

impl Profile<'_> {
    pub(crate) fn fixture_names(self, names: &[&str]) -> Result<Self, Error> {
        self.with_names(&GeneralName::hosts(names)?)
    }
}

pub struct FixtureTbs {
    tbs: Vec<u8>,
    algorithm: SignatureAlgorithm,
}

impl FixtureTbs {
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut impl straumr_crypto::rng::CryptoRng,
    ) -> Result<Certificate, Error> {
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }

    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    pub fn finish(self, signature: &[u8]) -> Result<Certificate, Error> {
        let der = encode_sequence(&crate::x509::signed::signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ));
        Certificate::from_der(der)
    }

    fn signed_by(self, signer: &CertSigner) -> Result<Certificate, Error> {
        // system source: prepared certificates accept another RNG
        self.sign_with_rng(signer, &mut straumr_base::entropy::OsRng)
    }
}

impl Certificate {
    #[cfg(test)]
    pub(crate) fn fixture_with_extensions(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> crate::x509::CertificateInspection {
        let algorithm = signer.algorithm_identifier();
        let tbs = build_tbs_raw(
            serial,
            issuer.to_name().unwrap().to_der(),
            subject.to_name().unwrap().to_der(),
            validity,
            &key.to_spki_der(),
            &algorithm,
            extensions,
        )
        .unwrap();
        let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
        crate::x509::CertificateInspection::from_der(encode_sequence(
            &[tbs, algorithm, signature].concat(),
        ))
        .unwrap()
    }

    pub(crate) fn fixture_tbs(
        algorithm: SignatureAlgorithm,
        issuer: &dyn ToName,
        grant: Result<Profile<'_>, Error>,
    ) -> Result<FixtureTbs, Error> {
        crate::x509::signer::check_issuance(algorithm)?;
        let grant = grant?;
        let issuer = issuer.to_field(NameField::Issuer)?;
        let subject = grant.subject.to_field(NameField::Subject)?;
        let algid = algorithm.algorithm_identifier();
        let serial = grant.serial.for_issuance()?;
        issuer.check_for_signing(NameField::Issuer)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Certificate, &grant.extensions)?;
        let tbs = Issuance {
            serial,
            issuer: &issuer,
            subject: &subject,
            key: grant.key,
            validity: SigningWindow::new(grant.validity)?,
            extensions: &grant.extensions,
        }
        .encode(&algid);
        check_tbs_for_signing(&tbs, &algid, |_, _, _, _| Ok::<_, Error>(()))?;
        Ok(FixtureTbs { tbs, algorithm })
    }
    pub(crate) fn fixture(
        signer: &CertSigner,
        issuer: &dyn ToName,
        grant: Result<Profile<'_>, Error>,
    ) -> Result<Certificate, Error> {
        Self::fixture_tbs(signer.algorithm(), issuer, grant)?.signed_by(signer)
    }
    pub(crate) fn fixture_self(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::fixture(
            signer,
            &name,
            Ok(Profile::from_extensions(
                &name,
                &signer.public_key(),
                validity,
                serial,
                extensions,
            )),
        )
    }
    pub(crate) fn fixture_self_hosts(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        hosts: &[&str],
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::fixture(
            signer,
            &name,
            Profile::new(&name, &signer.public_key(), validity, serial, role).fixture_names(hosts),
        )
    }
    pub(crate) fn fixture_private(
        key: &AnyPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        hosts: &[&str],
    ) -> Result<Certificate, Error> {
        Self::fixture_self_hosts(
            &CertSigner::try_from(key)?,
            subject,
            validity,
            serial,
            role,
            hosts,
        )
    }
}
