//! What holds the diagnostics about one peer together, and keeps them few.
//!
//! A judgement is told once, by [`Finalizer::settle`], whatever refused the peer. Everything
//! else is a detail on the way there. What a call returns to the application that made it is
//! told by its result alone, so a [`CertificatePolicy`](super::CertificatePolicy) asked by
//! itself gives details and no verdict.
use super::Error;
use crate::model::TlsRole;
use crate::telemetry::Event;
use straumr_pki::Judgement;

use straumr_diagnostics::report;
/// Only the outer handshake gets this consuming handle. Searches, rechecks
/// and platform callbacks receive only the copyable correlation token.
pub(crate) struct Finalizer(Judgement);

impl Finalizer {
    pub(crate) fn handshake() -> (Judgement, Finalizer) {
        let token = Judgement::begin();
        (token, Finalizer(token))
    }
    /// The result of a check, with this number on its refusal.
    pub(crate) fn mark<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        match result {
            Err(Error::Certificate(refusal)) => {
                Err(Error::Certificate(refusal.of_judgement(self.0.id())))
            }
            other => other,
        }
    }
}
impl Finalizer {
    /// The end of a handshake's judgement by the side that is `role`. That a peer could not be
    /// judged is no refusal.
    pub(crate) fn settle<T>(self, role: TlsRole, result: Result<T, Error>) -> Result<T, Error> {
        let result = self.mark(result);
        if let (Some(judgement), Err(Error::Certificate(refusal))) = (self.0.id(), &result) {
            report!(Event::TlsPeerRefused {
                judgement,
                role,
                cause: refusal.reason().diagnostic(),
                alert: refusal.alert(),
                index: refusal.position(),
                ocsp_index: refusal.ocsp_position(),
            });
        }
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use straumr_pki::CertificateRejection as Cause;
    use straumr_test_support::observed_as;

    /// The position of the certificate and that of the response are two things, and what is
    /// no refusal is not told.
    #[test]
    fn the_end_is_told_in_the_words_of_the_error() {
        let fault = straumr_pki::CertificateError::new(straumr_pki::CertificateReason::Revoked)
            .at(straumr_pki::ChainIndex(1))
            .with_ocsp_position(straumr_pki::OcspIndex(2));
        let ((), events) = observed_as::<crate::telemetry::Event, _>(|| {
            let (judgement, finish) = Finalizer::handshake();
            let checked = finish.mark::<()>(Err(fault.clone().into()));
            let marked = finish.mark(checked);
            let told = finish.settle(TlsRole::Server, marked);
            let error = told.unwrap_err();
            assert_eq!(error, fault.into());
            assert_eq!(error.certificate().unwrap().judgement(), judgement.id());
            let other = Error::NoVerificationTime;
            let told = Finalizer::handshake()
                .1
                .settle::<()>(TlsRole::Server, Err(other.clone()));
            assert_eq!(told, Err(other));
            assert_eq!(
                Finalizer::handshake().1.settle(TlsRole::Server, Ok(7)),
                Ok(7)
            );
        });
        let [
            Event::TlsPeerRefused {
                judgement: _,
                role,
                cause,
                alert,
                index,
                ocsp_index,
            },
        ] = events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(
            (role, cause, alert.as_u8()),
            (TlsRole::Server, Cause::Revoked, 44)
        );
        assert_eq!((index.unwrap().0, ocsp_index.unwrap().0), (1, 2));
    }

    /// A refusal from before says nothing of a judgement that nobody listened to.
    #[test]
    fn without_a_listener_there_is_no_number_and_no_event() {
        use straumr_pki::CertificateReason;
        let (told, events) = observed_as::<crate::telemetry::Event, _>(|| {
            let refusal = || Err(Error::Certificate(CertificateReason::Purpose.into()));
            let numbered = Finalizer(Judgement::begin()).mark::<()>(refusal());
            assert!(
                numbered
                    .as_ref()
                    .unwrap_err()
                    .certificate()
                    .unwrap()
                    .judgement()
                    .is_some()
            );
            Finalizer(Judgement::silent()).settle(TlsRole::Client, numbered)
        });
        assert_eq!(told.unwrap_err().certificate().unwrap().judgement(), None);
        assert_eq!(events, []);
    }
}
