//! What holds the diagnostics about one peer together, and keeps them few.
//!
//! A judgement is told once, by [`Finalizer::settle`], whatever refused the peer. Everything
//! else is a detail on the way there. What a call returns to the application that made it is
//! told by its result alone, so a [`CertificatePolicy`](super::CertificatePolicy) asked by
//! itself gives details and no verdict.
use crate::tls::Error;
use crate::x509::limits::DETAILS;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use straumr_diagnostics::{Event, TlsRole, report};

/// The numbers of judgements and searches, from 1 on.
fn next_number() -> core::num::NonZeroU64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    straumr_diagnostics::allocate(&LAST)
}

/// One judgement of a peer, by the number in all the events about it. There is none if nobody
/// listens as it begins, and then nothing about it is told or collected.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Judgement(Option<core::num::NonZeroU64>);

/// Only the outer handshake gets this consuming handle. Searches, rechecks
/// and platform callbacks receive only the copyable correlation token.
pub(crate) struct Finalizer(Judgement);

impl Judgement {
    pub(crate) fn handshake() -> (Self, Finalizer) {
        let token = Self::begin();
        (token, Finalizer(token))
    }

    pub(crate) fn begin() -> Self {
        Self(Event::judgement_enabled().then(next_number))
    }

    /// The result of a check, with this number on its refusal.
    pub(crate) fn mark<T>(self, result: Result<T, Error>) -> Result<T, Error> {
        match result {
            Err(Error::Certificate(refusal)) => Err(Error::Certificate(
                refusal.of_judgement(self.0.map(core::num::NonZeroU64::get)),
            )),
            other => other,
        }
    }
}
impl Finalizer {
    /// The end of a handshake's judgement by the side that is `role`. That a peer could not be
    /// judged is no refusal.
    pub(crate) fn settle<T>(self, role: TlsRole, result: Result<T, Error>) -> Result<T, Error> {
        let result = self.0.mark(result);
        if let (Some(judgement), Err(Error::Certificate(refusal))) = (self.0.0, &result) {
            report!(Event::TlsPeerRefused {
                judgement: judgement.get(),
                role,
                cause: refusal.reason().diagnostic(),
                alert: straumr_diagnostics::TlsAlertCode(refusal.alert().as_u8()),
                index: refusal.position(),
                ocsp_index: refusal.ocsp_position(),
            });
        }
        result
    }
}
impl Judgement {
    /// What the system had said about a peer that is refused.
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn system(self, verdict: straumr_diagnostics::TlsSystemVerdict) {
        if let Some(judgement) = self.0 {
            report!(Event::TlsSystemVerdict {
                judgement: judgement.get(),
                verdict
            });
        }
    }
}

#[derive(Clone, Copy)]
struct SearchContext {
    judgement: core::num::NonZeroU64,
    search: core::num::NonZeroU64,
}

use straumr_diagnostics::{CertificateRejection, CrlRejection, TlsCrl};
pub(super) enum SearchDetail {
    CertificateRejected {
        index: usize,
        cause: CertificateRejection,
    },
    PathRejected {
        child_index: usize,
        issuer: [u8; 32],
        anchor: bool,
        cause: CertificateRejection,
    },
    CrlSkipped {
        child_index: Option<usize>,
        issuer: [u8; 32],
        list: TlsCrl,
        cause: CrlRejection,
    },
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    StapleSkipped {
        index: usize,
        child_index: usize,
        issuer: Option<[u8; 32]>,
        cause: straumr_diagnostics::StapleRejection,
    },
}

/// The details of one search for a path.
pub(super) struct Trail {
    /// The numbers of the judgement and the search. None if there is nobody to tell, or no
    /// more to be told.
    open: Option<SearchContext>,
    issuers: Vec<[u8; 32]>,
    told: Vec<Event>,
}

impl Trail {
    pub(super) fn new(judgement: Judgement) -> Self {
        Self {
            open: judgement.0.map(|judgement| SearchContext {
                judgement,
                search: next_number(),
            }),
            issuers: Vec::new(),
            told: Vec::new(),
        }
    }

    // At most one new issuer per distinct detail, including the first omitted one.
    fn issuer(&mut self, key: [u8; 32]) -> usize {
        self.issuers
            .iter()
            .position(|&seen| seen == key)
            .unwrap_or_else(|| {
                self.issuers.push(key);
                self.issuers.len() - 1
            })
    }

    pub(super) fn tell(&mut self, detail: SearchDetail) {
        let Some(context) = self.open else {
            return;
        };
        let judgement = context.judgement.get();
        let search = context.search.get();
        let detail = match detail {
            SearchDetail::CertificateRejected { index, cause } => Event::TlsCertificateRejected {
                judgement,
                search,
                index,
                cause,
            },
            SearchDetail::PathRejected {
                child_index,
                issuer,
                anchor,
                cause,
            } => Event::TlsPathRejected {
                judgement,
                search,
                child_index,
                issuer: self.issuer(issuer),
                anchor,
                cause,
            },
            SearchDetail::CrlSkipped {
                child_index,
                issuer,
                list,
                cause,
            } => Event::TlsCrlSkipped {
                judgement,
                search,
                child_index,
                issuer: self.issuer(issuer),
                list,
                cause,
            },
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            SearchDetail::StapleSkipped {
                index,
                child_index,
                issuer,
                cause,
            } => Event::TlsStapleSkipped {
                judgement,
                search,
                index,
                child_index,
                issuer: issuer.map(|key| self.issuer(key)),
                cause,
            },
        };
        if self.told.contains(&detail) {
            return;
        }
        if self.told.len() == DETAILS {
            self.open = None;
            report!(Event::TlsDetailOmitted { judgement, search });
            return;
        }
        self.told.push(detail);
        report!(detail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_diagnostics::CertificateRejection as Cause;
    use straumr_test_support::observed;

    /// The position of the certificate and that of the response are two things, and what is
    /// no refusal is not told.
    #[test]
    fn the_end_is_told_in_the_words_of_the_error() {
        use crate::tls::pki::{CertificateReason, Fault};
        let fault = Fault {
            ocsp_position: Some(2),
            ..Fault::at(CertificateReason::Revoked, 1)
        };
        let ((), events) = observed(|| {
            let (judgement, finish) = Judgement::handshake();
            let checked = judgement.mark::<()>(Err(fault.clone().into()));
            let told = finish.settle(TlsRole::Server, judgement.mark(checked));
            let error = told.unwrap_err();
            assert_eq!(error, fault.into());
            assert_eq!(
                error.certificate().unwrap().judgement(),
                judgement.0.map(core::num::NonZeroU64::get)
            );
            let other = Error::NoVerificationTime;
            let told = Judgement::handshake()
                .1
                .settle::<()>(TlsRole::Server, Err(other.clone()));
            assert_eq!(told, Err(other));
            assert_eq!(
                Judgement::handshake().1.settle(TlsRole::Server, Ok(7)),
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
            (role, cause, alert.0),
            (TlsRole::Server, Cause::Revoked, 44)
        );
        assert_eq!((index, ocsp_index), (Some(1), Some(2)));
    }

    /// A refusal from before says nothing of a judgement that nobody listened to.
    #[test]
    fn without_a_listener_there_is_no_number_and_no_event() {
        use crate::tls::pki::CertificateReason;
        let (told, events) = observed(|| {
            let refusal = || Err(Error::Certificate(CertificateReason::Purpose.into()));
            let numbered = Judgement::begin().mark::<()>(refusal());
            assert!(
                numbered
                    .as_ref()
                    .unwrap_err()
                    .certificate()
                    .unwrap()
                    .judgement()
                    .is_some()
            );
            let silent = Judgement(None);
            Trail::new(silent).tell(SearchDetail::CertificateRejected {
                index: 0,
                cause: Cause::Expired,
            });
            Finalizer(silent).settle(TlsRole::Client, numbered)
        });
        assert_eq!(told.unwrap_err().certificate().unwrap().judgement(), None);
        assert_eq!(events, []);
    }

    #[test]
    fn distinct_issuers_survive_deduplication() {
        let (_, events) = observed(|| {
            let mut trail = Trail::new(Judgement::begin());
            for issuer in [[1; 32], [1; 32], [2; 32]] {
                trail.tell(SearchDetail::PathRejected {
                    child_index: 0,
                    issuer,
                    anchor: false,
                    cause: Cause::Expired,
                });
            }
        });
        assert!(matches!(
            events[..],
            [
                Event::TlsPathRejected { issuer: 0, .. },
                Event::TlsPathRejected { issuer: 1, .. }
            ]
        ));
    }

    /// Only something new uses up what may be told, and only something new is left out.
    #[test]
    fn a_search_tells_each_detail_once_and_not_too_many() {
        let ((), events) = observed(|| {
            let judgement = Judgement::begin();
            for _search in 0..2 {
                let mut trail = Trail::new(judgement);
                let mut tell = |index| {
                    trail.tell(SearchDetail::CertificateRejected {
                        index,
                        cause: Cause::Expired,
                    });
                };
                for index in (0..DETAILS).chain(0..DETAILS) {
                    tell(index);
                }
                for index in [DETAILS, 0, DETAILS + 1] {
                    tell(index);
                }
            }
        });
        assert_eq!(events.len(), 2 * (DETAILS + 1));
        let mut numbers = Vec::new();
        for told in events.chunks(DETAILS + 1) {
            let (last, details) = told.split_last().unwrap();
            let Event::TlsDetailOmitted { judgement, search } = *last else {
                panic!("{last:?}");
            };
            numbers.push((judgement, search));
            for (at, detail) in details.iter().enumerate() {
                let expected = Event::TlsCertificateRejected {
                    judgement,
                    search,
                    index: at,
                    cause: Cause::Expired,
                };
                assert_eq!(*detail, expected);
            }
        }
        let [(one, first), (other, second)] = numbers[..] else {
            panic!("{numbers:?}");
        };
        assert_eq!(one, other);
        assert!(one < first && first < second);
    }
}
