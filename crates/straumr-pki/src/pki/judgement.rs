use super::limits::DETAILS;
use crate::telemetry::Event;
use alloc::vec::Vec;
use straumr_base::ids::{JudgementId, SearchId};
use straumr_diagnostics::report;

/// One judgement of a peer, by the number in all the events about it. There is none if nobody
/// listens as it begins, and then nothing about it is told or collected.
#[derive(Clone, Copy, Debug)]
pub struct Judgement(Option<JudgementId>);
impl Judgement {
    /// A new one for each peer that is judged.
    pub fn begin() -> Self {
        Self(Event::judgement_enabled().then(JudgementId::next))
    }

    pub(crate) fn certificate<T>(
        self,
        result: Result<T, super::Fault>,
    ) -> Result<T, crate::CertificateError> {
        result.map_err(|fault| crate::CertificateError::from(fault).of_judgement(self.0))
    }
    /// The number in the events and in the refusal, if somebody listens.
    pub fn id(self) -> Option<JudgementId> {
        self.0
    }
}
#[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
impl Judgement {
    pub(crate) fn detail(self, detail: crate::model::PkiSystemDetail) {
        if let Some(judgement) = self.0 {
            report!(Event::PkiSystemDetail { judgement, detail });
        }
    }
}
#[cfg(feature = "system-trust")]
impl Judgement {
    /// What the system had said about a peer that is refused.
    pub(crate) fn system(self, verdict: crate::model::PkiSystemVerdict) {
        if let Some(judgement) = self.0 {
            report!(Event::PkiSystemVerdict { judgement, verdict });
        }
    }
}

#[derive(Clone, Copy)]
struct SearchContext {
    judgement: JudgementId,
    search: SearchId,
}

use crate::CertificateRejection;
use crate::model::{CrlRejection, PkiCrl};
#[derive(Clone, Copy)]
pub(super) enum PathIssuer {
    Anchor(crate::CertSha256),
    Intermediate(crate::CertSha256),
}

#[derive(Clone, Copy)]
pub(super) enum SearchDetail {
    CertificateRejected {
        index: crate::ChainIndex,
        cause: CertificateRejection,
    },
    PathRejected {
        child_index: crate::ChainIndex,
        issuer: PathIssuer,
        cause: CertificateRejection,
    },
    CrlSkipped {
        child_index: Option<crate::ChainIndex>,
        issuer: crate::CertSha256,
        list: PkiCrl,
        cause: CrlRejection,
    },
}

#[derive(PartialEq, Eq)]
enum Issuer {
    Certificate(crate::CertSha256),
    Key(crate::SpkiSha256),
}
impl From<crate::SpkiSha256> for Issuer {
    fn from(key: crate::SpkiSha256) -> Self {
        Self::Key(key)
    }
}
/// The details of one search for a path.
pub(super) struct Trail {
    /// The numbers of the judgement and the search. None if there is nobody to tell, or no
    /// more to be told.
    open: Option<SearchContext>,
    issuers: Vec<Issuer>,
    told: Vec<Event>,
}

#[cfg(feature = "system-trust")]
impl Trail {
    pub(super) fn staple_skipped(
        &mut self,
        index: crate::OcspIndex,
        child_index: crate::ChainIndex,
        issuer: Option<crate::SpkiSha256>,
        cause: crate::model::StapleRejection,
    ) {
        let Some(context) = self.open else { return };
        let detail = Event::PkiStapleSkipped {
            judgement: context.judgement,
            search: context.search,
            index,
            child_index,
            issuer: issuer.map(|key| self.issuer(key.into())),
            cause,
        };
        self.record(context, detail);
    }
}

impl Trail {
    pub(super) fn new(judgement: Judgement) -> Self {
        Self {
            open: judgement.0.map(|judgement| SearchContext {
                judgement,
                search: SearchId::next(),
            }),
            issuers: Vec::new(),
            told: Vec::new(),
        }
    }

    // At most one new issuer per distinct detail, including the first omitted one.
    fn issuer(&mut self, key: Issuer) -> crate::model::IssuerOrdinal {
        crate::model::IssuerOrdinal(
            self.issuers
                .iter()
                .position(|seen| seen == &key)
                .unwrap_or_else(|| {
                    self.issuers.push(key);
                    self.issuers.len() - 1
                }),
        )
    }

    pub(super) fn tell(&mut self, detail: SearchDetail) {
        let Some(context) = self.open else {
            return;
        };
        let judgement = context.judgement;
        let search = context.search;
        let detail = match detail {
            SearchDetail::CertificateRejected { index, cause } => Event::PkiCertificateRejected {
                judgement,
                search,
                index,
                cause,
            },
            SearchDetail::PathRejected {
                child_index,
                issuer,
                cause,
            } => {
                // The same certificate keeps its ordinal in either role.
                let (fingerprint, anchor) = match issuer {
                    PathIssuer::Anchor(cert) => (cert, true),
                    PathIssuer::Intermediate(cert) => (cert, false),
                };
                Event::PkiPathRejected {
                    judgement,
                    search,
                    child_index,
                    issuer: self.issuer(Issuer::Certificate(fingerprint)),
                    anchor,
                    cause,
                }
            }
            SearchDetail::CrlSkipped {
                child_index,
                issuer,
                list,
                cause,
            } => Event::PkiCrlSkipped {
                judgement,
                search,
                child_index,
                issuer: self.issuer(Issuer::Certificate(issuer)),
                list,
                cause,
            },
        };
        self.record(context, detail);
    }

    fn record(&mut self, SearchContext { judgement, search }: SearchContext, detail: Event) {
        if self.told.contains(&detail) {
            return;
        }
        if self.told.len() == DETAILS {
            self.open = None;
            report!(Event::PkiDetailOmitted { judgement, search });
            return;
        }
        self.told.push(detail);
        report!(detail);
    }
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
impl Judgement {
    pub fn silent() -> Self {
        Self(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CertificateRejection as Cause;
    use straumr_test_support::observed_as;

    #[test]
    fn distinct_issuers_survive_deduplication() {
        let (_, events) = observed_as::<crate::telemetry::Event, _>(|| {
            let mut trail = Trail::new(Judgement::begin());
            let first = crate::CertSha256::of_der(&[1; 32]);
            for issuer in [
                PathIssuer::Intermediate(first),
                PathIssuer::Intermediate(first),
                PathIssuer::Intermediate(crate::CertSha256::of_der(&[2; 32])),
                PathIssuer::Anchor(first),
            ] {
                trail.tell(SearchDetail::PathRejected {
                    child_index: crate::model::ChainIndex(0),
                    issuer,
                    cause: Cause::Expired,
                });
            }
        });
        assert!(matches!(
            events[..],
            [
                Event::PkiPathRejected {
                    issuer: crate::model::IssuerOrdinal(0),
                    ..
                },
                Event::PkiPathRejected {
                    issuer: crate::model::IssuerOrdinal(1),
                    anchor: false,
                    ..
                },
                Event::PkiPathRejected {
                    issuer: crate::model::IssuerOrdinal(0),
                    anchor: true,
                    ..
                }
            ]
        ));
    }

    /// Only something new uses up what may be told, and only something new is left out.
    #[test]
    fn a_search_tells_each_detail_once_and_not_too_many() {
        let ((), events) = observed_as::<crate::telemetry::Event, _>(|| {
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
                    tell(crate::model::ChainIndex(index));
                }
                for index in [DETAILS, 0, DETAILS + 1] {
                    tell(crate::model::ChainIndex(index));
                }
            }
        });
        assert_eq!(events.len(), 2 * (DETAILS + 1));
        let mut numbers = Vec::new();
        for told in events.chunks(DETAILS + 1) {
            let (last, details) = told.split_last().unwrap();
            let Event::PkiDetailOmitted { judgement, search } = *last else {
                panic!("{last:?}");
            };
            numbers.push((judgement, search));
            for (at, detail) in details.iter().enumerate() {
                let expected = Event::PkiCertificateRejected {
                    judgement,
                    search,
                    index: crate::model::ChainIndex(at),
                    cause: Cause::Expired,
                };
                assert_eq!(*detail, expected);
            }
        }
        let [(one, first), (other, second)] = numbers[..] else {
            panic!("{numbers:?}");
        };
        assert_eq!(one, other);
        assert!(one.get() < first.get() && first < second);
    }

    #[test]
    fn silent_search_does_not_report() {
        let (_, events) = straumr_test_support::observed(|| {
            Trail::new(Judgement(None)).tell(SearchDetail::CertificateRejected {
                index: crate::ChainIndex(0),
                cause: CertificateRejection::Expired,
            });
        });
        assert!(events.is_empty());
    }
}
