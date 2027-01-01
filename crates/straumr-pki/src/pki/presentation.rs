//! Index the peer's presentation before choosing a path. Repeated DER
//! identifies a single candidate but can supply several distinct responses.
use super::{Fault, revocation::Staple};
use alloc::{collections::BTreeMap, vec::Vec};

pub(crate) struct Presentation<'a> {
    pub(super) chain: &'a [Vec<u8>],
    by_der: BTreeMap<&'a [u8], Occurrence<'a>>,
}

pub(crate) struct Occurrence<'a> {
    pub(crate) first: crate::ChainIndex,
    pub(crate) responses: Vec<(crate::OcspIndex, &'a [u8])>,
}

#[cfg(test)]
impl<'a> Presentation<'a> {
    pub(crate) fn fixture(
        chain: &'a [Vec<u8>],
        ocsp: &'a [Option<Vec<u8>>],
    ) -> Result<Self, Fault> {
        assert!(ocsp.len() <= chain.len());
        super::check_chain_size(chain)?;
        Ok(Self::index(chain, |i| ocsp.get(i.0)?.as_deref()))
    }
}
impl<'a> Presentation<'a> {
    pub(crate) fn peer(chain: &'a crate::pki::CertChain) -> Result<Self, Fault> {
        super::check_limits(chain.as_slice())?;
        Ok(Self::index(chain.as_slice(), |i| chain.ocsp_response(i)))
    }
    pub(super) fn bare(chain: &'a [Vec<u8>]) -> Result<Self, Fault> {
        super::check_chain_size(chain)?;
        Ok(Self::index(chain, |_| None))
    }

    fn index(chain: &'a [Vec<u8>], ocsp: impl Fn(crate::OcspIndex) -> Option<&'a [u8]>) -> Self {
        let mut by_der = BTreeMap::new();
        for (index, cert) in chain.iter().enumerate() {
            let row = by_der.entry(cert.as_slice()).or_insert_with(|| Occurrence {
                first: crate::ChainIndex(index),
                responses: Vec::new(),
            });
            if let Some(response) = ocsp(crate::OcspIndex(index)) {
                row.responses.push((crate::OcspIndex(index), response));
            }
        }
        Self { chain, by_der }
    }

    pub(crate) fn occurrences(&self, der: &[u8]) -> Option<&Occurrence<'_>> {
        self.by_der.get(der)
    }
    pub(crate) fn first_sent(&self, der: &[u8]) -> Option<crate::ChainIndex> {
        self.occurrences(der).map(|row| row.first)
    }
    pub(super) fn staples(&self, der: &[u8]) -> Vec<Staple> {
        let Some(row) = self.occurrences(der) else {
            return Vec::new();
        };
        Self::responses(row).collect()
    }

    fn responses(row: &Occurrence<'_>) -> impl Iterator<Item = Staple> {
        row.responses
            .iter()
            .map(move |&(entry, bytes)| Staple::read(row.first, entry, bytes))
    }
}
#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
impl Presentation<'_> {
    pub(super) fn all_staples(&self) -> BTreeMap<crate::OcspIndex, Staple> {
        self.by_der
            .values()
            .flat_map(Self::responses)
            .map(|staple| (staple.entry, staple))
            .collect()
    }
}

#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
#[derive(Clone, Copy)]
pub(crate) struct SuppliedPath<'a> {
    pub(super) sent: &'a Presentation<'a>,
    pub(super) path: &'a [Vec<u8>],
    pub(super) anchor: &'a super::TrustAnchor,
}

#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
impl<'a> Presentation<'a> {
    pub(crate) fn supplied(
        &'a self,
        path: &'a [Vec<u8>],
        anchor: &'a super::TrustAnchor,
    ) -> Result<Option<SuppliedPath<'a>>, Fault> {
        let mut meter = super::Collection::default();
        meter.room(path.len())?;
        for cert in path {
            meter.charge(cert.len(), || self.first_sent(cert))?;
        }
        let bound = path.first() == self.chain.first()
            && path
                .last()
                .is_some_and(|last| crate::CertSha256::of_der(last) == anchor.cert_sha256)
            && (1..path.len()).all(|i| !path[..i].contains(&path[i]));
        Ok(bound.then_some(SuppliedPath {
            sent: self,
            path,
            anchor,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_share_a_position_and_keep_sparse_responses() {
        let chain = [alloc::vec![3], alloc::vec![4], alloc::vec![3]];
        let evidence = [None, None, Some(alloc::vec![1])];
        let view = Presentation::fixture(&chain, &evidence).unwrap();
        let row = view.occurrences(&[3]).unwrap();
        assert_eq!(row.first, crate::model::ChainIndex(0));
        assert_eq!(row.responses, [(crate::OcspIndex(2), &[1][..])]);
        let responses = view.staples(&[3]);
        assert_eq!(
            (responses[0].first, responses[0].entry),
            (crate::ChainIndex(0), crate::OcspIndex(2))
        );
        let peer = crate::pki::CertChain::new(chain.to_vec())
            .unwrap()
            .with_responses(&evidence);
        assert_eq!(
            Presentation::peer(&peer)
                .unwrap()
                .occurrences(&[3])
                .unwrap()
                .responses,
            row.responses
        );
        assert!(
            std::panic::catch_unwind(|| crate::pki::CertChain::new(chain[..2].to_vec())
                .unwrap()
                .with_responses(&evidence))
            .is_err()
        );
    }
}
