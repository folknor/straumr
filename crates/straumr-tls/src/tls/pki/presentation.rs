//! Index the peer's presentation before choosing a path. Repeated DER
//! identifies a single candidate but can supply several distinct responses.
use super::{CertificateReason, Fault, PathLimit, revocation::Staple};
use alloc::{collections::BTreeMap, vec::Vec};

pub(crate) struct Presentation<'a> {
    pub(super) chain: &'a [Vec<u8>],
    ocsp: &'a [Option<Vec<u8>>],
    by_der: BTreeMap<&'a [u8], Occurrence>,
}

pub(crate) struct Occurrence {
    pub(crate) first: usize,
    pub(crate) responses: Vec<usize>,
}

impl<'a> Presentation<'a> {
    pub(crate) fn new(chain: &'a [Vec<u8>], ocsp: &'a [Option<Vec<u8>>]) -> Result<Self, Fault> {
        super::check_chain_size(chain)?;
        if ocsp.len() > chain.len() {
            return Err(CertificateReason::Limit(PathLimit::CertificateCount).into());
        }
        let mut by_der = BTreeMap::new();
        for (index, cert) in chain.iter().enumerate() {
            let row = by_der.entry(cert.as_slice()).or_insert_with(|| Occurrence {
                first: index,
                responses: Vec::new(),
            });
            if ocsp.get(index).is_some_and(Option::is_some) {
                row.responses.push(index);
            }
        }
        Ok(Self {
            chain,
            ocsp,
            by_der,
        })
    }

    pub(crate) fn occurrences(&self, der: &[u8]) -> Option<&Occurrence> {
        self.by_der.get(der)
    }
    pub(crate) fn first_sent(&self, der: &[u8]) -> Option<usize> {
        self.occurrences(der).map(|row| row.first)
    }
    pub(super) fn staples(&self, der: &[u8]) -> Vec<Staple> {
        let Some(row) = self.occurrences(der) else {
            return Vec::new();
        };
        row.responses
            .iter()
            .map(|&entry| Staple::read(entry, self.ocsp[entry].as_ref().expect("indexed response")))
            .collect()
    }

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(super) fn all_staples(&self) -> BTreeMap<usize, Staple> {
        self.ocsp
            .iter()
            .enumerate()
            .filter_map(|(entry, data)| Some((entry, Staple::read(entry, data.as_ref()?))))
            .collect()
    }
}

#[test]
fn duplicates_share_a_position_and_keep_sparse_responses() {
    let chain = [alloc::vec![3], alloc::vec![4], alloc::vec![3]];
    let evidence = [None, None, Some(alloc::vec![1])];
    let view = Presentation::new(&chain, &evidence).unwrap();
    let row = view.occurrences(&[3]).unwrap();
    assert_eq!(row.first, 0);
    assert_eq!(row.responses, [2]);
    assert!(Presentation::new(&chain[..2], &evidence).is_err());
}
