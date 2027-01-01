//! The platform-selected paths have one allowance, independent of the peer pool.
//! Only a checked aggregate can yield a single checked chain.
use alloc::vec::Vec;

pub(crate) struct Paths(Vec<Vec<Vec<u8>>>);
pub(crate) struct Chain(Vec<Vec<u8>>);

impl Chain {
    pub(crate) fn entries(&self) -> &[Vec<u8>] {
        &self.0
    }
}
#[cfg(any(test, target_os = "macos", feature = "test-support"))]
impl Chain {
    pub(crate) fn alone(self) -> Paths {
        Paths(alloc::vec![self.0])
    }
}

impl Paths {
    pub(crate) fn chains(&self) -> &[Vec<Vec<u8>>] {
        &self.0
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) fn single(self) -> Option<Chain> {
        let [chain] = self.0.try_into().ok()?;
        Some(Chain(chain))
    }
}

#[cfg(any(test, feature = "test-support", windows, target_os = "macos"))]
mod build {
    use super::{Paths, Vec};
    use crate::CertificateError;
    use crate::pki::{PoolMeter, Presentation};

    #[derive(Default)]
    pub(crate) struct Builder {
        meter: PoolMeter,
        paths: Vec<Vec<Vec<u8>>>,
    }
    impl Builder {
        pub(crate) fn room(&self, count: usize) -> Result<(), CertificateError> {
            Ok(self.meter.room(count)?)
        }
        pub(crate) fn begin(&mut self) -> Result<BuildingChain<'_>, CertificateError> {
            PoolMeter::default().room(self.paths.len().saturating_add(1))?;
            let entries = self.paths.push_mut(Vec::new());
            Ok(BuildingChain {
                meter: &mut self.meter,
                entries,
            })
        }
        pub(crate) fn finish(self) -> Paths {
            Paths(self.paths)
        }
    }
    pub(crate) struct BuildingChain<'a> {
        meter: &'a mut PoolMeter,
        entries: &'a mut Vec<Vec<u8>>,
    }
    impl BuildingChain<'_> {
        pub(crate) fn push(
            &mut self,
            der: &[u8],
            sent: &Presentation<'_>,
        ) -> Result<(), CertificateError> {
            self.meter.charge(der.len(), || sent.first_sent(der))?;
            self.entries.push(der.to_vec());
            Ok(())
        }
    }
}
#[cfg(any(test, feature = "test-support"))]
mod checked {
    use super::{Chain, Paths, Vec, build::Builder};
    use crate::{
        CertificateError,
        pki::{PoolMeter, Presentation},
    };
    impl Paths {
        pub(crate) fn check(
            raw: Vec<Vec<Vec<u8>>>,
            sent: &Presentation<'_>,
        ) -> Result<Self, CertificateError> {
            let mut builder = Builder::default();
            builder.room(raw.len())?;
            builder.room(raw.iter().flatten().count())?;
            for chain in raw {
                let mut next = builder.begin()?;
                for der in chain {
                    next.push(&der, sent)?;
                }
            }
            Ok(builder.finish())
        }
    }
    impl Chain {
        pub(crate) fn check(
            raw: Vec<Vec<u8>>,
            sent: &Presentation<'_>,
        ) -> Result<Self, CertificateError> {
            PoolMeter::check(raw.iter(), |_, der| sent.first_sent(der))?;
            Ok(Chain(raw))
        }
    }
}
#[cfg(any(windows, target_os = "macos"))]
pub(crate) use build::Builder;
