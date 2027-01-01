//! That a search came to nothing, told once for each time that it was done.
use crate::model::{DiscoveryAction, DiscoveryCause, DiscoveryStage, ProxySettingsOrigin};
use std::sync::Arc;

/// Clones of the same cache result share one notice. Never hold a lock
/// across delivery, since a listener may repeat this lookup.
#[derive(Clone, Debug)]
pub(crate) struct Generation {
    id: straumr_base::ids::DiscoveryGeneration,
    told: Arc<std::sync::atomic::AtomicBool>,
    /// The last candidate whose server could not be reached. Only the portable search has any.
    pub(crate) missed: Option<(DiscoveryStage, crate::model::CandidateIndex)>,
}
impl Default for Generation {
    fn default() -> Self {
        Self {
            id: straumr_base::ids::DiscoveryGeneration::next(),
            told: Arc::default(),
            missed: None,
        }
    }
}
impl Generation {
    /// Native engines evaluate per target and supply no shared cache entry.
    /// Use the settings snapshot's notice for this stage. Portable loads
    /// can expire independently of settings and own their notice.
    pub(crate) fn for_failure<'a>(
        &'a self,
        why: &crate::error::PacUnreachable,
        load: &'a Self,
    ) -> &'a Self {
        match why {
            #[cfg(feature = "pac")]
            crate::error::PacUnreachable::Http(_) => load,
            crate::error::PacUnreachable::WinHttp(_)
            | crate::error::PacUnreachable::CfNetwork { .. } => {
                let _ = load;
                self
            }
        }
    }

    pub(crate) fn tell(
        &self,
        origin: Option<ProxySettingsOrigin>,
        stage: DiscoveryStage,
        candidate: Option<crate::model::CandidateIndex>,
        cause: DiscoveryCause,
        action: DiscoveryAction,
    ) {
        use std::sync::atomic::Ordering;
        if !self.told.swap(true, Ordering::Relaxed) {
            straumr_diagnostics::report!(crate::telemetry::Event::ProxyDiscovery {
                generation: self.id,
                origin,
                stage,
                candidate,
                cause,
                action
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_notices_follow_the_snapshot_and_stage() {
        let why = crate::error::PacUnreachable::WinHttp(12029);
        let automatic = DiscoveryStage::Automatic;
        let named = DiscoveryStage::Named;
        assert_eq!(why.diagnostic(), DiscoveryCause::WinHttp);
        let first = Generation::default();
        let script = Generation::default();
        let (_, events) = straumr_diagnostics::gather(|| {
            for (notice, stage) in [(&first, automatic), (&script, named), (&first, automatic)] {
                notice.for_failure(&why, &Generation::default()).tell(
                    None,
                    stage,
                    None,
                    why.diagnostic(),
                    DiscoveryAction::UseManualSettings,
                );
            }
        });
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level(), straumr_diagnostics::Level::Warn);
        assert_eq!(events[1].level(), straumr_diagnostics::Level::Warn);
    }

    #[test]
    fn a_cached_search_reports_once_and_a_fresh_one_again() {
        use straumr_diagnostics::{Level, gather};
        let first = Generation::default();
        let (_, events) = gather(|| {
            for (generation, why) in [
                (first.clone(), DiscoveryCause::Empty),
                (first, DiscoveryCause::Empty),
                (Generation::default(), DiscoveryCause::MissingEngine),
            ] {
                generation.tell(
                    Some(ProxySettingsOrigin::Application),
                    DiscoveryStage::Automatic,
                    None,
                    why,
                    DiscoveryAction::UseManualSettings,
                );
            }
        });
        let events = events.to_vec();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level(), Level::Debug);
        assert_eq!(events[1].level(), Level::Warn);
    }
}
