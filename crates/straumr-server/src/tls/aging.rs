//! A certificate that is served out of its time. Clients see that and the server does not, so
//! an operator hears of it here.
use std::sync::atomic::{AtomicU8, Ordering};
use straumr_base::panics::contain;
use straumr_diagnostics::{Event, ServerIdentityStage as Stage, report};
use straumr_time::WallClock;
use straumr_tls::x509::{Certificate, Validity};

/// Local warning history is independent of the diagnostics vocabulary.
enum Warning {
    Early,
    Ending,
    Expired,
}
impl Warning {
    fn report(self) -> (u8, Stage) {
        match self {
            Self::Early => (1, Stage::NotYetValid),
            Self::Ending => (2, Stage::Ending),
            Self::Expired => (4, Stage::Expired),
        }
    }
}

/// The time of the leaf that an acceptor serves, and what has been told of it. It lasts for as
/// long as that leaf is served, whatever else is replaced.
///
/// Only the leaf counts. A certificate above it that is over can be one that clients do
/// without, sent for the sake of old ones.
pub(super) struct Aging {
    /// `None` if it cannot be read, which nobody serves.
    validity: Option<Validity>,
    /// A bit for each [`Warning`]. The clock can be set, and go back.
    told: AtomicU8,
}

impl Aging {
    pub fn of(leaf: Vec<u8>) -> Self {
        let certificate = Certificate::from_der(leaf).ok();
        Self {
            validity: certificate.and_then(|certificate| certificate.validity().ok()),
            told: AtomicU8::new(0),
        }
    }

    /// Tell what is new. The clock is the application's, and is asked only for this here. So
    /// it is not asked if nobody would hear, and its panic is no failure of whoever serves.
    pub fn look(&self, clock: &dyn WallClock) {
        if !Event::identity_enabled() {
            return;
        }
        let mut now = None;
        contain(|| now = straumr_time::unix(clock));
        if let Some(event) = now.and_then(|now| self.news(now.as_secs())) {
            // diagnostics only: an acceptor can be that of several servers, or of none.
            report!(event);
        }
    }

    fn news(&self, now: u64) -> Option<Event> {
        let validity = self.validity.as_ref()?;
        let (stage, not_before, not_after) = stage(validity, now)?;
        let (bit, stage) = stage.report();
        let told = self.told.fetch_or(bit, Ordering::Relaxed);
        (told & bit == 0).then_some(Event::ServerIdentityAges {
            stage,
            not_before,
            not_after,
        })
    }
}

/// Both ends belong to it, as for whoever verifies it.
fn stage(validity: &Validity, now: u64) -> Option<(Warning, u64, u64)> {
    let not_before = validity.not_before.to_unix_checked().unwrap_or(0);
    let not_after = validity.not_after.to_unix_checked().unwrap_or(0);
    let left = not_after.saturating_sub(now);
    let stage = if now > not_after {
        Warning::Expired
    } else if now < not_before {
        Warning::Early
    } else if u128::from(left) * crate::tuning::certificate::WARNING_DIVISOR
        < u128::from(not_after - not_before)
    {
        Warning::Ending
    } else {
        return None;
    };
    Some((stage, not_before, not_after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_tls::x509::Time;

    #[test]
    fn settings_certificate_dates() {
        use crate::tuning::certificate::{BACKDATE, LIFETIME, WARNING_DIVISOR};
        struct Clock;
        let now = 1_800_000_000;
        impl WallClock for Clock {
            fn unix(&self) -> Option<std::time::Duration> {
                Some(std::time::Duration::from_secs(1_800_000_000))
            }
        }
        let id = super::super::Identity::self_signed_with_sources(
            &["localhost"],
            &Clock,
            &mut super::super::OsRng,
        )
        .unwrap();
        let v = Aging::of(id.0.chain().leaf().to_vec()).validity.unwrap();
        assert_eq!(v.not_before.to_unix_checked().unwrap(), now - BACKDATE);
        assert_eq!(v.not_after.to_unix_checked().unwrap(), now + LIFETIME);
        assert_eq!(WARNING_DIVISOR, 10);
        assert!(
            include_str!("../../../../docs/timeouts-and-errors.md")
                .contains("less than a tenth of its time left")
        );
        assert!(
            include_str!("../../../straumr-diagnostics/src/server.rs")
                .contains("Less than a tenth of it is left")
        );
    }

    fn aging(from: u64, to: u64) -> Aging {
        Aging {
            validity: Some(Validity::new(Time::from_unix(from), Time::from_unix(to))),
            told: AtomicU8::new(0),
        }
    }

    fn stages(aging: &Aging, times: &[u64]) -> Vec<Option<Stage>> {
        let news = times.iter().map(|&now| match aging.news(now)? {
            Event::ServerIdentityAges { stage, .. } => Some(stage),
            other => panic!("{other:?}"),
        });
        news.collect()
    }

    #[test]
    fn each_stage_is_told_once_and_at_its_boundary() {
        let year = aging(1000, 2000);
        let (early, ending, over) = (
            Some(Stage::NotYetValid),
            Some(Stage::Ending),
            Some(Stage::Expired),
        );
        assert_eq!(
            stages(&year, &[999, 0, 1000, 1900, 1901, 2000, 2001, 9999]),
            [early, None, None, None, ending, None, over, None]
        );
        // The clock was set back, and nothing is new.
        assert_eq!(stages(&year, &[1950, 999, 2001]), [None, None, None]);
        // Whoever finds it over does not hear that it will be.
        let late = aging(1000, 2000);
        assert_eq!(stages(&late, &[2001, 2001]), [over, None]);
    }

    #[test]
    fn a_short_time_is_not_rounded_away() {
        assert_eq!(
            stages(&aging(100, 109), &[108, 109]),
            [None, Some(Stage::Ending)]
        );
        // It is valid for a single second, and has nothing left of it.
        assert_eq!(
            stages(&aging(100, 100), &[100, 101]),
            [None, Some(Stage::Expired)]
        );
    }
}
