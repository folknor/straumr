//! A certificate that is served out of its time. Clients see that and the server does not, so
//! an operator hears of it here.
use std::sync::atomic::{AtomicU8, Ordering};
use straumr_base::panics::contain;
use straumr_diagnostics::{Event, ServerIdentityStage as Stage, report};
use straumr_time::WallClock;
use straumr_tls::x509::Validity;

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
    pub(super) generation: std::num::NonZeroU64,
    validity: Validity,
    /// A bit for each [`Warning`]. The clock can be set, and go back.
    told: AtomicU8,
}

impl Aging {
    pub fn of(validity: Validity) -> Self {
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            generation: straumr_diagnostics::allocate(&LAST),
            validity,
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
        let validity = &self.validity;
        let (stage, not_before, not_after) = stage(validity, now)?;
        let (bit, stage) = stage.report();
        let told = self.told.fetch_or(bit, Ordering::Relaxed);
        (told & bit == 0).then_some(Event::ServerIdentityAges {
            generation: self.generation,
            stage,
            not_before,
            not_after,
        })
    }
}

/// Both ends belong to it, as for whoever verifies it.
fn stage(validity: &Validity, now: u64) -> Option<(Warning, i128, i128)> {
    use straumr_tls::x509::{Time, ValidityError};
    let not_before = validity.not_before.unix_seconds();
    let not_after = validity.not_after.unix_seconds();
    let stage = match validity.check(&Time::from_unix(now)) {
        Err(ValidityError::Expired) => Warning::Expired,
        Err(ValidityError::NotYetValid) => Warning::Early,
        Ok(()) => {
            // Only an ordered interval can contain now.
            let left = not_after.abs_diff(i128::from(now));
            if left * crate::tuning::certificate::WARNING_DIVISOR >= not_after.abs_diff(not_before)
            {
                return None;
            }
            Warning::Ending
        }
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
        let now = 1_800_000_000;
        let clock = straumr_test_support::HandClock::dated(std::time::Duration::from_secs(now));
        let id = super::super::Identity::self_signed_with_sources(
            &["localhost"],
            clock.as_ref(),
            &mut super::super::OsRng,
        )
        .unwrap();
        let v = id.0.validity();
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
        Aging::of(Validity::new(Time::from_unix(from), Time::from_unix(to)))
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
        assert_ne!(year.generation, late.generation);
        assert_eq!(stages(&late, &[2001, 2001]), [over, None]);
    }

    #[test]
    fn pre_epoch_dates_count_towards_the_whole_interval() {
        let start = Time::utc_checked(1969, 12, 31, 23, 58, 20).unwrap();
        let end = Time::utc_checked(1969, 12, 31, 23, 59, 59).unwrap();
        let past = Aging::of(Validity::new(start, end));
        assert!(matches!(
            past.news(0),
            Some(Event::ServerIdentityAges {
                stage: Stage::Expired,
                not_before: -100,
                not_after: -1,
                ..
            })
        ));
        let across = Aging::of(Validity::new(start, Time::from_unix(100)));
        assert_eq!(stages(&across, &[80, 85]), [None, Some(Stage::Ending)]);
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
